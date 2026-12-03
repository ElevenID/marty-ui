#!/usr/bin/env python3
"""Prepare or reauthenticate an unqualified application/backend evidence directory.

This Linux-only tool retains original publications and a fixed observation
profile. It does not run their payloads, generate a deployment override, test
compatibility, sign anything, or admit either image into a composition. Callers
must exclude concurrent writers to input and output parent directories.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import zipfile

import yaml

import application_provenance as application_proof
import application_release as application
import application_release_intake as intake
import installer_release as installer
import package_web_composition as composition
import package_production_deployment as production
import stable_installer_assets as stable
import ui_release as ui
import verify_installer_provenance as verifier
import website_deployment_model as website_model
import website_producer_policy as policy
import website_provenance as proof
import website_release as web

ROOT = Path(__file__).resolve().parents[1]
PROFILE_PATH = ROOT / "contracts/application-backend-qualification.json"
PROFILE_SHA256 = "sha256:78198985376bd711e0e5ee684284a4fc74a2359cb9367a8b07673479a9eb1d93"
PROFILE_ID = "public-application-session/v1"
PROFILE_NAME = "qualification-profile.json"
PLAN_NAME = "qualification-plan.json"
OVERLAY_NAME = "compose.application.yml"
OVERLAY_RECEIPT = "overlay-receipt.json"
WEBSITE_OVERLAY = "compose.website.json"
WEBSITE_ROUTES = "routes/website.conf"
SCHEMA = "marty.application-backend-qualification-plan/v1"
JSON_LIMIT = 128 * 1024
CHUNK_BYTES = 1024 * 1024
BACKEND_FILES = (*stable.SUBJECTS, *(name + ".provenance.jsonl" for name in stable.SUBJECTS))
BACKEND_LIMITS = {**installer.ARTIFACT_MAX_BYTES, "installer-inventory.json": 65536,
                  **{name + ".provenance.jsonl": stable.PROVENANCE_LIMIT for name in stable.SUBJECTS}}
ORIGINAL_LIMITS = {**{"application/" + name: limit for name, limit in intake.FILE_LIMITS.items()},
                   **{"backend/" + name: limit for name, limit in BACKEND_LIMITS.items()}}
QUALIFICATION = dict.fromkeys(("runtime_compatible", "backend_api_tested", "oidc_journey_tested",
                              "host_deployment_tested", "website_routes_matched", "rollback_tested",
                              "composition_admitted", "deployment_admitted", "activated"), False)
PLAN_FIELDS = {"schema", "status", "platform", "application", "backend", "profile", "files",
               "required_observations", "separate_gates", "qualification", "plan_id"}


def _path(path: Path) -> None:
    ui.require(path.is_absolute() and ".." not in path.parts and "\0" not in str(path)
               and not any(part.is_symlink() for part in (path, *path.parents)),
               "qualification paths must be absolute and non-symlink")


def _directory(path: Path, names: set[str], *, private: bool = False) -> None:
    _path(path)
    info = path.stat()
    ui.require(stat.S_ISDIR(info.st_mode), "qualification input is not a directory")
    if private:
        ui.require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                   "qualification directory must be private")
    ui.require({item.name for item in path.iterdir()} == names, "qualification file closure differs")


def _identity(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _file(path: Path, maximum: int, *, target: Path | None = None, private: bool = False) -> dict:
    """Hash/copy bounded regular files without loading large backend artifacts."""
    _path(path)
    before = path.stat()
    ui.require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum,
               "qualification input must be a bounded regular file")
    if private:
        ui.require(before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o600,
                   "qualification evidence mode differs")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    output = None
    try:
        with os.fdopen(descriptor, "rb") as source:
            ui.require(_identity(os.fstat(source.fileno())) == _identity(before),
                       "qualification input changed before reading")
            if target is not None:
                output = target.open("xb")
                target.chmod(0o600)
            digest = hashlib.sha256()
            count = 0
            while chunk := source.read(min(CHUNK_BYTES, maximum + 1 - count)):
                count += len(chunk)
                ui.require(count <= maximum, "qualification input exceeds its bound")
                digest.update(chunk)
                if output is not None:
                    output.write(chunk)
            ui.require(count == before.st_size
                       and _identity(os.fstat(source.fileno())) == _identity(before)
                       and _identity(path.stat()) == _identity(before),
                       "qualification input changed while reading")
    finally:
        if output is not None:
            output.close()
    return {"bytes": count, "sha256": "sha256:" + digest.hexdigest()}


def _originals(directory: Path, limits: dict[str, int], *, private: bool = False) -> dict:
    _directory(directory, set(limits), private=private)
    result = {name: _file(directory / name, maximum, private=private) for name, maximum in limits.items()}
    _directory(directory, set(limits), private=private)
    return result


def _closure(directory: Path) -> dict:
    _directory(directory, {"application", "backend", PLAN_NAME, PROFILE_NAME}, private=True)
    result = {**{"application/" + name: pin for name, pin in _originals(directory / "application", intake.FILE_LIMITS,
                                                                      private=True).items()},
            **{"backend/" + name: pin for name, pin in _originals(directory / "backend", BACKEND_LIMITS,
                                                                  private=True).items()},
            **{name: _file(directory / name, JSON_LIMIT, private=True) for name in (PLAN_NAME, PROFILE_NAME)}}
    _directory(directory, {"application", "backend", PLAN_NAME, PROFILE_NAME}, private=True)
    return result


def _profile() -> tuple[bytes, dict]:
    raw = application.read_bytes(PROFILE_PATH, JSON_LIMIT)
    ui.require(ui.digest(raw) == PROFILE_SHA256, "trusted qualification profile differs from the reviewed tool")
    value = application.parse(raw)
    ui.require(value.get("schema") == "marty.application-backend-qualification-profile/v1"
               and value.get("id") == PROFILE_ID and value.get("platform") == "linux/amd64",
               "qualification profile identity differs")
    return raw, value


def _selection(application_source_sha: str, backend_source_sha: str, backend_tag: str) -> None:
    ui.require(sys.platform == "linux", "application/backend qualification is supported only on Linux")
    web.full_sha(application_source_sha)
    web.full_sha(backend_source_sha)
    ui.require(isinstance(backend_tag, str) and installer.classify_release_tag(backend_tag)[0] == "stable",
               "an explicit stable backend tag is required")


def plan_id(value: dict) -> str:
    return ui.digest(ui.canonical({key: item for key, item in value.items() if key != "plan_id"}))


def _describe(release: dict, inventory: dict, image_lock: dict, files: dict, profile: dict, profile_pin: dict) -> dict:
    build = release["build_plan"]
    value = {"schema": SCHEMA, "status": "unqualified", "platform": "linux/amd64",
             "application": {"source_sha": release["source_sha"], "producer": release["producer"],
                             "repository_id": verifier.REPOSITORY_ID, "image": release["image"],
                             "receipt": files["application/" + application.RECEIPT],
                             "build_plan_sha256": release["build_plan_sha256"],
                             "route_contract": build["route_contract"], "runtime_context": build["runtime_context"],
                             "output": build["output"]},
             "backend": {"source_sha": inventory["source_sha"], "tag": inventory["release_tag"],
                         "producer": {"repository": inventory["repository"], "repository_id": verifier.REPOSITORY_ID,
                                      "workflow": stable.WORKFLOW, "ref": verifier.REF,
                                      "source_sha": inventory["source_sha"], "run_id": inventory["build_run_id"],
                                      "run_attempt": inventory["build_run_attempt"]},
                         "inventory": files["backend/installer-inventory.json"], "image_lock": image_lock},
             "profile": {"id": profile["id"], **profile_pin}, "files": files,
             "required_observations": [{"id": row["id"], "status": "pending"} for row in profile["required_observations"]],
             "separate_gates": [{"id": name, "status": "pending"} for name in profile["separate_gates"]],
             "qualification": dict(QUALIFICATION)}
    value["plan_id"] = plan_id(value)
    return value


def _pending(value: dict, *, expected_plan_id: str, application_source_sha: str,
             backend_source_sha: str, backend_tag: str, profile: dict, profile_pin: dict) -> None:
    """Reject authority claims and retargeting before making proof calls."""
    web.object_keys(value, PLAN_FIELDS, "qualification plan")
    web.image_digest(expected_plan_id)
    ui.require(value["schema"] == SCHEMA and value["status"] == "unqualified" and value["platform"] == "linux/amd64",
               "qualification plan identity differs")
    ui.require(value["plan_id"] == expected_plan_id == plan_id(value), "qualification plan ID differs")
    ui.require(isinstance(value["application"], dict) and value["application"].get("source_sha") == application_source_sha
               and isinstance(value["backend"], dict) and value["backend"].get("source_sha") == backend_source_sha
               and value["backend"].get("tag") == backend_tag, "qualification selection differs")
    web.object_keys(value["qualification"], set(QUALIFICATION), "qualification claims")
    ui.require(all(item is False for item in value["qualification"].values()), "qualification cannot claim success or admission")
    web.object_keys(value["files"], set(ORIGINAL_LIMITS), "qualification originals")
    for name, pin in value["files"].items():
        application._pin(pin, name, ORIGINAL_LIMITS[name])
    ui.require(value["profile"] == {"id": profile["id"], **profile_pin}
               and value["required_observations"] == [{"id": row["id"], "status": "pending"} for row in profile["required_observations"]]
               and value["separate_gates"] == [{"id": name, "status": "pending"} for name in profile["separate_gates"]],
               "qualification profile or pending gates differ")


def _authenticate(directory: Path, *, application_source_sha: str, backend_source_sha: str,
                  backend_tag: str, gh: Path, cosign: Path, runner: verifier.Run) -> tuple[dict, dict, dict]:
    app_assets, backend_assets = directory / "application", directory / "backend"
    release = application_proof.verify_package_application(app_assets, gh=gh, cosign=cosign,
                                                           source_sha=application_source_sha, runner=runner)
    intake._validate_retained(app_assets, release)
    stable.verify_published(backend_assets, source_sha=backend_source_sha, tag=backend_tag, gh=gh)
    inventory = stable.read_inventory(backend_assets)
    lock_bytes = application.read_bytes(backend_assets / "prepared-selfhost-images.json", 65536)
    image_lock = application.parse(lock_bytes)
    # Retain all original roles, including the original backend UI. The new
    # package application is an independent candidate, never an active override.
    ui.require(installer.images(image_lock, backend_tag, set(image_lock["services"])) == inventory["images"],
               "backend image lock differs from its authenticated inventory")
    try:
        production.inspect_bundle(backend_assets / "prepared-selfhost-bundle.zip", lock_bytes)
    except zipfile.BadZipFile as error:
        raise ValueError("backend bundle is not a valid ZIP") from error
    return release, inventory, image_lock


def _write(path: Path, raw: bytes) -> None:
    with path.open("xb") as output:
        path.chmod(0o600)
        output.write(raw)


def prepare(*, application_assets: Path, application_source_sha: str, backend_assets: Path,
            backend_source_sha: str, backend_tag: str, output: Path, gh: Path, cosign: Path,
            runner: verifier.Run = verifier.command) -> dict:
    _selection(application_source_sha, backend_source_sha, backend_tag)
    for path in (application_assets, backend_assets, output, gh, cosign):
        _path(path)
    ui.require(not os.path.lexists(output), "qualification destination already exists")
    for tool in (gh, cosign):
        verifier.local_file(tool)
    profile_raw, profile = _profile()
    profile_pin = application.file_record(profile_raw)
    sources = (("application", application_assets, intake.FILE_LIMITS), ("backend", backend_assets, BACKEND_LIMITS))
    with tempfile.TemporaryDirectory(prefix=".application-backend-qualification-", dir=output.parent) as temporary:
        held = Path(temporary) / "assets"
        held.mkdir(mode=0o700)
        originals = {}
        for prefix, source, limits in sources:
            _directory(source, set(limits))
            (held / prefix).mkdir(mode=0o700)
            for name, maximum in limits.items():
                originals[prefix + "/" + name] = _file(source / name, maximum, target=held / prefix / name)
            _directory(source, set(limits))
        _write(held / PROFILE_NAME, profile_raw)
        release, inventory, image_lock = _authenticate(held, application_source_sha=application_source_sha,
                                                       backend_source_sha=backend_source_sha, backend_tag=backend_tag,
                                                       gh=gh, cosign=cosign, runner=runner)
        value = _describe(release, inventory, image_lock, originals, profile, profile_pin)
        _pending(value, expected_plan_id=value["plan_id"], application_source_sha=application_source_sha,
                 backend_source_sha=backend_source_sha, backend_tag=backend_tag, profile=profile, profile_pin=profile_pin)
        raw = ui.canonical(value)
        ui.require(len(raw) <= JSON_LIMIT, "qualification plan exceeds its bound")
        _write(held / PLAN_NAME, raw)
        ui.require(_closure(held) == {**originals, PROFILE_NAME: profile_pin, PLAN_NAME: application.file_record(raw)},
                   "qualification originals changed during authentication")
        for prefix, source, limits in sources:
            ui.require(_originals(source, limits) == {name: originals[prefix + "/" + name] for name in limits},
                       "source publication changed during qualification preparation")
        ui.require(_profile()[0] == profile_raw, "trusted qualification profile changed during preparation")
        intake._publish_directory(held, output)
    return value


def validate(*, assets: Path, application_source_sha: str, backend_source_sha: str, backend_tag: str,
             expected_plan_id: str, gh: Path, cosign: Path, runner: verifier.Run = verifier.command) -> dict:
    _selection(application_source_sha, backend_source_sha, backend_tag)
    for path in (assets, gh, cosign):
        _path(path)
    for tool in (gh, cosign):
        verifier.local_file(tool)
    profile_raw, profile = _profile()
    profile_pin = application.file_record(profile_raw)
    before = _closure(assets)
    ui.require(before[PROFILE_NAME] == profile_pin, "retained qualification profile differs from trusted profile")
    value = application.parse(application.read_bytes(assets / PLAN_NAME, JSON_LIMIT))
    _pending(value, expected_plan_id=expected_plan_id, application_source_sha=application_source_sha,
             backend_source_sha=backend_source_sha, backend_tag=backend_tag, profile=profile, profile_pin=profile_pin)
    originals = {name: before[name] for name in ORIGINAL_LIMITS}
    ui.require(value["files"] == originals, "qualification originals differ from reviewed plan")
    release, inventory, image_lock = _authenticate(assets, application_source_sha=application_source_sha,
                                                   backend_source_sha=backend_source_sha, backend_tag=backend_tag,
                                                   gh=gh, cosign=cosign, runner=runner)
    ui.require(value == _describe(release, inventory, image_lock, originals, profile, profile_pin),
               "qualification plan differs from original authenticated evidence")
    ui.require(_closure(assets) == before and _profile()[0] == profile_raw,
               "qualification evidence changed during authentication")
    return value


def _website_overlay(assets: Path, selected_sha: str, *, plan: dict, preferred_image: str,
                     backend: Path, scratch: Path, output: Path, gh: Path, cosign: Path,
                     runner: verifier.Run) -> tuple[dict, dict[str, bytes]]:
    source = scratch / "website-original"
    composition.copy_inputs(assets, composition.WEBSITE_FILES, source)
    ui.require(proof.file_digest(source / "website-release.json") == selected_sha,
               "Website release differs from the reviewed digest")
    website = proof.verify_website(source, gh=gh, cosign=cosign, runner=runner)
    ui.require(website["producer"]["repository"] == policy.STANDALONE_REPOSITORY
               and website["production_pages"] == "public", "Website rehearsal requires a standalone public release")
    routes = proof.read_metadata(source / "web-surface-routes.json")
    route_identity = plan["application"]["route_contract"]
    ui.require(web.route_identity(routes) == route_identity, "Website and Application routing contracts differ")

    staged_backend = scratch / "backend-original"
    staged_backend.mkdir(mode=0o700)
    for name in ("prepared-selfhost-bundle.zip", "prepared-selfhost-images.json"):
        original = _file(backend / name, BACKEND_LIMITS[name], target=staged_backend / name, private=True)
        ui.require(original == plan["files"]["backend/" + name], "backend input changed after authentication")
    archive = staged_backend / "prepared-selfhost-bundle.zip"
    lock_bytes = application.read_bytes(staged_backend / "prepared-selfhost-images.json", 65536)
    bundle_root = production.inspect_bundle(archive, lock_bytes)
    composition.edge_capability(staged_backend, bundle_root)
    with zipfile.ZipFile(archive) as bundle:
        model = yaml.safe_load(bundle.read(bundle_root + "/docker-compose.yml"))
    edge_mounts = model["services"]["edge"].get("volumes", [])
    ui.require(not any("/etc/nginx/marty-website" in mount for mount in edge_mounts if isinstance(mount, str)),
               "backend already owns the Website route mount")

    selection = {key: website[key] for key in ("image", "revision", "source_sha")}
    selection["release_sha256"] = selected_sha
    lock = plan["backend"]["image_lock"]
    product = {"images": {**lock["services"], "ui": preferred_image},
               "openbao_didcomm_image": lock["openbao_didcomm_image"],
               "configuration_sha256": ui.digest(ui.canonical(model))}
    website_state = website_model.next_state(
        None, {"composition_id": plan["plan_id"], "website": selection, "route_contract": route_identity},
        routes, {}, product,
    )
    files = {WEBSITE_OVERLAY: ui.canonical(website_model.compose_overlay(website_state, model, output / "routes")),
             WEBSITE_ROUTES: website_model.render_routes(website_state)}
    return {**selection, "producer": website["producer"], "route_contract": route_identity,
            "files": {name: application.file_record(raw) for name, raw in files.items()}}, files


def stage_overlay(*, assets: Path, application_source_sha: str, backend_source_sha: str, backend_tag: str,
                  expected_plan_id: str, output: Path, gh: Path, cosign: Path,
                  website_assets: Path | None = None, website_release_sha256: str | None = None,
                  runner: verifier.Run = verifier.command) -> dict:
    """Stage an inert Compose override for the selected pair's isolated rehearsal."""
    _path(output)
    ui.require(not output.is_relative_to(assets) and not os.path.lexists(output),
               "overlay destination must be new and outside qualification evidence")
    ui.require((website_assets is None) == (website_release_sha256 is None),
               "Website rehearsal requires its original assets and reviewed release digest")
    if website_assets is not None:
        _path(website_assets)
        web.image_digest(website_release_sha256)
        ui.require(not output.is_relative_to(website_assets), "overlay must be outside the Website originals")
    plan = validate(assets=assets, application_source_sha=application_source_sha,
                    backend_source_sha=backend_source_sha, backend_tag=backend_tag,
                    expected_plan_id=expected_plan_id, gh=gh, cosign=cosign, runner=runner)
    # Validation reauthenticates the published HTTP observation against the
    # signed output inventory. Bind this read to those same retained bytes.
    image_check = f"application/{application.IMAGE_CHECK}"
    image_check_raw = application.read_bytes(assets / image_check, ORIGINAL_LIMITS[image_check])
    ui.require(application.file_record(image_check_raw) == plan["files"][image_check],
               "application image evidence changed after authentication")
    route_marker = application.parse(image_check_raw)["route_metadata"]
    image = plan["application"]["image"]
    reference = f'{image["uri"]}@{image["digest"]}'
    overlay = production.compose_override(reference)
    receipt = {
        "schema": "marty.application-qualification-overlay/v2",
        "plan_id": plan["plan_id"],
        "application_image": image,
        "application_route_marker": route_marker,
        "backend_bundle": plan["files"]["backend/prepared-selfhost-bundle.zip"],
        "backend_image_lock": plan["files"]["backend/prepared-selfhost-images.json"],
        "overlay": {"path": OVERLAY_NAME, **application.file_record(overlay)},
        "status": "unqualified",
    }
    with tempfile.TemporaryDirectory(prefix=".application-overlay-", dir=output.parent) as temporary:
        held = Path(temporary) / "output"
        held.mkdir(mode=0o700)
        _write(held / OVERLAY_NAME, overlay)
        if website_assets is not None:
            selection, files = _website_overlay(
                website_assets, website_release_sha256, plan=plan, preferred_image=reference,
                backend=assets / "backend", scratch=Path(temporary), output=output,
                gh=gh, cosign=cosign, runner=runner,
            )
            receipt["website"] = selection
            (held / "routes").mkdir(mode=0o700)
            for name, payload in files.items():
                _write(held / name, payload)
        _write(held / OVERLAY_RECEIPT, ui.canonical(receipt))
        intake._publish_directory(held, output)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("prepare", "validate", "overlay"):
        child = commands.add_parser(command)
        child.add_argument("--application-source-sha", required=True)
        child.add_argument("--backend-source-sha", required=True)
        child.add_argument("--backend-tag", required=True)
        child.add_argument("--gh", required=True, type=Path)
        child.add_argument("--cosign", required=True, type=Path)
        if command == "prepare":
            child.add_argument("--application-assets", required=True, type=Path)
            child.add_argument("--backend-assets", required=True, type=Path)
            child.add_argument("--output", required=True, type=Path)
        else:
            child.add_argument("--assets", required=True, type=Path)
            child.add_argument("--plan-id", dest="expected_plan_id", required=True)
            if command == "overlay":
                child.add_argument("--output", required=True, type=Path)
                child.add_argument("--website-assets", type=Path)
                child.add_argument("--website-release-sha256")
    options = vars(parser.parse_args())
    command = options.pop("command")
    try:
        value = {"prepare": prepare, "validate": validate, "overlay": stage_overlay}[command](**options)
    except (OSError, ValueError) as error:
        parser.exit(1, f"application/backend qualification failed: {error}\n")
    print(value["plan_id"])


if __name__ == "__main__":
    main()
