#!/usr/bin/env python3
"""Fetch fixed web evidence from an exact successful original producer attempt.

GitHub API metadata binds repository/workflow/run/source before download. The
downloaded ZIP is inert: only the fixed receipt files are read, then their original
signatures and source certificates are verified. No downloaded script is executed.
"""
from __future__ import annotations

import argparse
import io
from pathlib import Path
import stat
import tempfile
import urllib.parse
import urllib.request
import zipfile

import installer_release as installer
import package_web_composition as composition
import stable_installer_assets as stable
import ui_release as ui
import web_auth as auth
import website_provenance as proof
import website_release as web
import website_producer_policy as policy

MAX_ARCHIVE = auth.ARCHIVE_LIMIT


def attempt_identity(value: dict, *, repository: str, run_id: str, attempt: str, kind: str = "website") -> dict:
    ui.require(kind in {"website", "application"}, "unsupported web evidence kind")
    selected = policy.producer_policy(repository, role=kind)
    ui.require(all(isinstance(x, str) and ui.RUN.fullmatch(x) for x in (run_id, attempt)),
               "invalid original producer selection")
    workflow = selected["workflow"]
    ui.require(isinstance(value, dict) and value.get("id") == int(run_id) and value.get("run_attempt") == int(attempt)
               and value.get("status") == "completed" and value.get("conclusion") == "success"
               and value.get("event") == "workflow_dispatch" and value.get("head_branch") == "main"
               and value.get("path") in {workflow, workflow + "@main", workflow + "@refs/heads/main"},
               "selected producer attempt was not a successful protected-main release")
    ui.require(policy.actions_repository_matches(value.get("repository"), repository=repository, role=kind),
               "selected producer repository differs")
    source = web.full_sha(value.get("head_sha"))
    return proof.validate_producer({"repository": repository, "workflow": workflow, "ref": web.REF,
                                    "source_sha": source, "run_id": run_id, "run_attempt": attempt}, role=kind)


def archive_selection(value: dict, *, kind: str, producer: dict) -> dict:
    ui.require(kind in {"website", "application"}, "unsupported web evidence kind")
    proof.validate_producer(producer, role=kind)
    selected = policy.producer_policy(producer["repository"], role=kind)
    name = f"web-{kind}-{producer['run_id']}-{producer['run_attempt']}"
    ui.require(isinstance(value, dict) and value.get("total_count") == 1 and isinstance(value.get("artifacts"), list)
               and len(value["artifacts"]) == 1, "one exact producer evidence artifact is required")
    artifact = value["artifacts"][0]
    run = artifact.get("workflow_run", {})
    ui.require(artifact.get("name") == name and artifact.get("expired") is False
               and type(artifact.get("id")) is int and artifact["id"] > 0
               and type(artifact.get("size_in_bytes")) is int and 0 < artifact["size_in_bytes"] <= MAX_ARCHIVE
               and run.get("id") == int(producer["run_id"]) and run.get("head_sha") == producer["source_sha"]
               and run.get("head_branch") == "main"
               and str(run.get("repository_id")) == selected["repository_id"],
               "producer evidence artifact owner or bounds differ")
    web.image_digest(artifact.get("digest"))
    return artifact


def extract_receipt(raw: bytes, *, kind: str, destination: Path) -> None:
    expected = set(composition.WEBSITE_FILES if kind == "website" else composition.APPLICATION_FILES)
    ui.require(0 < len(raw) <= MAX_ARCHIVE, "producer archive exceeds limit")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        ui.require(len(entries) == len(expected) and {entry.filename for entry in entries} == expected,
                   "producer evidence archive has unexpected or duplicate files")
        total = 0
        for entry in entries:
            mode = entry.external_attr >> 16
            maximum = proof.PROOF_LIMIT if entry.filename.endswith((".provenance.jsonl", ".sigstore.json")) else proof.JSON_LIMIT
            ui.require(not entry.is_dir() and not stat.S_ISLNK(mode) and stat.S_IFMT(mode) in {0, stat.S_IFREG}
                       and not entry.flag_bits & 1 and 0 < entry.file_size <= maximum, "unsafe producer evidence entry")
            total += entry.file_size
        ui.require(total <= MAX_ARCHIVE, "expanded producer evidence exceeds limit")
        destination.mkdir(mode=0o700, parents=False, exist_ok=False)
        for entry in entries:
            target = destination / entry.filename
            with target.open("xb") as stream:
                stream.write(archive.read(entry))
            target.chmod(0o600)


def fetch(kind: str, *, repository: str, run_id: str, attempt: str, destination: Path,
          gh: Path, cosign: Path, registry_config: Path | None = None,
          github_token_env: str | None = "GH_TOKEN", reader: auth.GitHubReader | None = None) -> dict:
    ui.require(kind in {"website", "application"}
               and all(isinstance(x, str) and ui.RUN.fullmatch(x) for x in (run_id, attempt)),
               "invalid original producer selection")
    policy.producer_policy(repository, role=kind)
    proof.verifier.local_file(gh)
    if reader is None:
        reader = auth.GitHubReader(gh=gh, repository=repository, run_id=run_id,
                                  attempt=attempt, kind=kind, token_env=github_token_env)
    attempt_record = proof.parse_verified_json(reader.attempt())
    producer = attempt_identity(attempt_record, repository=repository, run_id=run_id, attempt=attempt, kind=kind)
    listed = proof.parse_verified_json(reader.artifacts())
    artifact = archive_selection(listed, kind=kind, producer=producer)
    raw = reader.archive(artifact["id"], maximum=artifact["size_in_bytes"])
    ui.require(len(raw) == artifact["size_in_bytes"] and ui.digest(raw) == artifact["digest"],
               "producer artifact bytes differ from GitHub metadata")
    ui.require(not destination.exists(), "web evidence destination already exists")
    with tempfile.TemporaryDirectory(prefix=".web-intake-", dir=destination.parent) as temporary:
        held = Path(temporary) / "receipt"
        extract_receipt(raw, kind=kind, destination=held)
        if kind == "website":
            release = proof.verify_website(held, gh=gh, cosign=cosign, registry_config=registry_config,
                                           assignment_reader=reader)
            actual = release["producer"]
        else:
            release, compatibility = proof.verify_application(held, gh=gh, cosign=cosign, registry_config=registry_config,
                                                               assignment_reader=reader)
            actual = compatibility["producer"]
        ui.require(actual == producer, "original evidence does not belong to the selected producer attempt")
        files = composition.WEBSITE_FILES if kind == "website" else composition.APPLICATION_FILES
        composition.copy_inputs(held, files, destination)
    return release


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        ui.require(request.host != "api.github.com", "backend repository identity cannot redirect")
        parsed = urllib.parse.urlsplit(newurl)
        ui.require(parsed.scheme == "https" and parsed.hostname in {"github.com", "release-assets.githubusercontent.com",
                   "objects.githubusercontent.com", "github-releases.githubusercontent.com"}
                   and not parsed.username and not parsed.password, "unexpected backend release redirect")
        return super().redirect_request(request, fp, code, message, headers, newurl)


def backend(tag: str, *, destination: Path, opener=None) -> None:
    ui.require(isinstance(tag, str) and ui.VERSION.fullmatch(tag.removeprefix("v")) and tag.startswith("v"),
               "an exact stable backend tag is required")
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), ReleaseRedirect()).open
    repository_id = policy.producer_policy(ui.REPOSITORY, role="application")["repository_id"]
    identity = urllib.request.Request(f"https://api.github.com/repositories/{repository_id}",
                                      headers={"Accept": "application/vnd.github+json",
                                               "User-Agent": "marty-web-composition/1"})
    with opener(identity, timeout=30) as response:
        raw = response.read(65537)
    ui.require(0 < len(raw) <= 65536, "backend repository identity exceeds bounds")
    metadata = proof.parse_verified_json(raw.decode("utf-8"))
    ui.require(policy.actions_repository_matches(metadata, repository=ui.REPOSITORY, role="application"),
               "backend release repository identity differs")
    route = metadata["full_name"]
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name in composition.BACKEND_FILES:
        maximum = 1024 * 1024 if name.endswith(".provenance.jsonl") else installer.ARTIFACT_MAX_BYTES.get(name, 65536)
        request = urllib.request.Request(f"https://github.com/{route}/releases/download/{tag}/{name}",
                                         headers={"User-Agent": "marty-web-composition/1"})
        with opener(request, timeout=60) as response, (destination / name).open("xb") as stream:
            total = 0
            while chunk := response.read(min(1024 * 1024, maximum + 1 - total)):
                total += len(chunk)
                ui.require(total <= maximum, "backend subject exceeds limit")
                stream.write(chunk)
            ui.require(total > 0, "empty backend subject")
        (destination / name).chmod(0o600)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("website", "application", "backend"))
    parser.add_argument("--repository", choices=tuple(policy.repositories_for("website")))
    parser.add_argument("--run-id")
    parser.add_argument("--run-attempt")
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--gh", type=Path)
    parser.add_argument("--cosign", type=Path)
    parser.add_argument("--registry-config", type=Path, help="explicit private Docker config.json for private OCI reads")
    parser.add_argument("--github-token-env", choices=("GH_TOKEN", "GITHUB_TOKEN"),
                        help="GitHub token variable for fixed Actions GETs; website/application default: GH_TOKEN")
    parser.add_argument("--tag")
    parser.add_argument("--source-sha")
    args = parser.parse_args()
    if args.kind == "backend":
        ui.require(args.registry_config is None and args.github_token_env is None,
                   "public stable backend intake does not use private credentials")
        ui.require(args.tag and args.source_sha and args.gh, "backend needs exact source/tag and pinned verifier")
        backend(args.tag, destination=args.assets.absolute())
        stable.verify_published(args.assets.absolute(), source_sha=args.source_sha, tag=args.tag, gh=args.gh.absolute())
    else:
        ui.require(args.repository and args.run_id and args.run_attempt and args.gh and args.cosign,
                   "producer selection and pinned verifiers are required")
        fetch(args.kind, repository=args.repository, run_id=args.run_id, attempt=args.run_attempt,
              destination=args.assets.absolute(), gh=args.gh.absolute(), cosign=args.cosign.absolute(),
              registry_config=args.registry_config, github_token_env=args.github_token_env or "GH_TOKEN")


if __name__ == "__main__":
    main()
