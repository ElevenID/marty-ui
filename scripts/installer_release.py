"""Produce unsigned installer records from actual artifacts and verified evidence.

No publication or signing occurs here. Callers authenticate inventory/prior-channel
bytes and authoritative API run records before using them; serialize promotion
and compare-and-swap the prior channel when publishing. Unsigned candidate-test
records cannot grant execution permission or bypass release qualification.
"""
from __future__ import annotations

import hashlib
import argparse
import json
import re
import secrets
import uuid
from datetime import datetime
from pathlib import Path

import installer_acceptance as acceptance
import installer_candidate_hosting as candidate_hosting
import verify_installer_provenance as provenance
from stack_tag_gate import classify_release_tag

REPOSITORY = acceptance.REPOSITORY
# Keep distribution limits compatible with the actual consumers: install.sh's
# operator download, installer_artifacts::MAX_ARCHIVE, and decode's JSON bound.
# The bootstrap itself has a separate small distribution ceiling; the initial
# convenience curl pipeline does not impose a transport size limit.
ARTIFACT_MAX_BYTES = {
    "install.sh": 64 * 1024,
    "marty-deploy-linux-amd64": 512 * 1024 * 1024,
    "prepared-selfhost-bundle.zip": 256 * 1024 * 1024,
    "prepared-selfhost-images.json": 64 * 1024,
}
ARTIFACTS = frozenset(ARTIFACT_MAX_BYTES)
PRODUCT_INVENTORY = "operator-product-inventory.json"
PRODUCT_INVENTORY_SCHEMA = "elevenid.operator-product-inventory/v1"
PRODUCT_BUNDLE = "prepared-selfhost-bundle.zip"
PRODUCT_IMAGE_LOCK = "prepared-selfhost-images.json"
PROMOTION_WORKFLOW = ".github/workflows/installer-promote.yml"
CANDIDATE_SCHEMA = "elevenid.installer-candidate-authorization/v1"
CANDIDATE_SCHEMA_V2 = "elevenid.installer-candidate-authorization/v2"
require = acceptance.require
exact = acceptance.exact


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode(record: dict) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def decode(data: bytes) -> dict:
    require(isinstance(data, bytes) and len(data) <= 65536, "record exceeds size limit")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate record field")
            result[key] = value
        return result
    result = json.loads(data, object_pairs_hook=pairs)
    require(isinstance(result, dict), "record must be object")
    return result


def sha(value: object, length: int = 40) -> None:
    require(acceptance.matches(value, rf"[0-9a-f]{{{length}}}"), "invalid digest")


def positive(value: object) -> None:
    require(type(value) is int and 0 < value < 2**53, "invalid exact integer")


def identity(source: str, tag: str, run_id: int, attempt: int) -> None:
    sha(source)
    classify_release_tag(tag)
    positive(run_id)
    positive(attempt)


def images(lock: dict, tag: str, expected_services: set[str]) -> dict:
    exact(lock, {"schema", "release", "services", "openbao_didcomm_image"}, "image lock")
    require(lock["schema"] == "marty.selfhost-image-lock/v1"
            and lock["release"] == "marty-ui@" + tag[1:], "image lock release differs")
    require(bool(expected_services) and isinstance(lock["services"], dict)
            and set(lock["services"]) == expected_services, "image service inventory differs")
    result = dict(lock["services"])
    require("openbao_didcomm_image" not in result, "reserved image role")
    result["openbao_didcomm_image"] = lock["openbao_didcomm_image"]
    for service, image in result.items():
        require(acceptance.matches(service, r"[a-z0-9][a-z0-9_-]*")
                and acceptance.matches(image, r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}"),
                "image must be digest pinned")
    return result


def verify_product_inventory(directory: Path, *, repository: str, source_sha: str,
                          tag: str, run_id: int, run_attempt: int) -> dict:
    """Verify the exact independent product subjects staged for publication."""
    require(repository in provenance.PRODUCER_REPOSITORIES, "unknown product repository")
    identity(source_sha, tag, run_id, run_attempt)
    require(classify_release_tag(tag)[0] == "stable", "stable product tag required")
    path = directory / PRODUCT_INVENTORY
    provenance.local_file(path, maximum=65536)
    record = decode(path.read_bytes())
    expected_identity = {
        "schema": PRODUCT_INVENTORY_SCHEMA, "repository": repository, "source_sha": source_sha,
        "release_tag": tag, "platform": "linux/amd64",
        "build_run_id": run_id, "build_run_attempt": run_attempt,
    }
    exact(record, {*expected_identity, "artifacts", "images"}, "operator product inventory")
    require(all(type(record[key]) is type(value) and record[key] == value
                for key, value in expected_identity.items()), "operator product identity differs")
    bundle = directory / PRODUCT_BUNDLE
    lock = directory / PRODUCT_IMAGE_LOCK
    provenance.local_file(bundle, maximum=ARTIFACT_MAX_BYTES[PRODUCT_BUNDLE])
    provenance.local_file(lock, maximum=ARTIFACT_MAX_BYTES[PRODUCT_IMAGE_LOCK])
    with bundle.open("rb") as stream:
        bundle_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    lock_bytes = lock.read_bytes()
    expected = {
        PRODUCT_BUNDLE: (bundle.stat().st_size, bundle_sha),
        PRODUCT_IMAGE_LOCK: (len(lock_bytes), digest(lock_bytes)),
    }
    entries = record["artifacts"]
    require(type(entries) is list and len(entries) == len(expected), "operator product subjects differ")
    for entry in entries:
        exact(entry, {"name", "size", "sha256"}, "operator product subject")
        require(isinstance(entry["name"], str) and entry["name"] in expected
                and type(entry["size"]) is int
                and (entry["size"], entry["sha256"]) == expected.pop(entry["name"]),
                "operator product subject bytes differ")
    lock = decode(lock_bytes)
    require(record["images"] == images(lock, tag, set(lock["services"])),
            "operator product images differ")
    return record


def inventory(directory: Path, *, source_sha: str, release_tag: str,
              build_run_id: int, build_run_attempt: int, expected_services: set[str],
              producer_repository: str = REPOSITORY) -> dict:
    """Exact install-input inventory; separate from the full release asset policy."""
    require(producer_repository in provenance.PRODUCER_REPOSITORIES, "invalid installer producer repository")
    identity(source_sha, release_tag, build_run_id, build_run_attempt)
    require(not directory.is_symlink() and directory.is_dir(), "invalid artifact directory")
    require({p.name for p in directory.iterdir()} == ARTIFACTS, "artifact allowlist differs")
    entries = []
    for name in sorted(ARTIFACTS):
        path = directory / name
        require(not path.is_symlink() and path.is_file(), "artifact must be ordinary file")
        size = path.stat().st_size
        require(0 < size <= ARTIFACT_MAX_BYTES[name], "invalid artifact size")
        with path.open("rb") as stream:
            hashed = hashlib.file_digest(stream, "sha256").hexdigest()
        require(path.stat().st_size == size, "artifact changed during inventory")
        entries.append(dict(name=name, sha256=hashed, size=size))
    lock_bytes = (directory / "prepared-selfhost-images.json").read_bytes()
    require(digest(lock_bytes) == next(e["sha256"] for e in entries if e["name"] == "prepared-selfhost-images.json"),
            "image lock changed")
    return dict(schema="elevenid.installer-inventory/v1", repository=producer_repository,
                source_sha=source_sha, release_tag=release_tag, platform="linux/amd64",
                build_run_id=build_run_id, build_run_attempt=build_run_attempt,
                artifacts=entries, images=images(decode(lock_bytes), release_tag, expected_services))


def validate_inventory(record: dict, *, producer_repository: str = REPOSITORY) -> None:
    require(producer_repository in provenance.PRODUCER_REPOSITORIES, "invalid expected installer repository")
    exact(record, {"schema", "repository", "source_sha", "release_tag", "platform",
                   "build_run_id", "build_run_attempt", "artifacts", "images"}, "inventory")
    require(record["schema"] == "elevenid.installer-inventory/v1" and record["repository"] == producer_repository
            and record["platform"] == "linux/amd64", "inventory identity differs")
    identity(record["source_sha"], record["release_tag"], record["build_run_id"], record["build_run_attempt"])
    require(isinstance(record["artifacts"], list) and len(record["artifacts"]) == len(ARTIFACTS), "artifact count differs")
    names = []
    for entry in record["artifacts"]:
        exact(entry, {"name", "sha256", "size"}, "artifact")
        require(isinstance(entry["name"], str), "invalid artifact name")
        require(entry["name"] in ARTIFACTS, "artifact allowlist differs")
        names.append(entry["name"])
        sha(entry["sha256"], 64)
        positive(entry["size"])
        require(entry["size"] <= ARTIFACT_MAX_BYTES[entry["name"]], "artifact exceeds limit")
    require(len(set(names)) == len(names) and set(names) == ARTIFACTS, "artifact allowlist differs")
    require(isinstance(record["images"], dict) and len(record["images"]) > 1
            and "openbao_didcomm_image" in record["images"], "missing image inventory")
    for name, image in record["images"].items():
        require(acceptance.matches(name, r"[a-z0-9][a-z0-9_-]*")
                and acceptance.matches(image, r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}"), "unpinned image")


def validate_candidate_authorization(record: dict, *, now: int) -> None:
    """Validate structure/time only; this does not authenticate or admit a release."""
    exact(record, {"schema", "repository", "scope", "source_ref", "source_sha", "release_tag",
                   "platform", "inventory_sha256", "operator_sha256", "build_run_id",
                   "build_run_attempt", "phase", "harness_source_sha", "workflow", "run_id",
                   "run_attempt", "issued_at", "expires_at", "nonce"}
          | hosting_fields(record, "candidate-authorization"), "candidate authorization")
    require(record["repository"] in provenance.PRODUCER_REPOSITORIES
            and record["scope"] == "acceptance-only" and record["source_ref"] == "refs/heads/main"
            and record["platform"] == "linux/amd64" and record["workflow"] == acceptance.WORKFLOW,
            "candidate authorization identity differs")
    require(isinstance(record["phase"], str) and record["phase"] in {"staged", "published"}, "invalid candidate phase")
    identity(record["source_sha"], record["release_tag"], record["build_run_id"], record["build_run_attempt"])
    sha(record["harness_source_sha"])
    for field in ("inventory_sha256", "operator_sha256", "nonce"):
        sha(record[field], 64)
    for field in ("run_id", "run_attempt", "issued_at", "expires_at"):
        positive(record[field])
    positive(now)
    require(record["issued_at"] <= now < record["expires_at"]
            and 0 < record["expires_at"] - record["issued_at"] <= 3600,
            "candidate authorization expired, future, or overlong")


def candidate_authorization(inventory_bytes: bytes, *, source_sha: str, release_tag: str,
                            build_run_id: int, build_run_attempt: int,
                            acceptance_run: dict, phase: str, now: int,
                            lifetime: int = 3600, hosting_input: bytes | None = None,
                            staging_roots: bytes | None = None,
                            producer_repository: str = REPOSITORY) -> dict:
    """Produce unsigned acceptance-only authorization from authenticated inputs.

    The caller authenticates exact inventory bytes and independently obtains the
    current acceptance workflow run from GitHub. Its run is still in progress;
    only final acceptance reports can require terminal success. The signer must
    separately authenticate this record and bind its invocation. Persist and
    consume the nonce in the target/control-plane transaction before mutation.
    No global one-use property is provided by this random public nonce alone.
    """
    inv = decode(inventory_bytes)
    validate_inventory(inv, producer_repository=producer_repository)
    expected = dict(source_sha=source_sha, release_tag=release_tag,
                    build_run_id=build_run_id, build_run_attempt=build_run_attempt)
    identity(source_sha, release_tag, build_run_id, build_run_attempt)
    require(all(inv[key] == value for key, value in expected.items()), "candidate producer differs")
    run = acceptance_run
    require(acceptance.matches_run_repository(run, producer_repository)
            and run.get("path") == acceptance.WORKFLOW and run.get("head_branch") == "main"
            and run.get("event") == "workflow_dispatch" and run.get("status") == "in_progress"
            and run.get("conclusion") is None, "candidate authorizer is not the active acceptance run")
    sha(run.get("head_sha"))
    positive(run.get("id"))
    positive(run.get("run_attempt"))
    positive(now)
    require(type(lifetime) is int and 0 < lifetime <= 3600, "invalid candidate lifetime")
    record = dict(schema=CANDIDATE_SCHEMA, repository=producer_repository, scope="acceptance-only",
                  source_ref="refs/heads/main", platform="linux/amd64", **expected,
                  inventory_sha256=digest(inventory_bytes),
                  operator_sha256=next(entry["sha256"] for entry in inv["artifacts"]
                                       if entry["name"] == "marty-deploy-linux-amd64"),
                  phase=phase, harness_source_sha=run["head_sha"], workflow=acceptance.WORKFLOW,
                  run_id=run["id"], run_attempt=run["run_attempt"], issued_at=now,
                  expires_at=now + lifetime, nonce=secrets.token_hex(32))
    if hosting_input is not None:
        record.update(schema=CANDIDATE_SCHEMA_V2, hosting=candidate_hosting.from_bytes(hosting_input,
                      staging_roots=staging_roots))
    else:
        require(staging_roots is None, "legacy authorization cannot bind staging roots")
    validate_candidate_authorization(record, now=now)
    return record


def bind_candidate_authorization(authorization_bytes: bytes, inventory_bytes: bytes, *,
                                 expected: dict, now: int) -> tuple[dict, dict]:
    """Bind unauthenticated records to independently supplied harness context.

    Callers must additionally authenticate both records' signatures/provenance,
    all payloads, and the control-plane expected context before any execution.
    Expected values must not simply be copied from the authorization being read.
    """
    exact(expected, candidate_context_fields(expected), "candidate context")
    for field in ("run_id", "run_attempt"):
        positive(expected[field])
    record = decode(authorization_bytes)
    validate_candidate_authorization(record, now=now)
    require(candidate_context_fields(expected) == candidate_context_fields(record), "candidate context version differs")
    require(all(record[key] == value for key, value in expected.items()), "candidate context differs")
    inv = decode(inventory_bytes)
    validate_inventory(inv, producer_repository=record["repository"])
    require(record["inventory_sha256"] == digest(inventory_bytes), "candidate inventory bytes differ")
    require(all(inv[key] == record[key] for key in (
        "source_sha", "release_tag", "build_run_id", "build_run_attempt")), "candidate inventory identity differs")
    require(record["operator_sha256"] == next(entry["sha256"] for entry in inv["artifacts"]
                                             if entry["name"] == "marty-deploy-linux-amd64"),
            "candidate operator differs")
    return record, inv


CONTROLLER_SCHEMA = "elevenid.installer-controller-consumption/v1"
CONTROLLER_SCHEMA_V2 = "elevenid.installer-controller-consumption/v2"
CONTEXT_FIELDS = {"source_sha", "release_tag", "operator_sha256", "phase", "nonce",
                  "harness_source_sha", "run_id", "run_attempt"}
CONTROLLER_FIELDS = {"schema", "repository", "scope", "source_ref", "workflow",
    "authorization_sha256", "context_sha256", "nonce", "source_sha", "release_tag",
    "operator_sha256", "inventory_sha256", "build_run_id", "build_run_attempt",
    "harness_source_sha", "run_id", "run_attempt", "phase", "guest_id", "disk_id",
    "engine_id", "installation_id", "consumed_at"}
AUTHENTICATED_CANDIDATE_EVIDENCE = {name + suffix for name in (
    "installer-candidate-authorization.json", "installer-controller-consumption.json", "installer-inventory.json")
    for suffix in ("", ".sigstore.json", ".provenance.jsonl")}


def validate_candidate_evidence(value: dict) -> None:
    exact(value, AUTHENTICATED_CANDIDATE_EVIDENCE, "authenticated candidate evidence")
    for digest_value in value.values():
        sha(digest_value, 64)


def hosting_fields(record: dict, family: str) -> set[str]:
    """A new record version alone can carry exact hosting-input authority."""
    require(type(record) is dict, "candidate record must be an object")
    if record.get("schema") == f"elevenid.installer-{family}/v1":
        require("hosting" not in record, "legacy candidate cannot authorize hosting input")
        return set()
    require(record.get("schema") == f"elevenid.installer-{family}/v2", "candidate record version differs")
    candidate_hosting.validate(record.get("hosting"))
    return {"hosting"}


def candidate_context_fields(value: dict) -> set[str]:
    require(type(value) is dict, "candidate context must be an object")
    if "hosting" in value:
        candidate_hosting.validate(value["hosting"])
        return CONTEXT_FIELDS | {"hosting"}
    return CONTEXT_FIELDS


def candidate_context(record: dict) -> dict:
    """Extract scope from an already authenticated controller/grant record."""
    fields = candidate_context_fields(record)
    require(fields <= set(record), "candidate context is incomplete")
    return {key: record[key] for key in fields}


def candidate_context_sha256(expected: dict) -> str:
    """Sorted compact ASCII JSON without newline, identical to native contract."""
    exact(expected, candidate_context_fields(expected), "candidate context")
    identity(expected["source_sha"], expected["release_tag"], expected["run_id"], expected["run_attempt"])
    sha(expected["operator_sha256"], 64)
    sha(expected["nonce"], 64)
    sha(expected["harness_source_sha"])
    require(type(expected["phase"]) is str and expected["phase"] in {"staged", "published"}, "invalid phase")
    return digest(json.dumps(expected, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii"))


def validate_controller_consumption(record: dict, *, now: int) -> None:
    """Validate structure; exact signature/provenance and persistence are separate."""
    exact(record, CONTROLLER_FIELDS | hosting_fields(record, "controller-consumption"), "controller consumption")
    require(record["repository"] in provenance.PRODUCER_REPOSITORIES
            and record["scope"] == "controller-dispatch-consumed"
            and record["source_ref"] == "refs/heads/main" and record["workflow"] == acceptance.WORKFLOW,
            "controller consumption identity differs")
    identity(record["source_sha"], record["release_tag"], record["build_run_id"], record["build_run_attempt"])
    candidate_context_sha256(candidate_context(record))
    for field in ("authorization_sha256", "context_sha256", "inventory_sha256", "disk_id"):
        sha(record[field], 64)
    for field in ("guest_id", "installation_id"):
        value = record[field]
        require(type(value) is str and acceptance.matches(value, r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"),
                "invalid controller target UUID")
        parsed = uuid.UUID(value)
        require(str(parsed) == value and parsed.version == 4 and parsed.variant == uuid.RFC_4122,
                "invalid controller target UUID")
    require(acceptance.matches(record["engine_id"], r"[A-Za-z0-9][A-Za-z0-9:-]{7,127}"), "invalid engine identity")
    positive(now)
    positive(record["consumed_at"])
    require(record["consumed_at"] <= now, "controller consumption is in the future")


def bind_controller_consumption(receipt_bytes: bytes, authorization_bytes: bytes, inventory_bytes: bytes, *,
                                expected: dict, expected_engine: str, now: int) -> dict:
    """Bind unauthenticated records; never grants execution or consumes a nonce."""
    authorization, _ = bind_candidate_authorization(authorization_bytes, inventory_bytes, expected=expected, now=now)
    record = decode(receipt_bytes)
    validate_controller_consumption(record, now=now)
    require(candidate_context_fields(record) == candidate_context_fields(authorization), "controller grant version differs")
    require(record["authorization_sha256"] == digest(authorization_bytes)
            and record["context_sha256"] == candidate_context_sha256(expected)
            and record["inventory_sha256"] == digest(inventory_bytes), "controller record hashes differ")
    require(all(record[field] == authorization[field] for field in
                candidate_context_fields(authorization) | {"build_run_id", "build_run_attempt", "workflow", "repository"}), "controller candidate differs")
    require(record["engine_id"] == expected_engine and authorization["issued_at"] <= record["consumed_at"] < authorization["expires_at"],
            "controller target or consumption time differs")
    return record


def controller_consumption(authorization_bytes: bytes, inventory_bytes: bytes, *, expected: dict,
                           guest_id: str, disk_id: str, engine_id: str, installation_id: str,
                           consumed_at: int, now: int) -> dict:
    """Construct UNSIGNED bytes-to-be-consumed, not evidence of durable consumption.

    Caller authenticates inputs/context and persists this exact dispatch claim
    outside the guest before signing, emitting, or dispatching the receipt. It
    must not reuse a claim after an uncertain result or guest rollback. Neither
    this function nor its public nonce provides global one-use guarantees.
    """
    authorization, _ = bind_candidate_authorization(authorization_bytes, inventory_bytes, expected=expected, now=now)
    record = {field: authorization[field] for field in
              candidate_context_fields(authorization) | {"build_run_id", "build_run_attempt", "workflow", "source_ref", "repository"}}
    record.update(schema=CONTROLLER_SCHEMA_V2 if "hosting" in authorization else CONTROLLER_SCHEMA,
                  scope="controller-dispatch-consumed",
                  authorization_sha256=digest(authorization_bytes), context_sha256=candidate_context_sha256(expected),
                  inventory_sha256=digest(inventory_bytes), guest_id=guest_id, disk_id=disk_id,
                  engine_id=engine_id, installation_id=installation_id, consumed_at=consumed_at)
    bind_controller_consumption(encode(record), authorization_bytes, inventory_bytes,
                                expected=expected, expected_engine=engine_id, now=now)
    return record


def admission(inventory_bytes: bytes, *, reports: dict, gh: Path,
              promotion_source_sha: str, promotion_run_id: int, promotion_run_attempt: int,
              runner=provenance.command, producer_repository: str = REPOSITORY) -> dict:
    """reports maps staged/published to (private report path, SLSA bundle, API run).

    Inventory bytes and API records must already be authenticated by the caller.
    Reports are cryptographically verified here before structural acceptance.
    """
    inv = decode(inventory_bytes)
    validate_inventory(inv, producer_repository=producer_repository)
    sha(promotion_source_sha)
    positive(promotion_run_id)
    positive(promotion_run_attempt)
    exact(reports, {"staged", "published"}, "acceptance phases")
    evidence = {}
    for phase in ("staged", "published"):
        path, bundle, run = reports[phase]
        report = acceptance.read_report(path)
        acceptance.validate(report, inventory_bytes=inventory_bytes, source_sha=inv["source_sha"],
                            release_tag=inv["release_tag"], phase=phase, run=run,
                            producer_repository=producer_repository)
        provenance.verify_subject(path, bundle, gh=gh, workflow=acceptance.WORKFLOW,
                                  source_sha=report["harness_source_sha"], run_id=report["run_id"],
                                  run_attempt=report["run_attempt"], runner=runner, producer_repository=producer_repository)
        # Private staging with no concurrent writers is the provenance API contract.
        evidence[phase] = dict(sha256=digest(path.read_bytes()), run_id=report["run_id"],
                               run_attempt=report["run_attempt"])
    return dict(schema="elevenid.installer-admission/v1", repository=producer_repository,
                source_sha=inv["source_sha"], release_tag=inv["release_tag"], platform="linux/amd64",
                status="accepted", inventory_sha256=digest(inventory_bytes),
                operator_sha256=next(e["sha256"] for e in inv["artifacts"] if e["name"] == "marty-deploy-linux-amd64"),
                build_run_id=inv["build_run_id"], build_run_attempt=inv["build_run_attempt"],
                promotion_source_sha=promotion_source_sha, promotion_run_id=promotion_run_id,
                promotion_run_attempt=promotion_run_attempt, acceptance=evidence)


def validate_admission(record: dict, *, producer_repository: str = REPOSITORY) -> None:
    require(producer_repository in provenance.PRODUCER_REPOSITORIES, "invalid admission repository")
    exact(record, {"schema", "repository", "source_sha", "release_tag", "platform", "status",
                   "inventory_sha256", "operator_sha256", "build_run_id", "build_run_attempt",
                   "promotion_source_sha", "promotion_run_id", "promotion_run_attempt", "acceptance"}, "admission")
    require(record["schema"] == "elevenid.installer-admission/v1" and record["repository"] == producer_repository
            and record["platform"] == "linux/amd64" and record["status"] == "accepted", "admission identity differs")
    identity(record["source_sha"], record["release_tag"], record["build_run_id"], record["build_run_attempt"])
    sha(record["promotion_source_sha"])
    positive(record["promotion_run_id"])
    positive(record["promotion_run_attempt"])
    sha(record["inventory_sha256"], 64)
    sha(record["operator_sha256"], 64)
    exact(record["acceptance"], {"staged", "published"}, "acceptance phases")
    for evidence in record["acceptance"].values():
        exact(evidence, {"sha256", "run_id", "run_attempt"}, "acceptance reference")
        sha(evidence["sha256"], 64)
        positive(evidence["run_id"])
        positive(evidence["run_attempt"])


def sequence(tag: str) -> tuple:
    classify_release_tag(tag)
    return tuple(int(n) for n in re.findall(r"\d+", tag))


def channel_predecessor(repository: str, predecessor: str) -> bool:
    return repository in provenance.PRODUCER_REPOSITORIES and predecessor in (repository, REPOSITORY)


def validate_channel(record: dict, *, now: int, allow_expired: bool = False,
                     producer_repository: str = REPOSITORY) -> None:
    require(producer_repository in provenance.PRODUCER_REPOSITORIES, "invalid channel repository")
    exact(record, {"schema", "repository", "channel", "generation", "previous_sha256", "source_sha",
                   "release_tag", "admission_sha256", "promotion_source_sha", "promotion_run_id",
                   "promotion_run_attempt", "issued_at", "expires_at"}, "channel")
    require(record["schema"] == "elevenid.installer-channel/v1" and record["repository"] == producer_repository,
            "channel identity differs")
    require(classify_release_tag(record["release_tag"])[0] == record["channel"], "channel tier differs")
    for name in ("source_sha", "promotion_source_sha"):
        sha(record[name])
    for name in ("generation", "promotion_run_id", "promotion_run_attempt"):
        positive(record[name])
    sha(record["admission_sha256"], 64)
    if record["generation"] == 1:
        require(record["previous_sha256"] is None, "initial channel has predecessor")
    else:
        sha(record["previous_sha256"], 64)
    require(type(now) is int and type(record["issued_at"]) is int and type(record["expires_at"]) is int,
            "invalid channel timestamps")
    require(0 <= record["issued_at"] <= now and 0 < record["expires_at"] - record["issued_at"] <= 604800,
            "invalid channel lifetime")
    require(allow_expired or record["expires_at"] > now, "channel expired")


def channel(admission_bytes: bytes, *, channel_name: str, previous_bytes: bytes | None,
            promotion_source_sha: str, promotion_run_id: int, promotion_run_attempt: int,
            now: int, lifetime: int = 604800, producer_repository: str = REPOSITORY) -> dict:
    """Caller authenticates admission and previous channel; atomically CAS at publish.

    An expired previous record still constrains sequence/generation. No rollback
    or same-version refresh is admitted by this monotonic publication primitive.
    """
    accepted = decode(admission_bytes)
    validate_admission(accepted, producer_repository=producer_repository)
    generation = 1
    previous_hash = None
    if previous_bytes is not None:
        previous = decode(previous_bytes)
        previous_repository = previous.get("repository")
        require(channel_predecessor(producer_repository, previous_repository), "previous channel repository differs")
        validate_channel(previous, now=now, allow_expired=True, producer_repository=previous_repository)
        require(previous["channel"] == channel_name, "previous channel differs")
        require(sequence(accepted["release_tag"]) > sequence(previous["release_tag"]), "stale promotion")
        generation = previous["generation"] + 1
        previous_hash = digest(previous_bytes)
    record = dict(schema="elevenid.installer-channel/v1", repository=producer_repository,
                  channel=channel_name, generation=generation, previous_sha256=previous_hash,
                  source_sha=accepted["source_sha"], release_tag=accepted["release_tag"],
                  admission_sha256=digest(admission_bytes), promotion_source_sha=promotion_source_sha,
                  promotion_run_id=promotion_run_id, promotion_run_attempt=promotion_run_attempt,
                  issued_at=now, expires_at=now + lifetime)
    validate_channel(record, now=now, producer_repository=producer_repository)
    return record


def inventory_command(argv: list[str] | None = None) -> None:
    """Produce inventory only; this command cannot grant installation admission."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["inventory"])
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--compose-model", required=True, type=Path)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--producer-repository", choices=provenance.PRODUCER_REPOSITORIES, default=REPOSITORY)
    parser.add_argument("--build-run-id", required=True, type=int)
    parser.add_argument("--build-run-attempt", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    require(not args.compose_model.is_symlink() and args.compose_model.is_file(),
            "Compose model must be an ordinary file")
    # Compose models exceed the 64KiB signed-record bound. Reject oversized and
    # duplicate-key input without silently accepting a different service set.
    with args.compose_model.open("rb") as stream:
        raw = stream.read(4 * 1024 * 1024 + 1)
    require(len(raw) <= 4 * 1024 * 1024, "Compose model exceeds size limit")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate Compose field")
            result[key] = value
        return result
    model = json.loads(raw, object_pairs_hook=pairs)
    require(isinstance(model, dict) and isinstance(model.get("services"), dict)
            and bool(model["services"]), "missing Compose service inventory")
    require(not args.output.resolve().is_relative_to(args.artifacts.resolve()),
            "inventory output must be outside the input artifact directory")
    record = inventory(args.artifacts, source_sha=args.source_sha,
                       release_tag=args.release_tag, build_run_id=args.build_run_id,
                       build_run_attempt=args.build_run_attempt,
                       expected_services=set(model["services"]),
                       producer_repository=args.producer_repository)
    validate_inventory(record, producer_repository=args.producer_repository)
    with args.output.open("xb") as stream:
        stream.write(encode(record))


def renew_channel(admission_bytes: bytes, inventory_bytes: bytes, *, previous_bytes: bytes,
                  published_report: tuple[Path, Path, dict], gh: Path,
                  promotion_source_sha: str, promotion_run_id: int, promotion_run_attempt: int,
                  now: int, lifetime: int = 604800, runner=provenance.command) -> dict:
    """Renew only the same admitted release after fresh published-install replay.

    Caller authenticates the exact prior/admission/inventory bytes and fetches
    the authoritative run-attempt API record. Protect report staging from writers,
    retain its verified evidence with the promotion run, and atomically CAS the
    previous record hash at publication. This returns an unsigned channel record;
    it does not renew admission, alter assets, or permit rollback/new versions.
    """
    require(type(now) is int and type(lifetime) is int, "invalid renewal timestamps")
    previous = decode(previous_bytes)
    validate_channel(previous, now=now, allow_expired=True)
    accepted = decode(admission_bytes)
    validate_admission(accepted)
    inv = decode(inventory_bytes)
    validate_inventory(inv)
    require(previous["admission_sha256"] == digest(admission_bytes), "renewal admission bytes differ")
    require(accepted["inventory_sha256"] == digest(inventory_bytes), "renewal inventory bytes differ")
    for field in ("source_sha", "release_tag"):
        require(previous[field] == accepted[field] == inv[field], "renewal release identity differs")
    for field in ("build_run_id", "build_run_attempt"):
        require(accepted[field] == inv[field], "renewal build identity differs")
    require(accepted["operator_sha256"] == next(entry["sha256"] for entry in inv["artifacts"]
                                               if entry["name"] == "marty-deploy-linux-amd64"),
            "renewal operator identity differs")
    path, bundle, run = published_report
    report = acceptance.read_report(path)
    acceptance.validate(report, inventory_bytes=inventory_bytes, source_sha=inv["source_sha"],
                        release_tag=inv["release_tag"], phase="published", run=run)

    def timestamp(field: str) -> float:
        value = run.get(field)
        require(isinstance(value, str), "renewal run timestamp missing")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            require(parsed.utcoffset() is not None, "renewal run timestamp lacks timezone")
            return parsed.timestamp()
        except (ValueError, OverflowError):
            raise ValueError("invalid renewal run timestamp") from None

    started, updated = timestamp("run_started_at"), timestamp("updated_at")
    require(now - 86400 <= started <= updated <= now and started > previous["issued_at"],
            "renewal replay is stale, future, or predates the channel")
    provenance.verify_subject(path, bundle, gh=gh, workflow=acceptance.WORKFLOW,
                              source_sha=report["harness_source_sha"], run_id=report["run_id"],
                              run_attempt=report["run_attempt"], runner=runner)
    record = {**previous, "generation": previous["generation"] + 1,
              "previous_sha256": digest(previous_bytes), "promotion_source_sha": promotion_source_sha,
              "promotion_run_id": promotion_run_id, "promotion_run_attempt": promotion_run_attempt,
              "issued_at": now, "expires_at": now + lifetime}
    validate_channel(record, now=now)
    require(record["issued_at"] > previous["issued_at"]
            and record["expires_at"] > previous["expires_at"], "renewal must advance channel expiry")
    return record


class ArtifactDigestMismatch(ValueError):
    def __init__(self, artifact):
        super().__init__('installer artifact digest differs')
        self.artifact = artifact


def check_inventory_artifact_digest(entry, actual):
    if actual != entry['sha256']:
        raise ArtifactDigestMismatch(entry['name'])


def verify_inventory_assets(directory: Path, *, source_sha: str, release_tag: str,
                            build_run_id: int, build_run_attempt: int,
                            producer_repository: str = REPOSITORY) -> dict:
    """Recheck the four install inputs inside a larger release asset collection."""
    path = directory / "installer-inventory.json"
    require(not path.is_symlink() and path.is_file(), "missing ordinary installer inventory")
    with path.open("rb") as stream:
        record = decode(stream.read(65537))
    validate_inventory(record, producer_repository=producer_repository)
    require(all(record[key] == value for key, value in dict(
        source_sha=source_sha, release_tag=release_tag, build_run_id=build_run_id,
        build_run_attempt=build_run_attempt).items()),
        "installer inventory candidate/producer attempt differs; rebuild the full workflow attempt")
    for entry in record["artifacts"]:
        asset = directory / entry["name"]
        require(not asset.is_symlink() and asset.is_file()
                and asset.stat().st_size == entry["size"], "installer artifact size/type differs")
        with asset.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        check_inventory_artifact_digest(entry, actual)
    lock = decode((directory / "prepared-selfhost-images.json").read_bytes())
    require(isinstance(lock.get("services"), dict), "invalid installer image lock")
    require(record["images"] == images(lock, release_tag, set(lock["services"])),
            "installer inventory images differ from hashed lock")
    return record


if __name__ == "__main__":
    inventory_command()
