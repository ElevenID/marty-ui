#!/usr/bin/env python3
"""Verify completed packaged Auth evidence for a protected qualification producer."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


REPOSITORY = "ElevenID/marty-ui"
REPOSITORY_ID = 1140864197
WORKFLOW = ".github/workflows/selfhost-auth-preview.yml"
PREDICATE = "https://slsa.dev/provenance/v1"
BINDING = "prepared/auth-preview-preparation.json"
STARTUP = "auth-startup-result.json"
RETIREMENT = "openbao-retirement.json"
MEMBERS = {BINDING, STARTUP, RETIREMENT}
ROOTLESS = "auth-preview-rootless-images.json"
SUPABASE_ROUTE = "auth-preview-supabase-route.json"
ROOTLESS_LOCK = "prepared/prepared-selfhost-images.json"
BOUND_FILES = {
    "prepared-selfhost-bundle.json",
    "prepared-selfhost-bundle.zip",
    "prepared-selfhost-images.json",
    "selfhost-preparation-transaction.json",
}
REQUIRED_STEPS = {
    "Assemble the disposable bundle",
    "Verify the attested package against the same local images",
    "Run the packaged Auth fixture on the same engine",
    "Retire the owned loopback registry",
}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def github(*arguments: str) -> bytes:
    result = subprocess.run(["gh", *arguments], capture_output=True, check=True, timeout=90)
    return result.stdout


def api(path: str) -> dict:
    return json.loads(github("api", f"repos/{REPOSITORY}/{path}"))


def read_artifact(data: bytes, *, expected: set[str] = MEMBERS, maximum: int = 16_384) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        require(
            len(members) == len(expected) and {item.filename for item in members} == expected,
            "Auth preview artifact has an unexpected file set",
        )
        require(
            all(0 < item.file_size <= maximum for item in members),
            "Auth preview artifact contains an invalid file size",
        )
        return {item.filename: archive.read(item) for item in members}


def attest(binding: bytes, producer_sha: str, run_id: str, *, subject_name: str = Path(BINDING).name) -> None:
    with tempfile.TemporaryDirectory(prefix="completed-auth-preview-") as scratch:
        subject = Path(scratch) / subject_name
        subject.write_bytes(binding)
        proofs = json.loads(github(
            "attestation", "verify", str(subject), "--repo", REPOSITORY,
            "--signer-workflow", f"{REPOSITORY}/{WORKFLOW}", "--signer-digest", producer_sha,
            "--source-digest", producer_sha, "--source-ref", "refs/heads/main",
            "--deny-self-hosted-runners", "--predicate-type", PREDICATE, "--format", "json",
        ))
    invocation = f"https://github.com/{REPOSITORY}/actions/runs/{run_id}/attempts/1"
    for proof in proofs:
        result = proof["verificationResult"]
        statement = result["statement"]
        if (
            result["signature"]["certificate"].get("runInvocationURI") == invocation
            and statement.get("predicateType") == PREDICATE
            and statement["predicate"]["runDetails"]["metadata"].get("invocationId") == invocation
            and any(row.get("digest", {}).get("sha256") == digest(binding)
                    for row in statement.get("subject", []))
        ):
            return
    raise ValueError(f"Auth preview signature for {subject_name} is from another invocation")


def verify_preparation_binding(binding: dict, source_sha: str, run_id: str) -> None:
    require(
        set(binding) == {"schema", "source_sha", "run_id", "files"}
        and (binding["schema"], binding["source_sha"], binding["run_id"])
        == ("marty.auth-preview-preparation/v1", source_sha, run_id)
        and set(binding["files"]) == BOUND_FILES
        and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in binding["files"].values()),
        "Auth preview preparation binding differs from the exact candidate",
    )


def verified_artifact(artifacts: dict, name: str, *, maximum: int = 100_000) -> tuple[dict, bytes]:
    matches = [item for item in artifacts["artifacts"]
               if item["name"] == name]
    require(len(matches) == 1, f"Auth preview artifact is missing or ambiguous: {name}")
    artifact = matches[0]
    require(
        artifact["expired"] is False and 0 < artifact["size_in_bytes"] <= maximum,
        "Auth preview preparation artifact is expired or oversized",
    )
    data = github("api", f"repos/{REPOSITORY}/actions/artifacts/{int(artifact['id'])}/zip")
    require(
        len(data) == artifact["size_in_bytes"] and artifact["digest"] == f"sha256:{digest(data)}",
        "Auth preview artifact bytes differ from the GitHub run record",
    )
    return artifact, data


def verify_rootless_observation(raw: bytes, lock: bytes, *, source_sha: str, run_id: str,
                                preparation_sha256: str, lock_sha256: str) -> dict:
    """Authenticate the contents of an already identified rootless observation."""
    require(digest(lock) == lock_sha256, "Rootless artifact contains a different prepared image lock")
    image_lock = json.loads(lock)
    require(image_lock.get("schema") == "marty.selfhost-image-lock/v1"
            and isinstance(image_lock.get("services"), dict) and image_lock["services"],
            "Rootless artifact does not contain the prepared service image closure")
    refs = {*image_lock["services"].values(), image_lock["openbao_didcomm_image"]}
    require(all(isinstance(ref, str) and re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", ref)
                for ref in refs), "Rootless artifact contains a mutable or malformed image reference")
    observed = json.loads(raw)
    require(
        set(observed) == {"schema", "source_sha", "run_id", "preparation_sha256", "registry_retired",
                          "rootless_observation", "vm_boot", "registry_archive_sha256", "registry_archive_bytes",
                          "qemu_process_and_scratch_retired"}
        and observed["schema"] == "elevenid.auth-preview-rootless-images/v2"
        and observed["qemu_process_and_scratch_retired"] is True
        and observed["vm_boot"]["rootless_guest_ready"] is True
        and type(observed["registry_archive_bytes"]) is int and observed["registry_archive_bytes"] > 0
        and re.fullmatch(r"[a-f0-9]{64}", observed["registry_archive_sha256"])
        and observed["source_sha"] == source_sha and type(observed["run_id"]) is int
        and observed["run_id"] == int(run_id) and observed["preparation_sha256"] == preparation_sha256
        and observed["registry_retired"] is True,
        "Rootless observation does not match the successful prepared preview and registry retirement",
    )
    facts = observed["rootless_observation"]
    socket = facts["runtime"]
    disk = facts["docker_data_filesystem"]
    images = facts["images"]
    guest = observed["vm_boot"]["guest"]
    require(
        facts["image_lock_sha256"] == lock_sha256 and facts["platform"] == "linux/amd64"
        and guest["cloud_init_status"] == "done"
        and guest["docker_initially_empty"] is True and guest["docker_engine_id"] == facts["engine_id"]
        and guest["runtime"] == socket and guest["docker_memory_bytes"] == facts["docker_memory_bytes"]
        and guest["guest_memory_bytes"] == facts["guest_memory_bytes"]
        and guest["docker_data_filesystem"]["device"] == disk["device"]
        and isinstance(images, dict) and set(images) == refs
        and all(isinstance(value, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", value) for value in images.values())
        and isinstance(facts["engine_id"], str) and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", facts["engine_id"])
        and socket["profile"] == "rootless" and type(socket["uid"]) is int and socket["uid"] > 0
        and socket["docker_host"] == f'unix:///run/user/{socket["uid"]}/docker.sock'
        and type(socket["socket_device"]) is int and socket["socket_device"] >= 0
        and type(socket["socket_inode"]) is int and socket["socket_inode"] > 0
        and facts["rootless_resource_controls"] == {
            "cgroup_version": "2", "cgroup_driver": "systemd", "memory_limit": True}
        and facts["rootless_resource_controls"]["memory_limit"] is True
        and type(disk["device"]) is int and disk["device"] >= 0
        and type(disk["free_bytes"]) is int and disk["free_bytes"] >= 20 * 1024**3
        and all(type(facts[key]) is int and facts[key] >= 7 * 1024**3
                for key in ("guest_memory_bytes", "docker_memory_bytes")),
        "Rootless observation lacks the complete locked Linux/amd64 image set or measured engine capacity",
    )
    return observed


def verify_rootless(artifacts: dict, steps: list[dict], *, source_sha: str, producer_sha: str,
                    run_id: str, binding: dict, binding_sha256: str) -> dict:
    matches = [row for row in steps
               if row["name"] == "Observe the complete prepared image closure on disposable rootless Docker"]
    require(len(matches) == 1 and matches[0]["conclusion"] == "success",
            "Protected rootless image staging or daemon retirement did not complete")
    artifact, data = verified_artifact(artifacts, f"auth-preview-rootless-images-{run_id}")
    members = read_artifact(data, expected={ROOTLESS, ROOTLESS_LOCK}, maximum=32_768)
    observed = verify_rootless_observation(
        members[ROOTLESS], members[ROOTLESS_LOCK], source_sha=source_sha, run_id=run_id,
        preparation_sha256=binding_sha256, lock_sha256=binding["files"]["prepared-selfhost-images.json"],
    )
    attest(members[ROOTLESS], producer_sha, run_id, subject_name=ROOTLESS)
    return {"artifact_id": artifact["id"], "artifact_digest": artifact["digest"],
            "observation_sha256": digest(members[ROOTLESS]), "observation": observed}


def verify_supabase_observation(raw: bytes, rootless: dict) -> dict:
    from probe_hosted_managed_auth_supabase import AUTH, KONG, POSTGRES

    receipt = json.loads(raw)
    facts = rootless["rootless_observation"]
    guest_id = rootless["vm_boot"]["vm_id"]
    require(
        set(receipt) == {"schema", "vm_id", "rootless_engine_id", "observed_images", "provider", "guest_route",
                         "signed_bootstrap_qualified", "installed_journey_qualified", "source_sha", "run_id",
                         "image_lock_sha256", "qemu_process_and_scratch_retired"}
        and receipt["schema"] == "elevenid.managed-auth-hosted-supabase-route/v1"
        and receipt["vm_id"] == guest_id
        and receipt["rootless_engine_id"] == facts["engine_id"]
        and receipt["observed_images"] == facts["images"]
        and receipt["source_sha"] == rootless["source_sha"]
        and type(receipt["run_id"]) is int and receipt["run_id"] == rootless["run_id"]
        and receipt["image_lock_sha256"] == facts["image_lock_sha256"]
        and receipt["qemu_process_and_scratch_retired"] is True
        and receipt["signed_bootstrap_qualified"] is False and receipt["installed_journey_qualified"] is False,
        "Supabase observation differs from the exact protected rootless preview or its limited scope",
    )
    provider = receipt["provider"]
    require(
        set(provider) == {"provider_images", "provider_engine_id", "provider_owner", "retired_resources",
                          "tls_certificate_sha256", "provider_listener_retired"}
        and provider["provider_images"] == {"postgres": POSTGRES, "auth": AUTH, "gateway": KONG}
        and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", provider["provider_engine_id"])
        and provider["provider_engine_id"] != facts["engine_id"]
        and provider["provider_owner"] == f"marty-supabase-{guest_id}"
        and provider["provider_listener_retired"] is True
        and re.fullmatch(r"[a-f0-9]{64}", provider["tls_certificate_sha256"]),
        "Supabase observation lacks the pinned dedicated provider or listener retirement",
    )
    retired = provider["retired_resources"]
    require(
        isinstance(retired, list) and len(retired) == 4
        and all(isinstance(item, dict) and set(item) == {"kind", "id"}
                and re.fullmatch(r"[a-f0-9]{64}", item["id"]) for item in retired)
        and [item["kind"] for item in retired] == ["container", "container", "container", "network"]
        and len({item["id"] for item in retired}) == 4,
        "Supabase observation lacks retirement of each owned provider resource",
    )
    route = receipt["guest_route"]
    endpoint = re.fullmatch(r"https://10\.0\.2\.2:([1-9][0-9]{0,4})/auth/v1", route["issuer"])
    require(
        set(route) == {"issuer", "missing_ca_refused", "publishable_key_required", "ca_sha256",
                       "discovery_sha256", "jwks_sha256"}
        and endpoint is not None and int(endpoint[1]) <= 65_535
        and route["missing_ca_refused"] is True and route["publishable_key_required"] is True
        and all(re.fullmatch(r"[a-f0-9]{64}", route[key]) for key in ("ca_sha256", "discovery_sha256", "jwks_sha256")),
        "Supabase observation lacks the exact trusted HTTPS route or gateway refusals",
    )
    return receipt


def verify_supabase_route(artifacts: dict, *, producer_sha: str, run_id: str, rootless: dict) -> dict:
    artifact, data = verified_artifact(artifacts, f"auth-preview-supabase-route-{run_id}")
    members = read_artifact(data, expected={SUPABASE_ROUTE}, maximum=16_384)
    raw = members[SUPABASE_ROUTE]
    observation = verify_supabase_observation(raw, rootless)
    attest(raw, producer_sha, run_id, subject_name=SUPABASE_ROUTE)
    return {"artifact_id": artifact["id"], "artifact_digest": artifact["digest"],
            "observation_sha256": digest(raw), "observation": observation}


def verify_completed(run_id: str, source_sha: str, producer_sha: str, *, require_rootless: bool = False,
                     require_supabase_route: bool = False) -> dict:
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is not None, "Invalid preview run ID")
    require(
        all(re.fullmatch(r"[a-f0-9]{40}", value) for value in (source_sha, producer_sha)),
        "Invalid Auth preview source or producer SHA",
    )
    run_path = f"actions/runs/{run_id}"
    run = api(run_path)
    require(
        (
            run["id"], run["head_branch"], run["head_sha"], run["path"], run["event"],
            run["status"], run["conclusion"], run["run_attempt"],
        ) == (int(run_id), "main", producer_sha, WORKFLOW, "workflow_dispatch", "completed", "success", 1),
        "Auth preview is not the expected completed protected producer run",
    )
    require(
        all(run[key]["id"] == REPOSITORY_ID and run[key]["full_name"] == REPOSITORY
            for key in ("repository", "head_repository")),
        "Auth preview producer repository differs",
    )
    jobs = api(f"{run_path}/attempts/1/jobs?per_page=100")
    prepared = [job for job in jobs["jobs"] if job["name"] == "prepare"]
    require(
        len(prepared) == 1 and prepared[0]["conclusion"] == "success",
        "Auth preview preparation job did not complete",
    )
    steps = [row for row in prepared[0]["steps"] if row["name"] in REQUIRED_STEPS]
    require(
        len(steps) == len(REQUIRED_STEPS)
        and {row["name"] for row in steps if row["conclusion"] == "success"} == REQUIRED_STEPS,
        "Packaged Auth runtime or its retirement did not complete",
    )
    artifacts = api(f"{run_path}/artifacts?per_page=100")
    require(artifacts["total_count"] <= 100, "Auth preview artifact listing is incomplete")
    artifact, data = verified_artifact(artifacts, f"auth-preview-preparation-{run_id}")
    members = read_artifact(data)
    binding = json.loads(members[BINDING])
    verify_preparation_binding(binding, source_sha, run_id)
    attest(members[BINDING], producer_sha, run_id)
    startup = json.loads(members[STARTUP])
    counts = startup["issuer_request_counts"]
    require(
        startup["source_sha"] == source_sha
        and startup["packaged_startup_observed"] is True
        and startup["signed_bootstrap_qualified"] is False
        and startup["installed_journey_qualified"] is False
        and startup["runtime_uid"] == 10001
        and startup["required_health_components"] >= 10
        and counts["discovery"] > 0 and counts["jwks"] > 0 and counts["rejected"] == 0
        and json.loads(members[RETIREMENT]) == {"preview_openbao_retired": True},
        "Auth preview packaged runtime or its retirement did not meet qualification inputs",
    )
    result = {
        "schema": "elevenid.completed-auth-preview/v1",
        "source_sha": source_sha,
        "preview_producer_sha": producer_sha,
        "preview_run_id": int(run_id),
        "preview_run_attempt": 1,
        "preview_job_id": prepared[0]["id"],
        "artifact_id": artifact["id"],
        "artifact_digest": artifact["digest"],
        "preparation_sha256": digest(members[BINDING]),
        "packaged_startup_sha256": digest(members[STARTUP]),
        "openbao_retirement_sha256": digest(members[RETIREMENT]),
        "prepared_files": binding["files"],
    }
    if require_rootless or require_supabase_route:
        result["rootless_images"] = verify_rootless(
            artifacts, prepared[0]["steps"], source_sha=source_sha, producer_sha=producer_sha,
            run_id=run_id, binding=binding, binding_sha256=result["preparation_sha256"],
        )
    if require_supabase_route:
        result["supabase_route"] = verify_supabase_route(
            artifacts, producer_sha=producer_sha, run_id=run_id, rootless=result["rootless_images"]["observation"],
        )
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--producer-sha", required=True)
    parser.add_argument("--require-rootless", action="store_true")
    parser.add_argument("--require-supabase-route", action="store_true")
    options = parser.parse_args()
    try:
        result = verify_completed(options.run_id, options.source_sha, options.producer_sha,
                                  require_rootless=options.require_rootless,
                                  require_supabase_route=options.require_supabase_route)
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Could not verify completed Auth preview: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
