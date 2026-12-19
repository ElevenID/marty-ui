"""Consume one verified Managed Auth stage claim under the live VM controller lease."""

from __future__ import annotations

import argparse
import functools
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

from managed_auth_stage_request import canonical
from verify_managed_auth_stage_permit import MAX_RECORD_BYTES, SCOPE, private_bytes, verify_permit, verify_request
from verify_completed_auth_preview import digest, require

# The verifier has selected the adjacent, protected controller modules.
from installer_candidate_controller import ControllerLease
from installer_candidate_vm_create import _read_record
from installer_candidate_vm_guest_readiness import ROOTLESS_FACT_FIELDS
from installer_candidate_vm_host_preflight import _raw_at
from installer_candidate_vm_host_probe import probe
from installer_candidate_vm_live_observe import RECORDS, observe
from installer_candidate_vm_target import bind_target
import installer_release as release


SCHEMA = "elevenid.managed-auth-stage-consumption/v1"
TARGET_FIELDS = {"guest_id", "disk_id", "engine_id", "installation_id"}
VM_EVIDENCE_FIELDS = {"host_observation_sha256", "first_process_check_sha256", "final_process_check_sha256"}


def bind_live_images(observed: dict, reviewed_runtime: dict, binding: dict) -> None:
    """Compare the live image inventory of the same staged rootless daemon."""
    resources = observed["resources"]
    require(
        observed["engine_id"] == binding["target"]["engine_id"] == reviewed_runtime["engine_id"]
        and observed["runtime"] == reviewed_runtime["runtime"]
        and observed["runtime"] == binding["runtime"]
        and observed["docker_data_filesystem"]["device"] == reviewed_runtime["docker_data_filesystem"]["device"]
        and resources["containers"] == [] and resources["volumes"] == [],
        "Live staged VM engine, socket, disk or workload boundary differs",
    )
    current_images = resources["images"]
    reviewed_images = reviewed_runtime["images"]
    require(isinstance(current_images, list)
            and all(isinstance(value, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", value)
                    for value in current_images)
            and isinstance(reviewed_images, dict) and bool(reviewed_images)
            and observed.get("locked_images") == reviewed_images
            and set(reviewed_images.values()) <= set(current_images),
            "Live staged VM image references or image IDs differ from the reviewed closure")


def observe_vm_stage(lease: ControllerLease, reviewed: dict, *, runtime_parent: Path,
                     vm_id: str, installation_id: str, qualification_inputs: Path,
                     harness_source_sha: str) -> dict:
    require(os.geteuid() == 0 and lease.owner_pid == os.getpid() and lease.parent is not None,
            "Live Managed Auth stage observation requires the held root controller lease")
    require(installation_id == reviewed["context"]["installation_id"]
            and vm_id == reviewed["context"]["guest_id"]
            and all(isinstance(value, str) and re.fullmatch(r"[a-f0-9-]{36}", value)
                    and str(uuid.UUID(value)) == value and uuid.UUID(value).version == 4
                    for value in (vm_id, installation_id)),
            "Selected VM or proposed installation differs from the independently approved request")
    inputs = release.decode(private_bytes(qualification_inputs, MAX_RECORD_BYTES))
    require(digest(canonical(inputs)) == reviewed["qualification_inputs_sha256"],
            "Selected qualification inputs differ from the independently reviewed record")
    reviewed_runtime = inputs["observed_staged_runtime"]
    initial, _ = _read_record(lease.parent, vm_id + ".guest-readiness.json")
    chain = {name.replace("-", "_"): _read_record(lease.parent, vm_id + "." + name + ".json")[0]
             for name in RECORDS}

    def live() -> dict:
        observation_id = str(uuid.uuid4())
        current = observe(lease.registry, runtime_parent, vm_id=vm_id, process_check_id=observation_id, lease=lease)
        return bind_target(chain, initial, current, observation_id=observation_id,
                           installation_id=installation_id, now=int(time.time()), staged=True)

    first = live()
    context = reviewed["context"]
    require(first["target"] == {key: context[key] for key in TARGET_FIELDS},
            "Live VM process, disk, engine or assigned installation differs before inspection")
    raw = probe(first, harness_source_sha, image_references=tuple(reviewed_runtime["images"]))
    observed = release.decode(raw)
    bind_live_images(observed, reviewed_runtime, first)
    final = live()
    require(all(final[key] == first[key] for key in
                {"target", "ssh", "provisioning_sha256", "initial_guest_readiness_sha256"}
                | (ROOTLESS_FACT_FIELDS - {"docker_data_filesystem"}))
            and final["docker_data_filesystem"]["device"] == first["docker_data_filesystem"]["device"],
            "Live Managed Auth stage changed while inspecting the image closure")
    name = f"{vm_id}.{uuid.uuid4()}.host-observation.json"
    _raw_at(lease.parent, name, raw)
    return {
        "target": final["target"],
        "host_observation_sha256": digest(raw),
        "first_process_check_sha256": first["stage_process_sha256"],
        "final_process_check_sha256": final["stage_process_sha256"],
    }


def consume(*, registry: Path, observe_target, request: Path, approved_sha256: str,
            grant_dir: Path, gh: Path, cosign: Path, signer_sha: str, signer_run: int,
            signer_attempt: int) -> bytes:
    """Verify the permit and persist the exact observed target outside the guest."""
    with ControllerLease(registry) as lease:
        verified = verify_permit(
            request=request, approved_sha256=approved_sha256, grant_dir=grant_dir,
            gh=gh, cosign=cosign, signer_sha=signer_sha, signer_run=signer_run,
            signer_attempt=signer_attempt,
        )
        reviewed = verify_request(private_bytes(request, MAX_RECORD_BYTES), approved_sha256)
        require(verified["context_sha256"] == reviewed["context_sha256"],
                "Verified stage permit does not match the controller's approved context")
        context = reviewed["context"]
        observed = observe_target(lease, reviewed)
        target = observed["target"]
        evidence = {key: observed[key] for key in VM_EVIDENCE_FIELDS}
        require(
            isinstance(target, dict) and set(target) == TARGET_FIELDS
            and all(target[field] == context[field] for field in TARGET_FIELDS)
            and all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
                    for value in evidence.values()),
            "Observed target or live evidence differs from the approved disposable stage",
        )
        now = int(time.time())
        require(verified["issued_at"] <= now < verified["expires_at"],
                "Stage permit is outside its validity interval at durable consumption")
        return lease._persist(context["nonce"], {
            "schema": SCHEMA,
            "scope": SCOPE,
            "nonce": context["nonce"],
            "target": target,
            "context_sha256": reviewed["context_sha256"],
            "qualification_inputs_sha256": reviewed["qualification_inputs_sha256"],
            "approved_request_sha256": approved_sha256,
            "stage_permit_sha256": verified["permit_sha256"],
            "permit_producer_invocation": verified["producer_invocation"],
            "consumed_at": now,
            "expires_at": verified["expires_at"],
            "installation_ready": False,
            **evidence,
        })


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("registry", "runtime-parent", "qualification-inputs", "request", "grant-dir", "gh", "cosign"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("vm-id", "installation-id", "approved-sha256", "signer-sha"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--signer-run", type=int, required=True)
    parser.add_argument("--signer-attempt", type=int, required=True)
    arguments = vars(parser.parse_args())
    observation = functools.partial(
        observe_vm_stage, runtime_parent=arguments.pop("runtime_parent"),
        vm_id=arguments.pop("vm_id"), installation_id=arguments.pop("installation_id"),
        qualification_inputs=arguments.pop("qualification_inputs"),
        harness_source_sha=arguments["signer_sha"],
    )
    try:
        result = consume(observe_target=observation, **arguments)
    except (AttributeError, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Managed Auth stage consumption refused: {error}\n")
    sys.stdout.buffer.write(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
