"""Permit consumption must use a held VM lease and fresh image observation."""

from copy import deepcopy
from pathlib import Path
import sys
import time

import pytest

if sys.platform != "linux":
    pytest.skip("controller VM tests require Linux", allow_module_level=True)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "ci"))
import consume_managed_auth_stage_permit as stage
from test_installer_candidate_vm_create import root_trial as root_trial
from test_installer_candidate_vm_runtime import runtime_parent as runtime_parent


VM = "11111111-1111-4111-8111-111111111111"
INSTALLATION = "22222222-2222-4222-8222-222222222222"
TARGET = {"guest_id": VM, "disk_id": "a" * 64, "engine_id": "engine-current", "installation_id": INSTALLATION}
SOCKET = {"profile": "rootless", "uid": 1001, "docker_host": "unix:///run/user/1001/docker.sock",
          "socket_device": 25, "socket_inode": 101}
IMAGE = "sha256:" + "c" * 64
RUNTIME = {
    "engine_id": TARGET["engine_id"], "runtime": SOCKET,
    "docker_data_filesystem": {"device": 32, "free_bytes": 21 * 1024**3},
    "images": {"localhost:5000/marty-auth-preview/services@" + IMAGE: IMAGE},
}
HOST = {
    "engine_id": TARGET["engine_id"], "runtime": SOCKET,
    "docker_data_filesystem": {"device": 32, "free_bytes": 21 * 1024**3},
    "resources": {"containers": [], "volumes": [], "images": [IMAGE]},
    "locked_images": dict(RUNTIME["images"]),
}
BINDING = {"target": TARGET, "runtime": SOCKET}


@pytest.mark.parametrize("changed", ["engine", "socket", "disk", "images", "reference_missing",
                                     "reference_reassigned", "running", "volume"])
def test_live_vm_rejects_stage_drift(changed):
    observed = deepcopy(HOST)
    if changed == "engine":
        observed["engine_id"] = "altered"
    if changed == "socket":
        observed["runtime"]["socket_inode"] += 1
    if changed == "disk":
        observed["docker_data_filesystem"]["device"] += 1
    if changed == "images":
        observed["resources"]["images"] = []
    if changed == "reference_missing":
        del observed["locked_images"]
    if changed == "reference_reassigned":
        different = "sha256:" + "e" * 64
        observed["resources"]["images"].append(different)
        observed["locked_images"][next(iter(RUNTIME["images"]))] = different
    if changed == "running":
        observed["resources"]["containers"] = ["d" * 64]
    if changed == "volume":
        observed["resources"]["volumes"] = ["extra"]
    with pytest.raises(ValueError):
        stage.bind_live_images(observed, RUNTIME, BINDING)


def test_live_vm_accepts_the_reviewed_image_inventory():
    stage.bind_live_images(HOST, RUNTIME, BINDING)


def test_consumption_persists_live_evidence_once_under_controller_lease(root_trial, monkeypatch):
    # The signature checks and VM I/O are isolated. The lease and nonce persistence are real.
    _, registry, _ = root_trial
    context = {**TARGET, "nonce": "f" * 64}
    reviewed = {"context": context, "context_sha256": "1" * 64, "qualification_inputs_sha256": "2" * 64}
    now = int(time.time())
    proof = {"context_sha256": reviewed["context_sha256"],
             "issued_at": now - 1, "expires_at": now + 45,
             "permit_sha256": "3" * 64, "producer_invocation": "modeled-signer"}
    monkeypatch.setattr(stage, "verify_permit", lambda **_: proof)
    monkeypatch.setattr(stage, "verify_request", lambda *_: reviewed)
    monkeypatch.setattr(stage, "private_bytes", lambda *_: b"reviewed")
    evidence = {key: str(number) * 64 for number, key in enumerate(sorted(stage.VM_EVIDENCE_FIELDS), 4)}

    def observed(lease, request):
        assert lease.parent is not None and lease.registry == registry
        assert request is reviewed
        return {"target": TARGET, **evidence}

    options = dict(registry=registry, observe_target=observed, request=Path("/unused"),
                   approved_sha256="5" * 64, grant_dir=Path("/unused"), gh=Path("/unused"),
                   cosign=Path("/unused"), signer_sha="6" * 40, signer_run=1, signer_attempt=1)
    payload = stage.consume(**options)
    assert (registry / (context["nonce"] + ".json")).read_bytes() == payload
    receipt = stage.release.decode(payload)
    assert receipt["target"] == TARGET
    assert receipt["installation_ready"] is False
    assert all(receipt[key] == value for key, value in evidence.items())
    with pytest.raises(FileExistsError):
        stage.consume(**options)


def test_stage_binds_rootless_process_evidence_without_requiring_an_empty_daemon(
    root_trial, runtime_parent, monkeypatch
):
    from test_installer_candidate_vm_target import _evidence
    from installer_candidate_vm_policy import ROOTLESS_STARTUP_PROFILE
    import installer_candidate_vm_live_observe as live
    import installer_candidate_vm_target as target

    records, raw, process = _evidence(root_trial, runtime_parent, monkeypatch)
    initial = stage.release.decode(raw)
    initial["schema"] = live.ROOTLESS_GUEST_SCHEMA
    initial["guest"].update(
        guest_uid=1001,
        resource_profile=ROOTLESS_STARTUP_PROFILE,
        runtime=SOCKET,
        rootless_resource_controls={"cgroup_version": "2", "cgroup_driver": "systemd", "memory_limit": True},
        docker_memory_bytes=8 * 1024**3,
        guest_memory_bytes=8 * 1024**3,
        docker_data_filesystem=RUNTIME["docker_data_filesystem"],
    )
    raw = stage.release.encode(initial)
    process.pop("guest")
    process.update(schema=live.ROOTLESS_PROCESS_CHECK_SCHEMA, phase="process-check",
                   initial_guest_readiness_sha256=stage.digest(raw))
    monkeypatch.setattr(target, "seed_profile", lambda _seed: ROOTLESS_STARTUP_PROFILE)
    options = dict(observation_id=process["observation_id"], installation_id=INSTALLATION, now=int(time.time()))
    result = target.bind_target(records, raw, process, staged=True, **options)
    assert result["stage_process_sha256"] == stage.digest(stage.release.encode(process))
    assert result["target"]["engine_id"] == initial["guest"]["docker_engine_id"]
    assert result["dispatch_authorized"] is False
    with pytest.raises(ValueError):
        target.bind_target(records, raw, process, **options)
    process["disk_inode"] += 1
    with pytest.raises(ValueError):
        target.bind_target(records, raw, process, staged=True, **options)
