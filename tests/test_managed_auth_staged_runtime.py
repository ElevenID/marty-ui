"""Owner staging must observe the prepared image closure on its rootless engine."""

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "ci"))
import check_managed_auth_staged_runtime as stage
import collect_managed_auth_qualification_inputs as collector
from check_managed_auth_staged_files import OPERATOR
from verify_completed_auth_preview import BOUND_FILES


ENGINE = str(uuid.uuid4())
SOCKET = "unix:///run/user/1001/docker.sock"
POSTGRES = "docker.io/library/postgres@sha256:" + "a" * 64
PLUGIN = "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:" + "b" * 64
IDS = {POSTGRES: "sha256:" + "e" * 64, PLUGIN: "sha256:" + "f" * 64}


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    raw = json.dumps({
        "schema": "marty.selfhost-image-lock/v1",
        "services": {"postgres": POSTGRES, "db-migrate": POSTGRES},
        "openbao_didcomm_image": PLUGIN,
    }).encode()
    lock = tmp_path / stage.LOCK
    lock.write_bytes(raw)
    recorded = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
    before = {
        "engine_id": ENGINE,
        "runtime": {"profile": "rootless", "docker_host": SOCKET, "socket_inode": 10},
        "rootless_resource_controls": {"cgroup_version": "2", "cgroup_driver": "systemd", "memory_limit": True},
        "docker_data_filesystem": {"device": 2, "free_bytes": 24 * 1024**3},
        "guest_memory_bytes": 8 * 1024**3,
        "docker_memory_bytes": 8 * 1024**3,
        "resources": {"images": list(IDS.values())},
    }
    after = copy.deepcopy(before)
    samples = iter((before, after))

    def observe(docker, config, *, ambient):
        assert docker == Path("/usr/bin/docker")
        assert not ambient and config.is_dir() and not list(config.iterdir())
        return next(samples)

    inspected = {
        ref: {"os": "linux", "arch": "amd64", "id": image_id,
              "digests": [ref.removeprefix("docker.io/library/")]}
        for ref, image_id in IDS.items()
    }

    def command(argv, *, env):
        home = env["HOME"]
        assert argv[:-1] == ["/usr/bin/docker", "--host", SOCKET, "--config", home,
                             "image", "inspect", "--format", stage.IMAGE_FORMAT]
        assert set(env) == {"HOME", "LANG", "LC_ALL", "PATH"}
        ref = argv[-1]
        if ref not in inspected:
            raise subprocess.CalledProcessError(1, argv)
        return json.dumps(inspected[ref]).encode()

    monkeypatch.setattr(stage, "observe", observe)
    monkeypatch.setattr(stage, "command", command)
    return recorded, before, after, inspected


def test_observes_locked_local_linux_images(tmp_path, runtime):
    recorded, _, _, _ = runtime
    observed = stage.observe_staged_runtime(tmp_path, recorded, ENGINE)
    assert observed["images"] == IDS
    assert observed["engine_id"] == ENGINE
    assert observed["image_lock_sha256"] == recorded["sha256"]


@pytest.mark.parametrize("change", ["lock", "wrong-engine", "socket", "device", "space", "memory", "inventory",
                                     "missing", "architecture", "digest"])
def test_refuses_unavailable_or_changed_runtime(tmp_path, runtime, change):
    recorded, before, after, inspected = runtime
    if change == "lock":
        (tmp_path / stage.LOCK).write_bytes(b"{}")
    if change == "wrong-engine":
        before["engine_id"] = str(uuid.uuid4())
    if change == "socket":
        after["runtime"]["socket_inode"] += 1
    if change == "device":
        after["docker_data_filesystem"]["device"] += 1
    if change == "space":
        after["docker_data_filesystem"]["free_bytes"] = 19 * 1024**3
    if change == "memory":
        before["docker_memory_bytes"] = 6 * 1024**3
    if change == "inventory":
        after["resources"]["images"].remove(IDS[PLUGIN])
    if change == "missing":
        inspected.pop(PLUGIN)
    if change == "architecture":
        inspected[PLUGIN]["arch"] = "arm64"
    if change == "digest":
        inspected[PLUGIN]["digests"] = [POSTGRES]
    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        stage.observe_staged_runtime(tmp_path, recorded, ENGINE)


@pytest.fixture
def stage_claim():
    source = "a" * 40
    package = {name: "b" * 64 for name in BOUND_FILES}
    operator = {"sha256": "c" * 64, "size": 512}
    checked = {
        "source_sha": source,
        "source_ref": collector.SOURCE_REF,
        "platform": "linux/amd64",
        "completed_packaged_preview": {
            "prepared_files": package,
            "preview_run_id": 12,
            "preview_producer_sha": "d" * 40,
            "rootless_images": {"observation": {"rootless_observation": {
                "image_lock_sha256": package[collector.LOCK], "images": IDS,
            }}},
        },
        "candidate_operator_receipt": {"build": operator, "run_id": 13, "producer_sha": "e" * 40},
    }
    staged_files = {name: {"sha256": value, "size": 100} for name, value in package.items()}
    staged_files[OPERATOR] = operator
    runtime = {"engine_id": ENGINE, "platform": "linux/amd64", "runtime": {"profile": "rootless"},
               "images": dict(IDS), "image_lock_sha256": package[collector.LOCK]}
    context = {
        "schema": "elevenid.managed-auth-stage-context/v1",
        "source_sha": source,
        "phase": "staged",
        "runtime": "rootless",
        "guest_id": str(uuid.uuid4()),
        "disk_id": "4" * 64,
        "engine_id": ENGINE,
        "installation_id": str(uuid.uuid4()),
        "nonce": "f" * 64,
        "provider_selection_sha256": "1" * 64,
        "trusted_roots_sha256": "2" * 64,
    }
    evidence = {**checked, "observed_private_staging": staged_files, "observed_staged_runtime": runtime}
    return checked, evidence, context


@pytest.mark.skipif(os.name != "posix", reason="Linux stage permit verifier")
def test_request_and_verifier_agree_on_canonical_stage_identities(stage_claim):
    from verify_managed_auth_stage_permit import verify_request

    _, evidence, context = stage_claim
    request = collector.stage_request(evidence, context)
    raw = collector.canonical(request)
    assert verify_request(raw, hashlib.sha256(raw).hexdigest()) == request


@pytest.fixture(params=[
    ("guest_id", "guest-one"),
    ("guest_id", "145b75f2-49b8-166d-be95-43316d19ea51"),
    ("disk_id", "pinned-disk"),
    ("disk_id", "A" * 64),
    ("disk_id", None),
])
def invalid_stage_context(stage_claim, request):
    _, _, context = stage_claim
    field, value = request.param
    return {**context, field: value}


def test_stage_request_refuses_noncanonical_identities(stage_claim, invalid_stage_context):
    _, evidence, _ = stage_claim
    with pytest.raises(ValueError, match="canonical UUIDv4"):
        collector.stage_request(evidence, invalid_stage_context)


@pytest.mark.skipif(os.name != "posix", reason="Linux stage permit verifier")
def test_stage_verifier_refuses_noncanonical_identities(stage_claim, invalid_stage_context):
    from verify_managed_auth_stage_permit import verify_request

    _, evidence, context = stage_claim
    request = collector.stage_request(evidence, context)
    request["context"] = invalid_stage_context
    request["context_sha256"] = hashlib.sha256(collector.canonical(invalid_stage_context)).hexdigest()
    raw = collector.canonical(request)
    with pytest.raises(ValueError, match="canonical UUIDv4"):
        verify_request(raw, hashlib.sha256(raw).hexdigest())


@pytest.mark.skipif(os.name != "posix", reason="Linux private output custody")
def test_collector_retains_exact_stage_evidence_once(tmp_path, monkeypatch, capsys, stage_claim):
    checked, evidence, context = stage_claim
    output_directory = tmp_path / "private"
    output_directory.mkdir(mode=0o700)
    output = output_directory / "qualification-inputs.json"
    monkeypatch.setattr(collector, "collect", lambda **_: copy.deepcopy(checked))
    monkeypatch.setattr(collector, "verify_draft", lambda _: None)
    monkeypatch.setattr(collector, "context_from_file", lambda _: context)
    monkeypatch.setattr(collector, "verify_staged_files", lambda *_: evidence["observed_private_staging"])
    monkeypatch.setattr(collector, "observe_staged_runtime", lambda *_: evidence["observed_staged_runtime"])
    monkeypatch.setattr(sys, "argv", [
        "collector", "--source-sha", checked["source_sha"], "--preview-run-id", "12",
        "--preview-producer-sha", "d" * 40, "--operator-run-id", "13",
        "--operator-producer-sha", "e" * 40, "--assets-dir", str(tmp_path),
        "--stage-context", str(tmp_path / "stage.json"), "--stage-evidence-out", str(output),
    ])

    collector.main()
    request = json.loads(capsys.readouterr().out)
    retained = output.read_bytes()
    assert retained == collector.canonical(evidence)
    assert request["qualification_inputs_sha256"] == hashlib.sha256(retained).hexdigest()
    assert output.stat().st_mode & 0o777 == 0o600

    with pytest.raises(SystemExit):
        collector.main()
    assert not capsys.readouterr().out
    assert output.read_bytes() == retained


@pytest.mark.skipif(os.name != "posix", reason="Linux stage signer")
def test_signer_refuses_substituted_image_id_even_when_request_hash_matches(monkeypatch, stage_claim):
    import build_managed_auth_stage_permit as signer

    checked, evidence, context = stage_claim
    monkeypatch.setattr(signer, "collect", lambda *_args, **_kwargs: checked)
    monkeypatch.setattr(signer, "verify_producer_ancestor", lambda *_: None)
    signer.admit_evidence(collector.stage_request(evidence, context), evidence, "3" * 40)
    evidence["observed_staged_runtime"]["images"][POSTGRES] = "sha256:" + "4" * 64
    with pytest.raises(ValueError, match="authenticated full prepared image closure"):
        signer.admit_evidence(collector.stage_request(evidence, context), evidence, "3" * 40)
