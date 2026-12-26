"""Exercise preparation dispatch and evidence without building or provisioning."""

import builtins
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def probe(monkeypatch, tmp_path):
    monkeypatch.delenv("MARTY_RECOVERY_BUILD_JOBS", raising=False)
    monkeypatch.delenv("RUSTC_WRAPPER", raising=False)
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "recovery_preparation_probe",
        ROOT / "scripts/probe_integration_secret_coordinated_restore.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", tmp_path)
    binary = (
        tmp_path
        / "rust/target/debug"
        / ("marty-signing-keys.exe" if os.name == "nt" else "marty-signing-keys")
    )
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"not an executable; must never run")
    evidence = tmp_path / "timing.jsonl"
    monkeypatch.setenv("MARTY_RECOVERY_PREPARATION_TIMING_FILE", str(evidence))
    return module, evidence, binary



@pytest.mark.parametrize("holder_status", [0, 1])
def test_haip_container_fallback_uses_and_retires_local_ubuntu_toolchain(
    probe, monkeypatch, tmp_path, holder_status
):
    module, _, _ = probe
    input_path = tmp_path / "response.json"
    commands, cleanup, cargo = [], [], []
    monkeypatch.setattr(module.shutil, "which", lambda _: None)
    monkeypatch.delenv("MARTY_OPENBAO_PROBE_HOST_MNT", raising=False)

    def docker(*args, **kwargs):
        commands.append(args)
        return "{}"

    def execute(command, **kwargs):
        if command[0] == "docker":
            assert command[-6:] == [
                "go", "test", "./integration", "-run",
                "^TestHaipRustSigningRouteLiveOpenBao$", "-count=1",
            ]
            assert kwargs["env"]["MARTY_TEST_HAIP_FLOW_INPUT"] == "/out/response.json"
            assert kwargs["env"]["MARTY_TEST_SIGNING_KEYS_URL"] == (
                "http://host.docker.internal:1234"
            )
            commands.append(tuple(command[1:]))
            return subprocess.CompletedProcess(command, holder_status)
        cargo.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(module, "docker", docker)
    monkeypatch.setattr(module, "docker_process", lambda command, **_: cleanup.append(command))
    monkeypatch.setattr(module.subprocess, "run", execute)
    invocation = ("postgres", "postgresql://localhost/phase", "http://127.0.0.1:1234/internal", "fixture-key", input_path)
    if holder_status:
        with pytest.raises(RuntimeError, match="Disposable Go holder"):
            module.flow_haip_phase(*invocation)
        assert not input_path.exists() and not cargo
    else:
        module.flow_haip_phase(*invocation)
        assert input_path.read_text() == "{}\n"
        assert len(cargo) == 3

    build, = [command for command in commands if command[0] == "build"]
    image = build[build.index("--tag") + 1]
    assert build[1:5] == ("--platform", "linux/amd64", "--target", "go-toolchain")
    assert build[build.index("--file") + 1] == str(
        module.ROOT / "openbao/didcomm-authcrypt/Dockerfile"
    )
    volume, = [command[-1] for command in commands if command[:2] == ("volume", "create")]
    runs = [command for command in commands if command[0] == "run"]
    assert len(runs) == (1 if holder_status else 2)
    assert all(image in command for command in runs)
    assert cleanup == [
        ["docker", "volume", "rm", "-f", volume], ["docker", "image", "rm", image],
    ]


def expected_commands(jobs="1"):
    prefix = ["cargo", "+1.95.0"]
    return [
        prefix
        + [mode, "--locked", "-p", package]
        + selection
        + (["--no-run"] if mode == "test" else [])
        + ["-j", jobs]
        for mode, package, selection in [
            ("build", "marty-signing-keys", ["--bin", "marty-signing-keys"]),
            ("test", "marty-signing-keys", ["--test", "vc_api_holder_proof_live_kms"]),
            (
                "test",
                "marty-issuance-service",
                [
                    "--lib",
                    "--test", "integration_secret_restore_contract",
                    "--test", "didcomm_remote_kms_live",
                ],
            ),
            (
                "test",
                "marty-flow",
                [
                    "--test", "haip_live_signing",
                    "--test", "haip_remote_http",
                    "--test", "haip_expired_http",
                ],
            ),
        ]
    ]


@pytest.mark.parametrize("jobs", [None, "2"])
def test_prepare_only_batches_all_eight_targets_and_no_services(
    probe, monkeypatch, jobs
):
    module, evidence, binary = probe
    calls, progress = [], []
    if jobs is not None:
        monkeypatch.setenv("MARTY_RECOVERY_BUILD_JOBS", jobs)

    def forbidden(*args, **kwargs):
        pytest.fail("prepare-only must not provision or run the full qualification")

    def execute(command, **kwargs):
        assert kwargs == {"cwd": module.ROOT / "rust", "timeout": 1800, "check": False}
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    def printed(*args, **kwargs):
        progress.append((args[0], kwargs.get("flush")))
        builtins.print(*args, **kwargs)

    monkeypatch.setattr(module.subprocess, "run", execute)
    monkeypatch.setattr(module, "print", printed, raising=False)
    for name in ("run", "docker", "prepare_image", "with_disposable_tls_kms"):
        monkeypatch.setattr(module, name, forbidden)
    module.main(["--prepare-rust-only"])
    assert calls == expected_commands(jobs or "1")
    assert binary.read_bytes().startswith(b"not an executable")
    assert len(progress) == 8 and all(flushed for _, flushed in progress)
    rows = [json.loads(line) for line in evidence.read_text().splitlines()]
    assert [row["phase"] for row in rows] == list(module.RUST_PREPARATION_PHASES)
    assert all(row["status"] == "ok" and row["duration_ms"] >= 0 for row in rows)
    assert all(
        set(row) == {"schema_version", "phase", "status", "duration_ms"} for row in rows
    )


def test_preparation_rejects_unbounded_worker_count(probe, monkeypatch):
    module, _, _ = probe
    monkeypatch.setenv("MARTY_RECOVERY_BUILD_JOBS", "3")

    def forbidden(*args, **kwargs):
        pytest.fail("an invalid worker count must be rejected before compiling")

    monkeypatch.setattr(module.subprocess, "run", forbidden)
    with pytest.raises(ValueError, match="one or two Cargo workers"):
        module.build_rust()


def test_preparation_uses_configured_cargo_target_for_binary(probe, monkeypatch):
    module, _, _ = probe
    target = module.ROOT / "linux-target"
    binary = target / "debug" / (
        "marty-signing-keys.exe" if os.name == "nt" else "marty-signing-keys"
    )
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test binary")
    monkeypatch.setenv("CARGO_TARGET_DIR", str(target))
    monkeypatch.setattr(
        module.subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0),
    )
    assert module.build_rust() == binary


def test_docker_host_mount_translation_is_explicit(probe, monkeypatch):
    module, _, _ = probe
    source = Path("/mnt/c/worktree/docker/openbao-selfhost.hcl")
    monkeypatch.delenv("MARTY_OPENBAO_PROBE_HOST_MNT", raising=False)
    assert module.docker_host_path(source) == str(source)
    monkeypatch.setenv("MARTY_OPENBAO_PROBE_HOST_MNT", "/run/desktop/mnt/host")
    assert module.docker_host_path(source) == (
        "/run/desktop/mnt/host/c/worktree/docker/openbao-selfhost.hcl"
    )
    with pytest.raises(ValueError, match="Docker host path"):
        module.docker_host_path(Path("/tmp/private"))


@pytest.mark.parametrize("failed_group", [2, 3, 4])
@pytest.mark.parametrize(
    "fault, status", [("failed", "failed"), ("timeout", "timeout"), ("spawn", "error")]
)
def test_failed_preparation_flushes_final_record_and_stops(
    probe, monkeypatch, capsys, fault, status, failed_group
):
    module, evidence, _ = probe
    calls = []

    def execute(command, **kwargs):
        calls.append(command)
        if len(calls) == failed_group:
            if fault == "timeout":
                raise subprocess.TimeoutExpired(command, 1800, output="private-payload")
            if fault == "spawn":
                raise OSError("private-payload")
            return subprocess.CompletedProcess(command, 9)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(module.subprocess, "run", execute)
    with pytest.raises(RuntimeError) as error:
        module.build_rust()
    assert calls == expected_commands()[:failed_group]
    rows = [json.loads(line) for line in evidence.read_text().splitlines()]
    assert [row["phase"] for row in rows] == list(module.RUST_PREPARATION_PHASES[:failed_group])
    assert [row["status"] for row in rows] == ["ok"] * (failed_group - 1) + [status]
    assert (
        "private-payload"
        not in capsys.readouterr().out + str(error.value) + evidence.read_text()
    )


def test_default_cli_retains_full_qualification(probe, monkeypatch):
    module, _, _ = probe
    calls = []
    monkeypatch.setattr(module, "run", lambda: calls.append("full"))
    monkeypatch.setattr(
        module, "build_rust", lambda: pytest.fail("default must call the full owner")
    )
    module.main([])
    assert calls == ["full"]


def test_optional_evidence_failure_never_replaces_build_result(
    probe, monkeypatch, capsys
):
    module, evidence, binary = probe
    monkeypatch.setenv(
        "MARTY_RECOVERY_PREPARATION_TIMING_FILE", str(evidence / "missing-parent")
    )
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0),
    )
    assert module.build_rust() == binary
    assert "optional timing artifact unavailable" in capsys.readouterr().out


def test_unknown_labels_cannot_enter_public_timing(probe):
    module, _, _ = probe
    with pytest.raises(ValueError, match="Unknown recovery"):
        module.record_preparation_timing("private-payload", "ok", 0)
    with pytest.raises(ValueError, match="Unknown recovery"):
        module.record_preparation_timing(
            module.RUST_PREPARATION_PHASES[0], "private-payload", 0
        )


@pytest.mark.parametrize("wrapper", ["sccache", "/runner/marty-public-sccache"])
def test_optional_cache_evidence_uses_shared_sanitizer_and_fixed_labels(
    probe, monkeypatch, wrapper
):
    module, _, _ = probe
    cache_file = module.ROOT / "cache.jsonl"
    monkeypatch.setenv("MARTY_RECOVERY_PREPARATION_CACHE_FILE", str(cache_file))
    monkeypatch.setenv("RUSTC_WRAPPER", wrapper)
    calls = []

    def execute(command, **kwargs):
        calls.append((command, kwargs))
        if command[0] == wrapper:
            return subprocess.CompletedProcess(
                command, 0, stdout="Cache hits (Rust)  7\nprivate-path secret"
            )
        assert command[:4] == ["awk", "-v", "phase=recovery_probe", "-f"]
        assert command[4] == str(module.ROOT / "scripts/ci/public-sccache-stats.awk")
        assert kwargs["input"] == "Cache hits (Rust)  7\nprivate-path secret"
        return subprocess.CompletedProcess(
            command,
            0,
            stdout='MARTY_PUBLIC_SCCACHE_V1 {"phase":"recovery_probe","counters":{"cache_hits_rust":7}}\n',
        )

    monkeypatch.setattr(module.subprocess, "run", execute)
    module.record_preparation_cache("signing_keys_binary")
    assert [command[0] for command, _ in calls] == [wrapper, "awk"]
    assert all(kwargs["timeout"] == 10 and kwargs["check"] is False for _, kwargs in calls)
    assert json.loads(cache_file.read_text()) == {
        "schema_version": 1,
        "phase": "signing_keys_binary",
        "counters": {"cache_hits_rust": 7},
    }
    assert "private-path" not in cache_file.read_text()


def test_optional_cache_counter_allowlist_matches_shared_sanitizer(probe):
    module, _, _ = probe
    sanitizer = (ROOT / "scripts/ci/public-sccache-stats.awk").read_text()
    labels = set(re.findall(r'labels\[[^]]+\] = "([^"]+)"', sanitizer))
    assert labels == module.PUBLIC_CACHE_COUNTERS


def test_optional_cache_records_baseline_and_each_grouped_phase(probe, monkeypatch):
    module, _, binary = probe
    cache_file = module.ROOT / "cache.jsonl"
    monkeypatch.setenv("MARTY_RECOVERY_PREPARATION_CACHE_FILE", str(cache_file))
    cargo_calls = []

    def execute(command, **kwargs):
        if command[0] == "cargo":
            cargo_calls.append(command)
            return subprocess.CompletedProcess(command, 0)
        if command[0] == "sccache":
            return subprocess.CompletedProcess(command, 0, stdout="Cache hits (Rust)  1\n")
        assert command[0] == "awk"
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=(
                'MARTY_PUBLIC_SCCACHE_V1 {"phase":"recovery_probe",'
                f'"counters":{{"cache_hits_rust":{len(cargo_calls)}}}}}\n'
            ),
        )

    monkeypatch.setattr(module.subprocess, "run", execute)
    assert module.build_rust() == binary
    assert cargo_calls == expected_commands()
    rows = [json.loads(line) for line in cache_file.read_text().splitlines()]
    assert [row["phase"] for row in rows] == list(module.CACHE_SNAPSHOT_PHASES)
    assert [row["counters"]["cache_hits_rust"] for row in rows] == list(range(5))


@pytest.mark.parametrize(
    "sanitized",
    [
        "",
        'MARTY_PUBLIC_SCCACHE_V1 []',
        'MARTY_PUBLIC_SCCACHE_V1 {"phase":"wrong","counters":{"cache_hits_rust":7}}',
        'MARTY_PUBLIC_SCCACHE_V1 {"phase":"recovery_probe","counters":{"secret":"payload"}}',
        'MARTY_PUBLIC_SCCACHE_V1 {"phase":"recovery_probe","counters":{"cache_hits_rust":"7"}}',
    ],
)
def test_optional_cache_evidence_rejects_missing_or_unsafe_counters(
    probe, monkeypatch, sanitized
):
    module, _, _ = probe
    cache_file = module.ROOT / "cache.jsonl"
    monkeypatch.setenv("MARTY_RECOVERY_PREPARATION_CACHE_FILE", str(cache_file))

    def execute(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            0,
            stdout="raw private-path" if command[0] == "sccache" else sanitized,
        )

    monkeypatch.setattr(module.subprocess, "run", execute)
    module.record_preparation_cache("issuance_recovery_targets")
    assert not cache_file.exists()


def test_optional_cache_failure_cannot_replace_build_result(probe, monkeypatch, capsys):
    module, _, binary = probe
    cache_file = module.ROOT / "cache.jsonl"
    monkeypatch.setenv("MARTY_RECOVERY_PREPARATION_CACHE_FILE", str(cache_file))
    cargo_calls = []
    stats_calls = 0

    def execute(command, **kwargs):
        nonlocal stats_calls
        if command[0] == "sccache":
            stats_calls += 1
            raise subprocess.TimeoutExpired(command, 10, output="private-payload")
        cargo_calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(module.subprocess, "run", execute)
    assert module.build_rust() == binary
    assert cargo_calls == expected_commands()
    assert stats_calls == 1
    assert not cache_file.exists()
    assert "private-payload" not in capsys.readouterr().out
    with pytest.raises(ValueError, match="Unknown recovery"):
        module.record_preparation_cache("private-payload")


def test_optional_cache_stops_after_first_phase_failure(probe, monkeypatch):
    module, _, binary = probe
    cache_file = module.ROOT / "cache.jsonl"
    monkeypatch.setenv("MARTY_RECOVERY_PREPARATION_CACHE_FILE", str(cache_file))
    cargo_calls = []
    stats_calls = 0

    def execute(command, **kwargs):
        nonlocal stats_calls
        if command[0] == "cargo":
            cargo_calls.append(command)
            return subprocess.CompletedProcess(command, 0)
        if command[0] == "sccache":
            stats_calls += 1
            if stats_calls == 3:
                raise subprocess.TimeoutExpired(command, 10)
            return subprocess.CompletedProcess(command, 0, stdout="Cache hits (Rust)  1\n")
        return subprocess.CompletedProcess(
            command,
            0,
            stdout='MARTY_PUBLIC_SCCACHE_V1 {"phase":"recovery_probe","counters":{"cache_hits_rust":1}}\n',
        )

    monkeypatch.setattr(module.subprocess, "run", execute)
    assert module.build_rust() == binary
    assert cargo_calls == expected_commands()
    assert stats_calls == 3
    rows = [json.loads(line) for line in cache_file.read_text().splitlines()]
    assert [row["phase"] for row in rows] == [
        "preparation_baseline",
        "signing_keys_binary",
    ]


def test_workflow_retains_tiny_failure_evidence_without_weakening_recovery():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    job = jobs["test-openbao-didcomm-plugin"]
    steps = {step.get("name"): step for step in job["steps"]}
    assert job["permissions"] == {
        "actions": "read", "attestations": "read", "contents": "read"
    }
    names = list(steps)
    restore = "Restore the attested public compiler seed for OpenBao recovery"
    helper = "Prepare Rust KMS operator before scoped provisioning probes"
    scoped = "Prove disposable self-host Keycloak secret closure and token scopes"
    packaged = "Qualify packaged plugin storage and self-host Raft behavior"
    worker = "Install the pinned public credential worker for live Issuance signing"
    # Restore the attested cache before the shared-target helper can compile.
    # All live plugin and token-scope qualifications must still precede recovery.
    assert names.index(restore) < names.index(helper) < names.index(scoped)
    assert names.index(scoped) < names.index(packaged) < names.index(worker)
    assert steps[helper]["run"] == (
        "bash scripts/ci/prepare-native-model-operator.sh --reuse-workspace-target"
    )
    assert steps[helper]["env"] == {
        "CARGO_INCREMENTAL": 0,
        "CARGO_PROFILE_DEV_DEBUG": 0,
        "CARGO_PROFILE_TEST_DEBUG": 0,
    }
    for name in (helper, scoped, packaged):
        assert not steps[name].get("continue-on-error")
    installer = "scripts/ci/install-oid4vcgo-issuer.sh"
    assert steps[worker]["run"] == f"bash {installer}"
    script = (ROOT / installer).read_text()
    assert "integrations/oid4vcgo" in script
    assert script.index("go mod verify") < script.index("go build -mod=readonly")
    assert "/usr/local/bin/marty-oid4vcgo-issuer" in script
    contracts = jobs["test-rust-services"]["steps"]
    handoff = next(
        i for i, step in enumerate(contracts)
        if step.get("name") == "Exercise managed Policy evidence through Flow PostgreSQL commit"
    )
    install_index = next(
        i for i, step in enumerate(contracts)
        if step.get("name") == "Install the pinned public credential worker for Policy and Flow proof verification"
    )
    install = contracts[install_index]
    compile_index = next(
        i for i, step in enumerate(contracts)
        if step.get("name") == "Compile reusable Rust test executables"
    )
    assert install_index < compile_index < handoff
    assert install["run"] == steps[worker]["run"]
    assert install["if"] == "matrix.lane != 'renewal-unit'"
    assert contracts[handoff]["if"] == "matrix.lane == 'contracts'"
    assert not install.get("continue-on-error")
    assert not steps[worker].get("continue-on-error")
    assert names[names.index(worker) + 1] == (
        "Qualify Rust integration-secret recovery with coordinated PostgreSQL and Raft restore"
    )
    assert "vars.PRIVATE_FORKS_ENABLED == 'true'" in steps[restore]["if"]
    assert "scripts/ci/public_rust_cache.py restore" in steps[restore]["run"]
    recovery = steps[
        "Qualify Rust integration-secret recovery with coordinated PostgreSQL and Raft restore"
    ]
    assert (
        recovery["run"]
        == "python3 scripts/probe_integration_secret_coordinated_restore.py"
    )
    assert (
        not recovery.get("continue-on-error")
        and "--prepare-rust-only" not in recovery["run"]
    )
    assert (
        recovery["env"]["CARGO_PROFILE_DEV_DEBUG"]
        == recovery["env"]["CARGO_PROFILE_TEST_DEBUG"]
        == 0
    )
    assert recovery["env"]["CARGO_INCREMENTAL"] == 0
    assert recovery["env"]["MARTY_RECOVERY_BUILD_JOBS"] == "2"
    assert recovery["env"]["MARTY_RECOVERY_PREPARATION_CACHE_FILE"] == (
        "${{ runner.temp }}/rust-recovery-preparation-cache.jsonl"
    )
    assert job["env"]["SCCACHE_GHA_RW_MODE"] == "READ_ONLY"
    cache = steps["Record optional recovery compiler cache outcomes"]
    assert (
        cache["if"] == "vars.PRIVATE_FORKS_ENABLED != 'true' && (always())"
        and "timeout 10s sccache --show-stats 2>/dev/null" in cache["run"]
    )
    assert (
        "awk -v phase=recovery_probe -f scripts/ci/public-sccache-stats.awk"
        in cache["run"]
    )
    retained = steps["Retain recovery preparation evidence"]
    assert retained["if"] == "always()"
    assert retained["continue-on-error"] is True
    assert (
        retained["uses"]
        == "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
    )
    assert retained["with"]["retention-days"] == 7
    assert retained["with"]["path"].splitlines() == [
        "${{ runner.temp }}/rust-recovery-preparation.jsonl",
        "${{ runner.temp }}/rust-recovery-preparation-cache.jsonl",
        "${{ runner.temp }}/rust-recovery-cache-counters.jsonl",
    ]


def test_host_rust_ci_and_warmer_share_fast_debug_settings():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    warmer = yaml.safe_load(
        (ROOT / ".github/workflows/warm-ci-caches.yml").read_text()
    )["jobs"]["rust"]
    lint = next(
        job for job in jobs.values() if job.get("name") == "Rust Lint and Packaging"
    )
    for job in (jobs["test-rust-services"], lint, warmer):
        assert job["env"]["CARGO_PROFILE_DEV_DEBUG"] == 0
        assert job["env"]["CARGO_PROFILE_TEST_DEBUG"] == 0
        assert job["env"]["CARGO_INCREMENTAL"] == 0
    assert warmer["timeout-minutes"] == 30
    assert warmer["env"]["SCCACHE_GHA_RW_MODE"] == "READ_WRITE"
    assert (
        jobs["test-rust-services"]["env"]["SCCACHE_GHA_RW_MODE"]
        == lint["env"]["SCCACHE_GHA_RW_MODE"]
        == "READ_ONLY"
    )


def test_main_warmer_reuses_exact_recovery_build_only_owner():
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/warm-ci-caches.yml").read_text()
    )
    warmer = workflow["jobs"]["rust"]
    assert warmer["if"] == (
        "vars.PRIVATE_FORKS_ENABLED != 'true' && (github.ref == 'refs/heads/main')"
    )
    assert warmer["env"]["SCCACHE_GHA_RW_MODE"] == "READ_WRITE"
    assert (
        "scripts/probe_integration_secret_coordinated_restore.py"
        in workflow[True]["push"]["paths"]
    )
    steps = warmer["steps"]
    names = [step.get("name") for step in steps]
    build = names.index("Compile Rust service tests")
    exact = names.index("Warm exact Rust recovery graphs")
    clippy = names.index("Warm clippy cache")
    assert build < exact < clippy
    assert steps[exact]["run"] == (
        "python3 scripts/probe_integration_secret_coordinated_restore.py "
        "--prepare-rust-only"
    )
    assert not steps[exact].get("continue-on-error", False)
    assert any(
        step.get("uses")
        == "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
        and step.get("with", {}).get("python-version") == "3.12"
        for step in steps[:exact]
    )


def test_live_issuance_dispatches_only_retained_credential_builder_owner(probe, monkeypatch):
    module, _, _ = probe
    calls = []
    monkeypatch.setattr(module.subprocess, "run", lambda command, **kwargs:
        calls.append((command, kwargs)) or subprocess.CompletedProcess(command, 0))
    ca = module.ROOT / "synthetic-public-ca.pem"
    module.live_issuance_signing_phase("https://kms.example.invalid", "synthetic-token", ca)
    assert [command for command, _ in calls] == [
        ["cargo", "+1.95.0", "test", "--locked", "-p", "marty-issuance-service",
         "--lib", "-j", "1", "credential_builder::tests", "--", "--ignored", "--skip",
         "credential_builder::tests::oid4vcgo_worker_preserves_native_builder_and_signing_authority"],
        ["cargo", "+1.95.0", "test", "--locked", "-p", "marty-signing-keys",
         "--test", "vc_api_holder_proof_live_kms", "-j", "1", "--", "--ignored"],
    ]
    for _, options in calls:
        assert options["cwd"] == module.ROOT / "rust"
        assert options["timeout"] == 300 and options["check"] is False
        assert options["env"]["MARTY_KMS_DISPOSABLE_PROBE"] == "1"
        assert options["env"]["MARTY_TEST_OPENBAO_URL"] == "https://kms.example.invalid"
        assert options["env"]["BAO_CACERT"] == str(ca)
