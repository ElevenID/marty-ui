from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest
import yaml

from scripts import build_organization_contract_probe as build


ROOT = Path(__file__).resolve().parents[1]


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def contract() -> dict[str, object]:
    return json.loads(text("contracts/organization-rust-cutover.json"))


def test_shared_service_image_builds_and_runs_native_organization() -> None:
    behavior = contract()
    binary = str(behavior["required_binary"])
    target = str(behavior["required_ci_target"])
    dockerfile = text("services/Dockerfile")
    entrypoint = text("services/entrypoint.sh")
    dedicated = text("rust/services/Dockerfile.ci")
    workflow = text(".github/workflows/ci.yml")
    assert (
        f"-p marty-organization --bin {binary}"
        in text("scripts/build-rust-service-binaries.sh")
    )
    assert f"/build/rust/target/release/{binary} /usr/local/bin/{binary}" in dockerfile
    assert 'if [ "$MODULE_NAME" = "organization" ]; then' in entrypoint
    assert f"exec /usr/local/bin/{binary}" in entrypoint
    assert f"FROM runtime AS {target}" in dedicated
    assert f"target: {target}" in workflow
    assert "tags: marty-organization:ci" in workflow
    assert "Smoke-test organization image with PostgreSQL and Redis" in workflow


def test_packaged_auth_probe_is_separate_from_the_production_image() -> None:
    recipe = text("rust/services/Dockerfile.ci")
    assert "grpc_kms_tls" not in recipe
    assert "organization_contract" not in recipe
    assert "cargo test" not in recipe
    ignore = text("rust/services/Dockerfile.ci.dockerignore").splitlines()
    assert "rust/services/*/tests" in ignore
    assert not any(line.startswith("!rust/services/organization/tests") for line in ignore)
    runtime = recipe.split(" AS runtime\n", 1)[1].split("\nFROM ", 1)[0]
    assert "USER 10001:10001" in runtime
    organization = recipe.split("FROM runtime AS organization\n", 1)[1].split("\nFROM ", 1)[0]
    assert "USER " not in organization
    assert "organization_contract" not in organization
    assert (
        'ENTRYPOINT ["/bin/sh", "-c", ". /usr/local/bin/load-secrets-env.sh && exec /usr/local/bin/marty-organization"]'
    ) in organization


def test_packaged_auth_qualification_is_required_after_existing_image_smoke() -> None:
    workflow = yaml.safe_load(text(".github/workflows/ci.yml"))
    steps = workflow["jobs"]["test-rust-service-images"]["steps"]
    named = {step.get("name"): step for step in steps}
    build = named["Build Organization private-listener contract probe"]
    assert steps.index(build) == steps.index(named["Build organization image"]) + 1
    assert build["run"] == (
        "python3 scripts/build_organization_contract_probe.py "
        "--base-image marty-organization:ci --image marty-organization-contract-probe:ci"
    )
    assert "uses" not in build and "with" not in build and not build.get("env")
    assert "PRIVATE_FORKS_READ_TOKEN" not in str(build)
    fetch = named["Fetch locked private fork dependencies for Compose catalog checks"]
    assert steps.index(fetch) < steps.index(build)
    assert fetch["if"] == "vars.PRIVATE_FORKS_ENABLED == 'true'"
    assert 'private-forks.py" fetch --manifest-path "rust/Cargo.toml"' in fetch["run"]
    smoke = named["Qualify packaged Organization private Auth listener"]
    assert steps.index(smoke) == steps.index(named["Smoke-test organization image with PostgreSQL and Redis"]) + 1
    assert steps.index(build) < steps.index(smoke)
    for step in (build, smoke):
        assert not step.get("if")
        assert not step.get("continue-on-error", False)
    run = smoke["run"]
    assert "set -euo pipefail" in run
    assert "PRIVATE_FORKS_READ_TOKEN" not in str(smoke)
    assert "python3 scripts/with_disposable_policy_owner_kms.py" in run
    assert '--openbao "$binary" --profile organization-auth --' in run
    assert "python3 scripts/smoke_organization_auth_image.py" in run
    assert "--image marty-organization:ci --probe-image marty-organization-contract-probe:ci" in run
    contracts = next(
        step["run"]
        for step in workflow["jobs"]["test-rust-services"]["steps"]
        if step.get("name") == "Exercise managed Policy evidence through Flow PostgreSQL commit"
    )
    image_line = next(line.strip() for line in contracts.splitlines() if line.strip().startswith("image=quay.io/openbao/openbao@sha256:"))
    assert image_line in run
    assert 'bash scripts/ci/pull-pinned-quay-openbao.sh "$image"' in run
    assert 'docker cp "$container:/bin/bao" "$binary"' in run
    assert 'chmod 700 "$binary"' in run
    assert "028992583c693c4de6350b8aa52ff85e30375a99" in run


@pytest.mark.parametrize(
    "case",
    ["exact", "duplicate_record", "missing", "ambiguous", "wrong_package", "wrong_manifest", "wrong_target", "wrong_kind", "wrong_profile", "outside_target", "not_executable"],
)
def test_probe_uses_only_the_exact_recorded_executable(tmp_path: Path, case: str) -> None:
    if case == "not_executable" and os.name == "nt":
        pytest.skip("The probe image's executable permission check is POSIX-specific")
    manifest = tmp_path / "rust/services/organization/Cargo.toml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('[package]\nname = "marty-organization"\n', encoding="utf-8")
    target_dir = tmp_path / "target"
    test_deps = target_dir / "debug/deps"
    test_deps.mkdir(parents=True)
    executable = test_deps / "grpc_kms_tls-current"
    executable.write_bytes(b"current recorded contract")
    executable.chmod(0o755)
    record = {
        "reason": "compiler-artifact",
        "manifest_path": str(manifest.resolve()),
        "package_id": f"path+file://{manifest.parent}#marty-organization@0.1.0",
        "target": {"name": "grpc_kms_tls", "kind": ["test"]},
        "profile": {"test": True},
        "executable": str(executable),
    }
    records = [record]
    if case == "duplicate_record":
        records.append(dict(record))
    elif case == "missing":
        records = []
    elif case == "ambiguous":
        other = test_deps / "grpc_kms_tls-other"
        other.write_bytes(b"other contract")
        other.chmod(0o755)
        records.append({**record, "executable": str(other)})
    elif case == "wrong_package":
        record["package_id"] = "path+file:///build/rust/services/other#marty-other@0.1.0"
    elif case == "wrong_manifest":
        record["manifest_path"] = "/build/rust/services/other/Cargo.toml"
    elif case == "wrong_target":
        record["target"]["name"] = "another_contract"
    elif case == "wrong_kind":
        record["target"]["kind"] = ["bin"]
    elif case == "wrong_profile":
        record["profile"]["test"] = False
    elif case == "outside_target":
        other = tmp_path / "grpc_kms_tls-outside"
        other.write_bytes(executable.read_bytes())
        other.chmod(0o755)
        record["executable"] = str(other)
    elif case == "not_executable":
        executable.chmod(0o644)
    if case in {"exact", "duplicate_record"}:
        assert build.select_executable(records, manifest, target_dir) == executable.resolve()
    else:
        with pytest.raises(RuntimeError):
            build.select_executable(records, manifest, target_dir)


@pytest.mark.parametrize("name", ["PRIVATE_FORKS_READ_TOKEN", "PRIVATE_FORKS_TOKEN_FILE"])
def test_probe_compiler_refuses_source_reader_credentials(tmp_path: Path, name: str) -> None:
    with pytest.raises(RuntimeError, match="reader-bearing fetch"):
        build.build_environment({name: "unselected-reader"}, tmp_path / "target")


def test_probe_compiler_environment_keeps_tools_and_excludes_inherited_credentials(tmp_path: Path) -> None:
    tools = {
        "HOME": str(tmp_path / "home"), "PATH": "/toolchain/bin:/usr/bin",
        "CARGO_HOME": str(tmp_path / "cargo"), "RUSTUP_HOME": str(tmp_path / "rustup"),
        "RUSTUP_TOOLCHAIN": "1.95.0",
    }
    unselected = dict.fromkeys((
        "GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_RESULTS_URL",
        "SCCACHE_GHA_RUNTIME_TOKEN", "SCCACHE_GHA_CACHE_URL", "SCCACHE_GHA_RW_MODE",
        "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_REGISTRIES_CRATES_IO_TOKEN", "BAO_TOKEN",
    ), "unselected-credential-or-override")
    target = tmp_path / "target"
    environment = build.build_environment({
        **tools, **unselected, "CARGO_PROFILE_TEST_DEBUG": "2", "CARGO_PROFILE_DEV_DEBUG": "2",
        "CARGO_INCREMENTAL": "1", "SCCACHE_GHA_ENABLED": "true",
    }, target)
    assert all(environment[name] == value for name, value in tools.items())
    assert set(unselected).isdisjoint(environment)
    assert environment["CARGO_TARGET_DIR"] == str(target.resolve())
    assert environment["CARGO_PROFILE_TEST_DEBUG"] == environment["CARGO_PROFILE_DEV_DEBUG"] == "0"
    assert environment["CARGO_INCREMENTAL"] == "0"
    assert environment["SCCACHE_GHA_ENABLED"] == "false"


@pytest.mark.parametrize("private_sources", [False, True])
def test_probe_build_packages_only_the_recorded_binary_with_the_local_default_builder(
    tmp_path: Path, private_sources: bool,
) -> None:
    manifest = tmp_path / "rust/services/organization/Cargo.toml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('[package]\nname = "marty-organization"\n', encoding="utf-8")
    (tmp_path / "unselected-administrator-token").write_bytes(b"must stay outside the context")
    target = tmp_path / "target"
    executable = target / "debug/deps/grpc_kms_tls-current"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"this invocation's recorded test executable")
    executable.chmod(0o755)
    record = {
        "reason": "compiler-artifact", "manifest_path": str(manifest.resolve()),
        "package_id": f"path+file://{manifest.parent}#marty-organization@0.1.0",
        "target": {"name": "grpc_kms_tls", "kind": ["test"]},
        "profile": {"test": True}, "executable": str(executable.resolve()),
    }
    base = {"Id": "sha256:" + "a" * 64, "Config": {
        "User": "10001:10001",
        "Entrypoint": ["/bin/sh", "-c", ". /usr/local/bin/load-secrets-env.sh && exec /usr/local/bin/marty-organization"],
    }}
    probe = {"Id": "sha256:" + "b" * 64, "Config": {
        "User": "10001:10001", "Entrypoint": [build.EXECUTABLE],
    }}
    calls = []

    def run(command, **kwargs):
        calls.append((command, dict(kwargs.get("env", {}))))
        if command[:2] == ["cargo", "fetch"]:
            assert command == ["cargo", "fetch", "--locked"]
            assert private_sources is False
        elif command[:2] == ["cargo", "test"]:
            assert command == [
                "cargo", "test", "--locked", "--offline", "-p", "marty-organization",
                "--test", "grpc_kms_tls", "--no-run", "--message-format=json",
            ]
            assert kwargs["env"]["CARGO_NET_OFFLINE"] == "true"
            assert kwargs["env"]["CARGO_PROFILE_DEV_DEBUG"] == "0"
            assert kwargs["env"]["CARGO_PROFILE_TEST_DEBUG"] == "0"
            assert "GITHUB_TOKEN" not in kwargs["env"]
            kwargs["stdout"].write(json.dumps(record) + "\n")
        elif command[:2] == ["docker", "build"]:
            context = Path(command[-1])
            assert command[:-1] == [
                "docker", "build", "--builder", "default", "--pull=false", "--network", "none",
                "--tag", build.PROBE_IMAGE,
            ]
            assert {path.name for path in context.iterdir()} == {"Dockerfile", "organization-grpc-contract"}
            assert (context / "organization-grpc-contract").read_bytes() == executable.read_bytes()
            assert (context.parent / "artifacts.json").is_file()
            assert (context / "Dockerfile").read_text().splitlines() == [
                f"FROM {build.BASE_IMAGE}",
                f"COPY organization-grpc-contract {build.EXECUTABLE}",
                "HEALTHCHECK NONE",
                f'ENTRYPOINT ["{build.EXECUTABLE}"]',
            ]
            if os.name != "nt":
                assert (context / "organization-grpc-contract").stat().st_mode & 0o777 == 0o555
        else:
            raise AssertionError(f"unexpected helper command: {command}")
        return subprocess.CompletedProcess(command, 0, b"", b"")

    values = {
        "CARGO_TARGET_DIR": str(target), "PRIVATE_FORKS_ENABLED": str(private_sources).lower(),
        "GITHUB_TOKEN": "unselected-inherited-token",
    }
    with patch.object(build, "ROOT", tmp_path), patch.object(build, "MANIFEST", manifest), \
            patch.dict(build.os.environ, values, clear=True), \
            patch.object(build, "image_record", side_effect=[base, probe, base]) as inspect, \
            patch.object(build.subprocess, "run", side_effect=run):
        build.build(build.BASE_IMAGE, build.PROBE_IMAGE)
    assert [entry.args[0] for entry in inspect.call_args_list] == [build.BASE_IMAGE, build.PROBE_IMAGE, build.BASE_IMAGE]
    expected = [["cargo", "test"], ["docker", "build"]]
    assert [command[:2] for command, _ in calls] == (expected if private_sources else [["cargo", "fetch"], *expected])


def test_native_database_contracts_run_against_postgresql_in_ci() -> None:
    workflow = text(".github/workflows/ci.yml")
    for executable in (
        "organization-migration-contract",
        "organization-application-postgres-contract",
        "organization-repository-postgres-contract",
    ):
        assert f"target/debug/{executable}" in workflow
    runtime = text("scripts/ci/run-rust-db-contracts.sh")
    assert "python3 ../scripts/ci/run-db-contract-groups.py" in workflow
    assert "export ORGANIZATION_POSTGRES_TEST_URL=" in runtime


def test_beta_enables_fail_closed_native_service_authentication() -> None:
    beta = yaml.safe_load(text("docker-compose.beta.yml"))
    environment = beta["services"]["organization"]["environment"]
    assert environment["ENVIRONMENT"] == "beta"
    assert environment["GRPC_SERVICE_TOKEN"].startswith("${GRPC_SERVICE_TOKEN:?")


def test_native_runtime_owns_operational_and_delivery_composition() -> None:
    main = text("rust/services/organization/src/main.rs")
    assert "OrganizationServiceConfig::from_env()" in main
    assert "OrganizationRuntime::new(&config)" in main
    assert "organization_core_router(http_state)" in main
    assert "OrganizationServiceServer::new(grpc_service)" in main
    assert "run_outbox_dispatcher(" in main
    assert "reconcile_organization_startup(" in main


def test_only_the_native_organization_runtime_remains() -> None:
    behavior = contract()
    assert (ROOT / str(behavior["runtime_owner"])).is_dir()
    assert (ROOT / str(behavior["migration_owner"])).is_file()
    assert (ROOT / str(behavior["surface_contract"])).is_file()
    assert not (ROOT / str(behavior["python_runtime_removed"])).exists()
    assert behavior["python_runtime_fallback"] is False


def test_rust_migration_bootstrap_does_not_import_deleted_organization() -> None:
    migration_runner = text("rust/services/signing-keys/src/bootstrap_engine.rs")
    assert '"name": "organization"' not in migration_runner
    assert '"module": "organization.infrastructure.models"' not in migration_runner


def test_deleted_python_organization_cannot_reenter_ownership_inventory() -> None:
    ownership = json.loads(text("docs/rust-migration-ownership.json"))
    capability = next(
        item for item in ownership["capabilities"] if item["id"] == "organization-service"
    )

    assert capability["status"] == "native-active"
    assert capability["canonical"]["paths"] == ["rust/services/organization"]
    assert capability["legacy"] == []
