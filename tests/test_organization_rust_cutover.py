from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml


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
    production, remaining = recipe.split("FROM builder AS organization_contract_builder", 1)
    probe_builder = remaining.split("\nFROM ", 1)[0]
    assert "grpc_kms_tls" not in production
    assert "organization_contract_tests" not in production
    assert (
        "COPY --from=organization_contract_tests grpc_kms_tls.rs "
        "/build/rust/services/organization/tests/grpc_kms_tls.rs"
    ) in probe_builder
    assert "cargo fetch --locked" in probe_builder
    assert "CARGO_HOME=/opt/private-cargo CARGO_NET_OFFLINE=true" in probe_builder
    assert "--mount=type=secret" not in probe_builder
    assert "unset RUSTC_WRAPPER" in probe_builder
    assert (
        "cargo test --release --locked --offline -p marty-organization --test grpc_kms_tls"
    ) in probe_builder
    assert "--no-run --message-format=json" in probe_builder
    ignore = text("rust/services/Dockerfile.ci.dockerignore").splitlines()
    assert "rust/services/*/tests" in ignore
    assert not any(line.startswith("!rust/services/organization/tests") for line in ignore)
    runtime = recipe.split(" AS runtime\n", 1)[1].split("\nFROM ", 1)[0]
    assert "USER 10001:10001" in runtime
    probe = recipe.split("FROM runtime AS organization_contract_probe\n", 1)[1].split("\nFROM ", 1)[0]
    assert "USER " not in probe
    assert "COPY --from=organization_contract_builder /tmp/organization-grpc-contract" in probe
    assert 'ENTRYPOINT ["/usr/local/bin/organization-grpc-contract"]' in probe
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
    assert steps.index(named["Build organization image"]) < steps.index(build)
    assert build["with"]["target"] == "organization_contract_probe"
    assert build["with"]["build-contexts"].strip() == (
        "organization_contract_tests=./rust/services/organization/tests"
    )
    assert build["with"]["tags"] == "marty-organization-contract-probe:ci"
    assert build["with"]["load"] is True
    assert build["with"]["push"] is False
    assert "cache-to" not in build["with"]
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
    ["exact", "duplicate_record", "missing", "ambiguous", "wrong_package", "wrong_manifest", "wrong_target", "wrong_kind", "wrong_profile", "outside_release", "not_executable"],
)
def test_probe_uses_only_the_exact_recorded_release_executable(tmp_path: Path, case: str) -> None:
    if case == "not_executable" and os.name == "nt":
        pytest.skip("The probe image's executable permission check is POSIX-specific")
    artifacts = tmp_path / "artifacts.json"
    release_deps = tmp_path / "target/release/deps"
    release_deps.mkdir(parents=True)
    executable = release_deps / "grpc_kms_tls-current"
    executable.write_bytes(b"current recorded contract")
    executable.chmod(0o755)
    output = tmp_path / "organization-grpc-contract"
    record = {
        "reason": "compiler-artifact",
        "manifest_path": "/build/rust/services/organization/Cargo.toml",
        "package_id": "path+file:///build/rust/services/organization#marty-organization@0.1.0",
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
        other = release_deps / "grpc_kms_tls-other"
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
    elif case == "outside_release":
        other = tmp_path / "grpc_kms_tls-outside"
        other.write_bytes(executable.read_bytes())
        other.chmod(0o755)
        record["executable"] = str(other)
    elif case == "not_executable":
        executable.chmod(0o644)
    artifacts.write_text("\n".join(json.dumps(row) for row in records), encoding="utf-8")
    selector = text("rust/services/Dockerfile.ci").split("RUN python3 - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    for original, replacement in (
        ("/tmp/organization-contract-artifacts.json", artifacts),
        ("/build/rust/target/release/deps", release_deps),
        ("/tmp/organization-grpc-contract", output),
    ):
        selector = selector.replace(json.dumps(original), repr(str(replacement)))
    result = subprocess.run([sys.executable, "-c", selector], capture_output=True, text=True, check=False)
    if case in {"exact", "duplicate_record"}:
        assert result.returncode == 0, result.stderr
        assert output.read_bytes() == executable.read_bytes()
    else:
        assert result.returncode != 0
        assert not output.exists()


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
