"""Fail closed when direct Rust CI harnesses select no tests."""

import hashlib
import json
import importlib.util
import os
import re
import signal
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_SPEC = importlib.util.spec_from_file_location(
    "rust_db_obligations", ROOT / "scripts/ci/rust_db_obligations.py"
)
INVENTORY = importlib.util.module_from_spec(INVENTORY_SPEC)
INVENTORY_SPEC.loader.exec_module(INVENTORY)
RUNNER = ROOT / "scripts/ci/run-rust-db-contracts.sh"
SELFHOST_RUNNER = ROOT / "scripts/ci/run-selfhost-acceptance-contracts.sh"
GIT_BASH = Path("C:/Program Files/Git/bin/bash.exe")
if os.name == "nt":
    BASH = str(GIT_BASH) if GIT_BASH.is_file() else None
else:
    BASH = shutil.which("bash")


@pytest.mark.parametrize(
    "step_name,guarded_calls",
    [
        ("Test native passport Gateway signed webhook on PostgreSQL", 1),
        ("Exercise authenticated Signing Keys Gateway to Rust routes", 2),
        ("Exercise OIDF keyless HTTPS edge against disposable OpenBao", 1),
        ("Exercise live Signing Keys public contracts on disposable Redis", 1),
        ("Test beta passport reconciliation and native batch on PostgreSQL", 1),
        ("Run Flow database contract after workspace suite", 1),
    ],
)
def test_focused_rust_ci_cases_require_positive_execution(
    step_name: str, guarded_calls: int
) -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["test-rust-services"]["steps"]
    [step] = [entry for entry in steps if entry.get("name") == step_name]
    script = step["run"]
    assert "source " in script and "rust_contract_execution.sh" in script
    assert script.count("run_timed ") == guarded_calls
    if BASH is not None:
        syntax = subprocess.run(
            [BASH, "-n", "-c", script], capture_output=True, text=True, check=False
        )
        assert syntax.returncode == 0, syntax.stderr


def test_selfhost_tls_bootstrap_runs_with_the_native_operator() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    [step] = [
        entry for entry in workflow["jobs"]["test-native-operator"]["steps"]
        if entry.get("name") == "Exercise the static native operator against real HTTPS"
    ]
    assert step["run"].index('export MARTY_DEPLOY_BIN_SHA256') < step["run"].index(
        "bash scripts/ci/qualify-native-selfhost-tls-bootstrap.sh"
    )
    probe = (ROOT / "scripts/with_disposable_event_stream_kms.py").read_text(encoding="utf-8")
    assert "validate_selfhost_tls_bootstrap(bao, output, root_token)" in probe


def test_https_grant_probe_requires_positive_rust_execution() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["test-rust-services"]["steps"]
    [step] = [
        entry
        for entry in steps
        if entry.get("name")
        == "Qualify scoped OpenBao and public Gateway browser contracts concurrently"
    ]
    assert (
        "run_probe grants python3 scripts/probe_signing_keys_openbao_policy.py" in step["run"]
    )
    assert "run_probe browser python3 scripts/probe_signing_keys_openbao_policy.py" in step["run"]
    assert "--grant-verifier --public-demo-owned-by-browser" in step["run"]
    assert "--public-demo-browser" in step["run"]
    assert step["if"] == "matrix.lane == 'contracts'"
    assert not step.get("continue-on-error", False)
    probe = (ROOT / "scripts/probe_signing_keys_openbao_policy.py").read_text(
        encoding="utf-8"
    )
    assert "def rust_test_succeeded(" in probe
    assert "([1-9][0-9]*) passed; 0 failed" in probe
    for case in (
        "authenticated_gateway_reaches_remaining_rust_signing_handlers",
        "authenticated_gateway_rotates_only_a_dedicated_signing_service",
        "authenticated_gateway_generates_profile_scoped_passport_csrs_in_openbao",
        "authenticated_gateway_generates_a_dedicated_service_csr_in_openbao",
        "authenticated_gateway_issues_dsc_with_operator_grant_and_dedicated_key",
        "managed_passport_chain_issues_and_verifies_sod_without_exporting_private_keys",
    ):
        assert case in probe


@pytest.mark.parametrize(
    ("role", "failure", "expected_probes", "status"),
    [
        ("contracts", "", ("adapter", "grants", "browser"), 0),
        ("contracts", "adapter", ("adapter", "grants", "browser"), 1),
        ("contracts", "grants", ("adapter", "grants", "browser"), 1),
        ("contracts", "browser", ("adapter", "grants", "browser"), 1),
        ("flow-owner-contracts", "", ("adapter", "grants"), 0),
        ("flow-owner-contracts", "grants", ("adapter", "grants"), 1),
        ("flow", "", ("browser",), 0),
        ("flow", "browser", ("browser",), 1),
    ],
)
def test_openbao_and_browser_contract_modes_overlap_and_all_must_pass(
    tmp_path: Path, role: str, failure: str, expected_probes: tuple[str, ...], status: int
):
    if BASH is None:
        pytest.skip("Contract orchestration requires Bash")
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    step_name = (
        "Qualify the public Gateway browser on the Flow runner" if role == "flow"
        else "Qualify scoped OpenBao and public Gateway browser contracts concurrently"
    )
    [step] = [
        step for step in workflow["jobs"]["test-rust-services"]["steps"]
        if step.get("name") == step_name
    ]
    harness = '''
python3() {
    local name expected ready
    case "$*" in
        'scripts/probe_signing_keys_openbao_policy.py --rust-adapter') name=adapter ;;
        'scripts/probe_signing_keys_openbao_policy.py --grant-verifier --public-demo-owned-by-browser')
            name=grants ;;
        'scripts/probe_signing_keys_openbao_policy.py --public-demo-browser') name=browser ;;
        *) return 99 ;;
    esac
    if [[ "$PROBE_ROLE" == flow ]]; then
        [[ "$name" == browser && "$MARTY_OPENBAO_TEST_ARTIFACTS" == "$RUNNER_TEMP/rust-test-artifacts.json" ]] || return 96
        [[ "$MARTY_OPENBAO_RECORDED_FLOW_ADMISSION" == 1 ]] || return 97
    else
        [[ "$MARTY_OPENBAO_TEST_ARTIFACTS" == "$RUNNER_TEMP/rust-test-artifacts.json" ]] || return 97
    fi
    : > "$RUNNER_TEMP/$name.started"
    for _ in {1..100}; do
        ready=true
        for expected in $EXPECTED_PROBES; do
            [[ -f "$RUNNER_TEMP/$expected.started" ]] || ready=false
        done
        if [[ "$ready" == true ]]; then
            printf 'Observed concurrent %s probe\\n' "$name"
            [[ "$FAILED_PROBE" != "$name" ]]
            return
        fi
        sleep 0.05
    done
    return 98
}
'''
    result = subprocess.run(
        [BASH, "-c", harness + step["run"]],
        cwd=ROOT,
        env={
            **os.environ, "RUNNER_TEMP": tmp_path.as_posix(), "FAILED_PROBE": failure,
            "MARTY_GATEWAY_BROWSER_LANE": "contracts" if role == "contracts" else "flow",
            "PROBE_ROLE": role, "EXPECTED_PROBES": " ".join(expected_probes),
            "MARTY_OPENBAO_TEST_ARTIFACTS": "must-not-be-inherited",
        },
        capture_output=True, text=True, check=False, timeout=20,
    )
    assert result.returncode == status, result.stdout + result.stderr
    assert sorted(p.stem for p in tmp_path.glob("*.started")) == sorted(expected_probes)
    for name in expected_probes:
        assert f"Observed concurrent {name} probe" in result.stdout
        assert f"OpenBao contract {name} started" in result.stdout
        assert f"OpenBao contract {name} ended" in result.stdout


@pytest.mark.parametrize("failure", ["", "source", "operator-identity", "operator-digest",
                                    "unit", "compile", "artifact", "probe"])
def test_native_operator_bootstrap_requires_exact_native_inputs(tmp_path: Path, failure: str):
    if BASH is None:
        pytest.skip("Contract orchestration requires Bash")
    source = "a" * 40
    helper = ROOT / "scripts/ci/qualify-native-selfhost-tls-bootstrap.sh"
    bootstrap = tmp_path / "bootstrap"
    bootstrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    bootstrap.chmod(0o755)
    operator = tmp_path / "marty-deploy"
    operator.write_text(
        '#!/bin/sh\n'
        'test "$1" = --build-identity || exit 1\n'
        ': > "$RUNNER_TEMP/operator.started"\n'
        'test "$FAILED_PROBE" != operator-identity || exit 1\n'
        'printf "%s:v0.0.0\n" "$OPERATOR_SOURCE"\n', encoding="utf-8",
    )
    operator.chmod(0o755)
    (tmp_path / "compiler.json").write_text(json.dumps({
        "reason": "compiler-artifact",
        "package_id": "path+file:///workspace#marty-passport-keyless-edge@1.0.0",
        "target": {"name": "marty-passport-tls-bootstrap", "kind": ["bin"]},
        "executable": bootstrap.as_posix(),
    }), encoding="utf-8")
    harness = '''
git() {
    [[ "$*" == 'rev-parse --verify HEAD^{commit}' ]] || return 95
    printf '%s\n' "$OPERATOR_SOURCE"
}
cargo() {
    case "$*" in
        'test --locked --offline -p marty-passport-keyless-edge --bin marty-passport-tls-bootstrap')
            if [[ "$FAILED_PROBE" == unit ]]; then
                printf '%s\n' 'test result: ok. 0 passed; 0 failed; 0 ignored;'
            else
                printf '%s\n' 'test result: ok. 6 passed; 0 failed; 0 ignored;'
            fi ;;
        'build --locked --offline -p marty-passport-keyless-edge --bin marty-passport-tls-bootstrap --message-format=json')
            [[ "$FAILED_PROBE" != compile ]] || return 95
            [[ "$FAILED_PROBE" != artifact ]] || return 0
            cat "$RUNNER_TEMP/compiler.json" ;;
        *) return 95 ;;
    esac
}
python3() {
    case "$*" in
        '-c '*) command python3 "$@" ;;
        *'/scripts/ci/native_execution_policy.py positive-summary '*)
            grep -Fq 'test result: ok. 6 passed; 0 failed; 0 ignored;' "$3" ;;
        '../scripts/with_disposable_event_stream_kms.py --image quay.io/openbao/openbao@'*" --profile selfhost-bootstrap -- $BOOTSTRAP_EXECUTABLE")
            : > "$RUNNER_TEMP/live-probe.started"
            [[ "$FAILED_PROBE" != probe ]] ;;
        *) return 99 ;;
    esac
}
source "$1"
'''
    digest = hashlib.sha256(operator.read_bytes()).hexdigest()
    result = subprocess.run(
        [BASH, "-c", harness, "native-tls", helper.as_posix()],
        cwd=ROOT,
        env={
            **os.environ, "RUNNER_TEMP": tmp_path.as_posix(), "FAILED_PROBE": failure,
            "BOOTSTRAP_EXECUTABLE": bootstrap.as_posix(), "OPERATOR_SOURCE": source,
            "MARTY_DEPLOY_BIN": operator.as_posix(), "MARTY_DEPLOY_RELEASE_TAG": "v0.0.0",
            "MARTY_DEPLOY_SOURCE_SHA": "b" * 40 if failure == "source" else source,
            "MARTY_DEPLOY_BIN_SHA256": "0" * 64 if failure == "operator-digest" else digest,
        },
        capture_output=True, text=True, check=False, timeout=20,
    )
    assert (result.returncode != 0) == bool(failure), result.stdout + result.stderr
    assert (tmp_path / "live-probe.started").exists() == (failure in ("", "probe"))
    assert (tmp_path / "operator.started").exists() == (failure not in ("source", "operator-digest"))


def test_release_operator_catalog_tests_require_positive_execution() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/cd.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["test-operator-catalog"]["steps"]
    [step] = [
        entry
        for entry in steps
        if entry.get("name") == "Test the native operator catalog"
    ]
    script = step["run"]
    assert "source scripts/ci/rust_contract_execution.sh" in script
    assert (
        "run_timed deployment_catalog_release cargo test --locked "
        "--manifest-path rust/Cargo.toml -p marty-deployment-catalog"
    ) in script
    if BASH is not None:
        syntax = subprocess.run(
            [BASH, "-n", "-c", script], capture_output=True, text=True, check=False
        )
        assert syntax.returncode == 0, syntax.stderr


def test_database_runner_uses_positive_execution_guard() -> None:
    source = RUNNER.read_text(encoding="utf-8")
    assert (
        'source "$(dirname "${BASH_SOURCE[0]}")/rust_contract_execution.sh"' in source
    )
    assert source.count("run_timed ") == 20
    assert 'run_timed_rust_test contract "$name" python3 "$obligation_runner"' in source
    assert 'rust_db_obligations.py"' in source


def test_notification_migration_has_required_postgres_and_exact_native_case() -> None:
    package, target, inputs = INVENTORY.obligation("notification_migration")
    assert (package, target) == ("marty-notification", "migration_contract")
    assert [(item["name"], item["requirement"]) for item in inputs] == [
        ("NOTIFICATION_MIGRATION_TEST_DATABASE_URL", "required")
    ]
    runner = RUNNER.read_text(encoding="utf-8")
    assert "export NOTIFICATION_MIGRATION_TEST_DATABASE_URL=" in runner
    assert "run_timed notification_migration target/debug/notification-migration-contract" in runner
    case = "native_postgres_preserves_both_envelope_formats_across_migration_reruns"
    assert f"{case} --ignored --exact --test-threads=1" in runner
    source = (ROOT / "rust/services/notification/tests/migration_contract.rs").read_text(
        encoding="utf-8"
    )
    assert '#[ignore = "requires the owned Notification PostgreSQL fixture"]' in source
    assert 'let Ok(database_url)' not in source
    assert 'expect("owned Notification PostgreSQL URL is required")' in source


PASSPORT_RECONCILIATION_CASES = (
    "beta_reconciliation_replays_only_exact_material_and_binds_first_receipt",
    "beta_batch_http_binds_exact_flow_pair_and_replays_after_artifact_scrub",
    "beta_batch_http_completes_receipts_when_wire_kms_fails",
    "beta_batch_http_rejects_retained_response_with_wrong_receipt_mapping",
    "beta_batch_http_never_creates_a_missing_batch_row_through_single_submit",
)


def _assert_explicit_passport_reconciliation_fixture(source: str, script: str) -> None:
    for name in PASSPORT_RECONCILIATION_CASES:
        assert re.search(
            r'#\[tokio::test\]\s*#\[ignore = "requires the owned passport '
            r'reconciliation PostgreSQL fixture"\]\s*async fn '
            + re.escape(name)
            + r"\(",
            source,
        ), name
        assert re.search(
            r"^\s+" + re.escape(name) + r"(?:\s*\\|; do)$", script, re.MULTILINE
        )
    assert source.count('std::env::var("MARTY_PASSPORT_RECONCILIATION_TEST_URL")') == 2
    assert "let Ok(database_url) = std::env::var(" not in source
    assert (
        source.count(
            '.unwrap_or_else(|_| panic!("owned passport reconciliation PostgreSQL URL is absent"))'
        )
        == 2
    )
    assert "resolve_recorded_contract_executable marty-issuance-service marty_issuance_service lib" in script
    assert '.executable == $executable and .profile.test == true' in script
    assert '(.features == [] or .features == ["default"])' in script
    assert 'listed="$("$executable" passport_http::reconciliation_tests:: --ignored --list)"' in script
    assert "cargo test" not in script
    assert '"passport_http::reconciliation_tests::$name: test"' in script
    assert "[[ ${#cases[@]} == 5 ]]" in script
    assert (
        "passport_http::reconciliation_tests:: --ignored --test-threads=1"
        in script
    )


def test_passport_reconciliation_cases_require_owned_postgres_and_exact_roster() -> (
    None
):
    source = (
        ROOT / "rust/services/issuance/src/passport_http_reconciliation_tests.rs"
    ).read_text(encoding="utf-8")
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )
    [step] = [
        item
        for item in workflow["jobs"]["test-rust-services"]["steps"]
        if item.get("name")
        == "Test beta passport reconciliation and native batch on PostgreSQL"
    ]
    assert step["env"]["MARTY_PASSPORT_RECONCILIATION_TEST_URL"] == (
        "postgresql://postgres:postgres@127.0.0.1:5432/marty_passport_reconciliation_test"
    )
    script = step["run"]
    _assert_explicit_passport_reconciliation_fixture(source, script)
    with pytest.raises(AssertionError):
        _assert_explicit_passport_reconciliation_fixture(
            source.replace(
                '#[ignore = "requires the owned passport reconciliation PostgreSQL fixture"]',
                "",
                1,
            ),
            script,
        )
    with pytest.raises(AssertionError):
        _assert_explicit_passport_reconciliation_fixture(
            source.replace(
                '.unwrap_or_else(|_| panic!("owned passport reconciliation PostgreSQL URL is absent"))',
                ".unwrap_or_default()",
                1,
            ),
            script,
        )
    with pytest.raises(AssertionError):
        _assert_explicit_passport_reconciliation_fixture(
            source.replace(
                '.unwrap_or_else(|_| panic!("owned passport reconciliation PostgreSQL URL is absent"))',
                '.expect("owned passport reconciliation PostgreSQL URL")',
                1,
            ),
            script,
        )
    with pytest.raises(AssertionError):
        _assert_explicit_passport_reconciliation_fixture(
            source, script.replace("--ignored --test-threads=1", "--test-threads=1")
        )


def test_db_inventory_covers_every_current_dispatch_and_owned_runtime_input() -> None:
    source = RUNNER.read_text(encoding="utf-8")
    names = re.findall(r"^\s*run_timed ([a-z0-9_]+) ", source, re.MULTILINE)
    assert len(names) == len(set(names)) == 20
    for name in names:
        package, target, inputs = INVENTORY.obligation(name)
        assert INVENTORY.libtest_harness(package, target)["harness"] == "libtest"
        assert package.startswith("marty-")
        assert target and inputs
        assert all(item["consumer"] == package for item in inputs)
        for item in inputs:
            assert set(item) == {
                "name",
                "consumer",
                "owner",
                "provisioner",
                "requirement",
            }
            assert re.fullmatch(r"[A-Z][A-Z0-9_]+", item["name"])
            if item["requirement"] == "required":
                assert (
                    item["name"] in source
                    or item["name"] == "MARTY_TEST_REDIS_DISPOSABLE_NONCE"
                )
    with pytest.raises(ValueError, match="unknown_dispatch"):
        INVENTORY.obligation("unclassified_new_dispatch")


def test_db_inventory_never_probes_custom_or_unregistered_harnesses(
    tmp_path, monkeypatch
) -> None:
    manifest_dir = tmp_path / "rust/services/signing-keys"
    manifest_dir.mkdir(parents=True)
    manifest = manifest_dir / "Cargo.toml"
    monkeypatch.setattr(INVENTORY, "ROOT", tmp_path)
    manifest.write_text('[package]\nname = "marty-signing-keys"\nautotests = false\n')
    with pytest.raises(ValueError, match="missing_libtest_target"):
        INVENTORY.libtest_harness("marty-signing-keys", "custom")
    manifest.write_text(
        manifest.read_text() + '\n[[test]]\nname = "custom"\nharness = false\n'
    )
    with pytest.raises(ValueError, match="unsupported_test_harness"):
        INVENTORY.libtest_harness("marty-signing-keys", "custom")






def test_library_unit_selection_allows_new_ordinary_cases_but_not_unowned_ignored() -> (
    None
):
    expected = set(INVENTORY.LIBRARY_UNIT_REQUIRED_CASES) | {"new_module::new_ordinary_case"}
    ignored = set(INVENTORY.LIBRARY_UNIT_IGNORED_OWNERS)
    INVENTORY.verify_library_unit_roster(["--test-threads=4"], expected, ignored)
    assert len(ignored) == 13
    worker = "credential_builder::tests::oid4vcgo_worker_preserves_native_builder_and_signing_authority"
    assert INVENTORY.LIBRARY_UNIT_IGNORED_OWNERS[worker] == ".github/workflows/oid4vcgo-interop.yml"
    assert INVENTORY.obligation("issuance_library_unit")[:2] == ("marty-issuance-service", "marty_issuance_service")
    for arguments, selected, excluded in (
        (["retired_worker_prefix", "--test-threads=4"], expected, ignored),
        (["--ignored", "--test-threads=4"], expected, ignored),
        (
            ["--test-threads=4"],
            expected - {next(iter(INVENTORY.LIBRARY_UNIT_REQUIRED_CASES))},
            ignored,
        ),
        (["--test-threads=4"], expected, ignored - {next(iter(ignored))}),
        (["--test-threads=4"], expected, ignored | {"foreign::unowned_fixture"}),
        (
            ["--test-threads=4"],
            expected,
            (ignored - {next(iter(ignored))}) | {"foreign::substitute"},
        ),
        (["--test-threads=4"], expected | ignored, ignored),
    ):
        with pytest.raises(ValueError, match="library_unit_roster_drift"):
            INVENTORY.verify_library_unit_roster(arguments, selected, excluded)


def test_library_unit_ignored_inventory_matches_actual_fixture_and_child_sources() -> (
    None
):
    roots = ROOT / "rust/services/issuance/src"
    ignored = set()
    for filename, prefix in (
        ("credential_builder.rs", "credential_builder::tests::"),
        (
            "internal_application_diagnostics.rs",
            "internal_application_diagnostics::tests::",
        ),
        (
            "passport_http_reconciliation_tests.rs",
            "passport_http::reconciliation_tests::",
        ),
        ("outbound_http.rs", "outbound_http::tests::"),
        ("verification_prerequisite_tests.rs", "verification_prerequisite::tests::"),
    ):
        source = (roots / filename).read_text(encoding="utf-8")
        ignored.update(
            prefix + name
            for name in re.findall(
                r'#\[ignore\s*=\s*"[^"\n]+"\]\s*(?:async\s+)?fn\s+(\w+)',
                source,
            )
        )
    assert ignored == set(INVENTORY.LIBRARY_UNIT_IGNORED_OWNERS)
    assert all(INVENTORY.LIBRARY_UNIT_IGNORED_OWNERS.values())


@pytest.mark.parametrize("child_status", [0, 7])
def test_whole_library_recorder_accounts_all_discovered_outcomes(
    tmp_path,
    monkeypatch,
    capsys,
    child_status,
) -> None:
    selected = set(INVENTORY.LIBRARY_UNIT_REQUIRED_CASES) | {"new_module::new_ordinary_case"}
    ignored = set(INVENTORY.LIBRARY_UNIT_IGNORED_OWNERS)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setattr(INVENTORY, "artifact_identity", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        INVENTORY, "expected_cases", lambda *args, **kwargs: (selected, ignored)
    )
    calls = []

    def run(command, log, evidence):
        calls.append(command)
        evidence["command_status"] = child_status
        failed = {"new_module::new_ordinary_case"} if child_status else set()
        log.write_text(
            "".join(
                ("failed " if name in failed else "ok ") + name + "\n"
                for name in sorted(selected)
            )
            + "".join("ignored " + name + "\n" for name in sorted(ignored))
        )
        return child_status, (
            f"test result: {'FAILED' if failed else 'ok'}. {len(selected) - len(failed)} passed; "
            f"{len(failed)} failed; {len(ignored)} ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )

    monkeypatch.setattr(INVENTORY, "run_owned_harness", run)
    command = ["harness", "--test-threads=4"]
    assert (
        INVENTORY.run_contract("issuance_library_unit", command, "renewal-unit")
        == child_status
    )
    assert calls == [command]
    evidence = json.loads(
        (tmp_path / "rust-build-evidence" / INVENTORY.UNIT_EVIDENCE_NAME).read_text()
    )
    assert evidence["schema"] == "marty.rust-library-obligation/v1"
    assert set(evidence["executed"]) == selected
    assert set(evidence["ignored"]) == ignored
    assert evidence["ignored_case_owners"] == INVENTORY.LIBRARY_UNIT_IGNORED_OWNERS
    assert evidence["status"] == ("failed" if child_status else "ok")
    assert not (tmp_path / "rust-build-evidence" / INVENTORY.EVIDENCE_NAME).exists()
    assert INVENTORY.UNIT_PREFIX in capsys.readouterr().out


def test_whole_library_rejects_unknown_ignored_owner_before_execution(
    monkeypatch,
) -> None:
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("MARTY_CANVAS_FULL_QUALIFICATION", raising=False)
    monkeypatch.delenv("MARTY_CANVAS_WORKER_RETRY_AFTER_TIER", raising=False)
    monkeypatch.delenv("MARTY_CANVAS_WORKER_VALIDATION_TIER", raising=False)
    monkeypatch.setattr(INVENTORY, "artifact_identity", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        INVENTORY,
        "expected_cases",
        lambda *args, **kwargs: (
            set(INVENTORY.LIBRARY_UNIT_REQUIRED_CASES),
            set(INVENTORY.LIBRARY_UNIT_IGNORED_OWNERS) | {"unowned::ignored_case"},
        ),
    )
    monkeypatch.setattr(
        INVENTORY,
        "run_owned_harness",
        lambda *args: pytest.fail("unowned case executed"),
    )
    assert (
        INVENTORY.run_contract(
            "issuance_library_unit", ["harness", "--test-threads=4"], "renewal-unit"
        )
        == 1
    )






def test_flow_inventory_binds_exact_crate_and_shared_roster(monkeypatch) -> None:
    package, target, inputs = INVENTORY.obligation("flow_acceptance")
    assert (package, target) == (
        "marty-flow-acceptance",
        "flow_published_schema_contract",
    )
    assert INVENTORY.libtest_harness(package, target)["manifest"] == (
        "rust/crates/flow-acceptance/Cargo.toml"
    )
    assert {item["name"] for item in inputs} == {
        "MARTY_PLATFORM_SCHEMA_TEST",
        "MARTY_ISSUANCE_TEST_BINARY",
        "MARTY_BASE_COMPOSE_BINARY",
        "MARTY_DIDCOMM_TEST_PYTHON",
        "MARTY_PLATFORM_TEST_POSTGRES_IMAGE",
    }
    assert INVENTORY.selection(
        ["--nocapture", "--test-threads=4"], allow_nocapture=True
    ) == (
        ["--nocapture", "--test-threads=4"],
        "default",
    )
    with pytest.raises(ValueError, match="unsupported_selection_argument"):
        INVENTORY.selection(["--nocapture", "--test-threads=4"])
    sources = INVENTORY.flow_source_inputs("flow-pr")
    assert {entry["path"] for entry in sources} == {
        "contracts/platform-test-database.json",
        "scripts/ci/pull-pinned-dockerhub-image.sh",
        "scripts/ci/list-flow-acceptance-cases.sh",
        "scripts/ci/run-flow-acceptance-contracts.sh",
    }
    assert all(
        entry["sha256"] == INVENTORY.digest(ROOT / entry["path"]) for entry in sources
    )
    first_hop = INVENTORY.flow_rendered_first_hop_inputs()
    assert {entry["path"] for entry in first_hop} == {
        "scripts/render_flow_native_runtime_fixture.py",
        "scripts/test_base_native_issuance_compose.py",
        "scripts/test_selfhost_native_owner_compose.py",
    }
    assert all(
        entry["sha256"] == INVENTORY.digest(ROOT / entry["path"]) for entry in first_hop
    )
    subgraph = INVENTORY.flow_renderer_subgraph_inputs()
    assert len(subgraph) == 22
    assert {entry["path"] for entry in subgraph} == {
        *INVENTORY.FLOW_RENDERER_RUNPY_EDGES,
        "docker-compose.base.yml",
        "docker-compose.profile.issuance-native.yml",
        "docker-compose.service.issuance-native-runtime.yml",
        "docker-compose.selfhost.prod.yml",
        "selfhost-kms-only-model.keyless-tls.snapshot.yml",
        "docker-compose.service.issuance-native.yml",
        "scripts/load-secrets-env.sh",
        "rust/services/signing-keys/tests/fixtures/public_certificates/root-ca.pem",
        "rust/services/gateway/src/config.rs",
        "rust/services/issuance/src/config.rs",
    }
    assert all(
        entry["sha256"] == INVENTORY.digest(ROOT / entry["path"]) for entry in subgraph
    )
    assert INVENTORY.FLOW_RENDERER_RUNPY_EDGES[
        "scripts/test_selfhost_native_owner_compose.py"
    ] == (
        "scripts/compose_config_model.py",
        "scripts/test_beta_application_image_compose.py",
        "scripts/test_conformance_native_compose.py",
        "scripts/test_base_native_issuance_compose.py",
    )
    imports = INVENTORY.flow_renderer_python_imports()
    assert {entry["path"] for entry in imports} == set(
        INVENTORY.FLOW_RENDERER_RUNPY_EDGES
    )
    assert any("yaml" in entry["modules"] for entry in imports)
    assert all(
        set(entry["modules"]) <= (INVENTORY.sys.stdlib_module_names | {"yaml"})
        for entry in imports
    )

    def fake_roster(command, **_kwargs):
        assert command == [
            "bash",
            str(ROOT / "scripts/ci/list-flow-acceptance-cases.sh"),
            "owned-harness",
        ]
        return subprocess.CompletedProcess(
            command, 0, "happy: test\n1 test, 0 benchmarks\n", ""
        )

    monkeypatch.setattr(INVENTORY, "discover_harness", fake_roster)
    INVENTORY.verify_flow_roster("owned-harness", {"happy"}, set())
    with pytest.raises(ValueError, match="flow_roster_drift"):
        INVENTORY.verify_flow_roster("owned-harness", {"other"}, set())
    with pytest.raises(ValueError, match="flow_roster_drift"):
        INVENTORY.verify_flow_roster("owned-harness", {"happy"}, {"ignored"})


def test_flow_renderer_first_hop_fails_closed_on_source_drift(
    tmp_path, monkeypatch
) -> None:
    caller = (
        tmp_path
        / "rust/crates/flow-acceptance/tests/support/flow_rendered_selection.rs"
    )
    caller.parent.mkdir(parents=True)
    caller.write_text("no renderer call", encoding="utf-8")
    renderer = tmp_path / "scripts/render_flow_native_runtime_fixture.py"
    renderer.parent.mkdir(parents=True)
    renderer.write_text("no helper imports", encoding="utf-8")
    monkeypatch.setattr(INVENTORY, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="flow_renderer_source_drift"):
        INVENTORY.flow_rendered_first_hop_inputs()
    caller.write_text(
        '.arg(root().join("scripts/render_flow_native_runtime_fixture.py"))',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_source_drift"):
        INVENTORY.flow_rendered_first_hop_inputs()
    renderer.write_text(
        "\n".join(
            f'runpy.run_path(str(ROOT / "{path}"))'
            for path in (
                "scripts/test_base_native_issuance_compose.py",
                "scripts/test_selfhost_native_owner_compose.py",
                "scripts/extra_helper.py",
            )
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_source_drift"):
        INVENTORY.flow_rendered_first_hop_inputs()


def test_flow_renderer_import_guard_rejects_source_variants(tmp_path, monkeypatch) -> None:
    relative = "scripts/test_beta_application_image_compose.py"
    original = (ROOT / relative).read_text(encoding="utf-8")
    helper = tmp_path / relative
    helper.parent.mkdir()
    monkeypatch.setattr(INVENTORY, "ROOT", tmp_path)
    monkeypatch.setattr(
        INVENTORY, "FLOW_RENDERER_RUNPY_EDGES",
        {relative: INVENTORY.FLOW_RENDERER_RUNPY_EDGES[relative]},
    )
    helper.write_text(original, encoding="utf-8")
    [observed] = INVENTORY.flow_renderer_python_imports()
    assert observed["path"] == relative
    for added in (
        "import extra_flow_helper\n",
        "from scripts import extra_flow_helper\n",
        '__import__("extra_flow_helper")\n',
        'loader = __import__\nloader("extra_flow_helper")\n',
        'loader = __builtins__["__import__"]\nloader("extra_flow_helper")\n',
        'loader = sys.modules["importlib"].import_module\nloader("extra_flow_helper")\n',
        'loader = sys.modules["runpy"].__dict__["run_path"]\nloader("extra_flow_helper.py")\n',
        'runpy = object()\n',
        'import os as runpy\n',
        'def shadow(runpy):\n    return runpy\n',
        'match 1:\n    case runpy:\n        pass\n',
        'match []:\n    case [*runpy]:\n        pass\n',
        'match {}:\n    case {**runpy}:\n        pass\n',
        'from runpy import run_path\nrun_path("scripts/extra_flow_helper.py")\n',
        'import runpy as loader\nloader.run_path("scripts/extra_flow_helper.py")\n',
        'from importlib import import_module\nimport_module("extra_flow_helper")\n',
        'loader = runpy.run_path\nloader("scripts/extra_flow_helper.py")\n',
        'getattr(runpy, "run_path")("scripts/extra_flow_helper.py")\n',
    ):
        helper.write_text(original + "\n" + added, encoding="utf-8")
        with pytest.raises(ValueError, match="flow_renderer_import_drift"):
            INVENTORY.flow_renderer_python_imports()


def test_flow_renderer_subgraph_fails_closed_on_edge_and_compose_drift(
    tmp_path, monkeypatch
) -> None:
    paths = {
        *(entry["path"] for entry in INVENTORY.flow_renderer_subgraph_inputs()),
        "rust/crates/flow-acceptance/tests/support/flow_rendered_selection.rs",
    }
    for path in paths:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / path, target)
    monkeypatch.setattr(INVENTORY, "ROOT", tmp_path)
    assert len(INVENTORY.flow_renderer_subgraph_inputs()) == 22

    helper = tmp_path / "scripts/test_beta_application_image_compose.py"
    original = helper.read_text(encoding="utf-8")
    helper.write_text(original.replace("import runpy\n", "", 1), encoding="utf-8")
    with pytest.raises(ValueError, match="flow_renderer_import_drift"):
        INVENTORY.flow_renderer_python_imports()
    helper.write_text(original, encoding="utf-8")

    shadow = tmp_path / "scripts/json.py"
    shadow.write_text("# test shadow\n", encoding="utf-8")
    with pytest.raises(ValueError, match="flow_renderer_import_drift"):
        INVENTORY.flow_renderer_python_imports()
    shadow.unlink()
    extension = tmp_path / (
        "scripts/json" + INVENTORY.importlib.machinery.EXTENSION_SUFFIXES[0]
    )
    extension.write_bytes(b"test shadow")
    with pytest.raises(ValueError, match="flow_renderer_import_drift"):
        INVENTORY.flow_renderer_python_imports()
    extension.unlink()

    helper.write_text(
        original + '\nrunpy.run_path(str(ROOT / "scripts/new_helper.py"))\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY._flow_renderer_runpy_edges("scripts/test_beta_application_image_compose.py")
    helper.write_text(original, encoding="utf-8")

    selfhost = tmp_path / "scripts/test_selfhost_native_owner_compose.py"
    original = selfhost.read_text(encoding="utf-8")
    selfhost.write_text(
        original.replace(
            'runpy.run_path(str(ROOT / "scripts/test_conformance_native_compose.py"))',
            'runpy.run_path(str(ROOT / "scripts/test_base_native_issuance_compose.py"))',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()
    selfhost.write_text(original, encoding="utf-8")

    configuration = tmp_path / "scripts/test_conformance_native_compose.py"
    original = configuration.read_text(encoding="utf-8")
    configuration.write_text(
        original.replace(
            '"rust/services/issuance/src/config.rs"',
            '"rust/services/issuance/src/other_config.rs"',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()
    configuration.write_text(original, encoding="utf-8")

    owner = tmp_path / "scripts/test_base_native_issuance_compose.py"
    original = owner.read_text(encoding="utf-8")
    owner.write_text(
        original.replace(
            "    return result\n",
            '    result.append(ROOT / "docker-compose.extra.yml")\n    return result\n',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()
    owner.write_text(original, encoding="utf-8")

    owner.write_text(
        original.replace(
            'PROFILE = "docker-compose.profile.issuance-native.yml"',
            'PROFILE = "docker-compose.other.yml"',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()
    owner.write_text(original, encoding="utf-8")

    model = tmp_path / "docker-compose.profile.issuance-native.yml"
    original = model.read_text(encoding="utf-8")
    model.write_text(
        original.replace(
            "file: docker-compose.service.issuance-native-runtime.yml",
            "file: docker-compose.other.yml",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()
    model.write_text(original, encoding="utf-8")

    model.write_text(
        original.replace(
            "  issuance-native:\n",
            "  unexpected:\n"
            "    extends:\n"
            "      file: docker-compose.other.yml\n"
            "      service: issuance-native\n"
            "  issuance-native:\n",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()
    model.write_text(original, encoding="utf-8")

    model.write_text(
        original.replace(
            "  issuance-native:\n",
            "  unexpected:\n"
            "    extends :\n"
            "      file: docker-compose.other.yml\n"
            "      service: issuance-native\n"
            "  issuance-native:\n",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()
    model.write_text(original, encoding="utf-8")

    model.write_text(
        original + "\ninclude:\n  - docker-compose.other.yml\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY._flow_compose_edges("docker-compose.profile.issuance-native.yml")
    model.write_text(original, encoding="utf-8")

    model.write_text("services: [private-marker\n", encoding="utf-8")
    with pytest.raises(ValueError) as malformed:
        INVENTORY._flow_compose_edges("docker-compose.profile.issuance-native.yml")
    assert str(malformed.value) == "flow_renderer_subgraph_drift"
    assert "private-marker" not in str(malformed.value)
    model.write_text(original, encoding="utf-8")

    renderer = tmp_path / "scripts/render_flow_native_runtime_fixture.py"
    original = renderer.read_text(encoding="utf-8")
    renderer.write_text(
        original.replace(
            "ROOT = Path(__file__).resolve().parents[1]",
            "ROOT = Path(__file__).resolve().parents[2]",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_source_drift"):
        INVENTORY.flow_rendered_first_hop_inputs()
    renderer.write_text(original, encoding="utf-8")

    renderer.write_text(
        original.replace(
            'BASE = runpy.run_path',
            'ROOT = Path.cwd()\nBASE = runpy.run_path',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY._flow_renderer_runpy_edges(
            "scripts/render_flow_native_runtime_fixture.py"
        )
    renderer.write_text(original, encoding="utf-8")

    renderer.write_text(
        original.replace(
            'BASE["source"]("docker-compose.base.yml")',
            'BASE["source"]("docker-compose.other.yml")',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="flow_renderer_subgraph_drift"):
        INVENTORY.flow_renderer_subgraph_inputs()


def test_flow_inventory_real_nocapture_child_stdout_and_failure_guards(
    tmp_path, monkeypatch, real_obligation_harness, capsys
) -> None:
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    original_artifact_identity = INVENTORY.artifact_identity
    monkeypatch.setattr(INVENTORY, "artifact_identity", lambda *args, **kwargs: {})
    monkeypatch.setattr(INVENTORY, "verify_flow_roster", lambda *_args: None)
    for item in INVENTORY.obligation("flow_acceptance")[2]:
        monkeypatch.setenv(item["name"], "private-runtime-value")
    monkeypatch.setenv("MARTY_PLATFORM_SCHEMA_TEST", "1")
    binary = str(real_obligation_harness)
    command = [binary, "happy", "--exact", "--nocapture", "--test-threads=4"]
    assert INVENTORY.run_contract("flow_acceptance", command, "flow-pr") == 0
    output = capsys.readouterr().out
    record = next(
        json.loads(line.removeprefix(INVENTORY.PREFIX))
        for line in output.splitlines()
        if line.startswith(INVENTORY.PREFIX)
    )
    assert record["gate"] == "test-rust-services/flow"
    assert record["owner"] == INVENTORY.FLOW_OWNERS["flow-pr"]
    assert record["selected"] == record["executed"] == ["happy"]
    assert record["observed_cases"] == [{"name": "happy", "outcome": "ok"}]
    assert record["observed_first_hop_source_inputs"] == (
        INVENTORY.flow_rendered_first_hop_inputs()
    )
    assert record["observed_renderer_subgraph_source_inputs"] == (
        INVENTORY.flow_renderer_subgraph_inputs()
    )
    assert record["observed_renderer_python_imports"] == (
        INVENTORY.flow_renderer_python_imports()
    )
    assert record["observed_first_hop_rust_source_inputs"] == (
        INVENTORY.acceptance_rust_first_hop_inputs("flow_acceptance")
    )
    assert record["transitive_source_closure"] == "incomplete"
    assert "child-inherited-stdout" in output
    assert "private-runtime-value" not in json.dumps(record)
    monkeypatch.setenv("MARTY_PLATFORM_SCHEMA_TEST", "0")
    assert INVENTORY.run_contract("flow_acceptance", command, "flow-pr") != 0
    assert "missing_published_schema_gate" in capsys.readouterr().out
    monkeypatch.setenv("MARTY_PLATFORM_SCHEMA_TEST", "1")
    assert INVENTORY.run_contract("flow_acceptance", command, "contracts") != 0
    assert "invalid_dispatch_owner" in capsys.readouterr().out
    monkeypatch.setenv("MARTY_LIBTEST_FORCE_FAILURE", "1")
    failing = [
        binary,
        "fixture_case_extra",
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=4",
    ]
    assert INVENTORY.run_contract("flow_acceptance", failing, "flow-pr") != 0
    assert '"failed":1' in capsys.readouterr().out
    monkeypatch.delenv("MARTY_LIBTEST_FORCE_FAILURE")
    monkeypatch.setattr(INVENTORY, "artifact_identity", original_artifact_identity)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    assert INVENTORY.run_contract("flow_acceptance", command, "flow-pr") != 0
    assert "inventory_io_or_metadata_error" in capsys.readouterr().out


def test_flow_inventory_nested_libtest_summary_stays_owned(
    tmp_path, monkeypatch, capsys
) -> None:
    rustc = shutil.which("rustc")
    if rustc is None:
        pytest.skip("rustc unavailable for the nested libtest protocol check")
    binary = tmp_path / ("nested.exe" if os.name == "nt" else "nested")
    build = subprocess.run(
        [
            rustc,
            "--test",
            str(ROOT / "tests/fixtures/rust_flow_nested_obligation_harness.rs"),
            "-o",
            str(binary),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(INVENTORY, "artifact_identity", lambda *args, **kwargs: {})
    monkeypatch.setattr(INVENTORY, "verify_flow_roster", lambda *_args: None)
    for item in INVENTORY.obligation("flow_acceptance")[2]:
        monkeypatch.setenv(item["name"], "owned-fixture")
    monkeypatch.setenv("MARTY_PLATFORM_SCHEMA_TEST", "1")
    assert (
        INVENTORY.run_contract(
            "flow_acceptance",
            [
                str(binary),
                "nested_parent",
                "--exact",
                "--nocapture",
                "--test-threads=4",
            ],
            "flow-pr",
        )
        == 0
    )
    output = capsys.readouterr().out
    assert output.count("test result: ok.") == 1
    record = next(
        json.loads(line.removeprefix(INVENTORY.PREFIX))
        for line in output.splitlines()
        if line.startswith(INVENTORY.PREFIX)
    )
    assert record["selected"] == record["executed"] == ["nested_parent"]
    assert "captured nested libtest child" in output
    assert "owned child diagnostic" not in output


def test_selfhost_inventory_binds_exact_owner_and_direct_inputs() -> None:
    package, target, inputs = INVENTORY.obligation("selfhost_acceptance")
    assert (package, target) == (
        "marty-selfhost-acceptance",
        "selfhost_public_image_contract",
    )
    assert INVENTORY.libtest_harness(package, target)["manifest"] == (
        "rust/crates/selfhost-acceptance/Cargo.toml"
    )
    assert {item["name"] for item in inputs} == {
        "MARTY_PLATFORM_SCHEMA_TEST",
        "MARTY_PLATFORM_TEST_POSTGRES_IMAGE",
        "MARTY_SELFHOST_TEST_IMAGE",
        "MARTY_SELFHOST_TEST_REVISION",
        "MARTY_SELFHOST_TEST_PACKAGER_BINARY",
        "MARTY_SELFHOST_BUNDLE_TEST_COMPOSE",
    }
    assert all(item["consumer"] == package for item in inputs)
    sources = INVENTORY.selfhost_source_inputs("selfhost")
    assert {entry["path"] for entry in sources} == {
        "contracts/platform-test-database.json",
        "scripts/ci/pull-pinned-dockerhub-image.sh",
        "scripts/ci/run-selfhost-acceptance-contracts.sh",
    }
    assert all(entry["sha256"] == INVENTORY.digest(ROOT / entry["path"]) for entry in sources)


def test_selfhost_inventory_real_outer_libtest_and_fail_closed(
    tmp_path, monkeypatch, capsys
) -> None:
    rustc = shutil.which("rustc")
    if rustc is None:
        pytest.skip("rustc unavailable for the selfhost libtest protocol check")
    binary = tmp_path / (
        "selfhost-harness.exe" if os.name == "nt" else "selfhost-harness"
    )
    build = subprocess.run(
        [
            rustc,
            "--test",
            str(ROOT / "tests/fixtures/rust_selfhost_obligation_harness.rs"),
            "-o",
            str(binary),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(INVENTORY, "artifact_identity", lambda *args, **kwargs: {})
    for item in INVENTORY.obligation("selfhost_acceptance")[2]:
        monkeypatch.setenv(item["name"], "private-runtime-value")
    monkeypatch.setenv("MARTY_PLATFORM_SCHEMA_TEST", "1")
    monkeypatch.setenv("MARTY_SELFHOST_TEST_IMAGE", "sha256:" + "a" * 64)
    monkeypatch.setenv("MARTY_SELFHOST_TEST_REVISION", "b" * 40)
    packager = tmp_path / "packager"
    compose = tmp_path / "compose"
    packager.write_bytes(b"owned test packager")
    compose.write_bytes(b"owned test renderer")
    monkeypatch.setenv("MARTY_SELFHOST_TEST_PACKAGER_BINARY", str(packager))
    monkeypatch.setenv("MARTY_SELFHOST_BUNDLE_TEST_COMPOSE", str(compose))
    command = [str(binary), "--nocapture", "--test-threads=4"]
    assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") == 0
    output = capsys.readouterr().out
    record = next(
        json.loads(line.removeprefix(INVENTORY.PREFIX))
        for line in output.splitlines()
        if line.startswith(INVENTORY.PREFIX)
    )
    assert record["gate"] == "test-rust-services/selfhost"
    assert record["owner"] == INVENTORY.SELFHOST_OWNER
    assert len(record["selected"]) == 17
    assert record["selected"] == record["executed"]
    assert record["passed"] == 17 and record["failed"] == 0
    assert record["configured_input_identities"] == {
        "image_id": "sha256:" + "a" * 64,
        "source_revision": "b" * 40,
        "packager_sha256": INVENTORY.digest(packager),
        "compose_sha256": INVENTORY.digest(compose),
    }
    assert record["observed_first_hop_rust_source_inputs"] == (
        INVENTORY.acceptance_rust_first_hop_inputs("selfhost_acceptance")
    )
    assert record["transitive_source_closure"] == "incomplete"
    assert output.count("test result: ok.") == 1
    assert "nested child summary captured" in output
    assert "private-runtime-value" not in json.dumps(record)
    for cardinality, ignored in [(12, set()), (16, set()), (18, set()), (17, {"case17"})]:
        names = {f"case{number:02d}" for number in range(1, cardinality + 1)}
        with monkeypatch.context() as scoped:
            scoped.setattr(
                INVENTORY,
                "expected_cases",
                lambda *_args, **_kwargs: (names, ignored),
            )
            assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") != 0
        rejected = capsys.readouterr().out
        refusal = next(
            json.loads(line.removeprefix(INVENTORY.PREFIX))
            for line in rejected.splitlines()
            if line.startswith(INVENTORY.PREFIX)
        )
        assert refusal["reason"] == "selfhost_selection_drift"
        assert "selected" not in refusal
        assert "observed_cases" not in refusal
        assert "test result:" not in rejected
    assert INVENTORY.run_contract("selfhost_acceptance", command, "canvas") != 0
    assert '"reason":"invalid_dispatch_owner"' in capsys.readouterr().out
    packager.write_bytes(b"mutated owned test packager")
    assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") == 0
    assert (
        f'"packager_sha256":"{INVENTORY.digest(packager)}"' in capsys.readouterr().out
    )
    monkeypatch.setenv("MARTY_SELFHOST_TEST_IMAGE", "mutable:latest")
    assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") != 0
    assert "invalid_selfhost_image_id" in capsys.readouterr().out
    monkeypatch.setenv("MARTY_SELFHOST_TEST_IMAGE", "sha256:" + "a" * 64)
    monkeypatch.setenv("MARTY_SELFHOST_TEST_REVISION", "mutable-main")
    assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") != 0
    assert "invalid_selfhost_revision" in capsys.readouterr().out
    monkeypatch.setenv("MARTY_SELFHOST_TEST_REVISION", "b" * 40)
    monkeypatch.setenv("MARTY_SELFHOST_TEST_PACKAGER_BINARY", str(tmp_path / "absent"))
    assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") != 0
    assert "invalid_selfhost_binary" in capsys.readouterr().out
    monkeypatch.setenv("MARTY_SELFHOST_TEST_PACKAGER_BINARY", str(packager))
    assert INVENTORY.run_contract("selfhost_acceptance", command, "contracts") != 0
    assert "invalid_dispatch_owner" in capsys.readouterr().out
    assert (
        INVENTORY.run_contract(
            "selfhost_acceptance",
            [str(binary), "case01", "--exact", "--nocapture"],
            "selfhost",
        )
        != 0
    )
    assert "selfhost_selection_drift" in capsys.readouterr().out
    monkeypatch.setenv("MARTY_SELFHOST_SYNTHETIC_FAIL", "1")
    assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") != 0
    assert '"failed":1' in capsys.readouterr().out
    monkeypatch.delenv("MARTY_SELFHOST_SYNTHETIC_FAIL")
    monkeypatch.setenv("MARTY_PLATFORM_SCHEMA_TEST", "0")
    assert INVENTORY.run_contract("selfhost_acceptance", command, "selfhost") != 0
    assert "missing_published_schema_gate" in capsys.readouterr().out


def test_selfhost_runner_keeps_roster_preflight_and_evidence_call_site() -> None:
    source = SELFHOST_RUNNER.read_text(encoding="utf-8")
    assert source.count('require_selfhost_tests "$("$selfhost_executable" --list)"') == 1
    assert source.index('require_selfhost_tests "$(') < source.index('pull-pinned-dockerhub-image.sh')
    assert source.index('pull-pinned-dockerhub-image.sh') < source.index('--name selfhost_acceptance --owner selfhost --')
    assert source.count('"$selfhost_executable" --nocapture --test-threads=4') == 1
    assert "17 passed; 0 failed; 0 ignored;" in source



@pytest.mark.skipif(os.name != "posix", reason="POSIX process groups are the CI owner")
def test_obligation_wrapper_reaps_owned_harness_and_descendant(tmp_path) -> None:
    signum = signal.SIGTERM
    rustc = shutil.which("rustc")
    if rustc is None:
        pytest.skip("rustc unavailable for the signal-ownership probe")
    binary = tmp_path / "signal-harness"
    build = subprocess.run(
        [
            rustc,
            "--test",
            str(ROOT / "tests/fixtures/rust_obligation_signal_harness.rs"),
            "-o",
            str(binary),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    temporary = tmp_path / "owned-temporary"
    temporary.mkdir()
    environment = os.environ.copy()
    environment.pop("RUNNER_TEMP", None)
    environment.pop("GITHUB_ACTIONS", None)
    environment.update(
        TMPDIR=str(temporary),
        MARTY_TEST_REDIS_URL="redis://owned-test-only",
        MARTY_TEST_REDIS_DISPOSABLE_NONCE="owned-test-sentinel",
        MARTY_SIGNAL_PID_DIR=str(tmp_path),
        MARTY_SIGNAL_PYTHON=sys.executable,
    )
    wrapper = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "scripts/ci/rust_db_obligations.py"),
            "--name",
            "issuer_profile",
            "--",
            str(binary),
            "holding",
            "--exact",
            "--test-threads=1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )
    try:
        deadline = time.monotonic() + 10
        while not (tmp_path / "descendant.pid").is_file():
            assert wrapper.poll() is None, (
                "wrapper exited before owned descendant started"
            )
            assert time.monotonic() < deadline, "owned descendant did not start"
            time.sleep(0.05)
        pids = [
            int((tmp_path / name).read_text())
            for name in ("harness.pid", "descendant.pid")
        ]
        os.kill(wrapper.pid, signum)
        stdout, _stderr = wrapper.communicate(timeout=15)
        assert wrapper.returncode == 128 + signum
        records = [
            json.loads(line.removeprefix(INVENTORY.PREFIX))
            for line in stdout.splitlines()
            if line.startswith(INVENTORY.PREFIX)
        ]
        assert len(records) == 1
        assert records[0]["status"] == "failed"
        assert records[0]["reason"] == "interrupted"
        assert records[0]["command_status"] == 128 + signum
        observed_signal = tmp_path / "received-signal"
        assert observed_signal.is_file()
        assert observed_signal.read_text() == str(signum)
        for pid in pids:
            state = Path(f"/proc/{pid}/stat")
            deadline = time.monotonic() + 3
            while state.exists() and state.read_text().split()[2] != "Z":
                assert time.monotonic() < deadline, (
                    f"owned process {pid} survived cancellation"
                )
                time.sleep(0.05)
        assert not list(temporary.glob("marty-libtest-results-*"))
    finally:
        if wrapper.poll() is None:
            wrapper.kill()
            wrapper.communicate(timeout=5)


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal ownership is the CI owner")
def test_obligation_signal_during_spawn_still_settles_assigned_child(
    tmp_path, monkeypatch
) -> None:
    import io

    settled = []

    class Child:
        def __init__(self, *_args, **_kwargs):
            self.stdout = io.BytesIO()
            handler = signal.getsignal(signal.SIGTERM)
            assert callable(handler)
            handler(signal.SIGTERM, None)

        def poll(self):
            return None

    monkeypatch.setattr(INVENTORY, "spawn_harness", Child)
    monkeypatch.setattr(
        INVENTORY,
        "settle_owned_child",
        lambda child, initial_signal: settled.append((child, initial_signal)),
    )
    evidence = {}
    with pytest.raises(INVENTORY.HarnessInterrupted):
        INVENTORY.run_owned_harness(["fake"], tmp_path / "log", evidence)
    assert len(settled) == 1
    assert settled[0][1] == signal.SIGTERM
    assert evidence["command_status"] == 143


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal ownership is the CI owner")
def test_obligation_sigint_after_spawn_settles_owned_child(tmp_path, monkeypatch) -> None:
    import io

    class Output(io.BytesIO):
        def read1(self, _size):
            signal.raise_signal(signal.SIGINT)
            raise AssertionError("the harness must stop reading on SIGINT")

    class Child:
        stdout = Output()

    child = Child()
    settled = []
    previous_handler = signal.getsignal(signal.SIGINT)
    monkeypatch.setattr(INVENTORY, "spawn_harness", lambda *args, **kwargs: child)
    monkeypatch.setattr(
        INVENTORY,
        "settle_owned_child",
        lambda owned, initial_signal: settled.append((owned, initial_signal)),
    )
    evidence = {}
    with pytest.raises(INVENTORY.HarnessInterrupted) as interrupted:
        INVENTORY.run_owned_harness(["fake"], tmp_path / "log", evidence)
    assert interrupted.value.signum == signal.SIGINT
    assert settled == [(child, signal.SIGINT)]
    assert evidence["command_status"] == 128 + signal.SIGINT
    assert child.stdout.closed
    assert signal.getsignal(signal.SIGINT) is previous_handler


@pytest.mark.parametrize("child_status", [0, 7])
def test_db_inventory_preserves_child_failure_and_saves_observed_outcomes(
    tmp_path, monkeypatch, capsys, child_status
) -> None:
    import io

    class Child:
        stdout = io.BytesIO(b"test happy ... FAILED\n")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self):
            return child_status

        def poll(self):
            return child_status

    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("MARTY_TEST_REDIS_URL", "private-credential-value")
    monkeypatch.setenv("MARTY_TEST_REDIS_DISPOSABLE_NONCE", "owned-test-sentinel")
    monkeypatch.setattr(INVENTORY, "artifact_identity", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        INVENTORY, "expected_cases", lambda *args, **kwargs: ({"happy"}, set())
    )
    result_paths = []

    def fake_child(command, **kwargs):
        result_log = Path(command[command.index("--logfile") + 1])
        result_log.write_text("failed happy\n", encoding="utf-8")
        result_paths.append(result_log)
        return Child()

    monkeypatch.setattr(INVENTORY, "spawn_harness", fake_child)
    assert INVENTORY.run_contract("issuer_profile", ["harness"]) == (child_status or 1)
    evidence = json.loads(
        (tmp_path / "rust-build-evidence" / INVENTORY.EVIDENCE_NAME).read_text()
    )
    assert evidence["status"] == "failed"
    assert evidence["command_status"] == child_status
    assert evidence["observed_cases"] == [{"name": "happy", "outcome": "FAILED"}]
    assert evidence["reason"] == "missing_or_ambiguous_libtest_summary"
    assert "private-credential-value" not in capsys.readouterr().out
    assert all(not path.parent.exists() for path in result_paths)


@pytest.fixture(scope="module")
def real_obligation_harness(tmp_path_factory):
    rustc = shutil.which("rustc")
    if rustc is None:
        pytest.skip("rustc unavailable for the real libtest protocol check")
    directory = tmp_path_factory.mktemp("libtest-obligation")
    binary = directory / ("harness.exe" if os.name == "nt" else "harness")
    build = subprocess.run(
        [
            rustc,
            "--test",
            str(ROOT / "tests/fixtures/rust_obligation_harness.rs"),
            "-o",
            str(binary),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    return binary


@pytest.mark.parametrize(
    "arguments,selected,ignored",
    [
        ([], {"happy", "happy_extra"}, {"fixture_case", "fixture_case_extra"}),
        (["--ignored"], {"fixture_case", "fixture_case_extra"}, set()),
        (
            ["--include-ignored"],
            {"happy", "happy_extra", "fixture_case", "fixture_case_extra"},
            set(),
        ),
        (["happy"], {"happy", "happy_extra"}, set()),
        (["happy", "--exact"], {"happy"}, set()),
        (["fixture_case", "--ignored", "--exact"], {"fixture_case"}, set()),
        (["fixture_case", "--exact"], set(), {"fixture_case"}),
    ],
)
def test_db_inventory_agrees_with_real_libtest_ignored_and_filter_selection(
    tmp_path, real_obligation_harness, arguments, selected, ignored
) -> None:
    executable = str(real_obligation_harness)
    actual_selected, actual_ignored = INVENTORY.expected_cases(executable, arguments)
    assert actual_selected == selected
    assert actual_ignored == ignored
    result_log = tmp_path / "libtest-results.log"
    run = subprocess.run(
        [
            executable,
            *arguments,
            "--test-threads=1",
            "--format",
            "pretty",
            "--color",
            "never",
            "--logfile",
            str(result_log),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    evidence = INVENTORY.verify_execution(
        run.stdout.splitlines(), result_log.read_text().splitlines(), selected, ignored
    )
    assert evidence["executed"] == sorted(selected)
    assert evidence["ignored"] == sorted(ignored)
    if "happy" in selected:
        assert '"diagnostic":"direct-stdout"' in run.stdout
        assert "child-inherited-stdout" in run.stdout
        assert "test happy ... ok" not in run.stdout














@pytest.mark.parametrize(
    ("name", "fixture"),
    (
        (
            "flow_acceptance",
            "rust/services/issuance/tests/support/platform_test_database.rs",
        ),
        (
            "selfhost_acceptance",
            "rust/acceptance/support/owned_cleanup.rs",
        ),
    ),
)
def test_acceptance_rust_first_hop_inputs_record_exact_source_hashes(name, fixture) -> None:
    inputs = INVENTORY.acceptance_rust_first_hop_inputs(name)
    paths = [item["path"] for item in inputs]
    assert paths == sorted(set(paths))
    assert INVENTORY.ACCEPTANCE_RUST_TEST_SOURCES[name] in paths
    assert fixture in paths
    if name == "selfhost_acceptance":
        assert {
            "rust/Cargo.lock",
            "rust/Cargo.toml",
            "rust/crates/selfhost-acceptance/Cargo.toml",
        } <= set(paths)
    if name == "canvas_composition_acceptance":
        assert {
            "rust/services/issuance/tests/support/bounded_fixture_command.rs",
            "rust/services/issuance/tests/support/bounded_fixture_command_tests.rs",
            "rust/services/issuance/tests/support/platform_test_database.rs",
            "rust/services/issuance/tests/support/canvas_published_database_diagnostic_tests.rs",
        } <= set(paths)
    assert all(
        item["sha256"] == INVENTORY.digest(ROOT / item["path"]) for item in inputs
    )


@pytest.mark.parametrize(
    ("original", "changed"),
    (
        ('optional = true', 'optional = false'),
        ('["dep:marty-selfhost-bundle"]', '[]'),
        ('["acceptance-support"]', '[]'),
        ('required-features = ["published-image"]', 'required-features = []'),
        ('[dev-dependencies]', '[dev-dependencies]\n'
         'marty-selfhost-bundle = { workspace = true }'),
    ),
)
def test_selfhost_acceptance_rejects_mismatched_feature_wiring(
    tmp_path, monkeypatch, original, changed
) -> None:
    source_path = INVENTORY.ACCEPTANCE_RUST_TEST_SOURCES["selfhost_acceptance"]
    manifest_path = "rust/crates/selfhost-acceptance/Cargo.toml"
    for relative in (source_path, manifest_path, "rust/Cargo.toml", "rust/Cargo.lock"):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / relative).read_bytes())
    manifest = tmp_path / manifest_path
    text = manifest.read_text(encoding="utf-8")
    assert text.count(original) == 1
    manifest.write_text(text.replace(original, changed), encoding="utf-8")
    monkeypatch.setattr(INVENTORY, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="acceptance_rust_source_input_drift") as error:
        INVENTORY.acceptance_rust_first_hop_inputs("selfhost_acceptance")
    assert str(error.value.__cause__) == "unrecognized packager acceptance feature"


def test_selfhost_acceptance_rejects_mismatched_platform_lock(tmp_path, monkeypatch) -> None:
    source_path = INVENTORY.ACCEPTANCE_RUST_TEST_SOURCES["selfhost_acceptance"]
    for relative in (
        source_path,
        "rust/crates/selfhost-acceptance/Cargo.toml",
        "rust/Cargo.toml",
        "rust/Cargo.lock",
    ):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / relative).read_bytes())
    lock = tmp_path / "rust/Cargo.lock"
    text, changes = re.subn(
        r'(git\+https://github\.com/ElevenID/platform\?rev=[0-9a-f]{40}#)[0-9a-f]{40}',
        lambda match: match[1] + "0" * 40,
        lock.read_text(encoding="utf-8"),
        count=1,
    )
    assert changes == 1
    lock.write_text(text, encoding="utf-8")
    monkeypatch.setattr(INVENTORY, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="acceptance_rust_source_input_drift"):
        INVENTORY.acceptance_rust_first_hop_inputs("selfhost_acceptance")


@pytest.mark.parametrize(
    "source_content",
    (
        '#[path = concat!("private-", "fixture.rs")]\nmod fixture;\n',
        'include!(concat!("private-", "fixture.rs"));\n',
    ),
)
def test_acceptance_rust_first_hop_inputs_reject_unrecognized_import(
    tmp_path, monkeypatch, source_content
) -> None:
    source_path = INVENTORY.ACCEPTANCE_RUST_TEST_SOURCES["selfhost_acceptance"]
    source = tmp_path / source_path
    source.parent.mkdir(parents=True)
    source.write_text(source_content, encoding="utf-8")
    manifest = source.parent.parent / "Cargo.toml"
    manifest.write_text(
        '[package]\nname = "marty-selfhost-acceptance"\n'
        '[[test]]\nname = "canvas_published_worker_contract"\n'
        'path = "tests/canvas_published_worker_contract.rs"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(INVENTORY, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="acceptance_rust_source_input_drift") as error:
        INVENTORY.acceptance_rust_first_hop_inputs("selfhost_acceptance")
    assert "private-" not in str(error.value)










@pytest.mark.parametrize(
    "lines,results,reason",
    [
        (
            [
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            ],
            ["ok other"],
            "selected_executed_mismatch",
        ),
        ([], ["ok happy", "ok happy"], "duplicate_executed_case"),
        ([], ["ok happy"], "missing_or_ambiguous_libtest_summary"),
        (
            [
                "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            ],
            ["ok happy"],
            "selected_executed_mismatch",
        ),
        (
            [
                "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            ],
            ["ignored happy"],
            "selected_executed_mismatch",
        ),
        ([], ["private-runtime-value"], "unrecognized_libtest_result"),
    ],
)
def test_db_inventory_rejects_incomplete_or_inconsistent_execution(
    lines, results, reason
) -> None:
    with pytest.raises(ValueError, match=reason):
        INVENTORY.verify_execution(lines, results, {"happy"}, set())


def test_db_inventory_discards_ignored_reason_values() -> None:
    cases = INVENTORY.case_results(
        ["ignored: credential-sentinel fixture_case", "ok happy"]
    )
    assert cases == {"fixture_case": "ignored", "happy": "ok"}
    assert "credential-sentinel" not in json.dumps(cases)


def test_db_inventory_missing_result_log_fails_closed_and_cleans_temp_directory(
    tmp_path, monkeypatch
) -> None:
    import io

    class Child:
        stdout = io.BytesIO(
            b"test happy ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self):
            return 0

        def poll(self):
            return 0

    result_paths = []

    def fake_child(command, **kwargs):
        result_paths.append(Path(command[command.index("--logfile") + 1]))
        return Child()

    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("MARTY_TEST_REDIS_URL", "owned-fixture")
    monkeypatch.setenv("MARTY_TEST_REDIS_DISPOSABLE_NONCE", "owned-test-sentinel")
    monkeypatch.setattr(INVENTORY, "artifact_identity", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        INVENTORY, "expected_cases", lambda *args, **kwargs: ({"happy"}, set())
    )
    monkeypatch.setattr(INVENTORY, "spawn_harness", fake_child)
    assert INVENTORY.run_contract("issuer_profile", ["harness"]) == 1
    evidence = json.loads(
        (tmp_path / "rust-build-evidence" / INVENTORY.EVIDENCE_NAME).read_text()
    )
    assert evidence["reason"] == "missing_libtest_result_log"
    assert evidence["status"] == "failed"
    assert all(not path.parent.exists() for path in result_paths)


def test_db_inventory_records_real_failed_case_without_repeating_it(
    tmp_path, monkeypatch, real_obligation_harness, capsys
) -> None:
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("MARTY_TEST_REDIS_URL", "owned-fixture")
    monkeypatch.setenv("MARTY_TEST_REDIS_DISPOSABLE_NONCE", "owned-test-sentinel")
    monkeypatch.setenv("MARTY_LIBTEST_FORCE_FAILURE", "1")
    assert (
        INVENTORY.run_contract(
            "issuer_profile",
            [
                str(real_obligation_harness),
                "fixture_case_extra",
                "--ignored",
                "--exact",
                "--test-threads=1",
            ],
        )
        != 0
    )
    record = next(
        json.loads(line.removeprefix(INVENTORY.PREFIX))
        for line in capsys.readouterr().out.splitlines()
        if line.startswith(INVENTORY.PREFIX)
    )
    assert record["status"] == "failed"
    assert record["command_status"] != 0
    assert record["failed"] == 1
    assert record["executed"] == ["fixture_case_extra"]
    assert record["observed_cases"] == [
        {"name": "fixture_case_extra", "outcome": "FAILED"}
    ]


def test_db_inventory_is_run_bound_and_excludes_runtime_values(
    tmp_path, monkeypatch, real_obligation_harness, capsys
) -> None:
    executable = real_obligation_harness
    metadata = {
        "reason": "compiler-artifact",
        "package_id": "path+file:///checkout#marty-signing-keys@0.1.0",
        "target": {"kind": ["test"], "name": "issuer_profile_storage_contract"},
        "executable": str(executable),
        "features": ["default"],
    }
    (tmp_path / "rust-test-artifacts.json").write_text(json.dumps(metadata) + "\n")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    for key, value in zip(INVENTORY.RUN_IDENTITY, ("123", "2", "contracts", "a" * 40)):
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("MARTY_TEST_REDIS_URL", "redis://secret-value-never-recorded")
    monkeypatch.setenv("MARTY_TEST_REDIS_DISPOSABLE_NONCE", "sentinel-value-never-recorded")
    assert (
        INVENTORY.run_contract("issuer_profile", [str(executable), "happy", "--exact"])
        == 0
    )
    output = tmp_path / "rust-build-evidence" / INVENTORY.EVIDENCE_NAME
    record = json.loads(output.read_text())
    assert record["selected"] == record["executed"] == ["happy"]
    assert record["target"] == metadata["target"]["name"]
    assert record["package"] == "marty-signing-keys"
    assert record["run"] == dict(
        zip(INVENTORY.RUN_IDENTITY, ("123", "2", "contracts", "a" * 40))
    )
    assert record["executable_sha256"] == INVENTORY.digest(executable)
    assert record["compiler_artifacts_sha256"] == INVENTORY.digest(
        tmp_path / "rust-test-artifacts.json"
    )
    assert record["runtime_inputs"][0]["name"] == "MARTY_TEST_REDIS_URL"
    assert record["runtime_inputs"][0]["owner"] == INVENTORY.RUNNER_OWNER
    assert record["runtime_inputs"][1]["name"] == "MARTY_TEST_REDIS_DISPOSABLE_NONCE"
    assert "sentinel-value-never-recorded" not in output.read_text()
    assert (
        "secret-value-never-recorded"
        not in output.read_text() + capsys.readouterr().out
    )
    assert (
        INVENTORY.run_contract("issuer_profile", [str(executable), "absent", "--exact"])
        != 0
    )
    assert (
        json.loads(output.read_text().splitlines()[-1])["reason"]
        == "zero_selected_tests"
    )
    assert (
        INVENTORY.run_contract("issuer_profile", [str(executable), "--payload=secret"])
        != 0
    )
    assert "--payload=secret" not in output.read_text()
    for threads in ("--test-threads=thread-credential-value", "--test-threads=0"):
        assert INVENTORY.run_contract("issuer_profile", [str(executable), threads]) != 0
        assert threads not in output.read_text() + capsys.readouterr().out


def test_db_inventory_rejects_stale_foreign_ambiguous_or_missing_artifacts(
    tmp_path, monkeypatch, real_obligation_harness
) -> None:
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    executable = real_obligation_harness
    record = {
        "reason": "compiler-artifact",
        "package_id": "path+file:///checkout#marty-signing-keys@0.1.0",
        "target": {"kind": ["test"], "name": "registry_storage_contract"},
        "executable": str(executable),
    }
    artifact_file = tmp_path / "rust-test-artifacts.json"
    for records in (
        [],
        [dict(record, executable=str(tmp_path / "old-build"))],
        [dict(record, package_id="path+file:///checkout#foreign@0.1.0")],
        [dict(record, target={"kind": ["test"], "name": "document_storage_contract"})],
        [record, dict(record, executable=str(tmp_path / "another-build"))],
    ):
        artifact_file.write_text("".join(json.dumps(value) + "\n" for value in records))
        with pytest.raises(ValueError):
            INVENTORY.artifact_identity(
                executable, "marty-signing-keys", "registry_storage_contract"
            )
    artifact_file.write_text(json.dumps(record) + "\n")
    assert (
        INVENTORY.artifact_identity(
            executable, "marty-signing-keys", "registry_storage_contract"
        )["provenance"]
        == "same_run_compiler_artifact"
    )
    copied = tmp_path / "readable-contract-alias"
    shutil.copyfile(executable, copied)
    assert (
        INVENTORY.artifact_identity(
            copied, "marty-signing-keys", "registry_storage_contract"
        )["binding"]
        == "byte_identical_copy"
    )
    copied.write_bytes(b"stale contract build")
    with pytest.raises(ValueError, match="compiler_artifact_content_mismatch"):
        INVENTORY.artifact_identity(
            copied, "marty-signing-keys", "registry_storage_contract"
        )


def test_compiler_depfile_records_nested_source_and_embedded_fixture(
    tmp_path, monkeypatch
) -> None:
    root = tmp_path / "checkout"
    executable = root / "rust/target/debug/deps/flow_acceptance-abcd.exe"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"test executable")
    source = root / "rust/crates/flow-acceptance/tests/support/nested.rs"
    source.parent.mkdir(parents=True)
    source.write_text("// nested source\n", encoding="utf-8")
    fixture = root / "contracts/flow-oracle.json"
    fixture.parent.mkdir(parents=True)
    fixture.write_text('{"public":true}\n', encoding="utf-8")
    depfile = executable.with_suffix(".d")
    depfile.write_text(
        f"{depfile}: crates/flow-acceptance/tests/support/nested.rs "
        "../contracts/flow-oracle.json\n\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(INVENTORY, "ROOT", root)
    observed = INVENTORY.compiler_target_source_inputs(executable)
    assert observed == {
        "compiler_depfile_sha256": INVENTORY.digest(depfile),
        "compiler_target_source_scope": "single_rustc_test_target",
        "observed_compiler_target_source_inputs": [
            {"path": "contracts/flow-oracle.json", "sha256": INVENTORY.digest(fixture)},
            {
                "path": "rust/crates/flow-acceptance/tests/support/nested.rs",
                "sha256": INVENTORY.digest(source),
            },
        ],
    }
    artifacts = tmp_path / "rust-test-artifacts.json"
    artifacts.write_text(
        json.dumps(
            {
                "reason": "compiler-artifact",
                "package_id": "path+file:///checkout#marty-flow-acceptance@0.1.0",
                "target": {"kind": ["test"], "name": "flow_published_schema_contract"},
                "executable": str(executable),
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    identity = INVENTORY.artifact_identity(
        executable,
        "marty-flow-acceptance",
        "flow_published_schema_contract",
        record_compiler_inputs=True,
    )
    assert identity["observed_compiler_target_source_inputs"] == observed[
        "observed_compiler_target_source_inputs"
    ]
    assert identity["binding"] == "same_path"
    alias = tmp_path / "flow-acceptance-alias"
    shutil.copyfile(executable, alias)
    aliased = INVENTORY.artifact_identity(
        alias,
        "marty-flow-acceptance",
        "flow_published_schema_contract",
        record_compiler_inputs=True,
    )
    assert aliased["binding"] == "byte_identical_copy"
    assert aliased["observed_compiler_target_source_inputs"] == observed[
        "observed_compiler_target_source_inputs"
    ]
    depfile.unlink()
    with pytest.raises(ValueError, match="compiler_target_source_input_drift"):
        INVENTORY.artifact_identity(
            executable,
            "marty-flow-acceptance",
            "flow_published_schema_contract",
            record_compiler_inputs=True,
        )


@pytest.mark.parametrize(
    "rule",
    [
        "wrong-target.d: crates/flow-acceptance/tests/support/nested.rs",
        "{depfile}: ../../private-source.rs",
        "{depfile}: crates/flow-acceptance/tests/support/missing.rs",
        "{depfile}: crates/flow-acceptance/tests/support/nested\\ source.rs",
        "{depfile}: ",
    ],
)
def test_compiler_depfile_rejects_unproved_or_foreign_inputs(
    tmp_path, monkeypatch, rule
) -> None:
    root = tmp_path / "checkout"
    executable = root / "rust/target/debug/deps/flow_acceptance-abcd.exe"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"test executable")
    source = root / "rust/crates/flow-acceptance/tests/support/nested.rs"
    source.parent.mkdir(parents=True)
    source.write_text("// nested source\n", encoding="utf-8")
    (tmp_path / "private-source.rs").write_text("private\n", encoding="utf-8")
    depfile = executable.with_suffix(".d")
    depfile.write_text(rule.format(depfile=depfile) + "\n", encoding="utf-8")
    monkeypatch.setattr(INVENTORY, "ROOT", root)
    with pytest.raises(ValueError, match="compiler_target_source_input_drift") as error:
        INVENTORY.compiler_target_source_inputs(executable)
    assert "private-source" not in str(error.value)




def test_database_contract_preparation_uses_package_scoped_artifacts() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["test-rust-services"]["steps"]
    [step] = [
        entry
        for entry in steps
        if entry.get("name") == "Prepare database contract executables"
    ]
    script = step["run"]
    assert "source ../scripts/ci/rust_contract_execution.sh" in script
    assert "tail -n 1" not in script
    assert "jq -r" not in script
    for package, target in (
        ("marty-revocation-profile", "contracts"),
        ("marty-signing-keys", "registry_storage_contract"),
        ("marty-signing-keys", "document_storage_contract"),
        ("marty-signing-keys", "issuer_profile_storage_contract"),
        ("marty-credential-template", "postgres_integration"),
        ("marty-credential-template", "migration_contract"),
        ("marty-notification", "migration_contract"),
        ("marty-presentation-policy", "postgres_integration"),
        ("marty-issuance-service", "issuance_transaction_postgres_contract"),
        ("marty-issuance-service", "credential_postgres_contract"),
        ("marty-issuance-service", "oid4vci_migration_postgres_contract"),
        ("marty-issuance-service", "application_template_postgres_contract"),
        ("marty-trust-profile", "migration_contract"),
        ("marty-organization", "migration_contract"),
        ("marty-organization", "application_postgres_integration"),
        ("marty-organization", "postgres_integration"),
        ("marty-flow", "postgres_integration"),
        ("marty-verification-service", "credentials_compat_postgres"),
        ("marty-gateway", "redis_runtime"),
    ):
        assert f"resolve_recorded_contract_executable {package} {target}" in script
    runner = RUNNER.read_text(encoding="utf-8")
    assert 'resolve_recorded_contract_executable "$package" "$target"' in runner


@pytest.mark.skipif(
    BASH is None or shutil.which("jq") is None,
    reason="Bash and jq are required to exercise the Cargo artifact resolver",
)
def test_recorded_contract_resolver_rejects_ambiguous_and_foreign_artifacts(
    tmp_path: Path,
) -> None:
    selected = tmp_path / "selected"
    foreign = tmp_path / "foreign"
    for executable in (selected, foreign):
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
    artifacts = tmp_path / "rust-test-artifacts.json"
    selected_record = {
        "reason": "compiler-artifact",
        "package_id": "path+file:///test#marty-organization@0.1.0",
        "target": {"name": "migration_contract", "kind": ["test"]},
        "executable": str(selected),
    }
    foreign_record = {
        **selected_record,
        "package_id": "path+file:///test#marty-trust-profile@0.1.0",
        "executable": str(foreign),
    }

    def resolve(entries: list[dict]) -> subprocess.CompletedProcess[str]:
        artifacts.write_text(
            "".join(json.dumps(entry) + "\n" for entry in entries), encoding="utf-8"
        )
        return subprocess.run(
            [
                BASH,
                "-c",
                "set -euo pipefail; source scripts/ci/rust_contract_execution.sh; "
                "resolve_recorded_contract_executable marty-organization migration_contract",
            ],
            cwd=ROOT,
            env={**os.environ, "RUNNER_TEMP": str(tmp_path)},
            capture_output=True,
            text=True,
            check=False,
        )

    valid = resolve([selected_record, foreign_record])
    assert valid.returncode == 0, valid.stderr
    assert valid.stdout.strip() == str(selected)
    assert resolve([foreign_record]).returncode != 0
    assert (
        resolve(
            [selected_record, dict(selected_record, executable=str(foreign))]
        ).returncode
        != 0
    )
    assert (
        resolve(
            [
                dict(
                    selected_record,
                    target={"name": "migration_contract", "kind": ["bin"]},
                )
            ]
        ).returncode
        != 0
    )
    assert resolve([dict(selected_record, executable="/missing")]).returncode != 0






@pytest.mark.skipif(BASH is None, reason="Bash unavailable")
@pytest.mark.parametrize(
    "phase,invocation",
    [
        ("contract", "run_timed synthetic"),
        ("canvas_serial", "run_timed_rust_test canvas_serial synthetic"),
    ],
)
@pytest.mark.parametrize(
    "summary,exit_status,expected_status",
    [
        (
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s",
            0,
            0,
        ),
        (
            "test result: ok. 11 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.00s",
            0,
            0,
        ),
        (
            "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            0,
            1,
        ),
        ("no test summary", 0, 1),
        (
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s",
            7,
            7,
        ),
    ],
)
def test_direct_rust_test_requires_positive_summary_and_command_success(
    phase: str, invocation: str, summary: str, exit_status: int, expected_status: int
) -> None:
    result = subprocess.run(
        [
            BASH,
            "-c",
            # Exercise the real policy adapter as well as shell status propagation.
            f'python3() {{ "{Path(sys.executable).as_posix()}" "$@"; }}; '
            "source scripts/ci/rust_contract_execution.sh; "
            f'{invocation} bash tests/fixtures/fake_rust_contract.sh "$1" "$2"',
            "synthetic",
            str(exit_status),
            summary,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected_status, (result.stdout, result.stderr)
    assert summary in result.stdout
    marker = next(
        line.removeprefix("MARTY_CI_PHASE_V1 ")
        for line in result.stdout.splitlines()
        if line.startswith("MARTY_CI_PHASE_V1 ")
    )
    timing = json.loads(marker)
    assert timing["phase"] == phase
    assert timing["name"] == "synthetic"
    assert timing["duration_ms"] >= 0
    assert timing["status"] == ("ok" if expected_status == 0 else "failed")


def test_native_summary_policy_preserves_verbose_output_and_duplicate_refusal():
    # A legitimate child may print more than 16 MiB before its actual summary.
    summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s"
    assert INVENTORY.native_execution_policy("positive-summary", lines=["x" * (17 * 1024 * 1024), summary]) is True
    with pytest.raises(ValueError, match="missing_or_ambiguous_libtest_summary"):
        INVENTORY.verify_execution([summary, summary], ["ok happy"], {"happy"}, set())


def test_native_execution_identity_failure_emits_sanitized_refusal(monkeypatch):
    monkeypatch.setenv("MARTY_CI_EXECUTION_BIN", "private-path-sentinel")
    monkeypatch.setenv("MARTY_CI_EXECUTION_BIN_SHA256", "invalid")
    with pytest.raises(ValueError, match="^native_execution_policy_unavailable$"):
        INVENTORY.selection(["happy"])


def test_execution_policy_is_prepared_before_workflow_consumers():
    for workflow, job in [("ci.yml", "test-rust-services"), ("ci.yml", "test-release-contracts"), ("cd.yml", "test-operator-catalog")]:
        steps = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text())["jobs"][job]["steps"]
        prepared = next(i for i, step in enumerate(steps) if step.get("run") == "bash scripts/ci/prepare-native-ci-execution.sh")
        consumed = next(i for i, step in enumerate(steps) if "rust_contract_execution.sh" in step.get("run", "") or step.get("name") == "Run repository release checks")
        if job == "test-release-contracts":
            assert "-m pytest tests " in steps[consumed]["run"]
        assert prepared < consumed


def test_native_case_results_preserve_completion_order():
    assert list(INVENTORY.case_results(["ok zeta", "ok alpha"])) == ["zeta", "alpha"]

@pytest.mark.parametrize("mode", ["valid", "missing", "ambiguous", "failed", "fallback"])
def test_openbao_uses_exact_workspace_test_or_explicit_standalone_cargo(
    tmp_path, monkeypatch, mode
):
    from scripts import probe_signing_keys_openbao_policy as policy

    rust = tmp_path / "rust"
    manifest = rust / "crates/signing-grant/Cargo.toml"
    binary = rust / "target/debug/deps/marty_signing_grant-fixture"
    for path in (manifest, binary):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    binary.chmod(0o755)
    monkeypatch.setattr(policy, "ROOT", tmp_path)
    monkeypatch.setattr(policy.os, "access", lambda path, mode: True)
    calls = []
    monkeypatch.setattr(policy.subprocess, "run", lambda command, **kw: calls.append((command, kw)))
    artifact = {
        "reason": "compiler-artifact",
        "package_id": "path+file:///fixture#marty-signing-grant@0.1.0",
        "target": {"name": "marty_signing_grant", "kind": ["lib"]},
        "profile": {"test": True},
        "manifest_path": str(manifest),
        "executable": str(binary),
    }
    records = [{"reason": "build-finished", "success": mode != "failed"}]
    # A normal dependency artifact may share the package and target name.
    records.append({**artifact, "profile": {"test": False}})
    if mode != "missing":
        records.append(artifact)
    if mode == "ambiguous":
        records.append({**artifact, "executable": str(binary.with_suffix(".other"))})
    file = tmp_path / "cargo.jsonl"
    file.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
    if mode == "fallback":
        monkeypatch.delenv("MARTY_OPENBAO_TEST_ARTIFACTS", raising=False)
    else:
        monkeypatch.setenv("MARTY_OPENBAO_TEST_ARTIFACTS", str(file))

    def run():
        return policy.run_openbao_test(
            "marty-signing-grant", None, ("--ignored", "--exact"),
            env={"BAO_ADDR": "https://example.invalid"}, selection="exact_case",
        )

    if mode in {"missing", "ambiguous", "failed"}:
        with pytest.raises(ValueError, match="Expected one compiler record"):
            run()
        assert not calls
        return
    run()
    [(command, kwargs)] = calls
    if mode == "fallback":
        assert command == [
            "cargo", "+1.95", "test", "-p", "marty-signing-grant", "--lib",
            "--locked", "--offline", "-j2", "exact_case", "--", "--ignored", "--exact",
        ]
        assert kwargs["cwd"] == rust
    else:
        assert command == [str(binary), "exact_case", "--ignored", "--exact"]
        assert kwargs["cwd"] == manifest.parent
    assert kwargs["env"] == {"BAO_ADDR": "https://example.invalid"}


@pytest.mark.skipif(os.name != "posix", reason="exercises the Linux CI process boundary")
@pytest.mark.parametrize(
    "failure",
    ["none", "workspace", "catalog-workspace", "doc", "handoff-missing", "handoff-duplicate",
     "catalog", "missing", "duplicate", "wrong"],
)
def test_workspace_and_catalog_reserve_overlap_and_require_exact_results(tmp_path, failure):
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["test-rust-services"]["steps"]
    [group] = [step for step in steps if step.get("name") == "Run safe Rust contract groups concurrently"]
    assert group["if"] == "matrix.lane == 'contracts'" and not group.get("continue-on-error")

    rust = tmp_path / "rust"
    catalog = rust / "crates/deployment-catalog"
    catalog.mkdir(parents=True)
    (rust / "target/debug").mkdir(parents=True)
    for name in ("verification-postgres-contract", "gateway-redis-contract"):
        path = rust / "target/debug" / name
        path.write_text("#!/usr/bin/env bash\necho 'test result: ok. 2 passed; 0 failed; 0 ignored;'\n")
        path.chmod(0o700)
    shell = tmp_path / "scripts/ci"
    shell.mkdir(parents=True)
    helper = (ROOT / "scripts/ci/rust_contract_execution.sh").read_text(encoding="utf-8")
    (shell / "rust_contract_execution.sh").write_text(
        helper + '\nresolve_recorded_contract_executable() {\n'
        '  [[ "$*" == "marty-deployment-catalog marty_deployment_catalog lib" ]] || return 1\n'
        '  printf "%s\\n" "$RUNNER_TEMP/catalog";\n'
        '}\n'
    )
    runner = shell / "run-workspace-rust-test.sh"
    runner.write_bytes((ROOT / "scripts/ci/run-workspace-rust-test.sh").read_bytes())
    runner.chmod(0o700)
    (shell / "native_execution_policy.py").write_text(
        "from pathlib import Path\nimport sys\n"
        "assert sys.argv[1] == 'positive-summary'\n"
        "assert any(line.startswith('test result: ok. 2 passed; 0 failed; 0 ignored;') "
        "for line in Path(sys.argv[2]).read_text().splitlines())\n"
    )
    barrier = (
        'touch "$RUNNER_TEMP/$1.started"\n'
        'for attempt in {1..100}; do\n'
        '  [[ ! -f "$RUNNER_TEMP/$2.started" ]] || break\n'
        '  sleep 0.02\n'
        'done\ntest -f "$RUNNER_TEMP/$2.started"\n'
    )
    cargo = tmp_path / "cargo"
    cargo.write_text(
        '#!/usr/bin/env bash\nset -eu\n'
        'test "$#" -eq 12\n'
        '[[ "$1 $2 $3 $4 $5 $7 $8 $9 ${11}" == '
        '"test --locked --workspace --exclude marty-flow-acceptance -- --exact --skip --skip" ]]\n'
        'if [[ "$6" == --doc ]]; then\n'
        '  [[ -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER:-}" ]]\n'
        '  printf "%s\\n" "${10}" "${12}" > "$RUNNER_TEMP/doc-cases"\n'
        '  echo doc-finished\n'
        '  [[ "$FAILURE" != doc ]]\n'
        '  exit 0\n'
        'fi\n'
        '[[ "$6" == --tests ]]\n'
        'printf "%s\\n" "${10}" "${12}" > "$RUNNER_TEMP/workspace-cases"\n'
        'set -- workspace catalog-workspace\n' + barrier +
        'runner="$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"\n'
        'if [[ "$FAILURE" != handoff-missing ]]; then\n'
        '  "$runner" "$RUNNER_TEMP/catalog"\n'
        'fi\n'
        'if [[ "$FAILURE" == handoff-duplicate ]]; then\n'
        '  "$runner" "$RUNNER_TEMP/catalog"\n'
        'fi\n'
        '"$runner" "$GITHUB_WORKSPACE/rust/target/debug/gateway-redis-contract"\n'
        'echo workspace-finished\n[[ "$FAILURE" != workspace ]]\n'
    )
    cargo.chmod(0o700)
    executable = tmp_path / "catalog"
    executable.write_text(
        '#!/usr/bin/env bash\nset -eu\n'
        '[[ "$PWD" == "$GITHUB_WORKSPACE/rust/crates/deployment-catalog" ]]\n'
        'if [[ "$1" == --exact ]]; then\n'
        '  test "$#" -eq 7\n'
        '  [[ "$2 $4 $6 $7" == "--skip --skip --color never" ]]\n'
        '  printf "%s\\n" "$3" "$5" > "$RUNNER_TEMP/catalog-workspace-cases"\n'
        '  set -- catalog-workspace workspace\n' + barrier +
        '  echo catalog-workspace-finished\n'
        '  [[ "$FAILURE" != catalog-workspace ]]\n'
        '  echo "test result: ok. 2 passed; 0 failed; 0 ignored;"\n'
        '  exit 0\n'
        'fi\n'
        'test "$#" -eq 6\n'
        '[[ "$3 $4 $5 $6" == "--exact --test-threads=2 --color never" ]]\n'
        'printf "%s\\n" "$1" "$2" > "$RUNNER_TEMP/catalog-cases"\n'
        'first="$1"; second="$2"\nset -- catalog workspace\n' + barrier +
        'echo catalog-finished\n[[ "$FAILURE" != catalog ]]\n'
        'printf "test %s ... ok\\n" "$first"\n'
        'case "$FAILURE" in\n'
        '  duplicate) printf "test %s ... ok\\n" "$first" ;;\n'
        '  missing) : ;;\n'
        '  wrong) printf "test unrelated ... ok\\n" ;;\n'
        '  *) printf "test %s ... ok\\n" "$second" ;;\n'
        'esac\necho "test result: ok. 2 passed; 0 failed; 0 ignored;"\n'
    )
    executable.chmod(0o700)
    result = subprocess.run(
        ["bash", "-c", group["run"]], cwd=rust, capture_output=True, text=True, timeout=10,
        env={**os.environ, "RUNNER_TEMP": str(tmp_path), "GITHUB_WORKSPACE": str(tmp_path), "FAILURE": failure,
             "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "INSTALLER_COMPOSE_MODEL_REQUIRED": "false"},
    )
    assert "workspace-finished" in result.stdout
    assert "catalog-workspace-finished" in result.stdout and "catalog-finished" in result.stdout
    expected = (tmp_path / "workspace-cases").read_bytes()
    assert (tmp_path / "catalog-cases").read_bytes() == expected
    assert (tmp_path / "catalog-workspace-cases").read_bytes() == expected
    if failure not in {"workspace", "handoff-missing", "handoff-duplicate"}:
        assert "doc-finished" in result.stdout
        assert (tmp_path / "doc-cases").read_bytes() == expected
    else:
        assert "doc-finished" not in result.stdout
    assert (result.returncode == 0) == (failure == "none"), result
