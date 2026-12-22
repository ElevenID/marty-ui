"""Keep PR and signed-release paths on the supported, executed parser gate."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts/ci/qualify-installer-compose-model.sh"
FEATURE_CASE = "installer_features::native_tests::native_compose_full_profile_keeps_restricted_issuance_credentials"
CASES = (
    "native_filtering_merge_and_restart_layer_semantics",
    "packaged_source_installer_layers_keep_native_dependencies_and_exclude_setup_on_restart",
    FEATURE_CASE,
)
PINS = {
    "x86_64": "47737f4236e6d3ccea7291995203f8f018058783b4c3a9469119811a0b5db8c0",
    "aarch64": "42cfa75f51ad0ccf290bad37899e0038a8c10a0069e85233ecc1d53e3ff1347d",
}


@pytest.mark.parametrize(
    ("workflow", "job", "target"),
    [
        ("ci.yml", "rust-lint-policy", '"$GITHUB_WORKSPACE/rust/target"'),
        ("nightly-release.yml", "prepare-native", '"$RUNNER_TEMP/tools"'),
        ("cd.yml", "test-operator-catalog", '"$GITHUB_WORKSPACE/rust/target"'),
    ],
)
def test_pr_and_release_paths_require_the_shared_native_gate(workflow, job, target):
    text = (ROOT / ".github/workflows" / workflow).read_text()
    steps = yaml.safe_load(text)["jobs"][job]["steps"]
    [gate] = [s for s in steps if s.get("name") == "Require real Compose installer model compatibility"]
    command = f"bash scripts/ci/qualify-installer-compose-model.sh {target}"
    if workflow == "cd.yml":
        [catalog] = [s for s in steps if s.get("name") == "Test the native operator catalog"]
        assert gate["env"] == catalog["env"] == {
            "MARTY_DEPLOY_SOURCE_SHA": "${{ needs.resolve-transaction.outputs.source_sha }}",
            "MARTY_DEPLOY_RELEASE_TAG": "${{ needs.resolve-transaction.outputs.tag }}",
        }
        expected = [
            "set -euo pipefail",
            "source scripts/ci/rust_contract_execution.sh",
            "run_timed installer_compose_model " + command,
        ]
    else:
        expected = ["set -euo pipefail", command]
    assert gate["run"].strip().splitlines() == expected
    if workflow == "ci.yml":
        assert gate["if"] == (
            "needs.changes.outputs.rust_runtime == 'true' && "
            "!contains(fromJSON(needs.changes.outputs.rust_matrix), 'contracts')"
        )
        [workspace] = [
            step for step in yaml.safe_load(text)["jobs"]["test-rust-services"]["steps"]
            if step.get("name") == "Run safe Rust contract groups concurrently"
        ]
        assert workspace["if"] == "matrix.lane == 'contracts'"
        assert workspace["env"]["INSTALLER_COMPOSE_MODEL_REQUIRED"] == "${{ needs.changes.outputs.rust_runtime }}"
        assert 'if [[ "$INSTALLER_COMPOSE_MODEL_REQUIRED" == true ]]' in workspace["run"]
        assert "bash ../scripts/ci/qualify-installer-compose-model.sh --workspace-artifacts" in workspace["run"]
        assert workspace["run"].index("names+=(installer-compose)") < workspace["run"].index('for index in "${!names[@]}"')
    else:
        assert "if" not in gate
    assert "continue-on-error" not in gate
    assert "installer_application_model" not in text
    target_source = ROOT / "rust/crates/deployment-catalog/tests/installer_compose_native.rs"
    native = target_source.read_text()
    for case in CASES[:2]:
        assert len(re.findall(rf"^fn {case}\(\)", native, re.MULTILINE)) == 1
    feature_source = ROOT / "rust/crates/deployment-catalog/src/installer_features_native_tests.rs"
    feature_case = FEATURE_CASE.rsplit("::", 1)[1]
    assert len(re.findall(rf"^fn {feature_case}\(\)", feature_source.read_text(), re.MULTILINE)) == 1
    feature_module = (ROOT / "rust/crates/deployment-catalog/src/installer_features.rs").read_text()
    assert '#[path = "installer_features_native_tests.rs"]\nmod native_tests;' in feature_module
    assert native.count("assert_actual_installer_layers(&executable, &bundle,") == 2


def test_pr_gate_reuses_prefetched_dependencies_without_a_source_credential():
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    job = workflow["jobs"]["rust-lint-policy"]
    assert job["runs-on"] == "ubuntu-26.04"
    assert job["permissions"] == {"actions": "read", "attestations": "read", "contents": "read"}
    assert job["needs"] == ["changes"]
    assert job["if"] == "needs.changes.outputs.rust == 'true'"
    steps = job["steps"]
    names = [step.get("name") for step in steps]
    authorize = names.index("Authorize private fork access")
    fetch = names.index("Fetch locked private fork dependencies")
    compile_ = names.index("Lint Rust services")
    boundary = names.index("Test the opt-in unsigned installer development boundary")
    gate = names.index("Require real Compose installer model compatibility")
    restore = names.index("Restore the attested public seed for protected installer tests")
    assert authorize < fetch < restore < compile_ < boundary
    assert steps[compile_]["shell"] == "bash"
    assert "unset RUSTC_WRAPPER" in steps[compile_]["run"]
    assert "RUSTFLAGS=" not in steps[compile_]["run"]
    step = steps[restore]
    assert step["id"] == "restore-installer-public-seed"
    assert "github.event_name == 'merge_group'" in step["if"]
    assert "runner.arch == 'X64'" in step["if"]
    assert "github.repository_id == '1140864197'" in step["if"]
    assert "vars.PRIVATE_FORKS_ENABLED == 'true'" in step["if"]
    assert step["env"] == {"CARGO_TERM_COLOR": "always", "GH_TOKEN": "${{ github.token }}"}
    assert step["run"] == 'python3 scripts/ci/public_rust_cache.py restore --repository "${{ github.repository }}"'
    assert gate == boundary + 1
    assert steps[gate]["env"] == {"CARGO_NET_OFFLINE": "true"}
    assert "PRIVATE_FORKS_READ_TOKEN" not in workflow.get("env", {})
    assert "PRIVATE_FORKS_READ_TOKEN" not in job.get("env", {})
    assert "PRIVATE_FORKS_READ_TOKEN" not in str(steps[gate])
    assert "secrets." not in str(steps[gate])
    assert "working-directory" not in steps[gate]


@pytest.mark.parametrize("contracts_selected", ["true", "false"])
def test_unsigned_gate_deduplicates_shared_cases_only_with_contracts(contracts_selected):
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    lint = workflow["jobs"]["rust-lint-policy"]
    contracts = workflow["jobs"]["test-rust-services"]
    rust_selected = "needs.changes.outputs.rust == 'true'"
    assert lint["if"] == rust_selected
    assert contracts["if"] == (
        f"{rust_selected} && needs.changes.outputs.acme_fixture_only != 'true' && needs.changes.outputs.applicant_stream_only == 'false'"
    )
    steps = [step for step in contracts["steps"] if step.get("name") == "Run safe Rust contract groups concurrently"]
    assert steps[0]["if"] == "matrix.lane == 'contracts'"
    assert "cargo test --locked --workspace --exclude marty-flow-acceptance --" in steps[0]["run"]

    [boundary] = [
        step for step in lint["steps"] if step.get("name") == "Test the opt-in unsigned installer development boundary"
    ]
    assert boundary["if"] == "needs.changes.outputs.rust_runtime == 'true'"
    assert boundary["env"] == {
        "CARGO_TERM_COLOR": "always",
        "CONTRACTS_SELECTED": "${{ contains(fromJSON(needs.changes.outputs.rust_matrix), 'contracts') }}"
    }
    result = subprocess.run(
        ["bash", "-c", 'cargo() { printf "%s\\n" "$@"; }\n' + boundary["run"]],
        env={**os.environ, "CONTRACTS_SELECTED": contracts_selected},
        check=True,
        text=True,
        capture_output=True,
    )
    options = result.stdout.splitlines()
    assert options[:9] == [
        "test", "--locked", "--offline", "-p", "marty-deployment-catalog",
        "--features", "installer-development", "--lib", "--",
    ]
    expected = []
    if contracts_selected == "true":
        expected = [
            "--exact",
            "--skip", "installer_acme::tests::polling_state_tests::reserved_capacity_keeps_known_processing_order_resumable_until_completion",
            "--skip", "installer_acme::tests::polling_state_tests::reserved_capacity_still_observes_terminal_order_and_withdraws",
            "--skip", "installer_acme::tests::polling_tests::unchanged_pending_polls_exceed_the_phase_ledger_limit_and_still_complete",
            "--skip", "installer_acme::tests::polling_tests::unchanged_processing_polls_exceed_the_phase_ledger_limit_and_still_complete",
            "--skip", "installer_validation::transport_tests::stalled_https_is_bounded",
        ]
    assert options[9:] == expected


def test_gate_keeps_independent_architecture_pins_and_checks_before_execution():
    script = GATE.read_text()
    for pin in PINS.values():
        assert pin in script
    assert "releases/download/v5.6.1/docker-compose-linux-$installer_compose_arch" in script
    assert script.index("sha256sum --check --strict") < script.index('chmod 700 "$installer_compose"')
    assert script.index('chmod 700 "$installer_compose"') < script.index('"$installer_compose" version --short')
    assert '"${installer_compose_version#v}" == 5.6.1' in script
    assert "--test installer_compose_native" in script
    assert "installer_test_target=(--lib)" in script
    assert '--ignored --exact "$installer_case"' in script
    assert "docker compose" not in script and "--features" not in script
    subprocess.run(["bash", "-n", str(GATE)], check=True)


STUB = r'''
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
fault = os.environ["GATE_FAULT"]
with Path(os.environ["GATE_CALLS"]).open("a") as calls:
    calls.write(json.dumps({"tool": name, "args": args}) + "\n")
if name == "uname":
    print("Linux" if args == ["-s"] else os.environ["GATE_ARCH"])
elif name == "curl":
    if fault == "download":
        raise SystemExit(22)
    target = Path(args[args.index("--output") + 1])
    assert args[-1].endswith("v5.6.1/docker-compose-linux-" + os.environ["GATE_ARCH"])
    version = "5.6.0" if fault == "version" else "5.6.1"
    target.write_text("#!/bin/sh\nprintf '%s\\n' " + version + "\n")
elif name == "sha256sum":
    assert sys.stdin.read().split()[0] == os.environ["GATE_EXPECTED_PIN"]
    if fault == "checksum":
        raise SystemExit(1)
elif name in {"cargo", "installer_compose_native", "marty_deployment_catalog"}:
    if name == "cargo":
        assert args[0:2] == ["test", "--locked"]
    else:
        assert args[0] == "--ignored" and Path.cwd().name == "deployment-catalog"
    assert "--ignored" in args and "--exact" in args
    assert os.environ["MARTY_INSTALLER_COMPOSE_EXECUTABLE"].endswith("/docker-compose")
    case = args[args.index("--exact") + 1]
    if name == "cargo":
        if case.startswith("installer_features::native_tests::"):
            assert "--lib" in args and "--test" not in args
        else:
            assert args[args.index("--test") + 1] == "installer_compose_native"
            assert "--lib" not in args
    else:
        assert name == ("marty_deployment_catalog" if case.startswith("installer_features::") else "installer_compose_native")
    selected = case == os.environ["GATE_FAIL_CASE"]
    # Fail each selected invocation independently, including the new library case.
    if selected and fault == "cargo_failure":
        print("test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.1s")
        raise SystemExit(101)
    if selected and fault == "zero_selection":
        print("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.0s")
    elif selected and fault == "ignored":
        print(f"test {case} ... ignored")
        print("test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 2 filtered out; finished in 0.0s")
    else:
        print(f"test {'wrong_case' if selected and fault == 'wrong_case' else case} ... ok")
        if not (selected and fault == "missing_summary"):
            print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.1s")
elif name == "tee":
    content = sys.stdin.read()
    Path(args[0]).write_text(content)
    print(content, end="")
    if fault == "log_failure" and Path(args[0]).stem == os.environ["GATE_FAIL_CASE"]:
        raise SystemExit(1)
else:
    raise AssertionError(name)
'''


def run_gate(tmp_path, arch="x86_64", fault="none", optimize="", failed_case=FEATURE_CASE, *, artifacts=None):
    executables = tmp_path / "bin"
    executables.mkdir()
    for name in ("uname", "curl", "sha256sum", "cargo", "tee"):
        path = executables / name
        path.write_text(f"#!{sys.executable}\n" + STUB)
        path.chmod(0o700)
    calls = tmp_path / "calls.jsonl"
    mode = str(tmp_path / "cargo-target")
    if artifacts is not None:
        mode = "--workspace-artifacts"
        records = []
        for target, kind in artifacts:
            path = executables / target
            path.write_text(f"#!{sys.executable}\n" + STUB)
            path.chmod(0o700)
            records.append({
                "reason": "compiler-artifact",
                "package_id": "path+file:///test/deployment-catalog#marty-deployment-catalog@0.1.0",
                "target": {"name": target, "kind": [kind]},
                "executable": str(path),
            })
        (tmp_path / "rust-test-artifacts.json").write_text("".join(json.dumps(row) + "\n" for row in records))
    result = subprocess.run(
        ["bash", str(GATE), mode],
        cwd=ROOT,
        env={
            **os.environ,
            "PATH": str(executables) + os.pathsep + os.environ["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "GATE_ARCH": arch,
            "GATE_EXPECTED_PIN": PINS.get(arch, "unsupported"),
            "GATE_FAULT": fault,
            "GATE_FAIL_CASE": failed_case,
            "GATE_CALLS": str(calls),
            "PYTHONOPTIMIZE": optimize,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    return result, [json.loads(line) for line in calls.read_text().splitlines()]


@pytest.mark.parametrize("arch", PINS)
def test_supported_architectures_execute_all_exact_cases(tmp_path, arch):
    result, calls = run_gate(tmp_path, arch=arch)
    assert result.returncode == 0, result.stdout + result.stderr
    cargo = [call["args"] for call in calls if call["tool"] == "cargo"]
    assert [args[args.index("--exact") + 1] for args in cargo] == list(CASES)
    order = [call["tool"] for call in calls]
    assert order.index("curl") < order.index("sha256sum") < order.index("cargo")


@pytest.mark.parametrize("fault", ["download", "checksum", "version"])
def test_unverified_or_wrong_baseline_never_reaches_native_tests(tmp_path, fault):
    result, calls = run_gate(tmp_path, fault=fault)
    assert result.returncode != 0
    assert not any(call["tool"] == "cargo" for call in calls)


def test_unsupported_architecture_never_downloads_or_executes(tmp_path):
    result, calls = run_gate(tmp_path, arch="riscv64")
    assert result.returncode != 0
    assert not any(call["tool"] in {"curl", "cargo"} for call in calls)


@pytest.mark.parametrize(
    "fault", ["cargo_failure", "zero_selection", "ignored", "wrong_case", "missing_summary", "log_failure"]
)
@pytest.mark.parametrize("case", CASES)
def test_each_case_requires_observed_success_and_preserved_log(tmp_path, fault, case):
    result, _ = run_gate(tmp_path, fault=fault, failed_case=case)
    assert result.returncode != 0, result.stdout + result.stderr


@pytest.mark.parametrize("case", CASES)
def test_optimized_python_cannot_disable_zero_selection_guard(tmp_path, case):
    result, _ = run_gate(tmp_path, fault="zero_selection", optimize="1", failed_case=case)
    assert result.returncode != 0, result.stdout + result.stderr


@pytest.mark.parametrize("include_library", [True, False])
def test_compose_workspace_gate_uses_only_recorded_test_executables(tmp_path, include_library):
    targets = [("installer_compose_native", "test")]
    if include_library:
        targets.append(("marty_deployment_catalog", "lib"))
    result, calls = run_gate(tmp_path, artifacts=targets)
    assert (result.returncode == 0) == include_library, result.stdout + result.stderr
    assert all(call["tool"] != "cargo" for call in calls)
    direct = [call["tool"] for call in calls if call["tool"] in {name for name, _ in targets}]
    assert direct == ["installer_compose_native"] * 2 + (["marty_deployment_catalog"] if include_library else [])
    if not include_library:
        assert "Expected one executable" in result.stderr
