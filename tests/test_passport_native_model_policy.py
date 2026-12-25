"""Exercise the real native policy and fail-closed Python transport boundary."""
from pathlib import Path
import pytest
import yaml

from scripts import passport_model_policy as policy
from scripts.validate_beta_passport_configuration import contains_credential
from scripts.collect_passport_supported_acceptance import environment_flags, SupportedEvidenceError

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("mode,prefix", [("model", "MARTY_DEPLOY"),
                                        ("execution", "MARTY_CI_EXECUTION")])
def test_ci_bootstrap_keeps_host_tools_outside_bookworm_artifacts(tmp_path, mode, prefix):
    import os
    import shutil
    import subprocess
    git_bash = Path("C:/Program Files/Git/bin/bash.exe")
    bash = str(git_bash) if git_bash.is_file() else shutil.which("bash")
    if not bash:
        pytest.skip("Bash is required for the CI bootstrap contract")
    environment = dict(os.environ, TEST_MODE=mode, TEST_PREFIX=prefix,
                       TEST_TEMP=tmp_path.as_posix())
    environment.pop("BASH_ENV", None)
    environment.pop("ENV", None)
    result = subprocess.run(
        [bash, "--noprofile", "--norc", "-s"], cwd=ROOT, env=environment,
        input=r'''
export RUNNER_TEMP="$(cd "$TEST_TEMP" && pwd)"
export GITHUB_ENV="$RUNNER_TEMP/github-env"
export FAKE_IDENTITY="$(git rev-parse HEAD):v0.0.0"
cargo() {
  local target binary
  while (( $# )); do
    case "$1" in
      --target-dir) target="$2"; shift ;;
      --bin) binary="$2"; shift ;;
    esac
    shift
  done
  [[ "$target" == "$RUNNER_TEMP/marty-native-tools" ]] || return 17
  mkdir -p "$target/debug"
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$FAKE_IDENTITY"\n' > "$target/debug/$binary"
  chmod +x "$target/debug/$binary"
}
export -f cargo
bash scripts/ci/prepare-native-tool.sh "$TEST_MODE" || exit
grep -F "${TEST_PREFIX}_BIN=$RUNNER_TEMP/marty-native-tools/debug/" "$GITHUB_ENV"
grep -F "${TEST_PREFIX}_SOURCE_SHA=${FAKE_IDENTITY%:*}" "$GITHUB_ENV"
'''.encode(), capture_output=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("case", [
    "shared", "uncached", "mismatched_target", "symlink", "execution", "wrong_identity",
])
def test_openbao_helper_shares_compile_target_without_sharing_executable(tmp_path, case):
    import hashlib
    import os
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if not bash or os.name != "posix":
        pytest.skip("The OpenBao recovery runner is POSIX")
    # A disposable checkout avoids putting a stub executable in the real
    # workspace target, even when this contract runs alongside native tests.
    repo = tmp_path / "repo"
    (repo / "scripts/ci").mkdir(parents=True)
    (repo / "rust").mkdir()
    for name in ("prepare-native-tool.sh", "prepare-native-model-operator.sh"):
        shutil.copyfile(ROOT / "scripts/ci" / name, repo / "scripts/ci" / name)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(
        ["git", "-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid",
         "commit", "-qm", "bootstrap"], cwd=repo, check=True,
    )
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    runner = tmp_path / "runner"
    runner.mkdir()
    target = repo / "rust/target"
    env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_ENV=str(runner / "github-env"),
               EXPECTED_TARGET=str(target), FAKE_IDENTITY=f"{source}:v0.0.0", TEST_CASE=case)
    for name in ("BASH_ENV", "ENV", "CARGO_TARGET_DIR"):
        env.pop(name, None)
    if case != "uncached":
        env["CARGO_TARGET_DIR"] = str(target if case != "mismatched_target" else tmp_path / "other")
    if case == "symlink":
        target.symlink_to(runner, target_is_directory=True)
    if case == "wrong_identity":
        env["FAKE_IDENTITY"] = "wrong:v0.0.0"
    result = subprocess.run(
        [bash, "--noprofile", "--norc", "-s"], cwd=repo, env=env,
        input=r'''
cargo() {
  local target binary package
  while (( $# )); do
    case "$1" in
      --target-dir) target="$2"; shift ;;
      --bin) binary="$2"; shift ;;
      -p) package="$2"; shift ;;
    esac
    shift
  done
  touch "$RUNNER_TEMP/cargo-called"
  [[ "$target" == "$EXPECTED_TARGET" && "$package" == marty-deployment-catalog &&
     "$binary" == marty-deploy ]] || return 17
  mkdir -p "$target/debug"
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$FAKE_IDENTITY"\n' > "$target/debug/$binary"
  chmod +x "$target/debug/$binary"
}
export -f cargo
if [[ "$TEST_CASE" == execution ]]; then
  bash scripts/ci/prepare-native-tool.sh execution --reuse-workspace-target
else
  bash scripts/ci/prepare-native-model-operator.sh --reuse-workspace-target
fi
'''.encode(), capture_output=True, timeout=30,
    )
    exported = runner / "github-env"
    if case not in {"shared", "uncached"}:
        assert result.returncode != 0
        assert not exported.exists()
        assert (runner / "cargo-called").exists() == (case == "wrong_identity")
        return
    assert result.returncode == 0, result.stderr
    data = dict(line.split("=", 1) for line in exported.read_text().splitlines())
    binary = runner / "marty-native-tools/debug/marty-deploy"
    built = target / "debug/marty-deploy"
    assert data["MARTY_DEPLOY_BIN"] == str(binary)
    assert data["MARTY_DEPLOY_SOURCE_SHA"] == source
    assert data["MARTY_DEPLOY_RELEASE_TAG"] == "v0.0.0"
    assert data["MARTY_DEPLOY_BIN_SHA256"] == hashlib.sha256(binary.read_bytes()).hexdigest()
    assert binary.read_bytes() == built.read_bytes()
    # A later workspace compilation cannot change the exported helper.
    built.write_bytes(b"replacement")
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == data["MARTY_DEPLOY_BIN_SHA256"]


@pytest.mark.parametrize("value,expected", [
    ({"nested": [None, {"synthetic-credential-key": "public"}]}, True),
    ({"nested": [None, "prefix-synthetic-credential-suffix"]}, True),
    ({"nested": [None, 42, False, "public"]}, False),
])
def test_native_scan_retains_nested_key_and_value_detection(value, expected):
    assert contains_credential(value, "synthetic-credential") is expected


@pytest.mark.parametrize("values", [["FLAG=true", "FLAG=false"], ["FLAG=1"], ["FLAG"], []])
def test_native_flags_reject_missing_ambiguous_or_non_boolean(values):
    with pytest.raises(SupportedEvidenceError, match="Missing or ambiguous gateway passport selector"):
        environment_flags(values, "gateway", {"gateway": ("FLAG",)})


def test_native_flags_preserve_false_and_ignore_unrelated_non_strings():
    assert environment_flags([None, "OTHER=1", "FLAG=false"], "gateway", {"gateway": ("FLAG",)}) == {"FLAG": False}


@pytest.mark.parametrize("response", [b"not-json", b"{}", b'{"ok": 1}', b'[]', b'{"ok":true}', b'{"ok":false}'])
def test_unverifiable_native_response_fails_closed(response, monkeypatch):
    monkeypatch.setattr(policy, "operator_bytes", lambda *a, **kw: response)
    with pytest.raises(ValueError, match="could not be verified"):
        policy.evaluate("runtime-flags")


def test_consumer_workflow_prepares_native_policy_before_collecting():
    workflow = yaml.safe_load((ROOT / ".github/workflows/passport-supported-consumer-acceptance.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["collect"]["steps"]
    prepare = next(i for i, step in enumerate(steps) if step.get("name") == "Prepare read-only Rust Passport model policy")
    collect = next(i for i, step in enumerate(steps) if step.get("id") == "collect")
    assert prepare < collect
    command = "bash scripts/ci/prepare-native-model-operator.sh"
    assert steps[prepare]["run"] == command
    helper = (ROOT / "scripts/ci/prepare-native-model-operator.sh").read_text(encoding="utf-8")
    assert 'prepare-native-tool.sh" model' in helper
    helper = (ROOT / "scripts/ci/prepare-native-tool.sh").read_text(encoding="utf-8")
    for requirement in ("+1.95.0 build --locked", "marty-deployment-catalog", "--build-identity",
                        "sha256sum", "${prefix}_SOURCE_SHA", "${prefix}_RELEASE_TAG",
                        "rev-parse HEAD", '== "$source_sha:v0.0.0"', "GITHUB_ENV"):
        assert requirement in helper
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert next(step for step in ci["jobs"]["test-release-contracts"]["steps"]
                if step.get("name") == "Prepare Rust KMS operator for release contracts")["run"] == command


def test_native_timeout_remains_a_caller_specific_refusal(monkeypatch):
    import subprocess
    def timeout(*a, **kw):
        raise subprocess.TimeoutExpired("native-policy", 1)
    monkeypatch.setattr(policy, "operator_bytes", timeout)
    with pytest.raises(SupportedEvidenceError, match="could not be verified"):
        policy.evaluate("runtime-flags", error_type=SupportedEvidenceError)


@pytest.mark.parametrize("name,service,expected", [
    ("gateway", {"environment": {"DEDICATED": "synthetic-credential"}}, False),
    ("signing-keys", {"environment": ["DEDICATED=synthetic-credential"]}, False),
    ("auth", {"environment": {"DEDICATED": "synthetic-credential"}}, True),
    ("gateway", {"environment": {"DEDICATED": "synthetic-credential", "OTHER": "synthetic-credential"}}, True),
    ("gateway", {"environment": {"DEDICATED": "synthetic-credential"}, "labels": {"nested": "synthetic-credential"}}, True),
])
def test_native_service_scan_exempts_only_its_owned_environment_binding(name, service, expected):
    from scripts.validate_beta_passport_configuration import service_reuses_credential
    assert service_reuses_credential(name, service, "synthetic-credential", "DEDICATED") is expected
