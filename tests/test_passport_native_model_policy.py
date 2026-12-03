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
    for name in policy.PLATFORM_PIN:
        assert f"vars.{name} == ''" in steps[prepare]["if"]
        assert steps[collect]["env"][name] == "${{ vars." + name + " }}"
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


@pytest.mark.parametrize("fault", [None, "missing-pin", "export-failure", "digest", "identity"])
def test_platform_model_uses_only_the_pinned_read_only_executable(monkeypatch, fault):
    import hashlib
    import json
    import subprocess

    tag, source = "v0.1.4", "a" * 40
    subject = b"selected immutable Platform operator fixture"
    digest = hashlib.sha256(subject).hexdigest()
    for name, value in zip(policy.PLATFORM_PIN, (tag, source, digest), strict=True):
        monkeypatch.setenv(name, value)
    if fault == "missing-pin":
        monkeypatch.delenv(policy.PLATFORM_PIN[1])
    if fault == "digest":
        monkeypatch.setenv(policy.PLATFORM_PIN[2], "f" * 64)

    staged = []
    operations = []

    def stage_bootstrap(path):
        assert path.parent.stat().st_mode & 0o077 == 0
        path.write_bytes(b"reviewed bootstrap fixture")
        staged.append(path.parent)

    def run(command, **kwargs):
        assert kwargs["env"] == {"PATH": "/usr/bin:/bin"}
        if command[0] == "/usr/bin/setpriv":
            assert command[1:4] == ["--no-new-privs", "--", "/bin/sh"]
            assert Path(command[4]).parent == staged[-1]
            assert command[5:] == ["--platform-release", tag, "--export-platform-operator",
                                   "f" * 64 if fault == "digest" else digest]
            if fault == "export-failure":
                raise subprocess.CalledProcessError(1, command)
            kwargs["stdout"].write(subject)
        elif command[1:] == ["--build-identity"]:
            actual = ("b" * 40 if fault == "identity" else source) + ":" + tag
            return subprocess.CompletedProcess(command, 0, stdout=actual + "\n")
        else:
            assert Path(command[0]).parent == staged[-1]
            assert command[1:] == ["operator", "passport-model", "runtime-flags"]
            operations.append(json.loads(kwargs["input"]))
            return subprocess.CompletedProcess(command, 0, stdout=b'{"ok":true,"value":{"FLAG":false}}')

    def historical(*args, **kwargs):
        pytest.fail("A configured Platform policy must never fall back to the local operator")

    monkeypatch.setattr(policy, "stage_bootstrap", stage_bootstrap)
    monkeypatch.setattr(policy.subprocess, "run", run)
    monkeypatch.setattr(policy, "operator_bytes", historical)
    try:
        if fault:
            with pytest.raises(ValueError, match="could not be verified"):
                policy.evaluate("runtime-flags", flags=["FLAG"])
            assert not operations
            assert len(staged) == (0 if fault == "missing-pin" else 1)
            assert all(not path.exists() for path in staged)
        else:
            for _ in range(2):
                assert policy.evaluate("runtime-flags", flags=["FLAG"]) == {"FLAG": False}
            assert len(staged) == 1
            assert operations == [{"flags": ["FLAG"]}, {"flags": ["FLAG"]}]
    finally:
        policy._stage_platform_policy.cache_clear()
    assert all(not path.exists() for path in staged)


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
