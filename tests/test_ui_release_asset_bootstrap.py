from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]


def test_website_surface_installs_the_frozen_profile() -> None:
    workflow_path = ROOT / ".github/workflows/ci.yml"
    text = workflow_path.read_text(encoding="utf-8")
    steps = yaml.safe_load(text)["jobs"]["test-website"]["steps"]
    step = next(step for step in steps if step.get("name") == "Install frozen application dependencies and Chrome")
    assert "bash ../scripts/ci/install-frozen-ui-dependencies.sh" in step["run"]
    assert "puppeteer browsers install" in step["run"]
    assert "download-verified-ui-release-assets.sh" not in text
    assert "MARTY_BLOG_" not in text


@pytest.mark.parametrize(("job", "first_consumer"), [
    ("fast-feedback", "Verify development checker cleanup"),
    ("test-ui", "Unit tests"),
    ("test-credential-lifecycle-browser", "Run deterministic credential lifecycle gate"),
])
def test_application_ci_installs_the_frozen_profile(job: str, first_consumer: str) -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"][job]["steps"]
    install = next(
        step for step in steps if step.get("name") == "Install frozen application UI dependencies"
    )
    assert install["working-directory"] == "ui"
    assert install["run"] == "bash ../scripts/ci/install-frozen-ui-dependencies.sh"
    installation = (ROOT / "scripts/ci/install-frozen-ui-dependencies.sh").read_text(encoding="utf-8")
    assert 'cp profiles/application/package.json profiles/application/bun.lock "$attempt_dir/"' in installation
    assert "bun install --frozen-lockfile --linker=hoisted --no-env-file" in installation
    assert "bun pm pkg set" not in installation
    assert "marty-blog" not in installation
    assert "download-verified-ui-release-assets.sh" not in installation
    assert steps.index(install) < next(
        index for index, step in enumerate(steps)
        if step.get("name") == first_consumer
    )


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bash") is None,
    reason="Linux Bash and GNU timeout fixture",
)
@pytest.mark.parametrize(("outcomes", "expected_status"), [
    ("124 0", 0),
    ("124 124 124", 124),
    ("23", 23),
])
def test_frozen_application_install_only_retries_timeouts(
    tmp_path: Path, outcomes: str, expected_status: int,
) -> None:
    ui = tmp_path / "ui"
    runner = tmp_path / "runner"
    runner.mkdir()
    for relative in (
        "profiles/application/package.json", "profiles/application/bun.lock",
        "scripts/checker-worker-cleanup.mjs", "scripts/patch-checker-worker-cleanup.mjs",
    ):
        target = ui / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / "ui" / relative).read_bytes())
    original = ui / "package.json"
    original.write_text("committed source manifest\n", encoding="utf-8")
    trace = tmp_path / "trace"
    executable = tmp_path / "timeout"
    executable.write_text(
        f"#!{sys.executable}\n" + r'''import os
from pathlib import Path
import sys

assert sys.argv[1:] == [
    "--kill-after=5s", "120s", "bun", "install", "--frozen-lockfile",
    "--linker=hoisted", "--no-env-file",
]
assert os.environ["NODE_ENV"] == "development"
assert os.environ["PUPPETEER_SKIP_DOWNLOAD"] == "true"
trace = Path(os.environ["ATTEMPT_TRACE"])
prior = trace.read_text().splitlines() if trace.exists() else []
current = Path.cwd()
assert str(current) not in prior
assert not any(Path(path).exists() for path in prior)
assert Path("package.json").read_bytes() == Path(os.environ["PROFILE_MANIFEST"]).read_bytes()
assert Path("bun.lock").read_bytes() == Path(os.environ["PROFILE_LOCK"]).read_bytes()
with trace.open("a") as output:
    output.write(str(current) + "\n")
Path("node_modules").mkdir()
Path("node_modules/result").write_text(str(len(prior) + 1))
sys.exit(int(os.environ["ATTEMPT_OUTCOMES"].split()[len(prior)]))
''',
        encoding="utf-8",
    )
    executable.chmod(0o755)
    result = subprocess.run(
        ["bash", str(ROOT / "scripts/ci/install-frozen-ui-dependencies.sh")],
        cwd=ui, capture_output=True, text=True, timeout=10, env=os.environ | {
            "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
            "RUNNER_TEMP": str(runner), "ATTEMPT_TRACE": str(trace),
            "ATTEMPT_OUTCOMES": outcomes, "PROFILE_MANIFEST": str(ui / "profiles/application/package.json"),
            "PROFILE_LOCK": str(ui / "profiles/application/bun.lock"),
        },
    )
    assert result.returncode == expected_status, result.stderr
    attempts = trace.read_text(encoding="utf-8").splitlines()
    assert len(attempts) == len(outcomes.split())
    assert original.read_text(encoding="utf-8") == "committed source manifest\n"
    assert not list(runner.iterdir())
    if expected_status == 0:
        assert (ui / "node_modules/result").read_text() == str(len(attempts))
    else:
        assert not (ui / "node_modules").exists()


@pytest.mark.skipif(
    os.name == "nt" or any(shutil.which(tool) is None for tool in ("bash", "git", "node")),
    reason="Linux Bash, Git and Node test",
)
@pytest.mark.parametrize("outcome", ["success", "install-failure", "unexpected-source-drift"])
def test_application_bootstrap_preserves_exact_source_inputs_without_hiding_failures(
    tmp_path: Path, outcome: str
) -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    command = next(
        step["run"] for step in workflow["jobs"]["test-website"]["steps"]
        if step.get("name") == "Install frozen application dependencies and Chrome"
    )
    repository = tmp_path / "repository"
    original = {}
    for relative in (
        "ui/package.json", "ui/package-lock.json", "ui/bun.lock",
        "ui/profiles/application/package.json", "ui/profiles/application/package-lock.json",
        "ui/profiles/application/bun.lock", "ui/scripts/application-dependency-profile.mjs",
        "ui/scripts/application-dependency-profile.test.mjs",
        "ui/scripts/checker-worker-cleanup.mjs", "ui/scripts/patch-checker-worker-cleanup.mjs",
    ):
        target = repository / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        original[relative] = (ROOT / relative).read_bytes()
        target.write_bytes(original[relative])
    (repository / ".gitignore").write_text("ui/node_modules/\n", encoding="utf-8")
    (repository / "ui/extra-source.mjs").write_text("original\n", encoding="utf-8")
    helper = repository / "scripts/ci/install-frozen-ui-dependencies.sh"
    helper.parent.mkdir(parents=True)
    helper.write_bytes((ROOT / "scripts/ci/install-frozen-ui-dependencies.sh").read_bytes())
    for args in (
        ["init", "--quiet"], ["add", "."],
        ["-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid",
         "commit", "--quiet", "-m", "Exact source inputs"],
    ):
        subprocess.run(["git", *args], cwd=repository, check=True, capture_output=True)
    temporary = tmp_path / "runner-temporary"
    temporary.mkdir()
    executable = tmp_path / "bin/bun"
    executable.parent.mkdir()
    executable.write_text(
        f"#!{sys.executable}\n" + '''import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
if args == ["install", "--frozen-lockfile", "--linker=hoisted", "--no-env-file"]:
    assert os.environ["PUPPETEER_SKIP_DOWNLOAD"] == "true"
    manifest = json.loads(Path("package.json").read_text())
    assert "@elevenid/marty-blog" not in manifest["dependencies"]
    assert manifest["dependencies"]["@elevenid/marty-api-core"].startswith("https:")
    Path("node_modules").mkdir()
    Path("node_modules/installed-marker").write_text("installed")
    if os.environ["BOOTSTRAP_TEST_OUTCOME"] == "install-failure":
        sys.exit(42)
elif args == ["x", "--no-install", "puppeteer", "browsers", "install"]:
    assert Path("node_modules/installed-marker").is_file()
    if os.environ["BOOTSTRAP_TEST_OUTCOME"] == "unexpected-source-drift":
        Path("extra-source.mjs").write_text("unexpected mutation")
else:
    raise AssertionError(args)
''',
        encoding="utf-8",
    )
    executable.chmod(0o755)
    result = subprocess.run(
        ["bash", "-c", command], cwd=repository / "ui", capture_output=True, text=True,
        timeout=30, env=os.environ | {
            "PATH": str(executable.parent) + os.pathsep + os.environ["PATH"],
            "GITHUB_WORKSPACE": str(repository), "RUNNER_TEMP": str(temporary),
            "BOOTSTRAP_TEST_OUTCOME": outcome,
        },
    )
    assert result.returncode == {"success": 0, "install-failure": 42,
                                 "unexpected-source-drift": 1}[outcome], result.stderr
    for relative, expected in original.items():
        assert (repository / relative).read_bytes() == expected, relative
    installed = repository / "ui/node_modules/installed-marker"
    if outcome == "install-failure":
        assert not installed.exists()
    else:
        assert installed.read_text() == "installed"
    assert not list(temporary.iterdir())
    if outcome == "unexpected-source-drift":
        assert (repository / "ui/extra-source.mjs").read_text() == "unexpected mutation"
        assert "ui/extra-source.mjs" in result.stdout
    else:
        clean = subprocess.run(
            ["git", "status", "--porcelain"], cwd=repository,
            capture_output=True, text=True, check=True,
        )
        assert clean.stdout == ""
    if outcome == "success":
        profile = subprocess.run(
            ["node", "--test", "--test-name-pattern",
             "committed Bun application profile|coordinated Bun lock root swaps",
             "scripts/application-dependency-profile.test.mjs"],
            cwd=repository / "ui", capture_output=True, text=True, timeout=30,
        )
        assert profile.returncode == 0, profile.stdout + profile.stderr
