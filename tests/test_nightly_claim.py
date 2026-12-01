from __future__ import annotations

import importlib.util
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("nightly_claim", ROOT / "scripts/nightly_claim.py")
assert SPEC and SPEC.loader
nightly = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nightly)

SOURCE = "a" * 40
POLICY = json.loads((ROOT / ".github/stack-tag-policy.json").read_text(encoding="utf-8"))
REQUIRED_WORKFLOWS = tuple(entry["path"] for entry in POLICY["required_workflows"])


def runs(*, failed: str | None = None) -> dict:
    return {"workflow_runs": [
        {"id": index + 10, "path": path, "event": "merge_group",
         "head_sha": SOURCE, "head_branch": "main", "status": "completed",
         "conclusion": "failure" if path == failed else "success"}
        for index, path in enumerate(REQUIRED_WORKFLOWS)
    ]}


def claim(*, workflow_runs: dict | None = None, policy: dict | None = None,
          repository: str = "ElevenID/marty-ui") -> dict:
    return nightly.create_claim(
        repository=repository, version="1.2.3", date="20261005",
        run_id="12345", source_sha=SOURCE,
        stack_lock={"schema": "marty.stack-lock/v1", "release": "marty-ui@1.2.3",
                    "release_state": "eligible"},
        workflow_runs=workflow_runs if workflow_runs is not None else runs(),
        policy=policy if policy is not None else POLICY,
    )


def preparation_run(*, repository_name: str = "ElevenID/marty-ui", **updates: object) -> dict:
    repository = {"id": 1140864197, "full_name": repository_name}
    result = {"id": 12345, "path": nightly.PREPARATION_WORKFLOW,
              "event": "workflow_dispatch", "head_branch": "main", "head_sha": SOURCE,
              "repository": repository, "head_repository": repository.copy(),
              "status": "completed", "conclusion": "success"}
    result.update(updates)
    return result


def test_nightly_claim_is_distinct_no_write_identity() -> None:
    result = claim()
    assert result["tag"] == "v1.2.3-nightly.20261005.12345"
    assert result["tier"] == "nightly"
    assert result["qualification"] == "not_started"
    assert result["publication"] == "prohibited"
    assert nightly.validate_intake(
        result, preparation_run(), current_main_sha=SOURCE, policy=POLICY
    ) == result


@pytest.mark.parametrize("version,date,run_id", [
    ("1.2.3-rc.1", "20261005", "12345"),
    ("01.2.3", "20261005", "12345"),
    ("1.2.3", "20260230", "12345"),
    ("1.2.3", "20261005", "0"),
])
def test_reject_invalid_nightly_identity(version: str, date: str, run_id: str) -> None:
    with pytest.raises((nightly.NightlyClaimError, ValueError)):
        nightly.create_claim(
            repository="ElevenID/marty-ui", version=version, date=date,
            run_id=run_id, source_sha=SOURCE,
            stack_lock={"schema": "marty.stack-lock/v1", "release": f"marty-ui@{version}",
            "release_state": "eligible"}, workflow_runs=runs(), policy=POLICY,
        )


def test_reject_missing_or_failed_exact_source_gate() -> None:
    with pytest.raises(nightly.NightlyClaimError, match="workflow failed"):
        claim(workflow_runs=runs(failed=REQUIRED_WORKFLOWS[0]))
    wrong_source = runs()
    wrong_source["workflow_runs"][0]["head_sha"] = "b" * 40
    with pytest.raises(nightly.NightlyClaimError, match="workflow missing"):
        claim(workflow_runs=wrong_source)


def test_latest_exact_source_gate_must_pass() -> None:
    duplicate = runs()
    duplicate["workflow_runs"].append({
        "id": 100, "path": REQUIRED_WORKFLOWS[0], "event": "merge_group",
        "head_sha": SOURCE, "head_branch": "gh-readonly-queue/main/test",
        "status": "completed", "conclusion": "failure",
    })
    with pytest.raises(nightly.NightlyClaimError, match="workflow failed"):
        claim(workflow_runs=duplicate)


@pytest.mark.parametrize("run_change", [
    {"event": "repository_dispatch"},
    {"path": ".github/workflows/prepare-stack-tag.yml"},
    {"head_sha": "b" * 40},
    {"conclusion": "failure"},
    {"id": 99999},
])
def test_intake_rejects_wrong_run(run_change: dict) -> None:
    with pytest.raises(nightly.NightlyClaimError):
        nightly.validate_intake(
            claim(), preparation_run(**run_change), current_main_sha=SOURCE, policy=POLICY
        )


@pytest.mark.parametrize("claim_name", ["ElevenID/marty-ui", "ElevenID/application"])
def test_intake_accepts_original_and_current_claims_after_rename(claim_name: str) -> None:
    payload = claim(repository=claim_name)
    run = preparation_run(repository_name="ElevenID/application")
    assert nightly.validate_intake(payload, run, current_main_sha=SOURCE, policy=POLICY) == payload


def test_intake_rejects_future_claim_on_legacy_run() -> None:
    with pytest.raises(nightly.NightlyClaimError, match="does not match preparation"):
        nightly.validate_intake(claim(repository="ElevenID/application"), preparation_run(),
                                current_main_sha=SOURCE, policy=POLICY)


@pytest.mark.parametrize("field", ["repository", "head_repository"])
@pytest.mark.parametrize("metadata", [
    None,
    {"id": 99999, "full_name": "ElevenID/application"},
    {"id": 1140864197, "full_name": "ElevenID/unreviewed"},
])
def test_intake_rejects_unbound_repository(field: str, metadata: object) -> None:
    run = preparation_run(repository_name="ElevenID/application", **{field: metadata})
    with pytest.raises(nightly.NightlyClaimError, match=field):
        nightly.validate_intake(claim(), run, current_main_sha=SOURCE, policy=POLICY)


def test_intake_rejects_stale_main_and_claim_tampering() -> None:
    with pytest.raises(nightly.NightlyClaimError, match="no longer main"):
        nightly.validate_intake(
            claim(), preparation_run(), current_main_sha="b" * 40, policy=POLICY
        )
    changed = claim()
    changed["publication"] = "permitted"
    with pytest.raises(nightly.NightlyClaimError, match="cannot authorize publication"):
        nightly.validate_intake(changed, preparation_run(), current_main_sha=SOURCE, policy=POLICY)
    changed = claim()
    changed["tag"] = "v1.2.3"
    with pytest.raises(nightly.NightlyClaimError):
        nightly.validate_intake(changed, preparation_run(), current_main_sha=SOURCE, policy=POLICY)


def test_new_required_policy_gate_cannot_be_silently_omitted() -> None:
    expanded = {**POLICY, "required_workflows": [
        *POLICY["required_workflows"],
        {"path": ".github/workflows/new-required.yml", "event": "merge_group"},
    ]}
    with pytest.raises(nightly.NightlyClaimError, match="workflow missing"):
        claim(policy=expanded)
    with pytest.raises(nightly.NightlyClaimError, match="incomplete"):
        nightly.validate_intake(
            claim(), preparation_run(), current_main_sha=SOURCE, policy=expanded
        )


def test_workflow_contract_has_no_stable_or_recording_dispatch() -> None:
    prepare = (ROOT / ".github/workflows/prepare-nightly-claim.yml").read_text()
    intake = (ROOT / ".github/workflows/nightly-claim-intake.yml").read_text()
    for workflow in (prepare, intake):
        assert "cd.yml" not in workflow
        assert "e2e-tests.yml" not in workflow
        assert "youtube" not in workflow.lower()
        assert "git push" not in workflow
        assert 'tag_refs="$(git ls-remote --tags origin ' in workflow
        assert "| grep -q ." not in workflow
        assert "retention-days: 30" in workflow
    assert "workflow_run:" in intake
    assert "nightly-claim.json" in prepare
    for workflow in (prepare, intake):
        assert "github.repository_id == '1140864197'" in workflow
        assert "github.ref_protected" in workflow
        assert '"repositories/1140864197/actions/runs' in workflow


@pytest.mark.parametrize("workflow_name", [
    "prepare-nightly-claim.yml", "nightly-claim-intake.yml", "prepare-stack-tag.yml",
])
def test_tag_lookup_failure_cannot_be_accepted_as_absence(workflow_name: str) -> None:
    if sys.platform == "win32":
        pytest.skip("workflow shell model runs under native Bash in Linux CI")
    source = (ROOT / ".github/workflows" / workflow_name).read_text()
    lookup = next(line.strip() for line in source.splitlines()
                  if line.strip().startswith('tag_refs="$(git ls-remote '))
    result = subprocess.run(
        ["bash", "-c", "set -euo pipefail\ngit() { return 42; }\ntag=test\nTAG=test\n"
         + lookup + "\necho accepted"],
        check=False, capture_output=True, text=True,
    )
    assert result.returncode == 42
    assert "accepted" not in result.stdout


@pytest.mark.parametrize("name", ["ElevenID/marty-ui", "ElevenID/application"])
def test_intake_payload_survives_checkout_cleanup(tmp_path: Path, name: str) -> None:
    """Execute the actual intake shell before checkout's destructive clean."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/nightly-claim-intake.yml").read_text())
    steps = workflow["jobs"]["intake"]["steps"]
    intake = steps[0]
    assert "actions/checkout@" in steps[1]["uses"]
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    tools = tmp_path / "bin"
    tools.mkdir()
    gh = tools / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if args[0] == 'api':\n"
        f"    print(json.dumps({preparation_run(repository_name=name)!r}))\n"
        "elif args[:2] == ['run', 'download']:\n"
        "    target = pathlib.Path(args[args.index('--dir') + 1])\n"
        "    target.mkdir(parents=True)\n"
        f"    (target / 'nightly-claim.json').write_text(json.dumps({claim()!r}))\n"
        "else:\n"
        "    raise SystemExit(42)\n"
    )
    gh.chmod(0o755)
    env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
           "RUNNER_TEMP": str(runner_temp), "GITHUB_REPOSITORY": name,
           "CLAIM_RUN_ID": "12345"}
    subprocess.run(["bash", "-c", intake["run"]], cwd=workspace, env=env,
                   check=True, capture_output=True, text=True)
    subprocess.run(["git", "init", "-q"], cwd=workspace, check=True)
    (workspace / "would-have-been-deleted.json").write_text("{}")
    subprocess.run(["git", "clean", "-ffdx"], cwd=workspace, check=True,
                   capture_output=True, text=True)
    assert not (workspace / "would-have-been-deleted.json").exists()
    intake_dir = runner_temp / "nightly-claim-intake"
    payload = json.loads((intake_dir / "claim/nightly-claim.json").read_text())
    producer = json.loads((intake_dir / "preparation-run.json").read_text())
    assert nightly.validate_intake(payload, producer, current_main_sha=SOURCE, policy=POLICY) == claim()
    consumer = next(step["run"] for step in steps
                    if step.get("name") == "Require same current main and no existing tag")
    assert '--claim "$intake_dir/claim/nightly-claim.json"' in consumer
    assert '--run-json "$intake_dir/preparation-run.json"' in consumer


@pytest.mark.parametrize("workflow_name", [
    "prepare-nightly-claim.yml", "nightly-claim-intake.yml",
])
def test_exact_main_claim_reads_do_not_fetch_repository_history(workflow_name: str) -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text())
    steps = next(job["steps"] for job in workflow["jobs"].values() if "steps" in job)
    checkout = next(step for step in steps if "actions/checkout@" in step.get("uses", ""))
    assert checkout["with"]["fetch-depth"] == 1
    assert checkout["with"]["persist-credentials"] is False
    text = "\n".join(step.get("run", "") for step in steps)
    assert "git fetch --no-tags --depth=1 origin +refs/heads/main:refs/remotes/origin/main" in text


def test_stable_claim_preserves_complete_history_for_original_source_authority(tmp_path: Path) -> None:
    workflow = yaml.safe_load((ROOT / '.github/workflows/prepare-stack-tag.yml').read_text())
    steps = next(job['steps'] for job in workflow['jobs'].values() if 'steps' in job)
    checkout = next(step for step in steps if 'actions/checkout@' in step.get('uses', ''))
    assert checkout['with']['fetch-depth'] == 0
    assert checkout['with']['persist-credentials'] is False
    wait = next(step for step in steps if step.get('name') == 'Wait for the admitted original full CI before claiming')
    assert wait['env']['QUALIFICATION_RUN_ID'] == '${{ inputs.qualification_run_id }}'
    assert wait['run'] == 'python scripts/wait_release_dependency.py full-ci --run-id "$QUALIFICATION_RUN_ID"'
    commands = [line.strip() for step in steps for line in step.get('run', '').splitlines()
                if line.strip().startswith('git fetch ')]
    assert commands == ['git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main']

    def git(*args, cwd=tmp_path):
        return subprocess.check_output(['git', '-c', 'user.name=Synthetic Test',
            '-c', 'user.email=synthetic@example.invalid', *map(str,args)], cwd=cwd, stderr=subprocess.PIPE).decode().strip()
    origin = tmp_path / 'origin.git'
    writer = tmp_path / 'writer'
    checkout_dir = tmp_path / 'checkout'
    git('init', '--bare', origin)
    writer.mkdir()
    git('init', '-b', 'main', cwd=writer)
    for index in range(3):
        (writer/'source.txt').write_text(str(index))
        git('add', 'source.txt', cwd=writer)
        git('commit', '-m', 'synthetic source history', cwd=writer)
    original = git('rev-parse', 'HEAD', cwd=writer)
    git('remote', 'add', 'origin', origin.as_uri(), cwd=writer)
    git('push', 'origin', 'main', cwd=writer)
    git('clone', '--no-local', '--branch', 'main', origin.as_uri(), checkout_dir)
    (writer/'source.txt').write_text('unrelated main advancement')
    git('commit', '-am', 'synthetic later source', cwd=writer)
    git('push', 'origin', 'main', cwd=writer)
    # Run the workflow's actual fetch against a disposable local remote. A
    # depth=1 fetch here would silently reintroduce .git/shallow despite the
    # initial full checkout, making the source-authority proof refuse.
    git(*shlex.split(commands[0])[1:], cwd=checkout_dir)
    assert git('rev-parse', '--is-shallow-repository', cwd=checkout_dir) == 'false'
    assert git('merge-base', '--is-ancestor', original, 'origin/main', cwd=checkout_dir) == ''
    assert git('rev-list', '--count', 'origin/main', cwd=checkout_dir) == '4'
    # Negative control: the former follow-up fetch makes a fully cloned
    # repository shallow, and the real source-authority proof rejects it.
    from release_source_authority import History, SourceAuthorityError
    History(checkout_dir, 30).pristine()
    git('fetch', '--no-tags', '--depth=1', 'origin',
        '+refs/heads/main:refs/remotes/origin/main', cwd=checkout_dir)
    assert git('rev-parse', '--is-shallow-repository', cwd=checkout_dir) == 'true'
    with pytest.raises(SourceAuthorityError, match='source history must be complete'):
        History(checkout_dir, 30).pristine()
