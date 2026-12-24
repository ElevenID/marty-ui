"""Execute source-bound classification and reject malformed aggregate evidence."""
from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("affected", ROOT / "scripts/ci/affected_components.py")
CI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CI)
sys.path.insert(0, str(ROOT / "scripts/ci"))
try:
    from codeql_scope import parse_diff
finally:
    sys.path.pop(0)


def environment(event="pull_request"):
    return {"EVENT_NAME": event, "SOURCE_SHA": "a" * 40, "HEAD_SHA": "a" * 40,
            "REPOSITORY_PRIVATE": "false",
            "BASE_SHA": "b" * 40 if event in {"pull_request", "merge_group"} else ""}


def plan(event="pull_request", ui=False):
    flags = {f: "false" for f in CI.FLAGS}
    if ui:
        flags.update(ui="true", website="true", security="true")
    else:
        flags.update({f: "true" for f in ("all", "ui", "website", "python", "rust", "rust_runtime",
                                        "openbao", "release", "verification", "security", "helm_chart")})
    return CI.make_plan({**flags, "rust_matrix": json.dumps(CI.FULL_MATRIX)}, environment(event))


def results(value):
    needs = {j: {"result": "success" if j in value["selected_jobs"] else "skipped", "outputs": {}}
             for j in CI.JOB_FLAGS}
    needs[CI.PUBLIC_JOB] = {"result": "success" if value["event"] in {"merge_group", "workflow_dispatch"} else "skipped"}
    needs["changes"]["outputs"] = {f: str(v).lower() for f, v in value["flags"].items()}
    needs["changes"]["outputs"]["rust_matrix"] = json.dumps(value["rust_matrix"])
    needs["changes"]["outputs"]["shared_cold_images"] = "false"
    return needs


@pytest.mark.parametrize("event", ["pull_request", "merge_group", "schedule", "workflow_dispatch"])
def test_exact_full_plan_satisfies_every_known_job(event):
    value = plan(event)
    CI.check_results(value, results(value), environment(event))
    assert value["unselected_jobs"] == []


@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
def test_retired_website_only_plan_cannot_narrow_current_qualification(event):
    flags = {f: "false" for f in CI.FLAGS}
    flags.update(website="true", website_only="true")
    with pytest.raises(ValueError, match="retired website-only"):
        CI.make_plan({**flags, "rust_matrix": json.dumps(CI.FULL_MATRIX)}, environment(event))


@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
def test_full_plan_requires_dedicated_helm_owner(event):
    value = plan(event)
    value["flags"]["helm_chart"] = False
    value["selected_jobs"].remove("test-kubernetes-chart")
    value["unselected_jobs"].append("test-kubernetes-chart")
    with pytest.raises(ValueError, match="Helm chart must follow full qualification"):
        CI.check_results(value, results(value), environment(event))


def test_only_verified_acme_fixture_plans_may_omit_the_release_contracts():
    flags = dict.fromkeys(CI.FLAGS, "false")
    flags.update(rust="true", acme_fixture_only="true", rust_matrix='["contracts"]')
    value = CI.make_plan(flags, environment())
    assert "test-release-contracts" in value["unselected_jobs"]
    assert "test-rust-services" in value["unselected_jobs"]
    assert "test-native-operator" in value["unselected_jobs"]
    assert "rust-lint-policy" in value["selected_jobs"]
    needs = results(value)
    CI.check_results(value, needs, environment())
    needs["rust-lint-policy"]["result"] = "skipped"
    with pytest.raises(ValueError, match="rust-lint-policy"):
        CI.check_results(value, needs, environment())
    for mixed in ("release", "verification", "rust_runtime", "helm_chart", "ui"):
        with pytest.raises(ValueError):
            CI.make_plan({**flags, mixed: "true"}, environment())
    with pytest.raises(ValueError):
        CI.make_plan(flags, environment("merge_group"))
    regular = CI.make_plan({**flags, "acme_fixture_only": "false"}, environment())
    assert "test-release-contracts" in regular["selected_jobs"]


@pytest.mark.parametrize("key", ["event", "source_sha", "base_sha", "head_sha"])
def test_plan_cannot_be_replayed_for_another_event_or_tree(key):
    value = plan()
    value[key] = "schedule" if key == "event" else "c" * 40
    with pytest.raises(ValueError, match="event/base/head/source"):
        CI.check_results(value, results(value), environment())


@pytest.mark.parametrize("mutation", ["extra", "missing", "bool-version", "flag", "flag-type", "roster", "matrix", "retired-website", "full-omission"])
def test_plan_is_closed_and_self_consistent(mutation):
    value = plan()
    if mutation == "extra": value["unexpected"] = True
    elif mutation == "missing": del value["head_sha"]
    elif mutation == "bool-version": value["schema_version"] = True
    elif mutation == "flag": value["flags"]["unexpected"] = False
    elif mutation == "flag-type": value["flags"]["rust"] = "true"
    elif mutation == "roster": value["selected_jobs"].remove("test-rust-services")
    elif mutation == "matrix": value["rust_matrix"] = ["contracts"]
    elif mutation == "retired-website": value["flags"]["website_only"] = True
    elif mutation == "full-omission": value["flags"]["security"] = False
    with pytest.raises(ValueError): CI.validate_plan(value, environment())


@pytest.mark.parametrize("job", sorted(set(CI.JOB_FLAGS) | {CI.PUBLIC_JOB}))
@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped", ""])
def test_selected_jobs_must_complete_successfully(job, result):
    value = plan("merge_group")
    needs = results(value)
    needs[job]["result"] = result
    with pytest.raises(ValueError): CI.check_results(value, needs, environment("merge_group"))


@pytest.mark.parametrize(("event", "ui"), [
    ("pull_request", False), ("pull_request", True), ("merge_group", False),
    ("schedule", False), ("workflow_dispatch", False),
])
def test_public_native_lane_follows_the_exact_event(event, ui):
    value = plan(event, ui=ui)
    needs = results(value)
    unexpected = "skipped" if event in {"merge_group", "workflow_dispatch"} else "success"
    for result in (unexpected, "failure", "cancelled", ""):
        needs[CI.PUBLIC_JOB]["result"] = result
        with pytest.raises(ValueError, match=CI.PUBLIC_JOB):
            CI.check_results(value, needs, environment(event))
    del needs[CI.PUBLIC_JOB]
    with pytest.raises(ValueError, match="roster"):
        CI.check_results(value, needs, environment(event))


@pytest.mark.parametrize("event", ["pull_request", "merge_group", "schedule", "workflow_dispatch"])
def test_private_repository_requires_native_skip_and_preserves_every_other_result(event):
    value = plan(event)
    env = {**environment(event), "REPOSITORY_PRIVATE": "true"}
    needs = results(value)
    needs[CI.PUBLIC_JOB]["result"] = "success"
    with pytest.raises(ValueError, match=CI.PUBLIC_JOB):
        CI.check_results(value, needs, env)
    needs[CI.PUBLIC_JOB]["result"] = "skipped"
    CI.check_results(value, needs, env)
    needs["test-rust-services"]["result"] = "skipped"
    with pytest.raises(ValueError, match="test-rust-services"):
        CI.check_results(value, needs, env)


@pytest.mark.parametrize("visibility", [None, "", "TRUE", "public", False])
def test_native_gate_refuses_missing_or_ambiguous_repository_visibility(visibility):
    env = {**environment(), "REPOSITORY_PRIVATE": visibility}
    with pytest.raises(ValueError, match="repository visibility"):
        CI.check_results(plan(), results(plan()), env)


@pytest.mark.parametrize("mutation", ["extra-job", "missing-job", "unexpected-success", "flag-output", "matrix-output"])
def test_result_roster_and_outputs_match_the_plan(mutation):
    value = plan(ui=True)
    needs = results(value)
    if mutation == "extra-job": needs["unreviewed"] = {"result": "success"}
    elif mutation == "missing-job": del needs["security"]
    elif mutation == "unexpected-success": needs["test-rust-services"]["result"] = "success"
    elif mutation == "flag-output": needs["changes"]["outputs"]["rust"] = "true"
    elif mutation == "matrix-output": needs["changes"]["outputs"]["rust_matrix"] = '["contracts"]'
    with pytest.raises(ValueError): CI.check_results(value, needs, environment())


@pytest.mark.parametrize("key", ["SOURCE_SHA", "HEAD_SHA", "BASE_SHA", "EVENT_NAME"])
def test_comparison_identity_is_required(key):
    env = environment()
    env[key] = ""
    with pytest.raises(ValueError): CI.identity(env)


def test_duplicate_json_keys_are_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        CI.load_json('{"schema_version":1,"schema_version":1}')


def test_retired_marketing_ownership_never_authorizes_a_current_fast_lane(tmp_path):
    repo, _, _ = fixture_repo(tmp_path)
    for path in ["ui/src/components/Marketing.jsx", "ui/src/website.jsx", "ui/src/apps/website/App.jsx",
                 "ui/scripts/test_crawler_artifacts.py", "ui/src/App.jsx", "ui/src/components/LandingPage.jsx", "ui/src/auth/AuthProvider.jsx",
                 "ui/src/locales/en.json", "ui/public/favicon.svg", "ui/package-lock.json",
                 "ui/vite.config.ts", "contracts/website-source-ownership.json",
                 "ui/scripts/web-surface-build-contract.mjs", "new-unowned-input"]:
        assert not CI.website_only(repo, path.encode() + b"\0"), path
    first = b"ui/src/components/Marketing.jsx"
    for data in [b"", first, first + b"\0" + first + b"\0", first + b"\0ui/src/App.jsx\0"]:
        assert not CI.website_only(repo, data)


@pytest.mark.parametrize("job", ["test-ui-crawler-artifacts", "test-ui-crawler-nginx"])
@pytest.mark.parametrize("location", ["plan", "results"])
def test_retired_crawler_job_evidence_is_rejected(job, location):
    value = plan()
    needs = results(value)
    if location == "plan":
        value["selected_jobs"] = sorted([*value["selected_jobs"], job])
    else:
        needs[job] = {"result": "success"}
    with pytest.raises(ValueError, match="roster"):
        CI.check_results(value, needs, environment())


def fixture_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in ("affected_components.sh", "affected_components.py", "codeql_scope.py"):
        target = repo / "scripts/ci" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / "scripts/ci" / name).read_bytes())
    roster = {"schema_version": 1, "modules": ["ui/src/components/Marketing.jsx"]}
    (repo / "contracts").mkdir()
    (repo / "contracts/website-source-ownership.json").write_text(json.dumps(roster))
    for name in ("README.md", "CONTRIBUTING.md", "ui/src/components/Marketing.jsx", "ui/src/App.jsx"):
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("initial\n")
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()
    git("init", "-q")
    git("config", "user.name", "CI fixture")
    git("config", "user.email", "ci@example.invalid")
    git("add", ".")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    git("remote", "add", "origin", str(repo))
    return repo, git, base



@pytest.mark.parametrize(("event", "path", "selected"), [
    ("pull_request", "deploy/helm/marty/templates/deployment.yaml", True),
    ("pull_request", "scripts/reload_kubernetes_legacy_workloads.py", True),
    ("pull_request", "deploy-config/catalog/secrets.json", True),
    ("pull_request", "release/stack-lock.json", True),
    ("pull_request", "tests/test_ci_workflow_performance.py", False),
    ("pull_request", "tests/test_rust_contract_execution.py", True),
    ("pull_request", "README.md", False),
    ("merge_group", "deploy/helm/marty/templates/deployment.yaml", True),
    ("merge_group", "README.md", True),
])
def test_helm_job_follows_exact_change_scope(tmp_path, event, path, selected):
    repo, git, base = fixture_repo(tmp_path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("changed\n")
    git("add", ".")
    git("commit", "-qm", "change one candidate input")
    sha = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.touch()
    env = {**os.environ, **environment(event),
           "SOURCE_SHA": sha, "HEAD_SHA": sha, "BASE_SHA": base,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo,
                   env=env, check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    assert value["flags"]["helm_chart"] is selected
    assert ("test-kubernetes-chart" in value["selected_jobs"]) is selected
    needs = results(value)
    CI.check_results(value, needs, env)
    if selected:
        needs["test-kubernetes-chart"]["result"] = "cancelled"
        with pytest.raises(ValueError, match="test-kubernetes-chart"):
            CI.check_results(value, needs, env)


@pytest.mark.parametrize(("event", "change", "scoped"), [
    ("pull_request", "patch", True),
    ("pull_request", "mixed", False),
    ("pull_request", "digest", False),
    ("pull_request", "state", False),
    ("pull_request", "minor", False),
    ("pull_request", "downgrade", False),
    ("pull_request", "duplicate", False),
    ("pull_request", "executable", False),
    ("merge_group", "patch", False),
])
def test_only_forward_patch_lock_edits_scope_ordinary_ci(tmp_path, event, change, scoped):
    repo, git, _ = fixture_repo(tmp_path)
    lock = repo / "release/stack-lock.json"
    lock.parent.mkdir()
    contents = {
        "schema": "marty.stack-lock/v1",
        "release": "marty-ui@1.1.305",
        "release_state": "eligible",
        "components": [{"name": "marty-cli", "digest": "sha256:" + "a" * 64}],
    }
    lock.write_text(json.dumps(contents, indent=2) + "\n")
    git("add", "-A")
    git("commit", "-qm", "record protected release")
    base = git("rev-parse", "HEAD")
    contents["release"] = {
        "minor": "marty-ui@1.2.0", "downgrade": "marty-ui@1.1.304",
    }.get(change, "marty-ui@1.1.306")
    if change == "digest":
        contents["components"][0]["digest"] = "sha256:" + "b" * 64
    if change == "state":
        contents["release_state"] = "hold"
    serialized = json.dumps(contents, indent=2) + "\n"
    if change == "duplicate":
        serialized = serialized.replace('  "release_state": "eligible",',
                                        '  "release_state": "hold",\n  "release_state": "eligible",')
    lock.write_text(serialized)
    if change == "mixed":
        (repo / "README.md").write_text("updated\n")
    git("add", "-A")
    if change == "executable":
        git("update-index", "--chmod=+x", "release/stack-lock.json")
    git("commit", "-qm", "prepare candidate release")
    head = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.touch()
    env = {**os.environ, **environment(event), "BASE_SHA": base, "SOURCE_SHA": head, "HEAD_SHA": head,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo,
                   env=env, check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    owners = ["changes", "public-protocol-contract", "test-release-contracts"]
    assert value["selected_jobs"] == (owners if scoped else sorted(CI.JOB_FLAGS))
    assert value["flags"]["release"] and not value["flags"]["release_policy_test_only"]
    CI.check_results(value, results(value), env)


@pytest.mark.parametrize(("event", "change", "scoped"), [
    ("pull_request", "regular", True),
    ("pull_request", "add", False),
    ("pull_request", "delete", False),
    ("pull_request", "mode", False),
    ("pull_request", "unknown", False),
    ("merge_group", "regular", False),
])
def test_release_contract_scopes_exact_policy_test_edits(tmp_path, event, change, scoped):
    repo, git, _ = fixture_repo(tmp_path)
    files = [repo / name for name in (
        "tests/test_rust_contract_execution.py",
        "tests/test_passport_supported_infra_images.py",
        "tests/test_ci_workflow_performance.py",
        "tests/test_oss_boundary.py",
        "tests/test_public_protocol_documentation.py",
        "tests/test_sanitize_sccache_stats.py",
    )]
    files[0].parent.mkdir()
    for target in files[1:] if change == "add" else files:
        target.write_text("initial\n")
    git("add", "-A")
    git("commit", "-qm", "stage release-owned tests")
    base = git("rev-parse", "HEAD")
    for target in files:
        target.write_text("updated\n")
    if change == "delete":
        files[0].unlink()
    if change == "unknown":
        (repo / "tests/test_unreviewed_source_contract.py").write_text("unknown\n")
    git("add", "-A")
    if change == "mode":
        git("update-index", "--chmod=+x", files[0].relative_to(repo).as_posix())
    git("commit", "-qm", "edit release-owned tests")
    sha = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.touch()
    env = {**os.environ, **environment(event), "BASE_SHA": base,
           "SOURCE_SHA": sha, "HEAD_SHA": sha,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    assert value["flags"]["release_policy_test_only"] is scoped
    if scoped:
        assert value["selected_jobs"] == ["changes", "public-protocol-contract", "test-release-contracts"]
    else:
        assert value["selected_jobs"] == sorted(CI.JOB_FLAGS)
    needs = results(value)
    CI.check_results(value, needs, env)
    needs["test-release-contracts"]["result"] = "skipped"
    with pytest.raises(ValueError, match="test-release-contracts"):
        CI.check_results(value, needs, env)


@pytest.mark.parametrize("path", [
    "tests/test_beta_passport_selector.py",
    "tests/test_ui_release_asset_bootstrap.py",
])
@pytest.mark.parametrize(("event", "change", "full"), [
    ("pull_request", "edit", False),
    ("pull_request", "delete", True),
    ("pull_request", "mode", True),
    ("merge_group", "edit", True),
])
def test_release_fixture_edits_keep_the_full_release_suite(tmp_path, path, event, change, full):
    repo, git, _ = fixture_repo(tmp_path)
    target = repo / path
    target.parent.mkdir()
    target.write_text("initial\n")
    git("add", path)
    git("commit", "-qm", "add existing release fixture")
    base = git("rev-parse", "HEAD")

    (repo / "README.md").write_text("updated docs\n")
    if change == "delete":
        target.unlink()
    else:
        target.write_text("updated fixture\n")
    git("add", "-A")
    if change == "mode":
        git("update-index", "--chmod=+x", path)
    git("commit", "-qm", "change release fixture and docs")
    sha = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    env = {**os.environ, **environment(event), "BASE_SHA": base,
           "SOURCE_SHA": sha, "HEAD_SHA": sha,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    assert value["flags"]["all"] is full
    assert value["flags"]["release_policy_test_only"] is False
    assert value["selected_jobs"] == (
        sorted(CI.JOB_FLAGS) if full
        else ["changes", "public-protocol-contract", "test-release-contracts"]
    )
    CI.check_results(value, results(value), env)


@pytest.mark.parametrize(("event", "change", "scoped"), [
    ("pull_request", "docs", True),
    ("merge_group", "docs", False),
    ("pull_request", "delete", False),
    ("pull_request", "symlink", False),
    ("pull_request", "mixed", False),
    ("pull_request", "windows-guide", False),
])
def test_entrypoint_documentation_optional_native_lane(tmp_path, event, change, scoped):
    repo, git, base = fixture_repo(tmp_path)
    readme = repo / "README.md"
    if change == "delete":
        readme.unlink()
    elif change == "symlink":
        readme.unlink()
        readme.symlink_to("CONTRIBUTING.md")
    else:
        readme.write_text("updated\n")
        if change == "docs":
            (repo / "CONTRIBUTING.md").write_text("updated\n")
        if change == "mixed":
            (repo / "ui/src/App.jsx").write_text("updated\n")
        if change == "windows-guide":
            (repo / "docs").mkdir()
            (repo / "docs/windows-compose-recovery.md").write_text("updated\n")
    git("add", "-A")
    git("commit", "-qm", "document the entry point")
    sha = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.write_text("")
    env = {**os.environ, **environment(event), "SOURCE_SHA": sha, "HEAD_SHA": sha,
           "BASE_SHA": base, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    plan = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    assert plan["flags"]["entrypoint_docs_only"] is scoped
    needs = results(plan)
    CI.check_results(plan, needs, env)
    needs[CI.PUBLIC_JOB]["result"] = "success" if event == "pull_request" else "skipped"
    with pytest.raises(ValueError, match=CI.PUBLIC_JOB):
        CI.check_results(plan, needs, env)


@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
@pytest.mark.parametrize("change", ["marketing", "crawler", "shared", "rename", "delete", "symlink", "newline"])
def test_real_git_diff_never_restores_the_retired_marketing_fast_lane(tmp_path, event, change):
    repo, git, base = fixture_repo(tmp_path)
    source = repo / "ui/src/components/Marketing.jsx"
    if change == "marketing": source.write_text("updated\n")
    elif change == "shared": (repo / "ui/src/App.jsx").write_text("updated\n")
    elif change == "rename": source.rename(repo / "ui/src/components/Moved.jsx")
    elif change == "delete": source.unlink()
    elif change == "symlink":
        source.unlink()
        source.symlink_to("../App.jsx")
    elif change == "crawler":
        path = repo / "ui/scripts/test_crawler_artifacts.py"
        path.parent.mkdir(parents=True)
        path.write_text("# restored retired crawler test\n")
    else:
        path = repo / "ui/src/apps/website/bad\nmodule.jsx"
        path.parent.mkdir(parents=True)
        path.write_text("updated\n")
    git("add", "-A")
    git("commit", "-qm", "change")
    sha = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.write_text("")
    env = {**os.environ, **environment(event), "SOURCE_SHA": sha, "HEAD_SHA": sha,
           "BASE_SHA": base, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    raw = dict(line.split("=", 1) for line in output.read_text().splitlines())
    value = json.loads(raw.pop("plan"))
    CI.validate_plan(value, env)
    assert value["flags"]["website_only"] is False
    assert value["flags"]["ui"] and value["flags"]["website"]
    assert {"test-website", "test-ui", "fast-feedback"} <= set(value["selected_jobs"])
    if event == "merge_group": assert value["flags"]["all"]
    scope_file = tmp_path / "codeql.json"
    subprocess.run([sys.executable, "scripts/ci/codeql_scope.py"], cwd=repo,
                   env={**env, "CODEQL_SCOPE_FILE": str(scope_file)}, check=True, capture_output=True)
    scope = json.loads(scope_file.read_text())
    assert scope["source_sha"] == sha and scope["base_sha"] == base
    assert scope["website_only"] is False
    if change == "rename":
        assert {item["filename"] for item in scope["files"]} == {
            "ui/src/components/Marketing.jsx", "ui/src/components/Moved.jsx"}


def test_keycloak_image_source_selects_the_packaged_keycloak_qualification_lane(tmp_path):
    repo, git, base = fixture_repo(tmp_path)
    source = repo / "keycloak/openbao-provider/Dockerfile"
    source.parent.mkdir(parents=True)
    source.write_text("# changed native Keycloak image\n")
    git("add", ".")
    git("commit", "-qm", "passkey lifecycle")
    sha = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.write_text("")
    env = {**os.environ, **environment(), "SOURCE_SHA": sha, "HEAD_SHA": sha,
           "BASE_SHA": base, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    raw = dict(line.split("=", 1) for line in output.read_text().splitlines())
    value = json.loads(raw["plan"])
    CI.validate_plan(value, env)
    assert value["flags"]["openbao"] and value["flags"]["security"] and value["flags"]["rust"]
    assert "test-openbao-didcomm-plugin" in value["selected_jobs"]


def test_codeql_diff_is_complete_and_preserves_status_without_api_limits():
    raw = b"".join(f"M\0rust/src/input{index}.rs\0".encode() for index in range(3501))
    files = parse_diff(raw)
    assert len(files) == 3501 and files[-1]["filename"] == "rust/src/input3500.rs"
    assert parse_diff(b"D\0old.rs\0A\0new.rs\0") == [
        {"filename": "old.rs", "status": "changed"}, {"filename": "new.rs", "status": "changed"}]
    for broken in (b"M\0path", b"M\0", b"R100\0old\0new\0", b"M\0path\0M\0path\0"):
        with pytest.raises(ValueError): parse_diff(broken)


@pytest.mark.parametrize("language", ["actions", "rust"])
@pytest.mark.parametrize("event,website,expected", [("merge_group", True, None),
                                                   ("pull_request", True, None),
                                                   ("schedule", True, None),
                                                   ("merge_group", False, "true"),
                                                   ("schedule", False, "true")])
def test_codeql_required_check_rejects_retired_website_scope_and_qualifies_every_merge_group(language, event, website, expected):
    workflow = yaml.safe_load((ROOT / f".github/workflows/codeql-{language}.yml").read_text())
    steps = workflow["jobs"][f"analyze-{language}"]["steps"]
    scope = next(step for step in steps if step.get("id") == "scope")["with"]["script"]
    harness = """
const payload = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const output = {};
const fakeRequire = name => {
  if (name !== 'node:fs') throw new Error('unexpected import');
  return {readFileSync: () => JSON.stringify(payload.record)};
};
const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;
new AsyncFunction('core','context','require','process',payload.script)(
  {setOutput:(key,value)=>output[key]=value,info:()=>{}},
  {eventName:payload.event},fakeRequire,{env:{CODEQL_SCOPE_FILE:'verified.json'}}
).then(()=>process.stdout.write(JSON.stringify(output))).catch(error=>{console.error(error);process.exit(1)});
"""
    response = subprocess.run(["node", "-e", harness], text=True, capture_output=True, check=False,
                              input=json.dumps({"script": scope, "event": event,
                                                "record": {"event": event, "website_only": website, "files": []}}))
    if expected is None:
        assert response.returncode != 0 and "Retired website-only" in response.stderr
        assert response.stdout == ""
    else:
        assert response.returncode == 0, response.stderr
        assert json.loads(response.stdout)["analyze"] == expected


def test_workflow_closes_the_same_roster_and_qualifies_current_application_and_customer_surfaces():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    assert set(jobs["ci-gate"]["needs"]) == set(CI.JOB_FLAGS) | {CI.PUBLIC_JOB}
    assert len(CI.JOB_FLAGS) == 17
    assert "lint" not in jobs
    assert not {"test-ui-crawler-artifacts", "test-ui-crawler-nginx"} & set(jobs)
    assert jobs["test-website"]["name"] == "Website Surface"
    assert jobs["ci-gate"]["env"]["REPOSITORY_PRIVATE"] == "${{ github.event.repository.private }}"
    assert jobs["test-website"]["needs"] == ["changes"]
    assert jobs["test-website"]["if"] == "needs.changes.outputs.website == 'true' && needs.changes.outputs.ui_source_only == 'false'"
    commands = "\n".join(step.get("run", "") for step in jobs["test-website"]["steps"])
    for retired in ("test:website", "build:website", "assert-website-dist.mjs", "test_crawler_artifacts.py", "test_nginx_crawler_routes.py"):
        assert retired not in commands
    for command in ("bun run test:application", "bun run build\n", "bun run build:application", "bun run build:selfhost",
                    "node --test scripts/web-surface-contract.test.mjs scripts/web-surface-build-contract.test.mjs scripts/production-build-contract.test.mjs",
                    "python3 scripts/test_nginx_application_routes.py",
                    'python3 scripts/ci/audit-application-dependencies.py',
                    'node scripts/application-source-closure.mjs --fresh-install --package-manager bun --dependency-profile application --frozen-profile-only --runtime-context "$RUNNER_TEMP/application-profile-runtime-context" --report "$RUNNER_TEMP/application-profile-source-closure.json"',
                    'node scripts/application-runtime-context.mjs --context "$RUNNER_TEMP/application-profile-runtime-context" --report "$RUNNER_TEMP/application-profile-runtime.json" --check-container',
                    'node scripts/application-runtime-context.mjs --context "$RUNNER_TEMP/application-profile-runtime-context" --report "$RUNNER_TEMP/application-browser-runtime.json" --check-container --browser-startup --browser-report "$RUNNER_TEMP/application-browser-startup.json" --browser-channel chrome',
                    'node scripts/export-application-source.mjs --repository "$APPLICATION_QUALIFICATION_REPOSITORY" --archive "$RUNNER_TEMP/application-source-package.zip" --manifest "$RUNNER_TEMP/application-source-origin.json" --report "$RUNNER_TEMP/application-source-package.json" --baseline-report "$RUNNER_TEMP/application-profile-source-closure.json"',
                    'node scripts/application-package-consumer.mjs --archive "$RUNNER_TEMP/application-source-package.zip" --manifest "$RUNNER_TEMP/application-source-origin.json" --producer-report "$RUNNER_TEMP/application-source-package.json" --baseline-report "$RUNNER_TEMP/application-profile-source-closure.json" --report "$RUNNER_TEMP/application-package-consumer.json" --runtime-context "$RUNNER_TEMP/application-package-runtime-context"',
                    'node scripts/application-runtime-context.mjs --context "$RUNNER_TEMP/application-package-runtime-context" --report "$RUNNER_TEMP/application-package-runtime.json" --check-container',
                    'node scripts/application-runtime-context.mjs --context "$RUNNER_TEMP/application-package-runtime-context" --report "$RUNNER_TEMP/application-package-browser-runtime.json" --check-container --browser-startup --browser-report "$RUNNER_TEMP/application-package-browser-startup.json" --browser-channel chrome'):
        assert command in commands
    steps = jobs["test-website"]["steps"]
    profile_audit = next(step for step in steps if "audit-application-dependencies.py" in step.get("run", ""))
    profile = next(step for step in steps if "--dependency-profile application" in step.get("run", ""))
    profile_runtime = next(step for step in steps if 'application-runtime-context.mjs --context "$RUNNER_TEMP/application-profile-runtime-context"' in step.get("run", ""))
    source_package = next(step for step in steps if "export-application-source.mjs --repository" in step.get("run", ""))
    package_consumer = next(step for step in steps if "application-package-consumer.mjs --archive" in step.get("run", ""))
    package_runtime = next(step for step in steps if '--report "$RUNNER_TEMP/application-package-runtime.json"' in step.get("run", ""))
    bootstrap = next(step for step in steps if "download-verified-ui-release-assets.sh" in step.get("run", ""))
    browser = next(step for step in steps if "--browser-startup" in step.get("run", ""))
    package_browser = next(step for step in steps if '--browser-report "$RUNNER_TEMP/application-package-browser-startup.json"' in step.get("run", ""))
    surface_tests = next(step for step in steps if "bun run test:application" in step.get("run", ""))
    ordered = [profile_audit, profile, profile_runtime, source_package,
               package_consumer, package_runtime, bootstrap, browser, package_browser, surface_tests]
    assert [steps.index(step) for step in ordered] == sorted(steps.index(step) for step in ordered)
    assert profile_audit["working-directory"] == "${{ github.workspace }}"
    for step in (profile_audit, profile, profile_runtime, source_package,
                 package_consumer, package_runtime, browser, package_browser):
        assert "if" not in step and "continue-on-error" not in step
        assert "--dependencies" not in step["run"] and "||" not in step["run"]
    assert "--browser-channel chrome" in browser["run"] and "--no-sandbox" not in browser["run"]
    assert "--browser-channel chrome" in package_browser["run"] and "--no-sandbox" not in package_browser["run"]
    browser_upload = next(step for step in steps if step.get("with", {}).get("name") == "application-browser-${{ github.run_id }}-${{ github.run_attempt }}")
    assert browser_upload["if"] == "always()"
    assert browser_upload["with"]["path"].splitlines() == [
        "${{ runner.temp }}/application-browser-runtime.json",
        "${{ runner.temp }}/application-browser-startup.json",
    ]
    assert browser_upload["with"]["retention-days"] == 14
    source_package_upload = next(step for step in steps if step.get("with", {}).get("name") == "application-source-package-${{ github.run_id }}-${{ github.run_attempt }}")
    assert source_package_upload["if"] == "always()"
    assert source_package_upload["uses"] == browser_upload["uses"]
    assert source_package_upload["with"]["path"].splitlines() == [
        "${{ runner.temp }}/application-source-package.zip",
        "${{ runner.temp }}/application-source-origin.json",
        "${{ runner.temp }}/application-source-package.json",
        "${{ runner.temp }}/application-package-consumer.json",
        "${{ runner.temp }}/application-package-runtime.json",
        "${{ runner.temp }}/application-package-browser-runtime.json",
        "${{ runner.temp }}/application-package-browser-startup.json",
    ]
    assert source_package_upload["with"]["retention-days"] == 14
    package_scripts = json.loads((ROOT / "ui/package.json").read_text())["scripts"]
    for test in ("scripts/application-config.test.mjs", "scripts/application-source-closure.test.mjs",
                 "scripts/application-dependency-install.test.mjs", "scripts/application-runtime-context.test.mjs",
                 "scripts/application-dependency-profile.test.mjs", "scripts/website-build-tools.test.mjs",
                 "scripts/application-browser-startup.test.mjs", "scripts/export-application-source.test.mjs",
                 "scripts/application-package-consumer.test.mjs"):
        assert test in package_scripts["test:application"]
    guard = next(step for step in jobs["ci-gate"]["steps"] if "CI_PLAN" in step.get("env", {}))
    assert guard["env"]["CI_NEEDS_JSON"] == "${{ toJSON(needs) }}"
    assert "continue-on-error" not in guard and "if" not in guard


@pytest.mark.skipif(os.name != "posix", reason="the hosted application job uses Bash")
@pytest.mark.parametrize("repo, repo_id, event, rehearsal, expected", [
    ("ElevenID/marty-ui", "1140864197", "pull_request", "", "ElevenID/marty-ui"),
    ("ElevenID/marty-ui", "1140864197", "workflow_dispatch", "true", "ElevenID/application"),
    ("ElevenID/application", "1140864197", "merge_group", "", "ElevenID/application"),
    ("a-fork/application", "12345", "pull_request", "", "ElevenID/marty-ui"),
    ("ElevenID/application", "12345", "workflow_dispatch", "true", None),
    ("a-fork/application", "12345", "workflow_dispatch", "true", None),
])
def test_application_ci_selects_one_qualification_identity(tmp_path, repo, repo_id, event, rehearsal, expected):
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["test-website"]["steps"]
    choose = next(step for step in steps if step.get("name") == "Select the application qualification identity")
    github_env = tmp_path / "github.env"
    result = subprocess.run(["bash", "-c", choose["run"]], env={
        **os.environ, "GITHUB_REPOSITORY": repo, "GITHUB_REPOSITORY_ID": repo_id,
        "GITHUB_EVENT_NAME": event, "REHEARSE_APPLICATION_RENAME": rehearsal,
        "GITHUB_ENV": str(github_env),
    }, capture_output=True, text=True, check=False)
    if expected is None:
        assert result.returncode != 0
        assert not github_env.exists()
    else:
        assert result.returncode == 0, result.stderr
        assert github_env.read_text() == f"APPLICATION_QUALIFICATION_REPOSITORY={expected}\n"
    for name in ("Package the verified application source", "Freeze the production application image inputs",
                 "Build and qualify the production application recipe"):
        consumer = next(step for step in steps if step.get("name") == name)
        assert '--repository "$APPLICATION_QUALIFICATION_REPOSITORY"' in consumer["run"]

@pytest.mark.parametrize(("event", "path", "selected"), [
    ("pull_request", ".github/workflows/cd.yml", True),
    ("pull_request", ".github/actions/example/action.yml", True),
    ("pull_request", "services/Dockerfile", True),
    ("pull_request", "scripts/build-rust-service-binaries.sh", True),
    ("pull_request", ".github/rust-public-cache/recipe.json", True),
    ("pull_request", ".github/rust-public-cache/release-recipe.json", True),
    ("pull_request", "docker/rust-build-base.Dockerfile", True),
    ("pull_request", "rust/Cargo.lock", True),
    ("pull_request", "scripts/ci/configure-dockerhub-mirror.sh", True),
    ("pull_request", "scripts/ci/public_rust_cache.py", True),
    ("pull_request", "tests/test_public_rust_cache.py", True),
    ("pull_request", "scripts/ci/affected_components.py", True),
    ("pull_request", "scripts/ci/affected_components.sh", True),
    ("pull_request", "tests/test_affected_components.py", True),
    ("pull_request", "README.md", False),
    ("pull_request", "rust/services/gateway/src/main.rs", False),
    ("merge_group", ".github/workflows/cd.yml", False),
])
def test_workflow_policy_preflight_only_blocks_affected_pr_fanout(tmp_path, event, path, selected):
    repo, git, base = fixture_repo(tmp_path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_file():
        target.write_text(target.read_text(encoding="utf-8") + "\n# edit one input\n", encoding="utf-8")
    else:
        target.write_text("edit one input\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "change one input")
    sha = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.touch()
    env = {**os.environ, **environment(event), "SOURCE_SHA": sha, "HEAD_SHA": sha, "BASE_SHA": base,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo,
                   env=env, check=True, capture_output=True, text=True)
    observed = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert "workflow_policy_preflight" not in observed
    policy = json.loads(observed["plan"])
    assert "workflow_policy_preflight" not in policy["flags"]
    CI.check_results(policy, results(policy), env)

    workflow_path = ROOT / ".github/workflows/ci.yml"
    steps = yaml.safe_load(workflow_path.read_text())["jobs"]["changes"]["steps"]
    selector = next(step for step in steps if step.get("id") == "early-policy")
    audit = next(step for step in steps if step.get("name") ==
                 "Audit changed workflow policy before starting downstream jobs")
    assert selector["if"] == (
        "github.event_name == 'pull_request' && steps.classify.outputs.release_policy_test_only != 'true'"
    )
    assert audit["if"] == "steps.early-policy.outputs.required == 'true'"
    assert steps.index(selector) < steps.index(audit)
    if event == "pull_request":
        policy_output = tmp_path / "policy.outputs"
        subprocess.run(["bash", "-c", selector["run"]], cwd=repo,
                       env={**env, "GITHUB_OUTPUT": str(policy_output)},
                       check=True, capture_output=True, text=True)
        assert policy_output.exists() == selected
        if selected:
            assert policy_output.read_text() == "required=true\n"


@pytest.mark.parametrize("event,mutation,scoped", [
    ("pull_request", "pins", True),
    ("merge_group", "pins", False),
    ("pull_request", "other-component", False),
    ("pull_request", "other-workflow-input", False),
    ("pull_request", "unpaired-reference", False),
    ("pull_request", "mixed", False),
    ("pull_request", "executable", False),
    ("pull_request", "other-archive-host", False),
])
def test_only_complete_integration_harness_pin_changes_scope_ordinary_ci(tmp_path, event, mutation, scoped):
    repo, git, _ = fixture_repo(tmp_path)
    paths = CI.INTEGRATION_PIN_PATHS
    before = {p: (ROOT / p).read_text(encoding="utf-8") for p in paths}
    _, version, commit, digest, _ = CI.integration_lock_pin(before["release/stack-lock.json"].encode())
    next_version = version.rsplit(".", 1)[0] + "." + str(int(version.rsplit(".", 1)[1]) + 1)
    for path, text in before.items():
        (repo / path).parent.mkdir(exist_ok=True, parents=True)
        (repo / path).write_text(text, encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "record protected harness")
    base = git("rev-parse", "HEAD")
    for path, text in before.items():
        replacement = text.replace(version, next_version).replace(commit, "b" * 40)
        replacement = replacement.replace(digest, "sha256:" + "c" * 64)
        (repo / path).write_text(replacement, encoding="utf-8")
    if mutation == "other-component":
        lock = repo / "release/stack-lock.json"
        data = json.loads(lock.read_text())
        previous_component = next(c for c in data["components"] if c["name"] != "marty-integration-tests")
        previous_component["version"] = "9.9.9"
        lock.write_text(json.dumps(data))
    if mutation == "other-workflow-input":
        workflow = repo / ".github/workflows/cd.yml"
        workflow.write_text(workflow.read_text().replace("collect_only: true", "collect_only: false"))
    if mutation == "unpaired-reference":
        contract = repo / "scripts/selfhost_handoff_contract.py"
        contract.write_text(contract.read_text().replace("b" * 40, "d" * 40))
    if mutation == "mixed":
        (repo / "README.md").write_text("updated\n")
    if mutation == "other-archive-host":
        lock = repo / "release/stack-lock.json"
        lock.write_text(lock.read_text().replace(
            "github.com/ElevenID/marty-integration-tests", "example.com/ElevenID/marty-integration-tests"))
    git("add", "-A")
    if mutation == "executable":
        git("update-index", "--chmod=+x", "scripts/selfhost_handoff_contract.py")
    git("commit", "-qm", "prepare candidate harness")
    source = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    env = {**os.environ, **environment(event), "SOURCE_SHA": source, "HEAD_SHA": source, "BASE_SHA": base,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    selected = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    assert selected["flags"]["all"] is not scoped
    if scoped:
        assert selected["selected_jobs"] == ["changes", "public-protocol-contract", "security", "test-release-contracts"]
        assert not selected["flags"]["release_policy_test_only"]
    CI.check_results(selected, results(selected), env)


def test_policy_preflight_uses_same_revision_as_required_audit():
    changes = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["changes"]["steps"]
    early_audit = next(step for step in changes if step.get("name") ==
                       "Audit changed workflow policy before starting downstream jobs")
    required_policy = yaml.safe_load((ROOT / ".github/workflows/open-source-policy.yml").read_text())
    required_audit = next(step["uses"] for step in required_policy["jobs"]["policy"]["steps"]
                          if step.get("uses", "").startswith("ElevenID/.github/.github/actions/open-source-audit@"))
    assert early_audit["uses"] == required_audit

@pytest.mark.parametrize("event", ["pull_request", "merge_group", "schedule"])
def test_cold_image_route_requires_the_same_job_selfhost_result(event):
    value = plan(event)
    needs = results(value)
    needs["changes"]["outputs"]["shared_cold_images"] = "true"
    with pytest.raises(ValueError, match="shared self-host acceptance"):
        CI.check_results(value, needs, environment(event))
    needs["test-rust-service-images"]["outputs"]["shared_selfhost_result"] = "success"
    CI.check_results(value, needs, environment(event))

    without_rust = plan(ui=True)
    wrong = results(without_rust)
    wrong["changes"]["outputs"]["shared_cold_images"] = "true"
    with pytest.raises(ValueError, match="invalid shared cold image route"):
        CI.check_results(without_rust, wrong, environment())


def test_manual_dispatch_cannot_claim_the_shared_cold_image_route():
    value = plan("workflow_dispatch")
    needs = results(value)
    needs["changes"]["outputs"]["shared_cold_images"] = "true"
    needs["test-rust-service-images"]["outputs"]["shared_selfhost_result"] = "success"
    with pytest.raises(ValueError, match="invalid shared cold image route"):
        CI.check_results(value, needs, environment("workflow_dispatch"))


@pytest.mark.parametrize("path", [
    "scripts/ci/build_auth_preview.sh",
    "scripts/ci/run_auth_preview.sh",
    "tests/test_auth_preview_script_contract.py",
])
@pytest.mark.parametrize(("event", "change", "scoped"), [
    ("pull_request", "regular", True),
    ("pull_request", "added", False),
    ("pull_request", "deleted", False),
    ("pull_request", "mode", False),
    ("pull_request", "mixed_unknown", False),
    ("merge_group", "regular", False),
])
def test_auth_preview_scope_exact_regular_entries(tmp_path, path, event, change, scoped):
    repo, git, base = fixture_repo(tmp_path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    if change != "added":
        target.write_text("base\n")
        git("add", ".")
        git("commit", "-qm", "record preview source")
        base = git("rev-parse", "HEAD")
    if change == "deleted":
        target.unlink()
    else:
        target.write_text("changed\n")
    if change == "mixed_unknown":
        (repo / "scripts/unknown-preview-input.sh").write_text("changed\n")
    git("add", "-A")
    if change == "mode":
        git("update-index", "--chmod=+x", path)
    git("commit", "-qm", "change preview input")
    head = git("rev-parse", "HEAD")
    output = tmp_path / "outputs"
    output.touch()
    env = {**os.environ, **environment(event), "BASE_SHA": base,
           "SOURCE_SHA": head, "HEAD_SHA": head,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo,
                   env=env, check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    assert value["selected_jobs"] == (
        ["changes", "public-protocol-contract", "security", "test-release-contracts"]
        if scoped else sorted(CI.JOB_FLAGS)
    )
    CI.check_results(value, results(value), env)


@pytest.mark.parametrize("case", [
    "module", "test", "mixed", "unpaired", "symlink", "delete", "add", "mode", "wrong-head", "merge_group",
])
def test_paired_ui_edits_require_exact_pr_and_keep_browser_and_security(tmp_path, case):
    repo, git, _ = fixture_repo(tmp_path)
    module = repo / "ui/src/flow.js"
    test = repo / "ui/src/flow.test.ts"
    module.write_text("initial")
    if case != "unpaired":
        test.write_text("initial")
    git("add", ".")
    git("commit", "-qm", "UI base")
    base = git("rev-parse", "HEAD")
    if case == "test":
        test.write_text("changed")
    elif case == "delete":
        module.unlink()
    elif case == "symlink":
        module.unlink()
        module.symlink_to("App.jsx")
    elif case == "mode":
        module.chmod(0o755)
    else:
        module.write_text("changed")
        if case == "mixed":
            (repo / "ui/src/App.jsx").write_text("also changed")
        if case == "add":
            (repo / "ui/src/added.test.ts").write_text("added")
    git("add", "-A")
    git("commit", "-qm", "candidate")
    head = git("rev-parse", "HEAD")
    sha = git("commit-tree", "HEAD^{tree}", "-p", base, "-p", head, "-m", "merge")
    git("reset", "--hard", sha)
    output = tmp_path / "outputs"
    output.touch()
    event = "merge_group" if case == "merge_group" else "pull_request"
    env = {**os.environ, **environment(event), "SOURCE_SHA": sha, "BASE_SHA": base,
           "HEAD_SHA": sha if case in {"wrong-head", "merge_group"} else head,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    scoped = case in {"module", "test"}
    assert value["flags"]["ui_source_only"] is scoped
    selected = set(value["selected_jobs"])
    assert {"fast-feedback", "security", "test-credential-lifecycle-browser", "public-protocol-contract"} <= selected
    for job in ("test-ui", "test-website"):
        assert (job in selected) != scoped
    CI.check_results(value, results(value), env)


@pytest.mark.parametrize("case", [
    "notification", "revocation-profile", "device-registration", "compliance-profile",
    "device-tests", "compliance-tests", "device-cross", "compliance-new",
    "graph-regression", "multi-graph-regression", "multi-merge_group", "all-groups",
    "missing-lock", "bad-lock", "device-mode", "compliance-merge_group",
    "cross-service", "applicant", "stream", "both", "tests", "manifest", "mixed",
    "new", "deleted", "symlink", "wrong-head", "merge_group",
])
def test_service_package_scope(tmp_path, case):
    repo, git, _ = fixture_repo(tmp_path)
    applicant = repo / "rust/services/applicant/src/service.rs"
    stream = repo / "rust/services/event-stream/src/grpc.rs"
    test = repo / "rust/services/applicant/tests/http_behavior.rs"
    notification = repo / "rust/services/notification/src/domain.rs"
    revocation = repo / "rust/services/revocation-profile/src/domain.rs"
    device = repo / "rust/services/device-registration/src/http.rs"
    compliance = repo / "rust/services/compliance-profile/src/domain.rs"
    device_test = repo / "rust/services/device-registration/tests/behavior.rs"
    compliance_test = repo / "rust/services/compliance-profile/tests/service_behavior.rs"
    # A minimal, source-identical lock models the production reverse graph.
    lock = repo / "rust/Cargo.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    graph = {
        "marty-applicant": ["marty-event-stream"],
        "marty-event-stream": [],
        "marty-notification": [],
        "marty-revocation-profile": [],
        "marty-device-registration": [],
        "marty-compliance-profile": [],
        "marty-flow-acceptance": ["marty-revocation-profile"],
        "marty-service-acceptance": ["marty-device-registration"],
        "marty-selfhost-acceptance": [
            "marty-notification", "marty-revocation-profile", "marty-device-registration",
            "marty-compliance-profile",
        ],
    }
    if case in {"graph-regression", "multi-graph-regression"}:
        graph["marty-new-production-consumer"] = ["marty-device-registration"]
    if case != "missing-lock":
        lock.write_text("malformed [" if case == "bad-lock" else "\n".join(
            f'[[package]]\nname = "{name}"\nversion = "0.1.0"\ndependencies = {json.dumps(deps)}'
            for name, deps in graph.items()
        ))
    for path in (applicant, stream, test, notification, revocation, device, compliance,
                 device_test, compliance_test):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("before")
    git("add", ".")
    git("commit", "-qm", "service inputs")
    base = git("rev-parse", "HEAD")
    if case == "notification":
        notification.write_text("after")
    elif case == "revocation-profile":
        revocation.write_text("after")
    elif case in {"device-registration", "graph-regression", "bad-lock", "device-mode"}:
        device.write_text("after")
        if case == "device-mode":
            device.chmod(0o755)
    elif case in {"compliance-profile", "missing-lock", "compliance-merge_group"}:
        compliance.write_text("after")
    elif case == "device-tests":
        device_test.write_text("after")
    elif case == "compliance-tests":
        compliance_test.write_text("after")
    elif case in {"device-cross", "multi-graph-regression", "multi-merge_group"}:
        device.write_text("after")
        compliance.write_text("after")
    elif case == "all-groups":
        for path in (applicant, stream, notification, revocation, device, compliance):
            path.write_text("after")
    elif case == "compliance-new":
        compliance.with_name("new.rs").write_text("new")
    elif case == "cross-service":
        notification.write_text("after")
        revocation.write_text("after")
    elif case == "deleted":
        applicant.unlink()
    elif case == "symlink":
        applicant.unlink()
        applicant.symlink_to("other.rs")
    elif case == "tests":
        test.write_text("after")
    elif case == "stream":
        stream.write_text("after")
    else:
        applicant.write_text("after")
        if case == "both":
            stream.write_text("also changed")
        if case == "mixed":
            (repo / "README.md").write_text("also changed")
        if case == "manifest":
            (repo / "rust/Cargo.toml").write_text("changed")
        if case == "new":
            applicant.with_name("extra.rs").write_text("new")
    git("add", "-A")
    git("commit", "-qm", "candidate")
    head = git("rev-parse", "HEAD")
    sha = git("commit-tree", "HEAD^{tree}", "-p", base, "-p", head, "-m", "merge")
    git("reset", "--hard", sha)
    output = tmp_path / "outputs"
    output.touch()
    event = "merge_group" if case in {"merge_group", "compliance-merge_group", "multi-merge_group"} else "pull_request"
    env = {**os.environ, **environment(event), "SOURCE_SHA": sha, "BASE_SHA": base,
           "HEAD_SHA": sha if case == "wrong-head" or event == "merge_group" else head,
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    groups = {
        "notification": "notification", "revocation-profile": "revocation-profile",
        "device-registration": "device-registration", "device-tests": "device-registration",
        "compliance-profile": "compliance-profile", "compliance-tests": "compliance-profile",
        **{name: "applicant-stream" for name in ("applicant", "stream", "both", "tests")},
    }
    matrices = {name: [group] for name, group in groups.items()}
    matrices.update({
        "device-cross": ["compliance-profile", "device-registration"],
        "cross-service": ["notification", "revocation-profile"],
        "all-groups": sorted(CI.SERVICE_PACKAGE_GROUPS),
    })
    scoped = case in matrices
    assert value["flags"]["service_packages_only"] is scoped
    assert value["rust_matrix"] == matrices.get(case, CI.FULL_MATRIX)
    selected = set(value["selected_jobs"])
    assert {"rust-lint-policy", "rust-supply-chain", "public-protocol-contract"} <= selected
    for job in ("test-rust-services", "test-rust-feature-probe", "test-rust-service-images",
                "test-native-operator", "test-release-contracts"):
        assert (job in selected) != scoped
    CI.check_results(value, results(value), env)
    if scoped:
        for matrix in ([], ["contracts"], ["unknown"], ["notification", "notification"],
                       ["notification", "applicant-stream"]):
            wrong = {**value, "rust_matrix": matrix}
            with pytest.raises(ValueError):
                CI.validate_plan(wrong, env)


@pytest.mark.parametrize("case", [
    "pilot", "worker_test", "mixed", "worker", "module", "unknown", "deleted",
    "added", "mode", "wrong_head", "no_gateway", "merge_group",
])
def test_oid4vcgo_pilot_scope(tmp_path, case):
    repo, git, _ = fixture_repo(tmp_path)
    root = repo / "integrations/oid4vcgo"
    (root / "cmd/issuer").mkdir(parents=True)
    pilot = ["recipient.go", "live_test.go", "registered_test.go", "gateway_test.go"]
    for name in [*pilot, "cmd/issuer/main_test.go", "cmd/issuer/main.go", "go.mod", "other.go"]:
        (root / name).write_text("before")
    git("add", ".")
    git("commit", "-qm", "interop inputs")
    base = git("rev-parse", "HEAD")
    names = {
        "worker_test": ["cmd/issuer/main_test.go"],
        "worker": ["cmd/issuer/main.go"],
        "module": ["go.mod"],
        "unknown": ["other.go"],
        "mixed": ["recipient.go", "cmd/issuer/main.go"],
    }.get(case, pilot)
    for name in names:
        (root / name).write_text("after")
    if case == "deleted":
        (root / "recipient.go").unlink()
    if case == "added":
        (root / "new_test.go").write_text("new")
    git("add", "-A")
    if case == "mode":
        git("update-index", "--chmod=+x", "integrations/oid4vcgo/recipient.go")
    git("commit", "-qm", "candidate")
    head = git("rev-parse", "HEAD")
    sha = git("commit-tree", "HEAD^{tree}", "-p", base, "-p", head, "-m", "merge")
    git("reset", "--hard", sha)
    output = tmp_path / "outputs"
    output.touch()
    event = "merge_group" if case == "merge_group" else "pull_request"
    env = {**os.environ, **environment(event), "SOURCE_SHA": sha, "BASE_SHA": base,
           "HEAD_SHA": sha if case in {"wrong_head", "merge_group"} else head,
           "OID4VCGO_INTEROP": "false" if case == "no_gateway" else "true",
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "scripts/ci/affected_components.sh"], cwd=repo, env=env,
                   check=True, capture_output=True, text=True)
    value = json.loads(dict(line.split("=", 1) for line in output.read_text().splitlines())["plan"])
    assert value["selected_jobs"] == (
        ["changes", "public-protocol-contract", "security", "test-release-contracts"]
        if case in {"pilot", "worker_test"} else sorted(CI.JOB_FLAGS)
    )
    CI.check_results(value, results(value), env)
