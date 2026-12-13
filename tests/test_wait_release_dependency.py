from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from scripts import wait_release_dependency as module

SOURCE = "a" * 40
NOW = datetime(2026, 11, 12, tzinfo=timezone.utc)
WORKFLOW = module.DEPENDENCIES["full-ci"][1]


def run_record(repository: str = module.h.REPOSITORY) -> dict:
    identity = {"id": module.h.REPOSITORY_ID, "full_name": repository}
    return {"id": 123, "path": WORKFLOW, "event": "workflow_dispatch", "head_branch": "main",
            "head_sha": SOURCE, "run_attempt": 1, "status": "completed", "conclusion": "success",
            "created_at": "2026-11-12T00:00:00Z",
            "repository": identity, "head_repository": identity.copy()}


class GitHub(module.h.GitHub):
    def __init__(self, rows):
        super().__init__()
        self.rows = copy.deepcopy(rows)
        self.reads = []

    def json(self, path):
        self.reads.append(path)
        assert path == f"repositories/{module.h.REPOSITORY_ID}/actions/runs/123"
        return self.rows.pop(0)


def wait(github, sleep=lambda _: None, repository=module.h.REPOSITORY):
    return module.wait_for_original(github, 123, WORKFLOW, SOURCE,
                                    deadline=NOW + timedelta(minutes=1), now=lambda: NOW, sleep=sleep,
                                    repository=repository)


def protected_run(**updates) -> dict:
    return {**run_record(), "event": "merge_group",
            "head_branch": "gh-readonly-queue/main/pr-9-" + "c" * 40, **updates}


def protected_gate() -> dict:
    return {"id": 99, "name": "CI Gate", "status": "completed", "conclusion": "success",
            "run_id": 123, "run_attempt": 1, "head_sha": SOURCE,
            "steps": [{"name": "Bind every result to the exact CI plan",
                       "status": "completed", "conclusion": "success"}]}


def test_protected_ci_reuses_the_exact_original_jobs(monkeypatch):
    github = GitHub([protected_run()])
    jobs = [protected_gate()]
    reads = []
    def pages(path, key):
        reads.append((path, key))
        return jobs
    monkeypatch.setattr(github, "pages", pages)
    assert wait(github)["event"] == "merge_group"
    assert reads == [(f"repos/{github.repository}/actions/runs/123/attempts/1/jobs", "jobs")]
    assert github.mutations == []


@pytest.mark.parametrize("changes", [
    {"head_branch": "main"}, {"head_branch": "gh-readonly-queue/other/pr-9-" + "c" * 40},
    {"run_attempt": 2}, {"head_sha": "c" * 40}, {"conclusion": "failure"}, {"status": "queued"},
    {"head_repository": {"id": 42, "full_name": "ElevenID/marty-ui"}},
    {"created_at": "2026-11-11T00:00:00Z"},
])
def test_refuses_ineligible_protected_runs_before_reading_jobs(monkeypatch, changes):
    github = GitHub([protected_run(**changes)])
    monkeypatch.setattr(github, "pages", lambda *_: pytest.fail("ineligible run must fail before job reads"))
    with pytest.raises(module.h.HandoffError):
        wait(github)


@pytest.mark.parametrize("changes", [
    {"run_attempt": 2}, {"head_sha": "c" * 40}, {"run_id": 124},
    {"steps": []}, {"steps": [{"name": "Bind every result to the exact CI plan", "status": "completed",
                              "conclusion": "failure"}]},
])
def test_refuses_nonqualifying_protected_gate_evidence(monkeypatch, changes):
    github = GitHub([protected_run()])
    monkeypatch.setattr(github, "pages", lambda *_: [{**protected_gate(), **changes}])
    with pytest.raises(module.h.HandoffError):
        wait(github)


def test_waits_only_for_the_definite_original_identity():
    pending = {**run_record(), "status": "in_progress", "conclusion": None}
    github = GitHub([pending, run_record()])
    delays = []
    assert wait(github, delays.append)["id"] == 123
    assert delays == [15.0] and len(github.reads) == 2
    assert github.mutations == []


def test_waits_for_pending_protected_ci_and_reads_gate_only_after_success(monkeypatch):
    active = protected_run(status="in_progress", conclusion=None)
    github = GitHub([active, protected_run()])
    gate_reads = []
    monkeypatch.setattr(github, "pages", lambda *args: gate_reads.append(args) or [protected_gate()])

    def sleep(seconds):
        assert seconds == 15.0
        assert gate_reads == []
        assert github.mutations == []

    assert wait(github, sleep)["conclusion"] == "success"
    assert len(github.reads) == 2
    assert gate_reads == [(f"repos/{github.repository}/actions/runs/123/attempts/1/jobs", "jobs")]


def test_pending_protected_ci_cannot_be_replaced_by_a_rerun(monkeypatch):
    active = protected_run(status="in_progress", conclusion=None)
    github = GitHub([active, protected_run(run_attempt=2)])
    monkeypatch.setattr(github, "pages", lambda *_: pytest.fail("rerun must fail before job reads"))
    with pytest.raises(module.h.HandoffError):
        wait(github)
    assert len(github.reads) == 2 and github.mutations == []


def test_pending_protected_dependency_cannot_switch_to_manual_ci(monkeypatch):
    active = protected_run(status="in_progress", conclusion=None)
    github = GitHub([active, run_record()])
    monkeypatch.setattr(github, "pages", lambda *_: pytest.fail("different event must fail before job reads"))
    with pytest.raises(module.h.HandoffError, match="identity changed while waiting"):
        wait(github)
    assert len(github.reads) == 2 and github.mutations == []


def test_protected_only_selection_never_accepts_a_manual_ci_run():
    github = GitHub([run_record()])
    with pytest.raises(module.h.HandoffError, match="Expected the original protected CI"):
        module.wait_for_original(github, 123, WORKFLOW, SOURCE, deadline=NOW + timedelta(minutes=1),
                                 now=lambda: NOW, protected_only=True)
    assert len(github.reads) == 1 and github.mutations == []


def test_read_through_retained_numeric_id_requires_exact_selected_repository():
    renamed = "ElevenID/application"
    assert wait(GitHub([run_record(renamed)]), repository=renamed)["id"] == 123
    with pytest.raises(module.h.HandoffError):
        wait(GitHub([run_record()]), repository=renamed)
    with pytest.raises(module.h.HandoffError):
        wait(GitHub([run_record(renamed)]))


def test_numeric_dependency_endpoint_is_read_only(monkeypatch):
    def response(args, **kwargs):
        return 0, b"HTTP/2.0 200 OK\r\n\r\n{}"

    monkeypatch.setattr(module.h, "command", response)
    github = module.h.GitHub()
    path = f"repositories/{module.h.REPOSITORY_ID}/actions/runs/123"
    assert github.json(path) == {}
    with pytest.raises(module.h.HandoffError):
        github.response(path, method="POST", payload={})
    with pytest.raises(module.h.HandoffError):
        github.json(path.replace(str(module.h.REPOSITORY_ID), "42"))
    assert github.mutations == []


def test_existing_scheduled_full_ci_policy_remains_eligible_for_a_manual_claim():
    github = GitHub([{**run_record(), "event": "schedule"}])
    assert wait(github)["event"] == "schedule"
    assert github.mutations == []


def test_scheduled_event_cannot_substitute_for_the_original_manual_claim():
    workflow = module.DEPENDENCIES["stable-claim"][1]
    github = GitHub([{**run_record(), "event": "schedule", "path": workflow}])
    with pytest.raises(module.h.HandoffError):
        module.wait_for_original(github, 123, workflow, SOURCE, deadline=NOW + timedelta(minutes=1), now=lambda: NOW)
    assert github.mutations == []


@pytest.mark.parametrize("changes", [
    {"run_attempt": 2}, {"id": 124}, {"head_sha": "b" * 40}, {"head_branch": "other"},
    {"path": ".github/workflows/other.yml"}, {"event": "push"},
    {"repository": {"id": 1, "full_name": module.h.REPOSITORY}},
    {"head_repository": {"id": 1, "full_name": module.h.REPOSITORY}},
    {"head_repository": {"id": module.h.REPOSITORY_ID, "full_name": "ElevenID/application"}},
    {"head_repository": None},
    {"status": "completed", "conclusion": "failure"}, {"status": "completed", "conclusion": "cancelled"},
    {"status": "queued", "conclusion": "success"}, {"status": "foreign", "conclusion": None},
    {"created_at": "2026-11-11T00:00:00Z"}, {"created_at": "2026-11-13T00:00:00Z"},
])
def test_refuses_identity_changes_failures_and_stale_dependencies(changes):
    github = GitHub([{**run_record(), **changes}, run_record()])
    with pytest.raises(module.h.HandoffError):
        wait(github)
    assert len(github.reads) == 1 and github.mutations == []


def test_stops_at_original_absolute_deadline_without_replacing_the_run():
    pending = {**run_record(), "status": "queued", "conclusion": None}
    github = GitHub([pending, run_record()])
    clock = [NOW]

    def sleep(seconds):
        clock[0] += timedelta(seconds=seconds)

    with pytest.raises(module.h.HandoffError, match="deadline expired"):
        module.wait_for_original(github, 123, WORKFLOW, SOURCE, deadline=NOW + timedelta(seconds=1),
                                 now=lambda: clock[0], sleep=sleep)
    assert len(github.reads) == 1 and github.mutations == []
