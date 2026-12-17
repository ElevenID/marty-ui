#!/usr/bin/env python3
"""Wait read-only for one admitted original CI/claim run; never adopt a rerun."""
from __future__ import annotations

import argparse
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

if __package__:
    from . import release_tag_handoff as h
else:
    import release_tag_handoff as h

DEPENDENCIES = {
    "full-ci": (".github/workflows/prepare-stack-tag.yml", ".github/workflows/ci.yml"),
    "stable-claim": (".github/workflows/cd.yml", ".github/workflows/prepare-stack-tag.yml"),
}
ACTIVE = {"queued", "in_progress", "waiting", "pending", "requested"}
MAX_SECONDS = 330 * 60


def wait_for_original(github: h.GitHub, run_id: int, workflow: str, source: str, *,
                      deadline: datetime, repository: str = h.REPOSITORY,
                      now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                      sleep: Callable[[float], None] = time.sleep,
                      protected_only: bool = False, not_before: datetime | None = None) -> dict:
    h.require(repository in h.READ_REPOSITORIES and h.positive(run_id) and workflow in {row[1] for row in DEPENDENCIES.values()}
              and isinstance(source, str) and h.SHA.fullmatch(source) is not None,
              "Original dependency identity is invalid")
    issued = now()
    h.require(deadline.tzinfo is not None and timedelta(0) < deadline - issued <= timedelta(seconds=MAX_SECONDS),
              "Original dependency deadline is invalid")
    earliest = not_before if not_before is not None else issued - timedelta(seconds=MAX_SECONDS)
    h.require(earliest.tzinfo is not None and earliest <= issued, "Original dependency admission window is invalid")
    github.deadline = deadline
    observation = None
    while True:
        h.require(now() < deadline, "Original dependency deadline expired")
        # Keep the configured scheduled/manual full-CI policy. The claim itself
        # remains manual-main only. Both paths authenticate the original ID,
        # repository, workflow, main source and first attempt on EVERY read.
        events = (frozenset({"workflow_dispatch", "schedule"})
                  if workflow == ".github/workflows/ci.yml" else frozenset({"workflow_dispatch"}))
        raw = github.json(f"repositories/{h.REPOSITORY_ID}/actions/runs/{run_id}")
        protected = (
            workflow == ".github/workflows/ci.yml"
            and isinstance(raw, dict)
            and raw.get("event") == "merge_group"
        )
        h.require(not protected_only or protected, "Expected the original protected CI run")
        if protected:
            run = h.protected_ci_identity(raw, run_id, source, repository=repository)
        else:
            run = h.original_run_identity(raw, run_id, workflow, source, events=events, repository=repository)
            head = run.get("head_repository")
            h.require(isinstance(head, dict) and head.get("id") == h.REPOSITORY_ID
                      and head.get("full_name") == repository,
                      "Original dependency head repository differs")
        identity = (run["event"], run["head_branch"], run["created_at"])
        h.require(observation is None or observation == identity, "Original dependency identity changed while waiting")
        observation = identity
        created = h.timestamp(run["created_at"])
        h.require(earliest <= created <= now(), "Original dependency falls outside its admission window")
        if run.get("status") == "completed":
            h.require(run.get("conclusion") == "success", "Original dependency did not succeed")
            if protected:
                h.require_protected_ci_gate(github, run_id, source)
            return run
        h.require(run.get("status") in ACTIVE and run.get("conclusion") is None,
                  "Original dependency state is unknown")
        sleep(min(15.0, max(0.0, (deadline - now()).total_seconds())))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dependency", choices=DEPENDENCIES)
    parser.add_argument("--run-id", type=int, required=True)
    args = parser.parse_args()
    try:
        owner, workflow = DEPENDENCIES[args.dependency]
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        h.require(os.environ.get("GITHUB_REPOSITORY_ID") == str(h.REPOSITORY_ID)
                  and os.environ.get("GITHUB_REF_PROTECTED") == "true",
                  "Original dependency requires the protected application repository")
        current_run, source = h.exact_context(owner, repository=repository)
        h.require(args.run_id != current_run, "A workflow cannot depend on itself")
        deadline = datetime.now(timezone.utc) + timedelta(seconds=MAX_SECONDS)
        wait_for_original(h.GitHub(deadline=deadline), args.run_id, workflow, source,
                          deadline=deadline, repository=repository)
    except (OSError, ValueError, KeyError, TypeError):
        print("Original release dependency refused; no replacement or mutation was attempted.")
        return 1
    print("The exact original release dependency succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
