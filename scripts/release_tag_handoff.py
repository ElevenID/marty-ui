#!/usr/bin/env python3
"""Start and authenticate the original CD's independent tag operator once.

The publisher dispatches the existing operator workflow with its ephemeral job
token. This module never executes a release payload or changes a Git reference.
The separate operator entry point owns the reviewed REST and native Git writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

REPOSITORY = "ElevenID/marty-ui"
READ_REPOSITORIES = (REPOSITORY, "ElevenID/application")
REPOSITORY_ID = 1140864197
REPOSITORY_NODE = "R_kgDORAA0xQ"
CD_WORKFLOW = ".github/workflows/cd.yml"
OPERATOR_WORKFLOW = ".github/workflows/release-tag-handoff.yml"
TAG_HANDOFF_CONTRACT = "marty.create-only-annotated-tag/v1"
TAG_RESULT_SCHEMA = "marty.release-tag-handoff-result/v2"
TAG_ADMISSION_SCHEMA = "marty.release-tag-admission/v2"
DISPATCH_SCHEMA = "marty.release-tag-dispatch/v1"
OPERATOR_VISIBILITY_SECONDS = 60.0
OPERATOR_VISIBILITY_INTERVAL = 5.0
OPERATOR_VISIBILITY_OBSERVATIONS = 13
REF_CREATION_SCOPE = "absent_tag_only"
MAIN_CHECK_SCOPE = "before_after_observation"
REF_CREATION_TRANSPORT = "github-rest-create-ref/v1"
WAIT_STEP = "Wait for the exact operator tag handoff"
MAX_JSON = 4 * 1024 * 1024
MAX_ARCHIVE = 2 * 1024 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
INTENT_TAG = re.compile(r"v-release-intent-(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
CAPABILITY_TAG = re.compile(r"v-release-capability-(?:intent-)?[1-9][0-9]{0,15}-1\Z")
ROOT = Path(__file__).resolve().parents[1]


class HandoffError(ValueError):
    """Authenticated handoff admission or transport failed closed."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise HandoffError(message)


def positive(value: object) -> bool:
    return type(value) is int and 0 < value < 2**53


def decode(raw: bytes) -> object:
    require(0 < len(raw) <= MAX_JSON, "JSON exceeds its transport bound")

    def unique(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            require(key not in result, "JSON contains duplicate keys")
            result[key] = value
        return result

    def reject_constant(_: str) -> None:
        raise HandoffError("Non-finite JSON")

    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise HandoffError("JSON is malformed") from error


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


def bounded_file(path: Path, maximum: int = MAX_JSON) -> bytes:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= maximum,
            "Expected a bounded ordinary file")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) == info.st_size and len(raw) <= maximum, "File changed while reading")
    return raw


def remaining(deadline: datetime | None, maximum: float = 120.0) -> float:
    value = maximum if deadline is None else min(maximum, (deadline - datetime.now(timezone.utc)).total_seconds())
    require(value > 0, "Handoff deadline expired before a command")
    return value


def command(arguments: list[str], *, input_bytes: bytes | None = None,
            maximum: int = MAX_JSON, destination: Path | None = None,
            timeout: float = 120, cwd: Path = ROOT,
            environment: dict[str, str] | None = None) -> tuple[int, bytes]:
    """Bound stdout while it is produced; never echo credentials or stderr."""
    env = environment if environment is not None else dict(
        os.environ, GH_NO_UPDATE_NOTIFIER="1", GH_PROMPT_DISABLED="1",
        GH_PAGER="cat", GIT_TERMINAL_PROMPT="0")
    output = bytearray()
    total = 0
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryFile() as errors:
        sink = destination.open("xb") if destination is not None else None
        process = None
        try:
            process = subprocess.Popen(arguments, cwd=cwd, env=env, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=errors, start_new_session=True)
            assert process.stdin is not None and process.stdout is not None
            if input_bytes is not None:
                require(len(input_bytes) <= MAX_JSON, "Command input exceeds its bound")
                process.stdin.write(input_bytes)
            process.stdin.close()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    require(remaining > 0, "Command exceeded its time bound")
                    for key, _ in selector.select(min(remaining, 1.0)):
                        block = os.read(key.fileobj.fileno(), 65536)
                        if not block:
                            selector.unregister(key.fileobj)
                            continue
                        total += len(block)
                        require(total <= maximum, "Command output exceeds its size bound")
                        if sink is not None:
                            sink.write(block)
                        else:
                            output.extend(block)
            require(deadline > time.monotonic(), "Command exceeded its time bound")
            returncode = process.wait(timeout=deadline - time.monotonic())
            return returncode, bytes(output)
        except (OSError, subprocess.TimeoutExpired, HandoffError):
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
            raise
        finally:
            if process is not None:
                if process.stdin is not None and not process.stdin.closed:
                    process.stdin.close()
                if process.stdout is not None:
                    process.stdout.close()
            if sink is not None:
                sink.close()


def git(*arguments: str, repository: Path = ROOT, deadline: datetime | None = None) -> str:
    code, raw = command(["git", "--no-replace-objects", *arguments], cwd=repository,
                        timeout=remaining(deadline, 30))
    require(code == 0, "Git source inspection failed")
    return raw.decode("utf-8").strip()


def parse_http(raw: bytes) -> tuple[int, bytes]:
    # gh --include prints the actual final response status and headers.
    normalized = raw.replace(b"\r\n", b"\n")
    header, separator, body = normalized.partition(b"\n\n")
    first = header.split(b"\n", 1)[0]
    match = re.fullmatch(rb"HTTP/[0-9.]+ ([0-9]{3})(?: [^\n]*)?", first)
    require(bool(separator) and match is not None, "GitHub response status is unavailable")
    assert match is not None
    return int(match.group(1)), body


class GitHub:
    def __init__(self, executable: str = "gh", *, deadline: datetime | None = None,
                 observer: Callable[[], None] | None = None, repository: str = REPOSITORY) -> None:
        require(repository in READ_REPOSITORIES, "Unsupported release repository")
        self.repository = repository
        self.executable = executable
        self.deadline = deadline
        self.mutations: list[dict] = []
        self.crypto: list[dict] = []
        self.observer = observer
        self.verified_sources: set[tuple[str, str, str]] = set()
        # Consume before dispatch, including when journaling or the request
        # fails. A caught exception must never turn an uncertain creation into
        # another write or adoption attempt in the same operator process.
        self._consumed_tag_refs: set[str] = set()

    def create_tag_ref(self, tag: str, object_sha: str) -> dict:
        """Reserve one absent ref at an already verified annotated tag object.

        This is conditional on the TAG being absent, not on main. Main remains
        independently observed by the caller before and after this operation.
        It never updates an existing ref and makes no retry or cleanup request.
        """
        require(isinstance(tag, str) and any(pattern.fullmatch(tag) is not None
                for pattern in (TAG, INTENT_TAG, CAPABILITY_TAG))
                and isinstance(object_sha, str) and SHA.fullmatch(object_sha) is not None
                and object_sha != "0" * 40,
                "Tag reservation requires one exact annotated-object coordinate")
        ref = f"refs/tags/{tag}"
        require(ref not in self._consumed_tag_refs, "Tag reservation intent was already consumed; readback only")
        self._consumed_tag_refs.add(ref)
        status, raw = self.response(f"repos/{self.repository}/git/refs", method="POST",
                                    payload={"ref": ref, "sha": object_sha})
        require(type(status) is int and status == 201,
                "Tag reservation was not confirmed created; readback only")
        value = decode(raw)
        require(isinstance(value, dict) and value.get("ref") == ref
                and isinstance(value.get("object"), dict)
                and value["object"].get("type") == "tag"
                and value["object"].get("sha") == object_sha,
                "Created tag reference differs from the exact annotated object; readback only")
        return tag_ref_creation(tag, object_sha, repository=self.repository)

    def response(self, path: str, *, method: str = "GET", payload: object | None = None) -> tuple[int, bytes]:
        numeric_run_read = method == "GET" and re.fullmatch(
            rf"repositories/{REPOSITORY_ID}/actions/runs/[1-9][0-9]*(?:/artifacts\?per_page=100&page=[1-9][0-9]*)?",
            path
        ) is not None
        require(numeric_run_read or path.startswith(f"repos/{self.repository}/")
                or path in {f"repos/{self.repository}", "graphql"},
                "GitHub endpoint is outside the release repository")
        args = [self.executable, "api", "--hostname", "github.com", "--include",
                "--method", method, path, "-H", "X-GitHub-Api-Version: 2026-03-10"]
        body = None
        if payload is not None:
            args += ["--input", "-"]
            body = encoded(payload)
        observation = None
        if method != "GET":
            observation = {"endpoint": path, "method": method, "request": payload,
                           "requested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "outcome": "unknown"}
            self.mutations.append(observation)
            if self.observer is not None:
                self.observer()
        code, raw = command(args, input_bytes=body, timeout=remaining(self.deadline))
        status, response = parse_http(raw)
        if observation is not None:
            observation.update(http_status=status, response=decode(response), outcome="response_received")
            if self.observer is not None:
                self.observer()
        require(code == 0 or status >= 400 or path == "graphql" and status == 200,
                "GitHub command failed without an HTTP refusal")
        return status, response

    def json(self, path: str, *, absent: bool = False) -> object | None:
        status, raw = self.response(path)
        if absent and status == 404:
            value = decode(raw)
            require(isinstance(value, dict) and value.get("message") == "Not Found",
                    "GitHub absence response is malformed")
            return None
        require(status == 200, f"GitHub read failed with HTTP {status}")
        return decode(raw)

    def pages(self, path: str, key: str) -> list[dict]:
        records: list[dict] = []
        total = None
        for page in range(1, 31):
            value = self.json(f"{path}?per_page=100&page={page}")
            require(isinstance(value, dict) and type(value.get("total_count")) is int,
                    "GitHub listing lacks a complete count")
            count = value["total_count"]
            require(0 <= count <= 3000 and (total is None or total == count),
                    "GitHub listing changed or exceeds its bound")
            total = count
            entries = value.get(key)
            require(isinstance(entries, list) and len(entries) <= 100
                    and all(isinstance(item, dict) and positive(item.get("id")) for item in entries),
                    "GitHub listing entries are malformed")
            records.extend(entries)
            require(len({item["id"] for item in records}) == len(records),
                    "GitHub listing has duplicate IDs")
            if len(records) == count:
                return records
            require(len(entries) == 100 and len(records) < count,
                    "GitHub listing pagination is incomplete")
        raise HandoffError("GitHub listing exceeds the page bound")

    def array_pages(self, path: str) -> list[dict]:
        records: list[dict] = []
        separator = "&" if "?" in path else "?"
        for page in range(1, 31):
            entries = self.json(f"{path}{separator}per_page=100&page={page}")
            require(isinstance(entries, list) and len(entries) <= 100
                    and all(isinstance(item, dict) and positive(item.get("id")) for item in entries),
                    "GitHub array listing is malformed")
            records.extend(entries)
            require(len({item["id"] for item in records}) == len(records), "GitHub array listing repeats IDs")
            if len(entries) < 100:
                return records
        raise HandoffError("GitHub array listing exceeds its page bound")

    def artifacts(self, run_id: int) -> list[dict]:
        require(positive(run_id), "Invalid artifact run ID")
        return self.pages(f"repos/{self.repository}/actions/runs/{run_id}/artifacts", "artifacts")

    def artifact(self, run_id: int, name: str, source: str) -> dict:
        matches = [item for item in self.artifacts(run_id) if item.get("name") == name]
        require(len(matches) == 1, "Expected one immutable handoff artifact")
        item = matches[0]
        require(item.get("expired") is False and isinstance(item.get("digest"), str)
                and DIGEST.fullmatch(item["digest"]) is not None
                and type(item.get("size_in_bytes")) is int and 0 < item["size_in_bytes"] <= MAX_ARCHIVE,
                "Handoff artifact is expired or lacks bounded immutable identity")
        owner = item.get("workflow_run", {})
        require(positive(owner.get("id")) and owner["id"] == run_id and owner.get("head_sha") == source
                and owner.get("head_branch") == "main",
                "Handoff artifact belongs to another source or run")
        if "run_attempt" in owner:
            require(type(owner["run_attempt"]) is int and owner["run_attempt"] == 1,
                    "Handoff artifact attempt identity is malformed")
        return item

    def download(self, artifact: dict, archive: Path, *, numeric: bool = False) -> None:
        require(not archive.exists() and not archive.is_symlink(), "Artifact destination already exists")
        require(positive(artifact.get("id")), "Invalid artifact download ID")
        repository = f"repositories/{REPOSITORY_ID}" if numeric else f"repos/{self.repository}"
        code, _ = command([self.executable, "api", "--hostname", "github.com",
                           f"{repository}/actions/artifacts/{artifact['id']}/zip"],
                          maximum=artifact["size_in_bytes"], destination=archive,
                          timeout=remaining(self.deadline))
        require(code == 0 and archive.stat().st_size == artifact["size_in_bytes"]
                and file_digest(archive) == artifact["digest"],
                "Artifact ZIP differs from its authenticated API digest")

    def verify_repository(self) -> dict:
        repository = self.json(f"repos/{self.repository}")
        require(isinstance(repository, dict) and repository.get("id") == REPOSITORY_ID
                and repository.get("node_id") == REPOSITORY_NODE
                and repository.get("full_name") == self.repository,
                "Release repository identity differs")
        return repository

    def main(self) -> dict:
        branch = self.json(f"repos/{self.repository}/branches/main")
        require(isinstance(branch, dict) and branch.get("name") == "main"
                and branch.get("protected") is True
                and isinstance(branch.get("commit"), dict)
                and SHA.fullmatch(branch["commit"].get("sha", "")) is not None,
                "Authorization requires authenticated protected main")
        return branch

    def run(self, run_id: int, workflow: str, source: str) -> dict:
        require(positive(run_id), "Invalid workflow run ID")
        run = self.json(f"repos/{self.repository}/actions/runs/{run_id}")
        return original_run_identity(run, run_id, workflow, source, repository=self.repository)


def original_run_identity(run: object, run_id: int, workflow: str, source: str, *,
                          events: frozenset[str] = frozenset({"workflow_dispatch"}),
                          repository: str = REPOSITORY) -> dict:
    require(repository in READ_REPOSITORIES, "Unsupported original workflow repository")
    require(type(events) is frozenset and (events == frozenset({"workflow_dispatch"})
            or workflow == ".github/workflows/ci.yml" and events == frozenset({"workflow_dispatch", "schedule"})),
            "Original workflow event policy is unsupported")
    require(positive(run_id) and isinstance(run, dict) and positive(run.get("id")) and run["id"] == run_id
            and run.get("path") == workflow and run.get("event") in events
            and run.get("head_branch") == "main" and run.get("head_sha") == source
            and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and isinstance(run.get("repository"), dict)
            and run["repository"].get("id") == REPOSITORY_ID
            and run["repository"].get("full_name") == repository,
            "Workflow invocation differs from its authenticated first-attempt identity")
    return run


def original_protected_ci(run: object, run_id: int, source: str, *, repository: str) -> dict:
    """Authenticate a completed original CI run from the protected main merge queue."""
    require(repository in READ_REPOSITORIES and positive(run_id) and SHA.fullmatch(source) is not None,
            "Protected CI selection is invalid")
    require(isinstance(run, dict) and positive(run.get("id")) and run["id"] == run_id
            and run.get("event") == "merge_group" and run.get("path") == ".github/workflows/ci.yml"
            and isinstance(run.get("head_branch"), str)
            and re.fullmatch(r"gh-readonly-queue/main/pr-[1-9][0-9]*-[0-9a-f]{40}", run["head_branch"])
            and run.get("head_sha") == source and type(run.get("run_attempt")) is int
            and run["run_attempt"] == 1 and run.get("status") == "completed"
            and run.get("conclusion") == "success",
            "Protected CI differs from its expected original run, source or queue")
    for key in ("repository", "head_repository"):
        identity = run.get(key)
        require(isinstance(identity, dict) and identity.get("id") == REPOSITORY_ID
                and identity.get("full_name") == repository,
                "Protected CI producer repository differs")
    return run


def require_protected_ci_gate(github: GitHub, run_id: int, source: str) -> None:
    jobs = github.pages(f"repos/{github.repository}/actions/runs/{run_id}/attempts/1/jobs", "jobs")
    require(jobs and all(job.get("head_sha") == source and positive(job.get("run_id"))
                         and job["run_id"] == run_id and type(job.get("run_attempt")) is int
                         and job["run_attempt"] == 1 for job in jobs),
            "Protected CI job evidence belongs to another invocation")
    gates = [job for job in jobs if job.get("name") == "CI Gate"]
    require(len(gates) == 1 and gates[0].get("status") == "completed"
            and gates[0].get("conclusion") == "success" and isinstance(gates[0].get("steps"), list),
            "Protected CI requires one successful aggregate gate")
    bindings = [step for step in gates[0]["steps"]
                if isinstance(step, dict) and step.get("name") == "Bind every result to the exact CI plan"]
    require(len(bindings) == 1 and bindings[0].get("status") == "completed"
            and bindings[0].get("conclusion") == "success",
            "Protected CI gate must bind the complete source-matched plan")
    coverage = [step for step in gates[0]["steps"]
                if isinstance(step, dict) and step.get("name") == "Confirm full CI for release qualification"]
    require(len(coverage) == 1 and coverage[0].get("status") == "completed"
            and coverage[0].get("conclusion") == "success",
            "Protected CI did not execute the full release qualification plan")


def candidate_main(github: GitHub, source: str, executable: str, *, repository: Path = ROOT) -> str:
    """Fresh protected-main proof for a future candidate and actual executor."""
    if __package__:
        from . import release_source_authority as authority
    else:
        import release_source_authority as authority
    return authority.authenticated_current(github, source, executable, repository=repository, deadline=github.deadline,
        verified=getattr(github, "verified_sources", None))


def candidate_run(github: GitHub, run_id: int, workflow: str, source: str, *, repository: Path = ROOT) -> dict:
    """Authenticate actual O without pretending that its workflow SHA is S."""
    require(workflow == OPERATOR_WORKFLOW
            and positive(run_id), "Candidate executor identity is invalid")
    raw = github.json(f"repos/{github.repository}/actions/runs/{run_id}")
    return _candidate_run_identity(github, raw, run_id, workflow, source, repository=repository)


def _candidate_run_identity(github: GitHub, raw: object, run_id: int, workflow: str,
                            source: str, *, repository: Path = ROOT) -> dict:
    """Apply the same identity policy to metadata read from the exact run URL."""
    require(workflow == OPERATOR_WORKFLOW and positive(run_id), "Candidate executor identity is invalid")
    require(isinstance(raw, dict) and isinstance(raw.get("head_sha"), str)
            and SHA.fullmatch(raw["head_sha"]) is not None, "Candidate executor source is unavailable")
    # Retain the ordinary repository/workflow/event/main-ref/first-attempt
    # authentication against the ACTUAL workflow SHA on every observation.
    run = original_run_identity(raw, run_id, workflow, raw["head_sha"], repository=github.repository)
    candidate_main(github, source, run["head_sha"], repository=repository)
    return run


def candidate_main_observations(github: GitHub, source: str, executable: str,
                                before: str, after: str, *, repository: Path = ROOT) -> None:
    if __package__:
        from .release_source_authority import require_compatible_source
    else:
        from release_source_authority import require_compatible_source
    current_main = candidate_main(github, source, executable, repository=repository)
    for executor, observed in ((executable, before), (before, after), (after, current_main)):
        require_compatible_source(source, executor, observed, repository=repository,
                                  timeout_seconds=remaining(github.deadline, 30))


def extract_archive(archive: Path, output: Path, names: set[str], *, maximum: int = MAX_ARCHIVE,
                    limits: dict[str, int] | None = None,
                    alternate_names: tuple[set[str], ...] = ()) -> None:
    require(not output.exists() and not output.is_symlink(), "Extraction destination already exists")
    with zipfile.ZipFile(archive) as source:
        members = source.infolist()
        files = [item for item in members if not item.is_dir()]
        presented = {item.filename for item in files}
        require(len(files) == len(presented) and (presented == names or presented in alternate_names),
                "Artifact ZIP has missing, duplicate or unexpected files")
        require(len(members) == len({item.filename for item in members}), "Artifact ZIP has duplicate entries")
        directories = {str(Path(name).parent) + "/" for name in presented if "/" in name}
        total = 0
        for item in members:
            mode = (item.external_attr >> 16) & 0o170000
            require(not item.flag_bits & 1 and mode in {0, stat.S_IFREG, stat.S_IFDIR},
                    "Artifact ZIP has encrypted or linked entries")
            if item.is_dir():
                require(mode in {0, stat.S_IFDIR} and item.filename in directories and item.file_size == 0,
                        "Artifact ZIP contains an unexpected directory")
            else:
                bound = maximum if limits is None else limits[item.filename]
                require(mode in {0, stat.S_IFREG} and 0 < item.file_size <= bound,
                        "Artifact ZIP member is not a bounded regular file")
                total += item.file_size
        require(total <= maximum, "Artifact ZIP exceeds its expanded bound")
        output.mkdir(mode=0o700)
        for item in files:
            destination = output / item.filename
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with source.open(item) as reader, destination.open("xb") as writer:
                remaining = item.file_size
                while remaining:
                    block = reader.read(min(1024 * 1024, remaining))
                    require(bool(block), "Artifact ZIP member is truncated")
                    writer.write(block)
                    remaining -= len(block)
                require(not reader.read(1), "Artifact ZIP member exceeds its declared size")
            destination.chmod(0o600)


def timestamp(value: str) -> datetime:
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value) is not None,
            "Handoff timestamp is malformed")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise HandoffError("Handoff timestamp is invalid") from error


def exact_context(workflow: str, *, repository: str = REPOSITORY) -> tuple[int, str]:
    require(repository in READ_REPOSITORIES, "Unsupported workflow repository")
    run = os.environ.get("GITHUB_RUN_ID", "")
    source = os.environ.get("GITHUB_SHA", "")
    require(os.environ.get("GITHUB_REPOSITORY") == repository
            and os.environ.get("GITHUB_REPOSITORY_ID") == str(REPOSITORY_ID)
            and os.environ.get("GITHUB_REF_PROTECTED") == "true"
            and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_WORKFLOW_REF") == f"{repository}/{workflow}@refs/heads/main"
            and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
            and re.fullmatch(r"[1-9][0-9]*", run) is not None
            and positive(int(run)) and SHA.fullmatch(source) is not None,
            "Handoff requires its exact first-attempt protected-main workflow context")
    return int(run), source


def release_intent_tag(tag: str) -> str:
    require(isinstance(tag, str) and TAG.fullmatch(tag) is not None, "Intent requires a stable release coordinate")
    return "v-release-intent-" + tag[1:]


def handoff_bindings(request: dict, request_sha: str, artifact: dict, operator_run: int) -> str:
    require(positive(operator_run) and DIGEST.fullmatch(request_sha) is not None,
            "Invalid tag handoff identity")
    require(request.get("tag_handoff_contract") == TAG_HANDOFF_CONTRACT,
            "Tag request uses a different handoff contract")
    return (f"Handoff-Contract: {TAG_HANDOFF_CONTRACT}\n"
            f"Release-Tag: {request['tag']}\n"
            f"Release-Transaction: {request['transaction_id']}\n"
            f"Claim-Run: {request['claim_run_id']}\n"
            f"Source-SHA: {request['source_sha']}\n"
            f"Review-Main: {request['protected_main_commit']}\n"
            f"Candidate-Run: {request['run_id']}\n"
            "Candidate-Attempt: 1\n"
            f"Handoff-Request: {request_sha}\n"
            f"Handoff-Not-After: {request['not_after']}\n"
            f"Handoff-Artifact: {artifact['id']}\n"
            f"Handoff-Artifact-Digest: {artifact['digest']}\n"
            f"Operator-Run: {operator_run}\n"
            "Operator-Attempt: 1\n")


def intent_message(request: dict, request_sha: str, artifact: dict, operator_run: int) -> str:
    return (f"Exclusive original operator intent for {request['tag']}\n\n"
            + handoff_bindings(request, request_sha, artifact, operator_run))


def tag_message(request: dict, request_sha: str, artifact: dict, operator_run: int,
                *, intent_object_sha: str) -> str:
    require(isinstance(intent_object_sha, str) and SHA.fullmatch(intent_object_sha) is not None
            and intent_object_sha != "0" * 40, "Tag requires an exact retained intent object")
    return (f"Release {request['tag'][1:]}\n\n"
            + handoff_bindings(request, request_sha, artifact, operator_run)
            + f"Intent-Ref: refs/tags/{release_intent_tag(request['tag'])}\n"
            + f"Intent-Object: {intent_object_sha}\n")


def tag_ref_creation(tag: str, object_sha: str, *, repository: str = REPOSITORY) -> dict:
    """Closed receipt shape; only a successful create call may assert it."""
    require(repository in READ_REPOSITORIES, "Unsupported reservation repository")
    return {"transport": REF_CREATION_TRANSPORT, "method": "POST",
            "endpoint": f"repos/{repository}/git/refs", "ref": f"refs/tags/{tag}",
            "object_type": "tag", "object_sha": object_sha, "http_status": 201,
            "condition": REF_CREATION_SCOPE, "decision": "confirmed_created"}


def operator_from_message(message: str) -> int:
    matches = re.findall(r"^Operator-Run: ([1-9][0-9]*)$", message, re.MULTILINE)
    require(len(matches) == 1 and positive(int(matches[0])), "Tag lacks one actual operator run identity")
    return int(matches[0])


def annotated_tag(github: GitHub, tag: str) -> dict | None:
    require(isinstance(tag, str) and (TAG.fullmatch(tag) is not None or INTENT_TAG.fullmatch(tag) is not None),
            "Stable release or retained intent tag is required")
    ref = github.json(f"repos/{github.repository}/git/ref/tags/{tag}", absent=True)
    if ref is None:
        return None
    require(isinstance(ref, dict) and ref.get("ref") == f"refs/tags/{tag}"
            and ref.get("object", {}).get("type") == "tag"
            and SHA.fullmatch(ref.get("object", {}).get("sha", "")) is not None,
            "Release tag is not an exact annotated tag")
    value = github.json(f"repos/{github.repository}/git/tags/{ref['object']['sha']}")
    require(isinstance(value, dict) and value.get("sha") == ref["object"]["sha"]
            and value.get("tag") == tag and value.get("object", {}).get("type") == "commit"
            and SHA.fullmatch(value.get("object", {}).get("sha", "")) is not None,
            "Annotated release tag object is malformed")
    return value


def owned_intent(github: GitHub, request: dict, request_sha: str, checkpoint: dict,
                 operator_run: int, *, expected_sha: str | None = None) -> dict:
    """Authenticate retained exclusive ownership; this grants no write authority."""
    intent = annotated_tag(github, release_intent_tag(request["tag"]))
    require(intent is not None and (expected_sha is None or intent["sha"] == expected_sha)
            and intent["object"]["sha"] == request["source_sha"]
            and intent.get("message", "").rstrip("\n") == intent_message(
                request, request_sha, checkpoint, operator_run).rstrip("\n"),
            "Retained intent does not authenticate the original operator and checkpoint")
    return intent


def successful_result(github: GitHub, run_id: int, request: dict, request_sha: str,
                      checkpoint: dict, tag: dict, directory: Path) -> dict | None:
    require(request.get("tag_handoff_contract") == TAG_HANDOFF_CONTRACT,
            "Operator admission uses a different tag handoff contract")
    run = candidate_run(github, run_id, OPERATOR_WORKFLOW, request["source_sha"])
    require(timestamp(run["created_at"]) >= timestamp(request["created_at"]),
            "Operator invocation predates the immutable handoff")
    if run.get("status") != "completed":
        require(run.get("status") in {"queued", "in_progress", "waiting", "pending"},
                "Operator invocation has an unknown status")
        return None
    require(run.get("conclusion") == "success", "Operator invocation did not complete successfully")
    name = f"stack-release-tag-handoff-{run_id}-1"
    artifact = github.artifact(run_id, name, run["head_sha"])
    require(artifact["size_in_bytes"] <= 1024 * 1024, "Operator result artifact is oversized")
    archive = directory / "operator-result.zip"
    github.download(artifact, archive)
    held = directory / "operator-result"
    extract_archive(archive, held, {"tag-handoff-result.json"}, maximum=65536)
    value = decode(bounded_file(held / "tag-handoff-result.json", 65536))
    numeric = {"operator_run_id", "operator_run_attempt", "candidate_run_id",
               "candidate_run_attempt", "checkpoint_artifact_id"}
    require(isinstance(value, dict) and all(positive(value.get(key)) for key in numeric),
            "Operator result requires exact positive integer identities")
    require(value.get("tag_alone_authorizes_publication") is False
            and all(isinstance(value.get(key), dict)
                    and type(value[key].get("http_status")) is int and value[key]["http_status"] == 201
                    for key in ("tag_ref_creation", "intent_ref_creation"))
            and isinstance(value.get("intent_object_sha"), str)
            and SHA.fullmatch(value["intent_object_sha"]) is not None and value["intent_object_sha"] != "0" * 40,
            "Operator result requires a strictly typed reservation receipt")
    intent = owned_intent(github, request, request_sha, checkpoint, run_id, expected_sha=value["intent_object_sha"])
    expected = {
        "schema": TAG_RESULT_SCHEMA, "status": "success", "mode": "create-qualified-tag",
        "tag_handoff_contract": TAG_HANDOFF_CONTRACT,
        "ref_creation_scope": REF_CREATION_SCOPE, "main_check_scope": MAIN_CHECK_SCOPE,
        "tag_alone_authorizes_publication": False,
        "tag_ref_creation": tag_ref_creation(request["tag"], tag["sha"], repository=github.repository),
        "intent_tag": release_intent_tag(request["tag"]), "intent_object_sha": intent["sha"],
        "intent_ref_creation": tag_ref_creation(release_intent_tag(request["tag"]), intent["sha"],
                                        repository=github.repository),
        "repository": github.repository, "operator_run_id": run_id, "operator_run_attempt": 1,
        "operator_source_sha": run["head_sha"], "source_sha": request["source_sha"],
        "candidate_run_id": request["run_id"], "candidate_run_attempt": 1,
        "claim_run_id": request["claim_run_id"], "tag": request["tag"],
        "protected_main_commit": request["protected_main_commit"], "request_sha256": request_sha,
        "checkpoint_artifact_id": checkpoint["id"], "checkpoint_artifact_sha256": checkpoint["digest"],
        "tag_object_sha": tag["sha"], "tag_commit_sha": request["source_sha"],
    }
    require(isinstance(value, dict) and all(value.get(key) == item for key, item in expected.items()),
            "Operator result does not bind this exact candidate, tag and checkpoint")
    require(set(value) == set(expected) | {"completed_at", "crypto_verified", "main_before_sha", "main_after_sha"}
            and value["crypto_verified"] is True
            and isinstance(value["main_before_sha"], str) and SHA.fullmatch(value["main_before_sha"])
            and isinstance(value["main_after_sha"], str) and SHA.fullmatch(value["main_after_sha"]),
            "Operator result schema or explicit verification result is invalid")
    candidate_main_observations(github, request["source_sha"], run["head_sha"],
                                value["main_before_sha"], value["main_after_sha"])
    require(timestamp(request["created_at"]) <= timestamp(value["completed_at"]) <= timestamp(request["not_after"]),
            "Operator result is outside the bounded handoff")
    require(github.artifact(run_id, name, run["head_sha"]) == artifact,
            "Operator result artifact changed while reading")
    final_run = candidate_run(github, run_id, OPERATOR_WORKFLOW, request["source_sha"])
    require(final_run.get("status") == "completed" and final_run.get("conclusion") == "success"
            and final_run["head_sha"] == run["head_sha"],
            "Operator invocation changed while reading its result")
    return {"schema": TAG_ADMISSION_SCHEMA, "tag_handoff_contract": TAG_HANDOFF_CONTRACT,
            "operator_run_id": run_id, "operator_run_attempt": 1,
            "result_artifact_id": artifact["id"], "result_artifact_sha256": artifact["digest"],
            "result_sha256": sha256(bounded_file(held / "tag-handoff-result.json", 65536)),
            "tag_object_sha": tag["sha"], "intent_tag": release_intent_tag(request["tag"]),
            "intent_object_sha": intent["sha"]}


def wait_for_dispatch_step(github: GitHub, request: dict, *,
                           now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                           sleep: Callable[[float], None] = time.sleep) -> None:
    """Allow only read polling while the running wait step becomes API-visible.

    The operator still independently checks every prerequisite and exact step.
    Dispatching from this step avoids a second CD job that would itself violate
    the existing operator's completed-prerequisite requirement.
    """
    deadline = timestamp(request["not_after"])
    while True:
        require(now() < deadline, "Tag dispatch deadline expired")
        run = github.run(request["run_id"], CD_WORKFLOW, request["source_sha"])
        require(run.get("status") == "in_progress" and run.get("conclusion") is None,
                "Original CD attempt is no longer running")
        candidate_main(github, request["source_sha"], request["source_sha"])
        jobs = github.pages(f"repos/{github.repository}/actions/runs/{request['run_id']}/attempts/1/jobs", "jobs")
        publishers = [job for job in jobs if job.get("name") == "publish-manifest"]
        require(len(publishers) == 1, "Tag dispatch requires one original publisher")
        publisher = publishers[0]
        require(type(publisher.get("run_id")) is int and publisher["run_id"] == request["run_id"]
                and type(publisher.get("run_attempt")) is int and publisher["run_attempt"] == 1
                and publisher.get("head_sha") == request["source_sha"]
                and publisher.get("status") == "in_progress" and publisher.get("conclusion") is None,
                "Tag dispatch publisher differs from the running original attempt")
        steps = publisher.get("steps")
        require(isinstance(steps, list) and all(isinstance(step, dict) for step in steps),
                "Publisher steps are unavailable before tag dispatch")
        waiting = [step for step in steps if step.get("name") == WAIT_STEP]
        require(len(waiting) <= 1, "Publisher tag wait is ambiguous")
        if waiting:
            step = waiting[0]
            require(step.get("conclusion") is None
                    and step.get("status") in {"queued", "pending", "in_progress"},
                    "Publisher has left its original tag wait")
            if step["status"] == "in_progress":
                return
        sleep(min(2.0, max(0.0, (deadline - now()).total_seconds())))


def dispatch_operator_once(github: GitHub, request: dict, request_sha: str,
                           checkpoint: dict, receipt_path: Path, *,
                           now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                           sleep: Callable[[float], None] = time.sleep) -> int:
    """Journal one workflow POST, then authenticate only its returned run ID.

    The 2026-03-10 dispatch API returns HTTP 200 with the exact run and URLs.
    A missing response, legacy 204, malformed result or existing journal never
    permits another POST or a search for a run to adopt. Original attempt guards
    and the operator's create-only ownership still apply across workflow runs.
    """
    require(request.get("repository") == github.repository, "Tag dispatch publisher differs from the checkpoint")
    deadline = timestamp(request["not_after"])
    require(github.deadline == deadline and now() < deadline,
            "Tag dispatch requires the original unexpired checkpoint deadline")
    require(positive(request.get("run_id")) and isinstance(request.get("claim_run_id"), str)
            and re.fullmatch(r"[1-9][0-9]*", request["claim_run_id"]) is not None
            and positive(int(request["claim_run_id"]))
            and isinstance(request_sha, str) and DIGEST.fullmatch(request_sha) is not None
            and positive(checkpoint.get("id"))
            and isinstance(checkpoint.get("digest"), str) and DIGEST.fullmatch(checkpoint["digest"]) is not None,
            "Tag dispatch requires the exact bounded candidate and checkpoint identities")
    endpoint = f"repos/{github.repository}/actions/workflows/release-tag-handoff.yml/dispatches"
    payload = {"ref": "main", "inputs": {"mode": "create-qualified-tag",
               "promotion_run_id": str(request["run_id"]), "claim_run_id": request["claim_run_id"]}}
    receipt = {"schema": DISPATCH_SCHEMA, "repository": github.repository,
               "candidate_run_id": request["run_id"], "candidate_run_attempt": 1,
               "source_sha": request["source_sha"], "protected_main_commit": request["protected_main_commit"],
               "request_sha256": request_sha, "checkpoint_artifact_id": checkpoint["id"],
               "checkpoint_artifact_sha256": checkpoint["digest"], "not_after": request["not_after"],
               "method": "POST", "endpoint": endpoint, "request": payload,
               "requested_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
               "outcome": "unknown", "run_identity_verified": False}
    # Exclusive creation is also the no-replay barrier for another helper
    # process in this original attempt. Keep unknown outcomes intact on error.
    with receipt_path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)

        def persist() -> None:
            stream.seek(0)
            stream.truncate()
            stream.write(encoded(receipt))
            stream.flush()
            os.fsync(stream.fileno())

        persist()
        candidate_main(github, request["source_sha"], request["source_sha"])
        status, raw = github.response(endpoint, method="POST", payload=payload)
        if type(status) is int:
            receipt["http_status"] = status
        receipt["outcome"] = "response_received"
        persist()
        require(type(status) is int and status == 200,
                "Tag operator dispatch was not confirmed; do not retry")
        value = decode(raw)
        require(isinstance(value, dict) and positive(value.get("workflow_run_id")),
                "Tag operator dispatch lacks an exact run ID; do not retry")
        operator_run = value["workflow_run_id"]
        require(value.get("run_url") == f"https://api.github.com/repos/{github.repository}/actions/runs/{operator_run}"
                and value.get("html_url") == f"https://github.com/{github.repository}/actions/runs/{operator_run}",
                "Tag operator dispatch returned foreign run URLs; do not retry")
        receipt.update(outcome="dispatch_confirmed", operator_run_id=operator_run)
        persist()
        visibility_deadline = min(deadline, now() + timedelta(seconds=OPERATOR_VISIBILITY_SECONDS))
        visibility = {"not_after": visibility_deadline.strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "status": "waiting", "http_statuses": [], "operation": "deadline"}
        receipt["initial_visibility"] = visibility
        original_deadline = github.deadline
        github.deadline = visibility_deadline
        try:
            for observation in range(OPERATOR_VISIBILITY_OBSERVATIONS):
                visibility["operation"] = "deadline"
                persist()
                require(now() < visibility_deadline, "Original tag operator visibility deadline expired")
                visibility["operation"] = "protected_main"
                persist()
                candidate_main(github, request["source_sha"], request["source_sha"])
                visibility["operation"] = "original_run_read"
                persist()
                status, raw = github.response(f"repos/{github.repository}/actions/runs/{operator_run}")
                require(type(status) is int and 100 <= status <= 599, "Invalid run visibility HTTP status")
                visibility["http_statuses"].append(status)
                persist()
                if status == 404:
                    visibility["operation"] = "absence_validation"
                    persist()
                    missing = decode(raw)
                    require(isinstance(missing, dict) and missing.get("message") == "Not Found",
                            "GitHub absence response is malformed")
                    delay = min(OPERATOR_VISIBILITY_INTERVAL, (visibility_deadline - now()).total_seconds())
                    require(observation + 1 < OPERATOR_VISIBILITY_OBSERVATIONS and delay > 0,
                            "Original tag operator did not become visible")
                    sleep(delay)
                    continue
                require(status == 200, f"GitHub read failed with HTTP {status}")
                visibility["operation"] = "run_identity"
                persist()
                run = _candidate_run_identity(github, decode(raw), operator_run, OPERATOR_WORKFLOW,
                                              request["source_sha"])
                visibility["operation"] = "run_window"
                persist()
                require(timestamp(request["created_at"]) <= timestamp(run["created_at"]) <= deadline,
                        "Dispatched tag operator is outside the original checkpoint window")
                visibility["operation"] = "run_status"
                persist()
                require((run.get("status") in {"queued", "in_progress", "waiting", "pending"}
                         and run.get("conclusion") is None)
                        or (run.get("status") == "completed" and run.get("conclusion") == "success"),
                        "Dispatched tag operator has already failed or has an unknown status")
                visibility["operation"] = "protected_main"
                persist()
                candidate_main(github, request["source_sha"], request["source_sha"])
                require(now() < visibility_deadline, "Original tag operator visibility deadline expired")
                receipt["run_identity_verified"] = True
                receipt["operator_source_sha"] = run["head_sha"]
                visibility.update(status="visible", operation="complete")
                persist()
                return operator_run
        except BaseException:
            visibility["status"] = "refused"
            persist()
            raise
        finally:
            github.deadline = original_deadline


def wait_for_operator(checkpoint_directory: Path, artifact_id: int, artifact_digest: str,
                      output: Path, *, dispatch_receipt: Path | None = None, github: GitHub | None = None,
                      now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                      sleep: Callable[[float], None] = time.sleep) -> dict:
    if __package__:
        from .stable_publication_checkpoint import load_checkpoint
        from .release_review_main import gate_authority, require_review_only_history
    else:
        from stable_publication_checkpoint import load_checkpoint
        from release_review_main import gate_authority, require_review_only_history
    github = github or GitHub(repository=os.environ.get("GITHUB_REPOSITORY", ""))
    run_id, source = exact_context(CD_WORKFLOW, repository=github.repository)
    request = load_checkpoint(checkpoint_directory)
    github.deadline = timestamp(request["not_after"])
    require(request["repository"] == github.repository
            and request["run_id"] == run_id and request["source_sha"] == source,
            "CD wait checkpoint belongs to another publisher or invocation")
    github.verify_repository()
    request_sha = sha256(bounded_file(checkpoint_directory / "request.json", 65536))
    digest = artifact_digest if artifact_digest.startswith("sha256:") else "sha256:" + artifact_digest
    name = f"stack-release-publication-inputs-{run_id}-1"
    artifact = github.artifact(run_id, name, source)
    require(artifact["id"] == artifact_id and artifact["digest"] == digest,
            "Uploaded checkpoint identity differs from authenticated artifact API")
    transaction = decode(bounded_file(checkpoint_directory / "assets/release-transaction.json", 65536))
    authority = gate_authority(bounded_file(checkpoint_directory / "official-interoperability.json"),
                               transaction, run_id=run_id, current_attempt=1)
    require(not output.exists() and not output.is_symlink(), "Tag handoff result already exists")
    admitted_main = candidate_main(github, source, source)
    git("fetch", "--no-tags", "origin", admitted_main, deadline=github.deadline)
    require_review_only_history(source, admitted_main, run_id, 1, authority["review_required"],
                                record_sha256=authority["record_sha256"],
                                timeout_seconds=remaining(github.deadline, 30))
    wait_for_dispatch_step(github, request, now=now, sleep=sleep)
    require(annotated_tag(github, request["tag"]) is None
            and annotated_tag(github, release_intent_tag(request["tag"])) is None,
            "Tag dispatch refuses an existing release or ownership coordinate")
    operator_run = dispatch_operator_once(github, request, request_sha, artifact,
                                          dispatch_receipt or output.with_suffix(".dispatch.json"), now=now,
                                          sleep=sleep)
    with tempfile.TemporaryDirectory(prefix="marty-tag-result-") as temporary:
        directory = Path(temporary)
        while True:
            require(now() < timestamp(request["not_after"]), "Operator tag handoff deadline expired")
            current = github.run(run_id, CD_WORKFLOW, source)
            require(current.get("status") == "in_progress", "Original CD attempt is no longer running")
            candidate_main(github, source, source)
            operator = candidate_run(github, operator_run, OPERATOR_WORKFLOW, source)
            require((operator.get("status") in {"queued", "in_progress", "waiting", "pending"}
                     and operator.get("conclusion") is None)
                    or (operator.get("status") == "completed" and operator.get("conclusion") == "success"),
                    "Dispatched tag operator did not complete successfully")
            # These exact immutable commit objects/history were admitted once.
            # Poll only the authenticated current-main identity thereafter.
            tag = annotated_tag(github, request["tag"])
            if tag is not None:
                require(operator_from_message(tag.get("message", "")) == operator_run,
                        "Tag belongs to an operator other than the exact dispatched run")
                intent = owned_intent(github, request, request_sha, artifact, operator_run)
                require(tag["object"]["sha"] == source
                        and tag.get("message", "").rstrip("\n") == tag_message(
                            request, request_sha, artifact, operator_run, intent_object_sha=intent["sha"]).rstrip("\n"),
                        "Immutable tag differs from the exact operator handoff")
                result = successful_result(github, operator_run, request, request_sha, artifact, tag, directory)
                if result is not None:
                    # An immutable tag is never sufficient by itself. This read
                    # follows successful operator completion and its bound ZIP.
                    candidate_main(github, source, source)
                    require(annotated_tag(github, request["tag"]) == tag, "Tag changed during result admission")
                    require(owned_intent(github, request, request_sha, artifact, operator_run,
                                         expected_sha=intent["sha"]) == intent,
                            "Retained intent changed during result admission")
                    require(now() < timestamp(request["not_after"]), "Operator result arrived after its deadline")
                    require(github.run(run_id, CD_WORKFLOW, source).get("status") == "in_progress",
                            "Original CD attempt stopped before publication")
                    load_checkpoint(checkpoint_directory)
                    output.write_bytes(encoded(result))
                    return result
            sleep(min(30.0, max(0.0, (timestamp(request["not_after"]) - now()).total_seconds())))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["wait"])
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--artifact-id", type=int, required=True)
    parser.add_argument("--artifact-digest", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dispatch-receipt", type=Path,
                        help="Exclusive dispatch journal; defaults to OUTPUT with .dispatch.json suffix")
    args = parser.parse_args()
    try:
        wait_for_operator(args.checkpoint, args.artifact_id, args.artifact_digest, args.output,
                          dispatch_receipt=args.dispatch_receipt)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile):
        print("Release tag handoff refused; immutable state was preserved.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
