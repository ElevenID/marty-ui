#!/usr/bin/env python3
"""Closed, source-bound CI plans and the required aggregate result contract."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys


FLAGS = (
    "all", "ui", "website", "website_only", "entrypoint_docs_only", "python", "rust", "rust_runtime",
    "acme_fixture_only", "openbao", "helm_chart", "rollback_test_only", "didcomm_release_test_only", "k8s_policy_test_only",
    "release_policy_test_only", "release", "verification", "security",
)
FULL_MATRIX = ["contracts", "flow", "selfhost"]
JOB_FLAGS = {
    "changes": None,
    "test-website": "website", "fast-feedback": "ui", "test-ui": "ui",
    "test-credential-lifecycle-browser": "ui", "test-services": "python",
    "test-rust-feature-probe": "rust_runtime", "test-rust-service-images": "rust_runtime",
    "test-rust-services": "rust", "test-native-operator": "rust",
    "rust-lint-policy": "rust", "rust-supply-chain": "rust",
    "test-openbao-didcomm-plugin": "openbao", "security": "security",
    "test-kubernetes-chart": "helm_chart",
    "public-protocol-contract": ("ui", "python", "rust", "release"),
    "test-release-contracts": ("release", "verification", "rust"),
}
# This native lane runs for public protected candidates and manual qualification.
PUBLIC_JOB = "test-windows-owner-source"
PLAN_KEYS = {"schema_version", "event", "source_sha", "base_sha", "head_sha", "flags",
             "rust_matrix", "selected_jobs", "unselected_jobs"}


def load_json(value: str):
    def unique(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = item
        return result
    return json.loads(value, object_pairs_hook=unique)


def identity(env):
    result = {"event": env.get("EVENT_NAME", ""), "source_sha": env.get("SOURCE_SHA", ""),
              "base_sha": env.get("BASE_SHA", ""), "head_sha": env.get("HEAD_SHA", "")}
    if result["event"] not in {"pull_request", "merge_group", "workflow_dispatch", "schedule", "push"}:
        raise ValueError("unsupported or missing event")
    for key in ("source_sha", "head_sha"):
        if not re.fullmatch(r"[0-9a-f]{40}", result[key]):
            raise ValueError(f"missing or malformed {key}")
    if result["event"] in {"pull_request", "merge_group"}:
        if not re.fullmatch(r"[0-9a-f]{40}", result["base_sha"]):
            raise ValueError("missing or malformed comparison base")
        if result["event"] == "merge_group" and result["head_sha"] != result["source_sha"]:
            raise ValueError("merge-group head differs from checked-out source")
    elif result["base_sha"]:
        raise ValueError("unexpected comparison base for a full run")
    return result


def release_patch_only(binding):
    """Prove the sole lock change is a forward patch in the same release series."""
    path = "release/stack-lock.json"
    locks = []
    versions = []
    for commit in (binding["base_sha"], binding["source_sha"]):
        metadata = subprocess.check_output(["git", "ls-tree", commit, "--", path])
        if not metadata.startswith(b"100644 blob "):
            return False
        raw = subprocess.check_output(["git", "show", f"{commit}:{path}"], stderr=subprocess.PIPE)
        lock = load_json(raw.decode("utf-8"))
        if not isinstance(lock, dict) or lock.get("schema") != "marty.stack-lock/v1" or lock.get("release_state") != "eligible":
            return False
        version = lock.get("release")
        if not isinstance(version, str) or not re.fullmatch(
            r"marty-ui@(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version
        ):
            return False
        locks.append(raw)
        versions.append(version)
    before, after = (tuple(map(int, value.removeprefix("marty-ui@").split("."))) for value in versions)
    if before[:2] != after[:2] or before[2] >= after[2]:
        return False
    old_marker, new_marker = (f'"release": "{value}"'.encode() for value in versions)
    return locks[0].count(old_marker) == 1 and locks[0].replace(old_marker, new_marker, 1) == locks[1]


def website_only(root: Path, changed: bytes) -> bool:
    """Preserve the CI/CodeQL v1 interface with the retired fast lane disabled.

    Marketing sources are owned by ElevenID/website. A historical ownership
    roster, a restored old module or an empty diff cannot narrow current CI.
    """
    return False


def validate_flags(flags, matrix, event):
    if not isinstance(flags, dict) or set(flags) != set(FLAGS) or any(type(v) is not bool for v in flags.values()):
        raise ValueError("closed boolean flag roster required")
    # Preserve the v1 field shape without authorizing the retired leaf mode.
    if flags["rollback_test_only"]:
        raise ValueError("retired rollback-only selection")
    if flags["website_only"]:
        raise ValueError("retired website-only selection")
    broad = {"ui", "website", "python", "rust", "rust_runtime", "openbao", "release", "verification", "security"}
    if flags["entrypoint_docs_only"] and (event != "pull_request" or any(
        enabled for flag, enabled in flags.items() if flag != "entrypoint_docs_only"
    )):
        raise ValueError("invalid entry-point documentation plan")
    if flags["all"] and (not all(flags[f] for f in broad) or flags["website_only"]):
        raise ValueError("incomplete full plan")
    if flags["ui"] and not flags["website"]:
        raise ValueError("shared UI must validate the application/customer boundary")
    if flags["rust_runtime"] and not flags["rust"]:
        raise ValueError("runtime without Rust ownership")
    if not isinstance(matrix, list) or not all(isinstance(v, str) for v in matrix):
        raise ValueError("invalid Rust matrix")
    if flags["rust"] and not flags["rust_runtime"]:
        if event != "pull_request" or matrix not in [["contracts"], ["flow"], ["selfhost"], ["renewal-unit"]]:
            raise ValueError("invalid scoped Rust matrix")
    elif matrix != FULL_MATRIX:
        raise ValueError("full Rust matrix required")
    if flags["acme_fixture_only"] and (
        event != "pull_request" or matrix != ["contracts"] or flags["helm_chart"]
        or {f for f in broad if flags[f]} != {"rust"}
    ):
        raise ValueError("invalid ACME fixture-only plan")
    bounded_leaves = ("didcomm_release_test_only", "k8s_policy_test_only", "release_policy_test_only")
    if sum(flags[leaf] for leaf in bounded_leaves) > 1:
        raise ValueError("conflicting release test selections")
    for leaf in bounded_leaves:
        if flags[leaf] and (event != "pull_request" or {f for f in broad if flags[f]} != {"release"}):
            raise ValueError(f"invalid {leaf} plan")
    if event == "merge_group" and not flags["all"]:
        raise ValueError("merge groups require full qualification")
    if flags["all"] and not flags["helm_chart"]:
        raise ValueError("Helm chart must follow full qualification")
    if event not in {"pull_request", "merge_group"} and not flags["all"]:
        raise ValueError("full qualification required for this event")


def job_selection(flags):
    selected = []
    for job, flag in JOB_FLAGS.items():
        if flags["acme_fixture_only"] and job in {
            "test-release-contracts", "test-rust-services", "test-native-operator"
        }:
            continue
        if flag is None or (any(flags[f] for f in flag) if isinstance(flag, tuple) else flags[flag]):
            selected.append(job)
    return sorted(selected)


def make_plan(raw, env):
    expected = {*FLAGS, "rust_matrix"}
    if set(raw) != expected or any(raw[f] not in {"true", "false"} for f in FLAGS):
        raise ValueError("incomplete classifier output")
    binding = identity(env)
    flags = {f: raw[f] == "true" for f in FLAGS}
    matrix = load_json(raw["rust_matrix"])
    validate_flags(flags, matrix, binding["event"])
    selected = job_selection(flags)
    return {"schema_version": 2, **binding, "flags": flags, "rust_matrix": matrix,
            "selected_jobs": selected, "unselected_jobs": sorted(set(JOB_FLAGS) - set(selected))}


def validate_plan(plan, env):
    if not isinstance(plan, dict) or set(plan) != PLAN_KEYS or type(plan["schema_version"]) is not int or plan["schema_version"] != 2:
        raise ValueError("invalid closed CI plan schema")
    binding = identity(env)
    if any(plan[k] != v for k, v in binding.items()):
        raise ValueError("CI plan does not match this event/base/head/source")
    validate_flags(plan["flags"], plan["rust_matrix"], binding["event"])
    selected = job_selection(plan["flags"])
    if plan["selected_jobs"] != selected or plan["unselected_jobs"] != sorted(set(JOB_FLAGS) - set(selected)):
        raise ValueError("CI job roster or selection changed")
    return plan


def check_results(plan, needs, env):
    validate_plan(plan, env)
    if not isinstance(needs, dict) or set(needs) != set(JOB_FLAGS) | {PUBLIC_JOB}:
        raise ValueError("required job results roster changed")
    private = env.get("REPOSITORY_PRIVATE")
    if private not in {"true", "false"}:
        raise ValueError("missing or invalid repository visibility")
    expected_public = (
        "success" if private == "false" and plan["event"] in {"merge_group", "workflow_dispatch"} else "skipped"
    )
    if not isinstance(needs[PUBLIC_JOB], dict) or needs[PUBLIC_JOB].get("result") != expected_public:
        raise ValueError(f"{PUBLIC_JOB} must report {expected_public}")
    for job in JOB_FLAGS:
        expected = "success" if job in plan["selected_jobs"] else "skipped"
        if not isinstance(needs[job], dict) or needs[job].get("result") != expected:
            raise ValueError(f"{job} must report {expected}")
    outputs = needs["changes"].get("outputs", {})
    shared = outputs.get("shared_cold_images")
    if shared not in {"true", "false"} or (shared == "true" and (
        not plan["flags"]["rust_runtime"] or plan["event"] not in {"pull_request", "merge_group", "schedule"}
    )):
        raise ValueError("invalid shared cold image route")
    receipt = needs["test-rust-service-images"].get("outputs", {}).get("shared_selfhost_result", "skipped")
    if receipt != ("success" if shared == "true" else "skipped"):
        raise ValueError("shared self-host acceptance disagrees with the selected image route")
    for flag in FLAGS:
        if outputs.get(flag) != str(plan["flags"][flag]).lower():
            raise ValueError(f"selection output differs from plan: {flag}")
    if load_json(outputs.get("rust_matrix", "null")) != plan["rust_matrix"]:
        raise ValueError("matrix output differs from plan")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["identity", "website-only", "release-patch-only", "emit", "gate"])
    parser.add_argument("--paths-file", type=Path)
    args = parser.parse_args()
    if args.command == "identity":
        identity(os.environ)
    elif args.command == "release-patch-only":
        binding = identity(os.environ)
        if binding["event"] != "pull_request" or not release_patch_only(binding):
            sys.exit(1)
    elif args.command == "website-only":
        print(str(website_only(Path.cwd(), args.paths_file.read_bytes())).lower())
    elif args.command == "emit":
        output = Path(os.environ["GITHUB_OUTPUT"])
        pairs = [line.split("=", 1) for line in output.read_text().splitlines()]
        if any(len(pair) != 2 for pair in pairs) or len({pair[0] for pair in pairs}) != len(pairs):
            raise ValueError("invalid or duplicate classifier outputs")
        plan = make_plan(dict(pairs), os.environ)
        with output.open("a") as stream:
            stream.write("plan=" + json.dumps(plan, separators=(",", ":"), sort_keys=True) + "\n")
    else:
        check_results(load_json(os.environ["CI_PLAN"]), load_json(os.environ["CI_NEEDS_JSON"]), os.environ)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError, subprocess.SubprocessError) as exc:
        print(f"CI plan rejected: {exc}", file=sys.stderr)
        sys.exit(1)
