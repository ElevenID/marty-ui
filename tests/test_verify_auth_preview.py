"""Test the disposable preview trust boundary with simulated GitHub responses."""

from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_auth_preview as preview  # noqa: E402


@pytest.mark.parametrize("fault", ["branch", "failed", "workflow", "attempt", "repository", "invocation", "digest", None])
def test_producer_checks_dedicated_protected_invocation(monkeypatch, tmp_path, fault):
    binding = tmp_path / preview.BINDING
    digest = "d" * 64
    source = "a" * 40
    identity = {"id": preview.REPOSITORY_ID, "full_name": preview.REPOSITORY}
    run = {"id": 123, "path": preview.WORKFLOW, "head_sha": source, "head_branch": "main",
           "event": "workflow_dispatch", "run_attempt": 1, "repository": identity,
           "head_repository": identity, "status": "completed", "conclusion": "success"}
    invocation = f"https://github.com/{preview.REPOSITORY}/actions/runs/123/attempts/1"
    result = {"signature": {"certificate": {"runInvocationURI": invocation}}, "statement": {
        "predicateType": preview.PREDICATE,
        "subject": [{"digest": {"sha256": digest}}],
        "predicate": {"runDetails": {"metadata": {"invocationId": invocation}}},
    }}
    if fault == "branch":
        run["head_branch"] = "feature"
    elif fault == "failed":
        run["conclusion"] = "failure"
    elif fault == "workflow":
        run["path"] = ".github/workflows/ci.yml"
    elif fault == "attempt":
        run["run_attempt"] = 2
    elif fault == "repository":
        run["head_repository"] = {"id": 1, "full_name": preview.REPOSITORY}
    elif fault == "invocation":
        result["signature"]["certificate"]["runInvocationURI"] += "2"
    elif fault == "digest":
        result["statement"]["subject"][0]["digest"]["sha256"] = "e" * 64

    def github(*args):
        if args[0] == "api":
            assert args[1].endswith("/actions/runs/123")
            return run
        assert args[:3] == ("attestation", "verify", str(binding))
        assert args[args.index("--signer-workflow") + 1] == f"{preview.REPOSITORY}/{preview.WORKFLOW}"
        assert args[args.index("--source-digest") + 1] == source
        assert args[args.index("--signer-digest") + 1] == source
        assert args[args.index("--source-ref") + 1] == "refs/heads/main"
        assert "--deny-self-hosted-runners" in args
        return [{"verificationResult": result}]

    monkeypatch.setattr(preview, "github_json", github)
    if fault is None:
        preview.verify_producer(binding, "123", digest)
    else:
        with pytest.raises(ValueError):
            preview.verify_producer(binding, "123", digest)
