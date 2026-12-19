"""Authenticate a disposable Managed Auth stage permit without starting a guest."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import tempfile
import time

from managed_auth_stage_request import CONTEXT_SCHEMA, REQUEST_SCHEMA, SCOPE, canonical
from verify_completed_auth_preview import REPOSITORY, digest, require

# Use the installed controller's pinned verifier binaries and standard
# certificate verifier. The adjacent protected checkout owns these imports.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import installer_candidate_authorize as authorizer  # noqa: E402
import installer_candidate_dispatch as controller  # noqa: E402
import installer_release as release  # noqa: E402
import verify_installer_provenance as provenance  # noqa: E402


WORKFLOW = ".github/workflows/installer-managed-auth-qualification.yml"
PERMIT = "managed-auth-stage-permit.json"
PERMIT_SCHEMA = "elevenid.managed-auth-stage-permit/v1"
MAX_LIFETIME_SECONDS = 900
MAX_RECORD_BYTES = 65_536
MAX_BUNDLE_BYTES = 1_048_576


def private_bytes(path: Path, maximum: int) -> bytes:
    before = controller.private_file(path, maximum)
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(
        (digest(raw), len(raw)) == before == controller.private_file(path, maximum),
        "Managed Auth stage proof changed while reading",
    )
    return raw


def verify_request(raw: bytes, approved_sha256: str) -> dict:
    require(
        re.fullmatch(r"[a-f0-9]{64}", approved_sha256) and digest(raw) == approved_sha256,
        "Stage request differs from independently reviewed bytes",
    )
    request = release.decode(raw)
    require(
        set(request) == {"schema", "scope", "context", "qualification_inputs_sha256", "context_sha256"}
        and request["schema"] == REQUEST_SCHEMA and request["scope"] == SCOPE,
        "Stage request schema or scope differs",
    )
    context = request["context"]
    require(
        isinstance(context, dict) and context.get("schema") == CONTEXT_SCHEMA
        and context.get("phase") == "staged" and context.get("runtime") == "rootless"
        and all(re.fullmatch(r"[a-f0-9]{64}", request[key])
                for key in ("context_sha256", "qualification_inputs_sha256"))
        and digest(canonical(context)) == request["context_sha256"],
        "Approved stage request must identify one rootless context and its exact inputs",
    )
    return request


def verify_binding(permit: dict, accepted: dict, *, request_sha256: str, signer_sha: str,
                   signer_run: int, signer_attempt: int, now: int) -> None:
    require(
        set(permit) == {
            "schema", "scope", "approved_request_sha256", "context_sha256", "qualification_inputs_sha256",
            "signer_source_sha", "signer_run_id", "signer_run_attempt", "issued_at", "expires_at",
        }
        and permit["schema"] == PERMIT_SCHEMA and permit["scope"] == SCOPE
        and permit["approved_request_sha256"] == request_sha256
        and permit["context_sha256"] == accepted["context_sha256"]
        and permit["qualification_inputs_sha256"] == accepted["qualification_inputs_sha256"]
        and permit["signer_source_sha"] == signer_sha
        and type(permit["signer_run_id"]) is int and permit["signer_run_id"] == signer_run
        and type(permit["signer_run_attempt"]) is int and permit["signer_run_attempt"] == signer_attempt,
        "Stage permit differs from the approved request or expected signer invocation",
    )
    issued, expires = permit["issued_at"], permit["expires_at"]
    require(
        type(issued) is int and type(expires) is int and 0 < issued <= now < expires
        and expires - issued <= MAX_LIFETIME_SECONDS,
        "Stage permit is expired or has an out-of-policy lifetime",
    )


def verify_permit(*, request: Path, approved_sha256: str, grant_dir: Path, gh: Path, cosign: Path,
                  signer_sha: str, signer_run: int, signer_attempt: int) -> dict:
    require(
        re.fullmatch(r"[a-f0-9]{40}", signer_sha) and 0 < signer_run < 9_007_199_254_740_992
        and signer_attempt == 1,
        "Stage signer identity must select a protected first-attempt invocation",
    )
    for name, tool in (("gh", gh), ("cosign", cosign)):
        expected = controller.TOOLS[name]
        require(controller.private_file(tool, expected[1], executable=True) == expected,
                "Stage permit verifier trust anchor differs")
    request_bytes = private_bytes(request, MAX_RECORD_BYTES)
    accepted = verify_request(request_bytes, approved_sha256)
    names = (PERMIT, PERMIT + ".sigstore.json", PERMIT + ".provenance.jsonl")
    inputs = {
        name: private_bytes(grant_dir / name, MAX_RECORD_BYTES if name == PERMIT else MAX_BUNDLE_BYTES)
        for name in names
    }
    # Use an exclusive private snapshot for both verifiers, so they inspect the
    # same subject and proof bytes rather than separate reads of a transfer path.
    with tempfile.TemporaryDirectory(prefix="managed-auth-stage-verify-") as directory:
        root = Path(directory)
        for name, content in inputs.items():
            authorizer.write_exclusive(root / name, content)
        proof = provenance.verify_subject(
            root / PERMIT, root / (PERMIT + ".provenance.jsonl"),
            gh=gh, cosign=cosign, signature_bundle=root / (PERMIT + ".sigstore.json"),
            producer_repository=REPOSITORY, workflow=WORKFLOW,
            source_sha=signer_sha, run_id=signer_run, run_attempt=signer_attempt,
        )
        for name, content in inputs.items():
            require(private_bytes(root / name, MAX_RECORD_BYTES if name == PERMIT else MAX_BUNDLE_BYTES)
                    == content, "Stage proof snapshot changed during verification")
    for name, tool in (("gh", gh), ("cosign", cosign)):
        expected = controller.TOOLS[name]
        require(controller.private_file(tool, expected[1], executable=True) == expected,
                "Stage permit verifier changed during authentication")
    require(private_bytes(request, MAX_RECORD_BYTES) == request_bytes,
            "Approved stage request changed during permit verification")
    permit = release.decode(inputs[PERMIT])
    verify_binding(
        permit, accepted, request_sha256=approved_sha256, signer_sha=signer_sha,
        signer_run=signer_run, signer_attempt=signer_attempt, now=int(time.time()),
    )
    return {
        "schema": "elevenid.managed-auth-stage-permit-verification/v1",
        "scope": SCOPE,
        "permit_sha256": digest(inputs[PERMIT]),
        "context_sha256": accepted["context_sha256"],
        "producer_invocation": proof["runInvocationURI"],
        "issued_at": permit["issued_at"],
        "expires_at": permit["expires_at"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", required=True, type=Path)
    parser.add_argument("--approved-sha256", required=True)
    parser.add_argument("--grant-dir", required=True, type=Path)
    parser.add_argument("--gh", required=True, type=Path)
    parser.add_argument("--cosign", required=True, type=Path)
    parser.add_argument("--signer-sha", required=True)
    parser.add_argument("--signer-run", required=True, type=int)
    parser.add_argument("--signer-attempt", required=True, type=int)
    try:
        result = verify_permit(**vars(parser.parse_args()))
    except (KeyError, TypeError, ValueError, OSError) as error:
        parser.exit(1, f"Could not authenticate Managed Auth staging permit: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
