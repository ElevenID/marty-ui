"""Persist one verified Managed Auth stage claim outside the disposable guest."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Callable

from verify_managed_auth_stage_permit import (
    MAX_RECORD_BYTES,
    SCOPE,
    private_bytes,
    verify_permit,
    verify_request,
)
from verify_completed_auth_preview import require

# Loaded from the same protected controller checkout as the verifier.
from installer_candidate_controller import ControllerLease


SCHEMA = "elevenid.managed-auth-stage-consumption/v1"
TARGET_FIELDS = ("guest_id", "disk_id", "engine_id", "installation_id")


def consume(*, registry: Path, observe_target: Callable[[], dict], request: Path, approved_sha256: str,
            grant_dir: Path, gh: Path, cosign: Path, signer_sha: str, signer_run: int,
            signer_attempt: int) -> bytes:
    """Return the unsigned durable claim after live controller reobservation.

    The caller runs the existing approved VM observation under its VM lease.
    A target copied from the request or permit is not an observation. The
    registry belongs to the controller and must survive guest rollback.
    """
    with ControllerLease(registry) as lease:
        verified = verify_permit(
            request=request, approved_sha256=approved_sha256, grant_dir=grant_dir,
            gh=gh, cosign=cosign, signer_sha=signer_sha,
            signer_run=signer_run, signer_attempt=signer_attempt,
        )
        reviewed = verify_request(private_bytes(request, MAX_RECORD_BYTES), approved_sha256)
        require(
            verified["context_sha256"] == reviewed["context_sha256"],
            "Verified stage permit does not match the controller's approved context",
        )
        context = reviewed["context"]
        target = observe_target()
        require(
            isinstance(target, dict) and set(target) == set(TARGET_FIELDS)
            and all(target[field] == context[field] for field in TARGET_FIELDS),
            "Observed target differs from the approved disposable stage",
        )
        now = int(time.time())
        require(verified["issued_at"] <= now < verified["expires_at"],
                "Stage permit is outside its validity interval at durable consumption")
        return lease._persist(context["nonce"], {
            "schema": SCHEMA,
            "scope": SCOPE,
            "nonce": context["nonce"],
            "target": target,
            "context_sha256": reviewed["context_sha256"],
            "qualification_inputs_sha256": reviewed["qualification_inputs_sha256"],
            "approved_request_sha256": approved_sha256,
            "stage_permit_sha256": verified["permit_sha256"],
            "permit_producer_invocation": verified["producer_invocation"],
            "consumed_at": now,
            "expires_at": verified["expires_at"],
            "installation_ready": False,
        })
