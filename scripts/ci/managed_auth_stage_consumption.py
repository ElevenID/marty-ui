"""Bind a controller stage receipt to the exact approved disposable target."""

from managed_auth_stage_request import SCOPE
from verify_managed_auth_stage_permit import release


SCHEMA = "elevenid.managed-auth-stage-consumption/v1"
TARGET_FIELDS = {"guest_id", "disk_id", "engine_id", "installation_id"}
VM_EVIDENCE_FIELDS = {"host_observation_sha256", "first_process_check_sha256", "final_process_check_sha256"}


def bind(receipt: dict, reviewed: dict, permit: dict, approved_sha256: str, now: int) -> None:
    release.exact(receipt, {
        "schema", "scope", "nonce", "target", "context_sha256", "qualification_inputs_sha256",
        "approved_request_sha256", "stage_permit_sha256", "permit_producer_invocation",
        "consumed_at", "expires_at", "installation_ready", *VM_EVIDENCE_FIELDS,
    }, "Managed Auth stage receipt")
    context = reviewed["context"]
    release.exact(receipt["target"], TARGET_FIELDS, "Managed Auth staged target")
    release.require(
        receipt["schema"] == SCHEMA and receipt["scope"] == SCOPE
        and receipt["installation_ready"] is False
        and receipt["nonce"] == context["nonce"]
        and all(receipt["target"][field] == context[field] for field in TARGET_FIELDS)
        and receipt["context_sha256"] == reviewed["context_sha256"] == permit["context_sha256"]
        and receipt["qualification_inputs_sha256"] == reviewed["qualification_inputs_sha256"]
        and receipt["approved_request_sha256"] == approved_sha256
        and receipt["stage_permit_sha256"] == permit["permit_sha256"]
        and receipt["permit_producer_invocation"] == permit["producer_invocation"],
        "Stage receipt differs from the approved permit or disposable target",
    )
    release.require(
        type(receipt["consumed_at"]) is int and type(receipt["expires_at"]) is int
        and permit["issued_at"] <= receipt["consumed_at"] <= now
        and now < receipt["expires_at"] == permit["expires_at"],
        "Stage receipt is outside the permit lifetime",
    )
    for field in VM_EVIDENCE_FIELDS:
        release.sha(receipt[field], 64)
    release.require(receipt["first_process_check_sha256"] != receipt["final_process_check_sha256"],
                    "Stage receipt lacks distinct bracketing process observations")
