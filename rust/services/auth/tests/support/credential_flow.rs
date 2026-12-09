//! Canonical Flow callback fixtures for Auth's mandatory managed-login boundary.
//! Receipt digests establish test correspondence, not live Policy authority.

use marty_auth::{
    CredentialCallbackHeaders, CredentialCallbackPolicy, CredentialVerifiedPayload,
    ManagedCredentialFlowBinding, PendingCredentialLogin, AUTH_CALLBACK_AUDIENCE,
};
use marty_oid4vp_contract::{
    build_verification_callback_payload, digest_domain_json, flow_callback_payload_digest,
    flow_result_digest, FlowVerificationReceiptContractVersion, FlowVerificationReceiptV1,
    FrozenPolicyIdentity, FLOW_REQUEST_BINDING_DIGEST_DOMAIN, VERIFICATION_RECEIPT,
};
use mmf_push::{payload_digest, sign_event};
use serde_json::{json, Value};
use time::Duration;

pub const SECRET: &str = "test-flow-webhook-secret-at-least-32-bytes";

pub fn now() -> time::OffsetDateTime {
    marty_service_contracts::utc_timestamp::parse("2026-08-20T12:00:00Z").unwrap()
}

pub fn revision() -> FrozenPolicyIdentity {
    FrozenPolicyIdentity {
        id: "policy-1".into(),
        version: 3,
        content_digest: format!("sha256:{}", "a".repeat(64)),
    }
}

pub fn binding() -> ManagedCredentialFlowBinding {
    ManagedCredentialFlowBinding {
        organization_id: "org-1".into(),
        application_id: "credential-login".into(),
        flow_definition_id: "definition-1".into(),
        flow_definition_version: 3,
        presentation_policy_id: "policy-1".into(),
        policy_configuration_digest: revision().content_digest,
        binding_revision: 7,
        require_active_membership: true,
    }
}

pub fn policy() -> CredentialCallbackPolicy {
    CredentialCallbackPolicy {
        application_id: "credential-login".into(),
        secret: SECRET.into(),
        expected_organization_id: "org-1".into(),
        maximum_timestamp_skew_seconds: 300,
        pending_ttl_seconds: 900,
        completion_ttl_seconds: 300,
        claim_lease_seconds: 30,
    }
}

pub fn pending(nonce: &str) -> PendingCredentialLogin {
    PendingCredentialLogin {
        managed_binding: binding(),
        nonce: nonce.into(),
        flow_instance_id: "flow-1".into(),
        presentation_policy_id: "policy-1".into(),
        organization_id: "org-1".into(),
        status: "pending".into(),
        revocation_checked: false,
    }
}

pub fn signed_payload(
    claims: Value,
    decision: &str,
    reason: &str,
) -> (CredentialVerifiedPayload, CredentialCallbackHeaders) {
    let mut result = json!({
        "policy_revision": revision(),
        "evaluation_result": if decision == "allow" { "passed" } else { "failed" },
        "decision": decision,
        "decision_reason": reason,
        "verified_claims": claims,
        "credential_results": [{"signature_valid": true, "satisfied": decision == "allow"}],
        "evaluation_timestamp": marty_service_contracts::utc_timestamp::format_with_offset(now() - Duration::seconds(10)),
        "submission_digest": "b".repeat(64),
        "warnings": [], "error_codes": [],
    });
    let completed = Some(marty_service_contracts::utc_timestamp::format_with_offset(
        now() - Duration::seconds(8),
    ));
    let basis = build_verification_callback_payload(
        "flow-1",
        "policy-1",
        completed.clone(),
        result.as_object().unwrap(),
        payload_digest,
    )
    .unwrap();
    let mut receipt = FlowVerificationReceiptV1 {
        contract: FlowVerificationReceiptContractVersion::V1,
        organization_id: "org-1".into(),
        flow_instance_id: "flow-1".into(),
        policy: revision(),
        request_binding_digest: digest_domain_json(
            FLOW_REQUEST_BINDING_DIGEST_DOMAIN,
            &json!({"flow_instance_id":"flow-1", "original_context":{"nonce":"private-nonce"}}),
        )
        .unwrap(),
        submission_digest: "b".repeat(64),
        nonce_digest: "c".repeat(64),
        result_digest: flow_result_digest(&result).unwrap(),
        callback_payload_digest: flow_callback_payload_digest(&basis).unwrap(),
        policy_valid_until_epoch_micros: None,
        policy_evaluated_at_epoch_micros: marty_service_contracts::utc_timestamp::unix_micros(
            now() - Duration::seconds(10),
        ),
        nonce_consumed_at_epoch_micros: marty_service_contracts::utc_timestamp::unix_micros(
            now() - Duration::seconds(7),
        ),
        nonce_retention_expires_at_epoch_micros:
            marty_service_contracts::utc_timestamp::unix_micros(now() + Duration::minutes(15)),
        receipt_digest: String::new(),
    };
    receipt.receipt_digest = receipt.recompute_digest().unwrap();
    receipt.validate_result(&result).unwrap();
    result[VERIFICATION_RECEIPT] = serde_json::to_value(receipt).unwrap();
    let wire = build_verification_callback_payload(
        "flow-1",
        "policy-1",
        completed,
        result.as_object().unwrap(),
        payload_digest,
    )
    .unwrap();
    let timestamp = marty_service_contracts::utc_timestamp::format_with_offset(now());
    let headers = CredentialCallbackHeaders {
        event: "flow.verification_completed".into(),
        audience: AUTH_CALLBACK_AUDIENCE.into(),
        event_id: "flow-1".into(),
        timestamp: timestamp.clone(),
        signature: sign_event(
            SECRET,
            AUTH_CALLBACK_AUDIENCE,
            "flow.verification_completed",
            "flow-1",
            &timestamp,
            &wire,
        )
        .unwrap(),
    };
    (serde_json::from_value(wire).unwrap(), headers)
}
