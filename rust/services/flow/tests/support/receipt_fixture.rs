//! Repository receipt fixtures use the real submission preparation and frozen
//! request shapes. Policy is a scoped mock here: these tests qualify persistence
//! and concurrency, not credential cryptography or canonical OID4VP evidence.

use std::sync::Arc;

use async_trait::async_trait;
use marty_flow::{
    prepare_verification_submission, FlowInstanceRecord, FlowProviderError, FlowProviderRegistry,
    FlowVerificationSubmissionError, PreparedVerificationFinalization,
    PreparedVerificationSubmission, PresentationEvaluationRequest, PresentationEvaluationResult,
    PresentationPolicyProvider, PresentationPolicyReference, VerificationSubmissionInput,
    VerificationSubmissionOptions, CALLBACK_MAX_ATTEMPTS, CALLBACK_RETENTION_SECONDS,
};
use marty_verification::flow::FlowInstanceStatus;
use mmf_push::WebhookDestinationRegistry;
use serde_json::json;
use time::Duration;

use super::presentation_snapshot;

struct ReceiptPolicies {
    evaluated_at: Option<time::OffsetDateTime>,
    valid_until: Option<time::OffsetDateTime>,
}

#[async_trait]
impl PresentationPolicyProvider for ReceiptPolicies {
    async fn get_policy(
        &self,
        policy_id: &str,
    ) -> Result<PresentationPolicyReference, FlowProviderError> {
        Ok(PresentationPolicyReference {
            certificate_policy_bindings: Vec::new(),
            holder_binding_required: false,
            id: policy_id.into(),
            organization_id: "org-1".into(),
            status: "active".into(),
            policy_revision: presentation_snapshot::revision(policy_id),
            prerequisite_evidence_profile: None,
            credential_authority: None,
            alternative_requirements: Vec::new(),
            credential_requirements: vec![json!({"credential_type": "MemberCredential"})],
        })
    }

    async fn evaluate(
        &self,
        request: &PresentationEvaluationRequest,
    ) -> Result<PresentationEvaluationResult, FlowProviderError> {
        assert_eq!(request.organization_id, "org-1");
        assert_eq!(request.policy_id, "policy-1");
        assert_eq!(request.principal_id, "receipt-principal-1");
        assert_eq!(request.audience, "did:web:receipt-verifier.example");
        assert!(request.oid4vp_transport.is_some());
        let mut result = PresentationEvaluationResult {
            certificate_policy_bindings: Vec::new(),
            managed_evidence: None,
            evaluation_validity: None,
            evaluation_timestamp: self
                .evaluated_at
                .map(marty_service_contracts::utc_timestamp::format_with_offset),
            policy_revision: request.expected_policy_revision.clone(),
            result: "passed".into(),
            decision: "allow".into(),
            decision_reason: Some("requirements satisfied".into()),
            verified_claims: [("member".into(), json!(true))].into(),
            credential_results: vec![json!({
                "credential_template_id": "member-template-1",
                "signature_valid": true,
                "revocation_checked": true,
                "not_revoked": true,
                "trust_check_passed": true,
                "warnings": []
            })],
            authentication_diagnostic: None,
            error_codes: Vec::new(),
            warnings: Vec::new(),
        };
        if let Some(valid_until) = self.valid_until {
            let context = serde_json::to_value(&request.context).unwrap();
            result.evaluation_validity = Some(
                marty_oid4vp_contract::PolicyEvaluationValidityV1::bind(
                    &marty_oid4vp_contract::PolicyEvaluationValidityRequest {
                        organization_id: &request.organization_id,
                        policy: &request.expected_policy_revision,
                        nonce: &request.nonce,
                        audience: &request.audience,
                        vp_token: &request.presentation,
                        trust_profile_id: request
                            .context
                            .get("trust_profile_id")
                            .and_then(serde_json::Value::as_str),
                        context: &context,
                        oid4vp_transport: request.oid4vp_transport.as_ref().unwrap(),
                    },
                    &serde_json::to_value(&result).unwrap(),
                    marty_service_contracts::utc_timestamp::unix_micros(self.evaluated_at.unwrap()),
                    marty_service_contracts::utc_timestamp::unix_micros(valid_until),
                )
                .unwrap(),
            );
        }
        Ok(result)
    }
}

pub fn instance(
    id: &str,
    now: time::OffsetDateTime,
    expires_at: Option<time::OffsetDateTime>,
) -> FlowInstanceRecord {
    let mut instance = FlowInstanceRecord {
        id: id.into(),
        flow_definition_id: "__verification__".into(),
        organization_id: "org-1".into(),
        status: FlowInstanceStatus::AwaitingWallet,
        current_step_id: None,
        context: json!({
            "flow_type": "verification",
            "nonce": format!("receipt-verification-nonce-at-least-32-bytes-{id}"),
            "oid4vp_expected_state": "receipt-state-1",
            "oid4vp_verifier_context": true,
            "oid4vp_client_id": "did:web:receipt-verifier.example",
            "presentation_policy_id": "policy-1",
            "_marty_verification_principal_id": "receipt-principal-1",
            "verification_audience": "did:web:receipt-verifier.example",
            "trust_profile_id": "trust-1",
            "callback_url": format!("https://callbacks.example/flows/{id}")
        }),
        step_history: Vec::new(),
        state_history: Vec::new(),
        subject_id: None,
        subject_type: "holder".into(),
        external_reference: None,
        application_flow_key_hash: None,
        started_at: Some(now),
        completed_at: None,
        expires_at: Some(expires_at.unwrap_or(now + Duration::minutes(15))),
        result: None,
        error: None,
        created_at: now,
        updated_at: now,
    };
    presentation_snapshot::freeze_default(&mut instance);
    presentation_snapshot::emit_query(
        &mut instance,
        "dcql_query",
        json!({"credentials": [{
            "id": "member", "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:receipt:member"]}
        }]}),
    );
    instance
}

pub fn input(token: &str) -> VerificationSubmissionInput {
    VerificationSubmissionInput {
        vp_token: json!({"member": [token]}).to_string(),
        presentation_submission: None,
        state: Some("receipt-state-1".into()),
        audience_override: None,
    }
}

pub async fn prepare(
    instance: FlowInstanceRecord,
    evaluated_at: Option<time::OffsetDateTime>,
    token: &str,
    now: time::OffsetDateTime,
) -> Result<PreparedVerificationSubmission, FlowVerificationSubmissionError> {
    prepare_with_validity(instance, evaluated_at, None, token, now).await
}

async fn prepare_with_validity(
    instance: FlowInstanceRecord,
    evaluated_at: Option<time::OffsetDateTime>,
    valid_until: Option<time::OffsetDateTime>,
    token: &str,
    now: time::OffsetDateTime,
) -> Result<PreparedVerificationSubmission, FlowVerificationSubmissionError> {
    prepare_verification_submission(
        &FlowProviderRegistry {
            presentation_policy: Some(Arc::new(ReceiptPolicies {
                evaluated_at,
                valid_until,
            })),
            ..Default::default()
        },
        instance,
        input(token),
        &VerificationSubmissionOptions {
            callback_destinations: WebhookDestinationRegistry::parse(
                "org-1|https://callbacks.example/flows/__MARTY_TOKEN__",
            )
            .unwrap(),
            callback_secret: Some("0123456789abcdef0123456789abcdef".into()),
            verifier_sender_id: "did:web:receipt-verifier.example".into(),
            nonce_ttl_seconds: 900,
            callback_retention_seconds: CALLBACK_RETENTION_SECONDS,
            callback_max_attempts: CALLBACK_MAX_ATTEMPTS,
        },
        now,
    )
    .await
}

pub async fn finalization_with_validity(
    instance: FlowInstanceRecord,
    evaluated_at: time::OffsetDateTime,
    valid_until: time::OffsetDateTime,
    token: &str,
    now: time::OffsetDateTime,
) -> Result<PreparedVerificationFinalization, FlowVerificationSubmissionError> {
    match prepare_with_validity(instance, Some(evaluated_at), Some(valid_until), token, now).await?
    {
        PreparedVerificationSubmission::Final(prepared) => Ok(*prepared),
        other => panic!("receipt fixture must prepare a terminal result: {other:?}"),
    }
}

pub async fn finalization(
    instance: FlowInstanceRecord,
    evaluated_at: Option<time::OffsetDateTime>,
    token: &str,
    now: time::OffsetDateTime,
) -> Result<PreparedVerificationFinalization, FlowVerificationSubmissionError> {
    match prepare(instance, evaluated_at, token, now).await? {
        PreparedVerificationSubmission::Final(prepared) => Ok(*prepared),
        other => panic!("receipt fixture must prepare a terminal result: {other:?}"),
    }
}
