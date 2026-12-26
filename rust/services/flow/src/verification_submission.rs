use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_oid4vp_contract::{digest_query_document, Oid4vpEvaluationTransportV1, QueryKind};
use marty_verification::flow::FlowInstanceStatus;
use mmf_messaging::Message;
use mmf_push::{payload_digest, WebhookDestinationRegistry, MINIMUM_EVENT_SECRET_BYTES};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use time::Duration;

use crate::{
    presentation_request::{load_frozen_flow_presentation_request, FrozenFlowPresentationRequest},
    public_context, public_status, CallbackEvent, FlowInstanceRecord, FlowPresentationRequestError,
    FlowProviderError, FlowProviderRegistry, FlowRecordError, PresentationEvaluationRequest,
    PresentationEvaluationResult, VerificationResultResponse,
};

#[derive(Clone, Debug, PartialEq)]
pub struct VerificationSubmissionInput {
    pub vp_token: String,
    pub presentation_submission: Option<Value>,
    pub state: Option<String>,
    pub audience_override: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationSubmissionOptions {
    pub callback_destinations: WebhookDestinationRegistry,
    pub callback_secret: Option<String>,
    pub verifier_sender_id: String,
    pub nonce_ttl_seconds: u64,
    pub callback_retention_seconds: u64,
    pub callback_max_attempts: u32,
}

#[derive(Clone, Debug)]
pub struct PreparedVerificationFinalization {
    pub instance: FlowInstanceRecord,
    pub expected_instance: FlowInstanceRecord,
    pub nonce_digest: String,
    pub replay_expires_at_ms: u64,
    pub callback: Option<Message>,
    pub submission_digest: String,
    pub(crate) receipt_input: Option<crate::verification_receipt::PreparedVerificationReceipt>,
    pub(crate) managed_evidence: Option<crate::canonical_evidence::PreparedManagedEvidence>,
}

#[derive(Clone, Debug)]
pub struct PreparedRetryableSnapshot {
    pub instance: FlowInstanceRecord,
    pub expected_status: FlowInstanceStatus,
    pub expected_updated_at: time::OffsetDateTime,
    pub response: VerificationResultResponse,
}

#[derive(Clone, Debug)]
pub enum PreparedVerificationSubmission {
    Final(Box<PreparedVerificationFinalization>),
    Retryable(VerificationResultResponse),
    RetryableSnapshot(Box<PreparedRetryableSnapshot>),
    Expired(FlowInstanceRecord),
    SameTerminal(VerificationResultResponse),
    ReplayConflict,
}

#[derive(Debug, Error)]
pub enum FlowVerificationSubmissionError {
    #[error(transparent)]
    Provider(#[from] FlowProviderError),
    #[error(transparent)]
    Record(#[from] FlowRecordError),
    #[error("FLOW.VERIFICATION_SUBMISSION_INVALID_STATE")]
    InvalidState,
    #[error(transparent)]
    Definition(#[from] crate::DefinedVerificationError),
    #[error("FLOW.VERIFICATION_SUBMISSION_INVALID_CONTEXT: {0}")]
    InvalidContext(&'static str),
    #[error("FLOW.VERIFICATION_RESTART_REQUIRED: start a new verification request")]
    RestartRequired,
    #[error("FLOW.VERIFICATION_POLICY_REVISION_MISMATCH: start a new verification request")]
    PolicyRevisionMismatch,
    #[error("FLOW.VERIFICATION_SUBMISSION_STATE_MISMATCH")]
    StateMismatch,
    #[error("FLOW.VERIFICATION_SUBMISSION_RESPONSE_MODE_MISMATCH")]
    ResponseModeMismatch,
    #[error("FLOW.VERIFICATION_SUBMISSION_INVALID_PRESENTATION_SUBMISSION")]
    InvalidPresentationSubmission,
    #[error("FLOW.VERIFICATION_SUBMISSION_CALLBACK_UNAVAILABLE")]
    CallbackUnavailable,
    #[error("FLOW.VERIFICATION_SUBMISSION_INVALID_ENCRYPTED_RESPONSE")]
    InvalidEncryptedResponse,
    #[error("FLOW.VERIFICATION_SUBMISSION_SERIALIZATION")]
    Serialization,
    #[error("FLOW.VERIFICATION_SUBMISSION_INVALID_CLOCK")]
    InvalidClock,
}

pub async fn decrypt_verification_response(
    providers: &FlowProviderRegistry,
    instance: &FlowInstanceRecord,
    compact_jwe: &str,
) -> Result<Value, FlowVerificationSubmissionError> {
    let provider = providers
        .flow_key_envelope
        .as_ref()
        .ok_or(FlowProviderError::Unavailable {
            provider: "flow_key_envelope",
        })?;
    let (_, version, _) = crate::request_object::stored_haip_key(instance)
        .ok_or(FlowVerificationSubmissionError::InvalidEncryptedResponse)?;
    provider
        .open_haip_response(
            &instance.organization_id,
            &instance.id,
            version,
            compact_jwe,
        )
        .await
}

/// Accept only a fresh error response for the exact emitted direct-post request.
/// `access_denied` is a wallet protocol outcome, not proof of a particular UI action.
pub fn prepare_verification_decline(
    mut instance: FlowInstanceRecord,
    state: Option<&str>,
    encrypted: bool,
    now: time::OffsetDateTime,
) -> Result<FlowInstanceRecord, FlowVerificationSubmissionError> {
    if !matches!(
        instance.status,
        FlowInstanceStatus::AwaitingWallet | FlowInstanceStatus::InProgress
    ) || instance.expires_at.is_none_or(|expiry| now >= expiry)
        || instance.completed_at.is_some()
        || instance.subject_id.is_some()
        || instance.result.as_ref().is_some_and(|result| {
            [
                "evaluation_result",
                "decision",
                "submission_digest",
                marty_oid4vp_contract::VERIFICATION_RECEIPT,
            ]
            .iter()
            .any(|field| result.get(*field).is_some())
        })
    {
        return Err(FlowVerificationSubmissionError::InvalidState);
    }
    let context = instance
        .context
        .as_object()
        .ok_or(FlowVerificationSubmissionError::InvalidContext("context"))?;
    let expected_state = required_context_string(context, "oid4vp_expected_state")?;
    // Both maintained direct-post emitters put instance.id in the actual state
    // parameter. The MIP projection does not carry state; do not treat a changed
    // context value as authority to accept a different wallet response.
    if !constant_time_equal(expected_state, &instance.id)
        || state.is_none_or(|value| value.is_empty() || !constant_time_equal(value, expected_state))
    {
        return Err(FlowVerificationSubmissionError::StateMismatch);
    }
    let message = &instance.context["mip_messages"]["presentation_request"];
    let payload = &message["payload"];
    if !matches!(
        payload["response_mode"].as_str(),
        Some("direct_post" | "direct_post.jwt")
    ) || (encrypted && payload["response_mode"].as_str() != Some("direct_post.jwt"))
    {
        return Err(FlowVerificationSubmissionError::ResponseModeMismatch);
    }
    if context.get("flow_type").and_then(Value::as_str) != Some("verification")
        || context.get("oid4vp_verifier_context") != Some(&Value::Bool(true))
        || message["correlation_id"].as_str() != Some(instance.id.as_str())
        || payload["mip_flow_instance_id"].as_str() != Some(instance.id.as_str())
        || payload["response_type"].as_str() != Some("vp_token")
        || payload["nonce"].as_str() != Some(required_context_string(context, "nonce")?)
        || payload["client_id"].as_str()
            != Some(required_context_string(context, "oid4vp_client_id")?)
        || payload["response_uri"].as_str()
            != Some(required_context_string(context, "oid4vp_response_uri")?)
    {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "presentation_request_binding",
        ));
    }
    load_frozen_flow_presentation_request(&instance)
        .map_err(|_| FlowVerificationSubmissionError::RestartRequired)?;
    let mut kernel = instance.kernel()?;
    kernel
        .transition_to(
            FlowInstanceStatus::Cancelled,
            Some("wallet_submission".into()),
            Some("wallet_access_denied".into()),
            u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))
                .map_err(|_| FlowVerificationSubmissionError::InvalidClock)?,
        )
        .map_err(|_| FlowVerificationSubmissionError::InvalidState)?;
    transition(
        &mut instance,
        FlowInstanceStatus::Cancelled,
        "wallet_access_denied",
        now,
    );
    instance.error = Some("access_denied".into());
    instance.kernel()?;
    Ok(instance)
}

pub async fn prepare_verification_submission(
    providers: &FlowProviderRegistry,
    mut instance: FlowInstanceRecord,
    input: VerificationSubmissionInput,
    options: &VerificationSubmissionOptions,
    now: time::OffsetDateTime,
) -> Result<PreparedVerificationSubmission, FlowVerificationSubmissionError> {
    crate::issuance_prerequisite::bound_intent(&instance)
        .map_err(|_| FlowVerificationSubmissionError::InvalidContext("issuance prerequisite"))?;
    let submission_digest = payload_digest(&json!({
        "vp_token": input.vp_token,
        "presentation_submission": input.presentation_submission,
        "state": input.state
    }))
    .map_err(|_| FlowVerificationSubmissionError::Serialization)?;
    if matches!(
        instance.status,
        FlowInstanceStatus::Completed | FlowInstanceStatus::Failed
    ) {
        let prior = instance
            .result
            .as_ref()
            .and_then(|value| value.get("submission_digest"))
            .and_then(Value::as_str);
        return if prior.is_some_and(|prior| constant_time_equal(prior, &submission_digest)) {
            Ok(PreparedVerificationSubmission::SameTerminal(
                instance.verification_projection()?,
            ))
        } else {
            Ok(PreparedVerificationSubmission::ReplayConflict)
        };
    }
    if instance
        .expires_at
        .is_some_and(|expires_at| now >= expires_at)
    {
        expire_submission(&mut instance, now, "submission_expired")?;
        return Ok(PreparedVerificationSubmission::Expired(instance));
    }
    if !matches!(
        instance.status,
        FlowInstanceStatus::AwaitingWallet | FlowInstanceStatus::InProgress
    ) {
        return Err(FlowVerificationSubmissionError::InvalidState);
    }
    let expected_instance = instance.clone();
    let expected_policy_digest =
        crate::defined_verification::validate_defined_submission(providers, &instance).await?;
    let context = instance
        .context
        .as_object()
        .ok_or(FlowVerificationSubmissionError::InvalidContext("context"))?;
    if let Some(expected_state) = context.get("oid4vp_expected_state").and_then(Value::as_str) {
        if input
            .state
            .as_deref()
            .is_none_or(|state| !constant_time_equal(state, expected_state))
        {
            return Err(FlowVerificationSubmissionError::StateMismatch);
        }
    }
    let nonce = required_context_string(context, "nonce")?.to_owned();
    let policy_id = required_context_string(context, "presentation_policy_id")?.to_owned();
    let frozen = load_frozen_flow_presentation_request(&instance).map_err(|error| match error {
        FlowPresentationRequestError::FrozenRequestMissing => {
            FlowVerificationSubmissionError::RestartRequired
        }
        _ => FlowVerificationSubmissionError::InvalidContext("frozen_presentation_request"),
    })?;
    let principal_id =
        required_context_string(context, "_marty_verification_principal_id")?.to_owned();
    let audience = input
        .audience_override
        .as_deref()
        .or_else(|| context.get("verification_audience").and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned();
    let presentation_submission = parse_presentation_submission(input.presentation_submission)?;
    let raw_vp_token = input.vp_token;
    let oid4vp_transport = evaluation_transport(
        context,
        &frozen,
        presentation_submission.as_ref(),
        &raw_vp_token,
    )?;
    if context.contains_key(crate::public_verification_session::PUBLIC_SESSION)
        && oid4vp_transport.query_kind != QueryKind::Dcql
    {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "public_presentation_request",
        ));
    }
    let mut evaluation_context = BTreeMap::new();
    if let Some(leaf) = crate::request_object::frozen_verifier_certificate(
        context,
        &oid4vp_transport.verifier_client_id,
    )
    .map_err(|_| FlowVerificationSubmissionError::InvalidContext("verifier_certificate"))?
    {
        evaluation_context.insert(
            crate::request_object::FROZEN_VERIFIER_CERTIFICATE.into(),
            json!(leaf),
        );
        let payload = &instance.context["mip_messages"]["presentation_request"]["payload"];
        if matches!(
            payload["response_mode"].as_str(),
            Some("direct_post.jwt" | "dc_api.jwt")
        ) {
            let (_, _, public_key) = crate::request_object::stored_haip_key(&instance).ok_or(
                FlowVerificationSubmissionError::InvalidContext("haip_public_key"),
            )?;
            evaluation_context.insert(
                "oid4vp_frozen_haip_binding".into(),
                frozen_haip_binding(
                    context,
                    payload,
                    &instance.id,
                    &oid4vp_transport.verifier_client_id,
                    leaf,
                    public_key,
                    input.state.as_deref(),
                    input.audience_override.as_deref(),
                )?,
            );
        }
    }
    let associated = if let Some(sets) = frozen.dcql_query.get("credential_sets") {
        if !evaluation_context.contains_key("oid4vp_frozen_haip_binding") {
            return Err(FlowVerificationSubmissionError::InvalidContext(
                "frozen_haip_binding",
            ));
        }
        // Only the private snapshot supplies requiredness. The shared contract
        // checks the complete canonical set shape, and Policy independently
        // repeats selection against the saved policy revision.
        associate_frozen_sets(&oid4vp_transport, sets)
    } else {
        oid4vp_transport.associate_response()
    }
    .map_err(|_| FlowVerificationSubmissionError::InvalidPresentationSubmission)?;
    // Keep the full response for the verifier. A scalar is used only when the
    // complete association proves there is exactly one actual response item.
    let vp_token = if associated.presentation_count == 1 {
        associated.tokens[0].token.clone()
    } else {
        raw_vp_token.clone()
    };
    if expected_policy_digest
        .as_deref()
        .is_some_and(|digest| digest != frozen.policy_revision.content_digest)
    {
        return Err(crate::DefinedVerificationError::ConfigurationChanged.into());
    }
    if context
        .get("oid4vp_verifier_context")
        .and_then(Value::as_bool)
        == Some(true)
    {
        evaluation_context.insert("oid4vp_verifier_context".into(), json!(true));
        evaluation_context.insert("replay_check_verified".into(), json!(true));
    }
    let mut policy_audience = audience.clone();
    if is_dc_api_frozen_aggregate(&instance.context)
        && !evaluation_context.contains_key("oid4vp_frozen_haip_binding")
    {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "frozen_haip_binding",
        ));
    }
    if is_dc_api_mdoc(&instance.context) {
        // The signed verifier identifies the Policy request. The browser
        // origin belongs in DeviceAuth and the persisted Flow audience.
        let transcript = dc_api_transcript(context, input.audience_override.as_deref(), &nonce)?;
        policy_audience.clone_from(&oid4vp_transport.verifier_client_id);
        evaluation_context.insert("oid4vp_client_id".into(), json!(policy_audience));
        evaluation_context.insert(
            "mdoc_session_transcript_b64url".into(),
            json!(URL_SAFE_NO_PAD.encode(transcript)),
        );
    } else if is_dc_api_sd_jwt(&instance.context) {
        // Policy authenticates the signed verifier; the full SD-JWT verifier
        // binds the holder's KB-JWT to the observed browser origin instead.
        bound_dc_api_origin(context, input.audience_override.as_deref())?;
        if !evaluation_context.contains_key("oid4vp_frozen_haip_binding") {
            return Err(FlowVerificationSubmissionError::InvalidContext(
                "frozen_haip_binding",
            ));
        }
        policy_audience.clone_from(&oid4vp_transport.verifier_client_id);
        evaluation_context.insert("oid4vp_client_id".into(), json!(policy_audience));
    } else if let (Some(client_id), Some(response_uri)) = (
        context.get("oid4vp_client_id").and_then(Value::as_str),
        context.get("oid4vp_response_uri").and_then(Value::as_str),
    ) {
        let response_jwk = context
            .get("oid4vp_response_encryption_jwk")
            .filter(|value| value.is_object())
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| FlowVerificationSubmissionError::Serialization)?;
        let transcript = marty_iso18013::openid4vp::build_mdoc_session_transcript(
            client_id,
            &nonce,
            response_uri,
            response_jwk.as_deref(),
        )
        .map_err(|_| FlowVerificationSubmissionError::InvalidContext("mdoc_handover"))?;
        let binding = marty_iso18013::openid4vp::mdoc_binding_digests(
            &transcript,
            client_id,
            &nonce,
            response_uri,
            response_jwk.as_deref(),
            &vp_token,
        )
        .map_err(|_| FlowVerificationSubmissionError::InvalidContext("mdoc_handover"))?;
        // Preserve the existing privacy-safe audit message inside tracing JSON.
        // Only hashes cross the log boundary; request and credential bytes stay private.
        tracing::info!(
            "OID4VP mdoc binding flow_instance_sha256={} transcript_sha256={} client_id_sha256={} nonce_sha256={} response_uri_sha256={} response_key_thumbprint_sha256={} presentation_sha256={}",
            sha256_hex(instance.id.as_bytes()),
            binding.transcript_sha256,
            binding.client_id_sha256,
            binding.nonce_sha256,
            binding.response_uri_sha256,
            binding.response_key_thumbprint_sha256,
            binding.presentation_sha256,
        );
        evaluation_context.insert(
            "mdoc_session_transcript_b64url".into(),
            json!(URL_SAFE_NO_PAD.encode(transcript)),
        );
        evaluation_context.insert("oid4vp_client_id".into(), json!(client_id));
        evaluation_context.insert("oid4vp_response_uri".into(), json!(response_uri));
    }
    if let Some(trust_profile_id) = context.get("trust_profile_id").cloned() {
        evaluation_context.insert("trust_profile_id".into(), trust_profile_id);
    }
    let policy = providers
        .presentation_policy
        .as_ref()
        .ok_or(FlowProviderError::Unavailable {
            provider: "presentation_policy",
        });
    let evaluation_request = PresentationEvaluationRequest {
        policy_id: policy_id.clone(),
        organization_id: instance.organization_id.clone(),
        expected_policy_revision: frozen.policy_revision.clone(),
        principal_id,
        presentation: vp_token.clone(),
        nonce: nonce.clone(),
        audience: policy_audience,
        oid4vp_transport: Some(oid4vp_transport),
        context: evaluation_context,
    };
    let evaluation = match policy {
        Ok(provider) => provider.evaluate(&evaluation_request).await,
        Err(error) => Err(error),
    };
    let evaluation = match evaluation {
        Ok(evaluation) if !evaluation.result.trim().is_empty() => evaluation,
        Ok(_) => {
            tracing::warn!(
                flow_instance_id = %instance.id,
                organization_id = %instance.organization_id,
                presentation_policy_id = %policy_id,
                "OID4VP policy evaluation returned no decision"
            );
            return Ok(retryable_result(
                &instance,
                "Policy service returned no verification decision",
                now,
            ));
        }
        Err(FlowProviderError::PolicyRevisionMismatch) => {
            return Err(FlowVerificationSubmissionError::PolicyRevisionMismatch);
        }
        Err(FlowProviderError::CredentialAuthorityChanged) => {
            return Err(FlowVerificationSubmissionError::RestartRequired);
        }
        Err(error) => {
            tracing::warn!(
                flow_instance_id = %instance.id,
                organization_id = %instance.organization_id,
                presentation_policy_id = %policy_id,
                provider_error = %error,
                "OID4VP policy evaluation failed"
            );
            return Ok(retryable_result(
                &instance,
                &format!("Policy service unavailable: {error}"),
                now,
            ));
        }
    };
    // A successful credential check under another policy revision cannot
    // authorize this session. Check before any result, nonce or callback is
    // prepared for the repository's finalization transaction.
    if evaluation.policy_revision.validate().is_err()
        || evaluation.policy_revision != frozen.policy_revision
    {
        return Err(FlowVerificationSubmissionError::PolicyRevisionMismatch);
    }
    if evaluation.result == "passed"
        && evaluation.decision == "allow"
        && (marty_oid4vp_contract::validate_certificate_policy_bindings(
            &evaluation.certificate_policy_bindings,
        )
        .is_err()
            || evaluation
                .certificate_policy_bindings
                .iter()
                .any(|binding| !frozen.certificate_policy_bindings.contains(binding))
            || (evaluation.certificate_policy_bindings.is_empty()
                && evaluation.credential_results.iter().any(|credential| {
                    credential["authenticated_disclosures"]["format"] == "mso_mdoc"
                })))
    {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "certificate_policy_revision_mismatch",
        ));
    }
    if frozen.credential_authority.is_some() && evaluation.evaluation_timestamp.is_none() {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "policy_evaluation_timestamp",
        ));
    }
    evaluation.validate_validity_for(&evaluation_request)?;
    let covers_selection = frozen.dcql_query.get("credential_sets").is_none()
        || covers_frozen_selection(&associated, &evaluation.credential_results);
    let authenticated = covers_selection
        && !evaluation.credential_results.is_empty()
        && evaluation
            .credential_results
            .iter()
            .all(|result| result.get("signature_valid").and_then(Value::as_bool) == Some(true));
    if !authenticated {
        let diagnostic = authentication_failure_diagnostic(&evaluation);
        tracing::warn!(
            flow_instance_id = %instance.id,
            organization_id = %instance.organization_id,
            presentation_policy_id = %policy_id,
            diagnostic = %diagnostic,
            "OID4VP presentation authentication rejected"
        );
        return prepare_retryable_authentication_rejection(
            instance,
            &evaluation,
            &policy_id,
            &nonce,
            &vp_token,
            &submission_digest,
            now,
        );
    }
    let final_allowed = evaluation.result == "passed" && evaluation.decision == "allow";
    let managed_evidence = crate::canonical_evidence::PreparedManagedEvidence::acquire(
        &expected_instance,
        &evaluation_request,
        &evaluation,
        input.state.as_deref(),
        &submission_digest,
    )
    .map_err(|_| FlowVerificationSubmissionError::InvalidContext("managed_evidence"))?;
    let verified_claims = if final_allowed {
        public_context(&json!(evaluation.verified_claims))
    } else {
        json!({})
    };
    let mut credential_results = public_context(&json!(evaluation.credential_results))
        .as_array()
        .cloned()
        .ok_or(FlowVerificationSubmissionError::Serialization)?;
    if managed_evidence.is_some() {
        // The canonical owner envelope retains this stable subject/key binding.
        // Remove its legacy adjacent projection before sealing public results
        // and callbacks; changing the stored receipt basis later is forbidden.
        for credential in &mut credential_results {
            if let Some(credential) = credential.as_object_mut() {
                credential.remove("authenticated_sd_jwt_query");
                credential.remove("managed_sd_jwt_authority");
            }
        }
    }
    let error_codes = merged_error_codes(&evaluation.error_codes, &credential_results);
    let warnings = merged_warnings(&evaluation.warnings, &credential_results);
    let context = instance
        .context
        .as_object_mut()
        .ok_or(FlowVerificationSubmissionError::InvalidContext("context"))?;
    for key in ["vp_token", "vp_token_raw", "presentation_submission"] {
        context.remove(key);
    }
    context.insert(
        "vp_token_sha256".into(),
        json!(sha256_hex(vp_token.as_bytes())),
    );
    if raw_vp_token != vp_token {
        context.insert(
            "vp_transport_sha256".into(),
            json!(sha256_hex(raw_vp_token.as_bytes())),
        );
    }
    if let Some(submission) = &presentation_submission {
        context.insert(
            "presentation_submission_sha256".into(),
            json!(payload_digest(submission)
                .map_err(|_| FlowVerificationSubmissionError::Serialization)?),
        );
    }
    if let Some(state) = &input.state {
        context.insert("state".into(), json!(state));
    }
    if !audience.is_empty() {
        context.insert("verification_audience".into(), json!(audience));
    }
    // Seal the same completion timestamp that PostgreSQL returns during owner
    // receipt recovery. PostgreSQL stores timestamps to microseconds.
    let now = now
        .replace_nanosecond(now.nanosecond() / 1_000 * 1_000)
        .map_err(|_| FlowVerificationSubmissionError::InvalidClock)?;
    if instance.status == FlowInstanceStatus::AwaitingWallet {
        transition(
            &mut instance,
            FlowInstanceStatus::InProgress,
            "wallet_submission_received",
            now,
        );
    }
    transition(
        &mut instance,
        if final_allowed {
            FlowInstanceStatus::Completed
        } else {
            FlowInstanceStatus::Failed
        },
        if final_allowed {
            "verification_completed"
        } else {
            "verification_failed"
        },
        now,
    );
    instance.result = Some(json!({
        "policy_revision": evaluation.policy_revision,
        "evaluation_result": evaluation.result,
        "decision": evaluation.decision,
        "decision_reason": evaluation.decision_reason,
        "verified_claims": verified_claims,
        "credential_results": credential_results,
        "error_codes": error_codes,
        "warnings": warnings,
        "submission_digest": submission_digest
    }));
    if !evaluation.certificate_policy_bindings.is_empty() {
        if let Some(result) = instance.result.as_mut() {
            result["certificate_policy_bindings"] = json!(evaluation.certificate_policy_bindings);
        }
    }
    crate::record_defined_verification_progress(&mut instance, true, now)?;
    if let Some(timestamp) = evaluation.evaluation_timestamp.as_deref() {
        let timestamp = crate::verification_receipt::canonical_policy_timestamp(timestamp)
            .map_err(|_| FlowVerificationSubmissionError::InvalidClock)?;
        instance.result.as_mut().expect("result was assigned")["evaluation_timestamp"] =
            json!(timestamp);
    } else if frozen.credential_authority.is_some() {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "policy_evaluation_timestamp",
        ));
    }
    if let Some(validity) = evaluation.evaluation_validity.as_ref() {
        instance.result.as_mut().expect("result was assigned")
            [marty_oid4vp_contract::POLICY_EVALUATION_VALIDITY] = serde_json::to_value(validity)
            .map_err(|_| FlowVerificationSubmissionError::Serialization)?;
    }
    if let Some(evidence) = &managed_evidence {
        instance.result.as_mut().expect("result was assigned")
            [marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_DIGEST_V2] =
            json!(evidence.candidate_digest());
    }
    record_verification_result_message(&mut instance, &policy_id, options, now)?;
    instance.kernel()?;
    let callback = build_callback(&instance, &policy_id, options, now)?;
    let replay_expires_at = instance
        .expires_at
        .filter(|expires_at| *expires_at > now)
        .unwrap_or(
            now.checked_add(Duration::seconds(
                i64::try_from(options.nonce_ttl_seconds)
                    .map_err(|_| FlowVerificationSubmissionError::InvalidClock)?,
            ))
            .ok_or(FlowVerificationSubmissionError::InvalidClock)?,
        );
    let replay_expires_at_ms = u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(
        replay_expires_at,
    ))
    .map_err(|_| FlowVerificationSubmissionError::InvalidClock)?;
    let mut finalization = PreparedVerificationFinalization {
        instance,
        expected_instance,
        nonce_digest: sha256_hex(nonce.as_bytes()),
        replay_expires_at_ms,
        callback,
        submission_digest,
        receipt_input: None,
        managed_evidence,
    };
    if evaluation.evaluation_timestamp.is_some() {
        finalization.receipt_input = Some(
            crate::verification_receipt::PreparedVerificationReceipt::prepare(&finalization)
                .map_err(|_| {
                    FlowVerificationSubmissionError::InvalidContext("verification_receipt")
                })?,
        );
    }
    Ok(PreparedVerificationSubmission::Final(Box::new(
        finalization,
    )))
}

fn authentication_failure_diagnostic(evaluation: &PresentationEvaluationResult) -> Value {
    let credential_results = evaluation
        .credential_results
        .iter()
        .map(|result| {
            let warning_count = result
                .get("warnings")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            json!({
                "signature_valid": result.get("signature_valid").and_then(Value::as_bool),
                "error_codes": result
                    .get("error_codes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|value| sanitized_diagnostic_text(value, 160))
                    .collect::<Vec<_>>(),
                "warning_count": warning_count,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "result": sanitized_diagnostic_text(&evaluation.result, 80),
        "decision": sanitized_diagnostic_text(&evaluation.decision, 80),
        "decision_reason": evaluation
            .decision_reason
            .as_deref()
            .map(|value| sanitized_diagnostic_text(value, 512)),
        "error_codes": evaluation
            .error_codes
            .iter()
            .map(|value| sanitized_diagnostic_text(value, 160))
            .collect::<Vec<_>>(),
        "warning_count": evaluation.warnings.len(),
        "credential_count": evaluation.credential_results.len(),
        "credential_results": credential_results,
    })
}

pub(crate) fn sanitized_diagnostic_text(value: &str, maximum_characters: usize) -> String {
    value
        .chars()
        .take(maximum_characters)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn parse_presentation_submission(
    value: Option<Value>,
) -> Result<Option<Value>, FlowVerificationSubmissionError> {
    let Some(value) = value else { return Ok(None) };
    let parsed = match value {
        Value::String(raw) => serde_json::from_str(&raw)
            .map_err(|_| FlowVerificationSubmissionError::InvalidPresentationSubmission)?,
        value => value,
    };
    let object = parsed
        .as_object()
        .ok_or(FlowVerificationSubmissionError::InvalidPresentationSubmission)?;
    if ["id", "definition_id"].iter().any(|field| {
        object
            .get(*field)
            .and_then(Value::as_str)
            .is_none_or(|value| value.trim().is_empty())
    }) || object
        .get("descriptor_map")
        .and_then(Value::as_array)
        .is_none()
    {
        return Err(FlowVerificationSubmissionError::InvalidPresentationSubmission);
    }
    Ok(Some(parsed))
}

// The aggregate worker admits only mandatory mdoc and SD-JWT DCQL queries.
// This routing predicate tightens transport requirements; it is not proof
// that the query is authorized or that any credential is valid.
fn is_dc_api_frozen_aggregate(context: &Value) -> bool {
    let payload = &context["mip_messages"]["presentation_request"]["payload"];
    let query = &payload["dcql_query"];
    payload["response_mode"] == "dc_api.jwt"
        && payload["client_id"]
            .as_str()
            .is_some_and(|client_id| client_id.starts_with("x509_hash:"))
        && query.as_object().is_some_and(|object| object.len() == 1)
        && query["credentials"].as_array().is_some_and(|credentials| {
            credentials.len() > 1
                && credentials.len() <= marty_oid4vp_contract::MAX_QUERY_REQUIREMENTS
                && credentials
                    .iter()
                    .all(|item| matches!(item["format"].as_str(), Some("mso_mdoc" | "dc+sd-jwt")))
        })
}

pub(crate) fn is_dc_api_mdoc(context: &Value) -> bool {
    let payload = &context["mip_messages"]["presentation_request"]["payload"];
    let Some(credentials) = payload["dcql_query"]["credentials"].as_array() else {
        return false;
    };
    payload["response_mode"] == "dc_api.jwt"
        && (matches!(
            credentials.as_slice(),
            [item] if item["format"] == "mso_mdoc"
                && item["meta"]["doctype_value"] == "org.iso.18013.5.1.mDL"
        ) || (is_dc_api_frozen_aggregate(context)
            && credentials.iter().any(|item| item["format"] == "mso_mdoc")))
}

pub(crate) fn is_dc_api_sd_jwt(context: &Value) -> bool {
    let payload = &context["mip_messages"]["presentation_request"]["payload"];
    let Some(credentials) = payload["dcql_query"]["credentials"].as_array() else {
        return false;
    };
    payload["response_mode"] == "dc_api.jwt"
        && payload["client_id"]
            .as_str()
            .is_some_and(|client_id| client_id.starts_with("x509_hash:"))
        && (matches!(
            credentials.as_slice(),
            [item] if item["format"] == "dc+sd-jwt"
        ) || (is_dc_api_frozen_aggregate(context)
            && credentials.iter().any(|item| item["format"] == "dc+sd-jwt")))
}

fn bound_dc_api_origin<'a>(
    context: &'a Map<String, Value>,
    audience: Option<&str>,
) -> Result<&'a str, FlowVerificationSubmissionError> {
    let invalid = || FlowVerificationSubmissionError::InvalidContext("dc_api_handover");
    let origin = required_context_string(context, "dc_api_last_origin")?;
    let url = url::Url::parse(origin).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != origin
        || audience.and_then(|s| s.strip_prefix("origin:")) != Some(origin)
        || !context
            .get("dc_api_expected_origins")
            .and_then(Value::as_array)
            .is_some_and(|allowed| allowed.iter().any(|value| value == origin))
        || required_context_string(context, "dc_api_protocol")? != "openid4vp-v1-signed"
        || required_context_string(context, "dc_api_response_mode")? != "dc_api.jwt"
        || required_context_string(context, "dc_api_last_response_mode")? != "dc_api.jwt"
        || context
            .get("oid4vp_response_uri")
            .is_some_and(|v| !v.is_null())
    {
        return Err(invalid());
    }
    Ok(origin)
}

fn dc_api_transcript(
    context: &Map<String, Value>,
    audience: Option<&str>,
    nonce: &str,
) -> Result<Vec<u8>, FlowVerificationSubmissionError> {
    let invalid = || FlowVerificationSubmissionError::InvalidContext("dc_api_handover");
    let origin = bound_dc_api_origin(context, audience)?;
    let key = context
        .get("oid4vp_response_encryption_jwk")
        .ok_or_else(invalid)?;
    if Some(key) != context.get("haip_response_encryption_public_jwk") || key.get("d").is_some() {
        return Err(invalid());
    }
    let thumbprint =
        marty_iso18013::openid4vp::response_encryption_jwk_thumbprint(&key.to_string())
            .map_err(|_| invalid())?;
    // Policy consumes the inner SessionTranscript, not the tag 24 envelope.
    let info = (origin, nonce, ciborium::Value::Bytes(thumbprint.to_vec()));
    let mut bytes = Vec::new();
    ciborium::into_writer(&info, &mut bytes).map_err(|_| invalid())?;
    let digest = ciborium::Value::Bytes(Sha256::digest(&bytes).to_vec());
    let null = ciborium::Value::Null;
    let transcript = (&null, &null, ("OpenID4VPDCAPIHandover", digest));
    bytes.clear();
    ciborium::into_writer(&transcript, &mut bytes).map_err(|_| invalid())?;
    Ok(bytes)
}

/// Public-only input for the signer-independent production verifier. The
/// caller has already established the exact certificate binding and resolved
/// the Flow-scoped response key. Neither the wallet nor Policy chooses these
/// fields, and the original query and nonce travel in Oid4vpEvaluationTransportV1.
#[allow(clippy::too_many_arguments)]
fn frozen_haip_binding(
    context: &Map<String, Value>,
    payload: &Value,
    instance_id: &str,
    client_id: &str,
    certificate: &str,
    public_key: &Value,
    response_state: Option<&str>,
    audience: Option<&str>,
) -> Result<Value, FlowVerificationSubmissionError> {
    let invalid = || FlowVerificationSubmissionError::InvalidContext("frozen_haip_binding");
    if context.get("oid4vp_response_encryption_jwk") != Some(public_key)
        || context.get("haip_response_encryption_public_jwk") != Some(public_key)
        || payload["client_id"].as_str() != Some(client_id)
        || payload["mip_flow_instance_id"].as_str() != Some(instance_id)
    {
        return Err(invalid());
    }
    let mut binding = json!({
        "client_certificate_b64": certificate,
        "client_id": client_id,
        "response_encryption_public_jwk": public_key,
    });
    match payload["response_mode"].as_str() {
        Some("direct_post.jwt") => {
            let response_uri = required_context_string(context, "oid4vp_response_uri")?;
            if url::Url::parse(response_uri)
                .map_err(|_| invalid())?
                .scheme()
                != "https"
                || payload["response_uri"].as_str() != Some(response_uri)
                || context.get("haip_response_mode").and_then(Value::as_str)
                    != Some("direct_post.jwt")
            {
                return Err(invalid());
            }
            let expected_state = required_context_string(context, "oid4vp_expected_state")?;
            if !constant_time_equal(expected_state, instance_id)
                || response_state.is_none_or(|state| !constant_time_equal(state, expected_state))
            {
                return Err(FlowVerificationSubmissionError::StateMismatch);
            }
            binding["response_mode"] = json!("direct_post.jwt");
            binding["response_uri"] = json!(response_uri);
            binding["state"] = json!(expected_state);
            binding["response_state"] = json!(response_state);
        }
        Some("dc_api.jwt") => {
            let origin = bound_dc_api_origin(context, audience)?;
            if response_state.is_some()
                || !payload["response_uri"].is_null()
                || context
                    .get("oid4vp_expected_state")
                    .is_some_and(|state| !state.is_null())
            {
                return Err(invalid());
            }
            let origins = context
                .get("dc_api_expected_origins")
                .and_then(Value::as_array)
                .filter(|origins| origins.iter().all(Value::is_string))
                .ok_or_else(invalid)?;
            binding["response_mode"] = json!("dc_api.jwt");
            binding["origin"] = json!(origin);
            binding["expected_origins"] = json!(origins);
        }
        _ => return Err(invalid()),
    }
    Ok(binding)
}

fn covers_frozen_selection(
    associated: &marty_oid4vp_contract::AssociatedOid4vpResponse,
    results: &[Value],
) -> bool {
    let mut remaining = associated
        .tokens
        .iter()
        .map(|item| item.query_id.as_str())
        .collect::<BTreeSet<_>>();
    results.len() == associated.presentation_count
        && results.iter().all(|slot| {
            slot["requirement_id"]
                .as_str()
                .is_some_and(|id| remaining.remove(id))
        })
        && remaining.is_empty()
}

fn associate_frozen_sets(
    transport: &Oid4vpEvaluationTransportV1,
    sets: &Value,
) -> Result<
    marty_oid4vp_contract::AssociatedOid4vpResponse,
    marty_oid4vp_contract::Oid4vpContractError,
> {
    use marty_oid4vp_contract::Oid4vpContractError::InvalidQueryDocument;

    let sets = sets.as_array().ok_or(InvalidQueryDocument)?;
    let mut direct = Vec::new();
    let mut groups = Vec::new();
    for (index, set) in sets.iter().enumerate() {
        let required = set["required"].as_bool().ok_or(InvalidQueryDocument)?;
        let options = set["options"].as_array().ok_or(InvalidQueryDocument)?;
        let first = options
            .first()
            .and_then(Value::as_array)
            .ok_or(InvalidQueryDocument)?;
        // The leading mandatory conjunction can also be an all-of group.
        // Both have identical coverage. Policy checks the saved grouping.
        if options.len() == 1 && (!required || (index == 0 && sets.len() > 1)) {
            for id in first {
                direct.push((id.as_str().ok_or(InvalidQueryDocument)?, required));
            }
        } else {
            let mut ids = BTreeSet::new();
            for option in options {
                for id in option.as_array().ok_or(InvalidQueryDocument)? {
                    ids.insert(id.as_str().ok_or(InvalidQueryDocument)?);
                }
            }
            groups.push(marty_oid4vp_contract::DcqlThresholdGroup {
                minimum: first.len(),
                ids: ids.into_iter().collect(),
            });
        }
    }
    // Rebuilding and comparing the entire canonical sets array rejects
    // missing combinations, malformed options, and changed required flags.
    if groups.is_empty() {
        transport.associate_independent_dcql_response(&direct)
    } else {
        transport.associate_threshold_dcql_response(&direct, &groups)
    }
}

fn evaluation_transport(
    context: &Map<String, Value>,
    frozen: &FrozenFlowPresentationRequest,
    submission: Option<&Value>,
    vp_token_raw: &str,
) -> Result<Oid4vpEvaluationTransportV1, FlowVerificationSubmissionError> {
    if context.get("oid4vp_verifier_context") != Some(&Value::Bool(true)) {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "presentation_request",
        ));
    }
    // The emitted request must contain one of the exact Core artifacts frozen
    // with this policy. Public message projections are not authority alone.
    let message = context
        .get("mip_messages")
        .and_then(Value::as_object)
        .and_then(|messages| messages.get("presentation_request"))
        .ok_or(FlowVerificationSubmissionError::InvalidContext(
            "presentation_request",
        ))?;
    let payload = message.get("payload").and_then(Value::as_object).ok_or(
        FlowVerificationSubmissionError::InvalidContext("presentation_request"),
    )?;
    for (field, expected) in [
        ("nonce", context.get("nonce")),
        ("client_id", context.get("oid4vp_client_id")),
    ] {
        if expected.and_then(Value::as_str).is_none_or(str::is_empty)
            || payload.get(field).and_then(Value::as_str) != expected.and_then(Value::as_str)
        {
            return Err(FlowVerificationSubmissionError::InvalidContext(
                "presentation_request_binding",
            ));
        }
    }
    let dcql = payload.get("dcql_query").filter(|value| !value.is_null());
    let definition = payload
        .get("presentation_definition")
        .filter(|value| !value.is_null());
    let (query_kind, query_document) = match (dcql, definition) {
        (Some(document), None) => (QueryKind::Dcql, document),
        (None, Some(document)) => (QueryKind::PresentationExchange, document),
        _ => {
            return Err(FlowVerificationSubmissionError::InvalidContext(
                "presentation_request_query",
            ))
        }
    };
    if !frozen.matches_query(query_kind, query_document) {
        return Err(FlowVerificationSubmissionError::InvalidContext(
            "presentation_request_query",
        ));
    }
    let transport = Oid4vpEvaluationTransportV1 {
        certificate_policy_bindings: frozen.certificate_policy_bindings.clone(),
        credential_authority: frozen.credential_authority.clone(),
        query_kind,
        query_document: query_document.clone(),
        query_digest: digest_query_document(query_document).map_err(|_| {
            FlowVerificationSubmissionError::InvalidContext("presentation_request_query")
        })?,
        presentation_submission: submission.cloned(),
        vp_token_raw: vp_token_raw.into(),
        verifier_client_id: payload
            .get("client_id")
            .and_then(Value::as_str)
            .ok_or(FlowVerificationSubmissionError::InvalidContext(
                "presentation_request_binding",
            ))?
            .into(),
        request_nonce: payload
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or(FlowVerificationSubmissionError::InvalidContext(
                "presentation_request_binding",
            ))?
            .into(),
    };
    transport
        .validate_transport()
        .map_err(|error| match error {
            marty_oid4vp_contract::Oid4vpContractError::SizeLimit(
                "presentation_submission" | "vp_token_raw",
            ) => FlowVerificationSubmissionError::InvalidPresentationSubmission,
            _ => FlowVerificationSubmissionError::InvalidContext("presentation_request_query"),
        })?;
    Ok(transport)
}

fn prepare_retryable_authentication_rejection(
    mut instance: FlowInstanceRecord,
    evaluation: &PresentationEvaluationResult,
    policy_id: &str,
    nonce: &str,
    vp_token: &str,
    submission_digest: &str,
    now: time::OffsetDateTime,
) -> Result<PreparedVerificationSubmission, FlowVerificationSubmissionError> {
    use marty_oid4vp_contract::{RejectedPresentationAttemptV1, LAST_PRESENTATION_ATTEMPT};
    let reason = evaluation
        .decision_reason
        .as_deref()
        .unwrap_or("Presentation authentication failed");
    let mut response = retryable_response(&instance, reason, now);
    let diagnostic = evaluation
        .authentication_diagnostic
        .as_ref()
        .filter(|d| d.validate_request(policy_id, nonce, vp_token).is_ok());
    let prior = instance
        .result
        .as_ref()
        .and_then(|r| r.get(LAST_PRESENTATION_ATTEMPT))
        .cloned();
    let mut attempt = diagnostic
        .map(|diagnostic| {
            RejectedPresentationAttemptV1::new(
                &instance.id,
                submission_digest,
                &marty_service_contracts::utc_timestamp::format_with_offset(now),
                diagnostic.clone(),
            )
        })
        .transpose()
        .map_err(|_| FlowVerificationSubmissionError::Serialization)?;
    // Preserve the original observation/time and avoid duplicate history, but
    // still CAS the current active snapshot so a concurrent terminal winner
    // cannot be overwritten by this retry.
    let mut repeated = false;
    if let (Some(prior), Some(current_attempt)) = (&prior, &attempt) {
        if let Ok(previous) = serde_json::from_value::<RejectedPresentationAttemptV1>(prior.clone())
        {
            if previous.matches_session(&instance.id, policy_id, nonce)
                && previous.submission_digest == submission_digest
                && previous.vp_token_sha256 == current_attempt.vp_token_sha256
                && previous.authentication == current_attempt.authentication
            {
                attempt = Some(previous);
                repeated = true;
            }
        }
    }
    // Generic unauthenticated input cannot inherit a prior certificate diagnostic.
    if attempt.is_none() && prior.is_none() {
        return Ok(PreparedVerificationSubmission::Retryable(response));
    }
    let expected_status = instance.status;
    let expected_updated_at = instance.updated_at;
    let result = instance
        .result
        .get_or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(FlowVerificationSubmissionError::Serialization)?;
    if let Some(attempt) = &attempt {
        result.insert(
            LAST_PRESENTATION_ATTEMPT.into(),
            serde_json::to_value(attempt)
                .map_err(|_| FlowVerificationSubmissionError::Serialization)?,
        );
        if !repeated {
            instance.state_history.push(json!({
                "prior_state": instance.status, "new_state": instance.status,
                "timestamp": marty_service_contracts::utc_timestamp::format(now).expect("service timestamp must be representable in UTC"), "actor": "wallet_submission", "event": "verification_submission_rejected",
                // Public history retains the rejection event, not the prior
                // request binding or certificate diagnostic after recovery.
                "retryable": true,
            }));
        }
    } else {
        result.remove(LAST_PRESENTATION_ATTEMPT);
    }
    instance.updated_at = now.max(expected_updated_at + Duration::microseconds(1));
    instance.kernel()?;
    response.last_presentation_attempt = attempt;
    Ok(PreparedVerificationSubmission::RetryableSnapshot(Box::new(
        PreparedRetryableSnapshot {
            instance,
            expected_status,
            expected_updated_at,
            response,
        },
    )))
}

fn retryable_result(
    instance: &FlowInstanceRecord,
    reason: &str,
    now: time::OffsetDateTime,
) -> PreparedVerificationSubmission {
    PreparedVerificationSubmission::Retryable(retryable_response(instance, reason, now))
}

fn retryable_response(
    instance: &FlowInstanceRecord,
    reason: &str,
    now: time::OffsetDateTime,
) -> VerificationResultResponse {
    VerificationResultResponse {
        instance_id: instance.id.clone(),
        status: public_status(instance.status).into(),
        result: Some("failed".into()),
        decision: Some("deny".into()),
        decision_reason: Some(reason.into()),
        verified_claims: json!({}),
        credential_results: Vec::new(),
        verification_receipt: None,
        canonical_evidence_digest: None,
        last_presentation_attempt: None,
        error_codes: Vec::new(),
        warnings: Vec::new(),
        evaluation_timestamp: Some(marty_service_contracts::utc_timestamp::format_with_offset(
            now,
        )),
    }
}

pub(crate) fn transition(
    instance: &mut FlowInstanceRecord,
    status: FlowInstanceStatus,
    event: &str,
    now: time::OffsetDateTime,
) {
    let prior = instance.status;
    instance.status = status;
    instance.updated_at = now;
    if status.is_terminal() {
        instance.completed_at = Some(now);
    }
    instance.state_history.push(json!({
        "prior_state": prior,
        "new_state": status,
        "timestamp": marty_service_contracts::utc_timestamp::format_with_offset(now),
        "actor": "wallet_submission",
        "event": event
    }));
}

pub(crate) fn expire_submission(
    instance: &mut FlowInstanceRecord,
    now: time::OffsetDateTime,
    event: &str,
) -> Result<(), FlowVerificationSubmissionError> {
    transition(instance, FlowInstanceStatus::Expired, event, now);
    instance.error = Some(event.into());
    instance.kernel()?;
    Ok(())
}

fn record_verification_result_message(
    instance: &mut FlowInstanceRecord,
    policy_id: &str,
    options: &VerificationSubmissionOptions,
    now: time::OffsetDateTime,
) -> Result<(), FlowVerificationSubmissionError> {
    let result = instance
        .result
        .as_ref()
        .and_then(Value::as_object)
        .ok_or(FlowVerificationSubmissionError::Serialization)?;
    let claims = result
        .get("verified_claims")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let credentials = result
        .get("credential_results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let revocation_checked = !credentials.is_empty()
        && credentials
            .iter()
            .all(|item| item.get("revocation_checked").and_then(Value::as_bool) == Some(true));
    let not_revoked = revocation_checked.then(|| {
        credentials
            .iter()
            .all(|item| item.get("not_revoked").and_then(Value::as_bool) == Some(true))
    });
    let trust_valid = !credentials.is_empty()
        && credentials
            .iter()
            .all(|item| item.get("trust_check_passed").and_then(Value::as_bool) == Some(true));
    let nonce = instance
        .context
        .get("nonce")
        .cloned()
        .unwrap_or(Value::Null);
    let evaluated_at = result
        .get("evaluation_timestamp")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| marty_service_contracts::utc_timestamp::format_with_offset(now));
    let message = json!({
        "mip_version": "0.3.1",
        "message_type": "VerificationResult",
        "message_id": uuid::Uuid::new_v4().to_string(),
        "correlation_id": instance.id,
        "timestamp": marty_service_contracts::utc_timestamp::format_with_offset(now),
        "sender_id": options.verifier_sender_id,
        "nonce": nonce,
        "payload": {
            "flow_instance_id": instance.id,
            "policy_id": policy_id,
            "overall_result": result.get("evaluation_result").and_then(Value::as_str).unwrap_or("failed").to_ascii_uppercase(),
            "claim_results": claims.into_iter().map(|(name, value)| json!({
                "claim_name": name,
                "required": false,
                "present": !value.is_null(),
                "satisfies_predicate": !value.is_null(),
                "result": if value.is_null() { "SKIPPED" } else { "PASS" }
            })).collect::<Vec<_>>(),
            "trust_chain_valid": trust_valid,
            "revocation_checked": revocation_checked,
            "revocation_status": match not_revoked { Some(true) => "VALID", Some(false) => "REVOKED", None => "UNKNOWN" },
            "evaluated_at": evaluated_at,
            "verifier_nonce": instance.context.get("nonce").and_then(Value::as_str).unwrap_or_default()
        },
        "signature": null
    });
    instance
        .context
        .as_object_mut()
        .ok_or(FlowVerificationSubmissionError::InvalidContext("context"))?
        .entry("mip_messages")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(FlowVerificationSubmissionError::InvalidContext(
            "mip_messages",
        ))?
        .insert("verification_result".into(), message);
    Ok(())
}

fn build_callback(
    instance: &FlowInstanceRecord,
    policy_id: &str,
    options: &VerificationSubmissionOptions,
    now: time::OffsetDateTime,
) -> Result<Option<Message>, FlowVerificationSubmissionError> {
    let Some(destination) = instance
        .context
        .get("callback_url")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    if options
        .callback_secret
        .as_deref()
        .is_none_or(|secret| secret.len() < MINIMUM_EVENT_SECRET_BYTES)
    {
        return Err(FlowVerificationSubmissionError::CallbackUnavailable);
    }
    let result = instance
        .result
        .as_ref()
        .and_then(Value::as_object)
        .ok_or(FlowVerificationSubmissionError::Serialization)?;
    let payload = marty_oid4vp_contract::build_verification_callback_payload(
        &instance.id,
        policy_id,
        instance
            .completed_at
            .map(marty_service_contracts::utc_timestamp::format_with_offset),
        result,
        payload_digest,
    )
    .map_err(|_| FlowVerificationSubmissionError::Serialization)?;
    let created_at_ms = u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))
        .map_err(|_| FlowVerificationSubmissionError::InvalidClock)?;
    CallbackEvent::new_with_retention(
        instance.id.clone(),
        instance.organization_id.clone(),
        destination,
        payload,
        created_at_ms,
        &options.callback_destinations,
        options.callback_retention_seconds,
    )
    .map(|event| event.into_outbox_message_with_max_attempts(options.callback_max_attempts))
    .map(Some)
    .map_err(|_| FlowVerificationSubmissionError::CallbackUnavailable)
}

fn required_context_string<'a>(
    context: &'a Map<String, Value>,
    field: &'static str,
) -> Result<&'a str, FlowVerificationSubmissionError> {
    context
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(FlowVerificationSubmissionError::InvalidContext(field))
}

fn merged_error_codes(top_level: &[String], credentials: &[Value]) -> Vec<String> {
    top_level
        .iter()
        .map(String::as_str)
        .chain(credentials.iter().flat_map(|credential| {
            credential
                .get("error_codes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
        }))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn merged_warnings(top_level: &[String], credentials: &[Value]) -> Vec<String> {
    top_level
        .iter()
        .map(String::as_str)
        .chain(credentials.iter().flat_map(|credential| {
            credential
                .get("warnings")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
        }))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) fn sha256_hex(value: &[u8]) -> String {
    let digest = Sha256::digest(value);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn constant_time_equal(left: &str, right: &str) -> bool {
    left.len() == right.len() && bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dc_api_mdl_requires_bound_origin_mode_and_key() {
        let origin = "https://verifier.example";
        let audience = Some("origin:https://verifier.example");
        let key = json!({"kty":"EC","crv":"P-256","x":"x","y":"y"});
        let mut state = json!({
            "dc_api_last_origin":origin, "dc_api_expected_origins":[origin],
            "dc_api_protocol":"openid4vp-v1-signed", "dc_api_response_mode":"dc_api.jwt",
            "dc_api_last_response_mode":"dc_api.jwt",
            "oid4vp_response_encryption_jwk":key, "haip_response_encryption_public_jwk":key
        });
        let context = state.as_object_mut().unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        let other_nonce = uuid::Uuid::new_v4().to_string();
        let expected = dc_api_transcript(context, audience, &nonce).unwrap();
        assert_ne!(
            expected,
            dc_api_transcript(context, audience, &other_nonce).unwrap()
        );
        assert!(dc_api_transcript(context, None, &nonce).is_err());
        assert!(dc_api_transcript(context, Some("origin:https://other.example"), &nonce).is_err());
        for (name, value) in [
            ("dc_api_expected_origins", json!(["https://other.example"])),
            ("dc_api_last_response_mode", Value::Null),
            ("dc_api_response_mode", json!("direct_post.jwt")),
            (
                "oid4vp_response_uri",
                json!("https://verifier.example/post"),
            ),
            ("haip_response_encryption_public_jwk", json!({"x":"other"})),
        ] {
            let mut changed = context.clone();
            changed.insert(name.into(), value);
            assert!(dc_api_transcript(&changed, audience, &nonce).is_err());
        }
    }

    #[test]
    fn signed_dc_api_aggregate_requires_frozen_x509_and_supported_formats() {
        let mut context = json!({
            "mip_messages": {"presentation_request": {"payload": {
                "response_mode": "dc_api.jwt",
                "client_id": "x509_hash:fixture",
                "dcql_query": {"credentials": [{"id":"email","format":"dc+sd-jwt"}]},
            }}},
        });
        assert!(is_dc_api_sd_jwt(&context));
        assert!(!is_dc_api_mdoc(&context));
        let payload = &mut context["mip_messages"]["presentation_request"]["payload"];
        payload["client_id"] = json!("did:web:verifier.example");
        assert!(!is_dc_api_sd_jwt(&context));
        let payload = &mut context["mip_messages"]["presentation_request"]["payload"];
        payload["client_id"] = json!("x509_hash:fixture");
        payload["dcql_query"]["credentials"] = json!([
            {"id":"email","format":"dc+sd-jwt"},
            {"id":"mdl","format":"mso_mdoc"}
        ]);
        assert!(is_dc_api_frozen_aggregate(&context));
        assert!(is_dc_api_sd_jwt(&context));
        assert!(is_dc_api_mdoc(&context));

        let mut sd_only = context.clone();
        sd_only["mip_messages"]["presentation_request"]["payload"]["dcql_query"]["credentials"]
            [1]["format"] = json!("dc+sd-jwt");
        assert!(is_dc_api_sd_jwt(&sd_only));
        assert!(!is_dc_api_mdoc(&sd_only));

        let mut unsupported = context.clone();
        unsupported["mip_messages"]["presentation_request"]["payload"]["dcql_query"]
            ["credentials"][1]["format"] = json!("jwt_vc_json");
        assert!(!is_dc_api_frozen_aggregate(&unsupported));
        assert!(!is_dc_api_sd_jwt(&unsupported));
        assert!(!is_dc_api_mdoc(&unsupported));

        for (field, value) in [
            ("response_mode", json!("direct_post.jwt")),
            ("client_id", json!("did:web:verifier.example")),
        ] {
            let mut changed = context.clone();
            changed["mip_messages"]["presentation_request"]["payload"][field] = value;
            assert!(!is_dc_api_frozen_aggregate(&changed));
            assert!(!is_dc_api_sd_jwt(&changed));
            assert!(!is_dc_api_mdoc(&changed));
        }
    }

    #[test]
    fn frozen_sets_preserve_required_optional_and_alternative_slots() {
        let sets = marty_oid4vp_contract::one_of_dcql_credential_sets(
            &[("member", true), ("extra", false)],
            &[&["badge", "license"]],
        )
        .unwrap();
        let credentials =
            ["member", "extra", "badge", "license"].map(|id| json!({"id":id,"format":"dc+sd-jwt"}));
        let query = json!({"credentials":credentials,"credential_sets":sets});
        let mut transport = Oid4vpEvaluationTransportV1 {
            certificate_policy_bindings: Vec::new(),
            credential_authority: None,
            query_kind: QueryKind::Dcql,
            query_digest: digest_query_document(&query).unwrap(),
            query_document: query,
            presentation_submission: None,
            vp_token_raw: r#"{"member":["m"],"license":["l"]}"#.into(),
            verifier_client_id: "https://verifier.example".into(),
            request_nonce: "nonce".into(),
        };
        let selected = associate_frozen_sets(&transport, &sets).unwrap();
        assert_eq!(selected.presentation_count, 2);
        let member = json!({"requirement_id":"member"});
        let license = json!({"requirement_id":"license"});
        let slots = [license, member.clone()];
        assert!(covers_frozen_selection(&selected, &slots));
        assert!(!covers_frozen_selection(&selected, &slots[..1]));
        let repeated = [member.clone(), member];
        assert!(!covers_frozen_selection(&selected, &repeated));
        for raw in [
            r#"{"member":["m"],"extra":["e"]}"#,
            r#"{"badge":["b"],"license":["l"]}"#,
            r#"{"member":["m"],"license":["l"],"extra":[]}"#,
        ] {
            transport.vp_token_raw = raw.into();
            assert!(associate_frozen_sets(&transport, &sets).is_err());
        }
    }

    #[test]
    fn frozen_haip_handoff_keeps_redirect_and_dc_api_routes_distinct() {
        let key = json!({"kty":"EC","crv":"P-256","x":"x","y":"y"});
        let client_id = "x509_hash:fixture";
        let certificate = "public-leaf";
        let instance_id = "instance";
        let origin = "https://verifier.example";
        let response_uri = "https://verifier.example/submit";
        let redirect = json!({
            "oid4vp_response_uri": response_uri,
            "oid4vp_expected_state": instance_id,
            "haip_response_mode": "direct_post.jwt",
            "oid4vp_response_encryption_jwk": key,
            "haip_response_encryption_public_jwk": key,
        });
        let redirect_payload = json!({
            "client_id": client_id,
            "mip_flow_instance_id": instance_id,
            "response_mode": "direct_post.jwt",
            "response_uri": response_uri,
        });
        let make =
            |context: &Value, payload: &Value, state: Option<&str>, audience: Option<&str>| {
                frozen_haip_binding(
                    context.as_object().unwrap(),
                    payload,
                    instance_id,
                    client_id,
                    certificate,
                    &key,
                    state,
                    audience,
                )
            };
        let bound = make(&redirect, &redirect_payload, Some(instance_id), None).unwrap();
        assert_eq!(bound["client_certificate_b64"], certificate);
        assert_eq!(bound["response_encryption_public_jwk"], key);
        assert_eq!(bound["response_uri"], response_uri);
        assert_eq!(bound["state"], instance_id);
        assert_eq!(bound["response_state"], instance_id);
        assert!(bound.get("expected_origins").is_none());
        assert!(make(&redirect, &redirect_payload, Some("wrong"), None).is_err());
        let mut altered = redirect.clone();
        altered["oid4vp_response_encryption_jwk"]["x"] = json!("changed");
        assert!(make(&altered, &redirect_payload, Some(instance_id), None).is_err());
        let mut wrong_uri = redirect.clone();
        wrong_uri["oid4vp_response_uri"] = json!("https://other.example/submit");
        assert!(make(&wrong_uri, &redirect_payload, Some(instance_id), None).is_err());

        let dc_api = json!({
            "dc_api_last_origin": origin, "dc_api_expected_origins": [origin],
            "dc_api_protocol": "openid4vp-v1-signed", "dc_api_response_mode": "dc_api.jwt",
            "dc_api_last_response_mode": "dc_api.jwt",
            "oid4vp_response_encryption_jwk": key, "haip_response_encryption_public_jwk": key,
        });
        let dc_api_payload = json!({
            "client_id": client_id, "mip_flow_instance_id": instance_id,
            "response_mode": "dc_api.jwt", "response_uri": null,
        });
        let audience = "origin:https://verifier.example";
        let bound = make(&dc_api, &dc_api_payload, None, Some(audience)).unwrap();
        assert_eq!(bound["origin"], origin);
        assert_eq!(bound["expected_origins"], json!([origin]));
        assert!(bound.get("response_uri").is_none());
        assert!(bound.get("state").is_none());
        assert!(bound.get("response_state").is_none());
        assert!(make(&dc_api, &dc_api_payload, Some(instance_id), Some(audience)).is_err());
        assert!(make(
            &dc_api,
            &dc_api_payload,
            None,
            Some("origin:https://other.example")
        )
        .is_err());
    }

    #[test]
    fn authentication_failure_diagnostic_excludes_claims_tokens_and_warning_text() {
        let evaluation = PresentationEvaluationResult {
            certificate_policy_bindings: Vec::new(),
            managed_evidence: None,
            evaluation_validity: None,
            evaluation_timestamp: None,
            policy_revision: marty_oid4vp_contract::FrozenPolicyIdentity {
                id: "policy-1".into(),
                version: 1,
                content_digest: format!("sha256:{}", "a".repeat(64)),
            },
            authentication_diagnostic: None,
            result: "failed".into(),
            decision: "deny".into(),
            decision_reason: Some("Signature invalid\nretry".into()),
            verified_claims: [("secret_claim".into(), json!("claim-value"))].into(),
            credential_results: vec![json!({
                "signature_valid": false,
                "error_codes": ["PRESENTATION.SIGNATURE_INVALID"],
                "warnings": ["credential-token-value"],
                "credential": "header.payload.signature",
                "claims": {"secret": "credential-claim-value"}
            })],
            error_codes: vec!["POLICY.AUTHENTICATION_FAILED".into()],
            warnings: vec!["top-level-token-value".into()],
        };

        let diagnostic = authentication_failure_diagnostic(&evaluation);
        let serialized = serde_json::to_string(&diagnostic).unwrap();

        assert_eq!(diagnostic["decision_reason"], "Signature invalid retry");
        assert_eq!(diagnostic["warning_count"], 1);
        assert_eq!(diagnostic["credential_results"][0]["warning_count"], 1);
        assert_eq!(
            diagnostic["credential_results"][0]["signature_valid"],
            false
        );
        assert!(serialized.contains("PRESENTATION.SIGNATURE_INVALID"));
        assert!(!serialized.contains("claim-value"));
        assert!(!serialized.contains("credential-token-value"));
        assert!(!serialized.contains("top-level-token-value"));
        assert!(!serialized.contains("header.payload.signature"));
    }
}
