use marty_service_contracts::utc_timestamp;
use std::sync::Arc;
use time::PrimitiveDateTime;

use super::{
    build_canonical_decision, ClaimState, CompatibilityError, CompatibilityUseCases,
    CreateSessionRequest, CredentialVerificationKernel, EvidenceFailureReason, GovernanceEngine,
    GovernancePurpose, GovernanceSnapshot, IssuerKeyRequest, IssuerKeyResolver,
    IssuerResolutionError, PersistedEvidence, PresentationPayload, Presented, ProcessingLease,
    ProcessingToken, SessionDraft, SessionRecord, SessionRepository, SessionResponse,
    SubmitPresentationRequest, TerminalDecision, VerificationMethod, VerificationResult,
    VerifierNonce, VerifyDirectRequest, VerifyVdsNcRequest,
};
use async_trait::async_trait;

pub struct CredentialsCompatibilityService {
    repository: Arc<dyn SessionRepository>,
    kernel: Arc<dyn CredentialVerificationKernel>,
    issuer_resolver: Arc<dyn IssuerKeyResolver>,
    governance: GovernanceEngine,
    processing_lease: ProcessingLease,
}

struct CanonicalDecisionIds {
    verification: String,
    transaction: String,
}

impl CanonicalDecisionIds {
    fn for_session(session_id: &str) -> Self {
        Self::from_tokens(session_id, session_id)
    }

    fn generate() -> Self {
        let verification = VerifierNonce::generate();
        let transaction = VerifierNonce::generate();
        Self::from_tokens(verification.as_str(), transaction.as_str())
    }

    fn from_tokens(verification: &str, transaction: &str) -> Self {
        Self {
            verification: format!("verification:{verification}"),
            transaction: format!("transaction:{transaction}"),
        }
    }
}

impl std::fmt::Debug for CredentialsCompatibilityService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialsCompatibilityService")
            .field("repository", &"[CONFIGURED]")
            .field("kernel", &"[CONFIGURED]")
            .field("issuer_resolver", &"[CONFIGURED]")
            .field("governance", &"[VALIDATED AND REDACTED]")
            .field("processing_lease", &self.processing_lease)
            .finish()
    }
}

impl CredentialsCompatibilityService {
    #[must_use]
    pub fn new(
        repository: Arc<dyn SessionRepository>,
        kernel: Arc<dyn CredentialVerificationKernel>,
        issuer_resolver: Arc<dyn IssuerKeyResolver>,
        governance: GovernanceEngine,
        processing_lease: ProcessingLease,
    ) -> Self {
        Self {
            repository,
            kernel,
            issuer_resolver,
            governance,
            processing_lease,
        }
    }

    async fn submit(
        &self,
        session_id: &str,
        presentation: &str,
    ) -> Result<SessionRecord, CompatibilityError> {
        let presentation_digest = Presented::String(presentation).digest();
        let processing_token = ProcessingToken::generate();
        let claim = self
            .repository
            .claim(
                session_id,
                &presentation_digest,
                &processing_token,
                self.processing_lease,
            )
            .await
            .map_err(|_| CompatibilityError::Internal)?;
        let session = match claim.state {
            ClaimState::Claimed => claim.session.ok_or(CompatibilityError::Internal)?,
            ClaimState::Terminal => return claim.session.ok_or(CompatibilityError::Internal),
            ClaimState::NotFound => return Err(CompatibilityError::NotFound),
            ClaimState::Expired => return Err(CompatibilityError::Expired),
            ClaimState::Busy => return Err(CompatibilityError::Busy),
            ClaimState::Conflict | ClaimState::Stale | ClaimState::Finalized => {
                return Err(CompatibilityError::Conflict);
            }
        };
        let nonce = claim
            .verifier_nonce
            .as_ref()
            .ok_or(CompatibilityError::Internal)?;
        let decision = self
            .session_decision(&session, presentation, &presentation_digest, nonce)
            .await?;
        let finalized = self
            .repository
            .finalize(
                session_id,
                &presentation_digest,
                &processing_token,
                decision,
            )
            .await
            .map_err(|_| CompatibilityError::Internal)?;
        match finalized.state {
            ClaimState::Finalized | ClaimState::Terminal => {
                finalized.session.ok_or(CompatibilityError::Internal)
            }
            ClaimState::NotFound => Err(CompatibilityError::NotFound),
            ClaimState::Expired => Err(CompatibilityError::Expired),
            ClaimState::Claimed | ClaimState::Busy | ClaimState::Conflict | ClaimState::Stale => {
                Err(CompatibilityError::Conflict)
            }
        }
    }

    async fn session_decision(
        &self,
        session: &SessionRecord,
        presentation: &str,
        presentation_digest: &super::Sha256Digest,
        nonce: &VerifierNonce,
    ) -> Result<TerminalDecision, CompatibilityError> {
        let Some(frozen) = session.verification_evidence.pending_governance() else {
            return fail_closed(
                presentation_digest,
                EvidenceFailureReason::MissingGovernanceProvenance,
                "Verification provenance unavailable",
            );
        };
        let governance = self.governance.resume(frozen).and_then(|governance| {
            governance.require_purpose(GovernancePurpose::SessionCreate)?;
            if governance.organization_id() != session.organization_id {
                return Err(super::GovernanceError::PolicyMismatch);
            }
            governance.validate_request(&session.verifier_did, &session.presentation_definition)?;
            Ok(governance)
        });
        let Ok(governance) = governance else {
            return fail_closed(
                presentation_digest,
                EvidenceFailureReason::MissingGovernanceProvenance,
                "Verification provenance unavailable",
            );
        };
        let facts = self
            .kernel
            .verify_jwt_vp(presentation, &session.verifier_did, Some(nonce.as_str()))
            .await;
        let ids = CanonicalDecisionIds::for_session(&session.id);
        let result = build_canonical_decision(
            &governance,
            &ids.verification,
            &ids.transaction,
            Presented::String(presentation),
            &facts,
        );
        let evidence = result.and_then(|result| {
            PersistedEvidence::canonical(&governance, &session.id, presentation_digest, &result)
                .map(|evidence| (result, evidence))
                .map_err(|_| super::DecisionBuildError::Core)
        });
        match evidence {
            Ok((result, evidence)) if result.is_valid() => {
                TerminalDecision::verified(evidence, VerificationMethod::JwtVp)
                    .map_err(|_| CompatibilityError::Internal)
            }
            Ok((_, evidence)) => TerminalDecision::failed(
                evidence,
                Some(VerificationMethod::JwtVp),
                "Verification did not produce a passing canonical decision".into(),
            )
            .map_err(|_| CompatibilityError::Internal),
            Err(_) => fail_closed(
                presentation_digest,
                EvidenceFailureReason::CanonicalResultBuildFailed,
                "Canonical verification result unavailable",
            ),
        }
    }
}

#[async_trait]
impl CompatibilityUseCases for CredentialsCompatibilityService {
    async fn create_session(
        &self,
        request: CreateSessionRequest,
        governance: GovernanceSnapshot,
    ) -> Result<SessionResponse, CompatibilityError> {
        governance
            .require_purpose(GovernancePurpose::SessionCreate)
            .and_then(|()| {
                governance.validate_request(
                    &request.verifier_did,
                    &serde_json::to_value(&request.presentation_definition)
                        .map_err(|_| super::GovernanceError::PolicyMismatch)?,
                )
            })
            .map_err(|_| CompatibilityError::PolicyMismatch)?;
        let id = VerifierNonce::generate().as_str().to_owned();
        let nonce = VerifierNonce::generate();
        let presentation_definition = serde_json::to_value(&request.presentation_definition)
            .map_err(|_| CompatibilityError::Internal)?;
        let session = self
            .repository
            .create(
                SessionDraft {
                    id: id.clone(),
                    organization_id: governance.organization_id().into(),
                    verifier_did: request.verifier_did,
                    presentation_definition,
                    required_credential_types: Vec::new(),
                    trusted_issuers: governance.trust_profile().trusted_issuers().to_vec(),
                    required_claims: Vec::new(),
                    verification_evidence: PersistedEvidence::pending(&governance),
                    request_uri: format!("oid4vp://request?session_id={id}"),
                    nonce,
                },
                request.session_duration_seconds,
            )
            .await
            .map_err(|_| CompatibilityError::Internal)?;
        Ok(session_response(&session))
    }

    async fn submit_presentation(
        &self,
        session_id: &str,
        request: SubmitPresentationRequest,
    ) -> Result<VerificationResult, CompatibilityError> {
        let session = self.submit(session_id, &request.presentation).await?;
        Ok(verification_result(&session))
    }

    async fn get_session(&self, session_id: &str) -> Result<SessionResponse, CompatibilityError> {
        self.repository
            .get(session_id)
            .await
            .map_err(|_| CompatibilityError::Internal)?
            .as_ref()
            .map(session_response)
            .ok_or(CompatibilityError::NotFound)
    }

    async fn verify_direct(
        &self,
        request: VerifyDirectRequest,
        governance: GovernanceSnapshot,
    ) -> Result<VerificationResult, CompatibilityError> {
        governance
            .require_purpose(GovernancePurpose::Direct)
            .and_then(|()| {
                governance.validate_request(
                    &request.verifier_did,
                    &serde_json::to_value(&request.presentation_definition)
                        .map_err(|_| super::GovernanceError::PolicyMismatch)?,
                )
            })
            .map_err(|_| CompatibilityError::PolicyMismatch)?;
        let (facts, presented, method) = match &request.presentation {
            PresentationPayload::String(value) => (
                self.kernel
                    .verify_jwt_vp(value, &request.verifier_did, None)
                    .await,
                Presented::String(value),
                "jwt_vp",
            ),
            PresentationPayload::Object(value) => (
                self.kernel
                    .verify_structured_presentation(
                        value,
                        &request.presentation_definition,
                        &request.verifier_did,
                        &governance,
                        self.issuer_resolver.as_ref(),
                    )
                    .await,
                Presented::Object(value),
                "w3c_vc",
            ),
        };
        let ids = CanonicalDecisionIds::generate();
        let canonical = build_canonical_decision(
            &governance,
            &ids.verification,
            &ids.transaction,
            presented,
            &facts,
        )
        .map_err(|_| CompatibilityError::Internal)?;
        Ok(VerificationResult::from_canonical(
            Some(&canonical),
            Some(method.into()),
            None,
        ))
    }

    async fn verify_vds_nc(
        &self,
        request: VerifyVdsNcRequest,
        governance: GovernanceSnapshot,
    ) -> Result<VerificationResult, CompatibilityError> {
        governance
            .require_purpose(GovernancePurpose::VdsNc)
            .map_err(|_| CompatibilityError::PolicyMismatch)?;
        let issuer = self
            .issuer_resolver
            .resolve(
                &governance,
                IssuerKeyRequest {
                    issuer_did: &request.issuer_did,
                    verification_method_id: request.verification_method_id.as_deref(),
                    credential_format: Some("vds_nc"),
                    key_purpose: Some("vdsnc_signing"),
                    algorithm: request.algorithm.as_deref(),
                },
            )
            .await
            .map_err(|error| match error {
                IssuerResolutionError::UnusablePublicKey => CompatibilityError::UnusableIssuerDid,
                IssuerResolutionError::Untrusted
                | IssuerResolutionError::Unavailable
                | IssuerResolutionError::Invalid => CompatibilityError::Internal,
            })?;
        let facts = self
            .kernel
            .verify_vds_nc(&request.barcode, issuer.public_jwk())
            .await;
        let proof_verified = facts.credential_proofs_valid == Some(true);
        let ids = CanonicalDecisionIds::generate();
        let canonical = build_canonical_decision(
            &governance,
            &ids.verification,
            &ids.transaction,
            Presented::String(&request.barcode),
            &facts,
        )
        .map_err(|_| CompatibilityError::Internal)?;
        Ok(VerificationResult::from_canonical(
            Some(&canonical),
            Some("vds_nc".into()),
            vds_proof_error(proof_verified),
        ))
    }
}

fn vds_proof_error(proof_verified: bool) -> Option<String> {
    (!proof_verified).then(|| "VDS-NC credential proof did not verify".into())
}

fn fail_closed(
    digest: &super::Sha256Digest,
    reason: EvidenceFailureReason,
    message: &str,
) -> Result<TerminalDecision, CompatibilityError> {
    TerminalDecision::failed(
        PersistedEvidence::fail_closed(digest, reason),
        Some(VerificationMethod::JwtVp),
        message.into(),
    )
    .map_err(|_| CompatibilityError::Internal)
}

fn session_response(session: &SessionRecord) -> SessionResponse {
    SessionResponse {
        id: session.id.clone(),
        organization_id: session.organization_id.clone(),
        verifier_did: session.verifier_did.clone(),
        status: session.status.as_public_str().into(),
        request_uri: session.request_uri.clone().unwrap_or_default(),
        nonce: session
            .nonce
            .as_ref()
            .map_or_else(String::new, |nonce| nonce.as_str().into()),
        expires_at: session.expires_at.map_or_else(String::new, timestamp),
        created_at: timestamp(session.created_at),
    }
}

fn verification_result(session: &SessionRecord) -> VerificationResult {
    VerificationResult::from_canonical(
        session.verification_evidence.canonical_result(),
        session
            .verification_method
            .map(|method| method.as_public_str().into()),
        session.error_message.clone(),
    )
}

fn timestamp(value: PrimitiveDateTime) -> String {
    let mut timestamp = utc_timestamp::format(value.assume_utc())
        .expect("verification timestamp must be representable");
    timestamp.pop();
    timestamp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials_compat::{AdapterFacts, CredentialStatus};
    use marty_verification::verification::VerificationProcessingStatus;

    #[test]
    fn compatibility_timestamp_preserves_zone_free_postgres_wire_format() {
        use time::macros::datetime;

        assert_eq!(
            timestamp(datetime!(2026-08-21 12:00)),
            "2026-08-21T12:00:00"
        );
        assert_eq!(
            timestamp(datetime!(2026-08-21 12:00:00.123)),
            "2026-08-21T12:00:00.123"
        );
        assert_eq!(
            timestamp(datetime!(2026-08-21 12:00:00.123456)),
            "2026-08-21T12:00:00.123456"
        );
    }

    #[test]
    fn service_debug_is_secret_free() {
        assert_eq!(
            format!("{:?}", Presented::String("header.secret.signature")),
            "Presented([REDACTED])"
        );
    }

    #[test]
    fn terminal_projection_never_recovers_verified_claims_from_storage() {
        let unavailable = VerificationResult::from_canonical(None, Some("jwt_vp".into()), None);
        assert!(!unavailable.is_valid());
        assert!(unavailable.error().is_some());
    }

    #[test]
    fn canonical_ids_scope_urlsafe_tokens_that_start_with_punctuation() {
        let session_id = "-session-token";
        let ids = CanonicalDecisionIds::for_session(session_id);
        assert_eq!(ids.verification, "verification:-session-token");
        assert_eq!(ids.transaction, "transaction:-session-token");

        let fixture: serde_json::Value =
            serde_json::from_str(marty_verification::governance::behavior_fixture_json()).unwrap();
        let governance = GovernanceEngine::new(&fixture["governance"].to_string())
            .unwrap()
            .authorize("purpose-scoped-test-key", GovernancePurpose::SessionCreate)
            .unwrap();
        let facts = AdapterFacts {
            processing_status: VerificationProcessingStatus::Completed,
            presentation_structure_valid: Some(true),
            presentation_proof_valid: Some(true),
            credential_proofs_valid: Some(true),
            trust_chain_valid: Some(true),
            holder_binding_valid: Some(true),
            transaction_binding_valid: Some(true),
            presentation_constraints_valid: Some(true),
            revocation_checked: Some(true),
            revocation_status: Some(CredentialStatus::Valid),
        };

        let presentation = "header.payload.signature";
        let canonical = build_canonical_decision(
            &governance,
            &ids.verification,
            &ids.transaction,
            Presented::String(presentation),
            &facts,
        )
        .unwrap();
        let digest = Presented::String(presentation).digest();
        assert!(
            PersistedEvidence::canonical(&governance, session_id, &digest, &canonical,).is_ok()
        );
    }

    #[test]
    fn valid_vds_proof_keeps_the_generic_canonical_non_pass_projection() {
        let mut fixture: serde_json::Value =
            serde_json::from_str(marty_verification::governance::behavior_fixture_json()).unwrap();
        let direct = fixture["governance"]["clients"][0]["purposes"]["verification.direct"].clone();
        fixture["governance"]["clients"][0]["purposes"]["verification.vds-nc"] = direct;
        let governance = GovernanceEngine::new(&fixture["governance"].to_string())
            .unwrap()
            .authorize("purpose-scoped-test-key", GovernancePurpose::VdsNc)
            .unwrap();
        let facts = AdapterFacts {
            processing_status: VerificationProcessingStatus::Completed,
            presentation_structure_valid: None,
            presentation_proof_valid: None,
            credential_proofs_valid: Some(true),
            trust_chain_valid: Some(true),
            holder_binding_valid: None,
            transaction_binding_valid: None,
            presentation_constraints_valid: None,
            revocation_checked: None,
            revocation_status: Some(CredentialStatus::Unknown),
        };
        let canonical = build_canonical_decision(
            &governance,
            "verification:vds-test",
            "transaction:vds-test",
            Presented::String("signed-vds"),
            &facts,
        )
        .unwrap();
        assert!(!canonical.is_valid());
        let projected = VerificationResult::from_canonical(
            Some(&canonical),
            Some("vds_nc".into()),
            vds_proof_error(facts.credential_proofs_valid == Some(true)),
        );
        assert_eq!(
            projected.error(),
            Some("Canonical verification did not pass")
        );
        assert_eq!(
            vds_proof_error(false).as_deref(),
            Some("VDS-NC credential proof did not verify")
        );
    }
}
