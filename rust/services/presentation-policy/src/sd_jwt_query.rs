//! The bounded OID4VCgo-backed producer for a holder-bound SD-JWT/DCQL requirement.
//!
//! This is evidence of the exact query, signed subject and holder key only. It
//! does not assert issuer authorization for a credential type, status, durable
//! replay consumption, applicant identity or permission to issue a credential.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_oid4vci::types::SigningAlgorithm;
use marty_oid4vp_contract::{
    digest_audience, digest_domain_json, digest_nonce, digest_response_item, FrozenPolicyIdentity,
    QueryKind, MAX_CLAIMS_PER_CREDENTIAL, MAX_CLAIM_VALUE_BYTES, MAX_IDENTIFIER_BYTES,
    MAX_TOKEN_BYTES, MIN_NONCE_BYTES,
};
use marty_verification::credential_format::DetectedCredentialFormat;
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::verification::{PolicyAssociation, VerificationObservation};
use crate::{
    normalize_credential_format, policy_revision, EvaluatePresentationRequest, PolicyStatus,
    PresentationPolicy, PresentationVerificationError, ResolvedIssuerKey,
    VerifiedManagedCredentialAuthority,
};

const MAX_SUBJECT_BYTES: usize = 2048;
const PROFILE_ERROR: &str = "PRESENTATION_POLICY.UNSUPPORTED_SD_JWT_DCQL_PROFILE";

type DcqlProofResult = Result<(Map<String, Value>, VerifiedSdJwtDcqlEvidence), &'static str>;

/// Borrowed native evaluation state; it is never a transport or cached-facts
/// constructor. Producing evidence additionally requires this module's sealed
/// query and the exact authenticated owner acquisitions.
pub(crate) struct ManagedPolicyEvidenceInput<'a> {
    pub policy: &'a PresentationPolicy,
    pub request: &'a EvaluatePresentationRequest,
    pub selected_claims: &'a Map<String, Value>,
    pub native_result: &'a Value,
    pub projected_result: &'a Value,
    pub validity: &'a marty_oid4vp_contract::PolicyEvaluationValidityV1,
}

/// Prepared only from a saved policy and workload-authenticated query transport.
/// It retains digests, not the wallet token. This type has no JSON constructor.
#[derive(Clone, PartialEq)]
pub struct SdJwtDcqlRequest {
    organization_id: String,
    policy: FrozenPolicyIdentity,
    selected_trust_profile_id: Option<Uuid>,
    expected_trust_profile: Option<marty_oid4vp_contract::EvidenceProfileReference>,
    issuer_not_before_required: bool,
    credential_template_id: String,
    query_id: String,
    query_digest: String,
    response_token_digest: String,
    nonce: String,
    audience: String,
    vct: String,
    frozen_haip: Option<Value>,
    aggregate: bool,
    claims: Vec<String>,
    observed_at: VerificationObservation,
}

impl std::fmt::Debug for SdJwtDcqlRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SdJwtDcqlRequest")
            .field("query_id", &self.query_id)
            .field("query_digest", &self.query_digest)
            .finish_non_exhaustive()
    }
}

/// Native authentication of an ordinary DCQL presentation (including an
/// individually authenticated member of an aggregate). It cannot supply subject-bound prerequisite evidence or be
/// deserialized from caller facts. No projection is exposed to callers.
///
/// ```compile_fail
/// let _: marty_presentation_policy::AuthenticatedSdJwtPresentationEvidence =
///     serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, PartialEq)]
pub struct AuthenticatedSdJwtPresentationEvidence {
    request: SdJwtDcqlRequest,
    issuer_id: String,
    aggregate_issuer: Option<AggregateSdJwtIssuer>,
    policy_claims_digest: String,
    valid_from_epoch_seconds: u64,
    expires_at_epoch_seconds: u64,
    holder_proof_issued_at: f64,
    holder_proof_not_before: Option<f64>,
    holder_proof_expires_at: Option<f64>,
}

#[derive(Clone, PartialEq)]
struct AggregateSdJwtIssuer {
    public_jwk: Value,
    algorithm: String,
    holder_algorithms: Vec<String>,
}

impl std::fmt::Debug for AuthenticatedSdJwtPresentationEvidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticatedSdJwtPresentationEvidence")
            .field("query_digest", &self.request.query_digest)
            .finish_non_exhaustive()
    }
}

impl AuthenticatedSdJwtPresentationEvidence {
    pub(crate) fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    pub(crate) fn is_aggregate(&self) -> bool {
        self.request.aggregate && self.aggregate_issuer.is_some()
    }

    pub(crate) fn aggregate_item(
        &self,
        selection: &marty_oid4vp_contract::AssociatedResponseToken,
        query_digest: &str,
    ) -> Option<Value> {
        let authority = self.aggregate_issuer.as_ref()?;
        if !self.request.aggregate
            || self.request.query_digest != query_digest
            || self.request.query_id != selection.query_id
            || selection.format != "dc+sd-jwt"
            || digest_response_item(&selection.token, &selection.query_id, "0").ok()?
                != self.request.response_token_digest
        {
            return None;
        }
        Some(json!({
            "query_id": selection.query_id,
            "token": selection.token,
            "issuer_id": self.issuer_id,
            "vct": self.request.vct,
            "issuer_jwk": authority.public_jwk,
            "issuer_algorithm": authority.algorithm,
            "holder_algorithms": authority.holder_algorithms,
        }))
    }

    pub(crate) fn matches_request(
        &self,
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
    ) -> bool {
        SdJwtDcqlRequest::prepare(
            policy,
            request,
            DetectedCredentialFormat::SdJwt,
            self.request.observed_at,
            None,
        )
        .ok()
        .flatten()
        .is_some_and(|prepared| prepared.matches_presentation(self))
    }

    pub(crate) fn matches_claims(&self, claims: &Map<String, Value>) -> bool {
        digest_domain_json("marty.oid4vp/selected-claims/v1", claims)
            .is_ok_and(|digest| digest == self.policy_claims_digest)
    }

    pub(crate) fn revalidate_at(
        &mut self,
        now: VerificationObservation,
    ) -> Result<(), PresentationVerificationError> {
        revalidate_sd_jwt_times(
            now,
            self.request.observed_at,
            self.valid_from_epoch_seconds,
            self.expires_at_epoch_seconds,
            self.holder_proof_issued_at,
            self.holder_proof_not_before,
            self.holder_proof_expires_at,
        )?;
        self.request.observed_at = now;
        Ok(())
    }
}

pub(crate) enum VerifiedSdJwtDcqlEvidence {
    SubjectBound(AuthenticatedSdJwtQueryEvidence),
    Presentation(AuthenticatedSdJwtPresentationEvidence),
}

/// Native proof of query/subject/key binding, separate from policy acceptance.
///
/// No raw subject, credential, disclosure, public key or claim value is retained
/// in this projection. It cannot be deserialized or constructed by consumers.
/// In particular it cannot become `AuthenticatedOid4vpEvidenceV1` or an issuance
/// continuation without the remaining authoritative trust/status/replay work.
///
/// ```compile_fail
/// let _: marty_presentation_policy::AuthenticatedSdJwtQueryEvidence =
///     serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, PartialEq, Serialize)]
pub struct AuthenticatedSdJwtQueryEvidence {
    contract: &'static str,
    organization_id: String,
    policy: FrozenPolicyIdentity,
    credential_template_id: String,
    query_id: String,
    query_digest: String,
    response_token_digest: String,
    nonce_digest: String,
    audience_digest: String,
    issuer_id: String,
    issuer_scoped_subject_digest: String,
    holder_key_thumbprint: String,
    vct: String,
    issuer_algorithm: String,
    matched_claims: Vec<String>,
    checked_at_epoch_seconds: u64,
    /// Exact native observation retained privately for managed finalization.
    /// The existing query projection continues to expose JWT epoch seconds.
    #[serde(skip)]
    observed_at: VerificationObservation,
    /// Internal consistency fence for the adjacent native policy facts. The
    /// public projection intentionally carries no claim values or their hashes.
    #[serde(skip)]
    policy_claims_digest: String,
    #[serde(skip)]
    issued_at_epoch_seconds: u64,
    #[serde(skip)]
    valid_from_epoch_seconds: u64,
    #[serde(skip)]
    expires_at_epoch_seconds: u64,
    #[serde(skip)]
    holder_proof_issued_at: f64,
    #[serde(skip)]
    holder_proof_not_before: Option<f64>,
    #[serde(skip)]
    holder_proof_expires_at: Option<f64>,
    #[serde(skip)]
    selected_trust_profile_id: Option<Uuid>,
    #[serde(skip)]
    expected_trust_profile: Option<marty_oid4vp_contract::EvidenceProfileReference>,
    #[serde(skip)]
    issuer_key_thumbprint: String,
    #[serde(skip)]
    credential_id: Option<String>,
    #[serde(skip)]
    issuer_jwt_digest: String,
    #[serde(skip)]
    frozen_haip_digest: Option<String>,
}

impl std::fmt::Debug for AuthenticatedSdJwtQueryEvidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticatedSdJwtQueryEvidence")
            .field("query_id", &self.query_id)
            .field("query_digest", &self.query_digest)
            .finish_non_exhaustive()
    }
}

impl AuthenticatedSdJwtQueryEvidence {
    pub(crate) fn managed_policy_evidence(
        &self,
        authority: &VerifiedManagedCredentialAuthority,
        input: ManagedPolicyEvidenceInput<'_>,
    ) -> Result<
        marty_oid4vp_contract::ManagedPolicyEvidenceProjectionV2,
        PresentationVerificationError,
    > {
        use marty_oid4vp_contract::{
            ManagedPolicyEvidenceProjectionV2, PolicyEvaluationValidityRequest,
            MANAGED_POLICY_EVIDENCE_CONTRACT_V2,
        };

        let invalid = || {
            PresentationVerificationError::Failed(
                "PRESENTATION_POLICY.INVALID_MANAGED_POLICY_EVIDENCE".into(),
            )
        };
        let credential_id = self.credential_id.as_deref().ok_or_else(invalid)?;
        let [credential] = input.native_result["credential_results"]
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(invalid)?
        else {
            return Err(invalid());
        };
        if input.policy.prerequisite_evidence_profile.is_none()
            || !input.request.trusted_internal_context
            || !self.matches_request(input.policy, input.request)
            || !self.matches_claims(input.selected_claims)
            || input.native_result["policy_id"].as_str() != Some(self.policy.id.as_str())
            || credential["requirement_id"].as_str() != Some(self.query_id.as_str())
            || credential["credential_template_id"].as_str()
                != Some(self.credential_template_id.as_str())
            || credential["credential_id"].as_str() != Some(credential_id)
            || credential["issuer_id"].as_str() != Some(self.issuer_id.as_str())
        {
            return Err(invalid());
        }
        let (trust, status) = authority.managed_evidence_parts(self)?;
        let mut projection = ManagedPolicyEvidenceProjectionV2 {
            contract: MANAGED_POLICY_EVIDENCE_CONTRACT_V2.into(),
            organization_id: self.organization_id.clone(),
            policy: self.policy.clone(),
            query_id: self.query_id.clone(),
            query_digest: self.query_digest.clone(),
            response_token_digest: self.response_token_digest.clone(),
            nonce_digest: self.nonce_digest.clone(),
            audience_digest: self.audience_digest.clone(),
            credential_template_id: self.credential_template_id.clone(),
            issuer_id: self.issuer_id.clone(),
            vct: self.vct.clone(),
            issuer_algorithm: self.issuer_algorithm.clone(),
            issuer_scoped_subject_digest: self.issuer_scoped_subject_digest.clone(),
            holder_key_thumbprint: self.holder_key_thumbprint.clone(),
            issuer_key_thumbprint: self.issuer_key_thumbprint.clone(),
            issuer_jwt_digest: self.issuer_jwt_digest.clone(),
            issued_at_epoch_seconds: i64::try_from(self.issued_at_epoch_seconds)
                .map_err(|_| invalid())?,
            valid_from_epoch_seconds: i64::try_from(self.valid_from_epoch_seconds)
                .map_err(|_| invalid())?,
            expires_at_epoch_seconds: i64::try_from(self.expires_at_epoch_seconds)
                .map_err(|_| invalid())?,
            selected_claims: input
                .selected_claims
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            policy_result: input.native_result.clone(),
            trust,
            status,
            validity: input.validity.clone(),
            evidence_digest: String::new(),
        };
        projection.evidence_digest = projection.recompute_digest().map_err(|_| invalid())?;
        let token = input.request.vp_token.as_str().ok_or_else(invalid)?;
        let context = Value::Object(input.request.context.clone());
        let binding = PolicyEvaluationValidityRequest {
            organization_id: &self.organization_id,
            policy: &self.policy,
            nonce: input.request.nonce.as_deref().ok_or_else(invalid)?,
            audience: input.request.audience.as_deref().ok_or_else(invalid)?,
            vp_token: token,
            trust_profile_id: input.request.trust_profile_id.as_deref(),
            context: &context,
            oid4vp_transport: input
                .request
                .oid4vp_transport
                .as_ref()
                .ok_or_else(invalid)?,
        };
        projection.validate_historical().map_err(|_| invalid())?;
        projection
            .validate_for_request(&binding, input.projected_result)
            .map_err(|_| invalid())?;
        projection
            .validate_original_tokens(&[token])
            .map_err(|_| invalid())?;
        Ok(projection)
    }

    /// Exact owner requests derive only from private, natively verified fields.
    /// In particular, public kernel status IDs and caller context are not inputs.
    pub(crate) fn authority_requests(
        &self,
    ) -> Result<
        (
            marty_oid4vp_contract::trust_authority::CredentialTrustEvaluationRequestV1,
            marty_oid4vp_contract::managed_status::ManagedCredentialStatusRequestV1,
        ),
        PresentationVerificationError,
    > {
        let invalid = || {
            PresentationVerificationError::Failed(
                "PRESENTATION_POLICY.MANAGED_AUTHORITY_BINDING_INVALID".into(),
            )
        };
        let profile = self.expected_trust_profile.as_ref().ok_or_else(invalid)?;
        let request_binding_digest = digest_domain_json(
            "marty.oid4vp/managed-credential-authority-request/v1",
            &json!({
                "organization_id": self.organization_id,
                "policy": self.policy,
                "trust_profile": profile,
                "credential_template_id": self.credential_template_id,
                "query_id": self.query_id,
                "query_digest": self.query_digest,
                "response_token_digest": self.response_token_digest,
                "nonce_digest": self.nonce_digest,
                "audience_digest": self.audience_digest,
                "issuer_id": self.issuer_id,
                "issuer_scoped_subject_digest": self.issuer_scoped_subject_digest,
                "holder_key_thumbprint": self.holder_key_thumbprint,
                "issuer_key_thumbprint": self.issuer_key_thumbprint,
                "issuer_jwt_digest": self.issuer_jwt_digest,
                "vct": self.vct,
                "issuer_algorithm": self.issuer_algorithm,
            }),
        )
        .map_err(|_| invalid())?;
        let trust = marty_oid4vp_contract::trust_authority::CredentialTrustEvaluationRequestV1 {
            organization_id: self.organization_id.clone(),
            expected_profile: profile.clone(),
            issuer_id: self.issuer_id.clone(),
            format: "SD_JWT_VC".into(),
            vct: self.vct.clone(),
            issuer_algorithm: self.issuer_algorithm.clone(),
            issuer_key_thumbprint: self.issuer_key_thumbprint.clone(),
            request_binding_digest: request_binding_digest.clone(),
        };
        let status = marty_oid4vp_contract::managed_status::ManagedCredentialStatusRequestV1 {
            organization_id: self.organization_id.clone(),
            issuer_id: self.issuer_id.clone(),
            credential_id: self.credential_id.clone().ok_or_else(invalid)?,
            credential_template_id: self.credential_template_id.clone(),
            issuer_jwt_digest: self.issuer_jwt_digest.clone(),
            request_binding_digest,
            max_age_seconds: marty_oid4vp_contract::managed_status::MAX_MANAGED_STATUS_AGE_SECONDS,
        };
        trust.validate().map_err(|_| invalid())?;
        status.validate().map_err(|_| invalid())?;
        Ok((trust, status))
    }

    pub(crate) fn checked_at_epoch_seconds(&self) -> u64 {
        self.checked_at_epoch_seconds
    }

    pub(crate) fn checked_at_epoch_micros(&self) -> i64 {
        self.observed_at.epoch_micros()
    }

    pub(crate) fn finalization_deadline_micros(
        &self,
        policy: &PresentationPolicy,
    ) -> Result<i64, PresentationVerificationError> {
        use crate::evaluation_validity::{invalid, numeric_date_floor_micros, seconds_to_micros};

        let mut deadline = seconds_to_micros(self.expires_at_epoch_seconds)?;
        let holder_age_deadline = numeric_date_floor_micros(self.holder_proof_issued_at)?
            .checked_add(300_000_000)
            .ok_or_else(invalid)?;
        deadline = deadline.min(holder_age_deadline);
        if let Some(expires_at) = self.holder_proof_expires_at {
            deadline = deadline.min(numeric_date_floor_micros(expires_at)?);
        }
        let [requirement] = policy.credential_requirements.as_slice() else {
            return Err(invalid());
        };
        let policy_max_age = policy
            .freshness
            .as_ref()
            .and_then(|freshness| freshness.max_age_seconds);
        let maximum = match (requirement.max_age_seconds, policy_max_age) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        };
        if let Some(maximum) = maximum {
            let expires = self
                .issued_at_epoch_seconds
                .checked_add(maximum)
                .ok_or_else(invalid)?;
            deadline = deadline.min(seconds_to_micros(expires)?);
        }
        Ok(deadline)
    }

    pub(crate) fn credential_template_id(&self) -> &str {
        &self.credential_template_id
    }

    pub(crate) fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    pub(crate) fn matches_request(
        &self,
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
    ) -> bool {
        SdJwtDcqlRequest::prepare(
            policy,
            request,
            DetectedCredentialFormat::SdJwt,
            self.observed_at,
            None,
        )
        .ok()
        .flatten()
        .is_some_and(|prepared| prepared.matches_evidence(self))
    }

    pub(crate) fn matches_claims(&self, claims: &Map<String, Value>) -> bool {
        digest_domain_json("marty.oid4vp/selected-claims/v1", claims)
            .is_ok_and(|digest| digest == self.policy_claims_digest)
    }

    /// Refresh the observation after awaited key/trust/status work. A native
    /// library's JWT leeway must not extend this profile's live validity window.
    pub(crate) fn revalidate_at(
        &mut self,
        now: VerificationObservation,
    ) -> Result<(), PresentationVerificationError> {
        revalidate_sd_jwt_times(
            now,
            self.observed_at,
            self.valid_from_epoch_seconds,
            self.expires_at_epoch_seconds,
            self.holder_proof_issued_at,
            self.holder_proof_not_before,
            self.holder_proof_expires_at,
        )?;
        self.checked_at_epoch_seconds = now.epoch_seconds();
        self.observed_at = now;
        Ok(())
    }
}

impl SdJwtDcqlRequest {
    pub(crate) fn prepare(
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
        format: DetectedCredentialFormat,
        observed_at: VerificationObservation,
        association: Option<&PolicyAssociation>,
    ) -> Result<Option<Self>, PresentationVerificationError> {
        if policy.prerequisite_evidence_profile.is_some()
            && request
                .oid4vp_transport
                .as_ref()
                .is_none_or(|transport| transport.query_kind != QueryKind::Dcql)
        {
            return Err(PresentationVerificationError::Failed(PROFILE_ERROR.into()));
        }
        let Some(transport) = request.oid4vp_transport.as_ref() else {
            return Ok(None);
        };
        if transport.query_kind != QueryKind::Dcql {
            return Ok(None);
        }
        let selected_profile = format == DetectedCredentialFormat::SdJwt
            || policy.credential_requirements.iter().any(|requirement| {
                normalize_credential_format(&requirement.credential_payload_format) == "SD_JWT_VC"
            })
            || transport.query_document["credentials"]
                .as_array()
                .is_some_and(|credentials| {
                    credentials
                        .iter()
                        .any(|credential| credential["format"] == "dc+sd-jwt")
                });
        if !selected_profile {
            if policy.prerequisite_evidence_profile.is_some() {
                return Err(PresentationVerificationError::Failed(PROFILE_ERROR.into()));
            }
            return Ok(None);
        }
        let invalid = || PresentationVerificationError::Failed(PROFILE_ERROR.into());
        transport.validate_transport().map_err(|_| invalid())?;
        crate::verification::effective_trust_profiles(policy, request)?;
        let expected_trust_profile = match (
            &policy.prerequisite_evidence_profile,
            &transport.credential_authority,
        ) {
            (Some(_), Some(authority)) => {
                policy.validate().map_err(|_| invalid())?;
                if authority.organization_id != policy.organization_id.to_string()
                    || Uuid::parse_str(&authority.profile.id).ok() != policy.trust_profile_id
                    || request
                        .trust_profile_id
                        .as_deref()
                        .is_some_and(|id| Uuid::parse_str(id).ok() != policy.trust_profile_id)
                {
                    return Err(invalid());
                }
                Some(authority.profile.clone())
            }
            (None, None) => None,
            _ => return Err(invalid()),
        };
        // The Policy request retains the signed verifier identifier. A frozen
        // DC API binding can separately select the browser-origin proof audience.
        if !request.trusted_internal_context
            || request.nonce.as_deref() != Some(transport.request_nonce.as_str())
            || request.audience.as_deref() != Some(transport.verifier_client_id.as_str())
            || transport
                .verifier_client_id
                .split_once(':')
                .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("origin"))
            || transport.request_nonce.len() < MIN_NONCE_BYTES
            || transport.presentation_submission.is_some()
            || policy.status != PolicyStatus::Active
            || (!policy.alternative_requirements.is_empty()
                && !crate::verification::has_dcql_credential_sets(request))
        {
            return Err(invalid());
        }
        // Never narrow or reconstruct the frozen transport. Select the exact
        // token from the duplicate-aware original response. Aggregate proofs
        // are admitted only for supported saved mdoc/SD-JWT requirements.
        // Evidence matched against a later request must establish its own association.
        let fresh;
        let associated = match association {
            Some(current) => current.response(),
            None => {
                fresh = PolicyAssociation::resolve(policy, request)?;
                fresh.response()
            }
        };
        let optional_set = crate::verification::has_dcql_credential_sets(request);
        let aggregate = optional_set || associated.tokens.len() > 1;
        let raw = request.vp_token.as_str().ok_or_else(invalid)?;
        let response = associated
            .tokens
            .iter()
            .find(|response| response.token == raw)
            .ok_or_else(invalid)?;
        let requirement = if aggregate {
            if expected_trust_profile.is_some()
                || request.context.get("oid4vp_frozen_haip_binding").is_none()
                || (!optional_set
                    && (policy
                        .credential_requirements
                        .iter()
                        .any(|requirement| !requirement.required)
                        || !associated
                            .tokens
                            .iter()
                            .any(|token| token.format == "dc+sd-jwt")))
                || associated
                    .tokens
                    .iter()
                    .any(|token| !matches!(token.format.as_str(), "dc+sd-jwt" | "mso_mdoc"))
            {
                return Err(invalid());
            }
            let requirement = crate::verification::requirements(policy)
                .find(|requirement| requirement.id.to_string() == response.query_id)
                .ok_or_else(invalid)?;
            if response.format == "mso_mdoc" {
                if format != DetectedCredentialFormat::Mdoc
                    || normalize_credential_format(&requirement.credential_payload_format) != "MDOC"
                {
                    return Err(invalid());
                }
                return Ok(None);
            }
            // Ordinary aggregate credentials cannot mint a subject-bound
            // prerequisite. One SD-JWT per query is the admitted profile.
            if associated
                .tokens
                .iter()
                .filter(|token| token.query_id == response.query_id)
                .count()
                != 1
            {
                return Err(invalid());
            }
            requirement
        } else {
            let [requirement] = policy.credential_requirements.as_slice() else {
                return Err(invalid());
            };
            // Exact response association already requires one answer for every
            // query. Retain the singleton profile's strict top-level shape.
            if transport
                .query_document
                .as_object()
                .is_none_or(|query| query.len() != 1 || !query.contains_key("credentials"))
            {
                return Err(invalid());
            }
            requirement
        };
        if format != DetectedCredentialFormat::SdJwt
            || (!optional_set && !requirement.required)
            || normalize_credential_format(&requirement.credential_payload_format) != "SD_JWT_VC"
            || requirement
                .requested_claims
                .iter()
                .any(|claim| claim.accept_derived || claim.predicate_spec.is_some())
            || response.query_id != requirement.id.to_string()
            || response.format != "dc+sd-jwt"
        {
            return Err(invalid());
        }
        // Use the query already associated with this exact response token.
        // Accept only the bounded profile's known members and types; do not
        // deserialize a caller-controlled document into a second query model.
        let credential = response.query.as_object().ok_or_else(invalid)?;
        if credential
            .keys()
            .any(|key| !matches!(key.as_str(), "id" | "format" | "meta" | "claims"))
        {
            return Err(invalid());
        }
        let Some([Value::String(vct)]) = credential
            .get("meta")
            .and_then(Value::as_object)
            .filter(|meta| meta.len() == 1)
            .and_then(|meta| meta.get("vct_values"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
        else {
            return Err(invalid());
        };
        if !bounded_text(vct, 2048) || url::Url::parse(vct).is_err() {
            return Err(invalid());
        }
        let vct = vct.clone();
        let claims: &[Value] = match credential.get("claims") {
            None => &[],
            Some(value) => value
                .as_array()
                .filter(|claims| !claims.is_empty() && claims.len() <= MAX_CLAIMS_PER_CREDENTIAL)
                .map(Vec::as_slice)
                .ok_or_else(invalid)?,
        };
        // Follow the Core producer's selected-claims rule and retain literal
        // top-level names. Dotted names are not reinterpreted as nested paths.
        let has_required = requirement
            .requested_claims
            .iter()
            .any(|claim| claim.required);
        let selected_claims = requirement
            .requested_claims
            .iter()
            .filter(|claim| !has_required || claim.required)
            .collect::<Vec<_>>();
        let expected = selected_claims
            .iter()
            .map(|claim| claim.claim_name.clone())
            .collect::<BTreeSet<_>>();
        if expected.len() != selected_claims.len() {
            return Err(invalid());
        }
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for claim in claims {
            let claim = claim.as_object().ok_or_else(invalid)?;
            if claim
                .keys()
                .any(|key| !matches!(key.as_str(), "id" | "path"))
            {
                return Err(invalid());
            }
            let Some([Value::String(name)]) = claim
                .get("path")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
            else {
                return Err(invalid());
            };
            if !bounded_text(name, MAX_IDENTIFIER_BYTES) || !names.insert(name.clone()) {
                return Err(invalid());
            }
            match claim.get("id") {
                None | Some(Value::Null) => {}
                Some(Value::String(id))
                    if bounded_text(id, MAX_IDENTIFIER_BYTES) && ids.insert(id) => {}
                _ => return Err(invalid()),
            }
        }
        if names != expected || names.len() != claims.len() {
            return Err(invalid());
        }
        let token = &response.token;
        if token.len() > MAX_TOKEN_BYTES || request.vp_token.as_str() != Some(token.as_str()) {
            return Err(invalid());
        }
        // Only trusted Flow can attach the frozen HAIP binding; a present
        // but invalid binding must never select the older proof mode.
        let mut proof_audience = transport.verifier_client_id.clone();
        let frozen_haip = request
            .context
            .get("oid4vp_frozen_haip_binding")
            .map(|binding| {
                if !binding.is_object()
                    || binding["client_id"].as_str() != Some(transport.verifier_client_id.as_str())
                    || binding["client_certificate_b64"]
                        .as_str()
                        .is_none_or(str::is_empty)
                    || binding.get("client_certificate_b64")
                        != request.context.get("oid4vp_client_certificate_b64")
                {
                    return Err(invalid());
                }
                match binding["response_mode"].as_str() {
                    Some("direct_post.jwt") => {}
                    Some("dc_api.jwt") => {
                        // Prerequisite receipts currently bind the signed
                        // verifier client ID as their audience. Do not mint
                        // those receipts from an origin-bound proof.
                        if expected_trust_profile.is_some() {
                            return Err(invalid());
                        }
                        let origin = binding["origin"].as_str().ok_or_else(invalid)?;
                        let url = url::Url::parse(origin).map_err(|_| invalid())?;
                        if url.scheme() != "https"
                            || url.origin().ascii_serialization() != origin
                            || !binding["expected_origins"]
                                .as_array()
                                .is_some_and(|origins| {
                                    origins.iter().all(Value::is_string)
                                        && origins.iter().any(|value| value == origin)
                                })
                            || !binding["response_uri"].is_null()
                            || !binding["state"].is_null()
                            || !binding["response_state"].is_null()
                        {
                            return Err(invalid());
                        }
                        proof_audience = format!("origin:{origin}");
                    }
                    _ => return Err(invalid()),
                }
                Ok(json!({
                    "binding": binding,
                    "query": transport.query_document,
                    "query_id": response.query_id,
                    "vct": vct,
                }))
            })
            .transpose()?;
        Ok(Some(Self {
            organization_id: policy.organization_id.to_string(),
            policy: policy_revision(policy).map_err(|_| invalid())?,
            selected_trust_profile_id: requirement.trust_profile_id.or(policy.trust_profile_id),
            expected_trust_profile,
            issuer_not_before_required: transport.credential_authority.as_ref().is_some_and(
                |authority| {
                    authority
                        .basis
                        .policy_controls
                        .time_policy
                        .require_not_before
                },
            ),
            credential_template_id: requirement.credential_template_id.clone(),
            query_id: response.query_id.clone(),
            query_digest: transport.query_digest.clone(),
            response_token_digest: digest_response_item(token, &response.query_id, "0")
                .map_err(|_| invalid())?,
            nonce: transport.request_nonce.clone(),
            audience: proof_audience,
            vct,
            frozen_haip,
            aggregate,
            claims: names.into_iter().collect(),
            observed_at,
        }))
    }

    pub(crate) fn nonce(&self) -> &str {
        &self.nonce
    }

    pub(crate) fn audience(&self) -> &str {
        &self.audience
    }

    pub(crate) fn matches_evidence(&self, evidence: &AuthenticatedSdJwtQueryEvidence) -> bool {
        evidence.organization_id == self.organization_id
            && evidence.policy == self.policy
            && evidence.selected_trust_profile_id == self.selected_trust_profile_id
            && evidence.expected_trust_profile == self.expected_trust_profile
            && evidence.credential_template_id == self.credential_template_id
            && evidence.query_id == self.query_id
            && evidence.query_digest == self.query_digest
            && evidence.response_token_digest == self.response_token_digest
            && digest_nonce(&self.nonce).is_ok_and(|digest| digest == evidence.nonce_digest)
            && digest_audience(&self.audience)
                .is_ok_and(|digest| digest == evidence.audience_digest)
            && evidence.vct == self.vct
            && evidence.matched_claims == self.claims
            && self
                .frozen_haip_digest()
                .is_ok_and(|digest| digest == evidence.frozen_haip_digest)
            && evidence.checked_at_epoch_seconds == self.observed_at.epoch_seconds()
            && evidence.observed_at == self.observed_at
    }

    pub(crate) fn matches_presentation(
        &self,
        evidence: &AuthenticatedSdJwtPresentationEvidence,
    ) -> bool {
        self.expected_trust_profile.is_none() && self == &evidence.request
    }

    fn frozen_haip_digest(&self) -> Result<Option<String>, &'static str> {
        self.frozen_haip
            .as_ref()
            .map(|binding| {
                digest_domain_json("marty.oid4vp/frozen-haip-proof/v1", binding)
                    .map_err(|_| PROFILE_ERROR)
            })
            .transpose()
    }

    pub(crate) fn policy_claims(&self, verified: &Map<String, Value>) -> Map<String, Value> {
        self.claims
            .iter()
            .filter_map(|name| {
                verified
                    .get(name)
                    .map(|value| (name.clone(), value.clone()))
            })
            .collect()
    }

    /// The constructor and the call supplying *both* verifier bindings stay in
    /// one function. Receiving an AuthenticatedSdJwt from another call is not
    /// sufficient to construct this more specific evidence.
    pub(crate) async fn verify(
        &self,
        key: &ResolvedIssuerKey,
        token: &str,
        allowed_algorithms: &[SigningAlgorithm],
    ) -> Result<DcqlProofResult, PresentationVerificationError> {
        let issuer_algorithm = match selected_algorithm(&key.public_jwk, true) {
            Ok(algorithm) if allowed_algorithms.contains(&algorithm) => algorithm,
            _ => return Ok(Err("SD-JWT algorithm is not allowed by the Trust Profile")),
        };
        if digest_response_item(token, &self.query_id, "0")
            .ok()
            .as_ref()
            != Some(&self.response_token_digest)
        {
            return Ok(Err(PROFILE_ERROR));
        }
        let holder_algorithms: Vec<_> = [SigningAlgorithm::ES256, SigningAlgorithm::EdDSA]
            .into_iter()
            .filter(|algorithm| allowed_algorithms.contains(algorithm))
            .map(|algorithm| algorithm.as_str().to_owned())
            .collect();
        let Some(claims) = crate::oid4vcgo_proof::verify_sd_jwt(
            token,
            key,
            issuer_algorithm.as_str(),
            &holder_algorithms,
            &self.audience,
            &self.nonce,
            // Per-item proof only for a multi-presentation response. The
            // full frozen query is verified as one operation before facts combine.
            self.frozen_haip.as_ref().filter(|_| !self.aggregate),
        )
        .await?
        else {
            return Ok(Err("SD-JWT signature or holder binding rejected"));
        };
        Ok(self.project_verified(key, token, issuer_algorithm, &holder_algorithms, &claims))
    }

    fn project_verified(
        &self,
        key: &ResolvedIssuerKey,
        token: &str,
        issuer_algorithm: SigningAlgorithm,
        holder_algorithms: &[String],
        claims: &Map<String, Value>,
    ) -> DcqlProofResult {
        if claims.get("iss").and_then(Value::as_str) != Some(key.issuer_id.as_str()) {
            return Err(PROFILE_ERROR);
        }
        // Only the exact VC profile is admitted, after worker verification.
        let header_bytes = URL_SAFE_NO_PAD
            .decode(token.split('.').next().ok_or(PROFILE_ERROR)?)
            .map_err(|_| PROFILE_ERROR)?;
        let header: Value = serde_json::from_slice(&header_bytes).map_err(|_| PROFILE_ERROR)?;
        if header["typ"] != "dc+sd-jwt" {
            return Err("SD-JWT protected type does not match the DCQL format");
        }
        // Parse only after OID4VCgo signature/binding verification. Generic
        // SD-JWT can reconstruct these members, but the selected VC profile
        // requires them to remain in the authenticated issuer payload.
        let issuer_payload = authenticated_payload(token.split('~').next().ok_or(PROFILE_ERROR)?)?;
        for name in [
            "iss",
            "nbf",
            "exp",
            "cnf",
            "vct",
            "vct#integrity",
            "aka_vcts",
            "status",
        ] {
            if issuer_payload.get(name) != claims.get(name) {
                return Err("SD-JWT VC security metadata must not be selectively disclosed");
            }
        }
        let holder_payload = authenticated_payload(
            token
                .rsplit('~')
                .find(|part| !part.is_empty())
                .ok_or(PROFILE_ERROR)?,
        )?;
        let holder_proof_issued_at = holder_payload
            .get("iat")
            .and_then(Value::as_f64)
            .ok_or(PROFILE_ERROR)?;
        let holder_proof_not_before = optional_numeric_date(&holder_payload, "nbf")?;
        let holder_proof_expires_at = optional_numeric_date(&holder_payload, "exp")?;
        let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp())
            .map_err(|_| PROFILE_ERROR)?;
        if !holder_proof_is_live(
            now,
            holder_proof_issued_at,
            holder_proof_not_before,
            holder_proof_expires_at,
        ) || !holder_proof_is_live(
            self.observed_at.epoch_seconds(),
            holder_proof_issued_at,
            holder_proof_not_before,
            holder_proof_expires_at,
        ) {
            return Err("SD-JWT holder proof freshness rejected");
        }
        // SD-JWT VC permits an absent subject identifier. Managed
        // prerequisites still require that identity; ordinary presentation
        // authentication binds the issuer, holder key and complete query.
        let subject = match claims.get("sub") {
            Some(Value::String(subject)) if bounded_text(subject, MAX_SUBJECT_BYTES) => {
                Some(subject.as_str())
            }
            None if self.expected_trust_profile.is_none() => None,
            Some(Value::String(_)) => {
                return Err("SD-JWT subject or exact VCT is missing or mismatched");
            }
            _ => return Err(PROFILE_ERROR),
        };
        if claims.get("vct").and_then(Value::as_str) != Some(self.vct.as_str()) {
            return Err("SD-JWT subject or exact VCT is missing or mismatched");
        }
        let issued_at = claims
            .get("iat")
            .and_then(Value::as_u64)
            .ok_or(PROFILE_ERROR)?;
        let expires_at = claims
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or(PROFILE_ERROR)?;
        if self.issuer_not_before_required && claims.get("nbf").and_then(Value::as_u64).is_none() {
            return Err("SD-JWT trust policy requires a signed not-before time");
        }
        if issued_at > self.observed_at.epoch_seconds()
            || issued_at > now
            || expires_at <= self.observed_at.epoch_seconds()
            || expires_at <= now
            || expires_at <= issued_at
            || claims.get("nbf").is_some_and(|value| {
                value.as_u64().is_none_or(|not_before| {
                    not_before > self.observed_at.epoch_seconds() || not_before > now
                })
            })
        {
            return Err("SD-JWT credential lifetime rejected");
        }
        for name in &self.claims {
            let value = claims.get(name).ok_or("SD-JWT requested claim is absent")?;
            if !(value.is_string() || value.is_number() || value.is_boolean())
                || serde_json::to_vec(value).map_err(|_| PROFILE_ERROR)?.len()
                    > MAX_CLAIM_VALUE_BYTES
            {
                return Err("SD-JWT requested claim is outside the scalar profile");
            }
        }
        let confirmation = claims
            .get("cnf")
            .and_then(Value::as_object)
            .ok_or(PROFILE_ERROR)?;
        if confirmation.len() != 1 {
            return Err("SD-JWT holder confirmation is ambiguous");
        }
        let holder = confirmation.get("jwk").ok_or(PROFILE_ERROR)?;
        let holder_key_thumbprint = public_key_thumbprint(holder, false)?;
        let issuer_key_thumbprint = public_key_thumbprint(&key.public_jwk, true)?;
        let issuer_jwt_digest =
            marty_oid4vp_contract::managed_status::digest_sd_jwt_issuer_jws(token)
                .map_err(|_| PROFILE_ERROR)?;
        let policy_claims_digest = digest_domain_json(
            "marty.oid4vp/selected-claims/v1",
            &self.policy_claims(claims),
        )
        .map_err(|_| PROFILE_ERROR)?;
        let valid_from_epoch_seconds = issued_at.max(
            claims
                .get("nbf")
                .and_then(Value::as_u64)
                .unwrap_or(issued_at),
        );
        if self.aggregate || subject.is_none() {
            return Ok((
                claims.clone(),
                VerifiedSdJwtDcqlEvidence::Presentation(AuthenticatedSdJwtPresentationEvidence {
                    request: self.clone(),
                    issuer_id: key.issuer_id.clone(),
                    aggregate_issuer: self.aggregate.then(|| AggregateSdJwtIssuer {
                        public_jwk: key.public_jwk.clone(),
                        algorithm: issuer_algorithm.as_str().to_owned(),
                        holder_algorithms: holder_algorithms.to_vec(),
                    }),
                    policy_claims_digest,
                    valid_from_epoch_seconds,
                    expires_at_epoch_seconds: expires_at,
                    holder_proof_issued_at,
                    holder_proof_not_before,
                    holder_proof_expires_at,
                }),
            ));
        }
        let subject = subject.ok_or(PROFILE_ERROR)?;
        let evidence = AuthenticatedSdJwtQueryEvidence {
            contract: "marty.sd-jwt-dcql-query-evidence/v1",
            organization_id: self.organization_id.clone(),
            policy: self.policy.clone(),
            credential_template_id: self.credential_template_id.clone(),
            query_id: self.query_id.clone(),
            query_digest: self.query_digest.clone(),
            response_token_digest: self.response_token_digest.clone(),
            nonce_digest: digest_nonce(&self.nonce).map_err(|_| PROFILE_ERROR)?,
            audience_digest: digest_audience(&self.audience).map_err(|_| PROFILE_ERROR)?,
            issuer_id: key.issuer_id.clone(),
            issuer_scoped_subject_digest: digest_domain_json(
                "marty.oid4vp/issuer-scoped-subject/v1",
                &json!({"issuer_id":key.issuer_id.as_str(), "subject_id":subject}),
            )
            .map_err(|_| PROFILE_ERROR)?,
            holder_key_thumbprint,
            vct: self.vct.clone(),
            issuer_algorithm: issuer_algorithm.as_str().to_owned(),
            matched_claims: self.claims.clone(),
            checked_at_epoch_seconds: self.observed_at.epoch_seconds(),
            observed_at: self.observed_at,
            policy_claims_digest,
            issued_at_epoch_seconds: issued_at,
            valid_from_epoch_seconds,
            expires_at_epoch_seconds: expires_at,
            holder_proof_issued_at,
            holder_proof_not_before,
            holder_proof_expires_at,
            selected_trust_profile_id: self.selected_trust_profile_id,
            expected_trust_profile: self.expected_trust_profile.clone(),
            issuer_key_thumbprint,
            credential_id: claims
                .get("jti")
                .and_then(Value::as_str)
                .filter(|value| bounded_text(value, MAX_IDENTIFIER_BYTES))
                .map(str::to_owned),
            issuer_jwt_digest,
            frozen_haip_digest: self.frozen_haip_digest()?,
        };
        Ok((
            claims.clone(),
            VerifiedSdJwtDcqlEvidence::SubjectBound(evidence),
        ))
    }
}

fn revalidate_sd_jwt_times(
    observation: VerificationObservation,
    checked_at: VerificationObservation,
    valid_from: u64,
    expires_at: u64,
    holder_issued_at: f64,
    holder_not_before: Option<f64>,
    holder_expires_at: Option<f64>,
) -> Result<(), PresentationVerificationError> {
    let now = observation.epoch_seconds();
    if observation.epoch_micros() < checked_at.epoch_micros()
        || now < valid_from
        || now >= expires_at
    {
        return Err(PresentationVerificationError::Failed(
            "PRESENTATION_POLICY.SD_JWT_EXPIRED_DURING_EVALUATION".into(),
        ));
    }
    // Match Core's NumericDate window, including fractional seconds, after
    // all awaited trust/status/policy work for either authenticated proof.
    if !holder_proof_is_live(now, holder_issued_at, holder_not_before, holder_expires_at) {
        return Err(PresentationVerificationError::Failed(
            "PRESENTATION_POLICY.SD_JWT_HOLDER_PROOF_EXPIRED_DURING_EVALUATION".into(),
        ));
    }
    Ok(())
}

fn authenticated_payload(compact_jwt: &str) -> Result<Map<String, Value>, &'static str> {
    let bytes = URL_SAFE_NO_PAD
        .decode(compact_jwt.split('.').nth(1).ok_or(PROFILE_ERROR)?)
        .map_err(|_| PROFILE_ERROR)?;
    serde_json::from_slice::<Value>(&bytes)
        .map_err(|_| PROFILE_ERROR)?
        .as_object()
        .cloned()
        .ok_or(PROFILE_ERROR)
}

fn optional_numeric_date(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<Option<f64>, &'static str> {
    payload
        .get(name)
        .map(|value| {
            value
                .as_f64()
                .filter(|value| value.is_finite())
                .ok_or(PROFILE_ERROR)
        })
        .transpose()
}

fn holder_proof_is_live(
    now: u64,
    issued_at: f64,
    not_before: Option<f64>,
    expires_at: Option<f64>,
) -> bool {
    let now = now as f64;
    issued_at.is_finite()
        && (-60.0..=300.0).contains(&(now - issued_at))
        && not_before.is_none_or(|start| now >= start)
        && expires_at.is_none_or(|end| now < end)
}

fn bounded_text(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value == value.trim()
        && !value.chars().any(char::is_control)
}

/// Select the role algorithm from the governed key, never the wallet header.
fn selected_algorithm(jwk: &Value, issuer: bool) -> Result<SigningAlgorithm, &'static str> {
    let object = jwk.as_object().ok_or(PROFILE_ERROR)?;
    if marty_key_material_policy::private_jwk_members(object)
        .next()
        .is_some()
    {
        return Err("Private key material is forbidden");
    }
    let algorithm = match (jwk["kty"].as_str(), jwk["crv"].as_str()) {
        (Some("EC"), Some("P-256")) => SigningAlgorithm::ES256,
        (Some("OKP"), Some("Ed25519")) => SigningAlgorithm::EdDSA,
        (Some("RSA"), None) if issuer && jwk.get("crv").is_none() => SigningAlgorithm::RS256,
        _ => return Err("SD-JWT key is outside the supported algorithm profile"),
    };
    if object
        .get("alg")
        .is_some_and(|value| value.as_str() != Some(algorithm.as_str()))
    {
        return Err("SD-JWT governed key algorithm is inconsistent");
    }
    Ok(algorithm)
}

/// RFC 7638 uses only the required public members in lexicographic order. The
/// credential worker has already verified the KB-JWT with this issuer-signed key.
fn public_key_thumbprint(jwk: &Value, issuer: bool) -> Result<String, &'static str> {
    let algorithm = selected_algorithm(jwk, issuer)?;
    if issuer && algorithm == SigningAlgorithm::RS256 {
        return marty_oid4vp_contract::trust_authority::issuer_public_key_thumbprint(jwk)
            .map_err(|_| PROFILE_ERROR);
    }
    let members: &[&str] = match algorithm {
        SigningAlgorithm::ES256 => &["crv", "kty", "x", "y"],
        SigningAlgorithm::EdDSA => &["crv", "kty", "x"],
        _ => return Err(PROFILE_ERROR),
    };
    let mut canonical = BTreeMap::new();
    for member in members {
        let value = jwk[*member].as_str().ok_or(PROFILE_ERROR)?;
        if matches!(*member, "x" | "y") {
            let bytes = URL_SAFE_NO_PAD.decode(value).map_err(|_| PROFILE_ERROR)?;
            if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != value {
                return Err(PROFILE_ERROR);
            }
        }
        canonical.insert(*member, value);
    }
    let bytes = serde_json::to_vec(&canonical).map_err(|_| PROFILE_ERROR)?;
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)))
}
