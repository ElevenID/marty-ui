use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use async_trait::async_trait;

use marty_verification::credential_format::{detect_credential_format, DetectedCredentialFormat};
use marty_verification::open_badges::is_retired_ob2;
use mmf_security::{
    CedarConfig, CedarPolicyEngine, CredentialVerificationAuthorizationFacts,
    CredentialVerificationPolicyEngine, CREDENTIAL_VERIFICATION_SCHEMA,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::{
    EvaluatePresentationRequest, PresentationPolicy, PresentationVerificationError,
    PresentationVerificationOrchestrator, VerifiedPolicyMaterial,
};

pub(crate) const OB2_RETIRED: &str =
    "Open Badges 2.0 is retired; request a newly issued Open Badges 3.0 credential";

pub(crate) const MDOC_AUTHENTICATION_DIAGNOSTIC: &str = "mdoc_authentication_diagnostic";

/// Verifier-owned trust profile supplied to native credential kernels.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedTrustProfile {
    pub id: Uuid,
    pub organization_id: Uuid,
    /// The internal trust-profile document contains only public verification
    /// material and governed relationship/lifecycle evidence.
    pub document: Value,
}

/// Public type metadata read from the tenant's controlled template catalog.
/// A request's template ID is never itself evidence of credential membership.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedCredentialTemplate {
    pub id: String,
    pub organization_id: Uuid,
    pub credential_type: String,
    pub vct: Option<String>,
    pub doctype: Option<String>,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedVerificationPolicy {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub revision: String,
    pub cedar_policies: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IssuerTrustEvidence {
    pub verified: bool,
    pub failure_reason: Option<String>,
    pub trust_level: Option<u32>,
    pub compliance_statuses: Vec<String>,
    pub accreditations: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CredentialStatusEvidence {
    pub checked_at_epoch_seconds: Option<u64>,
    pub not_revoked: Option<bool>,
    pub credential_status: Option<String>,
    pub warnings: Vec<String>,
}

/// Missing managed registration is not an observation about an external issuer.
/// For two applicable authorities, denial wins and uncertainty cannot be cleared.
fn combine_status_observations(
    external: CredentialStatusEvidence,
    managed: CredentialStatusEvidence,
) -> CredentialStatusEvidence {
    if managed == CredentialStatusEvidence::default() {
        return external;
    }
    let not_revoked = match (external.not_revoked, managed.not_revoked) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    };
    let credential_status = if external.not_revoked == Some(false) {
        external.credential_status.clone()
    } else if managed.not_revoked == Some(false) || not_revoked == Some(true) {
        managed.credential_status.clone()
    } else {
        Some("UNKNOWN".into())
    };
    let mut warnings = external.warnings;
    warnings.extend(managed.warnings);
    CredentialStatusEvidence {
        checked_at_epoch_seconds: external
            .checked_at_epoch_seconds
            .zip(managed.checked_at_epoch_seconds)
            .map(|(a, b)| a.min(b)),
        not_revoked,
        credential_status,
        warnings,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedIssuerKey {
    /// The authority which authorized this key, before signature verification.
    pub issuer_id: String,
    pub public_jwk: Value,
    pub provenance: IssuerKeyProvenance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IssuerKeyMechanism {
    DidAssertionMethod,
    TrustProfileKey,
}

/// Verifier-owned origin of a selected public key. This alone is not evidence
/// that a credential was signed by the issuer; the kernel adds authentication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerKeyProvenance {
    pub mechanism: IssuerKeyMechanism,
    pub trust_profile_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    pub issuer_organization_id: Option<String>,
    pub source: String,
    pub retrieved_at: Option<String>,
    pub content_sha256: Option<String>,
}

/// Published only after the signature and exact issuer-to-key binding pass.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedIssuerEvidence {
    pub issuer_id: String,
    pub key_id: Option<String>,
    pub algorithm: String,
    pub provenance: IssuerKeyProvenance,
}

impl AuthenticatedIssuerEvidence {
    /// Bounds for the canonical protocol response, independent of trust
    /// acceptance or the algorithms supported by a credential verifier.
    pub(crate) fn satisfies_contract(&self) -> bool {
        let bounded = |value: &str, maximum: usize| {
            !value.is_empty() && value.chars().take(maximum + 1).count() <= maximum
        };
        bounded(&self.issuer_id, 2048)
            && self.key_id.as_deref().is_none_or(|v| bounded(v, 2048))
            && bounded(&self.algorithm, 64)
            && bounded(&self.provenance.source, 256)
            && self
                .provenance
                .issuer_organization_id
                .as_deref()
                .is_none_or(|v| bounded(v, 128))
            && self.provenance.retrieved_at.as_deref().is_none_or(|v| {
                // The producer uses a conservative calendar timestamp profile:
                // T/t separators, nonzero years and seconds below 60. Chrono
                // additionally accepts space separators, year zero and leap seconds.
                v.is_ascii()
                    && v.len() <= 64
                    && matches!(v.as_bytes().get(10), Some(&b'T' | &b't'))
                    && v.get(..4) != Some("0000")
                    && v.get(17..19) != Some("60")
                    && marty_service_contracts::utc_timestamp::parse(v).is_some()
            })
            && self.provenance.content_sha256.as_deref().is_none_or(|v| {
                v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    }
}

#[derive(Clone, PartialEq)]
pub struct CredentialVerificationContext {
    /// Initial verifier-owned observation; request JSON cannot select this clock.
    pub verification_time: time::OffsetDateTime,
    /// Saved/frozen profile plus the orchestrator clock; never caller JSON.
    pub profiled_jwt_vc: Option<crate::ProfiledJwtVcRequest>,
    /// Prepared by the workload transport adapter; caller JSON cannot supply it.
    pub sd_jwt_dcql: Option<crate::SdJwtDcqlRequest>,
    /// Derived from the saved policy, never from caller-supplied context.
    /// A verified presentation need not carry a credential for this obligation.
    pub presentation_only: bool,
    /// Verifier-owned assertion key, separate from trust acceptance. Never copied from request context.
    pub resolved_issuer_key: Option<ResolvedIssuerKey>,
    /// Set only by the deployment adapter, never request JSON or trust profiles.
    pub external_status_fixture_transport: Option<crate::ExternalStatusFixtureTransport>,
    pub format: DetectedCredentialFormat,
    pub token: Value,
    pub nonce: Option<String>,
    pub audience: Option<String>,
    pub verifier_context: Map<String, Value>,
    pub trust_profile: Option<ResolvedTrustProfile>,
}

/// Authenticated material returned by one Rust credential-format kernel.
/// Unverified input is represented explicitly and never supplies claims.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CredentialVerificationEvidence {
    /// Complete native mdoc proof retained across owner/policy awaits.
    #[serde(skip)]
    pub authenticated_mdoc_presentation: Option<crate::AuthenticatedMdocPresentationEvidence>,
    #[serde(skip)]
    pub authenticated_profiled_jwt_vc: Option<crate::AuthenticatedProfiledJwtVcEvidence>,
    /// Set by the native kernel only after verifying an OpenBadge JWT and its bound presentation.
    #[serde(skip)]
    pub(crate) authenticated_open_badge_jwt: bool,
    /// Native query/subject/key evidence has no JSON promotion path.
    #[serde(skip)]
    pub authenticated_sd_jwt_query: Option<crate::AuthenticatedSdJwtQueryEvidence>,
    /// Ordinary DCQL authentication cannot become subject-bound evidence.
    #[serde(skip)]
    pub authenticated_sd_jwt_presentation: Option<crate::AuthenticatedSdJwtPresentationEvidence>,
    pub verified: bool,
    pub failure_reason: Option<String>,
    pub mdoc_authentication_diagnostic:
        Option<marty_oid4vp_contract::MdocAuthenticationDiagnosticV1>,
    pub credential_id: Option<String>,
    /// Comes only from the signed outer `jti` of a valid VC-JWT.
    pub authenticated_outer_jti: Option<String>,
    pub credential_status_ids: Vec<String>,
    /// Independent native external observation; managed status cannot replace it.
    #[serde(skip)]
    pub native_external_status: Option<CredentialStatusEvidence>,
    /// Native status proof expiry; JSON cannot manufacture this authority.
    #[serde(skip)]
    pub external_status_valid_until_epoch_seconds: Option<u64>,
    /// Exact types authenticated by the format kernel: SD-JWT vct, mdoc
    /// docType, or W3C type entries. Never taken from the request or policy.
    pub credential_types: Vec<String>,
    /// Internal authenticated document for exact frozen-query evaluation. It
    /// is never included in the public policy or callback projection.
    pub authenticated_document: Option<Value>,
    pub claims: Map<String, Value>,
    pub issuer_id: Option<String>,
    pub authenticated_issuer: Option<AuthenticatedIssuerEvidence>,
    pub issued_at_epoch_seconds: Option<u64>,
    pub algorithm: Option<String>,
    pub holder_algorithm: Option<String>,
    pub validity_checked: bool,
    pub is_expired: Option<bool>,
    pub warnings: Vec<String>,
    pub presentation_verified: bool,
    pub presentation_count: Option<usize>,
    pub holder_binding_verified: bool,
    pub holder_binding_method: Option<String>,
    pub proof_profile: Option<String>,
    pub challenge_verified: bool,
    pub audience_verified: bool,
    pub replay_check_verified: bool,
    pub proof_epoch_seconds: Option<u64>,
    pub status: CredentialStatusEvidence,
}

impl std::fmt::Debug for CredentialVerificationContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialVerificationContext")
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for CredentialVerificationEvidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialVerificationEvidence")
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
pub trait CredentialVerificationKernel: Send + Sync {
    async fn verify(
        &self,
        context: &CredentialVerificationContext,
    ) -> Result<CredentialVerificationEvidence, PresentationVerificationError>;
}

#[async_trait]
pub trait PresentationTrustResolver: Send + Sync {
    async fn freeze_credential_authority(
        &self,
        _organization_id: Uuid,
        _profile_id: Uuid,
    ) -> Result<
        crate::AuthenticatedOwnerResponse<
            marty_oid4vp_contract::trust_authority::CredentialAuthoritySnapshotV1,
        >,
        PresentationVerificationError,
    > {
        Err(PresentationVerificationError::Unavailable)
    }

    async fn evaluate_credential_authority(
        &self,
        _request: &marty_oid4vp_contract::trust_authority::CredentialTrustEvaluationRequestV1,
    ) -> Result<
        crate::AuthenticatedOwnerResponse<
            marty_oid4vp_contract::trust_authority::CredentialTrustEvaluationResponseV1,
        >,
        PresentationVerificationError,
    > {
        Err(PresentationVerificationError::Unavailable)
    }

    async fn load_profile(
        &self,
        profile_id: Uuid,
        organization_id: Uuid,
    ) -> Result<ResolvedTrustProfile, PresentationVerificationError>;

    async fn evaluate_issuer(
        &self,
        profile: &ResolvedTrustProfile,
        issuer_id: &str,
        format: DetectedCredentialFormat,
    ) -> Result<IssuerTrustEvidence, PresentationVerificationError>;

    async fn load_credential_template(
        &self,
        _template_id: &str,
        _organization_id: Uuid,
    ) -> Result<ResolvedCredentialTemplate, PresentationVerificationError> {
        Err(PresentationVerificationError::Failed(
            "Credential template resolution is unavailable".into(),
        ))
    }

    async fn load_verification_policy(
        &self,
        _policy_set_id: Uuid,
        _organization_id: Uuid,
    ) -> Result<ResolvedVerificationPolicy, PresentationVerificationError> {
        Err(PresentationVerificationError::Failed(
            "Linked credential verification PolicySet is unavailable".into(),
        ))
    }
}

#[async_trait]
pub trait CredentialStatusResolver: Send + Sync {
    async fn observe_managed_status(
        &self,
        _request: &marty_oid4vp_contract::managed_status::ManagedCredentialStatusRequestV1,
    ) -> Result<
        crate::AuthenticatedOwnerResponse<
            marty_oid4vp_contract::managed_status::ManagedCredentialStatusObservationV1,
        >,
        PresentationVerificationError,
    > {
        Err(PresentationVerificationError::Unavailable)
    }

    async fn resolve(
        &self,
        organization_id: Uuid,
        issuer_id: &str,
        credential_ids: &[String],
    ) -> Result<CredentialStatusEvidence, PresentationVerificationError>;
}

type EpochClock = dyn Fn() -> u64 + Send + Sync;
type MicrosecondClock = dyn Fn() -> i64 + Send + Sync;
type ObservationClock =
    dyn Fn() -> Result<VerificationObservation, PresentationVerificationError> + Send + Sync;

/// One Policy-owned clock observation. Native JWT checks use its whole seconds;
/// managed evidence retains the exact microseconds from that same observation.
/// It has no transport or caller-facts constructor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerificationObservation {
    epoch_micros: i64,
}

impl VerificationObservation {
    fn from_epoch_micros(epoch_micros: i64) -> Result<Self, PresentationVerificationError> {
        if epoch_micros <= 0
            || marty_service_contracts::utc_timestamp::from_unix_micros(epoch_micros).is_none()
        {
            return Err(crate::evaluation_validity::invalid());
        }
        Ok(Self { epoch_micros })
    }

    pub(crate) fn epoch_seconds(self) -> u64 {
        // Construction admits only positive, representable microsecond times.
        (self.epoch_micros / 1_000_000) as u64
    }

    pub(crate) fn epoch_micros(self) -> i64 {
        self.epoch_micros
    }
}

/// Converts native cryptographic, trust, and status evidence into the one
/// canonical request accepted by `marty-verification`'s policy kernel.
pub struct VerifiedFactsOrchestrator {
    kernel: Arc<dyn CredentialVerificationKernel>,
    trust: Arc<dyn PresentationTrustResolver>,
    status: Arc<dyn CredentialStatusResolver>,
    clock: Arc<ObservationClock>,
}

/// Keep native authority until all items and profile candidates finish their I/O.
/// This envelope is internal; serialized policy facts cannot manufacture it.
struct VerifiedItem {
    material: VerifiedPolicyMaterial,
    mdoc: Option<RetainedMdocEvaluation>,
    sd_jwt: Option<RetainedSdJwtEvaluation>,
    profiled_jwt_vc: Option<crate::AuthenticatedProfiledJwtVcEvidence>,
    external_status_valid_until_epoch_seconds: Option<u64>,
}

/// Credential-set requests are a distinct authorization profile. Do not allow
/// caller-defined alternatives or derive requiredness from the request.
pub(crate) fn has_dcql_credential_sets(request: &EvaluatePresentationRequest) -> bool {
    request.oid4vp_transport.as_ref().is_some_and(|transport| {
        transport.query_kind == marty_oid4vp_contract::QueryKind::Dcql
            && transport
                .query_document
                .get("credential_sets")
                .is_some_and(|sets| sets.as_array().is_none_or(|sets| !sets.is_empty()))
    })
}

fn independent_optional_association(
    policy: &PresentationPolicy,
    request: &EvaluatePresentationRequest,
) -> Result<Option<marty_oid4vp_contract::AssociatedOid4vpResponse>, PresentationVerificationError>
{
    if !has_dcql_credential_sets(request) {
        return Ok(None);
    }
    let invalid = || failed("Unsupported frozen optional credential-set policy");
    let transport = request.oid4vp_transport.as_ref().ok_or_else(invalid)?;
    if !request.trusted_internal_context
        || !request.context.contains_key("oid4vp_frozen_haip_binding")
        || policy.status != crate::PolicyStatus::Active
        || !policy.holder_binding.required
        || policy.prerequisite_evidence_profile.is_some()
        || transport.credential_authority.is_some()
        || transport
            .query_document
            .as_object()
            .is_none_or(|query| query.len() != 2)
    {
        return Err(invalid());
    }
    transport.validate_transport().map_err(|_| invalid())?;
    let mut slots = Vec::new();
    let queries = transport.query_document["credentials"]
        .as_array()
        .ok_or_else(invalid)?;
    for requirement in requirements(policy) {
        if crate::policy_contract::is_inline_requirement(policy, requirement) {
            return Err(invalid());
        }
        let id = requirement.id.to_string();
        let normalized = crate::normalize_credential_format(&requirement.credential_payload_format);
        let format = if normalized == "SD_JWT_VC" {
            "dc+sd-jwt"
        } else if normalized == "MDOC" {
            "mso_mdoc"
        } else {
            return Err(invalid());
        };
        if !queries.iter().any(|query| {
            query["id"].as_str() == Some(id.as_str()) && query["format"].as_str() == Some(format)
        }) {
            return Err(invalid());
        }
        slots.push((id, requirement.required));
    }
    let direct = slots[..policy.credential_requirements.len()]
        .iter()
        .map(|(id, required)| (id.as_str(), *required))
        .collect::<Vec<_>>();
    let mut members = slots[direct.len()..].iter();
    let mut groups = Vec::new();
    for group in &policy.alternative_requirements {
        let ids = members
            .by_ref()
            .take(group.credential_requirements.len())
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>();
        groups.push(marty_oid4vp_contract::DcqlThresholdGroup {
            minimum: group.min_satisfied,
            ids,
        });
    }
    if groups.is_empty() {
        transport.associate_independent_dcql_response(&direct)
    } else {
        transport.associate_threshold_dcql_response(&direct, &groups)
    }
    .map(Some)
    .map_err(|_| invalid())
}

/// One duplicate-aware association for this evaluation. Never serialized or
/// shared between requests. Association alone does not authenticate a token.
pub(crate) struct PolicyAssociation {
    response: marty_oid4vp_contract::AssociatedOid4vpResponse,
    credential_sets: bool,
    policy_aggregate: bool,
}

impl PolicyAssociation {
    pub(crate) fn resolve(
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
    ) -> Result<Self, PresentationVerificationError> {
        if let Some(response) = independent_optional_association(policy, request)? {
            return Ok(Self {
                response,
                credential_sets: true,
                policy_aggregate: true,
            });
        }
        let transport = request
            .oid4vp_transport
            .as_ref()
            .ok_or(PresentationVerificationError::Unavailable)?;
        let response = transport
            .associate_response()
            .map_err(|_| failed("OID4VP response does not completely match the frozen query"))?;
        Ok(Self {
            policy_aggregate: Self::required_aggregate(policy, request, &response),
            credential_sets: false,
            response,
        })
    }

    pub(crate) fn response(&self) -> &marty_oid4vp_contract::AssociatedOid4vpResponse {
        &self.response
    }

    fn singleton(&self) -> bool {
        !self.credential_sets && self.response.tokens.len() == 1
    }

    fn required_aggregate(
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
        associated: &marty_oid4vp_contract::AssociatedOid4vpResponse,
    ) -> bool {
        let Some(transport) = request.oid4vp_transport.as_ref() else {
            return false;
        };
        transport.query_kind == marty_oid4vp_contract::QueryKind::Dcql
            && request.trusted_internal_context
            && request.context.contains_key("oid4vp_frozen_haip_binding")
            && policy.prerequisite_evidence_profile.is_none()
            && policy.alternative_requirements.is_empty()
            && policy.credential_requirements.len() > 1
            && policy.credential_requirements.len() == associated.tokens.len()
            && policy.credential_requirements.iter().all(|requirement| {
                requirement.required
                    && !crate::policy_contract::is_inline_requirement(policy, requirement)
                    && associated
                        .tokens
                        .iter()
                        .filter(|token| {
                            token.query_id == requirement.id.to_string()
                                && matches!(token.format.as_str(), "mso_mdoc" | "dc+sd-jwt")
                        })
                        .count()
                        == 1
            })
    }
}

/// Only the full frozen worker and final owner refresh can construct this
/// capability. Scope the canonical Core evaluator to the exact query member
/// rather than allowing a matching template to satisfy a different requirement.
pub(crate) struct AuthenticatedFrozenPolicyAggregate {
    binding_digest: String,
    scoped_credentials: Vec<Value>,
    template_ids: BTreeMap<String, String>,
}

impl AuthenticatedFrozenPolicyAggregate {
    fn digest(
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
    ) -> Result<String, PresentationVerificationError> {
        let policy_revision = crate::policy_revision(policy)
            .map_err(|_| PresentationVerificationError::Unavailable)?;
        marty_oid4vp_contract::digest_domain_json(
            "marty.oid4vp/frozen-policy-aggregate/v1",
            &json!({
                "policy_revision": policy_revision,
                "transport": request.oid4vp_transport,
                "vp_token": request.vp_token,
                "nonce": request.nonce,
                "audience": request.audience,
                "trust_profile_id": request.trust_profile_id,
                "trusted_internal_context": request.trusted_internal_context,
                "context": request.context,
            }),
        )
        .map_err(|_| PresentationVerificationError::Unavailable)
    }

    fn from_verified(
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
        association: &PolicyAssociation,
        groups: &[Vec<VerifiedItem>],
    ) -> Result<Self, PresentationVerificationError> {
        let associated = association.response();
        if !association.policy_aggregate || groups.len() != associated.tokens.len() {
            return Err(failed("Frozen aggregate policy binding mismatch"));
        }
        let mut scoped_credentials = Vec::with_capacity(groups.len());
        // Preserve all policy requirements, including optional slots omitted
        // from the authenticated response. Core still evaluates each slot.
        let template_ids = requirements(policy)
            .map(|requirement| {
                (
                    format!("oid4vp-requirement:{}", requirement.id),
                    requirement.credential_template_id.clone(),
                )
            })
            .collect();
        for (token, group) in associated.tokens.iter().zip(groups) {
            let [item] = group.as_slice() else {
                return Err(failed("Ambiguous frozen aggregate policy authority"));
            };
            let requirement = requirements(policy)
                .find(|requirement| requirement.id.to_string() == token.query_id)
                .ok_or_else(|| failed("Frozen aggregate requirement missing"))?;
            let [credential] = item.material.policy_facts["credentials"]
                .as_array()
                .map(Vec::as_slice)
                .ok_or_else(|| failed("Frozen aggregate credential facts missing"))?
            else {
                return Err(failed("Ambiguous frozen aggregate credential facts"));
            };
            if credential["signature_verified"] != true {
                return Err(failed("Frozen aggregate credential not authenticated"));
            }
            let selector = format!("oid4vp-requirement:{}", requirement.id);
            let matches_template = credential["credential_template_ids"]
                .as_array()
                .is_some_and(|ids| {
                    ids.iter()
                        .any(|id| id.as_str() == Some(requirement.credential_template_id.as_str()))
                });
            let mut scoped = credential.clone();
            scoped["credential_template_ids"] = if matches_template {
                json!([selector])
            } else {
                json!([])
            };
            scoped_credentials.push(scoped);
        }
        Ok(Self {
            binding_digest: Self::digest(policy, request)?,
            scoped_credentials,
            template_ids,
        })
    }

    pub(crate) fn scope_for_core(
        &self,
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
        facts: &mut Value,
    ) -> Result<(), PresentationVerificationError> {
        if Self::digest(policy, request)? != self.binding_digest
            || facts["presentation_count"].as_u64() != Some(self.scoped_credentials.len() as u64)
        {
            return Err(failed("Frozen aggregate policy binding mismatch"));
        }
        let mut core_policy = crate::policy_contract::service_policy(policy);
        self.scope_slots(&mut core_policy)?;
        for group in core_policy["alternative_requirements"]
            .as_array_mut()
            .ok_or(PresentationVerificationError::Unavailable)?
        {
            self.scope_slots(group)?;
        }
        // Do not relax this for raw facts, PE, managed prerequisites or a
        // partially authenticated DCQL response.
        core_policy["single_presentation"] = json!(false);
        facts["policy"] = core_policy;
        facts["credentials"] = json!(self.scoped_credentials);
        Ok(())
    }

    fn scope_slots(&self, container: &mut Value) -> Result<(), PresentationVerificationError> {
        let requirements = container["credential_requirements"]
            .as_array_mut()
            .ok_or(PresentationVerificationError::Unavailable)?;
        for requirement in requirements {
            let id = requirement["id"]
                .as_str()
                .ok_or(PresentationVerificationError::Unavailable)?;
            let selector = format!("oid4vp-requirement:{id}");
            if !self.template_ids.contains_key(&selector) {
                return Err(failed("Frozen aggregate requirement missing"));
            }
            requirement["credential_template_id"] = json!(selector);
        }
        Ok(())
    }

    pub(crate) fn restore_projection(
        &self,
        result: &mut Value,
    ) -> Result<(), PresentationVerificationError> {
        let mut remaining = self.template_ids.clone();
        Self::restore_slots(result, &mut remaining)?;
        if let Some(groups) = result.get_mut("alternative_results") {
            for group in groups
                .as_array_mut()
                .ok_or(PresentationVerificationError::Unavailable)?
            {
                Self::restore_slots(group, &mut remaining)?;
            }
        }
        if !remaining.is_empty() {
            return Err(failed("Frozen aggregate result binding mismatch"));
        }
        Ok(())
    }

    fn restore_slots(
        result: &mut Value,
        remaining: &mut BTreeMap<String, String>,
    ) -> Result<(), PresentationVerificationError> {
        let results = result["credential_results"]
            .as_array_mut()
            .ok_or(PresentationVerificationError::Unavailable)?;
        for credential in results {
            let selector = credential["credential_template_id"]
                .as_str()
                .ok_or(PresentationVerificationError::Unavailable)?;
            let template = remaining
                .remove(selector)
                .ok_or_else(|| failed("Frozen aggregate result binding mismatch"))?;
            credential["credential_template_id"] = json!(template);
        }
        Ok(())
    }
}

struct RetainedMdocEvaluation {
    proof: crate::AuthenticatedMdocPresentationEvidence,
    profile: ResolvedTrustProfile,
    policy: marty_verification::certificate_policy::ResolvedCertificatePolicy,
    evidence: CredentialVerificationEvidence,
    issuer_id: String,
    trust: IssuerTrustEvidence,
    authorization: Option<ResolvedVerificationPolicy>,
    started_at: u64,
}

struct RetainedSdJwtEvaluation {
    profile: Option<ResolvedTrustProfile>,
    evidence: CredentialVerificationEvidence,
    issuer_id: String,
    trust: IssuerTrustEvidence,
    authorization: Option<ResolvedVerificationPolicy>,
}

impl VerifiedFactsOrchestrator {
    pub fn new(
        kernel: Arc<dyn CredentialVerificationKernel>,
        trust: Arc<dyn PresentationTrustResolver>,
        status: Arc<dyn CredentialStatusResolver>,
    ) -> Result<Self, PresentationVerificationError> {
        Self::with_microsecond_clock(
            kernel,
            trust,
            status,
            Arc::new(|| {
                marty_service_contracts::utc_timestamp::unix_micros(time::OffsetDateTime::now_utc())
            }),
        )
    }

    pub fn with_clock(
        kernel: Arc<dyn CredentialVerificationKernel>,
        trust: Arc<dyn PresentationTrustResolver>,
        status: Arc<dyn CredentialStatusResolver>,
        clock: Arc<EpochClock>,
    ) -> Result<Self, PresentationVerificationError> {
        Ok(Self {
            kernel,
            trust,
            status,
            clock: Arc::new(move || {
                VerificationObservation::from_epoch_micros(
                    crate::evaluation_validity::seconds_to_micros(clock())?,
                )
            }),
        })
    }

    pub(crate) fn with_microsecond_clock(
        kernel: Arc<dyn CredentialVerificationKernel>,
        trust: Arc<dyn PresentationTrustResolver>,
        status: Arc<dyn CredentialStatusResolver>,
        clock: Arc<MicrosecondClock>,
    ) -> Result<Self, PresentationVerificationError> {
        Ok(Self {
            kernel,
            trust,
            status,
            clock: Arc::new(move || VerificationObservation::from_epoch_micros(clock())),
        })
    }

    async fn verified_material(
        &self,
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
    ) -> Result<VerifiedPolicyMaterial, PresentationVerificationError> {
        // Revalidate saved policies as well as new/activated ones. A signed
        // compliance code cannot stand in for unresolved governance metadata.
        crate::policy_contract::validate_policy(policy)
            .map_err(|error| failed(&error.to_string()))?;
        let profiles = effective_trust_profiles(policy, request)?;
        let association = request
            .oid4vp_transport
            .as_ref()
            .map(|transport| {
                if !request.trusted_internal_context
                    || request.nonce.as_deref() != Some(transport.request_nonce.as_str())
                    || request
                        .audience
                        .as_deref()
                        .filter(|value| !value.is_empty())
                        .is_some_and(|value| value != transport.verifier_client_id)
                {
                    return Err(failed(
                        "OID4VP transport does not match the trusted verifier binding",
                    ));
                }
                PolicyAssociation::resolve(policy, request)
            })
            .transpose()?;
        let associated = association.as_ref().map(PolicyAssociation::response);
        if let (Some(response), Some(transport)) = (associated, request.oid4vp_transport.as_ref()) {
            // Check the original input before expanding it into per-item
            // requests, preserving the native producer's selection fence.
            let selected = if response.presentation_count == 1 {
                response.tokens[0].token.as_str()
            } else {
                transport.vp_token_raw.as_str()
            };
            if canonical_token(&request.vp_token)? != selected {
                return Err(failed(
                    "OID4VP selected presentation does not match the complete response",
                ));
            }
        }
        if associated.is_none()
            && request.trusted_internal_context
            && request.context.get("oid4vp_verifier_context") == Some(&Value::Bool(true))
        {
            return Err(failed(
                "OID4VP verification requires the complete frozen query and response",
            ));
        }
        // Preserve the general Presentation Exchange association path. The
        // sealed frozen aggregate proof is specific to DCQL.
        let is_dcql = request.oid4vp_transport.as_ref().is_some_and(|transport| {
            transport.query_kind == marty_oid4vp_contract::QueryKind::Dcql
        });
        let aggregate_sd_jwt = is_dcql
            && associated.is_some_and(|response| {
                response.tokens.len() > 1
                    && response
                        .tokens
                        .iter()
                        .any(|token| token.format == "dc+sd-jwt")
            });
        let policy_aggregate = association.as_ref().is_some_and(|a| a.policy_aggregate);
        let optional_set = association.as_ref().is_some_and(|a| a.credential_sets);
        if aggregate_sd_jwt && !optional_set {
            let response = associated.ok_or(PresentationVerificationError::Unavailable)?;
            let expected: BTreeSet<_> = policy
                .credential_requirements
                .iter()
                .map(|requirement| requirement.id.to_string())
                .collect();
            let answered: BTreeSet<_> = response
                .tokens
                .iter()
                .map(|token| token.query_id.clone())
                .collect();
            if expected != answered || policy.prerequisite_evidence_profile.is_some() {
                return Err(failed(
                    "Aggregate SD-JWT response does not match the saved requirements",
                ));
            }
        }
        let items: Vec<_> = match associated {
            Some(response) => response
                .tokens
                .iter()
                .map(|item| (Value::String(item.token.clone()), Some(item)))
                .collect(),
            None => vec![(request.vp_token.clone(), None)],
        };
        if items.len().saturating_mul(profiles.len()) > marty_oid4vp_contract::MAX_CREDENTIALS {
            return Err(failed(
                "OID4VP credential and Trust Profile combination exceeds the verification bound",
            ));
        }
        let mut templates = BTreeMap::new();
        let mut groups = Vec::new();
        for (token, selection) in items {
            let mut item_request = request.clone();
            item_request.vp_token = token;
            let mut group = Vec::new();
            let item_profiles = if aggregate_sd_jwt || policy_aggregate {
                let selection = selection.ok_or(PresentationVerificationError::Unavailable)?;
                let requirement = requirements(policy)
                    .find(|requirement| requirement.id.to_string() == selection.query_id)
                    .ok_or_else(|| failed("Aggregate query has no saved requirement"))?;
                vec![requirement.trust_profile_id.or(policy.trust_profile_id)]
            } else {
                profiles.clone()
            };
            for profile_id in &item_profiles {
                group.push(
                    self.verified_item(
                        policy,
                        &item_request,
                        *profile_id,
                        selection,
                        association.as_ref(),
                        &mut templates,
                    )
                    .await?,
                );
            }
            groups.push(group);
        }
        let presentation_count = associated.map(|response| response.presentation_count);
        let frozen_set = association
            .as_ref()
            .map(|response| frozen_credential_set_request(policy, request, response, &groups))
            .transpose()?
            .flatten();
        if (aggregate_sd_jwt || optional_set) && frozen_set.is_none() {
            return Err(failed(
                "Aggregate SD-JWT requires a complete frozen HAIP proof",
            ));
        }
        let full_frozen_proof = frozen_set.is_some();
        if let Some(proof) = frozen_set {
            if !crate::oid4vcgo_proof::verify_frozen_credential_set(proof).await? {
                return Err(failed("Full frozen HAIP credential response rejected"));
            }
        }
        self.finalize_combined_items(policy, &mut groups, optional_set)
            .await?;
        let authenticated_frozen_aggregate = if policy_aggregate && full_frozen_proof {
            Some(AuthenticatedFrozenPolicyAggregate::from_verified(
                policy,
                request,
                association
                    .as_ref()
                    .ok_or(PresentationVerificationError::Unavailable)?,
                &groups,
            )?)
        } else {
            None
        };
        let mut material = combine_verified_material(
            groups
                .into_iter()
                .map(|group| group.into_iter().map(|item| item.material).collect())
                .collect(),
            presentation_count,
            optional_set,
        );
        material.authenticated_frozen_aggregate = authenticated_frozen_aggregate;
        Ok(material)
    }

    async fn finalize_combined_items(
        &self,
        presentation_policy: &PresentationPolicy,
        groups: &mut [Vec<VerifiedItem>],
        force_refresh: bool,
    ) -> Result<(), PresentationVerificationError> {
        // A legacy singleton finishes with its own owner refresh and clock.
        // A selective aggregate still needs an observation after the full proof.
        if (!force_refresh && groups.iter().map(Vec::len).sum::<usize>() <= 1)
            || !groups
                .iter()
                .flatten()
                .any(|item| item.mdoc.is_some() || item.sd_jwt.is_some())
        {
            return Ok(());
        }
        let mut profiles = BTreeMap::new();
        let mut authorizations = BTreeMap::new();
        for retained in groups
            .iter()
            .flatten()
            .filter_map(|item| item.mdoc.as_ref())
        {
            let key = (retained.profile.id, retained.profile.organization_id);
            if profiles
                .insert(key, retained.profile.clone())
                .is_some_and(|previous| previous != retained.profile)
            {
                return Err(failed("PRESENTATION_POLICY.MDOC_AUTHORITY_CHANGED"));
            }
            if let Some(authorization) = retained.authorization.as_ref() {
                let key = (authorization.id, authorization.organization_id);
                if authorizations
                    .insert(key, authorization.clone())
                    .is_some_and(|previous| previous != *authorization)
                {
                    return Err(failed("PRESENTATION_POLICY.MDOC_AUTHORIZATION_CHANGED"));
                }
            }
        }
        for retained in groups
            .iter()
            .flatten()
            .filter_map(|item| item.sd_jwt.as_ref())
        {
            if let Some(profile) = retained.profile.as_ref() {
                let key = (profile.id, profile.organization_id);
                if profiles
                    .insert(key, profile.clone())
                    .is_some_and(|previous| previous != *profile)
                {
                    return Err(failed("PRESENTATION_POLICY.SD_JWT_AUTHORITY_CHANGED"));
                }
            }
            if let Some(authorization) = retained.authorization.as_ref() {
                let key = (authorization.id, authorization.organization_id);
                if authorizations
                    .insert(key, authorization.clone())
                    .is_some_and(|previous| previous != *authorization)
                {
                    return Err(failed("PRESENTATION_POLICY.SD_JWT_AUTHORIZATION_CHANGED"));
                }
            }
        }
        for ((id, organization), frozen) in profiles {
            if self.trust.load_profile(id, organization).await? != frozen {
                return Err(failed("PRESENTATION_POLICY.MDOC_AUTHORITY_CHANGED"));
            }
        }
        for ((id, organization), frozen) in authorizations {
            if self
                .trust
                .load_verification_policy(id, organization)
                .await?
                != frozen
            {
                return Err(failed("PRESENTATION_POLICY.MDOC_AUTHORIZATION_CHANGED"));
            }
        }
        // No awaits follow this observation: every retained native proof and
        // status observation is checked at the same final decision time.
        let observation = (self.clock)()?;
        let now = observation.epoch_seconds();
        let upper = now
            .checked_add(1)
            .and_then(|value| i64::try_from(value).ok())
            .and_then(|value| marty_service_contracts::utc_timestamp::from_unix_parts(value, 0))
            .ok_or(PresentationVerificationError::Unavailable)?;
        for item in groups.iter_mut().flatten() {
            let accepted = item.material.policy_facts["credentials"]
                .as_array()
                .is_some_and(|credentials| {
                    credentials
                        .iter()
                        .any(|credential| credential["signature_verified"] == true)
                });
            if item.mdoc.is_none() && accepted {
                // Mixed-format facts may share the final clock only when their
                // existing native proof can establish validity at that clock.
                let mut revalidated = false;
                if let Some(query) = item.material.authenticated_sd_jwt_query.as_mut() {
                    query.revalidate_at(observation)?;
                    revalidated = true;
                }
                if let Some(presentation) = item.material.authenticated_sd_jwt_presentation.as_mut()
                {
                    presentation.revalidate_at(observation)?;
                    revalidated = true;
                }
                if let Some(profile) = item.profiled_jwt_vc.as_ref() {
                    profile.revalidate_at(now)?;
                    revalidated = true;
                }
                if !revalidated {
                    return Err(failed(
                        "PRESENTATION_POLICY.COMBINED_LIVE_PROOF_REQUIRED: combined evaluation requires retained native validity evidence for every accepted item",
                    ));
                }
                if item
                    .external_status_valid_until_epoch_seconds
                    .is_some_and(|until| now >= until)
                {
                    return Err(failed("PRESENTATION_POLICY.EXTERNAL_STATUS_NOT_VALID"));
                }
            }
            if let Some(retained) = item.sd_jwt.as_ref() {
                if retained.trust.verified
                    && retained.profile.as_ref().is_some_and(|profile| {
                        !crate::control_plane::evaluate_issuer_document(
                            &profile.document,
                            &retained.issuer_id,
                            DetectedCredentialFormat::SdJwt,
                            upper,
                        )
                        .verified
                    })
                {
                    return Err(failed("PRESENTATION_POLICY.SD_JWT_AUTHORITY_NOT_CURRENT"));
                }
                let credential = item.material.policy_facts["credentials"]
                    .as_array_mut()
                    .and_then(|credentials| credentials.first_mut())
                    .ok_or(PresentationVerificationError::Unavailable)?;
                credential["external_authorization"] = retained
                    .authorization
                    .as_ref()
                    .map(|authorization| {
                        configured_authorization(
                            authorization,
                            presentation_policy,
                            DetectedCredentialFormat::SdJwt,
                            &retained.evidence,
                            &retained.trust,
                            &retained.issuer_id,
                            now,
                        )
                    })
                    .transpose()?
                    .unwrap_or(Value::Null);
            }
            if let Some(retained) = item.mdoc.as_mut() {
                if item.material.policy_facts["evaluation_time_epoch_seconds"]
                    .as_u64()
                    .is_none_or(|previous| previous > now)
                {
                    return Err(PresentationVerificationError::Unavailable);
                }
                retained.proof.revalidate_at(now)?;
                if !crate::control_plane::evaluate_issuer_document(
                    &retained.profile.document,
                    &retained.issuer_id,
                    DetectedCredentialFormat::Mdoc,
                    upper,
                )
                .verified
                {
                    return Err(failed("PRESENTATION_POLICY.MDOC_AUTHORITY_NOT_CURRENT"));
                }
                crate::certificate_policy::expire_cached_clear_status(
                    &retained.policy,
                    &mut retained.evidence.status,
                    retained.started_at,
                    now,
                );
                if retained.evidence.status.not_revoked == Some(true)
                    && retained
                        .evidence
                        .external_status_valid_until_epoch_seconds
                        .is_some_and(|until| now >= until)
                {
                    retained.evidence.status.not_revoked = None;
                    retained.evidence.status.credential_status = Some("UNKNOWN".into());
                    retained.evidence.status.warnings.push(
                        "External credential status expired during combined evaluation".into(),
                    );
                }
                crate::certificate_policy::enforce_credential_status(
                    &retained.policy,
                    &mut retained.evidence,
                );
                let credential = item.material.policy_facts["credentials"]
                    .as_array_mut()
                    .and_then(|credentials| credentials.first_mut())
                    .ok_or(PresentationVerificationError::Unavailable)?;
                credential["signature_verified"] = json!(retained.evidence.verified);
                credential["signature_failure_reason"] = json!(retained.evidence.failure_reason);
                credential["not_revoked"] = json!(retained.evidence.status.not_revoked);
                credential["credential_status"] = json!(normalized_status(
                    retained.evidence.status.credential_status.as_deref(),
                ));
                if !retained.evidence.verified {
                    credential["claims"] = json!({});
                    item.material.certificate_policy_bindings.clear();
                }
                let warnings = credential["warnings"]
                    .as_array_mut()
                    .ok_or(PresentationVerificationError::Unavailable)?;
                for warning in &retained.evidence.status.warnings {
                    let warning = json!(warning);
                    if !warnings.contains(&warning) {
                        warnings.push(warning);
                    }
                }
                credential["external_authorization"] = retained
                    .authorization
                    .as_ref()
                    .map(|authorization| {
                        configured_authorization(
                            authorization,
                            presentation_policy,
                            DetectedCredentialFormat::Mdoc,
                            &retained.evidence,
                            &retained.trust,
                            &retained.issuer_id,
                            now,
                        )
                    })
                    .transpose()?
                    .unwrap_or(Value::Null);
            }
            item.material.policy_facts["evaluation_time_epoch_seconds"] = json!(now);
        }
        Ok(())
    }

    async fn verified_item(
        &self,
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
        profile_id: Option<Uuid>,
        selection: Option<&marty_oid4vp_contract::AssociatedResponseToken>,
        association: Option<&PolicyAssociation>,
        templates: &mut BTreeMap<String, ResolvedCredentialTemplate>,
    ) -> Result<VerifiedItem, PresentationVerificationError> {
        let token = canonical_token(&request.vp_token)?;
        let prepared_at = (self.clock)()?;
        let profiled_jwt_vc =
            crate::ProfiledJwtVcRequest::prepare(policy, request, || prepared_at.epoch_seconds())?;
        let format = if profiled_jwt_vc.is_some() {
            DetectedCredentialFormat::W3cVc
        } else {
            credential_format_for_token(&token)
        };
        if format == DetectedCredentialFormat::Unknown {
            let reason = if is_retired_ob2(&request.vp_token)
                || request.vp_token.get("assertion").is_some()
            {
                OB2_RETIRED
            } else {
                "Unsupported or malformed credential presentation"
            };
            return Ok(VerifiedItem {
                material: VerifiedPolicyMaterial::facts_only(rejected_facts(
                    policy,
                    "unknown",
                    reason,
                    prepared_at.epoch_seconds(),
                    policy.trust_profile_id.is_none() && request.trust_profile_id.is_none(),
                )),
                mdoc: None,
                sd_jwt: None,
                profiled_jwt_vc: None,
                external_status_valid_until_epoch_seconds: None,
            });
        }

        let sd_jwt_dcql =
            crate::SdJwtDcqlRequest::prepare(policy, request, format, prepared_at, association)?;
        let presentation_only = is_presentation_only(policy);
        let trust_profile = match profile_id {
            Some(profile_id) if policy.prerequisite_evidence_profile.is_some() => {
                let authority = request
                    .oid4vp_transport
                    .as_ref()
                    .and_then(|transport| transport.credential_authority.as_ref())
                    .ok_or_else(|| {
                        PresentationVerificationError::Failed(
                            "PRESENTATION_POLICY.MANAGED_AUTHORITY_SNAPSHOT_REQUIRED".into(),
                        )
                    })?;
                Some(ResolvedTrustProfile {
                    id: profile_id,
                    organization_id: policy.organization_id,
                    document: serde_json::to_value(&authority.basis)
                        .map_err(|_| PresentationVerificationError::Unavailable)?,
                })
            }
            Some(profile_id) => {
                let profile = self
                    .trust
                    .load_profile(profile_id, policy.organization_id)
                    .await?;
                if profile.id != profile_id || profile.organization_id != policy.organization_id {
                    return Err(PresentationVerificationError::Failed(
                        "Trust Profile identity or organization did not match the verifier request"
                            .into(),
                    ));
                }
                Some(profile)
            }
            None => None,
        };
        let requires_bound_presentation = policy.holder_binding.required
            || format == DetectedCredentialFormat::Mdoc
            || request.context.get("oid4vp_verifier_context") == Some(&Value::Bool(true));
        let challenge_required = freshness_flag(policy, "challenge_required");
        let audience_required = freshness_flag(policy, "audience_binding_required");

        let transport = request.oid4vp_transport.as_ref();
        let context = CredentialVerificationContext {
            verification_time: marty_service_contracts::utc_timestamp::from_unix_micros(
                prepared_at.epoch_micros(),
            )
            .ok_or(PresentationVerificationError::Unavailable)?,
            profiled_jwt_vc: profiled_jwt_vc.clone(),
            sd_jwt_dcql: sd_jwt_dcql.clone(),
            presentation_only,
            resolved_issuer_key: None,
            external_status_fixture_transport: None,
            format,
            token: request.vp_token.clone(),
            nonce: sd_jwt_dcql
                .as_ref()
                .map(|query| query.nonce().to_owned())
                .or_else(|| transport.map(|value| value.request_nonce.clone()))
                .or_else(|| {
                    (requires_bound_presentation && challenge_required)
                        .then(|| request.nonce.clone())
                        .flatten()
                }),
            audience: sd_jwt_dcql
                .as_ref()
                .map(|query| query.audience().to_owned())
                .or_else(|| transport.map(|value| value.verifier_client_id.clone()))
                .or_else(|| {
                    (requires_bound_presentation && audience_required)
                        .then(|| request.audience.clone())
                        .flatten()
                }),
            verifier_context: request.context.clone(),
            trust_profile: trust_profile.clone(),
        };
        let resolved_certificate_policy = trust_profile
            .as_ref()
            .filter(|profile| {
                format == DetectedCredentialFormat::Mdoc
                    && crate::certificate_policy::has_certificate_sources(profile)
            })
            .map(crate::certificate_policy::resolve)
            .transpose()?;
        let certificate_policy_binding = resolved_certificate_policy
            .as_ref()
            .map(crate::certificate_policy::binding)
            .transpose()?;
        if let Some(transport) = request.oid4vp_transport.as_ref() {
            if let Some(binding) = certificate_policy_binding.as_ref() {
                if !transport.certificate_policy_bindings.contains(binding) {
                    return Err(PresentationVerificationError::Failed(
                        "PRESENTATION_POLICY.CERTIFICATE_POLICY_CHANGED: start a new Flow session"
                            .into(),
                    ));
                }
            }
        }
        let mut evidence = self.kernel.verify(&context).await?;
        // A saved credential set always goes through the complete set verifier,
        // including a selection with only one token.
        let frozen_mdoc = if evidence.verified && format == DetectedCredentialFormat::Mdoc {
            frozen_mdoc_request(
                request,
                selection.filter(|_| association.is_some_and(PolicyAssociation::singleton)),
                resolved_certificate_policy.as_ref(),
                &evidence,
                &token,
            )?
        } else {
            None
        };
        if let Some(proof) = frozen_mdoc {
            if !crate::oid4vcgo_proof::verify_frozen_credential_set(proof).await? {
                evidence.verified = false;
                evidence.failure_reason = Some("Full frozen HAIP mdoc proof rejected".into());
                evidence.presentation_verified = false;
                evidence.holder_binding_verified = false;
                evidence.challenge_verified = false;
                evidence.audience_verified = false;
                evidence.replay_check_verified = false;
            }
        }
        let profile_matches = match (&profiled_jwt_vc, &evidence.authenticated_profiled_jwt_vc) {
            (Some(request), Some(authenticated)) => context
                .token
                .as_str()
                .is_some_and(|raw| authenticated.matches(request, raw, &evidence)),
            (Some(_), None) => !evidence.verified,
            (None, None) => true,
            (None, Some(_)) => false,
        };
        if !profile_matches {
            return Err(failed("Authenticated JWT-VC profile evidence mismatch"));
        }
        let authenticated_query = match (
            &sd_jwt_dcql,
            &evidence.authenticated_sd_jwt_query,
            &evidence.authenticated_sd_jwt_presentation,
        ) {
            (Some(prepared), Some(authenticated), None) => Some((
                prepared.matches_evidence(authenticated)
                    && authenticated.matches_claims(&evidence.claims),
                authenticated.issuer_id(),
            )),
            (Some(prepared), None, Some(authenticated)) => Some((
                policy.prerequisite_evidence_profile.is_none()
                    && prepared.matches_presentation(authenticated)
                    && authenticated.matches_claims(&evidence.claims),
                authenticated.issuer_id(),
            )),
            _ => None,
        };
        let query_evidence_matches = match authenticated_query {
            Some((matches, issuer_id)) => {
                matches
                    && evidence.issuer_id.as_deref() == Some(issuer_id)
                    && evidence
                        .authenticated_issuer
                        .as_ref()
                        .is_some_and(|issuer| {
                            issuer.issuer_id == issuer_id
                                && issuer.provenance.trust_profile_id
                                    == context.trust_profile.as_ref().map(|profile| profile.id)
                                && issuer.provenance.organization_id
                                    == context
                                        .trust_profile
                                        .as_ref()
                                        .map(|profile| profile.organization_id)
                        })
                    && evidence.verified
                    && evidence.holder_binding_verified
                    && evidence.challenge_verified
                    && evidence.audience_verified
            }
            None => {
                evidence.authenticated_sd_jwt_query.is_none()
                    && evidence.authenticated_sd_jwt_presentation.is_none()
                    && (sd_jwt_dcql.is_none() || !evidence.verified)
            }
        };
        if !query_evidence_matches {
            return Err(PresentationVerificationError::Failed(
                "PRESENTATION_POLICY.AUTHENTICATED_QUERY_EVIDENCE_MISMATCH".into(),
            ));
        }
        // The opaque SD-JWT/DCQL producer owns its stricter singleton profile;
        // other formats/queries use the shared authenticated-query adapter.
        if sd_jwt_dcql.is_none() {
            if let (Some(transport), Some(selection)) = (transport, selection) {
                if !crate::response_association::matches_query(
                    transport, selection, format, &evidence,
                ) {
                    evidence.verified = false;
                    evidence.failure_reason = Some(
                        "Authenticated credential does not satisfy its frozen OID4VP query".into(),
                    );
                    evidence.presentation_verified = false;
                    evidence.holder_binding_verified = false;
                    evidence.challenge_verified = false;
                    evidence.audience_verified = false;
                    evidence.replay_check_verified = false;
                }
            }
        }
        apply_trusted_oid4vp_context(policy, request, &mut evidence);
        let authenticated_outer_jti = if evidence.verified && !presentation_only {
            evidence.authenticated_outer_jti.clone()
        } else {
            None
        };
        if !evidence.verified {
            evidence.claims.clear();
            evidence.credential_types.clear();
            evidence.authenticated_document = None;
            evidence.issuer_id = None;
            evidence.authenticated_issuer = None;
            evidence.authenticated_sd_jwt_query = None;
            evidence.authenticated_sd_jwt_presentation = None;
            evidence.authenticated_profiled_jwt_vc = None;
            evidence.authenticated_mdoc_presentation = None;
        }

        // Keep independent authorities separate until every lookup has completed.
        let mut external_status = evidence.native_external_status.take();
        if external_status.is_some() {
            evidence.status = CredentialStatusEvidence::default();
        }

        let mut authenticated_sd_jwt_query = evidence.authenticated_sd_jwt_query.clone();
        let mut authenticated_sd_jwt_presentation =
            evidence.authenticated_sd_jwt_presentation.clone();

        let authenticated_issuer = if evidence.verified && !presentation_only {
            evidence.authenticated_issuer.clone()
        } else {
            None
        };

        let issuer_id = authenticated_issuer
            .as_ref()
            .map(|issuer| issuer.issuer_id.as_str())
            .or(evidence.issuer_id.as_deref())
            .filter(|issuer| !issuer.trim().is_empty())
            .unwrap_or("unknown")
            .to_string();
        let mut owner_observations = None;
        let trust = match (&trust_profile, evidence.verified, issuer_id.as_str()) {
            (Some(_), true, _) if policy.prerequisite_evidence_profile.is_some() => {
                let query = authenticated_sd_jwt_query.as_ref().ok_or_else(|| {
                    PresentationVerificationError::Failed(
                        "PRESENTATION_POLICY.MANAGED_AUTHORITY_BINDING_INVALID".into(),
                    )
                })?;
                let (trust_request, status_request) = query.authority_requests()?;
                let authenticated_assessment = self
                    .trust
                    .evaluate_credential_authority(&trust_request)
                    .await?;
                let authenticated_observation =
                    self.status.observe_managed_status(&status_request).await?;
                let assessment = authenticated_assessment.response();
                let observation = authenticated_observation.response();
                let trusted =
                    assessment.outcome == marty_oid4vp_contract::EvidenceCheckOutcome::Passed;
                let trust = IssuerTrustEvidence {
                    verified: trusted,
                    failure_reason: (!trusted).then(|| assessment.reason_code.clone()),
                    trust_level: assessment.trust_level,
                    compliance_statuses: assessment.compliance_statuses.clone(),
                    accreditations: assessment.accreditations.clone(),
                };
                use marty_oid4vp_contract::managed_status::ManagedCredentialStatusState;
                evidence.status = CredentialStatusEvidence {
                    checked_at_epoch_seconds: u64::try_from(observation.checked_at_epoch_seconds)
                        .ok(),
                    not_revoked: Some(observation.state == ManagedCredentialStatusState::Active),
                    credential_status: Some(
                        match observation.state {
                            ManagedCredentialStatusState::Active => "active",
                            ManagedCredentialStatusState::Suspended => "suspended",
                            ManagedCredentialStatusState::Revoked => "revoked",
                        }
                        .into(),
                    ),
                    warnings: Vec::new(),
                };
                owner_observations = Some((authenticated_assessment, authenticated_observation));
                trust
            }
            (Some(profile), true, issuer) if issuer != "unknown" => {
                self.trust.evaluate_issuer(profile, issuer, format).await?
            }
            (Some(_), _, _) => IssuerTrustEvidence {
                verified: false,
                failure_reason: Some(if evidence.verified {
                    "Issuer identity was unavailable from the verified credential".into()
                } else {
                    "Issuer trust was not evaluated for an unverified credential".into()
                }),
                ..Default::default()
            },
            (None, _, _) => IssuerTrustEvidence {
                verified: true,
                ..Default::default()
            },
        };

        // A trusted mDL issuer certificate says nothing about the status of
        // this credential. Only credential-specific status evidence may set
        // not_revoked; policies requiring it fail closed when none is present.
        if !presentation_only
            && policy.prerequisite_evidence_profile.is_none()
            && evidence.verified
            && evidence.status.checked_at_epoch_seconds.is_none()
            && !evidence.credential_status_ids.is_empty()
            && issuer_id != "unknown"
        {
            evidence.status = self
                .status
                .resolve(
                    policy.organization_id,
                    &issuer_id,
                    &evidence.credential_status_ids,
                )
                .await?;
        }

        let matched_templates = if evidence.verified && !presentation_only {
            self.matching_template_ids(policy, format, &evidence.credential_types, templates)
                .await?
        } else {
            Vec::new()
        };
        let configured_policy = if presentation_only {
            None
        } else {
            self.load_configured_authorization(policy, trust_profile.as_ref())
                .await?
        };
        // A native mdoc's trust roots are owner state, not a timeless key hint.
        // Refresh after status/policy awaits and reject any snapshot change.
        if evidence.authenticated_mdoc_presentation.is_some()
            || certificate_policy_binding.is_some()
        {
            let frozen = trust_profile
                .as_ref()
                .ok_or(PresentationVerificationError::Unavailable)?;
            let current = self
                .trust
                .load_profile(frozen.id, policy.organization_id)
                .await?;
            if current != *frozen {
                return Err(PresentationVerificationError::Failed(
                    "PRESENTATION_POLICY.MDOC_AUTHORITY_CHANGED".into(),
                ));
            }
        }
        // Include every metadata/policy await in the native proof's validity
        // window; resolution must not extend the credential or holder proof.
        let evaluation_observation = (self.clock)()?;
        let evaluation_time = evaluation_observation.epoch_seconds();
        if let Some(certificate_policy) = resolved_certificate_policy.as_ref() {
            crate::certificate_policy::expire_cached_clear_status(
                certificate_policy,
                &mut evidence.status,
                prepared_at.epoch_seconds(),
                evaluation_time,
            );
            if let Some(external) = external_status.as_mut() {
                crate::certificate_policy::expire_cached_clear_status(
                    certificate_policy,
                    external,
                    prepared_at.epoch_seconds(),
                    evaluation_time,
                );
            }
        }
        if evidence
            .external_status_valid_until_epoch_seconds
            .is_some_and(|until| evaluation_time >= until)
        {
            if let Some(external) = external_status.as_mut() {
                external.not_revoked = None;
                external.credential_status = Some("UNKNOWN".into());
                external
                    .warnings
                    .push("External credential status expired during evaluation".into());
            }
        }
        let mut external_status_valid_until_epoch_micros = None;
        if let Some(external) = external_status {
            // A prerequisite capability must not escape an unresolved or denied
            // declared external status through an ACTIVE managed observation.
            if owner_observations.is_some() {
                let invalid_external_status = || {
                    PresentationVerificationError::Failed(
                        "PRESENTATION_POLICY.EXTERNAL_STATUS_NOT_VALID".into(),
                    )
                };
                let checked_at = external
                    .checked_at_epoch_seconds
                    .filter(|checked_at| {
                        *checked_at <= evaluation_time
                            && crate::evaluation_validity::seconds_to_micros(*checked_at).is_ok()
                    })
                    .ok_or_else(invalid_external_status)?;
                let mut deadline = evidence
                    .external_status_valid_until_epoch_seconds
                    .and_then(|until| crate::evaluation_validity::seconds_to_micros(until).ok())
                    .ok_or_else(invalid_external_status)?;
                if let Some(grace) = policy
                    .freshness
                    .as_ref()
                    .and_then(|freshness| freshness.revocation_grace_seconds)
                {
                    let freshness_deadline = checked_at
                        .checked_add(grace)
                        .and_then(|until| crate::evaluation_validity::seconds_to_micros(until).ok())
                        .ok_or_else(invalid_external_status)?;
                    deadline = deadline.min(freshness_deadline);
                }
                if external.not_revoked != Some(true)
                    || deadline <= evaluation_observation.epoch_micros()
                {
                    return Err(invalid_external_status());
                }
                // This proof remains an independent lifetime constraint after
                // evaluation, through Flow evidence and issuance consumption.
                // Apply freshness to this native observation too; combining it
                // with a newer managed observation must not renew its age.
                external_status_valid_until_epoch_micros = Some(deadline);
            }
            evidence.status = combine_status_observations(external, evidence.status);
        }
        if let Some(certificate_policy) = resolved_certificate_policy.as_ref() {
            crate::certificate_policy::enforce_credential_status(certificate_policy, &mut evidence);
        }
        if let Some(proof) = evidence.authenticated_mdoc_presentation.as_ref() {
            proof.revalidate_at(evaluation_time)?;
            let frozen = trust_profile
                .as_ref()
                .ok_or(PresentationVerificationError::Unavailable)?;
            let upper = evaluation_time
                .checked_add(1)
                .and_then(|now| i64::try_from(now).ok())
                .and_then(|now| marty_service_contracts::utc_timestamp::from_unix_parts(now, 0))
                .ok_or(PresentationVerificationError::Unavailable)?;
            if !crate::control_plane::evaluate_issuer_document(
                &frozen.document,
                &issuer_id,
                format,
                upper,
            )
            .verified
            {
                return Err(PresentationVerificationError::Failed(
                    "PRESENTATION_POLICY.MDOC_AUTHORITY_NOT_CURRENT".into(),
                ));
            }
        }
        if let Some(query) = authenticated_sd_jwt_query.as_mut() {
            query.revalidate_at(evaluation_observation)?;
        }
        if let Some(presentation) = authenticated_sd_jwt_presentation.as_mut() {
            presentation.revalidate_at(evaluation_observation)?;
        }
        if let Some(profile) = evidence.authenticated_profiled_jwt_vc.as_ref() {
            profile.revalidate_at(evaluation_time)?;
        }
        let external_authorization = configured_policy
            .as_ref()
            .map(|resolved| {
                configured_authorization(
                    resolved,
                    policy,
                    format,
                    &evidence,
                    &trust,
                    &issuer_id,
                    evaluation_time,
                )
            })
            .transpose()?
            .unwrap_or(Value::Null);
        let managed_credential_authority =
            match (authenticated_sd_jwt_query.as_ref(), owner_observations) {
                (Some(query), Some((trust, status))) => Some(
                    crate::VerifiedManagedCredentialAuthority::from_owner_observations(
                        query, trust, status,
                    )?,
                ),
                (_, None) => None,
                (None, Some(_)) => return Err(PresentationVerificationError::Unavailable),
            };
        let mdoc_authentication_diagnostic =
            if !presentation_only && format == DetectedCredentialFormat::Mdoc {
                evidence.mdoc_authentication_diagnostic.clone()
            } else {
                None
            };
        let retained_mdoc = if evidence.verified {
            evidence
                .authenticated_mdoc_presentation
                .as_ref()
                .map(|proof| {
                    Ok::<_, PresentationVerificationError>(RetainedMdocEvaluation {
                        proof: proof.clone(),
                        profile: trust_profile
                            .clone()
                            .ok_or(PresentationVerificationError::Unavailable)?,
                        policy: resolved_certificate_policy
                            .clone()
                            .ok_or(PresentationVerificationError::Unavailable)?,
                        evidence: evidence.clone(),
                        issuer_id: issuer_id.clone(),
                        trust: trust.clone(),
                        authorization: configured_policy.clone(),
                        started_at: prepared_at.epoch_seconds(),
                    })
                })
                .transpose()?
        } else {
            None
        };
        let retained_sd_jwt = if evidence.verified
            && authenticated_sd_jwt_presentation
                .as_ref()
                .is_some_and(|proof| proof.is_aggregate())
        {
            Some(RetainedSdJwtEvaluation {
                profile: trust_profile.clone(),
                evidence: evidence.clone(),
                issuer_id: issuer_id.clone(),
                trust: trust.clone(),
                authorization: configured_policy.clone(),
            })
        } else {
            None
        };
        let retained_profiled_jwt_vc = evidence.authenticated_profiled_jwt_vc.clone();
        let native_external_status_deadline = evidence.external_status_valid_until_epoch_seconds;
        let policy_format = verified_policy_format(policy, format, &evidence, &matched_templates);
        // This records an applied, authenticated certificate policy. A planned
        // profile resolution on a rejected kernel result is not proof evidence.
        let certificate_policy_bindings = if evidence.verified {
            certificate_policy_binding.into_iter().collect()
        } else {
            Vec::new()
        };
        let mut warnings = evidence.warnings;
        warnings.extend(evidence.status.warnings.clone());
        if !evidence.verified {
            warnings.push(format!(
                "Verifier denied credential: {}",
                evidence
                    .failure_reason
                    .as_deref()
                    .unwrap_or("Credential verification failed")
            ));
        }
        if let Some(reason) = trust.failure_reason.as_deref() {
            warnings.push(format!("Trust orchestration: {reason}"));
        }

        let claims = if evidence.verified {
            Value::Object(evidence.claims)
        } else {
            Value::Object(Map::new())
        };
        let credential_id = evidence
            .credential_id
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "presented-credential".into());
        let credential_status = normalized_status(evidence.status.credential_status.as_deref());
        let credentials = if presentation_only {
            json!([])
        } else {
            json!([{
                "credential_id": credential_id,
                "credential_template_ids": matched_templates,
                "credential_types": evidence.credential_types,
                "credential_format": policy_format,
                "claims": claims,
                "issuer_id": issuer_id,
                "signature_verified": evidence.verified,
                "signature_failure_reason": if evidence.verified { None } else { evidence.failure_reason },
                "trust_profile_verified": trust.verified,
                "trust_profile_id": trust_profile.as_ref().map(|profile| profile.id.to_string()),
                "external_authorization": external_authorization,
                "trust_failure_reason": trust.failure_reason,
                "trust_level": trust.trust_level,
                "compliance_statuses": normalized_upper(trust.compliance_statuses),
                "accreditations": normalized_lower(trust.accreditations),
                "issued_at_epoch_seconds": evidence.issued_at_epoch_seconds,
                "revocation_checked_at_epoch_seconds": evidence.status.checked_at_epoch_seconds,
                "not_revoked": evidence.status.not_revoked,
                "credential_status": credential_status,
                "warnings": warnings,
            }])
        };

        let mut facts = json!({
            "credentials": credentials,
            "evaluation_time_epoch_seconds": evaluation_time,
            "presentation_verified": evidence.presentation_verified,
            "holder_binding_verified": evidence.holder_binding_verified,
            "holder_binding_method": evidence.holder_binding_method,
            "proof_profile": evidence.proof_profile,
            "challenge_verified": evidence.challenge_verified,
            "audience_verified": evidence.audience_verified,
            "replay_check_verified": evidence.replay_check_verified,
            "proof_epoch_seconds": evidence.proof_epoch_seconds,
            "external_authorization": Value::Null,
            "presentation_count": evidence.presentation_count.or(Some(1)),
        });
        if let Some(diagnostic) = mdoc_authentication_diagnostic {
            facts[MDOC_AUTHENTICATION_DIAGNOSTIC] = json!(diagnostic);
        }
        Ok(VerifiedItem {
            material: VerifiedPolicyMaterial {
                certificate_policy_bindings,
                policy_facts: facts,
                authenticated_outer_jti,
                authenticated_issuer,
                authenticated_sd_jwt_query,
                authenticated_sd_jwt_presentation,
                authenticated_frozen_aggregate: None,
                managed_credential_authority,
                external_status_valid_until_epoch_micros,
            },
            mdoc: retained_mdoc,
            sd_jwt: retained_sd_jwt,
            profiled_jwt_vc: retained_profiled_jwt_vc,
            external_status_valid_until_epoch_seconds: native_external_status_deadline,
        })
    }

    async fn matching_template_ids(
        &self,
        policy: &PresentationPolicy,
        format: DetectedCredentialFormat,
        credential_types: &[String],
        templates: &mut BTreeMap<String, ResolvedCredentialTemplate>,
    ) -> Result<Vec<String>, PresentationVerificationError> {
        let mut matching = BTreeSet::new();
        for requirement in requirements(policy) {
            if crate::policy_contract::is_inline_requirement(policy, requirement) {
                continue;
            }
            let id = &requirement.credential_template_id;
            if !templates.contains_key(id) {
                let template = self
                    .trust
                    .load_credential_template(id, policy.organization_id)
                    .await?;
                if &template.id != id
                    || template.organization_id != policy.organization_id
                    || !matches!(template.status.as_str(), "ACTIVE" | "DEPRECATED")
                {
                    return Err(failed(
                        "Credential template identity, organization, or lifecycle mismatch",
                    ));
                }
                templates.insert(id.clone(), template);
            }
            let template = &templates[id];
            let expected = match format {
                DetectedCredentialFormat::SdJwt => {
                    template.vct.as_deref().unwrap_or(&template.credential_type)
                }
                DetectedCredentialFormat::Mdoc => template
                    .doctype
                    .as_deref()
                    .unwrap_or(&template.credential_type),
                _ => template.credential_type.as_str(),
            };
            let expected = if requirement.expected_securing_profile.is_some()
                && matches!(
                    expected.trim().to_ascii_lowercase().as_str(),
                    "open_badge" | "open_badge_v3" | "openbadgecredential"
                ) {
                "OpenBadgeCredential"
            } else {
                expected
            };
            if !expected.is_empty() && credential_types.iter().any(|actual| actual == expected) {
                matching.insert(id.clone());
            }
        }
        Ok(matching.into_iter().collect())
    }

    async fn load_configured_authorization(
        &self,
        policy: &PresentationPolicy,
        profile: Option<&ResolvedTrustProfile>,
    ) -> Result<Option<ResolvedVerificationPolicy>, PresentationVerificationError> {
        let Some(link) = profile
            .and_then(|profile| profile.document.get("verification_policy_set_id"))
            .filter(|value| !value.is_null())
        else {
            return Ok(None);
        };
        let policy_set_id = link
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or_else(|| failed("Linked verification PolicySet ID is invalid"))?;
        let resolved = self
            .trust
            .load_verification_policy(policy_set_id, policy.organization_id)
            .await?;
        if resolved.id != policy_set_id
            || resolved.organization_id != policy.organization_id
            || resolved.revision.is_empty()
            || resolved.cedar_policies.trim().is_empty()
        {
            return Err(failed(
                "Linked verification PolicySet identity or content is invalid",
            ));
        }
        Ok(Some(resolved))
    }
}

#[allow(clippy::too_many_arguments)]
fn configured_authorization(
    resolved: &ResolvedVerificationPolicy,
    policy: &PresentationPolicy,
    format: DetectedCredentialFormat,
    evidence: &CredentialVerificationEvidence,
    trust: &IssuerTrustEvidence,
    issuer_id: &str,
    evaluation_time: u64,
) -> Result<Value, PresentationVerificationError> {
    let cedar = CedarPolicyEngine::from_human_schema(
        &resolved.cedar_policies,
        CREDENTIAL_VERIFICATION_SCHEMA,
        CedarConfig::default(),
    )
    .map_err(|_| failed("Linked verification PolicySet could not be compiled"))?;
    let authorizer = CredentialVerificationPolicyEngine::new(cedar);
    let mut decision = credential_external_authorization(
        &authorizer,
        policy,
        format,
        evidence,
        trust,
        issuer_id,
        evaluation_time,
    );
    // Preserve the exact configured source identity with the decision,
    // while retaining Core's existing authorization-facts contract.
    let source = format!("policy-set:{}@{}", resolved.id, resolved.revision);
    if let Some(reasons) = decision["reasons"].as_array_mut() {
        reasons.insert(0, json!(source));
    }
    Ok(decision)
}

fn credential_external_authorization(
    authorizer: &CredentialVerificationPolicyEngine,
    policy: &PresentationPolicy,
    format: DetectedCredentialFormat,
    evidence: &CredentialVerificationEvidence,
    trust: &IssuerTrustEvidence,
    issuer_id: &str,
    evaluation_time: u64,
) -> Value {
    let revocation_required = policy
        .freshness
        .as_ref()
        .is_some_and(|freshness| freshness.require_not_revoked);
    let credential_age_seconds = evidence
        .issued_at_epoch_seconds
        .filter(|issued_at| *issued_at <= evaluation_time)
        .map(|issued_at| evaluation_time - issued_at);
    let mut missing = Vec::new();
    if trust.trust_level.is_none() {
        missing.push("numeric issuer trust");
    }
    if revocation_required
        && (evidence.status.checked_at_epoch_seconds.is_none()
            || evidence.status.not_revoked != Some(true))
    {
        missing.push("non-revocation");
    }
    if !evidence.validity_checked || evidence.is_expired.is_none() {
        missing.push("credential validity");
    }
    if credential_age_seconds.is_none() {
        missing.push("credential issuance time");
    }
    if evidence
        .algorithm
        .as_deref()
        .is_none_or(|algorithm| algorithm.trim().is_empty())
    {
        missing.push("signature algorithm");
    }
    if !missing.is_empty() {
        return json!({
            "evaluated": false,
            "allowed": false,
            "reasons": [],
            "errors": [format!("Cedar policy evidence is incomplete: {}", missing.join(", "))],
        });
    }

    let compliance_code = evidence
        .claims
        .get("_compliance_code")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("UNSPECIFIED");
    let facts = CredentialVerificationAuthorizationFacts {
        organization_id: policy.organization_id.to_string(),
        credential_format: evidence
            .authenticated_profiled_jwt_vc
            .as_ref()
            .map(|proof| {
                marty_oid4vp_contract::jwt_vc_profile::policy_credential_format(
                    proof.binding().securing_profile(),
                )
            })
            .unwrap_or_else(|| cedar_credential_format(format))
            .into(),
        compliance_code: compliance_code.into(),
        issuer_id: issuer_id.into(),
        issuer_trust_level: trust.trust_level.unwrap_or_default(),
        credential_age_seconds: credential_age_seconds.unwrap_or_default(),
        revocation_checked: evidence.status.checked_at_epoch_seconds.is_some(),
        revocation_required,
        is_revoked: evidence.status.not_revoked == Some(false),
        is_expired: evidence.is_expired.unwrap_or(true),
        holder_binding_present: evidence.holder_binding_verified,
        algorithm: evidence.algorithm.clone().unwrap_or_default(),
    };
    match authorizer.authorize(&facts) {
        Ok(decision) => json!({
            "evaluated": true,
            "allowed": decision.allowed,
            "reasons": decision.determining_policies,
            "errors": decision.errors,
        }),
        Err(_) => json!({
            "evaluated": true,
            "allowed": false,
            "reasons": [],
            "errors": ["Cedar policy evaluation failed: SecurityError"],
        }),
    }
}

fn cedar_credential_format(format: DetectedCredentialFormat) -> &'static str {
    match format {
        DetectedCredentialFormat::W3cVc => "VC_JWT",
        DetectedCredentialFormat::W3cVcdmDi => "W3C_VCDM_V2_DI",
        DetectedCredentialFormat::SdJwt => "SD_JWT_VC",
        DetectedCredentialFormat::Mdoc => "MDOC",
        DetectedCredentialFormat::OpenbadgeV3 => "OPEN_BADGES_V3",
        DetectedCredentialFormat::Unknown => "UNKNOWN",
    }
}

pub(crate) fn verified_policy_format(
    policy: &PresentationPolicy,
    format: DetectedCredentialFormat,
    evidence: &CredentialVerificationEvidence,
    matched_templates: &[String],
) -> &'static str {
    if let Some(proof) = evidence.authenticated_profiled_jwt_vc.as_ref() {
        return marty_oid4vp_contract::jwt_vc_profile::policy_credential_format(
            proof.binding().securing_profile(),
        );
    }
    // The saved template records the JWT transport. Honor that for a verified
    // OpenBadge in a single-template policy without relabeling JSON-LD badges
    // or changing matching for policies that ask for the OpenBadge format.
    let [requirement] = policy.credential_requirements.as_slice() else {
        return format.as_str();
    };
    if format == DetectedCredentialFormat::OpenbadgeV3
        && evidence.authenticated_open_badge_jwt
        && evidence.verified
        && evidence.authenticated_issuer.is_some()
        && evidence.holder_binding_verified
        && policy.alternative_requirements.is_empty()
        && requirement.required
        && requirement.expected_securing_profile.is_none()
        && crate::domain::normalize_credential_format(&requirement.credential_payload_format)
            == "VC_JWT"
        && matches!(matched_templates, [template] if template == &requirement.credential_template_id)
    {
        "VC_JWT"
    } else {
        format.as_str()
    }
}

fn is_presentation_only(policy: &PresentationPolicy) -> bool {
    policy.presentation_proof_required
        && policy.credential_requirements.is_empty()
        && policy.alternative_requirements.is_empty()
}

fn apply_trusted_oid4vp_context(
    policy: &PresentationPolicy,
    request: &EvaluatePresentationRequest,
    evidence: &mut CredentialVerificationEvidence,
) {
    let trusted = request.trusted_internal_context
        && request.context.get("oid4vp_verifier_context") == Some(&Value::Bool(true));
    if !trusted || !evidence.verified {
        return;
    }
    if evidence.holder_binding_verified {
        if evidence
            .holder_binding_method
            .as_deref()
            .is_none_or(|method| {
                !policy.holder_binding.binding_methods.is_empty()
                    && !policy
                        .holder_binding
                        .binding_methods
                        .iter()
                        .any(|allowed| allowed == method)
                    && policy
                        .holder_binding
                        .binding_methods
                        .iter()
                        .any(|allowed| allowed == "DEVICE_KEY")
            })
        {
            evidence.holder_binding_method = Some("DEVICE_KEY".into());
        }
        if evidence.proof_profile.as_deref().is_none_or(|profile| {
            !policy.holder_binding.proof_profiles.is_empty()
                && !policy
                    .holder_binding
                    .proof_profiles
                    .iter()
                    .any(|allowed| allowed == profile)
                && policy
                    .holder_binding
                    .proof_profiles
                    .iter()
                    .any(|allowed| allowed == "OID4VP_VERIFIABLE_PRESENTATION")
        }) {
            evidence.proof_profile = Some("OID4VP_VERIFIABLE_PRESENTATION".into());
        }
    }
    evidence.replay_check_verified =
        request.context.get("replay_check_verified") == Some(&Value::Bool(true));
}

#[async_trait]
impl PresentationVerificationOrchestrator for VerifiedFactsOrchestrator {
    async fn freeze_certificate_policies(
        &self,
        policy: &PresentationPolicy,
    ) -> Result<Vec<marty_oid4vp_contract::CertificatePolicyBindingV1>, PresentationVerificationError>
    {
        if policy.prerequisite_evidence_profile.is_some() {
            return Ok(Vec::new());
        }
        let ids = requirements(policy)
            .filter(|requirement| requirement.credential_payload_format == "MDOC")
            .filter_map(|requirement| requirement.trust_profile_id.or(policy.trust_profile_id))
            .collect::<BTreeSet<_>>();
        let mut bindings = Vec::new();
        for id in ids {
            let profile = self.trust.load_profile(id, policy.organization_id).await?;
            if profile.id != id || profile.organization_id != policy.organization_id {
                return Err(PresentationVerificationError::Unavailable);
            }
            if let Some(binding) = crate::certificate_policy::optional_binding(&profile)? {
                bindings.push(binding);
            }
        }
        Ok(bindings)
    }
    async fn freeze_credential_authority(
        &self,
        policy: &PresentationPolicy,
    ) -> Result<
        Option<marty_oid4vp_contract::trust_authority::CredentialAuthoritySnapshotV1>,
        PresentationVerificationError,
    > {
        if policy.prerequisite_evidence_profile.is_none() {
            return Ok(None);
        }
        policy.validate().map_err(|_| {
            PresentationVerificationError::Failed(
                "PRESENTATION_POLICY.UNSUPPORTED_PREREQUISITE_PROFILE".into(),
            )
        })?;
        let profile_id = policy
            .trust_profile_id
            .ok_or(PresentationVerificationError::Unavailable)?;
        let authority = self
            .trust
            .freeze_credential_authority(policy.organization_id, profile_id)
            .await?;
        if !authority.is_owner(crate::owner_channel::Owner::TrustProfile) {
            return Err(PresentationVerificationError::Unavailable);
        }
        let authority = authority.into_response();
        authority
            .validate()
            .map_err(|_| PresentationVerificationError::Unavailable)?;
        if authority.organization_id != policy.organization_id.to_string()
            || authority.profile.id != profile_id.to_string()
        {
            return Err(PresentationVerificationError::Unavailable);
        }
        Ok(Some(authority))
    }

    async fn verify(
        &self,
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
    ) -> Result<Value, PresentationVerificationError> {
        Ok(self.verified_material(policy, request).await?.policy_facts)
    }

    async fn verify_material(
        &self,
        policy: &PresentationPolicy,
        request: &EvaluatePresentationRequest,
    ) -> Result<VerifiedPolicyMaterial, PresentationVerificationError> {
        self.verified_material(policy, request).await
    }
}

fn canonical_token(token: &Value) -> Result<String, PresentationVerificationError> {
    match token {
        Value::String(value) if !value.trim().is_empty() => Ok(value.clone()),
        Value::Object(_) => serde_json::to_string(token).map_err(|_| {
            PresentationVerificationError::Failed("Credential presentation is not JSON".into())
        }),
        _ => Err(PresentationVerificationError::Failed(
            "Credential presentation must be a non-empty string or object".into(),
        )),
    }
}

pub(crate) fn effective_trust_profiles(
    policy: &PresentationPolicy,
    request: &EvaluatePresentationRequest,
) -> Result<Vec<Option<Uuid>>, PresentationVerificationError> {
    let mut profiles = requirements(policy)
        .map(|requirement| requirement.trust_profile_id.or(policy.trust_profile_id))
        .collect::<BTreeSet<_>>();
    if profiles.is_empty() {
        profiles.insert(if is_presentation_only(policy) {
            None
        } else {
            policy.trust_profile_id
        });
    }
    if let Some(value) = request.trust_profile_id.as_deref() {
        let requested =
            Uuid::parse_str(value).map_err(|_| failed("trust_profile_id must be a UUID"))?;
        if !profiles.contains(&Some(requested)) {
            return Err(failed(
                "Caller trust_profile_id cannot replace the saved policy's Trust Profile",
            ));
        }
    }
    Ok(profiles.into_iter().collect())
}

pub(crate) fn requirements(
    policy: &PresentationPolicy,
) -> impl Iterator<Item = &crate::CredentialRequirement> {
    policy.credential_requirements.iter().chain(
        policy
            .alternative_requirements
            .iter()
            .flat_map(|alternative| alternative.credential_requirements.iter()),
    )
}

fn combine_verified_material(
    groups: Vec<Vec<VerifiedPolicyMaterial>>,
    presentation_count: Option<usize>,
    force_aggregate: bool,
) -> VerifiedPolicyMaterial {
    if !force_aggregate && groups.len() == 1 && groups[0].len() == 1 {
        let mut material = groups
            .into_iter()
            .next()
            .expect("one group")
            .into_iter()
            .next()
            .expect("one material");
        if let Some(count) = presentation_count {
            material.policy_facts["presentation_count"] = json!(count);
        }
        return material;
    }
    let mut facts = groups[0][0].policy_facts.clone();
    let mut credentials = Vec::new();
    for credential in groups.iter().flatten().flat_map(|material| {
        material.policy_facts["credentials"]
            .as_array()
            .into_iter()
            .flatten()
    }) {
        if !credentials.contains(credential) {
            credentials.push(credential.clone());
        }
    }
    facts["credentials"] = Value::Array(credentials);
    for field in [
        "presentation_verified",
        "holder_binding_verified",
        "challenge_verified",
        "audience_verified",
        "replay_check_verified",
    ] {
        facts[field] = json!(groups.iter().all(|group| {
            group
                .iter()
                .any(|material| material.policy_facts[field] == true)
        }));
    }
    for field in ["holder_binding_method", "proof_profile"] {
        let values = groups
            .iter()
            .flatten()
            .filter(|material| material.policy_facts["holder_binding_verified"] == true)
            .filter_map(|material| material.policy_facts[field].as_str())
            .collect::<BTreeSet<_>>();
        facts[field] = if values.len() == 1 {
            json!(values.first())
        } else {
            Value::Null
        };
    }
    facts["proof_epoch_seconds"] = groups
        .iter()
        .flatten()
        .filter_map(|material| material.policy_facts["proof_epoch_seconds"].as_u64())
        .min()
        .map_or(Value::Null, |value| json!(value));
    facts["presentation_count"] = json!(presentation_count.unwrap_or(groups.len()));
    let all_authenticated = groups.iter().all(|group| {
        group.iter().any(|material| {
            material.policy_facts["credentials"]
                .as_array()
                .is_some_and(|credentials| {
                    credentials
                        .iter()
                        .any(|credential| credential["signature_verified"] == true)
                })
        })
    });
    if !all_authenticated {
        facts["external_authorization"] = json!({"evaluated": false, "allowed": false, "reasons": [], "errors": ["Every OID4VP response item must authenticate and match its query"]});
    }
    // The legacy single-credential provenance projection cannot represent a
    // multi-credential or multi-profile decision without choosing a candidate.
    let mut material = VerifiedPolicyMaterial::facts_only(facts);
    for binding in groups
        .iter()
        .flatten()
        .flat_map(|material| material.certificate_policy_bindings.iter())
    {
        if !material.certificate_policy_bindings.contains(binding) {
            material.certificate_policy_bindings.push(binding.clone());
        }
    }
    material
}

fn freshness_flag(policy: &PresentationPolicy, name: &str) -> bool {
    policy
        .holder_binding
        .proof_freshness
        .get(name)
        .copied()
        .unwrap_or(true)
}

fn normalized_upper(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|value| value.trim().to_uppercase())
        .filter(|value| !value.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn normalized_lower(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn normalized_status(value: Option<&str>) -> Option<&'static str> {
    match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("active" | "good" | "valid") => Some("active"),
        Some("revoked") => Some("revoked"),
        Some("suspended") => Some("suspended"),
        Some("expired") => Some("expired"),
        Some(_) => Some("unknown"),
        None => None,
    }
}

fn rejected_facts(
    _policy: &PresentationPolicy,
    format: &str,
    reason: &str,
    evaluation_time: u64,
    trust_profile_verified: bool,
) -> Value {
    json!({
        "credentials": [{
            "credential_id": "presented-credential",
            "credential_template_ids": [],
            "credential_types": [],
            "credential_format": format,
            "claims": {},
            "issuer_id": "unknown",
            "signature_verified": false,
            "signature_failure_reason": reason,
            "trust_profile_verified": trust_profile_verified,
            "trust_profile_id": Value::Null,
            "trust_failure_reason": Value::Null,
            "trust_level": Value::Null,
            "compliance_statuses": [],
            "accreditations": [],
            "issued_at_epoch_seconds": Value::Null,
            "revocation_checked_at_epoch_seconds": Value::Null,
            "not_revoked": Value::Null,
            "credential_status": Value::Null,
            "warnings": [format!("Verifier denied credential: {reason}")],
        }],
        "evaluation_time_epoch_seconds": evaluation_time,
        "presentation_verified": false,
        "holder_binding_verified": false,
        "holder_binding_method": Value::Null,
        "proof_profile": Value::Null,
        "challenge_verified": false,
        "audience_verified": false,
        "replay_check_verified": false,
        "proof_epoch_seconds": Value::Null,
        "external_authorization": Value::Null,
        "presentation_count": 1,
    })
}

/// Bind the single mdoc to its full HAIP request. The worker keeps exact
/// signer pins separate from CA paths even when a profile contains both.
/// Multi-query verification uses the complete credential set below.
fn frozen_mdoc_request(
    request: &EvaluatePresentationRequest,
    selection: Option<&marty_oid4vp_contract::AssociatedResponseToken>,
    certificate_policy: Option<&marty_verification::certificate_policy::ResolvedCertificatePolicy>,
    evidence: &CredentialVerificationEvidence,
    token: &str,
) -> Result<Option<Value>, PresentationVerificationError> {
    let (Some(certificate_policy), Some(binding), Some(transport), Some(selection)) = (
        certificate_policy,
        request.context.get("oid4vp_frozen_haip_binding"),
        request.oid4vp_transport.as_ref(),
        selection,
    ) else {
        return Ok(None);
    };
    if transport.query_kind != marty_oid4vp_contract::QueryKind::Dcql
        || transport.query_document["credentials"]
            .as_array()
            .is_none_or(|credentials| credentials.len() != 1)
    {
        return Ok(None);
    }
    if !request.trusted_internal_context
        || !binding.is_object()
        || binding["client_id"].as_str() != Some(transport.verifier_client_id.as_str())
        || binding.get("client_certificate_b64")
            != request.context.get("oid4vp_client_certificate_b64")
        || selection.token != token
    {
        return Err(failed("Invalid frozen mdoc HAIP binding"));
    }
    let [doctype] = evidence.credential_types.as_slice() else {
        return Err(failed("Missing authenticated mdoc type"));
    };
    let issuer = evidence
        .issuer_id
        .as_deref()
        .ok_or_else(|| failed("Missing authenticated mdoc issuer"))?;
    Ok(Some(json!({
        "binding": binding,
        "query": transport.query_document,
        "singleton_mdoc": true,
        "nonce": transport.request_nonce,
        "items": [{
            "query_id": selection.query_id,
            "token": selection.token,
            "issuer_id": issuer,
            "doctype": doctype,
            "roots_pem": certificate_policy.roots_pem(),
            "pins_pem": certificate_policy.pins_pem(),
        }],
        "max_clock_skew_seconds": certificate_policy.max_clock_skew_seconds(),
    })))
}

/// Aggregate verification is additional to the mandatory item proofs.
/// Authenticate each selected mdoc or SD-JWT with its own issuer authority,
/// then verify the complete frozen query including saved group thresholds.
fn frozen_credential_set_request(
    policy: &PresentationPolicy,
    request: &EvaluatePresentationRequest,
    association: &PolicyAssociation,
    groups: &[Vec<VerifiedItem>],
) -> Result<Option<Value>, PresentationVerificationError> {
    let (Some(binding), Some(transport)) = (
        request.context.get("oid4vp_frozen_haip_binding"),
        request.oid4vp_transport.as_ref(),
    ) else {
        return Ok(None);
    };
    let associated = association.response();
    let optional_set = association.credential_sets;
    if transport.query_kind != marty_oid4vp_contract::QueryKind::Dcql
        || (!optional_set
            && (associated.tokens.len() < 2
                || policy
                    .credential_requirements
                    .iter()
                    .any(|requirement| !requirement.required)))
        || (!optional_set && !policy.alternative_requirements.is_empty())
        || groups.len() != associated.tokens.len()
        || associated
            .tokens
            .iter()
            .any(|token| !matches!(token.format.as_str(), "mso_mdoc" | "dc+sd-jwt"))
    {
        return Ok(None);
    }
    let has_sd_jwt = associated
        .tokens
        .iter()
        .any(|token| token.format == "dc+sd-jwt");
    if !has_sd_jwt && !groups.iter().flatten().any(|item| item.mdoc.is_some()) {
        return Ok(None);
    }
    let mut max_clock_skew = if has_sd_jwt { 60 } else { u32::MAX };
    let mut items = Vec::with_capacity(associated.tokens.len());
    for (selection, group) in associated.tokens.iter().zip(groups) {
        if selection.format == "dc+sd-jwt" {
            // A mixed aggregate uses exactly the saved requirement's profile.
            let [item] = group.as_slice() else {
                return Err(failed("Ambiguous aggregate SD-JWT authority"));
            };
            if item.sd_jwt.is_none() {
                return Err(failed("Incomplete authenticated SD-JWT response"));
            }
            let proof = item
                .material
                .authenticated_sd_jwt_presentation
                .as_ref()
                .and_then(|proof| proof.aggregate_item(selection, &transport.query_digest))
                .ok_or_else(|| failed("Missing authenticated aggregate SD-JWT issuer proof"))?;
            items.push(proof);
            continue;
        }
        let mut candidates = group.iter().filter_map(|item| item.mdoc.as_ref());
        let Some(retained) = candidates.next() else {
            return Err(failed("Incomplete authenticated mdoc response"));
        };
        let [doctype] = retained.evidence.credential_types.as_slice() else {
            return Err(failed(
                "Missing authenticated mdoc type for complete response",
            ));
        };
        let mut roots = BTreeSet::new();
        let mut pins = BTreeSet::new();
        for candidate in std::iter::once(retained).chain(candidates) {
            if candidate.issuer_id != retained.issuer_id
                || candidate.evidence.credential_types != retained.evidence.credential_types
            {
                return Err(failed("Inconsistent authenticated mdoc identity"));
            }
            roots.extend(candidate.policy.roots_pem().iter().cloned());
            pins.extend(candidate.policy.pins_pem().iter().cloned());
            max_clock_skew = max_clock_skew.min(candidate.policy.max_clock_skew_seconds());
        }
        if roots.is_empty() && pins.is_empty() {
            return Err(failed("Missing authenticated mdoc trust source"));
        }
        items.push(json!({
            "query_id": selection.query_id,
            "token": selection.token,
            "issuer_id": retained.issuer_id,
            "doctype": doctype,
            "roots_pem": roots,
            "pins_pem": pins,
        }));
    }
    if !request.trusted_internal_context
        || !binding.is_object()
        || binding["client_id"].as_str() != Some(transport.verifier_client_id.as_str())
        || binding.get("client_certificate_b64")
            != request.context.get("oid4vp_client_certificate_b64")
    {
        return Err(failed("Invalid frozen HAIP binding for complete response"));
    }
    Ok(Some(json!({
        "binding": binding,
        "query": transport.query_document,
        "items": items,
        "nonce": transport.request_nonce,
        "max_clock_skew_seconds": max_clock_skew,
    })))
}

fn failed(message: &str) -> PresentationVerificationError {
    PresentationVerificationError::Failed(message.into())
}

// Detection selects a kernel only. Preserve the complete outer token for
// authentication; the bounded inner hint is never proof or trust evidence.
fn credential_format_for_token(token: &str) -> DetectedCredentialFormat {
    let inner = marty_oid4vci::presented_jwt_vc(token).ok();
    detect_credential_format(inner.as_deref().unwrap_or(token))
}

#[cfg(test)]
mod vc_jwt_format_tests {
    use super::*;
    use base64::Engine;
    fn unverified(claims: Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.{}",
            b64.encode(br#"{"alg":"ES256"}"#),
            b64.encode(claims.to_string()),
            b64.encode([0u8; 64])
        )
    }
    #[test]
    fn bounded_inner_hint_routes_badge_profile_but_is_not_acceptance() {
        let inner = unverified(
            json!({"vc":{"@context":["https://www.w3.org/ns/credentials/v2","https://purl.imsglobal.org/spec/ob/v3p0/context.json"],"type":["VerifiableCredential","OpenBadgeCredential"]}}),
        );
        assert_eq!(
            credential_format_for_token(&inner),
            DetectedCredentialFormat::OpenbadgeV3
        );
        let outer = unverified(json!({"vp":{"verifiableCredential":[inner]}}));
        assert_eq!(
            credential_format_for_token(&outer),
            DetectedCredentialFormat::OpenbadgeV3
        );
        // Multiple credentials cannot inherit the first credential's profile.
        let ambiguous = unverified(json!({"vp":{"verifiableCredential":[inner,inner]}}));
        assert_ne!(
            credential_format_for_token(&ambiguous),
            DetectedCredentialFormat::OpenbadgeV3
        );
    }
}

#[cfg(test)]
mod combined_mdoc_finalization_tests {
    // Cryptography uses the unchanged signed public mdoc fixture. Only owner
    // ports and the verifier clock are controlled by these tests.
    use super::*;
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use der::DecodePem;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    const FIRST: Uuid = Uuid::from_u128(2);
    const SECOND: Uuid = Uuid::from_u128(3);
    const DOCTYPE: &str = "org.iso.18013.5.1.mDL";

    struct Trust {
        profiles: BTreeMap<Uuid, ResolvedTrustProfile>,
        clock: Arc<AtomicU64>,
        changed: Arc<AtomicBool>,
        loads: AtomicUsize,
        advance_on_final_refresh: bool,
        final_time: u64,
    }

    #[async_trait]
    impl PresentationTrustResolver for Trust {
        async fn load_profile(
            &self,
            id: Uuid,
            organization: Uuid,
        ) -> Result<ResolvedTrustProfile, PresentationVerificationError> {
            tokio::task::yield_now().await;
            // Two initial loads, two item-local refreshes, then two final refreshes.
            if self.loads.fetch_add(1, Ordering::SeqCst) == 5 && self.advance_on_final_refresh {
                self.clock.store(self.final_time, Ordering::SeqCst);
            }
            let mut profile = self
                .profiles
                .get(&id)
                .cloned()
                .ok_or(PresentationVerificationError::Unavailable)?;
            assert_eq!(profile.organization_id, organization);
            if id == FIRST && self.changed.load(Ordering::SeqCst) {
                profile.document["status"] = json!("INACTIVE");
            }
            Ok(profile)
        }

        async fn evaluate_issuer(
            &self,
            profile: &ResolvedTrustProfile,
            issuer: &str,
            format: DetectedCredentialFormat,
        ) -> Result<IssuerTrustEvidence, PresentationVerificationError> {
            Ok(crate::control_plane::evaluate_issuer_document(
                &profile.document,
                issuer,
                format,
                time::OffsetDateTime::from_unix_timestamp(self.clock.load(Ordering::SeqCst) as i64)
                    .unwrap(),
            ))
        }

        async fn load_credential_template(
            &self,
            id: &str,
            organization_id: Uuid,
        ) -> Result<ResolvedCredentialTemplate, PresentationVerificationError> {
            Ok(ResolvedCredentialTemplate {
                id: id.into(),
                organization_id,
                credential_type: DOCTYPE.into(),
                vct: None,
                doctype: Some(DOCTYPE.into()),
                status: "ACTIVE".into(),
            })
        }
    }

    struct Status {
        clock: Arc<AtomicU64>,
        changed: Arc<AtomicBool>,
        calls: AtomicUsize,
        final_time: u64,
        change_first_profile: bool,
        advance_on_final_refresh: bool,
    }

    #[async_trait]
    impl CredentialStatusResolver for Status {
        async fn resolve(
            &self,
            _: Uuid,
            _: &str,
            _: &[String],
        ) -> Result<CredentialStatusEvidence, PresentationVerificationError> {
            tokio::task::yield_now().await;
            if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
                if !self.advance_on_final_refresh {
                    self.clock.store(self.final_time, Ordering::SeqCst);
                }
                self.changed
                    .store(self.change_first_profile, Ordering::SeqCst);
            }
            Ok(CredentialStatusEvidence {
                checked_at_epoch_seconds: Some(self.clock.load(Ordering::SeqCst)),
                not_revoked: Some(true),
                credential_status: Some("active".into()),
                warnings: vec![],
            })
        }
    }

    fn fixture(
        final_after_deadline: bool,
        change_first_profile: bool,
        advance_on_final_refresh: bool,
        first_status_mode: Option<&str>,
    ) -> (
        VerifiedFactsOrchestrator,
        PresentationPolicy,
        EvaluatePresentationRequest,
        u64,
    ) {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        let bytes = STANDARD
            .decode(fixture["response_b64"].as_str().unwrap())
            .unwrap();
        let transcript = STANDARD
            .decode(fixture["transcript_b64"].as_str().unwrap())
            .unwrap();
        let response: isomdl::definitions::device_response::DeviceResponse =
            isomdl::cbor::from_slice(&bytes).unwrap();
        let document = response.documents.as_ref().unwrap().first().unwrap();
        let mso: isomdl::definitions::helpers::Tag24<isomdl::definitions::Mso> =
            isomdl::cbor::from_slice(document.issuer_signed.issuer_auth.payload.as_ref().unwrap())
                .unwrap();
        let certificate =
            x509_cert::Certificate::from_pem(fixture["certificate_pem"].as_str().unwrap()).unwrap();
        let deadline = (mso.into_inner().validity_info.valid_until.unix_timestamp() as u64).min(
            certificate
                .tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs(),
        );
        let initial = deadline - 120;
        let final_time = if final_after_deadline {
            deadline + 10
        } else {
            initial + 10
        };
        let clock = Arc::new(AtomicU64::new(initial));
        let changed = Arc::new(AtomicBool::new(false));
        let mut policy = crate::verification_tests::policy();
        let first = &mut policy.credential_requirements[0];
        first.credential_payload_format = "MDOC".into();
        first.credential_template_id = "mdoc-template".into();
        first.requested_claims[0].claim_name = "given_name".into();
        first.requested_claims[0].constraints.clear();
        first.trust_profile_id = Some(FIRST);
        let mut second = first.clone();
        second.id = Uuid::from_u128(25);
        second.trust_profile_id = Some(SECOND);
        policy.credential_requirements.push(second);
        let profiles = [FIRST, SECOND].into_iter().map(|id| {
            let mode = if id == FIRST { first_status_mode.unwrap_or("SKIP") } else if first_status_mode.is_some() { "HARD_FAIL" } else { "SKIP" };
            let profile = crate::certificate_policy::public_fixture_profile(json!({
                "trust_sources":[{"source_type":"PINNED_ISSUER","certificate_pem":fixture["certificate_pem"]}],
                "time_policy":{"clock_skew_seconds":if id == FIRST { 0 } else { 300 }},
                "revocation_policy":{"check_mode":mode,"cache_ttl_seconds":if id == FIRST && first_status_mode.is_some() { 1 } else { 300 }},
                "revocation_services":{"enabled_methods":if first_status_mode.is_some() { vec!["STATUS_LIST"] } else { vec![] }},
            }), id, policy.organization_id);
            (id, profile)
        }).collect();
        let trust = Arc::new(Trust {
            profiles,
            clock: clock.clone(),
            changed: changed.clone(),
            loads: AtomicUsize::new(0),
            advance_on_final_refresh,
            final_time,
        });
        let status = Arc::new(Status {
            clock: clock.clone(),
            changed,
            calls: AtomicUsize::new(0),
            final_time,
            change_first_profile,
            advance_on_final_refresh,
        });
        let verifier = VerifiedFactsOrchestrator::with_clock(
            Arc::new(crate::RustCredentialKernel),
            trust,
            status,
            Arc::new(move || clock.load(Ordering::SeqCst)),
        )
        .unwrap();
        let request = EvaluatePresentationRequest {
            vp_token: json!(URL_SAFE_NO_PAD.encode(bytes)),
            trust_profile_id: None,
            nonce: Some("fixture-nonce".into()),
            audience: Some("https://fixture-verifier.invalid".into()),
            context: Map::from_iter([(
                "mdoc_session_transcript_b64url".into(),
                json!(URL_SAFE_NO_PAD.encode(transcript)),
            )]),
            oid4vp_transport: None,
            trusted_internal_context: false,
        };
        (verifier, policy, request, final_time)
    }

    #[tokio::test]
    async fn stable_mdoc_profile_combination_keeps_both_authenticated_results() {
        let (verifier, policy, request, final_time) = fixture(false, false, false, None);
        let material = verifier.verify_material(&policy, &request).await.unwrap();
        let facts = material.policy_facts();
        let credentials = facts["credentials"].as_array().unwrap();
        assert_eq!(credentials.len(), 2);
        assert!(credentials
            .iter()
            .all(|credential| credential["signature_verified"] == true
                && credential["trust_profile_verified"] == true));
        assert_eq!(facts["evaluation_time_epoch_seconds"], final_time);
        assert_eq!(material.certificate_policy_bindings.len(), 2);
    }

    #[tokio::test]
    async fn earlier_mdoc_proof_expires_during_later_status_or_final_owner_io() {
        for advance_on_final_refresh in [false, true] {
            let (verifier, policy, request, _) =
                fixture(true, false, advance_on_final_refresh, None);
            match verifier.verify_material(&policy, &request).await {
                Err(PresentationVerificationError::Failed(reason)) => {
                    assert!(reason.contains("MDOC_PROOF_EXPIRED"), "{reason}")
                }
                _ => panic!("expired earlier mdoc proof must not survive a later await"),
            }
        }
    }

    #[tokio::test]
    async fn earlier_mdoc_profile_change_during_later_status_is_rejected() {
        let (verifier, policy, request, _) = fixture(false, true, false, None);
        match verifier.verify_material(&policy, &request).await {
            Err(PresentationVerificationError::Failed(reason)) => {
                assert!(reason.contains("MDOC_AUTHORITY_CHANGED"), "{reason}")
            }
            _ => panic!("earlier profile change must invalidate the combination"),
        }
    }

    #[tokio::test]
    async fn earlier_clear_status_expires_without_extending_it_from_a_later_observation() {
        for (mode, verified) in [("HARD_FAIL", false), ("SOFT_FAIL", true)] {
            let (verifier, policy, request, final_time) = fixture(false, false, false, Some(mode));
            let material = verifier.verify_material(&policy, &request).await.unwrap();
            let facts = material.policy_facts();
            let credentials = facts["credentials"].as_array().unwrap();
            let first = credentials
                .iter()
                .find(|credential| credential["trust_profile_id"] == FIRST.to_string())
                .unwrap();
            let second = credentials
                .iter()
                .find(|credential| credential["trust_profile_id"] == SECOND.to_string())
                .unwrap();
            assert_eq!(first["signature_verified"], verified, "{mode}: {facts}");
            assert_eq!(first["not_revoked"], Value::Null);
            assert_eq!(first["credential_status"], "unknown");
            assert_eq!(second["not_revoked"], true);
            assert_eq!(second["signature_verified"], true);
            assert_eq!(facts["evaluation_time_epoch_seconds"], final_time);
            assert_eq!(
                material.certificate_policy_bindings.len(),
                if verified { 2 } else { 1 }
            );
        }
    }

    #[tokio::test]
    async fn mixed_format_validity_booleans_cannot_replace_a_retained_live_proof() {
        let (verifier, policy, request, _) = fixture(false, false, false, None);
        let mut templates = BTreeMap::new();
        let mdoc = verifier
            .verified_item(&policy, &request, Some(FIRST), None, None, &mut templates)
            .await
            .unwrap();
        assert!(mdoc.mdoc.is_some());
        // A synthetic legacy adapter result is deliberately only facts. It is
        // not represented as an authenticated JWT fixture or native proof.
        let legacy = VerifiedItem {
            material: VerifiedPolicyMaterial::facts_only(json!({
                "evaluation_time_epoch_seconds": mdoc.material.policy_facts["evaluation_time_epoch_seconds"],
                "credentials":[{"signature_verified":true,"credential_format":"W3C_VCDM_V2_DI"}],
            })),
            mdoc: None,
            sd_jwt: None,
            profiled_jwt_vc: None,
            external_status_valid_until_epoch_seconds: None,
        };
        let mut groups = vec![vec![mdoc], vec![legacy]];
        let error = verifier
            .finalize_combined_items(&policy, &mut groups, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("COMBINED_LIVE_PROOF_REQUIRED"));
    }

    #[tokio::test]
    async fn certificate_freeze_only_applies_to_mdoc_requirements() {
        let (mut verifier, mut policy, _, now) = fixture(false, false, false, None);
        let public: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        let profiles = [FIRST, SECOND]
            .into_iter()
            .map(|id| {
                let mut profile = crate::certificate_policy::public_fixture_profile(
                    json!({"trust_sources":[
                        {"source_type":"PINNED_ISSUER","certificate_pem":public["certificate_pem"]},
                        {"source_type":"PINNED_ISSUER","issuer_did":"did:example:issuer"}
                    ]}),
                    id,
                    policy.organization_id,
                );
                // A JWT-only Flow does not require X.509 migration merely
                // because its owner also stores dormant certificate material.
                profile
                    .document
                    .as_object_mut()
                    .unwrap()
                    .remove("certificate_policy");
                (id, profile)
            })
            .collect();
        verifier.trust = Arc::new(Trust {
            profiles,
            clock: Arc::new(AtomicU64::new(now)),
            changed: Arc::new(AtomicBool::new(false)),
            loads: AtomicUsize::new(0),
            advance_on_final_refresh: false,
            final_time: now,
        });
        for requirement in &mut policy.credential_requirements {
            requirement.credential_payload_format = "W3C_VCDM_V2_DI".into();
        }
        assert!(verifier
            .freeze_certificate_policies(&policy)
            .await
            .unwrap()
            .is_empty());

        let (verifier, policy, _, _) = fixture(false, false, false, None);
        let bindings = verifier.freeze_certificate_policies(&policy).await.unwrap();
        assert_eq!(bindings.len(), 2);
        assert!(bindings.iter().all(|binding| binding.validate().is_ok()));
    }
}
