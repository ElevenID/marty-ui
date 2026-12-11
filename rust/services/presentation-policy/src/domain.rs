use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyStatus {
    Draft,
    Active,
    Suspended,
    Archived,
}

impl PolicyStatus {
    /// Canonical wire and persistence name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Archived => "archived",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintType {
    Equals,
    NotEquals,
    GreaterThan,
    LessThan,
    GreaterOrEqual,
    LessOrEqual,
    InSet,
    NotInSet,
    Presence,
    Regex,
    AgeOver,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestPurpose {
    IdentityVerification,
    AgeVerification,
    EmploymentVerification,
    AddressVerification,
    QualificationVerification,
    Authorization,
    Compliance,
    Other,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimConstraint {
    pub id: Uuid,
    pub claim_name: String,
    pub constraint_type: ConstraintType,
    pub value: Option<Value>,
    pub description: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedClaim {
    pub id: Uuid,
    pub claim_name: String,
    pub display_name: String,
    pub description: Option<String>,
    pub required: bool,
    pub selective_disclosure: bool,
    pub accept_derived: bool,
    pub predicate_spec: Option<Value>,
    pub constraints: Vec<ClaimConstraint>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRequirement {
    pub id: Uuid,
    pub credential_template_id: String,
    pub display_name: String,
    pub description: Option<String>,
    pub required: bool,
    pub credential_payload_format: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "marty_oid4vp_contract::jwt_vc_profile::deserialize_optional_profile"
    )]
    pub expected_securing_profile:
        Option<marty_oid4vp_contract::jwt_vc_profile::JwtVcSecuringProfile>,
    pub requested_claims: Vec<RequestedClaim>,
    pub trust_profile_id: Option<Uuid>,
    pub max_age_seconds: Option<u64>,
    pub require_fresh_issuance: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlternativeRequirement {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub credential_requirements: Vec<CredentialRequirement>,
    pub min_satisfied: usize,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayMetadata {
    pub title: String,
    pub description: String,
    pub purpose: RequestPurpose,
    pub purpose_description: Option<String>,
    pub verifier_name: String,
    pub verifier_logo_url: Option<String>,
    pub privacy_policy_url: Option<String>,
    pub terms_of_service_url: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct HolderBinding {
    pub required: bool,
    pub binding_methods: Vec<String>,
    pub proof_profiles: Vec<String>,
    pub proof_freshness: BTreeMap<String, bool>,
}

impl HolderBinding {
    #[must_use]
    pub fn normalize(mut self) -> Self {
        self.binding_methods = self
            .binding_methods
            .into_iter()
            .filter_map(|method| match method.as_str() {
                "NONCE" => Some("SESSION_BINDING".to_owned()),
                "BIOMETRIC" => None,
                _ => Some(method),
            })
            .collect();
        if self.required && self.binding_methods.is_empty() {
            self.binding_methods.push("DEVICE_KEY".into());
        }
        if self.required && self.proof_profiles.is_empty() {
            self.proof_profiles
                .push("OID4VP_VERIFIABLE_PRESENTATION".into());
        }
        if self.required && self.proof_freshness.is_empty() {
            self.proof_freshness = [
                ("challenge_required".into(), true),
                ("audience_binding_required".into(), true),
                ("replay_detection_required".into(), true),
            ]
            .into_iter()
            .collect();
        }
        self
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FreshnessPolicy {
    pub max_age_seconds: Option<u64>,
    pub require_not_revoked: bool,
    pub revocation_grace_seconds: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerConstraints {
    pub min_trust_level: Option<u32>,
    pub required_compliance_statuses: Vec<String>,
    pub required_accreditations: Vec<String>,
}

/// An explicit saved-policy choice for the first authority-backed prerequisite
/// profile. Absence preserves the existing generic presentation behavior.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrerequisiteEvidenceProfile {
    ManagedSdJwtDcqlV1,
}

impl PrerequisiteEvidenceProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManagedSdJwtDcqlV1 => "managed_sd_jwt_dcql_v1",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationPolicy {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub status: PolicyStatus,
    pub display_metadata: DisplayMetadata,
    pub required_claims: Vec<RequestedClaim>,
    pub accepted_credential_types: Vec<String>,
    pub credential_requirements: Vec<CredentialRequirement>,
    pub alternative_requirements: Vec<AlternativeRequirement>,
    pub presentation_proof_required: bool,
    pub trust_profile_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisite_evidence_profile: Option<PrerequisiteEvidenceProfile>,
    pub holder_binding: HolderBinding,
    pub freshness: Option<FreshnessPolicy>,
    pub issuer_constraints: Option<IssuerConstraints>,
    pub credential_ranking_strategy: String,
    pub credential_ranking_weights: Option<BTreeMap<String, f64>>,
    pub purpose: Option<String>,
    pub compliance_profile_id: Option<Uuid>,
    pub prefer_predicates: bool,
    pub fallback_policy: Option<String>,
    pub supported_circuits: Vec<String>,
    pub version: u32,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: time::OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: time::OffsetDateTime,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum PolicyDomainError {
    #[error("PRESENTATION_POLICY.INVALID: at least one credential, alternative, claim, or holder proof is required")]
    EmptyRequirements,
    #[error("PRESENTATION_POLICY.INVALID: credential requirement {id} has no requested claims")]
    EmptyRequestedClaims { id: Uuid },
    #[error("PRESENTATION_POLICY.INVALID: alternative {id} has an invalid satisfaction threshold")]
    InvalidAlternativeThreshold { id: Uuid },
    #[error("PRESENTATION_POLICY.INVALID: custom ranking requires weights")]
    MissingRankingWeights,
    #[error("PRESENTATION_POLICY.INVALID: managed SD-JWT prerequisites require one holder-bound SD-JWT requirement, one explicit trust profile and required status")]
    UnsupportedPrerequisiteProfile,
    #[error("PRESENTATION_POLICY.INVALID: explicit JWT-VC requires one required type-only credential, an exact profile/format, and cryptographic holder binding with challenge, audience and replay checks")]
    UnsupportedJwtVcProfile,
    #[error("PRESENTATION_POLICY.INVALID_TRANSITION: {from:?} cannot transition to {to:?}")]
    InvalidTransition {
        from: PolicyStatus,
        to: PolicyStatus,
    },
    #[error("PRESENTATION_POLICY.NATIVE: {0}")]
    Native(String),
}

impl PresentationPolicy {
    pub fn validate(&self) -> Result<(), PolicyDomainError> {
        let profiled = self
            .credential_requirements
            .iter()
            .chain(
                self.alternative_requirements
                    .iter()
                    .flat_map(|alternative| &alternative.credential_requirements),
            )
            .any(|requirement| requirement.expected_securing_profile.is_some());
        if profiled
            && (self.credential_requirements.len() != 1
                || !self.alternative_requirements.is_empty()
                || !self.required_claims.is_empty()
                || !self.accepted_credential_types.is_empty()
                || self.prerequisite_evidence_profile.is_some()
                || !self.holder_binding.required
                || [
                    "challenge_required",
                    "audience_binding_required",
                    "replay_detection_required",
                ]
                .iter()
                .any(|name| self.holder_binding.proof_freshness.get(*name) != Some(&true)))
        {
            return Err(PolicyDomainError::UnsupportedJwtVcProfile);
        }
        if self.prerequisite_evidence_profile.is_some()
            && (self.credential_requirements.len() != 1
                || !self.alternative_requirements.is_empty()
                || self.trust_profile_id.is_none()
                || !self.holder_binding.required
                || !self
                    .freshness
                    .as_ref()
                    .is_some_and(|freshness| freshness.require_not_revoked)
                || [
                    "challenge_required",
                    "audience_binding_required",
                    "replay_detection_required",
                ]
                .iter()
                .any(|name| self.holder_binding.proof_freshness.get(*name) != Some(&true))
                || self.credential_requirements.iter().any(|requirement| {
                    !requirement.required
                        || requirement.credential_payload_format != "SD_JWT_VC"
                        || requirement
                            .trust_profile_id
                            .is_some_and(|id| Some(id) != self.trust_profile_id)
                        || requirement
                            .requested_claims
                            .iter()
                            .any(|claim| claim.accept_derived || claim.predicate_spec.is_some())
                }))
        {
            return Err(PolicyDomainError::UnsupportedPrerequisiteProfile);
        }
        if self.required_claims.is_empty()
            && self.credential_requirements.is_empty()
            && self.alternative_requirements.is_empty()
            && !self.presentation_proof_required
        {
            return Err(PolicyDomainError::EmptyRequirements);
        }
        for requirement in self.credential_requirements.iter().chain(
            self.alternative_requirements
                .iter()
                .flat_map(|alternative| alternative.credential_requirements.iter()),
        ) {
            if let Some(profile) = requirement.expected_securing_profile {
                if !requirement.required
                    || !requirement.requested_claims.is_empty()
                    || requirement.credential_payload_format
                        != marty_oid4vp_contract::jwt_vc_profile::policy_credential_format(profile)
                {
                    return Err(PolicyDomainError::UnsupportedJwtVcProfile);
                }
            } else if requirement.credential_payload_format == "VC_JWT_DIRECT_V1" {
                return Err(PolicyDomainError::UnsupportedJwtVcProfile);
            } else if requirement.requested_claims.is_empty() {
                return Err(PolicyDomainError::EmptyRequestedClaims { id: requirement.id });
            }
        }
        for alternative in &self.alternative_requirements {
            if alternative.credential_requirements.is_empty()
                || alternative.min_satisfied == 0
                || alternative.min_satisfied > alternative.credential_requirements.len()
            {
                return Err(PolicyDomainError::InvalidAlternativeThreshold { id: alternative.id });
            }
        }
        if self.credential_ranking_strategy == "CUSTOM"
            && self
                .credential_ranking_weights
                .as_ref()
                .is_none_or(BTreeMap::is_empty)
        {
            return Err(PolicyDomainError::MissingRankingWeights);
        }
        crate::policy_contract::validate_policy(self)
    }

    pub fn activate(&mut self, now: time::OffsetDateTime) -> Result<(), PolicyDomainError> {
        self.validate()?;
        self.transition(PolicyStatus::Active, now)
    }

    pub fn suspend(&mut self, now: time::OffsetDateTime) -> Result<(), PolicyDomainError> {
        self.transition(PolicyStatus::Suspended, now)
    }

    fn transition(
        &mut self,
        next: PolicyStatus,
        now: time::OffsetDateTime,
    ) -> Result<(), PolicyDomainError> {
        let allowed = matches!(
            (self.status, next),
            (
                PolicyStatus::Draft | PolicyStatus::Suspended,
                PolicyStatus::Active
            ) | (PolicyStatus::Active, PolicyStatus::Suspended)
                | (
                    PolicyStatus::Draft | PolicyStatus::Suspended,
                    PolicyStatus::Archived
                )
        );
        if !allowed {
            return Err(PolicyDomainError::InvalidTransition {
                from: self.status,
                to: next,
            });
        }
        self.status = next;
        self.updated_at = now;
        Ok(())
    }

    #[must_use]
    pub fn new_version(&self, id: Uuid, now: time::OffsetDateTime) -> Self {
        let mut version = self.clone();
        version.id = id;
        version.status = PolicyStatus::Draft;
        version.version = self.version.saturating_add(1);
        version.created_at = now;
        version.updated_at = now;
        version
    }
}

#[must_use]
pub fn normalize_credential_format(value: &str) -> String {
    marty_verification::policy::canonical_credential_format(value)
}

/// Includes rule values, binding/status requirements, referenced authorities,
/// version and display/consent metadata; callers must treat this as opaque.
pub fn policy_configuration_digest(
    policy: &PresentationPolicy,
) -> Result<String, PolicyDomainError> {
    crate::policy_revision(policy)
        .map(|revision| revision.content_digest)
        .map_err(|error| PolicyDomainError::Native(error.to_string()))
}

pub fn evaluate_verified_facts_json(request_json: &str) -> Result<String, PolicyDomainError> {
    if request_json.len() > 1_000_000 {
        return Err(PolicyDomainError::Native(
            "request exceeds 1000000 bytes".into(),
        ));
    }
    let request = serde_json::from_str(request_json)
        .map_err(|error| PolicyDomainError::Native(error.to_string()))?;
    let result = marty_verification::policy::evaluate_service_policy(request)
        .map_err(|error| PolicyDomainError::Native(error.to_string()))?;
    serde_json::to_string(&result).map_err(|error| PolicyDomainError::Native(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::PolicyStatus;

    #[test]
    fn policy_names_match_the_serialized_contract() {
        for (status, expected) in [
            (PolicyStatus::Draft, "draft"),
            (PolicyStatus::Active, "active"),
            (PolicyStatus::Suspended, "suspended"),
            (PolicyStatus::Archived, "archived"),
        ] {
            assert_eq!(status.as_str(), expected);
            assert_eq!(serde_json::to_value(status).unwrap(), expected);
            assert_eq!(
                serde_json::from_value::<PolicyStatus>(serde_json::json!(expected)).unwrap(),
                status
            );
        }
        for invalid in ["", "Draft", " active", "unknown"] {
            assert!(serde_json::from_value::<PolicyStatus>(serde_json::json!(invalid)).is_err());
        }
    }
}
