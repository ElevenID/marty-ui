use marty_oid4vci::presentation_request::{
    build_presentation_request, MdocClaimInput, PresentationRequestArtifacts,
    PresentationRequestBuildInput, PresentationRequirementInput, RequestedClaimInput,
};
use marty_oid4vp_contract::jwt_vc_profile::{
    policy_credential_format, profiled_jwt_vc_query, JwtVcProfileBinding, JwtVcSecuringProfile,
};
use marty_oid4vp_contract::{digest_query_document, FrozenPolicyIdentity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    CredentialTemplateReference, FlowInstanceRecord, FlowProviderError, FlowProviderRegistry,
    PresentationPolicyReference,
};

#[derive(Debug, Error)]
pub enum FlowPresentationRequestError {
    #[error(transparent)]
    Provider(#[from] FlowProviderError),
    #[error("FLOW.PRESENTATION_REQUEST_INVALID_POLICY: {0}")]
    InvalidPolicy(String),
    #[error("FLOW.PRESENTATION_REQUEST_POLICY_NOT_VISIBLE")]
    PolicyNotVisible,
    #[error("FLOW.PRESENTATION_REQUEST_POLICY_INACTIVE")]
    PolicyInactive,
    #[error("FLOW.PRESENTATION_REQUEST_INVALID_TEMPLATE: {0}")]
    InvalidTemplate(String),
    #[error("FLOW.PRESENTATION_REQUEST_TEMPLATE_NOT_VISIBLE")]
    TemplateNotVisible,
    #[error("FLOW.PRESENTATION_REQUEST_TEMPLATE_INACTIVE")]
    TemplateInactive,
    #[error("FLOW.PRESENTATION_REQUEST_NATIVE: {0}")]
    Native(String),
    #[error("FLOW.VERIFICATION_RESTART_REQUIRED: frozen presentation request is missing")]
    FrozenRequestMissing,
    #[error("FLOW.PRESENTATION_REQUEST_INVALID_SNAPSHOT")]
    InvalidFrozenRequest,
}

pub(crate) const FROZEN_PRESENTATION_REQUEST_KEY: &str = "_marty_presentation_request_v1";

/// Flow-owned policy and exact Core artifacts retained at session creation.
/// This is stored behind the reserved private context boundary; it is not
/// authenticated presentation evidence or an OpenID wire extension.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FrozenFlowPresentationRequest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_policy_bindings: Vec<marty_oid4vp_contract::CertificatePolicyBindingV1>,
    pub instance_id: String,
    pub organization_id: String,
    pub nonce: String,
    pub policy_revision: FrozenPolicyIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_authority:
        Option<marty_oid4vp_contract::trust_authority::CredentialAuthoritySnapshotV1>,
    pub presentation_definition: Value,
    pub presentation_definition_digest: String,
    pub dcql_query: Value,
    pub dcql_query_digest: String,
}

impl FrozenFlowPresentationRequest {
    pub fn artifacts(&self) -> PresentationRequestArtifacts {
        PresentationRequestArtifacts {
            presentation_definition: self.presentation_definition.clone(),
            dcql_query: self.dcql_query.clone(),
        }
    }

    pub fn matches_query(&self, kind: marty_oid4vp_contract::QueryKind, query: &Value) -> bool {
        match kind {
            marty_oid4vp_contract::QueryKind::Dcql => query == &self.dcql_query,
            marty_oid4vp_contract::QueryKind::PresentationExchange => {
                self.dcql_query.get("credential_sets").is_none()
                    && matches!(profiled_jwt_vc_query(&self.dcql_query), Ok(None))
                    && query == &self.presentation_definition
            }
        }
    }
}

pub(crate) fn freeze_flow_presentation_request(
    instance: &mut FlowInstanceRecord,
    policy_revision: FrozenPolicyIdentity,
    credential_authority: Option<
        marty_oid4vp_contract::trust_authority::CredentialAuthoritySnapshotV1,
    >,
    artifacts: &PresentationRequestArtifacts,
) -> Result<(), FlowPresentationRequestError> {
    let snapshot = FrozenFlowPresentationRequest {
        certificate_policy_bindings: Vec::new(),
        instance_id: instance.id.clone(),
        organization_id: instance.organization_id.clone(),
        nonce: instance.context["nonce"]
            .as_str()
            .ok_or(FlowPresentationRequestError::InvalidFrozenRequest)?
            .into(),
        policy_revision,
        credential_authority,
        presentation_definition: artifacts.presentation_definition.clone(),
        presentation_definition_digest: digest_query_document(&artifacts.presentation_definition)
            .map_err(|_| {
            FlowPresentationRequestError::InvalidFrozenRequest
        })?,
        dcql_query: artifacts.dcql_query.clone(),
        dcql_query_digest: digest_query_document(&artifacts.dcql_query)
            .map_err(|_| FlowPresentationRequestError::InvalidFrozenRequest)?,
    };
    validate_frozen_request(&snapshot, instance)?;
    instance.context[FROZEN_PRESENTATION_REQUEST_KEY] = serde_json::to_value(snapshot)
        .map_err(|_| FlowPresentationRequestError::InvalidFrozenRequest)?;
    Ok(())
}

pub(crate) fn load_frozen_flow_presentation_request(
    instance: &FlowInstanceRecord,
) -> Result<FrozenFlowPresentationRequest, FlowPresentationRequestError> {
    let value = instance
        .context
        .get(FROZEN_PRESENTATION_REQUEST_KEY)
        .ok_or(FlowPresentationRequestError::FrozenRequestMissing)?;
    let snapshot = serde_json::from_value(value.clone())
        .map_err(|_| FlowPresentationRequestError::InvalidFrozenRequest)?;
    validate_frozen_request(&snapshot, instance)?;
    Ok(snapshot)
}

fn validate_frozen_request(
    snapshot: &FrozenFlowPresentationRequest,
    instance: &FlowInstanceRecord,
) -> Result<(), FlowPresentationRequestError> {
    marty_oid4vp_contract::validate_certificate_policy_bindings(
        &snapshot.certificate_policy_bindings,
    )
    .map_err(|_| FlowPresentationRequestError::InvalidFrozenRequest)?;
    if snapshot
        .certificate_policy_bindings
        .iter()
        .any(|binding| binding.organization_id != instance.organization_id)
    {
        return Err(FlowPresentationRequestError::InvalidFrozenRequest);
    }
    let profiled = profiled_jwt_vc_query(&snapshot.dcql_query)
        .map_err(|_| FlowPresentationRequestError::InvalidFrozenRequest)?;
    if profiled.is_some()
        && (snapshot.presentation_definition != serde_json::json!({})
            || snapshot.credential_authority.is_some()
            || instance.context["flow_type"].as_str() == Some("siop_v2")
            || instance.context["oid4vp_profile"].as_str() == Some("haip"))
    {
        return Err(FlowPresentationRequestError::InvalidFrozenRequest);
    }
    if snapshot.policy_revision.validate().is_err()
        || snapshot
            .credential_authority
            .as_ref()
            .is_some_and(|authority| {
                authority.validate().is_err()
                    || authority.organization_id != instance.organization_id
                    || instance.context["trust_profile_id"]
                        .as_str()
                        .is_some_and(|profile_id| profile_id != authority.profile.id)
            })
        || snapshot.instance_id != instance.id
        || snapshot.organization_id != instance.organization_id
        || snapshot.nonce.is_empty()
        || Some(snapshot.nonce.as_str()) != instance.context["nonce"].as_str()
        || Some(snapshot.policy_revision.id.as_str())
            != instance.context["presentation_policy_id"].as_str()
        || !snapshot.presentation_definition.is_object()
        || !snapshot.dcql_query.is_object()
        || digest_query_document(&snapshot.presentation_definition)
            .ok()
            .as_deref()
            != Some(snapshot.presentation_definition_digest.as_str())
        || digest_query_document(&snapshot.dcql_query).ok().as_deref()
            != Some(snapshot.dcql_query_digest.as_str())
    {
        return Err(FlowPresentationRequestError::InvalidFrozenRequest);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedPresentationPolicy {
    pub policy: PresentationPolicyReference,
    pub requirements: Vec<(Value, CredentialTemplateReference)>,
}

pub(crate) fn bind_frozen_certificate_policies(
    instance: &mut FlowInstanceRecord,
    bindings: Vec<marty_oid4vp_contract::CertificatePolicyBindingV1>,
) -> Result<(), FlowPresentationRequestError> {
    let mut frozen = load_frozen_flow_presentation_request(instance)?;
    frozen.certificate_policy_bindings = bindings;
    validate_frozen_request(&frozen, instance)?;
    instance.context[FROZEN_PRESENTATION_REQUEST_KEY] = serde_json::to_value(frozen)
        .map_err(|_| FlowPresentationRequestError::InvalidFrozenRequest)?;
    Ok(())
}

pub async fn resolve_flow_presentation_policy(
    providers: &FlowProviderRegistry,
    presentation_policy_id: &str,
    organization_id: &str,
) -> Result<ResolvedPresentationPolicy, FlowPresentationRequestError> {
    resolve_for_transport(providers, presentation_policy_id, organization_id, false).await
}

pub(crate) async fn resolve_for_transport(
    providers: &FlowProviderRegistry,
    presentation_policy_id: &str,
    organization_id: &str,
    haip: bool,
) -> Result<ResolvedPresentationPolicy, FlowPresentationRequestError> {
    if presentation_policy_id.trim().is_empty() || organization_id.trim().is_empty() {
        return Err(FlowPresentationRequestError::InvalidPolicy(
            "policy and organization are required".into(),
        ));
    }
    let policy_provider =
        providers
            .presentation_policy
            .as_ref()
            .ok_or(FlowProviderError::Unavailable {
                provider: "presentation_policy",
            })?;
    let template_provider =
        providers
            .credential_template
            .as_ref()
            .ok_or(FlowProviderError::Unavailable {
                provider: "credential_template",
            })?;
    let policy = policy_provider.get_policy(presentation_policy_id).await?;
    if policy.id != presentation_policy_id || policy.organization_id != organization_id {
        return Err(FlowPresentationRequestError::PolicyNotVisible);
    }
    if !policy.status.eq_ignore_ascii_case("active") {
        return Err(FlowPresentationRequestError::PolicyInactive);
    }
    if policy.policy_revision.id != policy.id || policy.policy_revision.validate().is_err() {
        return Err(FlowPresentationRequestError::InvalidPolicy(
            "policy revision is missing or invalid".into(),
        ));
    }
    match (
        &policy.prerequisite_evidence_profile,
        &policy.credential_authority,
    ) {
        (None, None) => {}
        (Some(profile), Some(authority))
            if profile == "managed_sd_jwt_dcql_v1"
                && authority.organization_id == organization_id
                && authority.validate().is_ok() => {}
        _ => {
            return Err(FlowPresentationRequestError::InvalidPolicy(
                "managed prerequisite authority is missing or invalid".into(),
            ))
        }
    }
    let mut slots = policy.credential_requirements.iter().collect::<Vec<_>>();
    let invalid =
        || FlowPresentationRequestError::InvalidPolicy("unsupported credential group".into());
    for group in &policy.alternative_requirements {
        if !haip
            || !policy.holder_binding_required
            || policy.prerequisite_evidence_profile.is_some()
        {
            return Err(invalid());
        }
        let members = group["credential_requirements"]
            .as_array()
            .filter(|members| members.len() >= 2)
            .ok_or_else(invalid)?;
        let minimum = group["min_satisfied"].as_u64().ok_or_else(invalid)?;
        if minimum == 0
            || minimum > members.len() as u64
            || slots.len() + members.len() > marty_oid4vp_contract::MAX_QUERY_REQUIREMENTS
        {
            return Err(invalid());
        }
        slots.extend(members);
    }
    if slots.is_empty() {
        return Err(FlowPresentationRequestError::InvalidPolicy(
            "policy has no credential requirements".into(),
        ));
    }
    let mut requirements = Vec::with_capacity(slots.len());
    for (index, requirement) in slots.into_iter().enumerate() {
        let object = requirement.as_object().ok_or_else(|| {
            FlowPresentationRequestError::InvalidPolicy(format!(
                "requirement {index} must be an object"
            ))
        })?;
        let template_id = object
            .get("credential_template_id")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                FlowPresentationRequestError::InvalidPolicy(format!(
                    "requirement {index} has no credential template"
                ))
            })?;
        let template = template_provider.get_template(template_id).await?;
        validate_template(&template, template_id, organization_id)?;
        requirements.push((requirement.clone(), template));
    }
    Ok(ResolvedPresentationPolicy {
        policy,
        requirements,
    })
}

pub async fn build_flow_presentation_request(
    providers: &FlowProviderRegistry,
    presentation_policy_id: &str,
    organization_id: &str,
) -> Result<PresentationRequestArtifacts, FlowPresentationRequestError> {
    if providers.credential_template.is_none() {
        return Err(FlowProviderError::Unavailable {
            provider: "credential_template",
        }
        .into());
    }
    let resolved =
        resolve_flow_presentation_policy(providers, presentation_policy_id, organization_id)
            .await?;
    build_resolved_flow_presentation_request(providers, &resolved).await
}

pub(crate) async fn build_resolved_flow_presentation_request(
    providers: &FlowProviderRegistry,
    resolved: &ResolvedPresentationPolicy,
) -> Result<PresentationRequestArtifacts, FlowPresentationRequestError> {
    if resolved.requirements.iter().any(|(requirement, template)| {
        requirement.get("expected_securing_profile").is_some()
            || template.jwt_vc_profile.is_some()
            || template.credential_format == "vc_jwt_direct_v1"
    }) {
        return build_profiled_request(resolved);
    }
    let template_provider =
        providers
            .credential_template
            .as_ref()
            .ok_or(FlowProviderError::Unavailable {
                provider: "credential_template",
            })?;
    let mut requirements = Vec::with_capacity(resolved.requirements.len());
    for (index, (requirement, template)) in resolved.requirements.iter().enumerate() {
        let object = requirement.as_object().ok_or_else(|| {
            FlowPresentationRequestError::InvalidPolicy(format!(
                "requirement {index} must be an object"
            ))
        })?;
        requirements.push(PresentationRequirementInput {
            id: optional_string(object.get("id")),
            display_name: optional_string(object.get("display_name")),
            description: optional_string(object.get("description")),
            credential_type: nonempty(&template.credential_type),
            credential_vct: nonempty(&template.vct),
            credential_doctype: nonempty(&template.doctype),
            supported_formats: requirement_supported_formats(requirement, template)?,
            requested_claims: requested_claims(object.get("requested_claims"), index)?,
            mdoc_claims: template
                .claims
                .iter()
                .filter(|claim| !claim.mdoc_namespace.trim().is_empty())
                .map(|claim| MdocClaimInput {
                    claim_name: claim.name.clone(),
                    namespace: claim.mdoc_namespace.clone(),
                    element_identifier: if claim.mdoc_element_identifier.trim().is_empty() {
                        claim.name.clone()
                    } else {
                        claim.mdoc_element_identifier.clone()
                    },
                })
                .collect(),
        });
    }
    let wallet_formats = template_provider
        .wallet_formats(&resolved.policy.organization_id)
        .await?;
    build_presentation_request(PresentationRequestBuildInput {
        id: Uuid::new_v4().to_string(),
        requirements,
        wallet_formats,
    })
    .map_err(|error| FlowPresentationRequestError::Native(error.to_string()))
}

// The saved policy owns the required format. The native builder chooses the
// first advertised template family, so restrict that input for explicit HAIP
// credentials rather than allowing a template's preference to change the
// frozen query. Keep the other legacy format families unchanged.
fn requirement_supported_formats(
    requirement: &Value,
    template: &CredentialTemplateReference,
) -> Result<Vec<String>, FlowPresentationRequestError> {
    use marty_verification::policy::canonical_credential_format;
    let requested = requirement["credential_payload_format"]
        .as_str()
        .map(canonical_credential_format);
    if let Some(format @ ("SD_JWT_VC" | "MDOC")) = requested.as_deref() {
        if !template
            .supported_formats
            .iter()
            .any(|supported| canonical_credential_format(supported) == format)
        {
            return Err(FlowPresentationRequestError::InvalidPolicy(
                "saved credential format is not supported by the template".into(),
            ));
        }
        // The Core builder supports both canonical family names; its wallet
        // registry intersection still decides which wire representation is usable.
        return Ok(vec![format.to_owned()]);
    }
    Ok(template
        .supported_formats
        .iter()
        .map(|format| {
            // Preserve the exact legacy alias; direct JWT capabilities must
            // never become legacy nested JWTs.
            if format == "VC_JWT" {
                "jwt_vc_json".to_owned()
            } else {
                format.clone()
            }
        })
        .collect())
}

fn build_profiled_request(
    resolved: &ResolvedPresentationPolicy,
) -> Result<PresentationRequestArtifacts, FlowPresentationRequestError> {
    let invalid = || {
        FlowPresentationRequestError::InvalidPolicy(
            "explicit JWT-VC requires one type-only holder-bound DCQL requirement".into(),
        )
    };
    if resolved.requirements.len() != 1
        || !resolved.policy.holder_binding_required
        || resolved.policy.prerequisite_evidence_profile.is_some()
        || resolved.policy.credential_authority.is_some()
    {
        return Err(invalid());
    }
    let (requirement, template) = &resolved.requirements[0];
    let profile: JwtVcSecuringProfile = serde_json::from_value(
        requirement
            .get("expected_securing_profile")
            .cloned()
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;
    if requirement.get("required") != Some(&Value::Bool(true))
        || requirement
            .get("requested_claims")
            .is_none_or(|claims| claims.as_array().is_none_or(|claims| !claims.is_empty()))
        || requirement
            .get("credential_payload_format")
            .and_then(Value::as_str)
            != Some(policy_credential_format(profile))
    {
        return Err(invalid());
    }
    let supported = match profile {
        JwtVcSecuringProfile::W3cVc2Jose2026V1 => {
            template.jwt_vc_profile.is_some()
                && template.credential_format == "vc_jwt_direct_v1"
                && template.supported_formats == ["VC_JWT_DIRECT_V1"]
        }
        JwtVcSecuringProfile::MartyNestedVc2JwtV1 => {
            template.jwt_vc_profile.is_none()
                && template.credential_format == "jwt_vc"
                && template
                    .supported_formats
                    .iter()
                    .any(|format| format == "VC_JWT")
        }
    };
    if !supported {
        return Err(invalid());
    }
    let credential_type = match template
        .credential_type
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "open_badge" | "open_badge_v3" | "openbadgecredential" => "OpenBadgeCredential",
        _ => template.credential_type.as_str(),
    };
    let query = marty_oid4vci::presentation_request::build_profiled_jwt_vc_query(
        requirement
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?,
        JwtVcProfileBinding::new(profile),
        vec![vec!["VerifiableCredential".into(), credential_type.into()]],
        true,
    )
    .map_err(|_| invalid())?;
    let dcql_query = serde_json::json!({"credentials": [query]});
    profiled_jwt_vc_query(&dcql_query)
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    Ok(PresentationRequestArtifacts {
        presentation_definition: serde_json::json!({}),
        dcql_query,
    })
}

fn validate_template(
    template: &CredentialTemplateReference,
    template_id: &str,
    organization_id: &str,
) -> Result<(), FlowPresentationRequestError> {
    if template.id != template_id || template.organization_id != organization_id {
        return Err(FlowPresentationRequestError::TemplateNotVisible);
    }
    if !template.status.eq_ignore_ascii_case("active") {
        return Err(FlowPresentationRequestError::TemplateInactive);
    }
    if template.supported_formats.is_empty() {
        return Err(FlowPresentationRequestError::InvalidTemplate(
            template_id.into(),
        ));
    }
    Ok(())
}

pub(crate) fn requested_claims(
    value: Option<&Value>,
    requirement_index: usize,
) -> Result<Vec<RequestedClaimInput>, FlowPresentationRequestError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let values = value.as_array().ok_or_else(|| {
        FlowPresentationRequestError::InvalidPolicy(format!(
            "requirement {requirement_index} requested_claims must be an array"
        ))
    })?;
    values
        .iter()
        .enumerate()
        .map(|(claim_index, value)| {
            let object = value.as_object().ok_or_else(|| {
                FlowPresentationRequestError::InvalidPolicy(format!(
                    "requirement {requirement_index} claim {claim_index} must be an object"
                ))
            })?;
            let claim_name = object
                .get("claim_name")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    FlowPresentationRequestError::InvalidPolicy(format!(
                        "requirement {requirement_index} claim {claim_index} has no name"
                    ))
                })?;
            Ok(RequestedClaimInput {
                claim_name: claim_name.into(),
                display_name: optional_string(object.get("display_name")),
                purpose: optional_string(object.get("purpose")),
                required: object
                    .get("required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                intent_to_retain: object
                    .get("intent_to_retain")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

fn optional_string(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn nonempty(value: &str) -> Option<String> {
    (!value.trim().is_empty()).then(|| value.to_owned())
}
