//! Explicit relying-party composition after a consumed provider authentication.
//!
//! The provider's existing two-step admission remains unchanged. Only the Auth
//! workload can create this parent from its exact consumed result; the generic
//! instance APIs cannot manufacture or advance this context.

use marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference;
use marty_verification::flow::{FlowInstanceStatus, TransitionOutcome};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use crate::{
    advance_instance_record, start_instance_record_with_trusted_context, AdvanceFlowRequest,
    ApplicationFlowBinding, ApplicationFlowBindingError, ApprovalStrategy, DefinitionStatus,
    FlowDefinitionRecord, FlowExtensionRequest, FlowInstanceRecord, FlowType, StartFlowRequest,
    VerificationDefinitionBinding,
};

pub const AUTHENTICATION_COMPOSITION_EXTENSION: &str =
    "urn:marty:flow:oidc-authentication-composition:v1";
pub(crate) const AUTHENTICATION_COMPOSITION_CONTEXT: &str = "_marty_authentication_composition_v1";
pub(crate) const COMPOSITION_ACTOR: &str = "auth-managed-oidc-composition";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationCompositionReference {
    pub flow_definition_id: String,
    pub flow_definition_version: u32,
}

impl AuthenticationCompositionReference {
    pub(crate) fn validate(&self) -> Result<(), ApplicationFlowBindingError> {
        if !uuid::Uuid::parse_str(&self.flow_definition_id)
            .is_ok_and(|id| !id.is_nil() && id.to_string() == self.flow_definition_id)
            || self.flow_definition_version == 0
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn selected(&self, organization_id: &str) -> VerificationDefinitionBinding {
        VerificationDefinitionBinding {
            organization_id: organization_id.into(),
            definition_id: self.flow_definition_id.clone(),
            version: self.flow_definition_version,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationCredentialRequirement {
    pub application_id: String,
    pub binding_revision: u64,
}

impl AuthenticationCredentialRequirement {
    pub(crate) fn validate(&self) -> Result<(), ApplicationFlowBindingError> {
        if !crate::application_binding::valid_application_id(&self.application_id)
            || self.binding_revision == 0
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Ok(())
    }

    fn from_config(
        config: &std::collections::BTreeMap<String, Value>,
    ) -> Result<Self, ApplicationFlowBindingError> {
        let requirement: Self = serde_json::from_value(json!(config))
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        requirement.validate()?;
        Ok(requirement)
    }
}

pub(crate) struct AuthenticationCompositionPlan {
    pub credential: Option<AuthenticationCredentialRequirement>,
    pub approval: Option<crate::authentication_approval::AuthenticationApprovalPolicy>,
}

pub(crate) fn composition_plan(
    extension: &FlowExtensionRequest,
) -> Result<AuthenticationCompositionPlan, ApplicationFlowBindingError> {
    if extension.extension_uri != AUTHENTICATION_COMPOSITION_EXTENSION
        || extension.extension_version != "1"
        || extension.extends_flow_type != FlowType::Custom
        || extension.entry_step_id != "authenticate"
        || !extension.config.is_empty()
        || !(3..=4).contains(&extension.steps.len())
        || extension.transitions.len() + 1 != extension.steps.len()
    {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    let mut credential = None;
    let mut approval = None;
    for (index, step) in extension.steps.iter().enumerate() {
        if step.timeout_seconds.is_some() {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        match (index, step.step_id.as_str(), step.action.as_str()) {
            (0, "authenticate", "oidc_authenticate")
            | (1, "verify_membership", "verify_existing_membership")
                if step.config.is_empty() => {}
            (2, "verify_credential", "verify_authentication_credential") => {
                credential = Some(AuthenticationCredentialRequirement::from_config(
                    &step.config,
                )?);
            }
            (2 | 3, "approve_authentication", "approve_authentication")
                if index + 1 == extension.steps.len() =>
            {
                approval = Some(
                    crate::authentication_approval::AuthenticationApprovalPolicy::from_config(
                        &step.config,
                    )?,
                );
            }
            _ => return Err(ApplicationFlowBindingError::Invalid),
        }
    }
    for (transition, pair) in extension.transitions.iter().zip(extension.steps.windows(2)) {
        if transition.from_step_id != pair[0].step_id
            || transition.to_step_id != pair[1].step_id
            || TransitionOutcome::from(transition.outcome) != TransitionOutcome::Success
            || transition.condition.is_some()
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
    }
    Ok(AuthenticationCompositionPlan {
        credential,
        approval,
    })
}

pub(crate) fn is_composition_extension(value: Option<&Value>) -> bool {
    value
        .and_then(|value| serde_json::from_value::<FlowExtensionRequest>(value.clone()).ok())
        .is_some_and(|extension| composition_plan(&extension).is_ok())
}

pub(crate) fn validate_composition_definition(
    selected: &VerificationDefinitionBinding,
    definition: &FlowDefinitionRecord,
) -> Result<AuthenticationCompositionPlan, ApplicationFlowBindingError> {
    if definition.id != selected.definition_id
        || definition.organization_id != selected.organization_id
        || definition.version != selected.version
        || selected.version == 0
        || definition.status != DefinitionStatus::Active
        || definition.flow_type != FlowType::Custom
        || definition.approval_strategy != ApprovalStrategy::Auto
        || !definition.hooks.is_empty()
        || definition.trigger.is_some()
        || !definition.preconditions.is_empty()
        || definition.presentation_policy_id.is_some()
        || definition.trust_profile_id.is_some()
        || definition.credential_template_id.is_some()
        || definition.application_template_id.is_some()
        || definition.delivery_destination_profile_id.is_some()
        || definition.deployment_profile_id.is_some()
        || !definition.deployment_profile_ids.is_empty()
        || !(60..=900).contains(&definition.default_timeout_seconds)
        || !definition.default_timeout_seconds.is_multiple_of(60)
    {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    let extension: FlowExtensionRequest = serde_json::from_value(
        definition
            .extension
            .clone()
            .ok_or(ApplicationFlowBindingError::Invalid)?,
    )
    .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    let plan = composition_plan(&extension)?;
    let graph = definition
        .kernel()
        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    if graph.steps.len() != extension.steps.len()
        || graph.transitions.len() != extension.transitions.len()
        || definition.steps.len() != extension.steps.len()
        || definition.transitions.len() != extension.transitions.len()
        || graph.start_step_id != graph.steps[0].id
    {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    for ((step, materialized), kernel) in extension
        .steps
        .iter()
        .zip(&definition.steps)
        .zip(&graph.steps)
    {
        let mut config = step.config.clone();
        config.insert("extension_step_id".into(), json!(step.step_id));
        config.insert("extension_action".into(), json!(step.action));
        config.insert("protocol_step".into(), json!(step.action));
        let kind = if step.step_id == "authenticate" {
            "wait"
        } else if step.step_id == "approve_authentication" {
            "approval"
        } else {
            "verification"
        };
        if materialized["config"] != json!(config)
            || materialized["step_type"] != kind
            || kernel.protocol_step != step.action
            || materialized
                .get("timeout_seconds")
                .is_some_and(|value| !value.is_null())
            || materialized.as_object().is_none_or(|object| {
                object.keys().any(|key| {
                    ![
                        "id",
                        "name",
                        "description",
                        "step_type",
                        "config",
                        "timeout_seconds",
                    ]
                    .contains(&key.as_str())
                })
            })
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
    }
    for ((transition, pair), materialized) in graph
        .transitions
        .iter()
        .zip(graph.steps.windows(2))
        .zip(&definition.transitions)
    {
        if transition.from_step_id != pair[0].id
            || transition.to_step_id != pair[1].id
            || transition.outcome != TransitionOutcome::Success
            || materialized
                .get("condition_expression")
                .is_some_and(|value| !value.is_null())
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
    }
    Ok(plan)
}

pub(crate) fn composition_digest(
    definition: &FlowDefinitionRecord,
) -> Result<String, ApplicationFlowBindingError> {
    crate::oidc_authentication::digest(
        "marty.flow/authentication-composition-definition/v1",
        &json!(definition),
    )
}

pub(crate) fn dependency_digest(
    base_digest: &str,
    snapshot: Option<&FlowDefinitionRecord>,
) -> Result<String, ApplicationFlowBindingError> {
    match snapshot {
        None => Ok(base_digest.into()),
        Some(snapshot) => crate::oidc_authentication::digest(
            "marty.flow/oidc-composition-dependencies/v1",
            &json!({
                "application_configuration_digest": base_digest, "composition": snapshot,
            }),
        ),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthenticationCompositionAdmission {
    pub schema_version: u32,
    pub authentication_instance_id: String,
    pub application_id: String,
    pub client_id: String,
    pub external_issuer: String,
    pub binding_revision: u64,
    pub configuration_digest: String,
    pub dependency_configuration_digest: String,
    pub provider_registration: OidcProviderRegistrationReference,
    pub nonce_digest: String,
    pub principal_id: String,
    pub definition: VerificationDefinitionBinding,
    pub definition_digest: String,
    pub credential: Option<AuthenticationCredentialRequirement>,
    pub credential_instance_id: Option<String>,
    pub credential_receipt_digest: Option<String>,
    pub approval_receipt_digest: Option<String>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub consumed_at: Option<OffsetDateTime>,
}

impl AuthenticationCompositionAdmission {
    pub(crate) fn from_instance(
        parent: &FlowInstanceRecord,
    ) -> Result<Self, ApplicationFlowBindingError> {
        let admission: Self = serde_json::from_value(
            parent
                .context
                .get(AUTHENTICATION_COMPOSITION_CONTEXT)
                .cloned()
                .ok_or(ApplicationFlowBindingError::Invalid)?,
        )
        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        if admission.schema_version != 1
            || parent.subject_id.as_deref() != Some(admission.principal_id.as_str())
            || parent.organization_id != admission.definition.organization_id
            || parent.flow_definition_id != admission.definition.definition_id
            || !bounded_principal(&admission.principal_id)
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Ok(admission)
    }

    pub(crate) fn store(&self, parent: &mut FlowInstanceRecord) {
        parent.context[AUTHENTICATION_COMPOSITION_CONTEXT] = json!(self);
    }
}

pub(crate) fn approval_scope_digest(
    parent: &FlowInstanceRecord,
) -> Result<String, ApplicationFlowBindingError> {
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    if admission.credential.is_some() && admission.credential_receipt_digest.is_none() {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    crate::oidc_authentication::digest(
        "marty.flow/authentication-composition-approval-scope/v1",
        &json!({
            "parent_id": parent.id, "organization_id": parent.organization_id,
            "principal_id": admission.principal_id, "authentication_instance_id": admission.authentication_instance_id,
            "application_id": admission.application_id, "client_id": admission.client_id,
            "external_issuer": admission.external_issuer, "nonce_digest": admission.nonce_digest,
            "provider_registration": admission.provider_registration, "binding_revision": admission.binding_revision,
            "configuration_digest": admission.configuration_digest,
            "dependency_configuration_digest": admission.dependency_configuration_digest,
            "definition": admission.definition, "definition_digest": admission.definition_digest,
            "credential_instance_id": admission.credential_instance_id, "credential_receipt_digest": admission.credential_receipt_digest,
        }),
    )
}

pub(crate) fn prepare_composition_parent(
    binding: &ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    original: &FlowInstanceRecord,
    now: OffsetDateTime,
) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
    let oidc = binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let selected = oidc
        .composition
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let plan =
        validate_composition_definition(&selected.selected(&binding.organization_id), definition)?;
    let provider = crate::oidc_authentication::OidcAdmission::from_instance(original)?;
    let principal = original
        .subject_id
        .clone()
        .filter(|value| bounded_principal(value))
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let admission = AuthenticationCompositionAdmission {
        schema_version: 1,
        authentication_instance_id: original.id.clone(),
        application_id: binding.application_id.clone(),
        client_id: oidc.client_id.clone(),
        external_issuer: oidc.external_issuer.clone().unwrap_or_default(),
        binding_revision: binding.revision,
        configuration_digest: binding.policy_configuration_digest.clone(),
        dependency_configuration_digest: binding.dependency_configuration_digest.clone(),
        provider_registration: oidc
            .provider_registration
            .clone()
            .ok_or(ApplicationFlowBindingError::Unavailable)?,
        nonce_digest: provider.nonce_digest,
        principal_id: principal.clone(),
        definition: selected.selected(&binding.organization_id),
        definition_digest: composition_digest(definition)?,
        credential: plan.credential,
        credential_instance_id: None,
        credential_receipt_digest: None,
        approval_receipt_digest: None,
        consumed_at: None,
    };
    let mut trusted = Map::new();
    trusted.insert(AUTHENTICATION_COMPOSITION_CONTEXT.into(), json!(admission));
    let mut parent = start_instance_record_with_trusted_context(
        definition,
        StartFlowRequest {
            organization_id: binding.organization_id.clone(),
            flow_definition_id: definition.id.clone(),
            subject_id: Some(principal),
            subject_type: "principal".into(),
            external_reference: Some(original.id.clone()),
            initial_context: json!({}),
        },
        COMPOSITION_ACTOR,
        now,
        trusted,
    )
    .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    // Both steps execute against owner-held provider consumption and live
    // membership; the caller rechecks these within the creation transaction.
    parent = advance_composition_step(definition, &parent, "success", now)?;
    parent = advance_composition_step(definition, &parent, "success", now)?;
    Ok(parent)
}

pub(crate) fn advance_composition_step(
    definition: &FlowDefinitionRecord,
    parent: &FlowInstanceRecord,
    outcome: &str,
    now: OffsetDateTime,
) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
    advance_instance_record(
        definition,
        parent,
        AdvanceFlowRequest {
            step_result: outcome.into(),
            data: json!({}),
        },
        COMPOSITION_ACTOR,
        now,
    )
    .map_err(|_| ApplicationFlowBindingError::Invalid)
}

pub(crate) fn terminal_parent(
    parent: &mut FlowInstanceRecord,
    status: FlowInstanceStatus,
    reason: &str,
    now: OffsetDateTime,
) {
    parent
        .state_history
        .push(json!({"prior_state": parent.status, "new_state": status,
        "timestamp": marty_service_contracts::utc_timestamp::format_with_offset(now),
        "actor": COMPOSITION_ACTOR, "event": reason}));
    parent.status = status;
    parent.completed_at = Some(now);
    parent.updated_at = now;
    parent.error = Some(reason.into());
}

pub(crate) fn bounded_principal(value: &str) -> bool {
    (1..=255).contains(&value.len())
        && !value.starts_with("api_key:")
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}
