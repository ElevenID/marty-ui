//! Canonical OID4VP child of an Auth-owned relying-party composition.
//! A child is selected through an existing approved credential application
//! binding, never through browser-supplied policy, claims or receipt JSON.

use mmf_push::WebhookDestinationRegistry;
use serde_json::json;

use crate::{
    application_binding::{prepare_bound_verification_inner, PreparedBoundVerification},
    authentication_composition::{
        AuthenticationCompositionAdmission, AuthenticationCredentialRequirement,
    },
    ApplicationFlowBinding, ApplicationFlowBindingError, FlowDefinitionRecord, FlowInstanceRecord,
    FlowProviderRegistry, VerificationStartContext, VerificationStartOptions,
};

pub(crate) const AUTHENTICATION_CREDENTIAL_CONTEXT: &str = "_marty_authentication_credential_v1";

pub(crate) fn binding_digest(
    binding: &ApplicationFlowBinding,
) -> Result<String, ApplicationFlowBindingError> {
    crate::oidc_authentication::digest(
        "marty.flow/authentication-credential-binding/v1",
        &json!({
            "binding": binding, "definition_snapshot": binding.definition_snapshot,
            "dependency_configuration_digest": binding.dependency_configuration_digest,
        }),
    )
}

pub(crate) fn parent_scope_digest(
    parent: &FlowInstanceRecord,
) -> Result<String, ApplicationFlowBindingError> {
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    crate::oidc_authentication::digest(
        "marty.flow/authentication-credential-parent/v1",
        &json!({
            "parent_id": parent.id, "organization_id": parent.organization_id,
            "principal_id": admission.principal_id, "authentication_instance_id": admission.authentication_instance_id,
            "application_id": admission.application_id, "client_id": admission.client_id,
            "provider_registration": admission.provider_registration, "nonce_digest": admission.nonce_digest,
            "binding_revision": admission.binding_revision, "configuration_digest": admission.configuration_digest,
            "dependency_configuration_digest": admission.dependency_configuration_digest,
            "definition": admission.definition, "definition_digest": admission.definition_digest,
            "credential": admission.credential,
        }),
    )
}

pub(crate) fn validate_selection(
    organization_id: &str,
    parent_application_id: &str,
    requirement: &AuthenticationCredentialRequirement,
    binding: &ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
) -> Result<(), ApplicationFlowBindingError> {
    if requirement.application_id == parent_application_id
        || binding.oidc.is_some()
        || binding.revision != requirement.binding_revision
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    binding.validate_selection(organization_id, &requirement.application_id, definition)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_child(
    providers: &FlowProviderRegistry,
    callbacks: &WebhookDestinationRegistry,
    parent: &FlowInstanceRecord,
    binding: ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    options: &VerificationStartOptions,
    public_base_url: &str,
) -> Result<PreparedBoundVerification, ApplicationFlowBindingError> {
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    let requirement = admission
        .credential
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    validate_selection(
        &parent.organization_id,
        &admission.application_id,
        requirement,
        &binding,
        definition,
    )?;
    let parent_seconds = (parent
        .expires_at
        .ok_or(ApplicationFlowBindingError::Invalid)?
        - parent.created_at)
        .whole_seconds();
    let expiry =
        u16::try_from(parent_seconds.min(i64::from(definition.default_timeout_seconds)) / 60)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    if expiry == 0 {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    let mut prepared = prepare_bound_verification_inner(
        providers,
        callbacks,
        binding,
        definition,
        &parent.organization_id,
        &requirement.application_id,
        None,
        &parent.id,
        options,
        VerificationStartContext {
            public_base_url,
            allow_http_loopback: true,
            principal_id: crate::AUTH_WORKLOAD_IDENTITY,
            now: parent.created_at,
        },
        Some(expiry),
    )
    .await?;
    if prepared.verification.instance.expires_at > parent.expires_at {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    prepared.verification.instance.context[AUTHENTICATION_CREDENTIAL_CONTEXT] = json!({
        "schema_version": 1, "parent_instance_id": parent.id,
        "organization_id": parent.organization_id, "principal_id": admission.principal_id,
        "parent_scope_digest": parent_scope_digest(parent)?,
        "binding_digest": binding_digest(&prepared.binding)?,
    });
    Ok(prepared)
}

pub(crate) fn require_child_principal(
    parent: &FlowInstanceRecord,
    committed: &crate::CommittedVerificationFinalization,
) -> Result<(), ApplicationFlowBindingError> {
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    let child = committed.instance();
    let expected = parent_scope_digest(parent)?;
    let marker = &child.context[AUTHENTICATION_CREDENTIAL_CONTEXT];
    if child.organization_id != parent.organization_id
        || child.external_reference.as_deref() != Some(parent.id.as_str())
        || marker["parent_instance_id"].as_str() != Some(parent.id.as_str())
        || marker["parent_scope_digest"].as_str() != Some(expected.as_str())
        || marker["principal_id"].as_str() != Some(admission.principal_id.as_str())
        || child
            .result
            .as_ref()
            .and_then(|result| result.get("verified_claims"))
            .and_then(|claims| claims.get("sub"))
            .and_then(serde_json::Value::as_str)
            != Some(admission.principal_id.as_str())
    {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    Ok(())
}
