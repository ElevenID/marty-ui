//! Provider-side credential authentication. The existing OID4VP owner proves a
//! canonical subject before Keycloak resolves that exact existing user ID.
//! This child never creates an Auth session or invokes an Auth callback.

use mmf_push::WebhookDestinationRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::application_binding::{prepare_bound_verification_inner, PreparedBoundVerification};
use crate::authentication_composition::bounded_principal;
use crate::authentication_credential::{binding_digest, validate_selection};
use crate::oidc_authentication::{digest, OidcAdmission};
use crate::{
    ApplicationFlowBinding, ApplicationFlowBindingError, FlowDefinitionRecord, FlowInstanceRecord,
    FlowProviderRegistry, VerificationStartContext, VerificationStartOptions,
};

pub(crate) const OIDC_CREDENTIAL_CONTEXT: &str = "_marty_oidc_credential_v1";
const ACTOR: &str = "keycloak-managed-authentication";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum CredentialAction {
    Start,
    Read,
    Consume,
    Cancel,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OidcCredentialRequest {
    pub instance_id: String,
    pub authentication_session_id: String,
}

impl OidcCredentialRequest {
    pub(crate) fn validate(
        &self,
        parent: &FlowInstanceRecord,
    ) -> Result<(), ApplicationFlowBindingError> {
        let admission = OidcAdmission::from_instance(parent)?;
        if self.instance_id != parent.id
            || admission.external_issuer.is_some()
            || !(16..=256).contains(&self.authentication_session_id.len())
            || !self
                .authentication_session_id
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || admission.session_digest
                != digest(
                    "marty.flow/oidc-session/v1",
                    &json!(self.authentication_session_id),
                )?
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub(crate) struct OidcCredentialResponse {
    pub instance_id: String,
    pub credential_instance_id: String,
    pub status: &'static str,
    pub authorization_url: Option<String>,
    pub expires_at: String,
    pub subject: Option<String>,
}

/// Written only by the private credential owner after canonical receipt
/// recovery and active membership. It becomes part of the issuer grant pin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OidcCredentialReceipt {
    pub child_instance_id: String,
    pub binding_digest: String,
    pub receipt_digest: String,
    pub subject: String,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub consumed_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub valid_until: OffsetDateTime,
}

pub(crate) fn parent_scope_digest(
    parent: &FlowInstanceRecord,
) -> Result<String, ApplicationFlowBindingError> {
    let admission = OidcAdmission::from_instance(parent)?;
    digest(
        "marty.flow/oidc-credential-parent/v1",
        &json!({
            "instance_id":parent.id,"organization_id":parent.organization_id,
            "definition_id":parent.flow_definition_id,"application_id":admission.application_id,
            "client_id":admission.client_id,"binding_revision":admission.binding_revision,
            "configuration_digest":admission.configuration_digest,
            "session_digest":admission.session_digest,"nonce_digest":admission.nonce_digest,
            "created_at":marty_service_contracts::utc_timestamp::format_with_offset(parent.created_at),
            "expires_at":parent.expires_at.map(marty_service_contracts::utc_timestamp::format_with_offset),
        }),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_child(
    providers: &FlowProviderRegistry,
    callbacks: &WebhookDestinationRegistry,
    parent: &FlowInstanceRecord,
    parent_binding: &ApplicationFlowBinding,
    binding: ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    options: &VerificationStartOptions,
    public_base_url: &str,
    allow_http_loopback: bool,
    now: OffsetDateTime,
) -> Result<PreparedBoundVerification, ApplicationFlowBindingError> {
    let requirement = parent_binding
        .oidc
        .as_ref()
        .and_then(|oidc| oidc.credential_method.as_ref())
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    validate_selection(
        &parent.organization_id,
        &parent_binding.application_id,
        requirement,
        &binding,
        definition,
    )?;
    let remaining = (parent
        .expires_at
        .ok_or(ApplicationFlowBindingError::Invalid)?
        - now)
        .whole_seconds();
    let expiry = u16::try_from(remaining.min(i64::from(definition.default_timeout_seconds)) / 60)
        .map_err(|_| ApplicationFlowBindingError::Unavailable)?;
    if expiry == 0 {
        return Err(ApplicationFlowBindingError::Unavailable);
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
            allow_http_loopback,
            principal_id: ACTOR,
            now,
        },
        Some(expiry),
    )
    .await?;
    if prepared.verification.instance.expires_at.is_none()
        || prepared.verification.instance.expires_at > parent.expires_at
    {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    prepared.verification.instance.context[OIDC_CREDENTIAL_CONTEXT] = json!({
        "schema_version":1,"parent_instance_id":parent.id,"organization_id":parent.organization_id,
        "parent_scope_digest":parent_scope_digest(parent)?,
        "binding_digest":binding_digest(&prepared.binding)?,
    });
    Ok(prepared)
}

pub(crate) fn require_child_scope(
    parent: &FlowInstanceRecord,
    child: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
) -> Result<(), ApplicationFlowBindingError> {
    let marker = &child.context[OIDC_CREDENTIAL_CONTEXT];
    if child.organization_id != parent.organization_id
        || child.flow_definition_id != binding.definition.definition_id
        || child.external_reference.as_deref() != Some(parent.id.as_str())
        || child.expires_at.is_none()
        || child.expires_at > parent.expires_at
        || child
            .context
            .get("callback_url")
            .is_some_and(|value| !value.is_null())
        || marker["schema_version"] != 1
        || marker["parent_instance_id"] != parent.id
        || marker["organization_id"] != parent.organization_id
        || marker["parent_scope_digest"] != parent_scope_digest(parent)?
        || marker["binding_digest"] != binding_digest(binding)?
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

pub(crate) fn verified_subject(
    committed: &crate::CommittedVerificationFinalization,
) -> Result<String, ApplicationFlowBindingError> {
    committed
        .instance()
        .result
        .as_ref()
        .and_then(|result| result.get("verified_claims"))
        .and_then(|claims| claims.get("sub"))
        .and_then(serde_json::Value::as_str)
        .filter(|subject| bounded_principal(subject))
        .map(str::to_owned)
        .ok_or(ApplicationFlowBindingError::SubjectRequired)
}
