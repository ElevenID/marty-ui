//! Shared managed OIDC authentication admission and completion.
//! The registered provider owns credentials and tokens. Flow owns the immutable
//! application selection, membership gate and one-use authentication result.

use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::post,
    Json, Router,
};
use marty_service_contracts::oidc_provider_registry::valid_https_endpoint;
use marty_verification::flow::{FlowInstanceStatus, TransitionOutcome};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use crate::{
    advance_instance_record, application_binding::valid_application_id,
    start_instance_record_with_trusted_context, AdvanceFlowRequest, ApplicationFlowBinding,
    ApplicationFlowBindingError, ApprovalStrategy, DefinitionStatus, FlowDefinitionRecord,
    FlowExtensionRequest, FlowHttpError, FlowHttpState, FlowInstanceRecord, FlowType,
    StartFlowRequest, VerificationDefinitionBinding, EXISTING_PRINCIPAL_SUBJECT,
};

pub const OIDC_AUTHENTICATION_EXTENSION: &str = "urn:marty:flow:oidc-authentication:v1";
pub(crate) const OIDC_CONTEXT: &str = "_marty_oidc_authentication_v1";
const ACTOR: &str = "keycloak-managed-authentication";
const EXTERNAL_ACTOR: &str = "auth-managed-oidc-authentication";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcApplicationConfiguration {
    pub client_id: String,
    #[serde(default)]
    pub identity_provider: Option<String>,
    /// An exact operator-registered external issuer, not an outbound URL to
    /// resolve from Flow. Mutually exclusive with a Keycloak broker alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_registration:
        Option<marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance: Option<marty_service_contracts::oidc_assurance::OidcRelyingPartyAssurance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composition: Option<crate::AuthenticationCompositionReference>,
    /// A provider-side credential login, independent of the RP composition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_method: Option<crate::AuthenticationCredentialRequirement>,
}

impl OidcApplicationConfiguration {
    pub(crate) fn validate_registration(
        &self,
        organization_id: &str,
        application_id: &str,
    ) -> Result<(), ApplicationFlowBindingError> {
        use marty_service_contracts::oidc_provider_registry::configured_registry;
        let registry =
            configured_registry().map_err(|_| ApplicationFlowBindingError::Unavailable)?;
        match (registry.as_ref(), self.provider_registration.as_ref()) {
            (Some(registry), Some(reference)) => {
                let registration = registry
                    .validate_selection(
                        organization_id,
                        application_id,
                        reference,
                        &self.client_id,
                        self.external_issuer.as_deref(),
                    )
                    .map_err(|_| ApplicationFlowBindingError::Changed)?;
                if self.credential_method.is_some()
                    && registration.adapter != marty_service_contracts::oidc_provider_registry::OidcProviderAdapter::Keycloak
                {
                    return Err(ApplicationFlowBindingError::Invalid);
                }
                if let Some(assurance) = &self.assurance {
                    assurance
                        .validate_capabilities(&registration.qualified_capabilities)
                        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
                }
                Ok(())
            }
            (None, None)
                if self.assurance.is_none()
                    && self.composition.is_none()
                    && self.credential_method.is_none() =>
            {
                Ok(())
            }
            _ => Err(ApplicationFlowBindingError::Unavailable),
        }
    }

    pub(crate) fn validate(
        &self,
        organization_id: &str,
    ) -> Result<(), ApplicationFlowBindingError> {
        let organization = uuid::Uuid::parse_str(organization_id)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        if organization.to_string() != organization_id || !bounded_token(&self.client_id, 1, 128) {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        if let Some(assurance) = &self.assurance {
            assurance
                .validate()
                .map_err(|_| ApplicationFlowBindingError::Invalid)?;
            if self.provider_registration.is_none() {
                return Err(ApplicationFlowBindingError::Invalid);
            }
        }
        if let Some(composition) = &self.composition {
            composition.validate()?;
            if self.provider_registration.is_none() {
                return Err(ApplicationFlowBindingError::Invalid);
            }
        }
        if let Some(method) = &self.credential_method {
            method.validate()?;
            if self.provider_registration.is_none()
                || self.identity_provider.is_some()
                || self.external_issuer.is_some()
                || self
                    .assurance
                    .as_ref()
                    .is_some_and(|assurance| assurance.native_password_totp)
            {
                return Err(ApplicationFlowBindingError::Invalid);
            }
        }
        if let Some(issuer) = &self.external_issuer {
            if self.identity_provider.is_some() || !valid_external_issuer(issuer) {
                return Err(ApplicationFlowBindingError::Invalid);
            }
        }
        if let Some(alias) = &self.identity_provider {
            let prefix = format!("org-{organization_id}-");
            if !alias
                .strip_prefix(&prefix)
                .is_some_and(valid_application_id)
            {
                return Err(ApplicationFlowBindingError::Invalid);
            }
        }
        Ok(())
    }
}

fn valid_external_issuer(value: &str) -> bool {
    bounded_token(value, 1, 2048)
        && url::Url::parse(value).is_ok_and(|url| valid_https_endpoint(&url))
}

pub(crate) fn registered_oidc_extension(extension: &FlowExtensionRequest) -> bool {
    extension.extension_uri == OIDC_AUTHENTICATION_EXTENSION
        && extension.extension_version == "1"
        && extension.extends_flow_type == FlowType::Custom
        && extension.entry_step_id == "authenticate"
        && extension.config.is_empty()
        && extension.steps.len() == 2
        && extension
            .steps
            .iter()
            .zip([
                ("authenticate", "oidc_authenticate"),
                ("verify_membership", "verify_existing_membership"),
            ])
            .all(|(step, (id, action))| {
                step.step_id == id
                    && step.action == action
                    && step.config.is_empty()
                    && step.timeout_seconds.is_none()
            })
        && extension.transitions.len() == 1
        && extension.transitions[0].from_step_id == "authenticate"
        && extension.transitions[0].to_step_id == "verify_membership"
        && TransitionOutcome::from(extension.transitions[0].outcome) == TransitionOutcome::Success
        && extension.transitions[0].condition.is_none()
}

pub(crate) fn is_oidc_extension(value: Option<&Value>) -> bool {
    value
        .and_then(|value| serde_json::from_value::<FlowExtensionRequest>(value.clone()).ok())
        .is_some_and(|extension| registered_oidc_extension(&extension))
}

pub(crate) fn validate_oidc_definition(
    selected: &VerificationDefinitionBinding,
    definition: &FlowDefinitionRecord,
) -> Result<(), ApplicationFlowBindingError> {
    let supported = selected.organization_id == definition.organization_id
        && selected.definition_id == definition.id
        && selected.version == definition.version
        && selected.version > 0
        && definition.status == DefinitionStatus::Active
        && definition.flow_type == FlowType::Custom
        && is_oidc_extension(definition.extension.as_ref())
        && definition.approval_strategy == ApprovalStrategy::Auto
        && definition.hooks.is_empty()
        && definition.trigger.is_none()
        && definition.preconditions.is_empty()
        && definition.credential_template_id.is_none()
        && definition.application_template_id.is_none()
        && definition.presentation_policy_id.is_none()
        && definition.trust_profile_id.is_none()
        && definition.delivery_destination_profile_id.is_none()
        && definition.deployment_profile_id.is_none()
        && definition.deployment_profile_ids.is_empty()
        && (30..=3_600).contains(&definition.default_timeout_seconds)
        && definition.default_timeout_seconds.is_multiple_of(60);
    if !supported {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    let kernel = definition
        .kernel()
        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    if kernel.steps.len() != 2
        || kernel.transitions.len() != 1
        || kernel.steps[0].protocol_step != "oidc_authenticate"
        || kernel.steps[1].protocol_step != "verify_existing_membership"
        || kernel.start_step_id != kernel.steps[0].id
        || kernel.transitions[0].from_step_id != kernel.steps[0].id
        || kernel.transitions[0].to_step_id != kernel.steps[1].id
        || kernel.transitions[0].outcome != TransitionOutcome::Success
        || definition.steps.iter().zip([
            ("authenticate", "oidc_authenticate", "wait"),
            ("verify_membership", "verify_existing_membership", "verification"),
        ]).any(|(step, (id, action, kind))| {
            step["config"] != json!({"extension_step_id":id,"extension_action":action,"protocol_step":action})
                || step["step_type"] != kind
                || step.get("timeout_seconds").is_some_and(|value| !value.is_null())
                || step.as_object().is_none_or(|object| object.keys().any(|key| {
                    !["id","name","description","step_type","config","timeout_seconds"].contains(&key.as_str())
                }))
        })
        || definition.transitions[0]
            .get("condition_expression")
            .is_some_and(|v| !v.is_null())
    {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    Ok(())
}

pub(crate) fn configuration_digest(
    selected: &VerificationDefinitionBinding,
    application_id: &str,
    configuration: &OidcApplicationConfiguration,
) -> Result<String, ApplicationFlowBindingError> {
    digest(
        "marty.flow/oidc-application/v1",
        &json!({
            "definition": selected, "application_id": application_id,
            "oidc": configuration, "account_policy": EXISTING_PRINCIPAL_SUBJECT,
        }),
    )
}

pub(crate) fn digest(
    domain: &'static str,
    value: &Value,
) -> Result<String, ApplicationFlowBindingError> {
    marty_oid4vp_contract::digest_domain_json(domain, value)
        .map_err(|_| ApplicationFlowBindingError::Invalid)
}

fn bounded_token(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartOidcAuthentication {
    pub organization_id: String,
    pub application_id: String,
    pub client_id: String,
    pub authentication_session_id: String,
    pub nonce: String,
}

#[derive(Serialize)]
struct StartedOidcAuthentication {
    instance_id: String,
    authentication_method: &'static str,
    identity_provider: Option<String>,
    binding_revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompleteOidcAuthentication {
    pub instance_id: String,
    pub authentication_session_id: String,
    pub subject: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OidcAdmission {
    pub application_id: String,
    pub client_id: String,
    pub binding_revision: u64,
    pub configuration_digest: String,
    pub session_digest: String,
    pub nonce_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_subject_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_evidence:
        Option<marty_service_contracts::oidc_assurance::OidcRelyingPartyAssuranceEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_receipt: Option<crate::oidc_credential::OidcCredentialReceipt>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub consumed_at: Option<OffsetDateTime>,
}

impl OidcAdmission {
    pub(crate) fn from_instance(
        instance: &FlowInstanceRecord,
    ) -> Result<Self, ApplicationFlowBindingError> {
        serde_json::from_value(
            instance
                .context
                .get(OIDC_CONTEXT)
                .cloned()
                .ok_or(ApplicationFlowBindingError::Unavailable)?,
        )
        .map_err(|_| ApplicationFlowBindingError::Invalid)
    }

    pub(crate) fn validate_binding(
        &self,
        instance: &FlowInstanceRecord,
        binding: &ApplicationFlowBinding,
    ) -> Result<(), ApplicationFlowBindingError> {
        if self.consumed_at.is_some()
            || binding.oidc.as_ref().is_none_or(|oidc| {
                oidc.client_id != self.client_id || oidc.external_issuer != self.external_issuer
            })
            || binding.organization_id != instance.organization_id
            || binding.definition.definition_id != instance.flow_definition_id
            || binding.application_id != self.application_id
            || binding.revision != self.binding_revision
            || binding.policy_configuration_digest != self.configuration_digest
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        Ok(())
    }
}

pub(crate) fn prepare_oidc_start(
    binding: &ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    input: &StartOidcAuthentication,
    now: OffsetDateTime,
) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
    prepare_oidc_start_for(binding, definition, input, None, now)
}

pub(crate) fn prepare_oidc_start_for(
    binding: &ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    input: &StartOidcAuthentication,
    external_issuer: Option<&str>,
    now: OffsetDateTime,
) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
    binding.validate_selection(&input.organization_id, &input.application_id, definition)?;
    if binding.oidc.as_ref().is_none_or(|oidc| {
        oidc.client_id != input.client_id || oidc.external_issuer.as_deref() != external_issuer
    }) || !bounded_token(&input.authentication_session_id, 16, 256)
        || !bounded_token(&input.nonce, 16, 512)
    {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    let admission = OidcAdmission {
        application_id: binding.application_id.clone(),
        client_id: input.client_id.clone(),
        binding_revision: binding.revision,
        configuration_digest: binding.policy_configuration_digest.clone(),
        session_digest: digest(
            "marty.flow/oidc-session/v1",
            &json!(input.authentication_session_id),
        )?,
        nonce_digest: digest("marty.flow/oidc-nonce/v1", &json!(input.nonce))?,
        external_issuer: external_issuer.map(str::to_owned),
        external_subject_digest: None,
        assurance_evidence: None,
        credential_receipt: None,
        consumed_at: None,
    };
    start_instance_record_with_trusted_context(
        definition,
        StartFlowRequest {
            organization_id: input.organization_id.clone(),
            flow_definition_id: definition.id.clone(),
            subject_id: None,
            subject_type: "principal".into(),
            external_reference: None,
            initial_context: json!({}),
        },
        if external_issuer.is_some() {
            EXTERNAL_ACTOR
        } else {
            ACTOR
        },
        now,
        Map::from_iter([(OIDC_CONTEXT.into(), json!(admission))]),
    )
    .map_err(|_| ApplicationFlowBindingError::Invalid)
}

pub(crate) async fn require_active_member(
    providers: &crate::FlowProviderRegistry,
    organization_id: &str,
    subject: &str,
) -> Result<(), ApplicationFlowBindingError> {
    if !bounded_token(subject, 1, 255) {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    let member = providers
        .tenant_membership
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?
        .membership(subject, organization_id)
        .await
        .map_err(|_| ApplicationFlowBindingError::Unavailable)?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if member.principal_id != subject
        || member.tenant_id != organization_id
        || member.status != "active"
    {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    Ok(())
}

pub(crate) fn complete_oidc_instance(
    definition: &FlowDefinitionRecord,
    instance: &FlowInstanceRecord,
    input: &CompleteOidcAuthentication,
    now: OffsetDateTime,
) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
    let admission = OidcAdmission::from_instance(instance)?;
    if instance.id != input.instance_id
        || instance.expires_at.is_none_or(|expiry| expiry <= now)
        || admission.consumed_at.is_some()
        || !bounded_token(&input.authentication_session_id, 16, 256)
        || !bounded_token(&input.subject, 1, 255)
        || admission.credential_receipt.as_ref().is_some_and(|proof| {
            proof.subject != input.subject || proof.consumed_at > now || proof.valid_until <= now
        })
        || admission.session_digest
            != digest(
                "marty.flow/oidc-session/v1",
                &json!(input.authentication_session_id),
            )?
    {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    // Keycloak's final required-action gate revalidates this same outcome.
    // It may not change the subject or revive an already consumed result.
    if instance.status == FlowInstanceStatus::Completed
        && instance.subject_id.as_deref() == Some(input.subject.as_str())
    {
        return Ok(instance.clone());
    }
    if instance.status != FlowInstanceStatus::InProgress {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    let advance = || AdvanceFlowRequest {
        step_result: "success".into(),
        data: json!({}),
    };
    let actor = if admission.external_issuer.is_some() {
        EXTERNAL_ACTOR
    } else {
        ACTOR
    };
    let authenticated = advance_instance_record(definition, instance, advance(), actor, now)
        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    let mut completed = advance_instance_record(definition, &authenticated, advance(), actor, now)
        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    if completed.status != FlowInstanceStatus::Completed {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    completed.subject_id = Some(input.subject.clone());
    completed.result = Some(json!({"authenticated": true}));
    Ok(completed)
}

#[derive(Clone)]
struct BridgeState {
    flow: FlowHttpState,
    authenticator: Arc<mmf_security::ServiceTokenAuthenticator>,
}

/// Mount exclusively on the managed keyless HTTPS listener, never Gateway's
/// ordinary/public Flow router. Missing dedicated credentials disable routing.
pub fn flow_oidc_authority_router(state: FlowHttpState, token: Option<String>) -> Router {
    let Some(token) = token else {
        return Router::new();
    };
    let Ok(authenticator) = mmf_security::ServiceTokenAuthenticator::new(Some(token), true) else {
        return Router::new();
    };
    let issuer_routes = Router::new()
        .route(
            "/internal/v1/authentication/oidc/issuer/authorize",
            post(authorize_issuer),
        )
        .route(
            "/internal/v1/authentication/oidc/issuer/refresh",
            post(refresh_issuer),
        )
        .layer(middleware::from_fn(issuer_no_store));
    let credential_routes = Router::new()
        .route(
            "/internal/v1/authentication/oidc/credential/start",
            post(start_credential),
        )
        .route(
            "/internal/v1/authentication/oidc/credential/read",
            post(read_credential),
        )
        .route(
            "/internal/v1/authentication/oidc/credential/consume",
            post(consume_credential),
        )
        .route(
            "/internal/v1/authentication/oidc/credential/cancel",
            post(cancel_credential),
        )
        .layer(middleware::from_fn(issuer_no_store));
    Router::new()
        .route("/internal/v1/authentication/oidc/start", post(start))
        .route("/internal/v1/authentication/oidc/complete", post(complete))
        .merge(issuer_routes)
        .merge(credential_routes)
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(BridgeState {
            flow: state,
            authenticator: Arc::new(authenticator),
        })
}

fn authenticate(state: &BridgeState, headers: &HeaderMap) -> Result<(), FlowHttpError> {
    if headers.get_all("x-service-token").iter().count() != 1
        || state
            .authenticator
            .authenticate(headers.get("x-service-token").and_then(|v| v.to_str().ok()))
            .is_err()
    {
        return Err(FlowHttpError::new(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Keycloak workload authentication required",
        ));
    }
    Ok(())
}

fn http_error(_: ApplicationFlowBindingError) -> FlowHttpError {
    FlowHttpError::new(
        StatusCode::CONFLICT,
        "FLOW.AUTHENTICATION_UNAVAILABLE",
        "Managed authentication is unavailable, changed, expired or already used",
    )
}

async fn start(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<StartOidcAuthentication>,
) -> Result<Json<StartedOidcAuthentication>, FlowHttpError> {
    authenticate(&state, &headers)?;
    let binding = state
        .flow
        .repository
        .application_flow_binding(&input.organization_id, &input.application_id)
        .await?
        .ok_or_else(|| http_error(ApplicationFlowBindingError::Unavailable))?;
    let definition = state
        .flow
        .repository
        .definition(&binding.definition.definition_id)
        .await?
        .ok_or_else(|| http_error(ApplicationFlowBindingError::Unavailable))?;
    let instance = prepare_oidc_start(&binding, &definition, &input, OffsetDateTime::now_utc())
        .map_err(http_error)?;
    if !state
        .flow
        .repository
        .save_oidc_start(&binding, &instance)
        .await?
    {
        return Err(http_error(ApplicationFlowBindingError::Changed));
    }
    Ok(Json(StartedOidcAuthentication {
        instance_id: instance.id,
        authentication_method: if binding
            .oidc
            .as_ref()
            .is_some_and(|oidc| oidc.credential_method.is_some())
        {
            "open_badge"
        } else {
            "native"
        },
        identity_provider: binding.oidc.and_then(|oidc| oidc.identity_provider),
        binding_revision: binding.revision,
    }))
}

async fn complete(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<CompleteOidcAuthentication>,
) -> Result<Json<Value>, FlowHttpError> {
    authenticate(&state, &headers)?;
    state
        .flow
        .repository
        .complete_oidc_authentication(&state.flow.providers, &input)
        .await
        .map_err(http_error)?;
    Ok(Json(json!({"instance_id": input.instance_id})))
}

async fn issuer_no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn credential_action(
    state: BridgeState,
    headers: HeaderMap,
    input: crate::oidc_credential::OidcCredentialRequest,
    action: crate::oidc_credential::CredentialAction,
) -> Result<Json<crate::oidc_credential::OidcCredentialResponse>, FlowHttpError> {
    authenticate(&state, &headers)?;
    state
        .flow
        .repository
        .oidc_credential_action(
            &state.flow.providers,
            &state.flow.verification.callback_destinations,
            &state.flow.verification.verification_start,
            &state.flow.public_base_url,
            state.flow.verification.allow_http_loopback,
            &input,
            action,
        )
        .await
        .map(Json)
        .map_err(http_error)
}

async fn start_credential(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<crate::oidc_credential::OidcCredentialRequest>,
) -> Result<Json<crate::oidc_credential::OidcCredentialResponse>, FlowHttpError> {
    credential_action(
        state,
        headers,
        input,
        crate::oidc_credential::CredentialAction::Start,
    )
    .await
}

async fn read_credential(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<crate::oidc_credential::OidcCredentialRequest>,
) -> Result<Json<crate::oidc_credential::OidcCredentialResponse>, FlowHttpError> {
    credential_action(
        state,
        headers,
        input,
        crate::oidc_credential::CredentialAction::Read,
    )
    .await
}

async fn consume_credential(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<crate::oidc_credential::OidcCredentialRequest>,
) -> Result<Json<crate::oidc_credential::OidcCredentialResponse>, FlowHttpError> {
    credential_action(
        state,
        headers,
        input,
        crate::oidc_credential::CredentialAction::Consume,
    )
    .await
}

async fn cancel_credential(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<crate::oidc_credential::OidcCredentialRequest>,
) -> Result<Json<crate::oidc_credential::OidcCredentialResponse>, FlowHttpError> {
    credential_action(
        state,
        headers,
        input,
        crate::oidc_credential::CredentialAction::Cancel,
    )
    .await
}

async fn authorize_issuer(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<crate::oidc_issuer::AuthorizeOidcIssuer>,
) -> Result<Json<crate::oidc_issuer::OidcIssuerGrantResponse>, FlowHttpError> {
    authenticate(&state, &headers)?;
    state
        .flow
        .repository
        .authorize_oidc_issuer(&state.flow.providers, &input)
        .await
        .map(Json)
        .map_err(issuer_http_error)
}

async fn refresh_issuer(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(input): Json<crate::oidc_issuer::RefreshOidcIssuer>,
) -> Result<Json<crate::oidc_issuer::OidcIssuerGrantResponse>, FlowHttpError> {
    authenticate(&state, &headers)?;
    let (grant_id, scope) = input.into_authorization().map_err(issuer_http_error)?;
    state
        .flow
        .repository
        .refresh_oidc_issuer(&state.flow.providers, &scope, grant_id)
        .await
        .map(Json)
        .map_err(issuer_http_error)
}

fn issuer_http_error(error: ApplicationFlowBindingError) -> FlowHttpError {
    match error {
        ApplicationFlowBindingError::Invalid => FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "FLOW.ISSUER_GRANT_INVALID",
            "Invalid managed issuer grant request",
        ),
        ApplicationFlowBindingError::Repository(_) | ApplicationFlowBindingError::Provider(_) => {
            FlowHttpError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "FLOW.ISSUER_GRANT_UNAVAILABLE",
                "Managed issuer authorization is unavailable",
            )
        }
        _ => http_error(error),
    }
}

#[cfg(test)]
#[path = "oidc_authentication_tests.rs"]
mod tests;
