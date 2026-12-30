//! Organization/application selection of an existing immutable verification Flow.
//!
//! This is application configuration, not a new public Marty Flow purpose. The
//! authentication adapter reuses the same definition binding as delegated starts.
//! Its output is verification evidence; Auth independently checks existing subject
//! membership before a session can be created.

use axum::{
    extract::{Path, Query},
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};

pub(crate) use marty_service_contracts::oidc_provider_registry::valid_identifier as valid_application_id;
use mmf_push::WebhookDestinationRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::{
    defined_verification::valid_policy_digest,
    definition_references,
    http_read::{authenticate_gateway_service, authorize, FlowRequestState},
    validate_definition_references, DefinedVerificationError, FlowDefinitionRecord, FlowHttpError,
    FlowHttpState, FlowProviderError, FlowProviderRegistry, OidcApplicationConfiguration,
    PreparedVerificationStart, RepositoryError, ResolvedPresentationPolicy, SigningIdentity,
    VerificationDefinitionBinding, VerificationStartContext, VerificationStartOptions,
    REQUEST_ALGORITHM, REQUEST_FORMAT, REQUEST_PURPOSE,
};

pub const EXISTING_PRINCIPAL_SUBJECT: &str = "existing_principal_subject";
pub(crate) const APPLICATION_BINDING_CONTEXT: &str = "_marty_application_flow_binding_v1";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationFlowBinding {
    pub organization_id: String,
    pub application_id: String,
    pub definition: VerificationDefinitionBinding,
    #[serde(default)]
    pub issuer_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcApplicationConfiguration>,
    pub policy_configuration_digest: String,
    pub account_policy: String,
    pub enabled: bool,
    pub revision: u64,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: time::OffsetDateTime,
    #[serde(skip_serializing)]
    pub(crate) definition_snapshot: FlowDefinitionRecord,
    #[serde(skip_serializing)]
    pub(crate) dependency_configuration_digest: String,
    #[serde(default, skip_serializing)]
    pub(crate) composition_definition_snapshot: Option<FlowDefinitionRecord>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateApplicationFlowBinding {
    pub organization_id: String,
    pub flow_definition_id: String,
    pub flow_definition_version: u32,
    #[serde(default)]
    pub issuer_did: String,
    #[serde(default)]
    pub oidc: Option<OidcApplicationConfiguration>,
    pub account_policy: String,
    pub enabled: bool,
    #[serde(default)]
    pub expected_revision: u64,
}

#[derive(Debug, Error)]
pub enum ApplicationFlowBindingError {
    #[error("FLOW.APPLICATION_BINDING_INVALID")]
    Invalid,
    #[error("FLOW.APPLICATION_BINDING_UNAVAILABLE")]
    Unavailable,
    #[error("FLOW.APPLICATION_BINDING_CHANGED")]
    Changed,
    #[error("FLOW.APPLICATION_CALLBACK_REJECTED")]
    CallbackRejected,
    #[error("FLOW.APPLICATION_BINDING_UNSUPPORTED_DEPENDENCIES")]
    UnsupportedDependencies,
    #[error("FLOW.APPLICATION_BINDING_HOLDER_PROOF_REQUIRED")]
    HolderProofRequired,
    #[error("FLOW.APPLICATION_BINDING_SUBJECT_REQUIRED")]
    SubjectRequired,
    #[error(transparent)]
    Definition(#[from] DefinedVerificationError),
    #[error(transparent)]
    Provider(#[from] FlowProviderError),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

impl ApplicationFlowBinding {
    pub(crate) fn validate_selection(
        &self,
        organization_id: &str,
        application_id: &str,
        definition: &FlowDefinitionRecord,
    ) -> Result<(), ApplicationFlowBindingError> {
        if !self.enabled
            || self.organization_id != organization_id
            || self.application_id != application_id
            || self.definition.organization_id != organization_id
            || !valid_application_id(application_id)
            || self.revision == 0
            || self.account_policy != EXISTING_PRINCIPAL_SUBJECT
            || !valid_policy_digest(&self.policy_configuration_digest)
            || !valid_policy_digest(&self.dependency_configuration_digest)
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        if let Some(oidc) = &self.oidc {
            oidc.validate(organization_id)?;
            oidc.validate_registration(organization_id, application_id)?;
            crate::oidc_authentication::validate_oidc_definition(&self.definition, definition)?;
            let digest = crate::oidc_authentication::configuration_digest(
                &self.definition,
                application_id,
                oidc,
            )?;
            if !self.issuer_did.is_empty()
                || self.policy_configuration_digest != digest
                || self.dependency_configuration_digest
                    != crate::authentication_composition::dependency_digest(
                        &digest,
                        self.composition_definition_snapshot.as_ref(),
                    )?
            {
                return Err(ApplicationFlowBindingError::Changed);
            }
            match (&oidc.composition, &self.composition_definition_snapshot) {
                (None, None) => {}
                (Some(reference), Some(snapshot)) => {
                    crate::authentication_composition::validate_composition_definition(
                        &reference.selected(organization_id),
                        snapshot,
                    )?;
                }
                _ => return Err(ApplicationFlowBindingError::Changed),
            }
        } else {
            if self.composition_definition_snapshot.is_some() {
                return Err(ApplicationFlowBindingError::Invalid);
            }
            self.definition.validate(definition)?;
        }
        // This additionally detects edits that incorrectly retain a version.
        if definition != &self.definition_snapshot {
            return Err(ApplicationFlowBindingError::Changed);
        }
        if definition.deployment_profile_id.is_some()
            || !definition.deployment_profile_ids.is_empty()
        {
            return Err(ApplicationFlowBindingError::UnsupportedDependencies);
        }
        Ok(())
    }

    pub(crate) fn disabled_revision(
        mut self,
        input: &UpdateApplicationFlowBinding,
        now: time::OffsetDateTime,
    ) -> Result<Self, ApplicationFlowBindingError> {
        if input.enabled
            || input.organization_id != self.organization_id
            || input.flow_definition_id != self.definition.definition_id
            || input.flow_definition_version != self.definition.version
            || input.issuer_did != self.issuer_did
            || input.oidc != self.oidc
            || input.account_policy != self.account_policy
            || input.expected_revision != self.revision
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        self.enabled = false;
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or(ApplicationFlowBindingError::Invalid)?;
        self.updated_at = now;
        Ok(self)
    }
}

/// No public request can manufacture this preparation. Persistence rechecks
/// the selected binding and definition under row locks before returning a URI.
#[derive(Debug)]
pub(crate) struct PreparedBoundVerification {
    pub(crate) binding: ApplicationFlowBinding,
    pub(crate) verification: PreparedVerificationStart,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_bound_verification(
    providers: &FlowProviderRegistry,
    callbacks: &WebhookDestinationRegistry,
    binding: ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    organization_id: &str,
    application_id: &str,
    callback_url: &str,
    external_reference: &str,
    options: &VerificationStartOptions,
    context: VerificationStartContext<'_>,
) -> Result<PreparedBoundVerification, ApplicationFlowBindingError> {
    prepare_bound_verification_inner(
        providers,
        callbacks,
        binding,
        definition,
        organization_id,
        application_id,
        Some(callback_url),
        external_reference,
        options,
        context,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_bound_verification_inner(
    providers: &FlowProviderRegistry,
    callbacks: &WebhookDestinationRegistry,
    binding: ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    organization_id: &str,
    application_id: &str,
    callback_url: Option<&str>,
    external_reference: &str,
    options: &VerificationStartOptions,
    context: VerificationStartContext<'_>,
    expiry_minutes: Option<u16>,
) -> Result<PreparedBoundVerification, ApplicationFlowBindingError> {
    if binding.oidc.is_some() {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    binding.validate_selection(organization_id, application_id, definition)?;
    if external_reference.is_empty() || external_reference.len() > 512 {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    if let Some(callback_url) = callback_url {
        callbacks
            .require(organization_id, callback_url)
            .map_err(|_| ApplicationFlowBindingError::CallbackRejected)?;
    }
    let dependencies = resolve_dependencies(
        providers,
        organization_id,
        definition
            .presentation_policy_id
            .as_deref()
            .ok_or(ApplicationFlowBindingError::Unavailable)?,
        &binding.issuer_did,
    )
    .await?;
    require_supported_dependencies(definition, &dependencies)?;
    if dependencies.digest != binding.dependency_configuration_digest {
        return Err(ApplicationFlowBindingError::Changed);
    }
    let mut verification = crate::prepare_registered_verification_start(
        providers,
        callbacks,
        definition,
        &binding.definition,
        &binding.issuer_did,
        &binding.policy_configuration_digest,
        crate::RegisteredVerificationProtocol::default(),
        expiry_minutes,
        uuid::Uuid::new_v4(),
        options,
        context,
    )
    .await?;
    // Admission may cross remote-owner reads. Check the canonical producer's
    // actual frozen query, policy/authority and signer against the approved
    // dependency read; never substitute a second request builder or executor.
    let frozen =
        crate::presentation_request::load_frozen_flow_presentation_request(&verification.instance)
            .map_err(|_| ApplicationFlowBindingError::Changed)?;
    if frozen.policy_revision != dependencies.resolved.policy.policy_revision
        || frozen.credential_authority != dependencies.resolved.policy.credential_authority
        || verification.instance.context[crate::defined_verification::REQUEST_DIGEST]
            != json!(dependencies.request_digest)
        || verification.instance.context["oid4vp_signing_identity"] != json!(dependencies.identity)
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    if let Some(callback_url) = callback_url {
        verification.instance.context["callback_url"] = json!(callback_url);
    }
    verification.instance.external_reference = Some(external_reference.to_owned());
    verification.instance.context[APPLICATION_BINDING_CONTEXT] = json!({
        "organization_id": binding.organization_id,
        "application_id": binding.application_id,
        "revision": binding.revision,
        "definition": binding.definition,
        "policy_configuration_digest": binding.policy_configuration_digest,
        "dependency_configuration_digest": binding.dependency_configuration_digest,
        "issuer_did": binding.issuer_did,
        "account_policy": binding.account_policy,
    });
    Ok(PreparedBoundVerification {
        binding,
        verification,
    })
}

struct ApplicationVerificationDependencies {
    resolved: ResolvedPresentationPolicy,
    identity: SigningIdentity,
    request_digest: String,
    digest: String,
}

async fn resolve_dependencies(
    providers: &FlowProviderRegistry,
    organization_id: &str,
    policy_id: &str,
    issuer_did: &str,
) -> Result<ApplicationVerificationDependencies, ApplicationFlowBindingError> {
    let resolved = crate::resolve_flow_presentation_policy(providers, policy_id, organization_id)
        .await
        .map_err(|error| {
            DefinedVerificationError::Start(crate::FlowVerificationStartError::Presentation(error))
        })?;
    // A valid, issuer-signed membership credential can also be publicly shared.
    // Authentication must require its holder's proof for the verifier's fresh
    // transaction, using the existing policy and presentation verifier.
    if !resolved.policy.holder_binding_required {
        return Err(ApplicationFlowBindingError::HolderProofRequired);
    }
    require_principal_projection(&resolved)?;
    let artifacts =
        crate::presentation_request::build_resolved_flow_presentation_request(providers, &resolved)
            .await
            .map_err(|error| {
                DefinedVerificationError::Start(crate::FlowVerificationStartError::Presentation(
                    error,
                ))
            })?;
    let request_digest = crate::defined_verification::verification_request_digest(&artifacts)?;
    let identity = providers
        .signing_identity
        .as_ref()
        .ok_or(FlowProviderError::Unavailable {
            provider: "signing_identity",
        })?
        .resolve(
            organization_id,
            issuer_did,
            REQUEST_PURPOSE,
            REQUEST_FORMAT,
            Some(REQUEST_ALGORITHM),
        )
        .await?;
    identity.validate_binding(
        organization_id,
        issuer_did,
        REQUEST_PURPOSE,
        REQUEST_FORMAT,
        Some(REQUEST_ALGORITHM),
    )?;
    let digest = marty_oid4vp_contract::digest_domain_json(
        "marty.flow/application-verification-dependencies/v1",
        &json!({
            "policy": resolved.policy,
            "requirements": resolved.requirements,
            "signing_identity": identity,
            "request_digest": request_digest,
        }),
    )
    .map_err(|_| ApplicationFlowBindingError::Invalid)?;
    Ok(ApplicationVerificationDependencies {
        resolved,
        identity,
        request_digest,
        digest,
    })
}

fn require_principal_projection(
    resolved: &ResolvedPresentationPolicy,
) -> Result<(), ApplicationFlowBindingError> {
    // Auth consumes the policy owner's filtered authenticated claims. A single
    // required credential and one required `sub` projection make that source
    // unambiguous. Type-only JWT profiles intentionally project no claims and
    // therefore require a future owner-qualified subject projection first.
    let [(requirement, _template)] = resolved.requirements.as_slice() else {
        return Err(ApplicationFlowBindingError::SubjectRequired);
    };
    let claims = requirement
        .get("requested_claims")
        .and_then(serde_json::Value::as_array)
        .ok_or(ApplicationFlowBindingError::SubjectRequired)?;
    let mut subjects = claims
        .iter()
        .filter(|claim| claim.get("claim_name").and_then(serde_json::Value::as_str) == Some("sub"));
    let subject = subjects
        .next()
        .ok_or(ApplicationFlowBindingError::SubjectRequired)?;
    if requirement.get("required") != Some(&serde_json::Value::Bool(true))
        || subject.get("required") != Some(&serde_json::Value::Bool(true))
        || subject.get("accept_derived") != Some(&serde_json::Value::Bool(false))
        || subject
            .get("predicate_spec")
            .is_some_and(|predicate| !predicate.is_null())
        || subjects.next().is_some()
        || requirement.get("expected_securing_profile").is_some()
    {
        return Err(ApplicationFlowBindingError::SubjectRequired);
    }
    Ok(())
}

fn require_supported_dependencies(
    definition: &FlowDefinitionRecord,
    dependencies: &ApplicationVerificationDependencies,
) -> Result<(), ApplicationFlowBindingError> {
    // Deployment bindings and separately configured Trust Profile behavior
    // cannot be silently discarded by the canonical verifier. Saved-policy
    // authority continues through the existing Policy owner (including its
    // standard non-SD-JWT live trust checks). A definition-level Trust reference
    // is supported only when the policy owner returned that exact typed snapshot.
    if definition.deployment_profile_id.is_some()
        || !definition.deployment_profile_ids.is_empty()
        || definition.trust_profile_id.as_deref().is_some_and(|id| {
            dependencies
                .resolved
                .policy
                .credential_authority
                .as_ref()
                .is_none_or(|authority| authority.profile.id != id)
        })
    {
        return Err(ApplicationFlowBindingError::UnsupportedDependencies);
    }
    Ok(())
}

/// Called by the existing canonical definition checks on request retrieval and
/// submission. This adds the application configuration pin without replacing
/// the verifier, delegated admission, policy evaluation or receipt machinery.
pub(crate) async fn validate_application_configuration(
    providers: &FlowProviderRegistry,
    instance: &crate::FlowInstanceRecord,
) -> Result<(), ApplicationFlowBindingError> {
    let Some(snapshot) = instance.context.get(APPLICATION_BINDING_CONTEXT) else {
        return Ok(());
    };
    let invalid = || ApplicationFlowBindingError::Changed;
    if snapshot["organization_id"].as_str() != Some(instance.organization_id.as_str())
        || snapshot["definition"]["definition_id"].as_str()
            != Some(instance.flow_definition_id.as_str())
        || snapshot["account_policy"].as_str() != Some(EXISTING_PRINCIPAL_SUBJECT)
    {
        return Err(invalid());
    }
    let expected = snapshot["dependency_configuration_digest"]
        .as_str()
        .filter(|value| valid_policy_digest(value))
        .ok_or_else(invalid)?;
    let dependencies = resolve_dependencies(
        providers,
        &instance.organization_id,
        instance.context["presentation_policy_id"]
            .as_str()
            .ok_or_else(invalid)?,
        snapshot["issuer_did"].as_str().ok_or_else(invalid)?,
    )
    .await?;
    if dependencies.digest != expected {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn application_binding_routes() -> Router<FlowHttpState> {
    Router::new()
        .route(
            "/v1/flows/application-bindings/{application_id}",
            get(get_binding).put(put_binding),
        )
        .route(
            "/v1/flows/application-bindings/{application_id}/oidc-providers",
            get(get_oidc_providers),
        )
}

async fn get_oidc_providers(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(application_id): Path<String>,
    Query(query): Query<BindingQuery>,
) -> Result<Json<serde_json::Value>, FlowHttpError> {
    authenticate_gateway_service(&state, &headers)?;
    require_gateway_tenant(&headers, &query.organization_id)?;
    authorize(
        &state,
        &headers,
        &query.organization_id,
        "flow-definition:view",
    )
    .await?;
    if !valid_application_id(&application_id) {
        return Err(binding_http_error(ApplicationFlowBindingError::Invalid));
    }
    let registry = marty_service_contracts::oidc_provider_registry::configured_registry()
        .map_err(|_| binding_http_error(ApplicationFlowBindingError::Unavailable))?;
    let providers = registry
        .as_ref()
        .map(|registry| registry.catalog(&query.organization_id, &application_id))
        .transpose()
        .map_err(|_| binding_http_error(ApplicationFlowBindingError::Unavailable))?
        .unwrap_or_default();
    Ok(Json(json!({
        "schema_version": 1, "registry_configured": registry.is_some(),
        "organization_id": query.organization_id, "application_id": application_id,
        "providers": providers,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingQuery {
    organization_id: String,
}

pub(crate) fn require_gateway_tenant(
    headers: &HeaderMap,
    organization_id: &str,
) -> Result<(), FlowHttpError> {
    if organization_id.is_empty()
        || headers.get_all("x-organization-id").iter().count() != 1
        || headers
            .get("x-organization-id")
            .and_then(|v| v.to_str().ok())
            != Some(organization_id)
    {
        return Err(FlowHttpError::new(
            StatusCode::FORBIDDEN,
            "FLOW.APPLICATION_BINDING_TENANT",
            "Organization does not match the authenticated gateway context",
        ));
    }
    Ok(())
}

async fn get_binding(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(application_id): Path<String>,
    Query(query): Query<BindingQuery>,
) -> Result<Json<ApplicationFlowBinding>, FlowHttpError> {
    authenticate_gateway_service(&state, &headers)?;
    require_gateway_tenant(&headers, &query.organization_id)?;
    authorize(
        &state,
        &headers,
        &query.organization_id,
        "flow-definition:view",
    )
    .await?;
    if !valid_application_id(&application_id) {
        return Err(binding_http_error(ApplicationFlowBindingError::Invalid));
    }
    let binding = state
        .repository
        .application_flow_binding(&query.organization_id, &application_id)
        .await?
        .ok_or_else(|| {
            FlowHttpError::new(
                StatusCode::NOT_FOUND,
                "FLOW.APPLICATION_BINDING_NOT_FOUND",
                "No application Flow binding is configured",
            )
        })?;
    Ok(Json(binding))
}

async fn put_binding(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(application_id): Path<String>,
    Json(input): Json<UpdateApplicationFlowBinding>,
) -> Result<Json<ApplicationFlowBinding>, FlowHttpError> {
    authenticate_gateway_service(&state, &headers)?;
    require_gateway_tenant(&headers, &input.organization_id)?;
    let principal = authorize(
        &state,
        &headers,
        &input.organization_id,
        "flow-definition:activate",
    )
    .await?;
    if !valid_application_id(&application_id)
        || input.account_policy != EXISTING_PRINCIPAL_SUBJECT
        || (input.oidc.is_some() && !input.issuer_did.is_empty())
        || (input.oidc.is_none()
            && (!input.issuer_did.starts_with("did:")
                || input.issuer_did.len() > 2048
                || input.issuer_did.chars().any(char::is_whitespace)))
    {
        return Err(binding_http_error(ApplicationFlowBindingError::Invalid));
    }
    let now = time::OffsetDateTime::now_utc();
    let binding = if !input.enabled {
        state
            .repository
            .application_flow_binding(&input.organization_id, &application_id)
            .await?
            .ok_or_else(|| binding_http_error(ApplicationFlowBindingError::Unavailable))?
            .disabled_revision(&input, now)
            .map_err(binding_http_error)?
    } else {
        let definition = state
            .repository
            .definition(&input.flow_definition_id)
            .await?
            .ok_or_else(|| binding_http_error(ApplicationFlowBindingError::Unavailable))?;
        let selected = VerificationDefinitionBinding {
            organization_id: input.organization_id.clone(),
            definition_id: input.flow_definition_id.clone(),
            version: input.flow_definition_version,
        };
        if let Some(oidc) = &input.oidc {
            oidc.validate(&input.organization_id)
                .map_err(binding_http_error)?;
            oidc.validate_registration(&input.organization_id, &application_id)
                .map_err(binding_http_error)?;
            crate::oidc_authentication::validate_oidc_definition(&selected, &definition)
                .map_err(binding_http_error)?;
            state
                .repository
                .validate_authentication_credential_selection(
                    &input.organization_id,
                    &application_id,
                    oidc.credential_method.as_ref(),
                )
                .await
                .map_err(binding_http_error)?;
        } else {
            selected
                .validate(&definition)
                .map_err(|e| binding_http_error(e.into()))?;
        }
        validate_definition_references(
            &state.providers,
            &principal,
            &input.organization_id,
            &definition_references(&definition),
            true,
        )
        .await?;
        let composition_definition_snapshot = if let Some(reference) = input
            .oidc
            .as_ref()
            .and_then(|oidc| oidc.composition.as_ref())
        {
            let composition = state
                .repository
                .definition(&reference.flow_definition_id)
                .await?
                .ok_or_else(|| binding_http_error(ApplicationFlowBindingError::Unavailable))?;
            let plan = crate::authentication_composition::validate_composition_definition(
                &reference.selected(&input.organization_id),
                &composition,
            )
            .map_err(binding_http_error)?;
            state
                .repository
                .validate_authentication_credential_selection(
                    &input.organization_id,
                    &application_id,
                    plan.credential.as_ref(),
                )
                .await
                .map_err(binding_http_error)?;
            Some(composition)
        } else {
            None
        };
        let (policy_configuration_digest, dependency_configuration_digest) = if let Some(oidc) =
            &input.oidc
        {
            let digest =
                crate::oidc_authentication::configuration_digest(&selected, &application_id, oidc)
                    .map_err(binding_http_error)?;
            let dependency = crate::authentication_composition::dependency_digest(
                &digest,
                composition_definition_snapshot.as_ref(),
            )
            .map_err(binding_http_error)?;
            (digest, dependency)
        } else {
            let policy_id = definition
                .presentation_policy_id
                .as_deref()
                .ok_or_else(|| binding_http_error(ApplicationFlowBindingError::Invalid))?;
            let dependencies = resolve_dependencies(
                &state.providers,
                &input.organization_id,
                policy_id,
                &input.issuer_did,
            )
            .await
            .map_err(binding_http_error)?;
            require_supported_dependencies(&definition, &dependencies)
                .map_err(binding_http_error)?;
            (
                dependencies.resolved.policy.policy_revision.content_digest,
                dependencies.digest,
            )
        };
        ApplicationFlowBinding {
            organization_id: input.organization_id.clone(),
            application_id: application_id.clone(),
            definition: selected,
            issuer_did: input.issuer_did.clone(),
            oidc: input.oidc.clone(),
            policy_configuration_digest,
            account_policy: input.account_policy.clone(),
            enabled: true,
            revision: input
                .expected_revision
                .checked_add(1)
                .ok_or_else(|| binding_http_error(ApplicationFlowBindingError::Invalid))?,
            updated_at: now,
            definition_snapshot: definition,
            dependency_configuration_digest,
            composition_definition_snapshot,
        }
    };
    if !state
        .repository
        .save_application_flow_binding(&binding, input.expected_revision)
        .await?
    {
        return Err(binding_http_error(ApplicationFlowBindingError::Changed));
    }
    Ok(Json(binding))
}

fn binding_http_error(error: ApplicationFlowBindingError) -> FlowHttpError {
    let (status, code, detail) = match error {
        ApplicationFlowBindingError::Invalid => (StatusCode::BAD_REQUEST, "FLOW.APPLICATION_BINDING_INVALID", "Invalid application binding"),
        ApplicationFlowBindingError::Changed => (StatusCode::CONFLICT, "FLOW.APPLICATION_BINDING_CHANGED", "The selected binding or Flow changed; reload and validate it again"),
        ApplicationFlowBindingError::Definition(DefinedVerificationError::UnsupportedDefinition) => (StatusCode::UNPROCESSABLE_ENTITY, "FLOW.APPLICATION_BINDING_UNSUPPORTED", "Select an active canonical OID4VP definition. Legacy login extensions, approvals, hooks and issuance steps require an explicitly qualified adapter and cannot be skipped"),
        ApplicationFlowBindingError::UnsupportedDependencies => (StatusCode::UNPROCESSABLE_ENTITY, "FLOW.APPLICATION_BINDING_UNSUPPORTED_DEPENDENCIES", "Application verification cannot execute Deployment Profile behavior or a separate definition-level Trust Profile. Retain trust in the selected saved policy, or select the exact authority snapshot supplied by that policy; no dependency is silently skipped"),
        ApplicationFlowBindingError::HolderProofRequired => (StatusCode::UNPROCESSABLE_ENTITY, "FLOW.APPLICATION_BINDING_HOLDER_PROOF_REQUIRED", "Authentication requires a saved policy with cryptographic holder binding. Select a policy requiring a fresh holder presentation bound to the verifier nonce and audience; an issuer-signed badge alone is insufficient"),
        ApplicationFlowBindingError::SubjectRequired => (StatusCode::UNPROCESSABLE_ENTITY, "FLOW.APPLICATION_BINDING_SUBJECT_REQUIRED", "Authentication requires exactly one required credential with one required sub claim in the saved policy. Its issuer-signed credentialSubject.sub (JWT/OpenBadge) or sub (SD-JWT) must identify the existing organization principal. Type-only JWT profiles and ambiguous subject sources need an owner-qualified subject projection before they can authenticate"),
        ApplicationFlowBindingError::Definition(_) | ApplicationFlowBindingError::Unavailable => (StatusCode::CONFLICT, "FLOW.APPLICATION_BINDING_UNAVAILABLE", "The selected Flow is absent, paused, or has a different organization/version"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "FLOW.APPLICATION_BINDING_UNAVAILABLE", "Application binding could not be validated"),
    };
    FlowHttpError::new(status, code, detail)
}

#[cfg(test)]
#[path = "application_binding_tests.rs"]
mod tests;
