use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_verification::flow::FlowInstanceStatus;
use mmf_push::WebhookDestinationRegistry;
use rand::random;
use serde_json::{json, Map, Value};
use thiserror::Error;
use time::Duration;
use uuid::Uuid;

use crate::{
    build_profiled_request_object, build_unsigned_url_query,
    presentation_request::{
        build_resolved_flow_presentation_request, freeze_flow_presentation_request,
    },
    request_object::resolve_oid4vp_client_identity,
    FlowApiError, FlowInstanceRecord, FlowPresentationRequestError, FlowProviderError,
    FlowProviderRegistry, FlowRequestObjectError, Oid4vpProfile, RequestObjectOptions,
    RequestTransport, RequestUriMethod, StartVerificationFlowRequest, VerificationRequestResponse,
    VerificationResponseType, REQUEST_ALGORITHM, REQUEST_FORMAT, REQUEST_PURPOSE,
};

#[derive(Clone, Debug, PartialEq)]
pub struct PreparedVerificationStart {
    pub instance: FlowInstanceRecord,
    pub response: VerificationRequestResponse,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationStartOptions {
    pub request_object: RequestObjectOptions,
    pub haip_enabled: bool,
    pub request_object_maximum_length: usize,
    pub url_query_maximum_length: usize,
}

impl Default for VerificationStartOptions {
    fn default() -> Self {
        Self {
            request_object: RequestObjectOptions::default(),
            haip_enabled: false,
            request_object_maximum_length: 8_192,
            url_query_maximum_length: 8_192,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationStartContext<'a> {
    pub public_base_url: &'a str,
    pub allow_http_loopback: bool,
    pub principal_id: &'a str,
    pub now: time::OffsetDateTime,
}

#[derive(Debug, Error)]
pub enum FlowVerificationStartError {
    #[error(transparent)]
    Api(#[from] FlowApiError),
    #[error(transparent)]
    Provider(#[from] FlowProviderError),
    #[error(transparent)]
    Presentation(#[from] FlowPresentationRequestError),
    #[error(transparent)]
    RequestObject(#[from] FlowRequestObjectError),
    #[error("FLOW.VERIFICATION_CALLBACK_REJECTED")]
    CallbackRejected,
    #[error("FLOW.VERIFICATION_INVALID_POLICY")]
    InvalidPolicy,
    #[error("FLOW.VERIFICATION_POLICY_REFERENCE_INVALID")]
    InvalidPolicyReference,
    #[error("FLOW.VERIFICATION_INVALID_CLOCK")]
    InvalidClock,
    #[error("FLOW.VERIFICATION_HAIP_DISABLED")]
    HaipDisabled,
    #[error("FLOW.VERIFICATION_PRINCIPAL_REQUIRED")]
    PrincipalRequired,
    #[error("FLOW.VERIFICATION_SERIALIZATION")]
    Serialization,
}

fn start_presentation_error(error: FlowPresentationRequestError) -> FlowVerificationStartError {
    match error {
        FlowPresentationRequestError::Provider(FlowProviderError::NotFound { .. })
        | FlowPresentationRequestError::InvalidPolicy(_)
        | FlowPresentationRequestError::PolicyNotVisible
        | FlowPresentationRequestError::PolicyInactive
        | FlowPresentationRequestError::InvalidTemplate(_)
        | FlowPresentationRequestError::TemplateNotVisible
        | FlowPresentationRequestError::TemplateInactive => {
            FlowVerificationStartError::InvalidPolicyReference
        }
        FlowPresentationRequestError::Provider(provider) => provider.into(),
        other => other.into(),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare_verification_start(
    providers: &FlowProviderRegistry,
    callback_destinations: &WebhookDestinationRegistry,
    request: StartVerificationFlowRequest,
    public_base_url: &str,
    allow_http_loopback: bool,
    request_object_maximum_length: usize,
    url_query_maximum_length: usize,
    verifier_client_id: Option<&str>,
    principal_id: &str,
    now: time::OffsetDateTime,
) -> Result<PreparedVerificationStart, FlowVerificationStartError> {
    let mut options = VerificationStartOptions {
        request_object_maximum_length,
        url_query_maximum_length,
        ..VerificationStartOptions::default()
    };
    options.request_object.verifier_client_id = verifier_client_id.map(str::to_owned);
    prepare_profiled_verification_start(
        providers,
        callback_destinations,
        request,
        &options,
        VerificationStartContext {
            public_base_url,
            allow_http_loopback,
            principal_id,
            now,
        },
    )
    .await
}

pub async fn prepare_profiled_verification_start(
    providers: &FlowProviderRegistry,
    callback_destinations: &WebhookDestinationRegistry,
    request: StartVerificationFlowRequest,
    options: &VerificationStartOptions,
    context: VerificationStartContext<'_>,
) -> Result<PreparedVerificationStart, FlowVerificationStartError> {
    prepare_profiled_verification_start_with_id(
        providers,
        callback_destinations,
        request,
        options,
        context,
        Uuid::new_v4(),
    )
    .await
}

/// Only trusted admission adapters may choose an idempotent instance ID. It is
/// installed before constructing the protocol audience and request URI.
pub(crate) async fn prepare_profiled_verification_start_with_id(
    providers: &FlowProviderRegistry,
    callback_destinations: &WebhookDestinationRegistry,
    request: StartVerificationFlowRequest,
    options: &VerificationStartOptions,
    context: VerificationStartContext<'_>,
    instance_id: Uuid,
) -> Result<PreparedVerificationStart, FlowVerificationStartError> {
    let VerificationStartContext {
        public_base_url,
        allow_http_loopback,
        principal_id,
        now,
    } = context;
    let principal_id = principal_id.trim();
    if principal_id.is_empty() {
        return Err(FlowVerificationStartError::PrincipalRequired);
    }
    request.validate_for_environment(allow_http_loopback)?;
    // A SIOP-only start has no presentation-policy evaluation. Reject a
    // supplied policy instead of silently discarding its credential profile.
    if request.response_type == VerificationResponseType::IdToken
        && request.presentation_policy_id.is_some()
    {
        return Err(FlowVerificationStartError::InvalidPolicyReference);
    }
    if request.oid4vp_profile == Oid4vpProfile::Haip && !options.haip_enabled {
        return Err(FlowVerificationStartError::HaipDisabled);
    }
    if let Some(callback_url) = request.callback_url.as_deref() {
        callback_destinations
            .require(&request.organization_id, callback_url)
            .map_err(|_| FlowVerificationStartError::CallbackRejected)?;
    }
    let identity_provider =
        providers
            .signing_identity
            .as_ref()
            .ok_or(FlowProviderError::Unavailable {
                provider: "signing_identity",
            })?;
    let identity = identity_provider
        .resolve(
            &request.organization_id,
            &request.issuer_did,
            REQUEST_PURPOSE,
            REQUEST_FORMAT,
            Some(REQUEST_ALGORITHM),
        )
        .await?;
    identity.validate_binding(
        &request.organization_id,
        &request.issuer_did,
        REQUEST_PURPOSE,
        REQUEST_FORMAT,
        Some(REQUEST_ALGORITHM),
    )?;

    let is_siop = request.response_type == VerificationResponseType::IdToken;
    let mut certificate_policy_bindings = Vec::new();
    let presentation = if is_siop {
        None
    } else {
        let policy_id = request
            .presentation_policy_id
            .as_deref()
            .ok_or(FlowVerificationStartError::InvalidPolicy)?;
        // Resolve this graph once. Every retrieval uses this exact policy
        // revision and these Core artifacts, including generated query IDs.
        let haip = request.oid4vp_profile == Oid4vpProfile::Haip;
        let resolved = crate::presentation_request::resolve_for_transport(
            providers,
            policy_id,
            &request.organization_id,
            haip,
        )
        .await
        .map_err(start_presentation_error)?;
        let mut artifacts = build_resolved_flow_presentation_request(providers, &resolved)
            .await
            .map_err(start_presentation_error)?;
        let alternatives = &resolved.policy.alternative_requirements;
        let optional = resolved
            .requirements
            .iter()
            .any(|(requirement, _)| requirement["required"] == false);
        if haip && (optional || !alternatives.is_empty()) {
            if !resolved.policy.holder_binding_required
                || resolved.policy.prerequisite_evidence_profile.is_some()
                || options.request_object.compatibility
                    != crate::RequestObjectCompatibility::Standard
            {
                return Err(FlowVerificationStartError::InvalidPolicyReference);
            }
            let invalid = || FlowVerificationStartError::InvalidPolicyReference;
            let queries = artifacts.dcql_query["credentials"]
                .as_array()
                .ok_or_else(invalid)?;
            if queries.len() != resolved.requirements.len() {
                return Err(invalid());
            }
            let mut slots = Vec::new();
            for (requirement, _) in &resolved.requirements {
                let id = requirement["id"].as_str().ok_or_else(invalid)?;
                let required = requirement["required"].as_bool().ok_or_else(invalid)?;
                let family = requirement["credential_payload_format"]
                    .as_str()
                    .ok_or_else(invalid)?;
                let family = marty_verification::policy::canonical_credential_format(family);
                let format = match family.as_str() {
                    "SD_JWT_VC" => "dc+sd-jwt",
                    "MDOC" => "mso_mdoc",
                    _ => return Err(invalid()),
                };
                if !queries
                    .iter()
                    .any(|query| query["id"] == id && query["format"] == format)
                {
                    return Err(invalid());
                }
                slots.push((id, required));
            }
            let direct = &slots[..resolved.policy.credential_requirements.len()];
            let mut groups = Vec::new();
            for group in alternatives {
                let members = group["credential_requirements"]
                    .as_array()
                    .ok_or_else(invalid)?;
                let mut ids = Vec::new();
                for member in members {
                    ids.push(member["id"].as_str().ok_or_else(invalid)?);
                }
                let minimum = group["min_satisfied"]
                    .as_u64()
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(invalid)?;
                groups.push(marty_oid4vp_contract::DcqlThresholdGroup { minimum, ids });
            }
            artifacts.dcql_query["credential_sets"] = if groups.is_empty() {
                marty_oid4vp_contract::independent_dcql_credential_sets(direct)
            } else {
                marty_oid4vp_contract::threshold_dcql_credential_sets(direct, &groups)
            }
            .map_err(|_| invalid())?;
            let encoded = serde_json::to_vec(&artifacts.dcql_query).map_err(|_| invalid())?;
            if encoded.len() > marty_oid4vp_contract::MAX_QUERY_DOCUMENT_BYTES {
                return Err(invalid());
            }
        }
        certificate_policy_bindings = resolved.policy.certificate_policy_bindings.clone();
        if let Some(authority) = resolved.policy.credential_authority.as_ref() {
            if request
                .trust_profile_id
                .as_deref()
                .is_some_and(|id| id != authority.profile.id)
                || options.request_object.compatibility
                    != crate::RequestObjectCompatibility::Standard
                || options.request_object.transport
                    == crate::RequestObjectTransport::DigitalCredentialsApi
            {
                return Err(FlowVerificationStartError::InvalidPolicyReference);
            }
        }
        Some((
            resolved.policy.policy_revision,
            resolved.policy.credential_authority,
            artifacts,
        ))
    };

    let nonce = URL_SAFE_NO_PAD.encode(random::<[u8; 32]>());
    let instance_id = instance_id.to_string();
    let flow_definition_id = Uuid::new_v4().to_string();
    let expires_at = now
        .checked_add(Duration::minutes(i64::from(request.expiry_minutes)))
        .ok_or(FlowVerificationStartError::InvalidClock)?;
    let base = public_base_url.trim_end_matches('/');
    let request_uri = format!("{base}/v1/flows/instances/{instance_id}/request");
    let mut context = Map::new();
    context.insert(
        "flow_definition_reference".into(),
        json!(if is_siop {
            "__siop_v2__"
        } else {
            "__verification__"
        }),
    );
    context.insert("nonce".into(), json!(nonce));
    context.insert(
        "flow_type".into(),
        json!(if is_siop { "siop_v2" } else { "verification" }),
    );
    context.insert(
        "protocol_flow_type".into(),
        json!(if is_siop {
            "siopv2"
        } else {
            "oid4vp_presentation"
        }),
    );
    context.insert("current_step_name".into(), json!("create_request"));
    context.insert("current_step_index".into(), json!(0));
    context.insert("step_results".into(), json!({}));
    context.insert("callback_url".into(), json!(request.callback_url));
    context.insert(
        "_marty_verification_principal_id".into(),
        json!(principal_id),
    );
    context.insert("oid4vp_issuer_did".into(), json!(identity.issuer_did));
    context.insert(
        "oid4vp_signing_identity".into(),
        serde_json::to_value(&identity).map_err(|_| FlowVerificationStartError::Serialization)?,
    );
    context.insert("request_uri".into(), json!(request_uri));
    if let Some((_, _, presentation)) = presentation.as_ref() {
        context.insert(
            crate::defined_verification::REQUEST_DIGEST.into(),
            json!(
                crate::defined_verification::verification_request_digest(presentation)
                    .map_err(|_| FlowVerificationStartError::Serialization)?
            ),
        );
    }
    if is_siop {
        context.insert("response_type".into(), json!("id_token"));
    } else {
        context.insert(
            "presentation_policy_id".into(),
            json!(request.presentation_policy_id),
        );
        context.insert("trust_profile_id".into(), json!(request.trust_profile_id));
        context.insert(
            "deployment_profile_id".into(),
            json!(request.deployment_profile_id),
        );
        context.insert(
            "oid4vp_profile".into(),
            serde_json::to_value(request.oid4vp_profile)
                .map_err(|_| FlowVerificationStartError::Serialization)?,
        );
        context.insert(
            "request_transport".into(),
            serde_json::to_value(request.request_transport)
                .map_err(|_| FlowVerificationStartError::Serialization)?,
        );
        context.insert(
            "request_uri_method".into(),
            serde_json::to_value(request.request_uri_method)
                .map_err(|_| FlowVerificationStartError::Serialization)?,
        );
    }
    let mut instance = FlowInstanceRecord {
        id: instance_id.clone(),
        flow_definition_id: flow_definition_id.clone(),
        organization_id: request.organization_id.clone(),
        status: FlowInstanceStatus::AwaitingWallet,
        current_step_id: None,
        context: Value::Object(context),
        step_history: Vec::new(),
        state_history: vec![json!({
            "prior_state": null,
            "new_state": "awaiting_wallet",
            "timestamp": marty_service_contracts::utc_timestamp::format_with_offset(now),
            "actor": "verification_api",
            "event": "verification_started"
        })],
        subject_id: None,
        subject_type: "holder".into(),
        external_reference: request.external_reference,
        application_flow_key_hash: None,
        started_at: Some(now),
        completed_at: None,
        expires_at: Some(expires_at),
        result: None,
        error: None,
        created_at: now,
        updated_at: now,
    };
    if let Some((policy_revision, authority, artifacts)) = presentation.as_ref() {
        crate::request_object::validate_profiled_query_transport(
            &instance,
            artifacts,
            &options.request_object,
        )?;
        freeze_flow_presentation_request(
            &mut instance,
            policy_revision.clone(),
            authority.clone(),
            artifacts,
        )?;
        crate::presentation_request::bind_frozen_certificate_policies(
            &mut instance,
            certificate_policy_bindings,
        )?;
    }

    let auth_request = if is_siop {
        let client_id = options
            .request_object
            .verifier_client_id
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map_or_else(|| format!("{base}/verifier"), str::to_owned);
        instance.context["siop_client_id"] = json!(client_id);
        authorization_uri(
            "openid://authorize",
            &[("request_uri", request_uri.as_str())],
        )
    } else {
        match request.request_transport {
            RequestTransport::RequestUri => {
                let (client_id, _, _) = resolve_oid4vp_client_identity(
                    &identity,
                    &format!("{base}/v1/flows/instances/{instance_id}/submit"),
                    &options.request_object,
                )?;
                instance.context["oid4vp_client_id"] = json!(client_id);
                let mut parameters = vec![
                    ("client_id", client_id.as_str()),
                    ("request_uri", request_uri.as_str()),
                ];
                if request.request_uri_method == RequestUriMethod::Post {
                    parameters.push(("request_uri_method", "post"));
                }
                authorization_uri("openid4vp://authorize", &parameters)
            }
            RequestTransport::RequestObject => {
                let built = build_profiled_request_object(
                    providers,
                    instance,
                    presentation.as_ref().map(|(_, _, artifacts)| artifacts),
                    base,
                    &options.request_object,
                    now,
                )
                .await?;
                let uri = authorization_uri(
                    "openid4vp://authorize",
                    &[
                        ("client_id", built.client_id.as_str()),
                        ("request", built.compact_jwt.as_str()),
                    ],
                );
                if options.request_object_maximum_length < 1_024
                    || uri.len() > options.request_object_maximum_length
                {
                    return Err(FlowRequestObjectError::TooLarge.into());
                }
                instance = built.instance;
                uri
            }
            RequestTransport::UrlQuery => {
                let built = build_unsigned_url_query(
                    instance,
                    presentation
                        .as_ref()
                        .map(|(_, _, artifacts)| artifacts)
                        .expect("non-SIOP presentation was resolved"),
                    base,
                    &options.request_object,
                    options.url_query_maximum_length,
                    now,
                )?;
                instance = built.instance;
                built.authorization_request
            }
        }
    };
    instance.context["auth_request"] = json!(auth_request);
    instance.context["qr_code_data"] = json!(auth_request);
    instance.updated_at = now;
    instance
        .kernel()
        .map_err(|_| FlowVerificationStartError::Serialization)?;

    let presentation_policy_id = request.presentation_policy_id.unwrap_or_default();
    let response = VerificationRequestResponse {
        instance_id,
        flow_definition_id,
        request_uri: auth_request.clone(),
        qr_code_data: auth_request,
        presentation_policy_id,
        nonce,
        expires_at: marty_service_contracts::utc_timestamp::format(expires_at)
            .expect("service timestamp must be representable in UTC"),
        status: FlowInstanceStatus::AwaitingWallet.to_string(),
    };
    Ok(PreparedVerificationStart { instance, response })
}

fn authorization_uri(scheme: &str, parameters: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in parameters {
        serializer.append_pair(name, value);
    }
    format!("{scheme}?{}", serializer.finish())
}
