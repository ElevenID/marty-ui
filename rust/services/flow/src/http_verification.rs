use crate::http_read::{authenticate_gateway_tenant, FlowRequestState};
use axum::{
    extract::{Form, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use mmf_push::WebhookDestinationRegistry;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    authorize, constant_time_equal, decrypt_verification_response, parse_request,
    prepare_profiled_verification_start, prepare_siop_submission, prepare_verification_request,
    prepare_verification_submission, required_instance, DigitalCredentialSubmissionRequest,
    FlowHttpError, FlowHttpState, FlowSiopSubmissionError, FlowVerificationRequestError,
    FlowVerificationStartError, FlowVerificationSubmissionError, Oid4vpProfile,
    PreparedSiopSubmission, PreparedVerificationFinalization, PreparedVerificationRequest,
    PreparedVerificationSubmission, RequestObjectCompatibility, RequestObjectOptions,
    RequestTransport, RequestUriMethod, SiopSubmissionOptions, SiopSubmitRequest,
    StartSiopFlowRequest, StartVerificationFlowRequest, VerificationRequestMethod,
    VerificationRequestRetrievalOptions, VerificationRequestTransport, VerificationResponseType,
    VerificationStartContext, VerificationStartOptions, VerificationSubmissionInput,
    VerificationSubmissionOptions,
};

const DC_API_PROTOCOL: &str = "openid4vp-v1-signed";
const DC_API_RESPONSE_MODE: &str = "dc_api.jwt";
const NONCE_TTL_SECONDS: u64 = 900;

/// Only the workload request owner is exposed on the optional managed HTTPS
/// listener. It does not expose public Flow administration or callback routes.
pub fn flow_wallet_authority_router(state: FlowHttpState) -> Router {
    wallet_verifier_owner_routes()
        .merge(crate::issuance_prerequisite::issuance_prerequisite_owner_routes())
        .with_state(state)
}

fn wallet_verifier_owner_routes() -> Router<FlowHttpState> {
    Router::new().route(
        "/internal/v1/wallet-verifier-requests/{instance_id}",
        post(wallet_verifier_request_owner),
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowHttpVerificationOptions {
    pub public_verification: Option<crate::PublicVerificationOptions>,
    pub callback_destinations: WebhookDestinationRegistry,
    pub callback_secret: Option<String>,
    pub request_object: RequestObjectOptions,
    pub verification_start: VerificationStartOptions,
    pub default_issuer_did: String,
    pub default_organization_id: String,
    pub allow_http_loopback: bool,
    pub nonce_ttl_seconds: u64,
    pub callback_retention_seconds: u64,
    pub callback_max_attempts: u32,
}

impl Default for FlowHttpVerificationOptions {
    fn default() -> Self {
        Self {
            public_verification: None,
            callback_destinations: WebhookDestinationRegistry::default(),
            callback_secret: None,
            request_object: RequestObjectOptions::default(),
            verification_start: VerificationStartOptions::default(),
            default_issuer_did: "did:web:localhost:orgs:marty".into(),
            default_organization_id: "00000000-0000-0000-0000-000000000001".into(),
            allow_http_loopback: true,
            nonce_ttl_seconds: NONCE_TTL_SECONDS,
            callback_retention_seconds: crate::CALLBACK_RETENTION_SECONDS,
            callback_max_attempts: crate::CALLBACK_MAX_ATTEMPTS,
        }
    }
}

impl FlowHttpVerificationOptions {
    #[must_use]
    pub fn from_config(config: &crate::FlowServiceConfig) -> Self {
        Self {
            public_verification: config.public_verification.clone(),
            callback_destinations: config.callback_destinations.clone(),
            callback_secret: config.webhook_secret.clone(),
            request_object: config.request_object_options(),
            verification_start: config.verification_start_options(),
            default_issuer_did: config.oid4vp_issuer_did.clone(),
            default_organization_id: config.marty_organization_id.clone(),
            allow_http_loopback: !config.environment.is_deployed(),
            nonce_ttl_seconds: NONCE_TTL_SECONDS,
            callback_retention_seconds: crate::CALLBACK_RETENTION_SECONDS,
            callback_max_attempts: crate::CALLBACK_MAX_ATTEMPTS,
        }
    }
}

pub(crate) fn flow_verification_routes() -> Router<FlowHttpState> {
    Router::new()
        .route("/v1/flows/verify", post(start_verification))
        .route("/v1/flows/siop", post(start_siop))
        .route("/v1/flows/siop/submit", post(submit_siop))
        .route("/oid4vp/did.json", get(oid4vp_did_document))
        .merge(wallet_verifier_owner_routes())
        .route(
            "/v1/flows/instances/{instance_id}/request",
            get(get_request_object).post(post_request_object),
        )
        .route(
            "/v1/flows/instances/{instance_id}/submit",
            post(submit_direct_post),
        )
        .route(
            "/v1/flows/instances/{instance_id}/submit/dc-api",
            post(submit_dc_api),
        )
}

async fn oid4vp_did_document(
    FlowRequestState(state): FlowRequestState,
) -> Result<Response, FlowHttpError> {
    let options = &state.verification;
    let signing =
        state
            .providers
            .signing_identity
            .as_ref()
            .ok_or(crate::FlowProviderError::Unavailable {
                provider: "signing_identity",
            })?;
    let identity = signing
        .resolve(
            &options.default_organization_id,
            &options.default_issuer_did,
            "oid4vp_request_signing",
            "oauth-authz-req+jwt",
            Some("ES256"),
        )
        .await?;
    identity.validate_binding(
        &options.default_organization_id,
        &options.default_issuer_did,
        "oid4vp_request_signing",
        "oauth-authz-req+jwt",
        Some("ES256"),
    )?;
    let public_jwk = json!(identity.public_jwk);
    if marty_key_material_policy::contains_private_key(&public_jwk)
        || marty_oid4vp_contract::trust_authority::issuer_public_key_algorithm(&public_jwk).ok()
            != Some("ES256")
    {
        return Err(crate::FlowProviderError::InvalidResponse {
            provider: "signing_identity",
            message: "DID publication requires a valid public ES256 key".into(),
        }
        .into());
    }
    // Publish the DID JSON representation advertised below. JSON-LD contexts
    // require a different representation and must not be silently ignored by
    // wallets resolving this authentication method.
    let document = json!({
        "id": identity.issuer_did,
        "verificationMethod": [{
            "id": identity.verification_method_id,
            "type": "JsonWebKey2020",
            "controller": identity.issuer_did,
            "publicKeyJwk": public_jwk
        }],
        "authentication": [identity.verification_method_id],
        "assertionMethod": [identity.verification_method_id]
    });
    Ok((
        [
            (header::CONTENT_TYPE, "application/did+json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        Json(document),
    )
        .into_response())
}

async fn start_verification(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, FlowHttpError> {
    let request: StartVerificationFlowRequest = serde_json::from_value(payload).map_err(|_| {
        FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "flow_invalid_request",
            "Verification start request is malformed",
        )
    })?;
    authenticate_gateway_tenant(&state, &headers, &request.organization_id)?;
    let principal = authorize(
        &state,
        &headers,
        &request.organization_id,
        "verification:execute",
    )
    .await?;
    Ok(Json(json!(
        persist_verification_start(&state, request, &principal).await?
    )))
}

async fn start_siop(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, FlowHttpError> {
    let request: StartSiopFlowRequest = parse_request(payload)?;
    authenticate_gateway_tenant(&state, &headers, &request.organization_id)?;
    let principal = authorize(
        &state,
        &headers,
        &request.organization_id,
        "verification:execute",
    )
    .await?;
    let response = persist_verification_start(
        &state,
        StartVerificationFlowRequest {
            presentation_policy_id: None,
            organization_id: request.organization_id,
            issuer_did: state.verification.default_issuer_did.clone(),
            response_type: VerificationResponseType::IdToken,
            trust_profile_id: None,
            deployment_profile_id: None,
            external_reference: None,
            callback_url: None,
            oid4vp_profile: Oid4vpProfile::Standard,
            request_transport: RequestTransport::RequestUri,
            request_uri_method: RequestUriMethod::Get,
            expiry_minutes: request.expiry_minutes,
        },
        &principal,
    )
    .await?;
    Ok(Json(siop_start_response(response)))
}

async fn persist_verification_start(
    state: &FlowHttpState,
    request: StartVerificationFlowRequest,
    principal_id: &str,
) -> Result<crate::VerificationRequestResponse, FlowHttpError> {
    let prepared = prepare_profiled_verification_start(
        &state.providers,
        &state.verification.callback_destinations,
        request,
        &state.verification.verification_start,
        VerificationStartContext {
            public_base_url: &state.public_base_url,
            allow_http_loopback: state.verification.allow_http_loopback,
            principal_id,
            now: Utc::now(),
        },
    )
    .await?;
    if !state
        .repository
        .save_started_instance(&prepared.instance, None)
        .await?
    {
        return Err(FlowHttpError::new(
            StatusCode::CONFLICT,
            "verification_start_conflict",
            "Verification transaction already exists",
        ));
    }
    Ok(prepared.response)
}

#[derive(Default, Deserialize)]
struct RequestObjectQuery {
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    compat: Option<String>,
}

#[derive(Default, Deserialize)]
struct RequestObjectForm {
    #[serde(default)]
    wallet_nonce: Option<String>,
}

async fn get_request_object(
    FlowRequestState(state): FlowRequestState,
    Path(instance_id): Path<String>,
    Query(query): Query<RequestObjectQuery>,
) -> Result<Response, FlowHttpError> {
    retrieve_request_object(
        &state,
        &instance_id,
        query,
        VerificationRequestMethod::Get,
        None,
    )
    .await
}

async fn post_request_object(
    FlowRequestState(state): FlowRequestState,
    Path(instance_id): Path<String>,
    Query(query): Query<RequestObjectQuery>,
    Form(form): Form<RequestObjectForm>,
) -> Result<Response, FlowHttpError> {
    retrieve_request_object(
        &state,
        &instance_id,
        query,
        VerificationRequestMethod::Post,
        form.wallet_nonce,
    )
    .await
}

async fn retrieve_request_object(
    state: &FlowHttpState,
    instance_id: &str,
    query: RequestObjectQuery,
    method: VerificationRequestMethod,
    wallet_nonce: Option<String>,
) -> Result<Response, FlowHttpError> {
    let current = required_instance(state, instance_id).await?;
    require_non_delegated_request(&current)?;
    crate::public_verification_session::require_wallet_session(&current)?;
    let expected_status = current.status;
    let expected_updated_at = current.updated_at;
    let now = Utc::now().max(expected_updated_at + Duration::microseconds(1));
    let options = VerificationRequestRetrievalOptions {
        request_object: state.verification.request_object.clone(),
        method,
        transport: parse_request_transport(query.transport.as_deref())?,
        compatibility: parse_compatibility(query.compat.as_deref())?,
        wallet_nonce,
    };
    if crate::has_wallet_verifier_request(&current) {
        require_canonical_wallet_retrieval(&options)?;
        let projection = commit_wallet_verifier_request(state, current).await?;
        return request_object_response(projection.compact_request_jws().to_owned());
    }
    match prepare_verification_request(
        &state.providers,
        current,
        &state.public_base_url,
        &options,
        now,
    )
    .await?
    {
        PreparedVerificationRequest::Ready(ready) => {
            commit_request_snapshot(state, &ready.instance, expected_status, expected_updated_at)
                .await?;
            request_object_response(ready.compact_jwt)
        }
        PreparedVerificationRequest::Expired(expired) => {
            commit_request_snapshot(state, &expired, expected_status, expected_updated_at).await?;
            Err(FlowHttpError::new(
                StatusCode::GONE,
                "verification_request_expired",
                "Verification request has expired",
            ))
        }
    }
}

fn wallet_request_unavailable() -> FlowHttpError {
    FlowHttpError::new(
        StatusCode::CONFLICT,
        "wallet_verifier_request_unavailable",
        "Canonical wallet verification request is unavailable",
    )
}

fn require_canonical_wallet_retrieval(
    options: &VerificationRequestRetrievalOptions,
) -> Result<(), FlowHttpError> {
    if options.method != VerificationRequestMethod::Get
        || options.transport != VerificationRequestTransport::RequestUri
        || options.compatibility != RequestObjectCompatibility::Standard
        || options.wallet_nonce.is_some()
    {
        return Err(wallet_request_unavailable());
    }
    Ok(())
}

async fn wallet_verifier_request_owner(
    State(state): State<FlowHttpState>,
    headers: HeaderMap,
    Path(instance_id): Path<String>,
) -> Result<Response, FlowHttpError> {
    // Unlike the optional API-key extractor, this boundary always requires an
    // authenticated workload, even when no gateway principal headers exist.
    crate::http_read::authenticate_gateway_service(&state, &headers)?;
    let current = required_instance(&state, &instance_id).await?;
    require_non_delegated_request(&current)?;
    let projection = commit_wallet_verifier_request(&state, current).await?;
    let mut response = Json(projection).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

async fn commit_wallet_verifier_request(
    state: &FlowHttpState,
    current: crate::FlowInstanceRecord,
) -> Result<crate::WalletVerifierRequestProjection, FlowHttpError> {
    require_non_delegated_request(&current)?;
    let expected_status = current.status;
    let expected_updated_at = current.updated_at;
    let organization_id = current.organization_id.clone();
    let mut prepared = crate::prepare_wallet_verifier_request(
        &state.providers,
        current,
        &organization_id,
        &state.public_base_url,
        &state.verification.request_object,
        Utc::now(),
    )
    .await
    .map_err(|_| wallet_request_unavailable())?;
    // Perform CAS on cached reads too. A cancellation, tenant/policy change or
    // competing request writer during signing/key resolution must win over this
    // stale snapshot. Never expose a newly signed but uncommitted request.
    prepared.instance.updated_at = Utc::now().max(expected_updated_at + Duration::microseconds(1));
    commit_request_snapshot(
        state,
        &prepared.instance,
        expected_status,
        expected_updated_at,
    )
    .await?;
    if !prepared.projection.is_current(Utc::now()) {
        return Err(wallet_request_unavailable());
    }
    Ok(prepared.projection)
}

fn require_non_delegated_request(
    instance: &crate::FlowInstanceRecord,
) -> Result<(), FlowHttpError> {
    if instance
        .context
        .get(marty_delegated_authority::DELEGATION_FLOW_CONTEXT_KEY)
        .is_some()
    {
        return Err(FlowHttpError::new(
            StatusCode::FORBIDDEN,
            "delegated_request_ingress_required",
            "Delegated requests require the authenticated delegated ingress",
        ));
    }
    Ok(())
}

async fn commit_request_snapshot(
    state: &FlowHttpState,
    instance: &crate::FlowInstanceRecord,
    expected_status: marty_verification::flow::FlowInstanceStatus,
    expected_updated_at: chrono::DateTime<Utc>,
) -> Result<(), FlowHttpError> {
    if state
        .repository
        .compare_and_swap_instance(instance, expected_status, expected_updated_at)
        .await?
    {
        Ok(())
    } else {
        Err(FlowHttpError::new(
            StatusCode::CONFLICT,
            "verification_request_conflict",
            "Verification transaction changed during request retrieval",
        ))
    }
}

fn request_object_response(compact_jwt: String) -> Result<Response, FlowHttpError> {
    let mut response = compact_jwt.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/oauth-authz-req+jwt"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

#[derive(Default, Deserialize)]
struct DirectPostForm {
    #[serde(default)]
    vp_token: Option<String>,
    #[serde(default)]
    presentation_submission: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    response: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

enum DirectPostInput {
    Presentation(VerificationSubmissionInput),
    Decline {
        state: Option<String>,
        encrypted: bool,
    },
}

async fn submit_direct_post(
    FlowRequestState(state): FlowRequestState,
    Path(instance_id): Path<String>,
    Form(form): Form<DirectPostForm>,
) -> Result<Json<Value>, FlowHttpError> {
    let instance = required_instance(&state, &instance_id).await?;
    crate::public_verification_session::require_wallet_session(&instance)?;
    let expected_instance = instance.clone();
    let (input, instance) = direct_post_input(&state, instance, form).await?;
    let input = match input {
        DirectPostInput::Presentation(input) => input,
        DirectPostInput::Decline {
            state: wallet_state,
            encrypted,
        } => {
            let now = Utc::now().max(instance.updated_at + Duration::microseconds(1));
            let cancelled = crate::prepare_verification_decline(
                instance,
                wallet_state.as_deref(),
                encrypted,
                now,
            )?;
            // A CAS of the state-bound preimage prevents a concurrent completion or
            // replacement request from being cancelled. No verification/auth-session finalizer runs.
            commit_request_snapshot(
                &state,
                &cancelled,
                expected_instance.status,
                expected_instance.updated_at,
            )
            .await?;
            return Ok(Json(json!({})));
        }
    };
    let result = evaluate_submission(&state, instance, input, false, expected_instance).await?;
    if result.decision.as_deref() != Some("allow") || result.result.as_deref() != Some("passed") {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_presentation",
            json!({"error": "invalid_presentation", "error_description": "presentation verification failed"}),
        ));
    }
    let stored = required_instance(&state, &instance_id).await?;
    if stored.context.get("oid4vp_profile").and_then(Value::as_str) == Some("haip") {
        if !state.public_base_url.starts_with("https://") {
            return Err(FlowHttpError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "haip_redirect_unavailable",
                "HAIP redirect URI requires a public HTTPS origin",
            ));
        }
        return Ok(Json(json!({
            "redirect_uri": format!("{}/v1/flows/instances/{instance_id}", state.public_base_url.trim_end_matches('/'))
        })));
    }
    Ok(Json(json!({})))
}

async fn direct_post_input(
    state: &FlowHttpState,
    instance: crate::FlowInstanceRecord,
    form: DirectPostForm,
) -> Result<(DirectPostInput, crate::FlowInstanceRecord), FlowHttpError> {
    if direct_post_decline(&form)? {
        return Ok((
            DirectPostInput::Decline {
                state: form.state,
                encrypted: false,
            },
            instance,
        ));
    }
    let vp_token = form
        .vp_token
        .as_ref()
        .filter(|value| !value.is_empty())
        .cloned();
    let response = form
        .response
        .as_ref()
        .filter(|value| !value.is_empty())
        .cloned();
    if vp_token.is_some() == response.is_some() {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "verification_submission_shape",
            "Exactly one of vp_token or response is required",
        ));
    }
    if let Some(response) = response {
        reject_unactionable_encrypted_submission(state, &instance).await?;
        let decrypted =
            decrypt_verification_response(&state.providers, &instance, &response).await?;
        if decrypted.get("error").is_some() {
            return Ok((
                DirectPostInput::Decline {
                    state: encrypted_decline_state(&decrypted, &form)?,
                    encrypted: true,
                },
                instance,
            ));
        }
        let vp_token = decrypted.get("vp_token").cloned().ok_or_else(|| {
            FlowHttpError::new(
                StatusCode::BAD_REQUEST,
                "invalid_encrypted_response",
                "Encrypted response has no vp_token",
            )
        })?;
        return Ok((
            DirectPostInput::Presentation(VerificationSubmissionInput {
                vp_token: token_string(vp_token)?,
                presentation_submission: decrypted
                    .get("presentation_submission")
                    .cloned()
                    .or_else(|| form.presentation_submission.map(Value::String)),
                state: decrypted
                    .get("state")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or(form.state),
                audience_override: None,
            }),
            instance,
        ));
    }
    Ok((
        DirectPostInput::Presentation(VerificationSubmissionInput {
            vp_token: vp_token.unwrap_or_default(),
            presentation_submission: form.presentation_submission.map(Value::String),
            state: form.state,
            audience_override: None,
        }),
        instance,
    ))
}

fn direct_post_decline(form: &DirectPostForm) -> Result<bool, FlowHttpError> {
    let Some(error) = form.error.as_deref() else {
        return Ok(false);
    };
    validate_decline_shape(
        error,
        form.vp_token.is_some()
            || form.response.is_some()
            || form.presentation_submission.is_some()
            || form.id_token.is_some()
            || form.code.is_some(),
    )?;
    Ok(true)
}

fn encrypted_decline_state(
    decrypted: &Value,
    form: &DirectPostForm,
) -> Result<Option<String>, FlowHttpError> {
    let error = decrypted
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or_default();
    validate_decline_shape(
        error,
        decrypted.get("vp_token").is_some()
            || decrypted.get("presentation_submission").is_some()
            || decrypted.get("id_token").is_some()
            || decrypted.get("code").is_some()
            || decrypted.get("response").is_some()
            || form.vp_token.is_some()
            || form.presentation_submission.is_some()
            || form.id_token.is_some()
            || form.code.is_some(),
    )?;
    if decrypted
        .get("state")
        .is_some_and(|value| !value.is_string())
    {
        return Err(FlowVerificationSubmissionError::StateMismatch.into());
    }
    let inner_state = decrypted.get("state").and_then(Value::as_str);
    if let (Some(inner), Some(outer)) = (inner_state, form.state.as_deref()) {
        if !constant_time_equal(inner, outer) {
            return Err(FlowVerificationSubmissionError::StateMismatch.into());
        }
    }
    Ok(inner_state
        .map(str::to_owned)
        .or_else(|| form.state.clone()))
}

fn validate_decline_shape(error: &str, mixed_response: bool) -> Result<(), FlowHttpError> {
    if error != "access_denied" || mixed_response {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "verification_submission_shape",
            "Expected access_denied without presentation or encrypted response fields",
        ));
    }
    Ok(())
}

async fn submit_dc_api(
    FlowRequestState(state): FlowRequestState,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, FlowHttpError> {
    let request: DigitalCredentialSubmissionRequest = parse_request(payload)?;
    if request.protocol.as_deref().unwrap_or(DC_API_PROTOCOL) != DC_API_PROTOCOL {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_dc_api_protocol",
            "Unsupported Digital Credentials protocol",
        ));
    }
    let mut instance = required_instance(&state, &instance_id).await?;
    crate::public_verification_session::require_wallet_session(&instance)?;
    // Origin observations below belong to the replacement record, not to the
    // persisted preimage used by finalization's compare-and-swap.
    let expected_instance = instance.clone();
    let mut data = Value::Object(request.data.into_iter().collect());
    let mut response_mode = None;
    if let Some(response) = data
        .get("response")
        .and_then(Value::as_str)
        .map(str::to_owned)
    {
        reject_unactionable_encrypted_submission(&state, &instance).await?;
        data = decrypt_verification_response(&state.providers, &instance, &response).await?;
        response_mode = Some(DC_API_RESPONSE_MODE);
    }
    if let Some(error) = data.get("error") {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "wallet_verification_error",
            json!({"error": error, "error_description": "Wallet returned an OpenID4VP error"}),
        ));
    }
    let vp_token = data.get("vp_token").cloned().ok_or_else(|| {
        FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "dc_api_vp_token_required",
            "DigitalCredential.data.vp_token is required",
        )
    })?;
    let expected_origins = instance
        .context
        .get("dc_api_expected_origins")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(|value| value.trim_end_matches('/').to_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let origin = request
        .origin
        .or_else(|| {
            headers
                .get(header::ORIGIN)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        })
        .map(|value| value.trim_end_matches('/').to_owned())
        .or_else(|| (expected_origins.len() == 1).then(|| expected_origins[0].clone()))
        .ok_or_else(|| {
            FlowHttpError::new(
                StatusCode::BAD_REQUEST,
                "dc_api_origin_required",
                "Verifier origin is required for dc_api submissions",
            )
        })?;
    if !expected_origins.iter().any(|expected| expected == &origin) {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "dc_api_origin_mismatch",
            json!({"error": "invalid_request", "error_description": "Origin does not match expected_origins"}),
        ));
    }
    instance.context["dc_api_last_origin"] = json!(origin);
    if let Some(response_mode) = response_mode {
        instance.context["dc_api_last_response_mode"] = json!(response_mode);
    }
    let input = VerificationSubmissionInput {
        vp_token: token_string(vp_token)?,
        presentation_submission: data.get("presentation_submission").cloned(),
        state: None,
        audience_override: Some(format!("origin:{origin}")),
    };
    Ok(Json(json!(
        evaluate_submission(&state, instance, input, true, expected_instance).await?
    )))
}

pub(crate) async fn evaluate_submission(
    state: &FlowHttpState,
    instance: crate::FlowInstanceRecord,
    input: VerificationSubmissionInput,
    permit_terminal_replay: bool,
    expected_instance: crate::FlowInstanceRecord,
) -> Result<crate::VerificationResultResponse, FlowHttpError> {
    let expected_status = expected_instance.status;
    let expected_updated_at = expected_instance.updated_at;
    let verifier_sender_id = instance
        .context
        .get("oid4vp_client_id")
        .and_then(Value::as_str)
        .unwrap_or(&state.verification.default_issuer_did)
        .to_owned();
    let now = Utc::now().max(instance.updated_at + Duration::microseconds(1));
    let prepared = prepare_verification_submission(
        &state.providers,
        instance,
        input,
        &VerificationSubmissionOptions {
            callback_destinations: state.verification.callback_destinations.clone(),
            callback_secret: state.verification.callback_secret.clone(),
            verifier_sender_id,
            nonce_ttl_seconds: state.verification.nonce_ttl_seconds,
            callback_retention_seconds: state.verification.callback_retention_seconds,
            callback_max_attempts: state.verification.callback_max_attempts,
        },
        now,
    )
    .await?;
    match prepared {
        PreparedVerificationSubmission::Final(mut finalization) => {
            finalization.expected_instance = expected_instance;
            if finalization.receipt_input.is_some() {
                finalization.receipt_input = Some(
                    crate::verification_receipt::PreparedVerificationReceipt::prepare(
                        &finalization,
                    )?,
                );
            }
            commit_verification(state, &finalization, permit_terminal_replay).await
        }
        PreparedVerificationSubmission::Retryable(response) => Ok(response),
        PreparedVerificationSubmission::RetryableSnapshot(snapshot) => {
            commit_request_snapshot(
                state,
                &snapshot.instance,
                snapshot.expected_status,
                snapshot.expected_updated_at,
            )
            .await?;
            Ok(snapshot.response)
        }
        PreparedVerificationSubmission::Expired(expired) => {
            persist_expired(state, &expired, expected_status, expected_updated_at).await?;
            Err(FlowHttpError::new(
                StatusCode::GONE,
                "verification_submission_expired",
                "Verification transaction has expired",
            ))
        }
        PreparedVerificationSubmission::SameTerminal(response) if permit_terminal_replay => state
            .repository
            .verification_result(&expected_instance.organization_id, &response.instance_id)
            .await?
            .ok_or_else(verification_request_changed),
        PreparedVerificationSubmission::SameTerminal(_) => Err(already_processed()),
        PreparedVerificationSubmission::ReplayConflict => Err(replay_conflict()),
    }
}

async fn commit_verification(
    state: &FlowHttpState,
    finalization: &PreparedVerificationFinalization,
    permit_terminal_replay: bool,
) -> Result<crate::VerificationResultResponse, FlowHttpError> {
    let response = if finalization.receipt_input.is_some() {
        state
            .repository
            .finalize_verification_with_receipt(finalization)
            .await?
            .map(|committed| committed.verification_projection())
            .transpose()?
    } else if state
        .repository
        .finalize_verification(
            &finalization.instance,
            &finalization.nonce_digest,
            finalization.replay_expires_at_ms,
            &finalization.expected_instance,
            finalization.callback.as_ref(),
        )
        .await?
    {
        Some(finalization.instance.verification_projection()?)
    } else {
        None
    };
    if let Some(response) = response {
        return Ok(response);
    }
    let current = required_instance(state, &finalization.instance.id).await?;
    let same_digest = current
        .result
        .as_ref()
        .and_then(|result| result.get("submission_digest"))
        .and_then(Value::as_str)
        .is_some_and(|digest| constant_time_equal(digest, &finalization.submission_digest));
    if same_digest && permit_terminal_replay {
        return state
            .repository
            .verification_result(&current.organization_id, &current.id)
            .await?
            .ok_or_else(verification_request_changed);
    }
    if same_digest {
        return Err(already_processed());
    }
    if matches!(
        current.status,
        marty_verification::flow::FlowInstanceStatus::AwaitingWallet
            | marty_verification::flow::FlowInstanceStatus::InProgress
    ) {
        return Err(verification_request_changed());
    }
    Err(replay_conflict())
}

async fn submit_siop(
    FlowRequestState(state): FlowRequestState,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, FlowHttpError> {
    let request: SiopSubmitRequest = parse_request(payload)?;
    let instance = required_instance(&state, &request.instance_id).await?;
    let expected_status = instance.status;
    let expected_updated_at = instance.updated_at;
    let now = Utc::now().max(expected_updated_at + Duration::microseconds(1));
    match prepare_siop_submission(
        instance,
        &request.id_token,
        &SiopSubmissionOptions {
            nonce_ttl_seconds: state.verification.nonce_ttl_seconds,
            ..SiopSubmissionOptions::default()
        },
        now,
    )? {
        PreparedSiopSubmission::Final(prepared) => {
            if !state
                .repository
                .finalize_verification(
                    &prepared.finalization.instance,
                    &prepared.finalization.nonce_digest,
                    prepared.finalization.replay_expires_at_ms,
                    &prepared.finalization.expected_instance,
                    None,
                )
                .await?
            {
                let current = required_instance(&state, &request.instance_id).await?;
                if matches!(
                    current.status,
                    marty_verification::flow::FlowInstanceStatus::AwaitingWallet
                        | marty_verification::flow::FlowInstanceStatus::InProgress
                ) {
                    return Err(verification_request_changed());
                }
                if let PreparedSiopSubmission::SameTerminal(response) = prepare_siop_submission(
                    current,
                    &request.id_token,
                    &SiopSubmissionOptions {
                        nonce_ttl_seconds: state.verification.nonce_ttl_seconds,
                        ..SiopSubmissionOptions::default()
                    },
                    Utc::now(),
                )? {
                    return Ok(Json(json!(response)));
                }
                return Err(replay_conflict());
            }
            Ok(Json(json!(prepared.response)))
        }
        PreparedSiopSubmission::Expired(expired) => {
            persist_expired(&state, &expired, expected_status, expected_updated_at).await?;
            Err(FlowHttpError::new(
                StatusCode::GONE,
                "siop_submission_expired",
                "SIOPv2 transaction has expired",
            ))
        }
        PreparedSiopSubmission::SameTerminal(response) => Ok(Json(json!(response))),
        PreparedSiopSubmission::ReplayConflict => Err(replay_conflict()),
    }
}

async fn persist_expired(
    state: &FlowHttpState,
    expired: &crate::FlowInstanceRecord,
    expected_status: marty_verification::flow::FlowInstanceStatus,
    expected_updated_at: chrono::DateTime<Utc>,
) -> Result<(), FlowHttpError> {
    if state
        .repository
        .compare_and_swap_instance(expired, expected_status, expected_updated_at)
        .await?
    {
        Ok(())
    } else {
        Err(replay_conflict())
    }
}

async fn reject_unactionable_encrypted_submission(
    state: &FlowHttpState,
    instance: &crate::FlowInstanceRecord,
) -> Result<(), FlowHttpError> {
    use marty_verification::flow::FlowInstanceStatus;

    if instance.status == FlowInstanceStatus::Cancelled {
        return Err(FlowVerificationSubmissionError::InvalidState.into());
    }
    if !matches!(
        instance.status,
        FlowInstanceStatus::AwaitingWallet | FlowInstanceStatus::InProgress
    ) {
        return Ok(());
    }
    let now = Utc::now().max(instance.updated_at + Duration::microseconds(1));
    if instance
        .expires_at
        .is_none_or(|expires_at| now < expires_at)
    {
        return Ok(());
    }
    let mut expired = instance.clone();
    crate::verification_submission::expire_submission(&mut expired, now, "submission_expired")?;
    persist_expired(state, &expired, instance.status, instance.updated_at).await?;
    Err(FlowHttpError::new(
        StatusCode::GONE,
        "verification_submission_expired",
        "Verification transaction has expired",
    ))
}

fn token_string(value: Value) -> Result<String, FlowHttpError> {
    match value {
        Value::String(value) => Ok(value),
        value => serde_json::to_string(&value).map_err(|_| {
            FlowHttpError::new(
                StatusCode::BAD_REQUEST,
                "invalid_vp_token",
                "vp_token could not be serialized",
            )
        }),
    }
}

fn siop_start_response(response: crate::VerificationRequestResponse) -> Value {
    json!({
        "instance_id": response.instance_id,
        "request_uri": response.request_uri,
        "siop_uri": response.qr_code_data,
        "nonce": response.nonce,
        "expires_at": response.expires_at
    })
}

fn parse_request_transport(
    value: Option<&str>,
) -> Result<VerificationRequestTransport, FlowHttpError> {
    match value.unwrap_or("request_uri") {
        "request_uri" => Ok(VerificationRequestTransport::RequestUri),
        "dc_api" => Ok(VerificationRequestTransport::DigitalCredentialsApi),
        _ => Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_transport",
            "transport must be request_uri or dc_api",
        )),
    }
}

fn parse_compatibility(value: Option<&str>) -> Result<RequestObjectCompatibility, FlowHttpError> {
    match value.unwrap_or("standard") {
        "standard" | "" => Ok(RequestObjectCompatibility::Standard),
        "lissi" => Ok(RequestObjectCompatibility::Lissi),
        _ => Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_compatibility_profile",
            "compat must be standard or lissi",
        )),
    }
}

fn already_processed() -> FlowHttpError {
    FlowHttpError::new(
        StatusCode::BAD_REQUEST,
        "verification_already_processed",
        "Verification response has already been processed",
    )
}

fn replay_conflict() -> FlowHttpError {
    FlowHttpError::new(
        StatusCode::CONFLICT,
        "verification_replay_conflict",
        "Verification response conflicts with the terminal transaction",
    )
}

fn verification_request_changed() -> FlowHttpError {
    FlowHttpError::new(
        StatusCode::CONFLICT,
        "verification_request_changed",
        "Verification request changed during evaluation; retrieve the current request and retry",
    )
}

impl From<FlowVerificationStartError> for FlowHttpError {
    fn from(error: FlowVerificationStartError) -> Self {
        match error {
            FlowVerificationStartError::Api(error) => error.into(),
            FlowVerificationStartError::Provider(error) => error.into(),
            FlowVerificationStartError::CallbackRejected => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "verification_callback_rejected",
                error.to_string(),
            ),
            FlowVerificationStartError::InvalidPolicy => Self::new(
                StatusCode::NOT_FOUND,
                "verification_policy_invalid",
                error.to_string(),
            ),
            FlowVerificationStartError::InvalidPolicyReference => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "verification_policy_reference_invalid",
                error.to_string(),
            ),
            FlowVerificationStartError::HaipDisabled => Self::new(
                StatusCode::CONFLICT,
                "verification_haip_disabled",
                error.to_string(),
            ),
            _ => Self::new(
                StatusCode::BAD_GATEWAY,
                "verification_start_failed",
                error.to_string(),
            ),
        }
    }
}

impl From<crate::DefinedVerificationError> for FlowHttpError {
    fn from(error: crate::DefinedVerificationError) -> Self {
        match error {
            crate::DefinedVerificationError::Start(error) => error.into(),
            crate::DefinedVerificationError::ConfigurationChanged => Self::new(
                StatusCode::CONFLICT,
                "verification_configuration_changed",
                "Verification requirements changed; start a new session",
            ),
            crate::DefinedVerificationError::InvalidSnapshot => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_stored_flow_state",
                "Stored verification configuration is invalid",
            ),
            _ => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification_definition_unavailable",
                "The configured verification flow is unavailable",
            ),
        }
    }
}

impl From<FlowVerificationRequestError> for FlowHttpError {
    fn from(error: FlowVerificationRequestError) -> Self {
        match error {
            FlowVerificationRequestError::Provider(error) => error.into(),
            FlowVerificationRequestError::Definition(error) => error.into(),
            FlowVerificationRequestError::RestartRequired => Self::new(
                StatusCode::CONFLICT,
                "verification_restart_required",
                "Start a new verification request to bind its policy and credential authority revisions",
            ),
            FlowVerificationRequestError::MethodNotAllowed => Self::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "verification_request_method_not_allowed",
                error.to_string(),
            ),
            FlowVerificationRequestError::Record(_)
            | FlowVerificationRequestError::InvalidContext => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_stored_flow_state",
                "Stored verification transaction is invalid",
            ),
            _ => Self::new(
                StatusCode::BAD_REQUEST,
                "verification_request_invalid",
                error.to_string(),
            ),
        }
    }
}

impl From<FlowVerificationSubmissionError> for FlowHttpError {
    fn from(error: FlowVerificationSubmissionError) -> Self {
        match error {
            FlowVerificationSubmissionError::Provider(error) => error.into(),
            FlowVerificationSubmissionError::Definition(error) => error.into(),
            FlowVerificationSubmissionError::RestartRequired
            | FlowVerificationSubmissionError::PolicyRevisionMismatch => Self::new(
                StatusCode::CONFLICT,
                "verification_restart_required",
                "Start a new verification request to bind its policy revision",
            ),
            FlowVerificationSubmissionError::Record(_)
            | FlowVerificationSubmissionError::InvalidContext(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_stored_flow_state",
                "Stored verification transaction is invalid",
            ),
            FlowVerificationSubmissionError::CallbackUnavailable => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "verification_callback_unavailable",
                error.to_string(),
            ),
            _ => Self::new(
                StatusCode::BAD_REQUEST,
                "verification_submission_invalid",
                error.to_string(),
            ),
        }
    }
}

impl From<FlowSiopSubmissionError> for FlowHttpError {
    fn from(error: FlowSiopSubmissionError) -> Self {
        match error {
            FlowSiopSubmissionError::Record(_) | FlowSiopSubmissionError::InvalidContext(_) => {
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid_stored_flow_state",
                    "Stored SIOPv2 transaction is invalid",
                )
            }
            FlowSiopSubmissionError::InvalidClock | FlowSiopSubmissionError::Serialization => {
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "siop_verification_failed",
                    error.to_string(),
                )
            }
            _ => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_id_token",
                error.to_string(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_wallet_request_cannot_switch_transport_or_accept_wallet_nonce() {
        let standard = VerificationRequestRetrievalOptions::default();
        assert!(require_canonical_wallet_retrieval(&standard).is_ok());
        for changed in [
            VerificationRequestRetrievalOptions {
                method: VerificationRequestMethod::Post,
                ..standard.clone()
            },
            VerificationRequestRetrievalOptions {
                transport: VerificationRequestTransport::DigitalCredentialsApi,
                ..standard.clone()
            },
            VerificationRequestRetrievalOptions {
                compatibility: RequestObjectCompatibility::Lissi,
                ..standard.clone()
            },
            VerificationRequestRetrievalOptions {
                wallet_nonce: Some(String::new()),
                ..standard.clone()
            },
        ] {
            assert!(require_canonical_wallet_retrieval(&changed).is_err());
        }
    }

    #[test]
    fn wallet_decline_shape_rejects_mixed_success_and_unknown_errors() {
        assert!(validate_decline_shape("access_denied", false).is_ok());
        assert!(validate_decline_shape("access_denied", true).is_err());
        for error in ["", "invalid_request", "Access_Denied"] {
            assert!(validate_decline_shape(error, false).is_err());
        }
    }

    #[test]
    fn direct_post_error_fields_and_encrypted_state_are_not_ambiguous() {
        let clean = || {
            serde_json::from_value::<DirectPostForm>(
                json!({"error":"access_denied","state":"state-1"}),
            )
            .unwrap()
        };
        assert!(direct_post_decline(&clean()).unwrap());
        for field in [
            "vp_token",
            "response",
            "presentation_submission",
            "id_token",
            "code",
        ] {
            let mut value = json!({"error":"access_denied","state":"state-1"});
            value[field] = json!("");
            assert!(
                direct_post_decline(&serde_json::from_value(value).unwrap()).is_err(),
                "{field}"
            );
        }
        let form = DirectPostForm {
            state: Some("state-1".into()),
            ..Default::default()
        };
        assert_eq!(
            encrypted_decline_state(&json!({"error":"access_denied","state":"state-1"}), &form)
                .unwrap()
                .as_deref(),
            Some("state-1")
        );
        for value in [
            json!({"error":"access_denied","state":"other"}),
            json!({"error":"access_denied","state":123}),
            json!({"error":"access_denied","vp_token":"token"}),
        ] {
            assert!(encrypted_decline_state(&value, &form).is_err());
        }
    }

    #[tokio::test]
    async fn unresolved_policy_reference_has_a_stable_preflight_error() {
        let response =
            FlowHttpError::from(FlowVerificationStartError::InvalidPolicyReference).into_response();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "verification_policy_reference_invalid");
        assert_eq!(body["detail"], "FLOW.VERIFICATION_POLICY_REFERENCE_INVALID");
    }

    #[test]
    fn request_object_response_and_transport_profiles_are_exact() {
        let response = request_object_response("header.claims.signature".into()).unwrap();
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/oauth-authz-req+jwt"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::PRAGMA], "no-cache");
        assert_eq!(
            parse_request_transport(None).unwrap(),
            VerificationRequestTransport::RequestUri
        );
        assert_eq!(
            parse_request_transport(Some("dc_api")).unwrap(),
            VerificationRequestTransport::DigitalCredentialsApi
        );
        assert!(parse_request_transport(Some("unsigned")).is_err());
        assert_eq!(
            parse_compatibility(Some("lissi")).unwrap(),
            RequestObjectCompatibility::Lissi
        );
        assert!(parse_compatibility(Some("unknown")).is_err());
    }

    #[test]
    fn vp_token_transport_preserves_strings_and_canonicalizes_objects() {
        assert_eq!(token_string(json!("token")).unwrap(), "token");
        assert_eq!(
            token_string(json!({"query": ["token"]})).unwrap(),
            r#"{"query":["token"]}"#
        );
    }

    #[test]
    fn standalone_siop_start_retains_its_released_response_shape() {
        let response = siop_start_response(crate::VerificationRequestResponse {
            instance_id: "instance-1".into(),
            flow_definition_id: "definition-1".into(),
            request_uri: "openid://authorize?request_uri=request".into(),
            qr_code_data: "openid://authorize?request_uri=request".into(),
            presentation_policy_id: String::new(),
            nonce: "nonce".into(),
            expires_at: "2026-08-20T12:15:00Z".into(),
            status: "awaiting_wallet".into(),
        });
        assert_eq!(response.as_object().unwrap().len(), 5);
        assert_eq!(response["request_uri"], response["siop_uri"]);
        assert!(response.get("flow_definition_id").is_none());
        assert!(response.get("status").is_none());
    }
}

#[cfg(test)]
mod definition_admission_error_tests {
    use super::*;
    #[tokio::test]
    async fn definition_admission_failures_preserve_restart_and_dependency_semantics() {
        let changed: FlowHttpError = FlowVerificationRequestError::Definition(
            crate::DefinedVerificationError::ConfigurationChanged,
        )
        .into();
        let response = changed.into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "verification_configuration_changed");
        let unavailable: FlowHttpError =
            FlowVerificationSubmissionError::Definition(crate::DefinedVerificationError::Start(
                FlowVerificationStartError::Provider(crate::FlowProviderError::Unavailable {
                    provider: "presentation_policy_admission",
                }),
            ))
            .into();
        assert_eq!(
            unavailable.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let malformed: FlowHttpError = FlowVerificationRequestError::Definition(
            crate::DefinedVerificationError::InvalidSnapshot,
        )
        .into();
        assert_eq!(
            malformed.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
