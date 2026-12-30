//! Session-bound account ownership proof for Organization identity management.
//! A verified provider identity is evidence for an explicit owner action. It
//! never creates a Marty session, member, role, or identity link by itself.

use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference;
use mmf_data::CacheStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tonic::{transport::Channel, Request};
use uuid::Uuid;

use crate::{
    generate_pkce_pair,
    organization_proto::{
        organization_service_client::OrganizationServiceClient, GetMemberRequest,
        RecordExternalOidcOwnershipEvidenceRequest,
    },
    verify_oidc_protocol_proof, AuthHttpApplication, OidcAuthenticationFreshness,
    OidcAuthorizationRequest, OidcCodeExchange, PkceStateRepository, PortError,
    RegisteredOidcProviders, Session, SessionCookieConfig, UiOriginPolicy,
};

const STATE_PREFIX: &str = "owner_";
const PENDING_SECONDS: u64 = 600;
const EVIDENCE_SECONDS: u64 = 300;

#[derive(Clone)]
pub struct IdentityOwnershipHttpState {
    pub application: Arc<dyn AuthHttpApplication>,
    pub cache: Arc<dyn CacheStore>,
    pub registry: Option<Arc<RegisteredOidcProviders>>,
    pub organization: OrganizationServiceClient<Channel>,
    pub service_token: String,
    pub origins: UiOriginPolicy,
    pub cookie: SessionCookieConfig,
    pub native_replay: Arc<dyn PkceStateRepository>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum OwnershipPurpose {
    Register,
    Migrate,
    Recover,
}

impl OwnershipPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Migrate => "migrate",
            Self::Recover => "recover",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnershipStart {
    organization_id: String,
    application_id: String,
    member_id: String,
    principal_id: String,
    purpose: OwnershipPurpose,
    expected_identity_digest: Option<String>,
    provider_registration: OidcProviderRegistrationReference,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnershipPending {
    verification_id: String,
    actor_principal_id: String,
    actor_session_digest: String,
    request: OwnershipStart,
    verifier: String,
    nonce: String,
    redirect_uri: String,
    return_ui: String,
    created_at_ms: i64,
    expires_at_ms: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VerifiedOwnership {
    verification_id: String,
    actor_principal_id: String,
    actor_session_digest: String,
    request: OwnershipStart,
    issuer: String,
    subject: String,
    return_ui: String,
    verified_at_unix_ms: i64,
    expires_at_unix_ms: i64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnershipResult {
    verification_id: String,
    organization_id: String,
    application_id: String,
    member_id: String,
    principal_id: String,
    purpose: OwnershipPurpose,
    expected_identity_digest: Option<String>,
    provider_registration: OidcProviderRegistrationReference,
    issuer: String,
    subject: String,
    ownership_evidence_id: String,
    identity_digest: String,
    expires_at_unix_ms: i64,
}

#[derive(Deserialize, Serialize)]
struct StoredOwnershipResult {
    actor_principal_id: String,
    actor_session_digest: String,
    return_ui: String,
    result: OwnershipResult,
}

pub fn is_identity_ownership_state(value: &str) -> bool {
    value.starts_with(STATE_PREFIX)
        && (32..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub fn identity_ownership_router(state: IdentityOwnershipHttpState) -> Result<Router, PortError> {
    state.cookie.validate()?;
    Ok(Router::new()
        .route("/v1/auth/identity-ownership/start", post(start))
        .route(
            "/v1/auth/identity-ownership/finalize/{verification_id}",
            get(finalize),
        )
        .route(
            "/v1/auth/identity-ownership/results/{verification_id}",
            get(result),
        )
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::map_response(no_store))
        .with_state(state))
}

async fn start(
    State(state): State<IdentityOwnershipHttpState>,
    headers: HeaderMap,
    Json(input): Json<OwnershipStart>,
) -> Response {
    match state.start(&headers, input).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => failure(error),
    }
}

async fn finalize(
    State(state): State<IdentityOwnershipHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    match state.finalize(&headers, &id).await {
        Ok(location) => redirect(&location),
        Err(error) => failure(error),
    }
}

async fn result(
    State(state): State<IdentityOwnershipHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.result_origin_allowed(&headers) {
        return failure(error("ownership_origin_required"));
    }
    match state.result(&headers, &id).await {
        Ok(value) => Json(value.result).into_response(),
        Err(error) => failure(error),
    }
}

/// Called by the existing registered OIDC callback. Native cross-site POSTs
/// finish through a same-site GET so a Lax management cookie is never relaxed.
pub async fn complete_identity_ownership_callback(
    state: &IdentityOwnershipHttpState,
    headers: &HeaderMap,
    callback_state: &str,
    code: Option<String>,
    provider_error: bool,
    native_token: Option<String>,
) -> Response {
    let response = match state
        .complete_callback(headers, callback_state, code, provider_error, native_token)
        .await
    {
        Ok(location) => redirect(&location),
        Err(error) => failure(error),
    };
    no_store(response).await
}

impl IdentityOwnershipHttpState {
    fn result_origin_allowed(&self, headers: &HeaderMap) -> bool {
        crate::http_service::browser_read_origin_allowed(&self.origins, headers)
    }

    async fn current_session(&self, headers: &HeaderMap) -> Result<Session, PortError> {
        let value = crate::http_service::cookie(headers, &self.cookie.name)
            .ok_or_else(|| error("ownership_session_required"))?;
        self.application
            .validate_session(value)
            .await?
            .filter(|session| session.user.impersonation.is_none())
            .ok_or_else(|| error("ownership_session_required"))
    }

    fn registry(&self) -> Result<&RegisteredOidcProviders, PortError> {
        self.registry
            .as_deref()
            .ok_or_else(|| error("ownership_provider_unavailable"))
    }

    async fn require_management_permission(
        &self,
        session: &Session,
        organization_id: &str,
    ) -> Result<(), PortError> {
        // A console user may administer another organization. Ask the live
        // Organization owner instead of deriving authority from token claims
        // or the organization where the management session originally began.
        let mut request = Request::new(GetMemberRequest {
            organization_id: organization_id.into(),
            user_id: session.user.user_id.clone(),
        });
        request.metadata_mut().insert(
            "x-service-token",
            self.service_token
                .parse()
                .map_err(|_| error("ownership_authority_unavailable"))?,
        );
        let member = self
            .organization
            .clone()
            .get_member(request)
            .await
            .map_err(|status| match status.code() {
                tonic::Code::PermissionDenied
                | tonic::Code::Unauthenticated
                | tonic::Code::NotFound => error("ownership_action_forbidden"),
                _ => error("ownership_authority_unavailable"),
            })?
            .into_inner();
        if member.organization_id != organization_id
            || member.user_id != session.user.user_id
            || member.status != "active"
        {
            return Err(error("ownership_action_forbidden"));
        }
        if !member.is_owner
            && !member
                .permissions
                .iter()
                .any(|permission| matches!(permission.as_str(), "team:manage" | "team:*" | "*"))
        {
            return Err(error("ownership_action_forbidden"));
        }
        Ok(())
    }

    async fn start(
        &self,
        headers: &HeaderMap,
        input: OwnershipStart,
    ) -> Result<serde_json::Value, PortError> {
        let ui = crate::http_service::request_ui_base(&self.origins, headers);
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok());
        if headers.get_all(header::ORIGIN).iter().count() != 1
            || !self.origins.accepts_browser_origin(origin, ui)
        {
            return Err(error("ownership_origin_required"));
        }
        input.validate()?;
        let session = self.current_session(headers).await?;
        self.require_management_permission(&session, &input.organization_id)
            .await?;
        let provider = self.registry()?.resolve_reference(
            &input.organization_id,
            &input.application_id,
            &input.provider_registration,
        )?;
        let now = now_ms();
        let pkce = generate_pkce_pair();
        let callback_state = format!("{STATE_PREFIX}{}", crate::domain::random_urlsafe_token(32));
        let nonce = crate::domain::random_urlsafe_token(32);
        let authorization = OidcAuthorizationRequest {
            state: callback_state.clone(),
            code_challenge: pkce.challenge,
            nonce: nonce.clone(),
            redirect_uri: Some(provider.redirect_uri.clone()),
            registration: false,
            ui_locales: None,
            reauthenticate: true,
        };
        let authorization_url = provider.provider.authorization_url(&authorization)?;
        let destination = url::Url::parse(&authorization_url)
            .map_err(|_| error("ownership_provider_unavailable"))?;
        if destination.scheme() != "https"
            || !destination.username().is_empty()
            || destination.password().is_some()
            || destination.fragment().is_some()
        {
            return Err(error("ownership_provider_unavailable"));
        }
        let id = Uuid::new_v4().to_string();
        let pending = OwnershipPending {
            verification_id: id.clone(),
            actor_principal_id: session.user.user_id.clone(),
            actor_session_digest: session_digest(&session),
            request: input.clone(),
            verifier: pkce.verifier,
            nonce,
            redirect_uri: provider.redirect_uri,
            return_ui: self.origins.ui_redirect_url(Some("/console/org/team"), ui),
            created_at_ms: now,
            expires_at_ms: now + PENDING_SECONDS as i64 * 1_000,
        };
        if !self
            .cache
            .set_if_absent(
                &cache_key("pending", &callback_state),
                encode(&pending)?,
                Some(PENDING_SECONDS),
                cache_now(now)?,
            )
            .await
            .map_err(|_| error("ownership_store_unavailable"))?
        {
            return Err(error("ownership_store_unavailable"));
        }
        Ok(json!({
            "verification_id": id, "organization_id": input.organization_id,
            "application_id": input.application_id, "member_id": input.member_id,
            "principal_id": input.principal_id, "provider_registration": input.provider_registration,
            "authorization_url": authorization_url, "authorization_origin": destination.origin().ascii_serialization(),
        }))
    }

    async fn complete_callback(
        &self,
        headers: &HeaderMap,
        callback_state: &str,
        code: Option<String>,
        provider_error: bool,
        native_token: Option<String>,
    ) -> Result<String, PortError> {
        if !is_identity_ownership_state(callback_state) {
            return Err(error("ownership_attempt_unavailable"));
        }
        let now = now_ms();
        let bytes = self
            .cache
            .take(&cache_key("pending", callback_state), cache_now(now)?)
            .await
            .map_err(|_| error("ownership_store_unavailable"))?
            .ok_or_else(|| error("ownership_attempt_unavailable"))?;
        let pending: OwnershipPending = decode(&bytes)?;
        if pending.expires_at_ms <= now || pending.created_at_ms > now || provider_error {
            return Err(error("ownership_attempt_unavailable"));
        }
        pending.request.validate()?;
        let code = code
            .filter(|value| {
                !value.is_empty()
                    && value.len() <= 2048
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
                    })
            })
            .ok_or_else(|| error("ownership_attempt_unavailable"))?;
        let selected = self.registry()?.resolve_reference(
            &pending.request.organization_id,
            &pending.request.application_id,
            &pending.request.provider_registration,
        )?;
        if selected.redirect_uri != pending.redirect_uri {
            return Err(error("ownership_provider_unavailable"));
        }
        match (
            selected.provider.native_authentication_origin(),
            native_token.as_deref(),
        ) {
            (Some(origin), Some(token))
                if !token.is_empty()
                    && token.len() <= 16_384
                    && headers.get_all(header::ORIGIN).iter().count() == 1
                    && headers
                        .get(header::ORIGIN)
                        .and_then(|value| value.to_str().ok())
                        == Some(origin) => {}
            (None, None) => {}
            _ => return Err(error("ownership_native_proof_required")),
        }
        let started_at = instant(pending.created_at_ms)?;
        let proof = verify_oidc_protocol_proof(
            selected.provider.as_ref(),
            OidcCodeExchange {
                code,
                code_verifier: pending.verifier,
                redirect_uri: Some(pending.redirect_uri.clone()),
            },
            &pending.nonce,
            Some(&OidcAuthenticationFreshness {
                max_age_seconds: 0,
                leeway_seconds: 30,
            }),
            started_at,
            OffsetDateTime::now_utc(),
        )
        .await?;
        let issuer = selected.registration.issuer;
        let subject = proof.identity.user_info.sub.clone();
        if proof
            .identity
            .id_token_claims
            .get("iss")
            .and_then(serde_json::Value::as_str)
            != Some(issuer.as_str())
        {
            return Err(error("ownership_attempt_unavailable"));
        }
        if let Some(token) = native_token {
            let evidence = selected
                .provider
                .validate_native_authentication(
                    &token,
                    &proof.identity,
                    started_at.unix_timestamp(),
                    OffsetDateTime::now_utc().unix_timestamp(),
                )
                .await?;
            if evidence.issuer != issuer
                || evidence.subject != subject
                || !self
                    .native_replay
                    .claim_native_authentication(&evidence)
                    .await?
            {
                return Err(error("ownership_attempt_unavailable"));
            }
            selected
                .provider
                .revoke_native_authentication(&token)
                .await?;
        } else if selected.provider.external_issuer().is_some() {
            selected
                .provider
                .validate_external_assurance(
                    &proof.identity,
                    &proof.tokens.access_token,
                    started_at,
                    OffsetDateTime::now_utc(),
                )
                .await?;
        }
        let verified_at = now_ms();
        let verified = VerifiedOwnership {
            verification_id: pending.verification_id.clone(),
            actor_principal_id: pending.actor_principal_id,
            actor_session_digest: pending.actor_session_digest,
            request: pending.request,
            issuer,
            subject,
            return_ui: pending.return_ui,
            verified_at_unix_ms: verified_at,
            expires_at_unix_ms: verified_at + EVIDENCE_SECONDS as i64 * 1_000,
        };
        if !self
            .cache
            .set_if_absent(
                &cache_key("verified", &pending.verification_id),
                encode(&verified)?,
                Some(EVIDENCE_SECONDS),
                cache_now(verified_at)?,
            )
            .await
            .map_err(|_| error("ownership_store_unavailable"))?
        {
            return Err(error("ownership_attempt_unavailable"));
        }
        let mut destination = url::Url::parse(&pending.redirect_uri)
            .map_err(|_| error("ownership_provider_unavailable"))?;
        destination.set_path(&format!(
            "/v1/auth/identity-ownership/finalize/{}",
            pending.verification_id
        ));
        destination.set_query(None);
        destination.set_fragment(None);
        Ok(destination.into())
    }

    async fn finalize(&self, headers: &HeaderMap, id: &str) -> Result<String, PortError> {
        require_uuid(id)?;
        let session = self.current_session(headers).await?;
        let now = now_ms();
        let key = cache_key("verified", id);
        let Some(bytes) = self
            .cache
            .get(&key, cache_now(now)?)
            .await
            .map_err(|_| error("ownership_store_unavailable"))?
        else {
            let prior = self.result(headers, id).await?;
            return review_url(
                &self.origins,
                headers,
                &prior.return_ui,
                &prior.result.member_id,
                id,
            );
        };
        let verified: VerifiedOwnership = decode(&bytes)?;
        require_actor(
            &session,
            &verified.actor_principal_id,
            &verified.actor_session_digest,
        )?;
        self.require_management_permission(&session, &verified.request.organization_id)
            .await?;
        if verified.verification_id != id || verified.expires_at_unix_ms <= now {
            return Err(error("ownership_attempt_unavailable"));
        }
        self.registry()?.resolve_reference(
            &verified.request.organization_id,
            &verified.request.application_id,
            &verified.request.provider_registration,
        )?;
        let claimed = self
            .cache
            .take(&key, cache_now(now)?)
            .await
            .map_err(|_| error("ownership_store_unavailable"))?;
        if claimed.as_deref() != Some(bytes.as_slice()) {
            return Err(error("ownership_attempt_unavailable"));
        }
        let mut request = Request::new(RecordExternalOidcOwnershipEvidenceRequest {
            organization_id: verified.request.organization_id.clone(),
            member_id: verified.request.member_id.clone(),
            principal_id: verified.request.principal_id.clone(),
            actor_principal_id: verified.actor_principal_id.clone(),
            issuer: verified.issuer.clone(),
            subject: verified.subject.clone(),
            purpose: verified.request.purpose.as_str().into(),
            verification_id: id.into(),
            verified_at_unix_ms: verified.verified_at_unix_ms,
            expires_at_unix_ms: verified.expires_at_unix_ms,
            expected_identity_digest: verified
                .request
                .expected_identity_digest
                .clone()
                .unwrap_or_default(),
        });
        request.metadata_mut().insert(
            "x-service-token",
            self.service_token
                .parse()
                .map_err(|_| error("ownership_authority_unavailable"))?,
        );
        let evidence = self
            .organization
            .clone()
            .record_external_oidc_ownership_evidence(request)
            .await
            .map_err(|status| match status.code() {
                tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                    error("ownership_action_forbidden")
                }
                tonic::Code::InvalidArgument
                | tonic::Code::FailedPrecondition
                | tonic::Code::AlreadyExists => error("ownership_attempt_unavailable"),
                _ => error("ownership_authority_unavailable"),
            })?
            .into_inner();
        require_uuid(&evidence.evidence_id)?;
        if !valid_digest(&evidence.identity_digest)
            || evidence.expires_at_unix_ms > verified.expires_at_unix_ms
            || evidence.expires_at_unix_ms <= now_ms()
        {
            return Err(error("ownership_authority_unavailable"));
        }
        let result = OwnershipResult {
            verification_id: id.into(),
            organization_id: verified.request.organization_id,
            application_id: verified.request.application_id,
            member_id: verified.request.member_id,
            principal_id: verified.request.principal_id,
            purpose: verified.request.purpose,
            expected_identity_digest: verified.request.expected_identity_digest,
            provider_registration: verified.request.provider_registration,
            issuer: verified.issuer,
            subject: verified.subject,
            ownership_evidence_id: evidence.evidence_id,
            identity_digest: evidence.identity_digest,
            expires_at_unix_ms: evidence.expires_at_unix_ms,
        };
        let location = review_url(
            &self.origins,
            headers,
            &verified.return_ui,
            &result.member_id,
            id,
        )?;
        let stored = StoredOwnershipResult {
            actor_principal_id: verified.actor_principal_id,
            actor_session_digest: verified.actor_session_digest,
            return_ui: verified.return_ui,
            result,
        };
        self.cache
            .set(
                &cache_key("result", id),
                encode(&stored)?,
                Some(EVIDENCE_SECONDS),
                cache_now(now_ms())?,
            )
            .await
            .map_err(|_| error("ownership_store_unavailable"))?;
        Ok(location)
    }

    async fn result(
        &self,
        headers: &HeaderMap,
        id: &str,
    ) -> Result<StoredOwnershipResult, PortError> {
        require_uuid(id)?;
        let session = self.current_session(headers).await?;
        let now = now_ms();
        let bytes = self
            .cache
            .get(&cache_key("result", id), cache_now(now)?)
            .await
            .map_err(|_| error("ownership_store_unavailable"))?
            .ok_or_else(|| error("ownership_attempt_unavailable"))?;
        let stored: StoredOwnershipResult = decode(&bytes)?;
        require_actor(
            &session,
            &stored.actor_principal_id,
            &stored.actor_session_digest,
        )?;
        self.require_management_permission(&session, &stored.result.organization_id)
            .await?;
        if stored.result.verification_id != id || stored.result.expires_at_unix_ms <= now {
            return Err(error("ownership_attempt_unavailable"));
        }
        Ok(stored)
    }
}

impl OwnershipStart {
    fn validate(&self) -> Result<(), PortError> {
        require_uuid(&self.organization_id)?;
        require_uuid(&self.member_id)?;
        self.provider_registration
            .validate()
            .map_err(|_| error("ownership_request_invalid"))?;
        if !marty_service_contracts::oidc_provider_registry::valid_identifier(&self.application_id)
            || self.principal_id.is_empty()
            || self.principal_id.len() > 255
            || !self
                .principal_id
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || match self.purpose {
                OwnershipPurpose::Migrate => self
                    .expected_identity_digest
                    .as_deref()
                    .is_none_or(|value| !valid_digest(value)),
                _ => self.expected_identity_digest.is_some(),
            }
        {
            return Err(error("ownership_request_invalid"));
        }
        Ok(())
    }
}

fn require_actor(session: &Session, actor: &str, digest: &str) -> Result<(), PortError> {
    if session.user.user_id != actor
        || session_digest(session) != digest
        || session.user.impersonation.is_some()
    {
        return Err(error("ownership_action_forbidden"));
    }
    Ok(())
}

fn session_digest(session: &Session) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!(
            "marty.auth/identity-owner-session/v1\0{}",
            session.session_id
        ))
    )
}
fn require_uuid(value: &str) -> Result<(), PortError> {
    if Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value) {
        Ok(())
    } else {
        Err(error("ownership_request_invalid"))
    }
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn cache_key(kind: &str, id: &str) -> String {
    format!("identity-ownership:{kind}:{id}")
}
fn now_ms() -> i64 {
    marty_service_contracts::utc_timestamp::unix_millis(OffsetDateTime::now_utc())
}
fn cache_now(value: i64) -> Result<u64, PortError> {
    u64::try_from(value).map_err(|_| error("ownership_store_unavailable"))
}
fn instant(value: i64) -> Result<OffsetDateTime, PortError> {
    marty_service_contracts::utc_timestamp::from_unix_millis(value)
        .ok_or_else(|| error("ownership_attempt_unavailable"))
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>, PortError> {
    serde_json::to_vec(value).map_err(|_| error("ownership_store_unavailable"))
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, PortError> {
    serde_json::from_slice(bytes).map_err(|_| error("ownership_store_unavailable"))
}
fn review_url(
    origins: &UiOriginPolicy,
    headers: &HeaderMap,
    base: &str,
    member_id: &str,
    id: &str,
) -> Result<String, PortError> {
    // Reapply the current allowlist when returning from a cached attempt: an
    // origin removed during a restart must not remain a redirect destination.
    let ui = crate::http_service::request_ui_base(origins, headers);
    let destination = origins.ui_redirect_url(Some(base), ui);
    let mut location =
        url::Url::parse(&destination).map_err(|_| error("ownership_request_invalid"))?;
    location
        .query_pairs_mut()
        .append_pair("identity_member_id", member_id)
        .append_pair("identity_verification", id);
    Ok(location.into())
}
fn error(code: &'static str) -> PortError {
    PortError::new(
        code,
        "Account ownership could not be confirmed for this action",
    )
}
fn failure(error: PortError) -> Response {
    let status = match error.code.as_str() {
        "ownership_session_required" => StatusCode::UNAUTHORIZED,
        "ownership_action_forbidden" | "ownership_origin_required" => StatusCode::FORBIDDEN,
        "ownership_request_invalid" => StatusCode::BAD_REQUEST,
        "ownership_attempt_unavailable" | "ownership_native_proof_required" => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, Json(json!({"code": error.code, "detail": "Account ownership could not be confirmed. Start a new verification from the organization team page."}))).into_response()
}
fn redirect(location: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}
async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        "no-store".parse().expect("static header"),
    );
    response
        .headers_mut()
        .insert(header::PRAGMA, "no-cache".parse().expect("static header"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        "no-referrer".parse().expect("static header"),
    );
    response
}
