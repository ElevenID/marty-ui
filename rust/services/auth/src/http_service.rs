use std::sync::Arc;

use async_trait::async_trait;
use axum::{
    extract::{rejection::FormRejection, DefaultBodyLimit, OriginalUri, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};

use serde::Deserialize;
use serde_json::{json, Value};
use tracing::warn;

use crate::{
    build_session_impersonation, build_ui_redirect_url, render_credential_login_error_page,
    validate_ui_locales, AuthApplication, AuthApplicationError, CredentialCallbackContext,
    CredentialCallbackError, CredentialCallbackHeaders, CredentialCallbackResult,
    CredentialHttpError, CredentialLoginCompletion, CredentialLoginErrorPage,
    CredentialLoginHttpService, CredentialStateError, CredentialVerifiedPayload,
    HandleCallbackCommand, HandleCallbackResult, InitiateLoginCommand, InitiateLoginResult,
    OidcProviderCapabilities, PortError, Session, SessionRepository, UiOriginPolicy,
    CREDENTIAL_LOGIN_CSS, CREDENTIAL_LOGIN_JAVASCRIPT,
};

#[path = "http_continuation.rs"]
mod continuation;

pub const AUTH_CORE_HTTP_ROUTES: &[(&str, &str)] = &[
    ("GET", "/v1/auth/provider"),
    ("GET", "/v1/auth/login"),
    ("GET", "/v1/auth/register"),
    ("POST", "/v1/auth/passkeys/enroll"),
    ("GET", "/v1/auth/callback"),
    ("POST", "/v1/auth/callback"),
    ("POST", "/v1/auth/logout"),
    ("GET", "/v1/auth/me"),
    ("PATCH", "/v1/auth/me"),
    ("GET", "/v1/auth/continuation"),
    ("POST", "/v1/auth/continuation/advance"),
    ("POST", "/v1/auth/continuation/finish"),
    ("POST", "/v1/auth/continuation/cancel"),
];

pub const AUTH_CREDENTIAL_HTTP_ROUTES: &[(&str, &str)] = &[
    ("GET", "/v1/auth/credential-login/assets/styles.css"),
    ("GET", "/v1/auth/credential-login/assets/app.js"),
    ("GET", "/v1/auth/credential-login"),
    ("GET", "/v1/auth/credential-login/status"),
    ("GET", "/v1/auth/credential-login/finalize"),
    ("POST", "/internal/v1/auth/credential-verified"),
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionCookieConfig {
    pub name: String,
    pub secure: bool,
    pub same_site: String,
    pub maximum_age_seconds: u64,
    pub path: String,
}

impl SessionCookieConfig {
    pub fn validate(&self) -> Result<(), PortError> {
        if self.name.is_empty()
            || !self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || !matches!(
                self.same_site.to_ascii_lowercase().as_str(),
                "lax" | "strict" | "none"
            )
            || self.maximum_age_seconds == 0
            || !self.path.starts_with('/')
        {
            return Err(PortError::new(
                "auth_cookie_configuration_invalid",
                "Auth session cookie configuration is invalid",
            ));
        }
        if self.same_site.eq_ignore_ascii_case("none") && !self.secure {
            return Err(PortError::new(
                "auth_cookie_configuration_invalid",
                "SameSite=None requires a secure Auth session cookie",
            ));
        }
        Ok(())
    }
}

#[async_trait]
pub trait AuthHttpApplication: Send + Sync {
    async fn callback_outcome(
        &self,
        command: HandleCallbackCommand,
    ) -> Result<crate::AuthCallbackOutcome, PortError> {
        self.callback(command)
            .await
            .map(crate::AuthCallbackOutcome::authenticated)
    }
    async fn native_callback_outcome(
        &self,
        command: crate::NativeCallbackCommand,
    ) -> Result<crate::AuthCallbackOutcome, PortError> {
        self.native_callback(command)
            .await
            .map(crate::AuthCallbackOutcome::authenticated)
    }
    async fn continuation_progress(
        &self,
        _secret: &str,
        _advance: bool,
    ) -> Result<Value, PortError> {
        Err(PortError::new(
            "authentication_continuation_unavailable",
            "Authentication continuation is unavailable",
        ))
    }
    async fn continuation_finish(&self, _secret: &str) -> Result<HandleCallbackResult, PortError> {
        Err(PortError::new(
            "authentication_continuation_unavailable",
            "Authentication continuation is unavailable",
        ))
    }
    async fn continuation_cancel(&self, _secret: &str) -> Result<(), PortError> {
        Err(PortError::new(
            "authentication_continuation_unavailable",
            "Authentication continuation is unavailable",
        ))
    }
    fn native_authentication_origin(&self) -> Option<&str> {
        None
    }
    fn native_authentication_origin_allowed(&self, origin: &str) -> bool {
        self.native_authentication_origin() == Some(origin)
    }
    fn native_authentication_enabled(&self) -> bool {
        self.native_authentication_origin().is_some()
    }
    async fn current_provider_capabilities(&self) -> Result<OidcProviderCapabilities, PortError> {
        self.provider_capabilities()
    }
    async fn native_callback(
        &self,
        _command: crate::NativeCallbackCommand,
    ) -> Result<HandleCallbackResult, PortError> {
        Err(PortError::new(
            "native_authentication_unsupported",
            "Native authentication is not configured",
        ))
    }
    fn provider_capabilities(&self) -> Result<OidcProviderCapabilities, PortError> {
        Err(PortError::new(
            "oidc_capabilities_unavailable",
            "OIDC provider capabilities are unavailable",
        ))
    }
    fn passkey_enrollment_available(&self, _session: &Session) -> bool {
        false
    }
    async fn enroll_passkey(
        &self,
        _session_id: &str,
        _redirect_uri: String,
        _oidc_redirect_uri: String,
    ) -> Result<InitiateLoginResult, PortError> {
        Err(PortError::new(
            "passkey_enrollment_unavailable",
            "Passkey enrollment is unavailable",
        ))
    }
    async fn initiate(
        &self,
        registration: bool,
        redirect_uri: String,
        oidc_redirect_uri: String,
        ui_locales: Option<String>,
        reauthenticate: bool,
    ) -> Result<String, PortError>;
    async fn callback(
        &self,
        command: HandleCallbackCommand,
    ) -> Result<HandleCallbackResult, PortError>;
    async fn logout(&self, session_id: &str) -> Result<Option<String>, PortError>;
    async fn validate_session(&self, session_id: &str) -> Result<Option<Session>, PortError>;
}

#[async_trait]
impl AuthHttpApplication for AuthApplication {
    async fn callback_outcome(
        &self,
        command: HandleCallbackCommand,
    ) -> Result<crate::AuthCallbackOutcome, PortError> {
        self.handle_callback_outcome(command, time::OffsetDateTime::now_utc())
            .await
            .map_err(application_error)
    }
    async fn native_callback_outcome(
        &self,
        command: crate::NativeCallbackCommand,
    ) -> Result<crate::AuthCallbackOutcome, PortError> {
        self.handle_native_callback_outcome(command, time::OffsetDateTime::now_utc())
            .await
            .map_err(application_error)
    }
    async fn continuation_progress(&self, secret: &str, advance: bool) -> Result<Value, PortError> {
        self.authentication_continuation_progress(secret, advance, time::OffsetDateTime::now_utc())
            .await
    }
    async fn continuation_finish(&self, secret: &str) -> Result<HandleCallbackResult, PortError> {
        self.finish_authentication_continuation(secret, time::OffsetDateTime::now_utc())
            .await
    }
    async fn continuation_cancel(&self, secret: &str) -> Result<(), PortError> {
        self.cancel_authentication_continuation(secret, time::OffsetDateTime::now_utc())
            .await
    }
    fn native_authentication_origin(&self) -> Option<&str> {
        AuthApplication::native_authentication_origin(self)
    }
    fn native_authentication_origin_allowed(&self, origin: &str) -> bool {
        AuthApplication::native_authentication_origin_allowed(self, origin)
    }
    fn native_authentication_enabled(&self) -> bool {
        AuthApplication::native_authentication_enabled(self)
    }
    async fn current_provider_capabilities(&self) -> Result<OidcProviderCapabilities, PortError> {
        AuthApplication::current_provider_capabilities(self).await
    }
    async fn native_callback(
        &self,
        command: crate::NativeCallbackCommand,
    ) -> Result<HandleCallbackResult, PortError> {
        self.handle_native_callback(command, time::OffsetDateTime::now_utc())
            .await
            .map_err(application_error)
    }
    fn provider_capabilities(&self) -> Result<OidcProviderCapabilities, PortError> {
        AuthApplication::provider_capabilities(self)
    }
    fn passkey_enrollment_available(&self, session: &Session) -> bool {
        AuthApplication::passkey_enrollment_available(self, session)
    }

    async fn enroll_passkey(
        &self,
        session_id: &str,
        redirect_uri: String,
        oidc_redirect_uri: String,
    ) -> Result<InitiateLoginResult, PortError> {
        self.initiate_passkey_enrollment(
            session_id,
            InitiateLoginCommand {
                redirect_uri: Some(redirect_uri),
                oidc_redirect_uri: Some(oidc_redirect_uri),
                ui_locales: None,
                reauthenticate: true,
            },
            time::OffsetDateTime::now_utc(),
        )
        .await
        .map_err(application_error)
    }
    async fn initiate(
        &self,
        registration: bool,
        redirect_uri: String,
        oidc_redirect_uri: String,
        ui_locales: Option<String>,
        reauthenticate: bool,
    ) -> Result<String, PortError> {
        let command = InitiateLoginCommand {
            redirect_uri: Some(redirect_uri),
            oidc_redirect_uri: Some(oidc_redirect_uri),
            ui_locales,
            reauthenticate,
        };
        let result = if registration {
            self.initiate_registration(command, time::OffsetDateTime::now_utc())
                .await
        } else {
            self.initiate_login(command, time::OffsetDateTime::now_utc())
                .await
        };
        result
            .map(|result| result.authorization_url)
            .map_err(application_error)
    }

    async fn callback(
        &self,
        command: HandleCallbackCommand,
    ) -> Result<HandleCallbackResult, PortError> {
        self.handle_callback(command, time::OffsetDateTime::now_utc())
            .await
            .map_err(application_error)
    }

    async fn logout(&self, session_id: &str) -> Result<Option<String>, PortError> {
        self.logout(session_id)
            .await
            .map(|result| result.sso_logout_url)
            .map_err(application_error)
    }

    async fn validate_session(&self, session_id: &str) -> Result<Option<Session>, PortError> {
        self.validate_session(session_id, time::OffsetDateTime::now_utc())
            .await
            .map_err(application_error)
    }
}

#[derive(Clone)]
pub struct AuthHttpState {
    pub application: Arc<dyn AuthHttpApplication>,
    pub credential_login: Arc<dyn CredentialLoginHttpService>,
    pub sessions: Arc<dyn SessionRepository>,
    pub origins: UiOriginPolicy,
    pub cookie: SessionCookieConfig,
    pub impersonation_handoff_cookie_name: String,
}

impl AuthHttpState {
    pub fn validate(&self) -> Result<(), PortError> {
        self.cookie.validate()?;
        if self.impersonation_handoff_cookie_name.is_empty() {
            return Err(PortError::new(
                "auth_http_configuration_invalid",
                "Auth HTTP configuration is invalid",
            ));
        }
        Ok(())
    }
}

pub fn auth_core_router(state: AuthHttpState) -> Result<Router, PortError> {
    state.validate()?;
    let credential_login_routes = Router::new()
        .route("/v1/auth/credential-login", get(credential_login))
        .route(
            "/v1/auth/credential-login/status",
            get(credential_login_status),
        )
        .route(
            "/v1/auth/credential-login/finalize",
            get(credential_login_finalize),
        )
        .route_layer(middleware::map_response(credential_login_no_store));
    Ok(Router::new()
        .route("/v1/auth/provider", get(provider_capabilities))
        .route("/v1/auth/login", get(login))
        .route("/v1/auth/register", get(register))
        .route("/v1/auth/passkeys/enroll", post(enroll_passkey))
        .route(
            "/v1/auth/callback",
            get(callback)
                .post(native_callback)
                .layer(DefaultBodyLimit::max(24 * 1024))
                .layer(middleware::map_response(credential_login_no_store)),
        )
        .route("/v1/auth/logout", post(logout))
        .route("/v1/auth/me", get(me).patch(update_me))
        .route(
            "/v1/auth/credential-login/assets/styles.css",
            get(credential_login_styles),
        )
        .route(
            "/v1/auth/credential-login/assets/app.js",
            get(credential_login_script),
        )
        .merge(credential_login_routes)
        .merge(continuation::routes())
        .route(
            "/internal/v1/auth/credential-verified",
            post(credential_verified),
        )
        .with_state(state))
}

async fn credential_login_no_store(mut response: Response) -> Response {
    no_store(&mut response);
    response
}

#[derive(Deserialize)]
struct LoginQuery {
    redirect_uri: Option<String>,
    ui_locales: Option<String>,
    kc_locale: Option<String>,
    #[serde(default)]
    reauthenticate: bool,
}

async fn provider_capabilities(State(state): State<AuthHttpState>) -> Response {
    let mut response = match state.application.current_provider_capabilities().await {
        Ok(capabilities) => Json(capabilities).into_response(),
        Err(_) => detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity provider capabilities are unavailable",
        ),
    };
    no_store(&mut response);
    response
}

async fn enroll_passkey(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Json(query): Json<LoginQuery>,
) -> Response {
    let mut response = start_passkey_enrollment(&state, &headers, query).await;
    no_store(&mut response);
    response
}

async fn start_passkey_enrollment(
    state: &AuthHttpState,
    headers: &HeaderMap,
    query: LoginQuery,
) -> Response {
    if query
        .redirect_uri
        .as_ref()
        .is_some_and(|value| value.len() > 2048)
    {
        return detail(StatusCode::BAD_REQUEST, "Return location is too long");
    }
    let ui_base = request_ui_base(&state.origins, headers);
    if headers.get_all(header::ORIGIN).iter().count() != 1
        || !state
            .origins
            .accepts_browser_origin(header_text(headers, header::ORIGIN), ui_base)
    {
        return detail(
            StatusCode::FORBIDDEN,
            "Account changes require the current application origin",
        );
    }
    let Some(session_id) = cookie(headers, &state.cookie.name) else {
        return detail(StatusCode::UNAUTHORIZED, "Not authenticated");
    };
    let session = match state.application.validate_session(session_id).await {
        Ok(Some(session)) => session,
        Ok(None) => return detail(StatusCode::UNAUTHORIZED, "Session not found or expired"),
        Err(_) => return detail(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable"),
    };
    if !state.application.passkey_enrollment_available(&session) {
        return detail(
            StatusCode::CONFLICT,
            "Sign in with your organization identity provider before managing passkeys",
        );
    }
    let redirect = state
        .origins
        .login_redirect_uri(query.redirect_uri.as_deref(), ui_base);
    match state
        .application
        .enroll_passkey(
            session_id,
            redirect,
            state.origins.oidc_callback_url(ui_base),
        )
        .await
    {
        Ok(start) => Json(json!({"authorization_url": start.authorization_url})).into_response(),
        Err(error) if error.code == "auth_passkey_enrollment_unavailable" => detail(
            StatusCode::UNAUTHORIZED,
            "Sign in again before requesting passkey enrollment",
        ),
        Err(_) => detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Passkey enrollment could not be started",
        ),
    }
}

async fn login(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    initiate(state, headers, query, false).await
}

async fn register(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    initiate(state, headers, query, true).await
}

async fn initiate(
    state: AuthHttpState,
    headers: HeaderMap,
    query: LoginQuery,
    registration: bool,
) -> Response {
    let ui_base = request_ui_base(&state.origins, &headers);
    let redirect = state
        .origins
        .login_redirect_uri(query.redirect_uri.as_deref(), ui_base);
    if query.ui_locales.is_some() && query.kc_locale.is_some() {
        return detail(
            StatusCode::BAD_REQUEST,
            "Supply ui_locales or the legacy kc_locale alias, not both",
        );
    }
    if registration && query.reauthenticate {
        return detail(
            StatusCode::BAD_REQUEST,
            "Reauthentication is a login operation",
        );
    }
    let locales = match query
        .ui_locales
        .or(query.kc_locale)
        .map(|value| validate_ui_locales(&value))
        .transpose()
    {
        Ok(locales) => locales,
        Err(_) => return detail(StatusCode::BAD_REQUEST, "Authentication locale is invalid"),
    };
    match state
        .application
        .initiate(
            registration,
            redirect,
            state.origins.oidc_callback_url(ui_base),
            locales,
            query.reauthenticate,
        )
        .await
    {
        Ok(location) => redirect_response(&location),
        Err(error) if error.code == "oidc_registration_unsupported" => {
            let mut response = (
                StatusCode::CONFLICT,
                Json(json!({
                    "code": "oidc_registration_unsupported",
                    "detail": "Registration is managed by your identity provider",
                })),
            )
                .into_response();
            no_store(&mut response);
            response
        }
        Err(_) => detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication service unavailable",
        ),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn callback(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
    ownership: Option<axum::Extension<crate::IdentityOwnershipHttpState>>,
) -> Response {
    if query
        .state
        .as_deref()
        .is_some_and(crate::is_identity_ownership_state)
    {
        let Some(axum::Extension(ownership)) = ownership else {
            return detail(
                StatusCode::SERVICE_UNAVAILABLE,
                "Account ownership verification is unavailable",
            );
        };
        return crate::complete_identity_ownership_callback(
            &ownership,
            &headers,
            query.state.as_deref().unwrap_or_default(),
            query.code,
            query.error.is_some(),
            None,
        )
        .await;
    }
    let ui_base = request_ui_base(&state.origins, &headers);
    if let Some(error) = query.error {
        let location = if matches!(
            error.as_str(),
            "different_user_authenticated" | "already_logged_in"
        ) {
            format!("{ui_base}/?auth_error=already_authenticated&message=Please+logout+first+to+login+as+a+different+user")
        } else {
            let message = query.error_description.as_deref().unwrap_or(&error);
            format!(
                "{ui_base}/?auth_error={}",
                url::form_urlencoded::byte_serialize(message.as_bytes()).collect::<String>()
            )
        };
        return redirect_response(&location);
    }
    let (Some(code), Some(callback_state)) = (query.code, query.state) else {
        return redirect_response(&format!(
            "{ui_base}/?auth_error=Missing+authentication+parameters"
        ));
    };
    let result = state
        .application
        .callback_outcome(HandleCallbackCommand {
            code,
            state: callback_state,
            ip_address: client_ip(&headers),
            user_agent: header_text(&headers, header::USER_AGENT).map(str::to_owned),
        })
        .await;
    complete_callback(&state, &headers, result).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeCallbackForm {
    code: String,
    state: String,
    native_access_token: String,
}

async fn native_callback(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    ownership: Option<axum::Extension<crate::IdentityOwnershipHttpState>>,
    body: Result<Form<NativeCallbackForm>, FormRejection>,
) -> Response {
    let Ok(Form(body)) = body else {
        return detail(StatusCode::BAD_REQUEST, "Native callback body is invalid");
    };
    if uri.query().is_some()
        || body.code.is_empty()
        || body.code.len() > 2048
        || !body
            .code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        || !(16..=128).contains(&body.state.len())
        || !body
            .state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || body.native_access_token.is_empty()
        || body.native_access_token.len() > 16_384
    {
        return detail(StatusCode::BAD_REQUEST, "Native callback body is invalid");
    }
    if crate::is_identity_ownership_state(&body.state) {
        let Some(axum::Extension(ownership)) = ownership else {
            return detail(
                StatusCode::SERVICE_UNAVAILABLE,
                "Account ownership verification is unavailable",
            );
        };
        return crate::complete_identity_ownership_callback(
            &ownership,
            &headers,
            &body.state,
            Some(body.code),
            false,
            Some(body.native_access_token),
        )
        .await;
    }
    if !state.application.native_authentication_enabled() {
        return detail(
            StatusCode::METHOD_NOT_ALLOWED,
            "Native callback is not enabled",
        );
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    if !origin.is_some_and(|origin| {
        state
            .application
            .native_authentication_origin_allowed(origin)
    }) || headers.get_all(header::ORIGIN).iter().count() != 1
    {
        return detail(
            StatusCode::FORBIDDEN,
            "Native callback origin is not allowed",
        );
    }
    let result = state
        .application
        .native_callback_outcome(crate::NativeCallbackCommand {
            callback: HandleCallbackCommand {
                code: body.code,
                state: body.state,
                ip_address: client_ip(&headers),
                user_agent: header_text(&headers, header::USER_AGENT).map(str::to_owned),
            },
            native_access_token: body.native_access_token,
            origin: origin.unwrap_or_default().into(),
        })
        .await;
    let mut response = complete_callback(&state, &headers, result).await;
    if response.status() == StatusCode::FOUND {
        *response.status_mut() = StatusCode::SEE_OTHER;
    }
    no_store(&mut response);
    response
}

async fn complete_callback(
    state: &AuthHttpState,
    headers: &HeaderMap,
    result: Result<crate::AuthCallbackOutcome, PortError>,
) -> Response {
    let ui_base = request_ui_base(&state.origins, headers);
    let mut result = match result {
        Ok(crate::AuthCallbackOutcome::Authenticated(result)) => *result,
        Ok(crate::AuthCallbackOutcome::Continue(result)) => {
            return continuation::issued_response(state, headers, result);
        }
        Err(error) => {
            warn!(
                error_code = %error.code,
                "OIDC callback failed before session creation"
            );
            return redirect_response(&format!(
                "{ui_base}/?auth_error=Session+expired.+Please+try+again."
            ));
        }
    };
    if let Some(impersonation) = build_session_impersonation(
        &result.session,
        cookie(headers, &state.impersonation_handoff_cookie_name),
    ) {
        result.session.user.impersonation = Some(impersonation);
        if state.sessions.save(&result.session).await.is_err() {
            return detail(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable");
        }
    }
    let mut response = redirect_response(
        &state
            .origins
            .ui_redirect_url(Some(&result.redirect_uri), ui_base),
    );
    set_session_cookie(&mut response, &state.cookie, &result.session.session_id);
    continuation::clear_cookie(&mut response, state);
    delete_cookie(
        &mut response,
        &state.impersonation_handoff_cookie_name,
        "/",
        state.cookie.secure,
        &state.cookie.same_site,
    );
    response
}

async fn logout(State(state): State<AuthHttpState>, headers: HeaderMap) -> Response {
    if state.origins.requires_browser_origin() && !browser_origin_allowed(&state.origins, &headers)
    {
        return detail(
            StatusCode::FORBIDDEN,
            "Account changes require an allowed application origin",
        );
    }
    let pending = continuation::logout_capability(&state, &headers);
    if !matches!(&pending, Ok(None)) && !browser_origin_allowed(&state.origins, &headers) {
        return detail(
            StatusCode::FORBIDDEN,
            "Authentication continuation requires an allowed application origin",
        );
    }
    let logout = if let Some(session_id) = cookie(&headers, &state.cookie.name) {
        state
            .application
            .logout(session_id)
            .await
            .map(|location| location.unwrap_or_else(|| state.origins.local_logout_redirect()))
    } else {
        Ok(state.origins.local_logout_redirect())
    };
    // Revoke both independent browser capabilities. One unavailable owner
    // must not prevent the other revocation from being attempted.
    let cancellation = match pending {
        Ok(Some(secret)) => state
            .application
            .continuation_cancel(secret)
            .await
            .map_err(|_| ()),
        Ok(None) => Ok(()),
        // A malformed or duplicate continuation cookie must not block normal
        // session deletion. Preserve the unconfirmed continuation for recovery.
        Err(_) => Err(()),
    };
    let mut response = match (&logout, &cancellation) {
        (Ok(location), Ok(())) => redirect_response(location),
        _ => detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-out could not finish. Please try again.",
        ),
    };
    // Retain only an unconfirmed capability so a retry can finish its
    // revocation. A completed deletion must still clear the matching cookie.
    if logout.is_ok() {
        delete_cookie(
            &mut response,
            &state.cookie.name,
            &state.cookie.path,
            state.cookie.secure,
            &state.cookie.same_site,
        );
        delete_cookie(
            &mut response,
            &state.impersonation_handoff_cookie_name,
            "/",
            state.cookie.secure,
            &state.cookie.same_site,
        );
    }
    if cancellation.is_ok() {
        continuation::clear_cookie(&mut response, &state);
    }
    no_store(&mut response);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn me(State(state): State<AuthHttpState>, headers: HeaderMap) -> Response {
    let session = if let Some(session_id) = cookie(&headers, &state.cookie.name) {
        match state.application.validate_session(session_id).await {
            Ok(session) => session,
            Err(_) => return detail(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable"),
        }
    } else {
        None
    };
    let available = session
        .as_ref()
        .is_some_and(|session| state.application.passkey_enrollment_available(session));
    auth_status(session.as_ref().map(|session| &session.user), available)
}

#[derive(Deserialize)]
struct UpdateMeRequest {
    picture: Option<String>,
}

async fn update_me(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Json(body): Json<UpdateMeRequest>,
) -> Response {
    if state.origins.requires_browser_origin() && !browser_origin_allowed(&state.origins, &headers)
    {
        return detail(
            StatusCode::FORBIDDEN,
            "Account changes require an allowed application origin",
        );
    }
    let Some(session_id) = cookie(&headers, &state.cookie.name) else {
        return detail(StatusCode::UNAUTHORIZED, "Not authenticated");
    };
    let mut session = match state.application.validate_session(session_id).await {
        Ok(Some(session)) => session,
        Ok(None) => return detail(StatusCode::UNAUTHORIZED, "Session not found or expired"),
        Err(_) => return detail(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable"),
    };
    if let Some(picture) = body.picture {
        if !picture.starts_with("data:image/") && !picture.starts_with("https://") {
            return detail(
                StatusCode::BAD_REQUEST,
                "picture must be an image data URL or https URL",
            );
        }
        session.user.picture = Some(picture);
        if state.sessions.save(&session).await.is_err() {
            return detail(StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable");
        }
    }
    auth_status(
        Some(&session.user),
        state.application.passkey_enrollment_available(&session),
    )
}

fn browser_origin_allowed(origins: &UiOriginPolicy, headers: &HeaderMap) -> bool {
    headers.get_all(header::ORIGIN).iter().count() == 1
        && origins.accepts_browser_origin(
            header_text(headers, header::ORIGIN),
            request_ui_base(origins, headers),
        )
}

pub(crate) fn browser_read_origin_allowed(origins: &UiOriginPolicy, headers: &HeaderMap) -> bool {
    match headers.get_all(header::ORIGIN).iter().count() {
        1 => browser_origin_allowed(origins, headers),
        0 => {
            header_text(headers, "sec-fetch-site") == Some("same-origin")
                || header_text(headers, header::REFERER)
                    .and_then(|value| url::Url::parse(value).ok())
                    .is_some_and(|value| {
                        origins.accepts_browser_origin(
                            Some(&value.origin().ascii_serialization()),
                            request_ui_base(origins, headers),
                        )
                    })
        }
        _ => false,
    }
}

async fn credential_login_styles() -> Response {
    static_asset("text/css; charset=utf-8", CREDENTIAL_LOGIN_CSS)
}

async fn credential_login_script() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        CREDENTIAL_LOGIN_JAVASCRIPT,
    )
}

async fn credential_login(State(state): State<AuthHttpState>) -> Response {
    match state.credential_login.start_login().await {
        Ok(result) => html(StatusCode::OK, result.html),
        Err(error) => {
            let unavailable = render_credential_login_error_page(&CredentialLoginErrorPage {
                title: "Open Badge sign-in is temporarily unavailable",
                message: "We could not start the wallet sign-in flow right now. Please try again in a moment, or use another sign-in method.",
                primary_action_href: "/v1/auth/credential-login",
                primary_action_label: "Try again",
                secondary_action_href: state.origins.primary(),
                secondary_action_label: "Return to ElevenID",
                operator_details: &error.to_string(),
            })
            .unwrap_or_else(|_| "<!doctype html><title>Open Badge sign-in unavailable</title>".into());
            let mut response = html(StatusCode::SERVICE_UNAVAILABLE, unavailable);
            no_store(&mut response);
            response
        }
    }
}

#[derive(Deserialize)]
struct NonceQuery {
    nonce: String,
}

async fn credential_login_status(
    State(state): State<AuthHttpState>,
    Query(query): Query<NonceQuery>,
) -> Response {
    match state.credential_login.poll_login(&query.nonce).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => credential_error(error),
    }
}

async fn credential_login_finalize(
    State(state): State<AuthHttpState>,
    Query(query): Query<NonceQuery>,
) -> Response {
    let completion = match state.credential_login.finalize_login(&query.nonce).await {
        Ok(completion) => completion,
        Err(error) => return credential_error(error),
    };
    let Some(completion) = completion else {
        return redirect_response(&format!(
            "{}/?auth_error=Login+session+expired",
            state.origins.primary().trim_end_matches('/')
        ));
    };
    if completion.status != "completed" {
        return redirect_response(&credential_failure_redirect(
            state.origins.primary(),
            &completion,
        ));
    }
    let Some(session_id) = completion.session_id.filter(|value| !value.is_empty()) else {
        return redirect_response(&format!(
            "{}/?auth_error=Session+creation+failed",
            state.origins.primary().trim_end_matches('/')
        ));
    };
    let mut response = redirect_response(&build_ui_redirect_url(
        Some("/console/applicant/catalog?auth_method=credential"),
        state.origins.primary(),
    ));
    set_session_cookie(&mut response, &state.cookie, &session_id);
    response
}

async fn credential_verified(
    State(state): State<AuthHttpState>,
    Query(query): Query<NonceQuery>,
    headers: HeaderMap,
    Json(payload): Json<CredentialVerifiedPayload>,
) -> Response {
    let callback_headers = CredentialCallbackHeaders {
        event: header_text(&headers, "x-mip-event")
            .unwrap_or_default()
            .into(),
        audience: header_text(&headers, "x-mip-audience")
            .unwrap_or_default()
            .into(),
        event_id: header_text(&headers, "x-mip-event-id")
            .unwrap_or_default()
            .into(),
        timestamp: header_text(&headers, "x-mip-timestamp")
            .unwrap_or_default()
            .into(),
        signature: header_text(&headers, "x-mip-signature")
            .unwrap_or_default()
            .into(),
    };
    let context = CredentialCallbackContext {
        nonce: query.nonce,
        ip_address: client_ip(&headers),
        user_agent: header_text(&headers, header::USER_AGENT).map(str::to_owned),
    };
    match state
        .credential_login
        .verified_callback(&payload, &callback_headers, &context)
        .await
    {
        Ok(CredentialCallbackResult::Completed { session_id }) => Json(json!({
            "ok": true,
            "status": "completed",
            "session_id": session_id,
        }))
        .into_response(),
        Ok(CredentialCallbackResult::Denied { .. }) => {
            Json(json!({"ok": true, "status": "denied"})).into_response()
        }
        Ok(CredentialCallbackResult::AlreadyProcessed) => {
            Json(json!({"ok": true, "status": "already_processed"})).into_response()
        }
        Err(error) => credential_error(error),
    }
}

fn credential_failure_redirect(ui_base: &str, completion: &CredentialLoginCompletion) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair(
        "auth_error",
        completion
            .message
            .as_deref()
            .unwrap_or("Verification failed"),
    );
    if let Some(reason_code) = completion.reason_code.as_deref() {
        serializer.append_pair("auth_error_code", reason_code);
    }
    if let Some(detail) = completion.detail.as_deref() {
        serializer.append_pair("auth_error_detail", detail);
    }
    format!("{}/?{}", ui_base.trim_end_matches('/'), serializer.finish())
}

fn credential_error(error: CredentialHttpError) -> Response {
    let state_error = match &error {
        CredentialHttpError::State(error)
        | CredentialHttpError::Callback(CredentialCallbackError::State(error)) => Some(error),
        _ => None,
    };
    match state_error {
        Some(CredentialStateError::InvalidCallback(message)) if message.contains("expired") => {
            detail(StatusCode::UNAUTHORIZED, "Expired verification callback")
        }
        Some(CredentialStateError::InvalidCallback(_)) => {
            detail(StatusCode::UNAUTHORIZED, "Invalid verification callback")
        }
        Some(CredentialStateError::Expired) => {
            detail(StatusCode::NOT_FOUND, "Login session expired or not found")
        }
        Some(
            CredentialStateError::InvalidState
            | CredentialStateError::Mismatch
            | CredentialStateError::AlreadyClaimed
            | CredentialStateError::Serialization(_),
        ) => detail(StatusCode::CONFLICT, "Invalid credential login state"),
        Some(CredentialStateError::Unavailable(_)) | None => detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Credential login service unavailable",
        ),
    }
}

fn static_asset(content_type: &'static str, body: &'static str) -> Response {
    let mut response = body.into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    no_store(&mut response);
    response
}

fn html(status: StatusCode, body: String) -> Response {
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

fn no_store(response: &mut Response) {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
}

fn auth_status(
    user: Option<&crate::AuthenticatedUser>,
    passkey_enrollment_available: bool,
) -> Response {
    let mut response = Json(if let Some(user) = user {
        let mut value = user_response(user);
        if passkey_enrollment_available {
            value["passkey_enrollment_available"] = json!(true);
        }
        json!({"authenticated": true, "user": value})
    } else {
        json!({"authenticated": false})
    })
    .into_response();
    no_store(&mut response);
    response
}

fn user_response(user: &crate::AuthenticatedUser) -> Value {
    let mut value = serde_json::to_value(user).expect("authenticated users serialize");
    if let Some(object) = value.as_object_mut() {
        object.retain(|_, value| !value.is_null());
        object.insert(
            "user_type".into(),
            Value::String(user.user_type.as_str().into()),
        );
    }
    value
}

pub(crate) fn request_ui_base<'a>(policy: &'a UiOriginPolicy, headers: &HeaderMap) -> &'a str {
    policy.select(
        header_text(headers, "x-forwarded-host"),
        header_text(headers, header::HOST),
        header_text(headers, "x-forwarded-proto"),
        Some("https"),
    )
}

fn client_ip(headers: &HeaderMap) -> Option<String> {
    header_text(headers, "x-forwarded-for")
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn header_text(headers: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
    headers.get(name)?.to_str().ok()
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    header_text(headers, header::COOKIE)?
        .split(';')
        .filter_map(|item| item.trim().split_once('='))
        .find_map(|(key, value)| (key == name && !value.is_empty()).then_some(value))
}

fn redirect_response(location: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

fn detail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"detail": message}))).into_response()
}

fn set_session_cookie(response: &mut Response, config: &SessionCookieConfig, session_id: &str) {
    let cookie = format!(
        "{}={session_id}; Max-Age={}; Path={}; SameSite={};{} HttpOnly",
        config.name,
        config.maximum_age_seconds,
        config.path,
        title_case(&config.same_site),
        if config.secure { " Secure;" } else { "" }
    );
    append_set_cookie(response, &cookie);
}

fn delete_cookie(response: &mut Response, name: &str, path: &str, secure: bool, same_site: &str) {
    let cookie = format!(
        "{name}=; Max-Age=0; Path={path}; SameSite={};{}",
        title_case(same_site),
        if secure { " Secure" } else { "" }
    );
    append_set_cookie(response, &cookie);
}

fn append_set_cookie(response: &mut Response, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn title_case(value: &str) -> &'static str {
    match value.to_ascii_lowercase().as_str() {
        "strict" => "Strict",
        "none" => "None",
        _ => "Lax",
    }
}

fn application_error(error: AuthApplicationError) -> PortError {
    if let AuthApplicationError::Port { source, .. } = &error {
        if source.code == "oidc_registration_unsupported" {
            return source.clone();
        }
    }
    let code = match &error {
        AuthApplicationError::InvalidState => "auth_oidc_state_invalid",
        AuthApplicationError::ExpiredState => "auth_oidc_state_expired",
        AuthApplicationError::MissingNonce => "auth_oidc_nonce_missing",
        AuthApplicationError::MissingAccessToken => "auth_oidc_access_token_missing",
        AuthApplicationError::MissingIdToken => "auth_oidc_id_token_missing",
        AuthApplicationError::PasskeyEnrollmentUnavailable => "auth_passkey_enrollment_unavailable",
        AuthApplicationError::PasskeyEnrollmentMismatch => {
            "auth_passkey_enrollment_account_mismatch"
        }
        AuthApplicationError::Port { operation, .. } => match *operation {
            "save OIDC state" => "auth_oidc_state_save_failed",
            "build OIDC authorization URL" => "auth_oidc_authorization_url_failed",
            "consume OIDC state" => "auth_oidc_state_consume_failed",
            "exchange OIDC code" => "auth_oidc_code_exchange_failed",
            "validate OIDC tokens" => "auth_oidc_token_validation_failed",
            "consume managed authentication" => "auth_managed_flow_required",
            "resolve managed principal" => "auth_existing_member_required",
            "save authenticated session" => "auth_session_save_failed",
            "publish authentication event" => "auth_login_event_publish_failed",
            "publish session-created event" => "auth_session_event_publish_failed",
            _ => "auth_backend_operation_failed",
        },
    };
    PortError::new(code, error.to_string())
}

#[cfg(test)]
mod application_error_tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn callback_stage_codes_match_the_language_neutral_contract() {
        let errors = [
            AuthApplicationError::InvalidState,
            AuthApplicationError::ExpiredState,
            AuthApplicationError::MissingNonce,
            AuthApplicationError::MissingAccessToken,
            AuthApplicationError::MissingIdToken,
            AuthApplicationError::PasskeyEnrollmentUnavailable,
            AuthApplicationError::PasskeyEnrollmentMismatch,
            port("save OIDC state"),
            port("build OIDC authorization URL"),
            port("consume OIDC state"),
            port("exchange OIDC code"),
            port("validate OIDC tokens"),
            port("consume managed authentication"),
            port("resolve managed principal"),
            port("save authenticated session"),
            port("publish authentication event"),
            port("publish session-created event"),
            port("future backend operation"),
        ];
        let actual = errors
            .into_iter()
            .map(application_error)
            .map(|error| error.code)
            .collect::<BTreeSet<_>>();
        let contract: Value = serde_json::from_str(include_str!(
            "../../../../contracts/auth-login-state-behavior.json"
        ))
        .unwrap();
        let expected = contract["oidc_callback_failures"]["stage_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>();

        assert_eq!(actual, expected);
    }

    fn port(operation: &'static str) -> AuthApplicationError {
        AuthApplicationError::Port {
            operation,
            source: PortError::new("private_source", "private downstream detail"),
        }
    }
}
