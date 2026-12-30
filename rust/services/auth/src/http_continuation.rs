//! Pre-session browser handoff. No provider token, nonce, or parent capability
//! is placed in a URL, JSON response, or browser storage.

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyAction {}

pub(super) fn routes() -> Router<AuthHttpState> {
    Router::new()
        .route("/v1/auth/continuation", get(status))
        .route("/v1/auth/continuation/advance", post(advance))
        .route("/v1/auth/continuation/finish", post(finish))
        .route("/v1/auth/continuation/cancel", post(cancel))
        .layer(DefaultBodyLimit::max(256))
        .layer(middleware::map_response(private_response))
}

fn cookie_name(state: &AuthHttpState) -> String {
    format!("{}_continuation", state.cookie.name)
}

pub(super) fn clear_cookie(response: &mut Response, state: &AuthHttpState) {
    delete_cookie(
        response,
        &cookie_name(state),
        "/",
        state.cookie.secure,
        &state.cookie.same_site,
    );
}

type CapabilityError = (StatusCode, &'static str);

const MISSING_CAPABILITY: CapabilityError = (
    StatusCode::UNAUTHORIZED,
    "Authentication continuation is missing or expired",
);

fn capability<'a>(
    state: &AuthHttpState,
    headers: &'a HeaderMap,
    write: bool,
) -> Result<&'a str, CapabilityError> {
    let origin_allowed = if write {
        browser_origin_allowed(&state.origins, headers)
    } else {
        browser_read_origin_allowed(&state.origins, headers)
    };
    if !origin_allowed {
        return Err((
            StatusCode::FORBIDDEN,
            "Authentication continuation requires an allowed application origin",
        ));
    }
    cookie_secret(state, headers)?.ok_or(MISSING_CAPABILITY)
}

fn cookie_secret<'a>(
    state: &AuthHttpState,
    headers: &'a HeaderMap,
) -> Result<Option<&'a str>, CapabilityError> {
    let name = cookie_name(state);
    let values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|item| item.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value))
        .collect::<Vec<_>>();
    match values.as_slice() {
        [] => Ok(None),
        [value]
            if (32..=128).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) =>
        {
            Ok(Some(*value))
        }
        _ => Err(MISSING_CAPABILITY),
    }
}

pub(super) fn logout_capability<'a>(
    state: &AuthHttpState,
    headers: &'a HeaderMap,
) -> Result<Option<&'a str>, CapabilityError> {
    // Logout checks the write Origin even when this parser rejects a cookie,
    // then revokes the ordinary session independently of a malformed capability.
    cookie_secret(state, headers)
}

pub(super) fn issued_response(
    state: &AuthHttpState,
    headers: &HeaderMap,
    issued: crate::AuthenticationContinuationIssued,
) -> Response {
    let ui = request_ui_base(&state.origins, headers);
    let allowed = state
        .origins
        .ui_redirect_url(Some(&issued.redirect_uri), ui);
    let Ok(mut destination) = url::Url::parse(&allowed) else {
        return detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication continuation is unavailable",
        );
    };
    destination.set_path("/auth/continue");
    destination.set_query(None);
    destination.set_fragment(None);
    let seconds = (issued.expires_at - time::OffsetDateTime::now_utc())
        .whole_seconds()
        .clamp(0, 900);
    if seconds == 0 {
        return detail(
            StatusCode::UNAUTHORIZED,
            "Authentication continuation expired",
        );
    }
    let config = SessionCookieConfig {
        name: cookie_name(state),
        maximum_age_seconds: seconds as u64,
        path: "/".into(),
        secure: state.cookie.secure,
        same_site: state.cookie.same_site.clone(),
    };
    let mut response = redirect_response(destination.as_str());
    set_session_cookie(&mut response, &config, &issued.cookie_secret);
    no_store(&mut response);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn status(State(state): State<AuthHttpState>, headers: HeaderMap) -> Response {
    let secret = match capability(&state, &headers, false) {
        Ok(value) => value,
        Err((status, message)) => return detail(status, message),
    };
    match state.application.continuation_progress(secret, false).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => failure(error),
    }
}

async fn advance(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Json(_input): Json<EmptyAction>,
) -> Response {
    let secret = match capability(&state, &headers, true) {
        Ok(value) => value,
        Err((status, message)) => return detail(status, message),
    };
    match state.application.continuation_progress(secret, true).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => failure(error),
    }
}

async fn finish(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Json(_input): Json<EmptyAction>,
) -> Response {
    let secret = match capability(&state, &headers, true) {
        Ok(value) => value,
        Err((status, message)) => return detail(status, message),
    };
    let result = match state.application.continuation_finish(secret).await {
        Ok(result) => result,
        Err(error) => {
            let mut response = failure(error);
            if response.status() != StatusCode::CONFLICT {
                clear_cookie(&mut response, &state);
            }
            return response;
        }
    };
    // Reuse ordinary cookie creation, handoff processing and current allowlisted
    // navigation. Only the representation changes for the browser's explicit POST.
    let mut response = complete_callback(
        &state,
        &headers,
        Ok(crate::AuthCallbackOutcome::authenticated(result)),
    )
    .await;
    if response.status() != StatusCode::FOUND {
        return response;
    }
    let Some(location) = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
    else {
        return detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication navigation is unavailable",
        );
    };
    let Ok(body) = serde_json::to_vec(&json!({"redirect_uri":location})) else {
        return detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication navigation is unavailable",
        );
    };
    response.headers_mut().remove(header::LOCATION);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().remove(header::CONTENT_LENGTH);
    *response.status_mut() = StatusCode::OK;
    *response.body_mut() = axum::body::Body::from(body);
    response
}

async fn cancel(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Json(_input): Json<EmptyAction>,
) -> Response {
    let secret = match capability(&state, &headers, true) {
        Ok(value) => value,
        Err((status, message)) => return detail(status, message),
    };
    let result = state.application.continuation_cancel(secret).await;
    let confirmed = match &result {
        Ok(()) => true,
        Err(error) => matches!(
            error.code.as_str(),
            "authentication_continuation_missing" | "authentication_continuation_expired"
        ),
    };
    let mut response = match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => failure(error),
    };
    if confirmed {
        clear_cookie(&mut response, &state);
    }
    response
}

fn failure(error: PortError) -> Response {
    let status = match error.code.as_str() {
        "authentication_continuation_missing" | "authentication_continuation_expired" => {
            StatusCode::UNAUTHORIZED
        }
        "authentication_continuation_denied" => StatusCode::FORBIDDEN,
        "authentication_continuation_not_ready" => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, Json(json!({"code":error.code,"detail":"Sign-in could not continue. Return to sign-in and start again."}))).into_response()
}

async fn private_response(mut response: Response) -> Response {
    no_store(&mut response);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}
