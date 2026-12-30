//! Session-only reviewer surface. The Auth workload consumes approval through
//! the separate composition owner; these routes never advance a login.
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Request},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};

use crate::authentication_approval::{
    human_principal, AuthenticationApprovalView, DecideAuthenticationApproval,
    AUTHENTICATION_APPROVAL_PERMISSION,
};
use crate::http_read::{
    authenticate_gateway_service, authorize, FlowHttpError, FlowHttpState, FlowRequestState,
};
use crate::{ApplicationFlowBindingError, FlowInstanceRecord};

pub(crate) fn routes() -> Router<FlowHttpState> {
    Router::new()
        .route(
            "/v1/flows/instances/{instance_id}/authentication-approval",
            get(get_approval),
        )
        .route(
            "/v1/flows/instances/{instance_id}/authentication-approval/decision",
            post(decide_approval),
        )
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn(no_store))
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn session_actor(state: &FlowHttpState, headers: &HeaderMap) -> Result<String, FlowHttpError> {
    authenticate_gateway_service(state, headers)?;
    let actor = headers
        .get("x-user-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| human_principal(value));
    if state.providers.gateway_api_key_actor.is_some()
        || headers.contains_key("x-api-key-id")
        || headers.contains_key("x-api-key-scopes")
        || headers.get_all("x-user-id").iter().count() != 1
        || actor.is_none()
    {
        return Err(FlowHttpError::new(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Authentication review requires a current user session",
        ));
    }
    actor.map(str::to_owned).ok_or_else(|| {
        FlowHttpError::new(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Authentication review requires a current user session",
        )
    })
}

async fn authorized_parent(
    state: &FlowHttpState,
    headers: &HeaderMap,
    instance_id: &str,
    permission: &str,
) -> Result<FlowInstanceRecord, FlowHttpError> {
    if !human_principal(instance_id) {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_instance_id",
            "Invalid Flow instance identifier",
        ));
    }
    let parent = state
        .repository
        .instance(instance_id)
        .await?
        .ok_or_else(|| {
            FlowHttpError::new(
                StatusCode::NOT_FOUND,
                "authentication_approval_not_found",
                "Authentication approval is unavailable",
            )
        })?;
    if headers.get_all("x-organization-id").iter().count() != 1
        || headers
            .get("x-organization-id")
            .and_then(|value| value.to_str().ok())
            != Some(parent.organization_id.as_str())
    {
        return Err(FlowHttpError::new(
            StatusCode::FORBIDDEN,
            "tenant_context_required",
            "The Gateway tenant must match the authentication composition",
        ));
    }
    authorize(state, headers, &parent.organization_id, permission).await?;
    Ok(parent)
}

async fn get_approval(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(instance_id): Path<String>,
) -> Result<Json<AuthenticationApprovalView>, FlowHttpError> {
    session_actor(&state, &headers)?;
    let parent = authorized_parent(&state, &headers, &instance_id, "flow-instance:view").await?;
    state
        .repository
        .authentication_approval_view(&parent)
        .await
        .map(Json)
        .map_err(http_error)
}

async fn decide_approval(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(instance_id): Path<String>,
    input: Result<Json<DecideAuthenticationApproval>, JsonRejection>,
) -> Result<Json<AuthenticationApprovalView>, FlowHttpError> {
    let actor = session_actor(&state, &headers)?;
    let Json(input) = input.map_err(|_| {
        FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "authentication_approval_invalid",
            "A bounded approval decision, expected revision and reason are required",
        )
    })?;
    input.validate().map_err(http_error)?;
    let parent = authorized_parent(
        &state,
        &headers,
        &instance_id,
        AUTHENTICATION_APPROVAL_PERMISSION,
    )
    .await?;
    state
        .repository
        .decide_authentication_approval(&parent, &actor, &input, &state.providers)
        .await
        .map(Json)
        .map_err(http_error)
}

fn http_error(error: ApplicationFlowBindingError) -> FlowHttpError {
    match error {
        ApplicationFlowBindingError::Invalid => FlowHttpError::new(StatusCode::BAD_REQUEST,
            "authentication_approval_invalid", "Invalid authentication approval request or stored policy"),
        ApplicationFlowBindingError::Unavailable => FlowHttpError::new(StatusCode::NOT_FOUND,
            "authentication_approval_not_found", "Authentication approval is unavailable"),
        ApplicationFlowBindingError::Provider(error) => error.into(),
        ApplicationFlowBindingError::Repository(error) => error.into(),
        _ => FlowHttpError::new(StatusCode::CONFLICT, "authentication_approval_changed",
            "The approval, parent, binding or definition changed. Reload the current decision before continuing"),
    }
}
