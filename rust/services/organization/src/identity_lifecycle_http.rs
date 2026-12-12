//! Organization management routes for identity lifecycle operations.
//! The ordinary service-token and forwarded-session boundary is retained; all
//! authority is checked again inside the application transaction.
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    authenticate_forwarded_http_request,
    identity_lifecycle::{EnrollIdentityLink, IdentityLifecycleError, IdentityOwnershipPurpose},
    ForwardedPrincipal, HttpTrustError, OrganizationHttpState,
};

pub const IDENTITY_LIFECYCLE_HTTP_ROUTES: &[&str] = &[
    "GET /v1/organizations/{organization_id}/members/{member_id}/identity-links",
    "POST /v1/organizations/{organization_id}/members/{member_id}/identity-links",
    "GET /v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}",
    "POST /v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}/revoke",
    "POST /v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}/migrate",
    "POST /v1/organizations/{organization_id}/members/{member_id}/identity-links/recover",
];

pub(crate) fn organization_identity_lifecycle_router() -> Router<OrganizationHttpState> {
    Router::new()
        .route(
            "/v1/organizations/{organization_id}/members/{member_id}/identity-links",
            get(list_links).post(register_link),
        )
        .route(
            "/v1/organizations/{organization_id}/members/{member_id}/identity-links/recover",
            post(recover_links),
        )
        .route(
            "/v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}",
            get(get_link),
        )
        .route(
            "/v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}/revoke",
            post(revoke_link),
        )
        .route(
            "/v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}/migrate",
            post(migrate_link),
        )
        .layer(DefaultBodyLimit::max(8192))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest {
    issuer: String,
    subject: String,
    ownership_evidence_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplaceRequest {
    issuer: String,
    subject: String,
    ownership_evidence_id: Uuid,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    reason: String,
}

async fn list_links(
    State(state): State<OrganizationHttpState>,
    headers: HeaderMap,
    Path((organization_id, member_id)): Path<(Uuid, Uuid)>,
    Query(input): Query<ListQuery>,
) -> Result<Response, LifecycleHttpError> {
    let actor = actor(&state, &headers)?;
    let result = state
        .application
        .list_identity_links(
            organization_id,
            member_id,
            &actor,
            input.limit.unwrap_or(50),
            input.cursor.as_deref(),
        )
        .await?;
    Ok(response(StatusCode::OK, result))
}

async fn get_link(
    State(state): State<OrganizationHttpState>,
    headers: HeaderMap,
    Path((organization_id, member_id, digest)): Path<(Uuid, Uuid, String)>,
) -> Result<Response, LifecycleHttpError> {
    let actor = actor(&state, &headers)?;
    let result = state
        .application
        .get_identity_link(organization_id, member_id, &digest, &actor)
        .await?;
    Ok(response(StatusCode::OK, result))
}

async fn register_link(
    State(state): State<OrganizationHttpState>,
    headers: HeaderMap,
    Path((organization_id, member_id)): Path<(Uuid, Uuid)>,
    Json(input): Json<RegisterRequest>,
) -> Result<Response, LifecycleHttpError> {
    let actor = actor(&state, &headers)?;
    let result = state
        .application
        .enroll_identity_link(
            organization_id,
            member_id,
            &actor,
            EnrollIdentityLink {
                issuer: input.issuer,
                subject: input.subject,
                ownership_evidence_id: input.ownership_evidence_id,
                purpose: IdentityOwnershipPurpose::Register,
                expected_identity_digest: None,
                reason: None,
            },
        )
        .await?;
    Ok(response(StatusCode::CREATED, result))
}

async fn migrate_link(
    State(state): State<OrganizationHttpState>,
    headers: HeaderMap,
    Path((organization_id, member_id, digest)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<ReplaceRequest>,
) -> Result<Response, LifecycleHttpError> {
    let actor = actor(&state, &headers)?;
    let result = state
        .application
        .enroll_identity_link(
            organization_id,
            member_id,
            &actor,
            EnrollIdentityLink {
                issuer: input.issuer,
                subject: input.subject,
                ownership_evidence_id: input.ownership_evidence_id,
                purpose: IdentityOwnershipPurpose::Migrate,
                expected_identity_digest: Some(digest),
                reason: Some(input.reason),
            },
        )
        .await?;
    Ok(response(StatusCode::OK, result))
}

async fn recover_links(
    State(state): State<OrganizationHttpState>,
    headers: HeaderMap,
    Path((organization_id, member_id)): Path<(Uuid, Uuid)>,
    Json(input): Json<ReplaceRequest>,
) -> Result<Response, LifecycleHttpError> {
    let actor = actor(&state, &headers)?;
    let result = state
        .application
        .enroll_identity_link(
            organization_id,
            member_id,
            &actor,
            EnrollIdentityLink {
                issuer: input.issuer,
                subject: input.subject,
                ownership_evidence_id: input.ownership_evidence_id,
                purpose: IdentityOwnershipPurpose::Recover,
                expected_identity_digest: None,
                reason: Some(input.reason),
            },
        )
        .await?;
    Ok(response(StatusCode::OK, result))
}

async fn revoke_link(
    State(state): State<OrganizationHttpState>,
    headers: HeaderMap,
    Path((organization_id, member_id, digest)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<RevokeRequest>,
) -> Result<Response, LifecycleHttpError> {
    let actor = actor(&state, &headers)?;
    let result = state
        .application
        .revoke_identity_link(organization_id, member_id, &digest, &actor, &input.reason)
        .await?;
    Ok(response(StatusCode::OK, result))
}

fn actor(
    state: &OrganizationHttpState,
    headers: &HeaderMap,
) -> Result<ForwardedPrincipal, LifecycleHttpError> {
    let principal = authenticate_forwarded_http_request(headers, &state.service_authenticator)
        .map_err(|error| {
            LifecycleHttpError(match error {
                HttpTrustError::InvalidApiKeyContext => IdentityLifecycleError::Denied,
                _ => IdentityLifecycleError::SessionRequired,
            })
        })?;
    if !matches!(principal, ForwardedPrincipal::User { .. }) {
        return Err(LifecycleHttpError(IdentityLifecycleError::SessionRequired));
    }
    Ok(principal)
}

fn response(status: StatusCode, value: impl Serialize) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(value)).into_response()
}

struct LifecycleHttpError(IdentityLifecycleError);

impl From<IdentityLifecycleError> for LifecycleHttpError {
    fn from(value: IdentityLifecycleError) -> Self {
        Self(value)
    }
}

impl IntoResponse for LifecycleHttpError {
    fn into_response(self) -> Response {
        let (status, detail) = match self.0 {
            IdentityLifecycleError::Invalid => (
                StatusCode::BAD_REQUEST,
                "ORGANIZATION.IDENTITY_LINK_INVALID",
            ),
            IdentityLifecycleError::SessionRequired => (
                StatusCode::UNAUTHORIZED,
                "ORGANIZATION.IDENTITY_LINK_SESSION_REQUIRED",
            ),
            IdentityLifecycleError::Denied => (
                StatusCode::FORBIDDEN,
                "ORGANIZATION.IDENTITY_LINK_NOT_AUTHORIZED",
            ),
            IdentityLifecycleError::NotFound => (
                StatusCode::NOT_FOUND,
                "ORGANIZATION.IDENTITY_LINK_NOT_FOUND",
            ),
            IdentityLifecycleError::Conflict => {
                (StatusCode::CONFLICT, "ORGANIZATION.IDENTITY_LINK_CONFLICT")
            }
            IdentityLifecycleError::EvidenceUnavailable => (
                StatusCode::CONFLICT,
                "ORGANIZATION.IDENTITY_OWNERSHIP_EVIDENCE_UNAVAILABLE",
            ),
            IdentityLifecycleError::Storage(_)
            | IdentityLifecycleError::BackendUnavailable
            | IdentityLifecycleError::Audit(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ORGANIZATION.IDENTITY_LINK_BACKEND_UNAVAILABLE",
            ),
        };
        response(status, json!({"detail": detail}))
    }
}
