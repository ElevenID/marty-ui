use marty_service_contracts::utc_timestamp;
use std::collections::BTreeMap;

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    routing::get,
    Json, Router,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    http_service::{
        application_error, authorize_action, authorized_membership, not_found, role_summaries,
        RoleSummaryResponse,
    },
    OrganizationHttpError, OrganizationHttpState, Permission, Role,
};

pub const RBAC_HTTP_ROUTES: &[&str] = &[
    "GET /v1/organizations/{organization_id}/permissions",
    "GET /v1/organizations/{organization_id}/roles",
    "GET /v1/organizations/{organization_id}/roles/{role_id}",
    "GET /v1/organizations/{organization_id}/members/me/permissions",
];

pub(crate) fn organization_rbac_router() -> Router<OrganizationHttpState> {
    Router::new()
        .route(
            "/v1/organizations/{organization_id}/permissions",
            get(list_permissions),
        )
        .route("/v1/organizations/{organization_id}/roles", get(list_roles))
        .route(
            "/v1/organizations/{organization_id}/roles/{role_id}",
            get(get_role),
        )
        .route(
            "/v1/organizations/{organization_id}/members/me/permissions",
            get(get_my_permissions),
        )
}

#[derive(Serialize)]
struct PermissionResponse {
    id: String,
    resource: String,
    action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

#[derive(Serialize)]
struct PermissionCatalogGroup {
    resource: String,
    permissions: Vec<PermissionResponse>,
}

#[derive(Serialize)]
struct RoleResponse {
    id: String,
    organization_id: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    is_system_role: bool,
    is_default_for_new_members: bool,
    permissions: Vec<PermissionResponse>,
    member_count: usize,
    created_at: String,
    updated_at: String,
}

#[derive(Serialize)]
struct MemberPermissionsResponse {
    permissions: Vec<String>,
    roles: Vec<RoleSummaryResponse>,
    has_org_console_access: bool,
    is_owner: bool,
}

async fn list_permissions(
    State(state): State<OrganizationHttpState>,
    Path(organization_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Vec<PermissionCatalogGroup>>, OrganizationHttpError> {
    authorize_action(&state, &headers, organization_id, "role:view").await?;
    let permissions = state
        .application
        .list_permissions()
        .await
        .map_err(application_error)?;
    let mut groups = BTreeMap::<String, Vec<PermissionResponse>>::new();
    for permission in permissions {
        groups
            .entry(permission.resource.clone())
            .or_default()
            .push(permission_response(&permission));
    }
    Ok(Json(
        groups
            .into_iter()
            .map(|(resource, permissions)| PermissionCatalogGroup {
                resource,
                permissions,
            })
            .collect(),
    ))
}

async fn list_roles(
    State(state): State<OrganizationHttpState>,
    Path(organization_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Vec<RoleResponse>>, OrganizationHttpError> {
    authorize_action(&state, &headers, organization_id, "role:view").await?;
    let roles = state
        .application
        .list_roles(organization_id)
        .await
        .map_err(application_error)?;
    let mut responses = Vec::with_capacity(roles.len());
    for role in roles {
        let member_count = state
            .application
            .count_members_with_role(organization_id, role.id)
            .await
            .map_err(application_error)?;
        responses.push(role_response(&role, member_count));
    }
    Ok(Json(responses))
}

async fn get_role(
    State(state): State<OrganizationHttpState>,
    Path((organization_id, role_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Json<RoleResponse>, OrganizationHttpError> {
    authorize_action(&state, &headers, organization_id, "role:view").await?;
    let role = state
        .application
        .get_role(organization_id, role_id)
        .await
        .map_err(application_error)?
        .ok_or_else(|| not_found("ORGANIZATION.ROLE_NOT_FOUND"))?;
    let member_count = state
        .application
        .count_members_with_role(organization_id, role_id)
        .await
        .map_err(application_error)?;
    Ok(Json(role_response(&role, member_count)))
}

async fn get_my_permissions(
    State(state): State<OrganizationHttpState>,
    Path(organization_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<MemberPermissionsResponse>, OrganizationHttpError> {
    let (context, member) = authorized_membership(&state, &headers, organization_id).await?;
    let member = member.ok_or_else(|| not_found("ORGANIZATION.MEMBERSHIP_NOT_FOUND"))?;
    Ok(Json(MemberPermissionsResponse {
        permissions: context.permissions.into_iter().collect(),
        roles: role_summaries(&member),
        has_org_console_access: member.has_org_console_access(),
        is_owner: context.is_owner,
    }))
}

fn permission_response(permission: &Permission) -> PermissionResponse {
    PermissionResponse {
        id: permission.id.to_string(),
        resource: permission.resource.clone(),
        action: permission.action.clone(),
        description: permission.description.clone(),
    }
}

fn role_response(role: &Role, member_count: usize) -> RoleResponse {
    RoleResponse {
        id: role.id.to_string(),
        organization_id: role.organization_id.to_string(),
        name: role.name.clone(),
        display_name: role.display_name.clone(),
        description: role.description.clone(),
        is_system_role: role.is_system,
        is_default_for_new_members: role.is_default_for_new_members,
        permissions: role.permissions.iter().map(permission_response).collect(),
        member_count,
        created_at: utc_timestamp::format_with_offset(role.created_at),
        updated_at: utc_timestamp::format_with_offset(role.updated_at),
    }
}
