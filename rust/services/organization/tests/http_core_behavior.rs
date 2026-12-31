use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use marty_organization::postgres::PostgresOrganizationStore;
use marty_organization::{
    organization_core_router, OrganizationApplication, OrganizationCache, OrganizationHttpState,
    AUDIT_HTTP_ROUTES, CORE_ORGANIZATION_HTTP_ROUTES, MEMBERSHIP_API_HTTP_ROUTES,
    POLICY_HTTP_ROUTES, RBAC_HTTP_ROUTES, SCIM_READ_HTTP_ROUTES,
};
use mmf_data::MemoryCache;
use mmf_security::{CedarConfig, CedarPolicyValidator, ServiceTokenAuthenticator};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn retired_admission_routes_reject_even_trusted_requests() {
    let org = Uuid::new_v4();
    for (method, path) in [
        ("GET", "/api/onboarding/status".into()),
        (
            "GET",
            "/v1/organizations/join/code/validate?code=obsolete".into(),
        ),
        ("POST", "/v1/organizations/join/code".into()),
        ("POST", format!("/v1/organizations/{org}/join")),
        ("PATCH", format!("/v1/organizations/{org}")),
        (
            "POST",
            format!("/v1/organizations/{org}/members/{}/approve", Uuid::new_v4()),
        ),
    ] {
        let response = router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path.as_str())
                    .header("x-service-token", TOKEN)
                    .header("x-user-id", "owner")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"code":"obsolete"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let expected = if method == "PATCH" {
            StatusCode::METHOD_NOT_ALLOWED
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(response.status(), expected, "{path}");
    }
}

#[tokio::test]
async fn member_status_query_is_typed_and_does_not_change_the_view_permission() {
    let organization_id = Uuid::from_u128(1);
    for (query, expected) in [
        ("status=unknown", StatusCode::BAD_REQUEST),
        ("status=pending&limit=1&offset=2", StatusCode::FORBIDDEN),
    ] {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/organizations/{organization_id}/members?{query}"
                    ))
                    .header("x-service-token", TOKEN)
                    .header("x-user-id", "api_key:reviewer-key")
                    .header("x-api-key-id", "reviewer-key")
                    .header("x-organization-id", organization_id.to_string())
                    .header("x-required-permission", "team:manage")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}

fn router() -> axum::Router {
    router_with_auth(true)
}

fn router_with_auth(configured: bool) -> axum::Router {
    organization_core_router(http_state(configured))
}

fn http_state(configured: bool) -> OrganizationHttpState {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused")
        .expect("lazy PostgreSQL URL");
    let cache = OrganizationCache::new(
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
    );
    let application = OrganizationApplication::new(PostgresOrganizationStore::new(pool), cache)
        .expect("application composition");
    OrganizationHttpState {
        application: Arc::new(application),
        service_authenticator: Arc::new(
            ServiceTokenAuthenticator::new(configured.then(|| TOKEN.into()), configured).unwrap(),
        ),
        organization_creation_enabled: true,
    }
}

#[tokio::test]
async fn internal_policy_source_requires_configured_service_authority_before_storage() {
    for (configured, token) in [(false, Some(TOKEN)), (true, None), (true, Some("invalid"))] {
        let mut request = Request::builder()
            .uri(format!(
                "/internal/v1/organizations/{}/policy-sets/{}",
                Uuid::from_u128(1),
                Uuid::from_u128(2)
            ))
            .header("x-user-id", "forwarded-user")
            .header("x-organization-id", Uuid::from_u128(1).to_string());
        if let Some(token) = token {
            request = request.header("x-service-token", token);
        }
        let response = router_with_auth(configured)
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[test]
fn implemented_routes_are_unique_members_of_the_frozen_http_surface() {
    let surface: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../contracts/organization-service-surface.json"
    )))
    .expect("surface contract");
    let frozen = surface["http_routes"]
        .as_array()
        .expect("HTTP routes")
        .iter()
        .map(|route| route.as_str().expect("route string"))
        .collect::<std::collections::BTreeSet<_>>();
    let implemented = CORE_ORGANIZATION_HTTP_ROUTES
        .iter()
        .chain(MEMBERSHIP_API_HTTP_ROUTES)
        .chain(RBAC_HTTP_ROUTES)
        .chain(SCIM_READ_HTTP_ROUTES)
        .chain(POLICY_HTTP_ROUTES)
        .chain(AUDIT_HTTP_ROUTES)
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        implemented.len(),
        CORE_ORGANIZATION_HTTP_ROUTES.len()
            + MEMBERSHIP_API_HTTP_ROUTES.len()
            + RBAC_HTTP_ROUTES.len()
            + SCIM_READ_HTTP_ROUTES.len()
            + POLICY_HTTP_ROUTES.len()
            + AUDIT_HTTP_ROUTES.len()
    );
    assert_eq!(implemented, frozen);
}

#[tokio::test]
async fn untrusted_requests_and_malformed_bodies_fail_before_database_access() {
    let missing = router()
        .oneshot(
            Request::builder()
                .uri("/v1/organizations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    // The private provisioning window is independent of a valid user session.
    let mut disabled = http_state(true);
    disabled.organization_creation_enabled = false;
    let (status, error) = request_json(
        &organization_core_router(disabled),
        "POST",
        "/v1/organizations",
        Some("user-1"),
        Some(serde_json::json!({"name":"technical","display_name":"Technical"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error["detail"], "ORGANIZATION.CREATION_DISABLED");

    let invalid = router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/organizations")
                .header("content-type", "application/json")
                .header("x-service-token", TOKEN)
                .header("x-user-id", "user-1")
                .body(Body::from(
                    r#"{"name":"test-org","display_name":"Test","visibility":"PRIVATE","join_mechanism":"open"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let private = router()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/me/preferences")
                .header("content-type", "application/json")
                .header("x-service-token", TOKEN)
                .header("x-user-id", "user-1")
                .body(Body::from(r#"{"private":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(private.status(), StatusCode::BAD_REQUEST);

    let api_key_without_trust = router()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/organizations/{}/api-keys", Uuid::nil()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_key_without_trust.status(), StatusCode::UNAUTHORIZED);

    let rbac_without_trust = router()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/organizations/{}/roles", Uuid::nil()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rbac_without_trust.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn defaults_reject_untrusted_forwarding_and_wrong_tenant_or_grant_before_storage() {
    let organization_id = Uuid::from_u128(1);
    let path = format!("/v1/organizations/{organization_id}/defaults");
    for method in ["GET", "PATCH"] {
        let response = router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(&path)
                    .header("content-type", "application/json")
                    .header("x-user-id", "api-key:key-1")
                    .header("x-api-key-id", "key-1")
                    .header("x-organization-id", organization_id.to_string())
                    .header("x-required-permission", "organization:edit")
                    .body(Body::from(r#"{"default_policy_id":null}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    for (principal_org, permission) in [
        (Uuid::from_u128(2), "organization:edit"),
        (organization_id, "organization:view"),
    ] {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(&path)
                    .header("content-type", "application/json")
                    .header("x-service-token", TOKEN)
                    .header("x-user-id", "api-key:key-1")
                    .header("x-api-key-id", "key-1")
                    .header("x-organization-id", principal_org.to_string())
                    .header("x-required-permission", permission)
                    .body(Body::from(r#"{"default_policy_id":null}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn scim_discovery_is_service_authenticated_and_storage_independent() {
    let missing = router()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/organizations/{}/scim/v2/ServiceProviderConfig",
                    Uuid::nil()
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let response = router()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/organizations/{}/scim/v2/ServiceProviderConfig",
                    Uuid::nil()
                ))
                .header("x-service-token", TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("bounded SCIM discovery response"),
    )
    .expect("SCIM discovery JSON");
    assert_eq!(body["patch"]["supported"], false);
    assert_eq!(body["filter"]["maxResults"], 200);
    assert_eq!(body["bulk"]["supported"], false);
}

#[tokio::test]
async fn scim_is_read_only_even_before_directory_enrollment() {
    let org = Uuid::new_v4();
    let router = router();
    let path = format!("/v1/organizations/{org}/scim/v2");
    let schemas = format!("{path}/Schemas");
    let (_, body) = request_json(&router, "GET", &schemas, None, None).await;
    let resources = body["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 4);
    for schema in resources {
        let attributes = schema["attributes"].as_array().unwrap();
        assert!(!attributes.is_empty());
        assert!(attributes.iter().all(|a| a["mutability"] == "readOnly"));
    }
    for resource in ["Users", "Groups"] {
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let uri = if method == "POST" {
                format!("{path}/{resource}")
            } else {
                format!("{path}/{resource}/{}", Uuid::new_v4())
            };
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header("x-service-token", TOKEN)
                .header("x-user-id", "api_key:scim")
                .header("x-api-key-id", "scim")
                .header("x-organization-id", org.to_string())
                .header("x-required-permission", "team:manage")
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        }
    }
}

#[tokio::test]
async fn core_http_round_trip_is_behaviorally_complete_when_postgres_is_configured() {
    let Some(database_url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("Organization PostgreSQL test database");
    let cache = OrganizationCache::new(
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
    );
    let policy_validator = Arc::new(
        CedarPolicyValidator::from_human_schema(
            marty_organization::policy_sets::ORGANIZATION_CEDAR_SCHEMA,
            CedarConfig::default(),
        )
        .expect("native Cedar validator"),
    );
    let application = Arc::new(
        OrganizationApplication::new(PostgresOrganizationStore::new(pool), cache)
            .expect("application composition")
            .with_policy_validator(policy_validator),
    );
    application.initialize().await.expect("native migrations");
    let router = organization_core_router(OrganizationHttpState {
        application: application.clone(),
        service_authenticator: Arc::new(
            ServiceTokenAuthenticator::new(Some(TOKEN.into()), true).unwrap(),
        ),
        organization_creation_enabled: true,
    });
    let suffix = Uuid::new_v4().simple().to_string();
    let user_id = format!("http-owner-{}", &suffix[..8]);
    let create = request_json(
        &router,
        "POST",
        "/v1/organizations",
        Some(&user_id),
        Some(serde_json::json!({
            "name": format!("http-org-{}", &suffix[..8]),
            "display_name": "HTTP Organization",
            "org_type": "startup",
            "visibility": "PRIVATE",
            "join_mechanism": "invite"
        })),
    )
    .await;
    assert_eq!(create.0, StatusCode::OK);
    let organization_id = create.1["id"].as_str().unwrap().to_owned();
    assert_eq!(create.1["membership"]["is_owner"], true);
    assert_eq!(create.1["owner_id"], user_id);

    let mine = request_json(
        &router,
        "GET",
        "/v1/organizations/mine",
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(mine.0, StatusCode::OK);
    assert!(mine
        .1
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value["id"] == organization_id));

    let joined_user = format!("http-member-{}", &suffix[..8]);
    let tenant = Uuid::parse_str(&organization_id).unwrap();
    let member = marty_organization::Member::create(
        tenant,
        joined_user.clone(),
        Some("member@example.com".into()),
        marty_organization::MemberStatus::Active,
        time::OffsetDateTime::now_utc(),
    );
    let store = application.store();
    let applicant = store
        .role_by_name(tenant, "applicant")
        .await
        .unwrap()
        .unwrap();
    store.save_member(&member).await.unwrap();
    store
        .add_member_role(member.id, applicant.id)
        .await
        .unwrap();

    // The privileged native call represents a gateway write whose resource
    // references were already validated by the gateway composition boundary.
    let defaults_path = format!("/v1/organizations/{organization_id}/defaults");
    let empty_defaults = serde_json::json!({
        "default_trust_profile_id": null,
        "default_policy_id": null,
        "default_template_id": null
    });
    let initial_defaults =
        request_json(&router, "GET", &defaults_path, Some(&joined_user), None).await;
    assert_eq!(initial_defaults, (StatusCode::OK, empty_defaults));
    let denied_defaults = request_json(
        &router,
        "PATCH",
        &defaults_path,
        Some(&joined_user),
        Some(serde_json::json!({"default_policy_id":null})),
    )
    .await;
    assert_eq!(denied_defaults.0, StatusCode::FORBIDDEN);
    let outsider_defaults =
        request_json(&router, "GET", &defaults_path, Some("nonmember"), None).await;
    assert_eq!(outsider_defaults.0, StatusCode::FORBIDDEN);

    let trust_id = Uuid::new_v4().to_string();
    let template_id = Uuid::new_v4().to_string();
    let saved_defaults = request_json(
        &router,
        "PATCH",
        &defaults_path,
        Some(&user_id),
        Some(serde_json::json!({
            "default_trust_profile_id":trust_id,
            "default_policy_id":Uuid::new_v4().to_string(),
            "default_template_id":template_id
        })),
    )
    .await;
    assert_eq!(saved_defaults.0, StatusCode::OK);
    let cleared_defaults = request_json(
        &router,
        "PATCH",
        &defaults_path,
        Some(&user_id),
        Some(serde_json::json!({"default_policy_id":null})),
    )
    .await;
    assert_eq!(cleared_defaults.0, StatusCode::OK);
    assert_eq!(
        cleared_defaults.1,
        serde_json::json!({
            "default_trust_profile_id":trust_id,
            "default_policy_id":null,
            "default_template_id":template_id
        })
    );
    let loaded_defaults =
        request_json(&router, "GET", &defaults_path, Some(&joined_user), None).await;
    assert_eq!(loaded_defaults, cleared_defaults);
    assert_eq!(
        application
            .get_organization(organization_id.parse().unwrap())
            .await
            .unwrap()
            .unwrap()
            .settings["default_template_id"],
        template_id
    );
    let private_defaults = request_json(
        &router,
        "PATCH",
        &defaults_path,
        Some(&user_id),
        Some(serde_json::json!({"default_policy_id":null,"settings":{"environment":"production"}})),
    )
    .await;
    assert_eq!(private_defaults.0, StatusCode::BAD_REQUEST);

    let scim_users = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/{organization_id}/scim/v2/Users?startIndex=1&count=200"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(scim_users.0, StatusCode::OK);
    assert_eq!(scim_users.1["totalResults"], 2);
    assert_eq!(scim_users.1["itemsPerPage"], 2);

    let scim_groups = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/{organization_id}/scim/v2/Groups?sortBy=displayName"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(scim_groups.0, StatusCode::OK);
    assert!(scim_groups.1["totalResults"].as_u64().unwrap() >= 3);

    let permissions = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/{organization_id}/permissions"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(permissions.0, StatusCode::OK);
    assert!(permissions
        .1
        .as_array()
        .unwrap()
        .iter()
        .any(|group| group["resource"] == "role"));

    let roles = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/{organization_id}/roles"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(roles.0, StatusCode::OK);
    let role_id = roles
        .1
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["name"] == "reviewer")
        .expect("seeded reviewer role")["id"]
        .as_str()
        .unwrap();

    let scim = format!("/v1/organizations/{organization_id}/scim/v2");
    for (collection, id) in [
        ("Users", member.id.to_string()),
        ("Groups", role_id.to_owned()),
    ] {
        let path = format!("{scim}/{collection}");
        let single = format!("{path}/{id}");
        let (status, record) = request_json(&router, "GET", &single, Some(&user_id), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(record["id"], id);
        for url in [&path, &single] {
            let (status, _) = request_json(&router, "GET", url, Some(&joined_user), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
    }

    let my_permissions = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/{organization_id}/members/me/permissions"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(my_permissions.0, StatusCode::OK);
    assert_eq!(my_permissions.1["is_owner"], true);
    assert!(my_permissions.1["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|permission| permission == "role:assign"));

    let templates = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/{organization_id}/policy-sets/templates"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(templates.0, StatusCode::OK);
    assert_eq!(templates.1.as_array().unwrap().len(), 3);
    for template in templates.1.as_array().unwrap() {
        let validation = request_json(
            &router,
            "POST",
            &format!("/v1/organizations/{organization_id}/policy-sets/validate"),
            Some(&user_id),
            Some(serde_json::json!({"cedar_policies": template["cedar_policies"]})),
        )
        .await;
        assert_eq!(validation.0, StatusCode::OK);
        assert_eq!(
            validation.1["valid"], true,
            "{template}: {:?}",
            validation.1
        );
        let draft = request_json(
            &router,
            "POST",
            &format!("/v1/organizations/{organization_id}/policy-sets"),
            Some(&user_id),
            Some(serde_json::json!({
                "name": template["name"], "policy_type": template["policy_type"],
                "cedar_policies": template["cedar_policies"], "description": "HTTP template fixture"
            })),
        )
        .await;
        assert_eq!(draft.0, StatusCode::CREATED, "{:?}", draft.1);
        let path = format!(
            "/v1/organizations/{organization_id}/policy-sets/{}",
            draft.1["id"].as_str().unwrap()
        );
        let patched = request_json(
            &router,
            "PATCH",
            &path,
            Some(&user_id),
            Some(serde_json::json!({"description": null})),
        )
        .await;
        assert_eq!(patched.0, StatusCode::OK);
        assert_eq!(patched.1["description"], Value::Null);
        for field in [
            "id",
            "organization_id",
            "name",
            "policy_type",
            "cedar_schema_version",
            "cedar_policies",
            "status",
        ] {
            assert_eq!(patched.1[field], draft.1[field], "{field}");
        }
        assert_eq!(
            request_json(&router, "DELETE", &path, Some(&user_id), None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }

    let policy = request_json(
        &router,
        "POST",
        &format!("/v1/organizations/{organization_id}/policy-sets"),
        Some(&user_id),
        Some(serde_json::json!({
            "name": "HTTP approval policy",
            "policy_type": "APPROVAL_RULES",
            "cedar_policies": [{
                "policy_id": "approve_http",
                "effect": "permit",
                "cedar_text": "permit(principal, action == MIP::Action::\"applications:approve\", resource);",
                "enabled": true
            }]
        })),
    )
    .await;
    assert_eq!(policy.0, StatusCode::CREATED);
    let policy_id = policy.1["id"].as_str().unwrap().to_owned();

    let archived_policy = request_json(
        &router,
        "POST",
        &format!("/v1/organizations/{organization_id}/policy-sets/{policy_id}/archive"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(archived_policy.0, StatusCode::OK);
    assert_eq!(archived_policy.1["status"], "ARCHIVED");

    let active_policy = request_json(
        &router,
        "POST",
        &format!("/v1/organizations/{organization_id}/policy-sets/{policy_id}/activate"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(active_policy.0, StatusCode::OK);
    assert_eq!(active_policy.1["status"], "ACTIVE");

    let audit = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/audit/events?organization_id={organization_id}&limit=1000"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(audit.0, StatusCode::OK);
    assert!(audit.1["total"].as_u64().unwrap() > 0);

    let audit_export = request_json(
        &router,
        "GET",
        &format!(
            "/v1/organizations/audit/events/export?organization_id={organization_id}&format=json"
        ),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(audit_export.0, StatusCode::OK);
    assert_eq!(audit_export.1["format"], "json");

    let deleted_policy = request_json(
        &router,
        "DELETE",
        &format!("/v1/organizations/{organization_id}/policy-sets/{policy_id}"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(deleted_policy.0, StatusCode::NO_CONTENT);

    let created_key = request_json(
        &router,
        "POST",
        &format!("/v1/organizations/{organization_id}/api-keys"),
        Some(&user_id),
        Some(serde_json::json!({
            "name": "HTTP acceptance",
            "scopes": ["flows:execute"],
            "expires_at": null,
            "is_test": true
        })),
    )
    .await;
    assert_eq!(created_key.0, StatusCode::OK);
    assert!(created_key.1["key"]
        .as_str()
        .unwrap()
        .starts_with("mk_test_"));
    let key_id = created_key.1["id"].as_str().unwrap().to_owned();

    let listed_keys = request_json(
        &router,
        "GET",
        &format!("/v1/organizations/{organization_id}/api-keys"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(listed_keys.0, StatusCode::OK);
    assert!(listed_keys
        .1
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value["id"] == key_id && value.get("key").is_none()));

    let revoked = request_json(
        &router,
        "DELETE",
        &format!("/v1/organizations/{organization_id}/api-keys/{key_id}"),
        Some(&user_id),
        None,
    )
    .await;
    assert_eq!(revoked.0, StatusCode::OK);
    assert_eq!(revoked.1["success"], true);

    let preferences = request_json(
        &router,
        "PUT",
        "/v1/me/preferences",
        Some(&user_id),
        Some(serde_json::json!({
            "last_view_mode": "org_admin",
            "last_active_org_id": organization_id
        })),
    )
    .await;
    assert_eq!(preferences.0, StatusCode::OK);
    assert_eq!(preferences.1["last_view_mode"], "org_admin");

    let settings = request_json(
        &router,
        "PATCH",
        &format!("/internal/v1/organizations/{organization_id}/settings"),
        None,
        Some(serde_json::json!({
            "settings_patch": {"pilot_retention_enabled": true, "pilot_retention_days": 30}
        })),
    )
    .await;
    assert_eq!(settings.0, StatusCode::OK);
    let lifecycle = request_json(
        &router,
        "GET",
        &format!("/internal/v1/organizations/{organization_id}/lifecycle"),
        None,
        None,
    )
    .await;
    assert_eq!(lifecycle.0, StatusCode::OK);
    assert_eq!(
        lifecycle.1["data_retention_mode"],
        "hosted_pilot_rolling_purge"
    );

    application
        .store()
        .delete_organization(organization_id.parse().unwrap())
        .await
        .expect("cleanup Organization HTTP fixture");
}

#[tokio::test]
async fn only_the_reviewed_owner_can_bootstrap_once_when_postgres_is_configured() {
    use axum::{routing::get, Json, Router};
    use marty_organization::{
        midpoint::MidpointClient,
        midpoint_mapping::{MidpointBindings, MidpointBootstrap},
        OrganizationEnvironment,
    };
    use serde_json::json;
    use sqlx::postgres::PgTransactionManager;
    use sqlx_core::transaction::TransactionManager;
    use tokio::sync::RwLock;

    let Ok(url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL") else {
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let store = PostgresOrganizationStore::new(pool.clone());
    let cache = || Arc::new(MemoryCache::default());
    let app = OrganizationApplication::new(
        store.clone(),
        OrganizationCache::new(cache(), cache(), cache()),
    )
    .unwrap();
    app.initialize().await.unwrap();
    let [instance, organization_id, principal_id, remote_org, remote_person, remote_role] =
        std::array::from_fn(|_| Uuid::new_v4());
    let b = MidpointBootstrap {
        organization_id,
        principal_id,
        remote_org,
        remote_person,
        remote_role,
    };
    let name = format!("academy-{organization_id}");
    let owner = principal_id.to_string();
    let parent = json!({"oid":remote_org,"type":"c:OrgType"});
    let grant = json!({"oid":remote_role,"type":"c:RoleType"});
    let enabled = json!({"effectiveStatus":"enabled"});
    let tenant =
        json!({"org":{"oid":remote_org,"version":"1","name":{"orig":name},"activation":enabled}});
    let approved = json!({"user":{"oid":remote_person,"version":"1","activation":enabled,
        "parentOrgRef":parent,"roleMembershipRef":[parent,grant],
        "assignment":[{"@id":1,"targetRef":parent},{"@id":2,"targetRef":grant}]}});
    let role = json!({"role":{"oid":remote_role,"version":"1","activation":enabled,"parentOrgRef":parent}});
    let person = Arc::new(RwLock::new(approved.clone()));
    let scope = Arc::new(RwLock::new(role.clone()));
    let observe = |value: Arc<RwLock<Value>>| {
        get(move || {
            let value = value.clone();
            async move {
                let object = value.read().await.clone();
                Json(object)
            }
        })
    };
    let observer = Router::new()
        .route(
            &format!("/midpoint/ws/rest/orgs/{remote_org}"),
            get(move || async move { Json(tenant) }),
        )
        .route(
            &format!("/midpoint/ws/rest/users/{remote_person}"),
            observe(person.clone()),
        )
        .route(
            &format!("/midpoint/ws/rest/roles/{remote_role}"),
            observe(scope.clone()),
        );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(socket, observer).await.unwrap() });
    marty_service_runtime::install_tls_crypto_provider();
    let pilot = |bootstrap| {
        let client = MidpointClient::new(
            instance,
            url::Url::parse(&format!("http://{address}/midpoint/ws/rest/")).unwrap(),
            "observer".into(),
            "synthetic".into(),
        )
        .unwrap();
        app.clone()
            .with_midpoint_directory(
                OrganizationEnvironment::Test,
                vec![organization_id],
                client,
                bootstrap,
            )
            .unwrap()
    };
    let route = |application| {
        organization_core_router(OrganizationHttpState {
            application: Arc::new(application),
            service_authenticator: Arc::new(
                ServiceTokenAuthenticator::new(Some(TOKEN.into()), true).unwrap(),
            ),
            organization_creation_enabled: true,
        })
    };
    // Nested transactions exercise real statements without leaving an immutable test pin.
    PgTransactionManager::begin(&mut pool.acquire().await.unwrap(), None)
        .await
        .unwrap();
    let directory = pilot(Some(b));
    let mut tx = store.begin_transaction().await.unwrap();
    directory
        .pin_midpoint_directory(&mut tx, &MidpointBindings::default())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let router = route(directory.clone());
    let body = json!({"name":name,"display_name":name});
    let path = "/v1/organizations";
    let attempt = || request_json(&router, "POST", path, Some(&owner), Some(body.clone()));
    assert_eq!(
        request_json(
            &route(pilot(None)),
            "POST",
            path,
            Some(&owner),
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request_json(
            &router,
            "POST",
            path,
            Some(&Uuid::new_v4().to_string()),
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for changed in [
        json!({"name":"another","display_name":"another"}),
        json!({"name":name,"display_name":name,"visibility":"PUBLIC"}),
    ] {
        assert_eq!(
            request_json(&router, "POST", path, Some(&owner), Some(changed))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    scope.write().await["role"]["parentOrgRef"]["oid"] = json!(Uuid::new_v4());
    assert_eq!(attempt().await.0, StatusCode::FORBIDDEN);
    *scope.write().await = role;
    person.write().await["user"]["assignment"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert_eq!(attempt().await.0, StatusCode::FORBIDDEN);
    person.write().await["user"]["roleMembershipRef"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert_eq!(attempt().await.0, StatusCode::FORBIDDEN);
    assert!(store
        .organization_by_id(organization_id)
        .await
        .unwrap()
        .is_none());
    let pending = person.read().await.clone();
    *person.write().await = approved;
    for _ in 0..2 {
        let (status, result) = attempt().await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["id"], organization_id.to_string());
        assert_eq!(result["owner_id"], owner);
        assert_eq!(result["midpoint_managed"], true);
        assert_eq!(result["membership"]["is_owner"], true);
    }
    *person.write().await = pending;
    assert_eq!(attempt().await.0, StatusCode::FORBIDDEN);
    assert!(directory
        .get_membership(&owner, organization_id)
        .await
        .unwrap()
        .unwrap()
        .is_owner());
    let mut tx = store.begin_transaction().await.unwrap();
    assert!(app
        .pin_midpoint_directory(&mut tx, &MidpointBindings::default())
        .await
        .is_err());
    pilot(None)
        .pin_midpoint_directory(&mut tx, &MidpointBindings::default())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let counts: (i64,i64,i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM organization_service.members WHERE organization_id=$1),
                (SELECT count(*) FROM organization_service.audit_events WHERE organization_id=$1),
                (SELECT count(*) FROM mmf_messaging.outbox_messages WHERE source_service='organization' AND tenant_id=$2)"
    ).bind(organization_id).bind(organization_id.to_string()).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (1, 1, 1));
    PgTransactionManager::rollback(&mut pool.acquire().await.unwrap())
        .await
        .unwrap();
    server.abort();
}

async fn request_json(
    router: &axum::Router,
    method: &str,
    uri: &str,
    user_id: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-service-token", TOKEN);
    if let Some(user_id) = user_id {
        request = request.header("x-user-id", user_id);
    }
    let body = if let Some(value) = body {
        request = request.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&value).unwrap())
    } else {
        Body::empty()
    };
    let response = router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("bounded response");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("JSON response")
    };
    (status, value)
}
