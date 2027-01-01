#[path = "http_fixture.rs"]
mod http_fixture;

#[tokio::test]
async fn only_the_reviewed_owner_can_bootstrap_once_when_postgres_is_configured() {
    use axum::{http::StatusCode, routing::get, Json, Router};
    use http_fixture::{request_json, TOKEN};
    use marty_organization::{
        midpoint::MidpointClient,
        midpoint_mapping::{MidpointBindings, MidpointBootstrap, MidpointRoleMapping},
        OrganizationEnvironment,
    };
    use marty_organization::{
        organization_core_router, postgres::PostgresOrganizationStore, OrganizationApplication,
        OrganizationCache, OrganizationHttpState,
    };
    use mmf_data::MemoryCache;
    use mmf_security::ServiceTokenAuthenticator;
    use serde_json::{json, Value};
    use sqlx::postgres::{PgPoolOptions, PgTransactionManager};
    use sqlx_core::transaction::TransactionManager;
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use uuid::Uuid;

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
    let other = Uuid::new_v4();
    let pilot = |bootstrap: Option<MidpointBootstrap>| {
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
                if bootstrap.is_some_and(|b| b.organization_id == other) {
                    vec![organization_id, other]
                } else {
                    vec![organization_id]
                },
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
    // A retired admission field fails request validation before any
    // native lookup. A valid but unapproved tenant still fails authorization.
    for (changed, expected) in [
        (
            json!({"name":"another","display_name":"another"}),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({"name":name,"display_name":"another"}),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({"name":name,"display_name":name,"visibility":"PUBLIC"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request_json(&router, "POST", path, Some(&owner), Some(changed))
                .await
                .0,
            expected
        );
    }
    scope.write().await["role"]["parentOrgRef"]["oid"] = json!(Uuid::new_v4());
    assert_eq!(attempt().await.0, StatusCode::FORBIDDEN);
    *scope.write().await = role;
    person.write().await["user"]["activation"]["effectiveStatus"] = json!("disabled");
    assert_eq!(attempt().await.0, StatusCode::FORBIDDEN);
    for index in [0, 1] {
        *person.write().await = approved.clone();
        person.write().await["user"]["assignment"][index]["activation"] =
            json!({"validTo":"9999-01-01T00:00:00Z"});
        assert_eq!(attempt().await.0, StatusCode::FORBIDDEN);
    }
    *person.write().await = approved.clone();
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
    let (first, replay) = tokio::join!(attempt(), attempt());
    for (status, result) in [first, replay] {
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["id"], organization_id.to_string());
        assert_eq!(result["owner_id"], owner);
        assert_eq!(result["midpoint_managed"], true);
        assert_eq!(result["membership"]["is_owner"], true);
    }
    let custom: Vec<_> = directory
        .list_roles(organization_id)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| !r.is_system)
        .collect();
    assert_eq!(custom.len(), 7);
    let mut member = marty_organization::Member::create(
        organization_id,
        "applicant",
        None,
        marty_organization::MemberStatus::Active,
        time::OffsetDateTime::now_utc(),
    );
    for (name, resource) in [
        ("compliance_profile_reader", "compliance-profile"),
        ("trust_profile_reader", "trust-profile"),
        ("credential_template_reader", "credential-template"),
        ("credential_template_editor", "credential-template"),
        ("presentation_policy_reviewer", "presentation-policy"),
        ("deployment_profile_reviewer", "deployment-profile"),
        ("agent_inventory_reviewer", "agent-identity"),
    ] {
        let role = custom.iter().find(|role| role.name == name).unwrap();
        assert!(!role.is_default_for_new_members);
        let editor = name == "credential_template_editor";
        assert_eq!(role.permissions.len(), if editor { 2 } else { 1 });
        assert!(role.has_permission(resource, "view"));
        assert_eq!(role.has_permission(resource, "edit"), editor);
        assert!(store
            .member_ids_with_role(role.id)
            .await
            .unwrap()
            .is_empty());
        member.roles = vec![role.clone()];
        assert_eq!(
            member.has_org_console_access(),
            name != "credential_template_reader"
        );
    }
    // Reserving a second tenant for the same native org must roll back
    // the insert, including its would-be owner, after the binding fails.
    let conflict = pilot(Some(MidpointBootstrap {
        organization_id: other,
        ..b
    }));
    let mut tx = store.begin_transaction().await.unwrap();
    conflict
        .pin_midpoint_directory(&mut tx, &MidpointBindings::default())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let rejected = request_json(
        &route(conflict),
        "POST",
        path,
        Some(&owner),
        Some(body.clone()),
    )
    .await;
    assert_eq!(rejected.0, StatusCode::BAD_REQUEST);
    assert!(store.organization_by_id(other).await.unwrap().is_none());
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
    let mut reviewed = MidpointBindings {
        roles: vec![MidpointRoleMapping {
            instance_id: instance,
            organization_id,
            role_id: custom[0].id,
            remote_role,
        }],
        ..MidpointBindings::default()
    };
    assert!(directory
        .pin_midpoint_directory(&mut tx, &reviewed)
        .await
        .is_err());
    reviewed.roles[0].remote_role = Uuid::new_v4();
    reviewed.roles.push(MidpointRoleMapping {
        role_id: custom[1].id,
        remote_role: Uuid::new_v4(),
        ..reviewed.roles[0]
    });
    pilot(None)
        .pin_midpoint_directory(&mut tx, &reviewed)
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
