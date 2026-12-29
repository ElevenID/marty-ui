use marty_organization::{
    midpoint::{EffectiveOrgLink, MidpointClient},
    midpoint_mapping::{MidpointMappingError, MidpointMembershipMapping},
    migration::migrate_organization_schema,
    postgres::PostgresOrganizationStore,
    startup::default_marty_organization,
    Member, MemberStatus,
};
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use uuid::Uuid;

async fn create_member(
    store: &PostgresOrganizationStore,
    organization: Uuid,
    principal: Uuid,
) -> Uuid {
    let now = OffsetDateTime::now_utc();
    let mut org = default_marty_organization(organization, now);
    org.name = format!("midpoint-shadow-{organization}");
    org.slug = org.name.clone();
    store.save_organization(&org).await.unwrap();
    let member = Member {
        id: Uuid::new_v4(),
        organization_id: organization,
        user_id: principal.to_string(),
        email: None,
        status: MemberStatus::Active,
        roles: Vec::new(),
        invited_by: None,
        invited_at: None,
        joined_at: Some(now),
        created_at: now,
        updated_at: now,
    };
    store.save_member(&member).await.unwrap();
    member.id
}

#[tokio::test]
async fn mappings_are_retained_exact_and_instance_scoped_when_configured() {
    let Ok(database_url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL") else {
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("disposable Organization database must connect");
    migrate_organization_schema(&pool).await.unwrap();
    migrate_organization_schema(&pool).await.unwrap();
    let store = PostgresOrganizationStore::new(pool.clone());
    let instance_id = Uuid::new_v4();
    let principal_id = Uuid::new_v4();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();
    let other = Uuid::new_v4();
    let first = MidpointMembershipMapping {
        instance_id,
        remote_org: Uuid::new_v4(),
        remote_person: Uuid::new_v4(),
        organization_id: a,
        member_id: create_member(&store, a, principal_id).await,
        principal_id,
    };
    let second = MidpointMembershipMapping {
        remote_org: Uuid::new_v4(),
        organization_id: b,
        member_id: create_member(&store, b, principal_id).await,
        ..first
    };
    let conflicting = MidpointMembershipMapping {
        remote_org: Uuid::new_v4(),
        organization_id: c,
        member_id: create_member(&store, c, other).await,
        principal_id: other,
        ..first
    };
    store
        .record_midpoint_membership_mapping(first)
        .await
        .unwrap();
    store
        .record_midpoint_membership_mapping(first)
        .await
        .unwrap();
    store
        .record_midpoint_membership_mapping(second)
        .await
        .unwrap();

    assert!(matches!(
        store.record_midpoint_membership_mapping(conflicting).await,
        Err(MidpointMappingError::Conflict)
    ));
    assert!(matches!(
        store
            .record_midpoint_membership_mapping(MidpointMembershipMapping {
                remote_person: Uuid::new_v4(),
                ..first
            })
            .await,
        Err(MidpointMappingError::Conflict)
    ));
    assert!(matches!(
        store
            .record_midpoint_membership_mapping(MidpointMembershipMapping {
                organization_id: b,
                ..first
            })
            .await,
        Err(MidpointMappingError::NotMapped)
    ));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_service.midpoint_object_mappings WHERE instance_id=$1",
    )
    .bind(instance_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    // Shared person + two orgs; failed transaction didn't reserve the third.
    assert_eq!(count, 3);

    let router = axum::Router::new()
        .route("/midpoint/ws/rest/orgs/{oid}", axum::routing::get(
            move |axum::extract::Path(oid): axum::extract::Path<Uuid>| async move {
                assert_eq!(oid, second.remote_org);
                axum::Json(serde_json::json!({"org":{"oid":oid}}))
            }
        ))
        .route("/midpoint/ws/rest/users/{oid}", axum::routing::get(
            move |axum::extract::Path(oid): axum::extract::Path<Uuid>| async move {
                assert_eq!(oid, second.remote_person);
                axum::Json(serde_json::json!({"user":{"oid":oid,"parentOrgRef":[{"oid":second.remote_org}]}}))
            }
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    marty_service_runtime::install_tls_crypto_provider();
    let base = url::Url::parse(&format!("http://{address}/midpoint/ws/rest/")).unwrap();
    let client =
        MidpointClient::new(instance_id, base.clone(), "reader".into(), "secret".into()).unwrap();
    let observation = store
        .observe_midpoint_membership(&client, b, second.member_id, principal_id)
        .await
        .unwrap();
    assert_eq!(observation.local_status, "active");
    assert_eq!(observation.remote_link, EffectiveOrgLink::Present);
    let different_instance =
        MidpointClient::new(Uuid::new_v4(), base, "reader".into(), "secret".into()).unwrap();
    assert!(matches!(
        store
            .observe_midpoint_membership(&different_instance, b, second.member_id, principal_id)
            .await,
        Err(MidpointMappingError::NotMapped)
    ));
    assert!(matches!(
        store
            .observe_midpoint_membership(&client, a, second.member_id, principal_id)
            .await,
        Err(MidpointMappingError::NotMapped)
    ));

    // Mappings cannot be reassigned even after local deletion; other membership
    // remains unchanged. Cleanup leaves retained opaque IDs in the disposable DB.
    assert!(sqlx::query(
        "DELETE FROM organization_service.midpoint_object_mappings WHERE instance_id=$1"
    )
    .bind(instance_id)
    .execute(&pool)
    .await
    .is_err());
    store.delete_organization(a).await.unwrap();
    assert!(matches!(
        store
            .record_midpoint_membership_mapping(MidpointMembershipMapping {
                remote_org: first.remote_org,
                remote_person: Uuid::new_v4(),
                ..conflicting
            })
            .await,
        Err(MidpointMappingError::Conflict)
    ));
    assert!(matches!(
        store
            .observe_midpoint_membership(&client, a, first.member_id, principal_id)
            .await,
        Err(MidpointMappingError::NotMapped)
    ));
    assert_eq!(
        store
            .member_by_id(second.member_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MemberStatus::Active
    );
    store.delete_organization(b).await.unwrap();
    store.delete_organization(c).await.unwrap();
    server.abort();
}

#[tokio::test]
async fn midpoint_roles_project_only_bound_permissions_without_changing_members_when_configured() {
    use axum::{extract::Path, routing::get, Json, Router};
    use marty_organization::{
        OrganizationApplication, OrganizationCache, OrganizationEnvironment, Permission, Role,
        SetMemberRolesCommand,
    };
    use mmf_data::MemoryCache;
    use serde_json::json;
    use std::{collections::BTreeSet, sync::Arc};
    use tokio::sync::RwLock;

    let Ok(url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL") else {
        return;
    };
    let pool = PgPoolOptions::new().connect(&url).await.unwrap();
    migrate_organization_schema(&pool).await.unwrap();
    let store = PostgresOrganizationStore::new(pool);
    let [instance, principal, person, a, b, org_a, org_b, remote_a, remote_b] =
        std::array::from_fn(|_| Uuid::new_v4());
    let now = OffsetDateTime::now_utc();
    let mut tenants = Vec::new();
    for (org, remote_org, remote_role) in [(a, org_a, remote_a), (b, org_b, remote_b)] {
        let member = create_member(&store, org, principal).await;
        store
            .record_midpoint_membership_mapping(MidpointMembershipMapping {
                instance_id: instance,
                organization_id: org,
                principal_id: principal,
                member_id: member,
                remote_person: person,
                remote_org,
            })
            .await
            .unwrap();
        let permission = Permission::new(format!("test-{org}"), "view");
        store.save_permission(&permission).await.unwrap();
        let mut role = Role {
            id: Uuid::new_v4(),
            organization_id: org,
            name: "same-name-in-both-tenants".into(),
            display_name: None,
            description: None,
            is_system: true,
            is_default_for_new_members: false,
            permissions: vec![permission.clone()],
            created_at: now,
            updated_at: now,
        };
        store.save_role(&role).await.unwrap();
        assert!(store
            .record_midpoint_role_mapping(instance, org, role.id, remote_role)
            .await
            .is_err());
        role.is_system = false;
        store.save_role(&role).await.unwrap();
        for _ in 0..2 {
            store
                .record_midpoint_role_mapping(instance, org, role.id, remote_role)
                .await
                .unwrap();
        }
        tenants.push((member, role.id, permission.key()));
    }
    let (member_a, role_a, key_a) = tenants.remove(0);
    let (member_b, role_b, key_b) = tenants.remove(0);
    for (org, role, remote) in [
        (a, role_b, remote_b),
        (a, role_a, person),
        (b, role_b, remote_a),
    ] {
        assert!(store
            .record_midpoint_role_mapping(instance, org, role, remote)
            .await
            .is_err());
    }
    store.add_member_role(member_b, role_b).await.unwrap();

    let parent = |oid: Uuid| json!({"oid":oid, "type":"c:OrgType"});
    let role = |oid: Uuid| json!({"oid":oid, "type":"c:RoleType"});
    let enabled = json!({"effectiveStatus":"enabled"});
    let user = Arc::new(RwLock::new(json!({"user":{
        "oid":person, "version":"1", "activation":enabled,
        "parentOrgRef":[parent(org_a),parent(org_b)],
        "roleMembershipRef":[parent(org_a),parent(org_b),role(remote_a),role(remote_b)],
        "assignment":[
            {"@id":1,"targetRef":parent(org_a)},{"@id":2,"targetRef":parent(org_b)},
            {"@id":3,"targetRef":role(remote_a)},{"@id":4,"targetRef":role(remote_b)}
        ]
    }})));
    let observed = user.clone();
    let router = Router::new()
        .route("/midpoint/ws/rest/orgs/{id}", get(move |Path(id): Path<Uuid>| async move {
            Json(json!({"org":{"oid":id,"version":"1","activation":{"effectiveStatus":"enabled"}}}))
        }))
        .route("/midpoint/ws/rest/roles/{id}", get(move |Path(id): Path<Uuid>| async move {
            assert!(id == remote_a || id == remote_b);
            let org = if id == remote_a { org_a } else { org_b };
            Json(json!({"role":{"oid":id,"version":"1","activation":{"effectiveStatus":"enabled"},
                "parentOrgRef":parent(org)}}))
        }))
        .route("/midpoint/ws/rest/users/{id}", get(move |Path(id): Path<Uuid>| {
            let observed = observed.clone();
            async move {
                assert_eq!(id, person);
                Json(observed.read().await.clone())
            }
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    marty_service_runtime::install_tls_crypto_provider();
    let observer = || {
        MidpointClient::new(
            instance,
            url::Url::parse(&format!("http://{address}/midpoint/ws/rest/")).unwrap(),
            "observer".into(),
            "synthetic".into(),
        )
        .unwrap()
    };
    let cache = OrganizationCache::new(
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
    );
    let local = OrganizationApplication::new(store.clone(), cache).unwrap();
    let pilot = |org| {
        local
            .clone()
            .with_midpoint_directory(OrganizationEnvironment::Test, org, observer())
            .unwrap()
    };
    let client = observer();
    let compare = |org, member| store.compare_midpoint_permissions(&client, org, member, principal);
    let first = compare(a, member_a).await.unwrap();
    assert_eq!(first.projected_roles, BTreeSet::from([role_a]));
    assert_eq!(first.midpoint_only, BTreeSet::from([key_a]));
    assert!(first.local_only.is_empty());
    assert!(store.roles_for_member(member_a).await.unwrap().is_empty());
    // An upstream assignment alone cannot expand the local ceiling.
    let user_id = principal.to_string();
    let a_view = pilot(a).get_membership(&user_id, a).await.unwrap().unwrap();
    assert!(a_view.roles.is_empty());
    let directory = pilot(b);
    let before = directory.get_member(b, member_b).await.unwrap().unwrap();
    assert_eq!(before.roles[0].id, role_b);
    assert!(directory
        .set_member_roles(SetMemberRolesCommand {
            member_id: member_b,
            organization_id: b,
            role_ids: vec![role_b],
            updated_by: user_id.clone(),
            now,
        })
        .await
        .is_err());
    let second = compare(b, member_b).await.unwrap();
    assert_eq!(second.projected_roles, BTreeSet::from([role_b]));
    assert!(second.midpoint_only.is_empty() && second.local_only.is_empty());
    assert!(compare(a, member_b).await.is_err());
    {
        let mut snapshot = user.write().await;
        let user = &mut snapshot["user"];
        user["version"] = json!("2");
        user["roleMembershipRef"].as_array_mut().unwrap().pop();
        user["assignment"].as_array_mut().unwrap().pop();
    }
    let after = directory.get_membership(&user_id, b).await.unwrap().unwrap();
    assert!(after.effective_permissions().is_empty());
    assert_eq!(directory.count_members_with_role(b, role_b).await.unwrap(), 0);
    let removal = compare(b, member_b).await.unwrap();
    assert!(removal.projected_roles.is_empty());
    assert_eq!(removal.local_only, BTreeSet::from([key_b]));
    assert_eq!(
        store.roles_for_member(member_b).await.unwrap()[0].id,
        role_b
    );
    assert_eq!(
        compare(a, member_a).await.unwrap().projected_roles,
        first.projected_roles
    );
    user.write().await["user"]["activation"]["effectiveStatus"] = json!("disabled");
    assert!(directory.get_member(b, member_b).await.is_err());
    assert!(directory.get_member(a, member_a).await.unwrap().is_some());
    server.abort();
    store.delete_organization(a).await.unwrap();
    store.delete_organization(b).await.unwrap();
}
