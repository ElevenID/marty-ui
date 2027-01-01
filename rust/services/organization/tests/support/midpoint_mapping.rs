use marty_organization::{
    midpoint::MidpointClient,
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
    org.owner_id = Uuid::new_v4().to_string();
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
}

#[tokio::test]
async fn midpoint_roles_project_only_bound_permissions_without_changing_members_when_configured() {
    use axum::{extract::Path, routing::get, Json, Router};
    use marty_organization::{
        midpoint_mapping::{MidpointBindings, MidpointRoleMapping},
        OrganizationApplication, OrganizationApplicationError, OrganizationCache,
        OrganizationEnvironment, Permission, Role,
    };
    use mmf_data::MemoryCache;
    use serde_json::json;
    use sqlx::postgres::PgTransactionManager;
    use sqlx_core::transaction::TransactionManager;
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
        // Map only the academy role to the Gateway's Compliance Profile Reader.
        let resource = if org == a {
            "compliance-profile".to_owned()
        } else {
            format!("test-{org}")
        };
        let mut tx = store.begin_transaction().await.unwrap();
        let permission = store
            .upsert_permission_in_transaction(&mut tx, &Permission::new(resource, "view"))
            .await
            .unwrap();
        tx.commit().await.unwrap();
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
    let remote_trust = Uuid::new_v4();
    let observed = user.clone();
    let router = Router::new()
        .route("/midpoint/ws/rest/orgs/{id}", get(move |Path(id): Path<Uuid>| async move {
            let mut org = json!({"oid":id,"version":"1","activation":{"effectiveStatus":"enabled"}});
            if id == org_b {
                org["inducement"] = json!({
                    "targetRef":role(remote_b), "focusType":"c:UserType",
                    "orderConstraint":{"@id":3,"order":1,"relation":"org:default"}
                });
            }
            Json(json!({"org":org}))
        }))
        .route("/midpoint/ws/rest/roles/{id}", get(move |Path(id): Path<Uuid>| async move {
            assert!([remote_a, remote_b, remote_trust].contains(&id));
            let org = if id == remote_b { org_b } else { org_a };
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
    let local = OrganizationApplication::new(store.clone(), cache.clone()).unwrap();
    let pilot = |orgs| {
        local
            .clone()
            .with_midpoint_directory(OrganizationEnvironment::Test, orgs, observer(), None)
    };
    for invalid in [vec![], vec![a, a], vec![a, Uuid::nil()]] {
        assert!(pilot(invalid).is_err());
    }
    let directory = pilot(vec![a, b]).unwrap();
    // Exercise repeated startup and missing configuration without committing
    // these synthetic tenant bindings into the shared test database.
    let one = pilot(vec![a]).unwrap();
    let mut bindings = MidpointBindings {
        memberships: vec![MidpointMembershipMapping {
            instance_id: instance,
            remote_org: org_a,
            remote_person: person,
            organization_id: a,
            member_id: member_a,
            principal_id: principal,
        }],
        roles: vec![MidpointRoleMapping {
            instance_id: instance,
            organization_id: a,
            role_id: role_a,
            remote_role: remote_a,
        }],
        ..MidpointBindings::default()
    };
    let mut startup = store.begin_transaction().await.unwrap();
    one.pin_midpoint_directory(&mut startup, &bindings)
        .await
        .unwrap();
    for _ in 0..2 {
        directory
            .pin_midpoint_directory(&mut startup, &bindings)
            .await
            .unwrap();
    }
    let empty = MidpointBindings::default();
    assert!(one
        .pin_midpoint_directory(&mut startup, &empty)
        .await
        .is_err());
    assert!(local
        .pin_midpoint_directory(&mut startup, &empty)
        .await
        .is_err());
    startup.rollback().await.unwrap();

    // A fresh tenant and person must not be partially reserved if a
    // subsequent role belongs to another tenant.
    let tenant = Uuid::new_v4();
    let newcomer = Uuid::new_v4();
    let pair = MidpointMembershipMapping {
        instance_id: instance,
        remote_org: Uuid::new_v4(),
        remote_person: Uuid::new_v4(),
        organization_id: tenant,
        member_id: create_member(&store, tenant, newcomer).await,
        principal_id: newcomer,
    };
    let bad_batch = MidpointBindings {
        memberships: vec![pair],
        roles: vec![MidpointRoleMapping {
            organization_id: tenant,
            ..bindings.roles[0]
        }],
        ..MidpointBindings::default()
    };
    let mut failed = store.begin_transaction().await.unwrap();
    assert!(pilot(vec![tenant])
        .unwrap()
        .pin_midpoint_directory(&mut failed, &bad_batch)
        .await
        .is_err());
    failed.rollback().await.unwrap();
    store
        .record_midpoint_membership_mapping(MidpointMembershipMapping {
            remote_org: Uuid::new_v4(),
            ..pair
        })
        .await
        .unwrap();

    let client = observer();
    let compare = |org, member| store.compare_midpoint_permissions(&client, org, member, principal);
    let first = compare(a, member_a).await.unwrap();
    let reports = directory
        .compare_midpoint_bindings(&bindings)
        .await
        .unwrap();
    assert_eq!(reports[&member_a], first);
    bindings.memberships[0].remote_person = Uuid::new_v4();
    assert!(matches!(
        directory.compare_midpoint_bindings(&bindings).await,
        Err(MidpointMappingError::Conflict)
    ));
    assert_eq!(first.projected_roles, BTreeSet::from([role_a]));
    assert_eq!(first.midpoint_only, BTreeSet::from([key_a]));
    assert!(first.local_only.is_empty());
    assert!(store.roles_for_member(member_a).await.unwrap().is_empty());
    // An upstream assignment alone cannot expand the local ceiling.
    let user_id = principal.to_string();
    let a_view = directory
        .get_membership(&user_id, a)
        .await
        .unwrap()
        .unwrap();
    assert!(a_view.roles.is_empty());
    let before = directory.get_member(b, member_b).await.unwrap().unwrap();
    assert_eq!(before.roles[0].id, role_b);
    let operator = marty_organization::CreateApiKeyCommand {
        organization_id: b,
        name: "test-operator".into(),
        created_by: user_id.clone(),
        scopes: Some(vec!["compliance:read".into()]),
        description: None,
        is_test: true,
        scope_type: marty_organization::ApiKeyScopeType::Organization,
        deployment_profile_id: None,
        rate_limit: None,
        expires_at: Some(now + time::Duration::minutes(5)),
        now,
    };
    assert!(matches!(
        directory
            .create_limited_test_key(operator, &["compliance-profile:view"])
            .await,
        Err(OrganizationApplicationError::ActionNotAuthorized)
    ));
    let second = compare(b, member_b).await.unwrap();
    assert_eq!(second.projected_roles, BTreeSet::from([role_b]));
    assert!(second.midpoint_only.is_empty() && second.local_only.is_empty());
    assert!(matches!(
        compare(a, member_b).await,
        Err(MidpointMappingError::NotMapped)
    ));
    {
        let mut snapshot = user.write().await;
        let user = &mut snapshot["user"];
        user["version"] = json!("2");
        user["assignment"].as_array_mut().unwrap().pop();
    }
    // An inherited role needs an explicit local default as well.
    assert!(matches!(
        compare(b, member_b).await,
        Err(MidpointMappingError::Unverified)
    ));
    let mut default_role = before.roles[0].clone();
    default_role.is_default_for_new_members = true;
    store.save_role(&default_role).await.unwrap();
    let induced = directory.get_member(b, member_b).await.unwrap().unwrap();
    assert_eq!(induced.roles, vec![default_role.clone()]);
    // One actor can review identities and administer agent records in B.
    // Withdrawing that effective grant must take effect before reconciliation.
    use marty_organization::agent_directory::{
        AgentDirectoryError, AgentDirectoryService, AgentLifecycleAction, AgentLifecycleRequest,
    };
    let mut tx = store.begin_transaction().await.unwrap();
    let mut removed_permissions = BTreeSet::from([key_b]);
    for (resource, action) in [
        ("team", "view"),
        ("agent-identity", "view"),
        ("agent-identity", "suspend"),
    ] {
        let permission = store
            .upsert_permission_in_transaction(&mut tx, &Permission::new(resource, action))
            .await
            .unwrap();
        removed_permissions.insert(permission.key());
        default_role.permissions.push(permission);
    }
    tx.commit().await.unwrap();
    store.save_role(&default_role).await.unwrap();
    let actor = marty_organization::ForwardedPrincipal::User {
        user_id: user_id.clone(),
    };
    let agents = AgentDirectoryService::new(Arc::new(directory.clone()));
    let missing = Uuid::new_v4();
    let suspend = || {
        agents.transition(
            b,
            &actor,
            missing,
            AgentLifecycleAction::Suspend,
            AgentLifecycleRequest {
                expected_revision: 1,
            },
        )
    };
    assert_eq!(agents.list(b, &actor, 1, 0).await.unwrap().total, 0);
    assert!(matches!(
        suspend().await,
        Err(AgentDirectoryError::NotFound)
    ));
    assert!(matches!(
        agents.list(a, &actor, 1, 0).await,
        Err(AgentDirectoryError::AccessDenied)
    ));
    assert!(matches!(
        directory
            .authorize_organization_action(b, actor.clone(), "compliance-profile:view", false)
            .await,
        Err(OrganizationApplicationError::ActionNotAuthorized)
    ));
    directory
        .list_identity_links(b, member_b, &actor, 1, None)
        .await
        .unwrap();
    {
        let mut snapshot = user.write().await;
        let user = &mut snapshot["user"];
        user["version"] = json!("3");
        user["roleMembershipRef"].as_array_mut().unwrap().pop();
    }
    let after = directory
        .get_membership(&user_id, b)
        .await
        .unwrap()
        .unwrap();
    assert!(after.effective_permissions().is_empty());
    assert!(matches!(
        agents.list(b, &actor, 1, 0).await,
        Err(AgentDirectoryError::AccessDenied)
    ));
    assert!(matches!(
        suspend().await,
        Err(AgentDirectoryError::AccessDenied)
    ));
    assert!(matches!(
        directory
            .list_identity_links(b, member_b, &actor, 1, None)
            .await,
        Err(marty_organization::identity_lifecycle::IdentityLifecycleError::Denied)
    ));
    assert_eq!(
        directory.count_members_with_role(b, role_b).await.unwrap(),
        0
    );
    let removal = compare(b, member_b).await.unwrap();
    assert!(removal.projected_roles.is_empty());
    assert_eq!(removal.local_only, removed_permissions);
    assert_eq!(
        store.roles_for_member(member_b).await.unwrap()[0].id,
        role_b
    );
    assert_eq!(
        compare(a, member_a).await.unwrap().projected_roles,
        first.projected_roles
    );
    // Authorization starts its own REPEATABLE READ transaction. Exercise it
    // on the regular pool before opening the rollback-only provisioning fixture.
    store.add_member_role(member_a, role_a).await.unwrap();
    let active = user.read().await.clone();
    let read_profiles = || {
        directory.authorize_organization_action(a, actor.clone(), "compliance-profile:view", false)
    };
    read_profiles().await.unwrap();
    // An expired direct grant cannot authorize a read while the native
    // validity scan and the local reconciler both still report the old role.
    user.write().await["user"]["assignment"][2]["activation"] =
        json!({"effectiveStatus":"enabled","validTo":"2001-01-01T00:00:00Z"});
    assert!(matches!(
        read_profiles().await,
        Err(OrganizationApplicationError::ActionNotAuthorized)
    ));
    *user.write().await = active.clone();
    // This is the projection behind GET /v1/organizations/mine. A reader
    // must be able to enter the console without organization:view.
    let mine = || directory.get_user_organizations_with_memberships(&user_id);
    let (_, reader) = mine()
        .await
        .unwrap()
        .into_iter()
        .find(|(org, _)| org.id == a)
        .unwrap();
    assert!(reader.has_org_console_access());
    assert_eq!(
        reader.effective_permissions(),
        BTreeSet::from(["compliance-profile:view".to_owned()])
    );
    assert!(matches!(
        directory
            .authorize_organization_action(a, actor.clone(), "compliance-profile:edit", false)
            .await,
        Err(OrganizationApplicationError::ActionNotAuthorized)
    ));
    {
        let mut snapshot = user.write().await;
        snapshot["user"]["assignment"].as_array_mut().unwrap().pop();
        snapshot["user"]["roleMembershipRef"]
            .as_array_mut()
            .unwrap()
            .pop();
    }
    // Fail closed immediately, before the next reconciliation touches local roles.
    assert!(matches!(
        read_profiles().await,
        Err(OrganizationApplicationError::ActionNotAuthorized)
    ));
    assert_eq!(
        store.roles_for_member(member_a).await.unwrap()[0].id,
        role_a
    );
    assert!(mine()
        .await
        .unwrap()
        .iter()
        .all(|(org, member)| { org.id != a || !member.has_org_console_access() }));
    let revoked = user.read().await.clone();
    *user.write().await = active.clone();
    // Keep the immutable pilot pin local to this test. All reconciliation
    // transactions on this single connection run as nested savepoints.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let isolated = PostgresOrganizationStore::new(pool.clone());
    let writer = OrganizationApplication::new(isolated.clone(), cache)
        .unwrap()
        .with_midpoint_directory(OrganizationEnvironment::Test, vec![a], observer(), None)
        .unwrap();
    writer.outbox().migrate().await.unwrap();
    PgTransactionManager::begin(&mut pool.acquire().await.unwrap(), None)
        .await
        .unwrap();
    bindings.memberships[0].remote_person = person;
    bindings.provision.push(bindings.memberships[0]);
    let mut tx = isolated.begin_transaction().await.unwrap();
    assert!(writer
        .pin_midpoint_directory(&mut tx, &bindings)
        .await
        .is_err());
    tx.rollback().await.unwrap();
    bindings.memberships.clear();
    isolated.delete_member(member_a).await.unwrap();
    let mut tx = isolated.begin_transaction().await.unwrap();
    let trust = Role {
        id: Uuid::new_v4(),
        name: "trust_profile_reader".into(),
        permissions: vec![isolated
            .upsert_permission_in_transaction(&mut tx, &Permission::new("trust-profile", "view"))
            .await
            .unwrap()],
        ..reader.roles[0].clone()
    };
    isolated
        .save_role_in_transaction(&mut tx, &trust)
        .await
        .unwrap();
    bindings.roles.push(MidpointRoleMapping {
        role_id: trust.id,
        remote_role: remote_trust,
        ..bindings.roles[0]
    });
    let targets = writer
        .pin_midpoint_directory(&mut tx, &bindings)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let target = &targets[0];
    user.write().await["user"]["roleMembershipRef"] = json!([parent(org_a)]);
    assert!(target.reconcile().await.is_err());
    assert!(isolated.member_by_id(member_a).await.unwrap().is_none());
    *user.write().await = active.clone();
    assert!(target.reconcile().await.unwrap().value);
    assert!(!target.reconcile().await.unwrap().value);
    let added = isolated.member_by_id(member_a).await.unwrap().unwrap();
    assert_eq!(added.user_id, user_id);
    assert_eq!(added.roles[0].id, role_a);
    // Exercise two independent, reviewed grants for the same tenant and member.
    {
        let mut snapshot = user.write().await;
        let account = &mut snapshot["user"];
        account["version"] = json!("4");
        account["assignment"]
            .as_array_mut()
            .unwrap()
            .push(json!({"@id":5,"targetRef":role(remote_trust),
                "activation":{"validTo":"9999-01-01T00:00:00Z"}}));
        account["roleMembershipRef"]
            .as_array_mut()
            .unwrap()
            .push(role(remote_trust));
    }
    assert!(target.reconcile().await.unwrap().value);
    let projected = || isolated.member_by_id(member_a);
    let both = projected().await.unwrap().unwrap();
    assert_eq!(
        both.effective_permissions(),
        BTreeSet::from([
            "compliance-profile:view".into(),
            "trust-profile:view".into()
        ])
    );
    // Native expiry leaves the assignment in place. Preserve Compliance
    // while removing Trust, even with a stale effective reference.
    {
        let mut snapshot = user.write().await;
        let assignments = snapshot["user"]["assignment"].as_array_mut().unwrap();
        assignments.last_mut().unwrap()["activation"]["validTo"] = json!("2001-01-01T00:00:00Z");
    }
    assert!(target.reconcile().await.unwrap().value);
    assert_eq!(
        projected().await.unwrap().unwrap().effective_permissions(),
        reader.effective_permissions()
    );
    *user.write().await = active.clone();
    assert!(!target.reconcile().await.unwrap().value);
    *user.write().await = revoked;
    assert!(target.reconcile().await.unwrap().value);
    assert!(isolated
        .roles_for_member(member_a)
        .await
        .unwrap()
        .is_empty());
    *user.write().await = active.clone();
    assert!(target.reconcile().await.unwrap().value);
    // A partial removal must not become a local deactivation. Once all
    // ordinary links agree, the other organization keeps the same member.
    let other = isolated.member_by_id(member_b).await.unwrap().unwrap();
    PgTransactionManager::begin(&mut pool.acquire().await.unwrap(), None)
        .await
        .unwrap();
    user.write().await["user"]["parentOrgRef"] = parent(org_b);
    assert!(target.reconcile().await.is_err());
    assert_eq!(
        isolated
            .member_by_id(member_a)
            .await
            .unwrap()
            .unwrap()
            .status,
        MemberStatus::Active
    );
    *user.write().await = json!({"user":{
        "oid":person, "version":"4", "activation":enabled,
        "parentOrgRef":parent(org_b), "roleMembershipRef":parent(org_b),
        "assignment":{"@id":2,"targetRef":parent(org_b)}
    }});
    assert!(target.reconcile().await.unwrap().value);
    assert!(!target.reconcile().await.unwrap().value);
    let withdrawn = isolated.member_by_id(member_a).await.unwrap().unwrap();
    assert_eq!(withdrawn.status, MemberStatus::Deactivated);
    assert!(withdrawn.roles.is_empty());
    assert_eq!(
        isolated.member_by_id(member_b).await.unwrap().unwrap(),
        other
    );
    PgTransactionManager::rollback(&mut pool.acquire().await.unwrap())
        .await
        .unwrap();
    *user.write().await = active.clone();
    user.write().await["user"]["activation"]["effectiveStatus"] = json!("disabled");
    assert!(target.reconcile().await.unwrap().value);
    let removed = isolated.member_by_id(member_a).await.unwrap().unwrap();
    assert_eq!(removed.status, MemberStatus::Deactivated);
    assert!(removed.roles.is_empty());
    *user.write().await = active;
    assert!(!target.reconcile().await.unwrap().value);
    assert_eq!(
        isolated.member_by_id(member_a).await.unwrap().unwrap(),
        removed
    );
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM organization_service.audit_events
                 WHERE organization_id=$1 AND actor_type='system' AND actor_id=$2),
                (SELECT count(*) FROM mmf_messaging.outbox_messages
                 WHERE source_service='organization' AND tenant_id=$3)",
    )
    .bind(a)
    .bind(format!("midpoint:{instance}"))
    .bind(a.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    // Member addition, trust grant and withdrawal, compliance loss and
    // restoration, final role loss and deactivation.
    assert_eq!(counts, (7, 7));
    PgTransactionManager::rollback(&mut pool.acquire().await.unwrap())
        .await
        .unwrap();
    user.write().await["user"]["activation"]["effectiveStatus"] = json!("disabled");
    assert!(directory.get_membership(&user_id, b).await.is_err());
    assert!(directory.get_member(b, member_b).await.unwrap().is_none());
    assert!(directory.list_members(b).await.unwrap().is_empty());
    assert!(directory
        .get_user_organizations_with_memberships(&user_id)
        .await
        .unwrap()
        .is_empty());
    let visible = pilot(vec![b])
        .unwrap()
        .get_user_organizations_with_memberships(&user_id)
        .await
        .unwrap();
    assert_eq!(visible.len(), 1);
    let (tenant, membership) = &visible[0];
    assert_eq!(tenant.id, a);
    assert_eq!(membership.organization_id, a);
    assert_eq!(membership.user_id, user_id);
    server.abort();
    store.delete_organization(a).await.unwrap();
    store.delete_organization(b).await.unwrap();
}
