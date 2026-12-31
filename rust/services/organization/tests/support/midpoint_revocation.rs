use std::sync::Arc;

use marty_organization::{
    midpoint_mapping::MidpointMembershipMapping,
    midpoint_revocation::{MidpointRevocationError, StageMidpointRevocation},
    postgres::PostgresOrganizationStore,
    CreateOrganizationCommand, ForwardedPrincipal, JoinMechanism, Member, MemberStatus,
    OrganizationApplication, OrganizationCache, OrganizationType,
};
use mmf_data::MemoryCache;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use uuid::Uuid;

async fn create_organization(application: &OrganizationApplication, owner: &str) -> Uuid {
    application
        .create_organization(CreateOrganizationCommand {
            name: format!("midpoint-revoke-{}", Uuid::new_v4()),
            owner_id: owner.into(),
            org_type: OrganizationType::Education,
            display_name: None,
            description: None,
            contact_email: None,
            visibility: "PRIVATE".into(),
            join_mechanism: JoinMechanism::Invite,
            requires_approval: false,
            now: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap()
        .value
        .id
}

#[tokio::test]
async fn staged_revocation_is_atomic_idempotent_and_tenant_bound_when_configured() {
    let Ok(database_url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL") else {
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect(&database_url)
        .await
        .expect("disposable Organization database must connect");
    let cache = OrganizationCache::new(
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
    );
    let application =
        OrganizationApplication::new(PostgresOrganizationStore::new(pool.clone()), cache).unwrap();
    application.initialize().await.unwrap();
    let owner_id = Uuid::new_v4().to_string();
    let other_owner_id = Uuid::new_v4().to_string();
    let principal = Uuid::new_v4();
    let a = create_organization(&application, &owner_id).await;
    let b = create_organization(&application, &other_owner_id).await;
    let instance = Uuid::new_v4();
    let remote_person = Uuid::new_v4();
    let mut members = Vec::new();
    for organization_id in [a, b] {
        let store = application.store();
        let mut member = Member::create(
            organization_id,
            principal.to_string(),
            Some(format!("{principal}@example.invalid")),
            MemberStatus::Active,
            OffsetDateTime::now_utc(),
        );
        let role = store
            .role_by_name(organization_id, "applicant")
            .await
            .unwrap()
            .unwrap();
        store.save_member(&member).await.unwrap();
        store.add_member_role(member.id, role.id).await.unwrap();
        member.roles.push(role);
        application
            .store()
            .record_midpoint_membership_mapping(MidpointMembershipMapping {
                instance_id: instance,
                remote_org: Uuid::new_v4(),
                remote_person,
                organization_id,
                member_id: member.id,
                principal_id: principal,
            })
            .await
            .unwrap();
        members.push(member);
    }
    let first = &members[0];
    let second = &members[1];
    assert_eq!(first.status, MemberStatus::Active);
    let role = first.roles[0].id;
    let command = StageMidpointRevocation {
        operation_id: Uuid::new_v4(),
        instance_id: instance,
        organization_id: a,
        member_id: first.id,
        principal_id: principal,
    };
    let actor = ForwardedPrincipal::User {
        user_id: owner_id.clone(),
    };
    let unrelated = ForwardedPrincipal::User {
        user_id: other_owner_id,
    };
    assert!(matches!(
        application
            .stage_midpoint_revocation(&unrelated, command)
            .await,
        Err(MidpointRevocationError::Forbidden)
    ));
    assert!(matches!(
        application
            .stage_midpoint_revocation(
                &actor,
                StageMidpointRevocation {
                    member_id: second.id,
                    ..command
                }
            )
            .await,
        Err(MidpointRevocationError::NotMapped)
    ));
    assert!(matches!(
        application
            .stage_midpoint_revocation(
                &actor,
                StageMidpointRevocation {
                    instance_id: Uuid::new_v4(),
                    ..command
                }
            )
            .await,
        Err(MidpointRevocationError::NotMapped)
    ));

    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mmf_messaging.outbox_messages
         WHERE source_service='organization' AND tenant_id=$1",
    )
    .bind(a.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM organization_service.members WHERE id=$1 FOR UPDATE")
        .bind(first.id)
        .execute(&mut *held)
        .await
        .unwrap();
    let worker = application.clone();
    let worker_actor = actor.clone();
    let mut staged = tokio::spawn(async move {
        worker
            .stage_midpoint_revocation(&worker_actor, command)
            .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(150), &mut staged)
            .await
            .is_err()
    );
    held.commit().await.unwrap();
    assert_eq!(staged.await.unwrap().unwrap().value, command.operation_id);
    assert_eq!(
        application
            .stage_midpoint_revocation(&actor, command)
            .await
            .unwrap()
            .value,
        command.operation_id
    );
    assert!(matches!(
        application
            .stage_midpoint_revocation(
                &actor,
                StageMidpointRevocation {
                    operation_id: Uuid::new_v4(),
                    ..command
                }
            )
            .await,
        Err(MidpointRevocationError::Conflict)
    ));

    let after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mmf_messaging.outbox_messages
         WHERE source_service='organization' AND tenant_id=$1",
    )
    .bind(a.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after, before + 1);
    let audit_actor: String = sqlx::query_scalar(
        "SELECT actor_id FROM organization_service.audit_events
         WHERE organization_id=$1 AND event_type='member.removed.event'",
    )
    .bind(a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_actor, owner_id);
    let intent: (Uuid, Uuid, String) = sqlx::query_as(
        "SELECT member_id,remote_person,local_status
         FROM organization_service.midpoint_revocation_intents WHERE operation_id=$1",
    )
    .bind(command.operation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(intent, (first.id, remote_person, "deactivated".into()));
    let stored = application
        .store()
        .member_by_id(first.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, MemberStatus::Deactivated);
    assert!(stored.roles.is_empty());
    assert!(application
        .authorize_organization_membership(
            a,
            ForwardedPrincipal::User {
                user_id: principal.to_string()
            }
        )
        .await
        .is_err());
    assert!(application
        .authorize_organization_membership(
            b,
            ForwardedPrincipal::User {
                user_id: principal.to_string()
            }
        )
        .await
        .is_ok());

    // A later legacy writer cannot reactivate, delete, retarget or give roles
    // to the fenced member. No system-wide or second-org revocation occurs.
    let mut restored = stored;
    restored.status = MemberStatus::Active;
    assert!(application.store().save_member(&restored).await.is_err());
    assert!(application.store().delete_member(first.id).await.is_err());
    assert!(application
        .store()
        .add_member_role(first.id, role)
        .await
        .is_err());
    assert!(
        sqlx::query("UPDATE organization_service.members SET user_id=$2 WHERE id=$1")
            .bind(first.id)
            .bind(Uuid::new_v4().to_string())
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(sqlx::query(
        "DELETE FROM organization_service.midpoint_revocation_intents WHERE operation_id=$1"
    )
    .bind(command.operation_id)
    .execute(&pool)
    .await
    .is_err());
    assert_eq!(
        application
            .store()
            .member_by_id(second.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MemberStatus::Active
    );

    // Retain the first versioned plan and append diagnostic readbacks without
    // ever releasing the local membership. The fake server only exposes GET.
    let org_oids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT remote_oid FROM organization_service.midpoint_object_mappings
         WHERE instance_id=$1 AND organization_id IN ($2,$3) ORDER BY organization_id=$2 DESC",
    )
    .bind(instance)
    .bind(a)
    .bind(b)
    .fetch_all(&pool)
    .await
    .unwrap();
    let (academy, workforce) = (org_oids[0], org_oids[1]);
    let owner_member = application
        .store()
        .member_by_user_and_organization(&owner_id, a)
        .await
        .unwrap()
        .unwrap();
    let requester_oid = Uuid::new_v4();
    let gate_oid = Uuid::new_v4();
    let case_oid = Uuid::new_v4();
    application
        .store()
        .record_midpoint_membership_mapping(MidpointMembershipMapping {
            instance_id: instance,
            remote_org: academy,
            remote_person: requester_oid,
            organization_id: a,
            member_id: owner_member.id,
            principal_id: Uuid::parse_str(&owner_id).unwrap(),
        })
        .await
        .unwrap();
    let case = Arc::new(tokio::sync::RwLock::new(serde_json::json!({"case": {
        "oid":case_oid,"version":"1","state":"open","objectRef":{"oid":remote_person},
        "targetRef":{"oid":academy},"requestorRef":{"oid":requester_oid},
        "approvalContext":{"deltasToApprove":{"focusPrimaryDelta":{
            "oid":remote_person,"changeType":"modify","objectType":"c:UserType",
            "itemDelta":{"modificationType":"delete","path":"assignment","value":{"@id":5}}
        }}},
        "workItem":{"@id":4,"assigneeRef":{"oid":gate_oid}}
    }})));
    let case_server = case.clone();
    let snapshot = Arc::new(tokio::sync::RwLock::new(serde_json::json!({"user": {
        "oid": remote_person, "version": "7",
        "assignment": [
            {"@id":5,"targetRef":{"oid":academy,"type":"c:OrgType"}},
            {"@id":6,"targetRef":{"oid":workforce,"type":"c:OrgType"}}
        ],
        "parentOrgRef": [{"oid":academy},{"oid":workforce}]
    }})));
    let shared = snapshot.clone();
    let router = axum::Router::new()
        .route(
            "/midpoint/ws/rest/users/{oid}",
            axum::routing::get(move |axum::extract::Path(oid): axum::extract::Path<Uuid>| {
                let shared = shared.clone();
                async move {
                    assert_eq!(oid, remote_person);
                    axum::Json(shared.read().await.clone())
                }
            }),
        )
        .route(
            "/midpoint/ws/rest/cases/{oid}",
            axum::routing::get(move |axum::extract::Path(oid): axum::extract::Path<Uuid>| {
                let case_server = case_server.clone();
                async move {
                    assert_eq!(oid, case_oid);
                    axum::Json(case_server.read().await.clone())
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    marty_service_runtime::install_tls_crypto_provider();
    let client = marty_organization::midpoint::MidpointClient::new(
        instance,
        url::Url::parse(&format!("http://{address}/midpoint/ws/rest/")).unwrap(),
        "observer".into(),
        "synthetic".into(),
    )
    .unwrap();
    let candidate = application
        .store()
        .prepare_midpoint_revocation(&client, command.operation_id)
        .await
        .unwrap();
    assert_eq!(candidate.assignment_id, 5);
    assert_eq!(candidate.observed_version, "7");
    let bound = application
        .store()
        .bind_midpoint_native_case(&client, command.operation_id, case_oid, gate_oid)
        .await
        .unwrap();
    assert_eq!(bound.work_item_id, 4);
    assert_eq!(
        application
            .store()
            .bind_midpoint_native_case(&client, command.operation_id, case_oid, gate_oid)
            .await
            .unwrap(),
        bound
    );
    case.write().await["case"]["version"] = serde_json::json!("2");
    assert!(matches!(
        application
            .store()
            .bind_midpoint_native_case(&client, command.operation_id, case_oid, gate_oid)
            .await,
        Err(marty_organization::midpoint_reconciliation::MidpointReconciliationError::CaseConflict)
    ));
    assert!(sqlx::query(
        "DELETE FROM organization_service.midpoint_native_case_bindings WHERE operation_id=$1"
    )
    .bind(command.operation_id)
    .execute(&pool)
    .await
    .is_err());
    let unchanged = application
        .store()
        .readback_midpoint_revocation(&client, command.operation_id)
        .await
        .unwrap();
    assert_eq!(
        unchanged.result,
        marty_organization::midpoint_reconciliation::ReadbackResult::Unchanged
    );
    *snapshot.write().await = serde_json::json!({"user": {
        "oid": remote_person, "version": "8",
        "assignment": [{"@id":6,"targetRef":{"oid":workforce,"type":"c:OrgType"}}],
        "parentOrgRef": [{"oid":workforce}]
    }});
    assert_eq!(
        application
            .store()
            .prepare_midpoint_revocation(&client, command.operation_id)
            .await
            .unwrap(),
        candidate
    );
    let absent = application
        .store()
        .readback_midpoint_revocation(&client, command.operation_id)
        .await
        .unwrap();
    assert_eq!(
        absent.result,
        marty_organization::midpoint_reconciliation::ReadbackResult::NotReported
    );
    let receipt_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_service.midpoint_revocation_readbacks WHERE operation_id=$1",
    ).bind(command.operation_id).fetch_one(&pool).await.unwrap();
    assert_eq!(receipt_count, 2);
    assert!(application.store().save_member(&restored).await.is_err());
    server.abort();

    // Retain synthetic intent and fenced member until the disposable test DB
    // is removed. The second org has no intent and can be deleted normally.
    application.store().delete_organization(b).await.unwrap();
}
