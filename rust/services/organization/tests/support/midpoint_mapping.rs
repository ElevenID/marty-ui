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
