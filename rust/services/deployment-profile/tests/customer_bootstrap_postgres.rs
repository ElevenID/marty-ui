use marty_deployment_profile::{
    run_migrations, DeploymentRepository, PostgresDeploymentRepository,
};
use sqlx::postgres::PgPoolOptions;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;

#[tokio::test]
async fn login_deployment_uses_customer_identity_and_refuses_reassignment_when_configured() {
    let Ok(database_url) = std::env::var("DEPLOYMENT_CUSTOMER_POSTGRES_TEST_URL") else {
        return;
    };
    assert!(url::Url::parse(&database_url)
        .unwrap()
        .path()
        .ends_with("_test"));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .unwrap();
    let existing: bool = sqlx::query_scalar(
        "SELECT to_regclass('deployment_profile_service.deployment_profiles') IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!existing, "Use a fresh dedicated customer test database");
    let customer = Uuid::parse_str("750e8400-e29b-41d4-a716-446655440001").unwrap();
    let other = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
    run_migrations(&pool, customer).await.unwrap();
    run_migrations(&pool, customer).await.unwrap();
    assert!(run_migrations(&pool, other).await.is_err());
    let organizations: Vec<String> = sqlx::query_scalar(
        "SELECT organization_id FROM deployment_profile_service.deployment_profiles",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(organizations, [customer.to_string()]);
    let id: String =
        sqlx::query_scalar("SELECT id FROM deployment_profile_service.deployment_profiles")
            .fetch_one(&pool)
            .await
            .unwrap();
    let repository = PostgresDeploymentRepository::new(pool.clone());
    let mut profile = repository.profile(&id).await.unwrap().unwrap();
    let created_at = profile.created_at;
    let updated_at = OffsetDateTime::parse("2026-11-21T17:00:00.123400+02:00", &Rfc3339).unwrap();
    profile.updated_at = updated_at;
    repository.save_profile(profile).await.unwrap();
    let retained = repository.profile(&id).await.unwrap().unwrap();
    assert_eq!(retained.created_at, created_at);
    assert_eq!(retained.updated_at, updated_at);
    assert_eq!(
        retained.response(Vec::new()).updated_at,
        "2026-11-21T15:00:00.123400+00:00"
    );
    assert_eq!(
        serde_json::to_value(retained).unwrap()["updated_at"],
        "2026-11-21T15:00:00.123400Z"
    );
    pool.close().await;
}
