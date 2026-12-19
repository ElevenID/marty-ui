//! Exercise the two owner repositories on one fresh database. This stops below
//! the signed installer and never creates an installer grant or public session.
use crate::{
    migrate_flow_schema_for_organization, ApplicationFlowBindingError,
    InstallerAuthBootstrapOperation as FlowOp, InstallerAuthBootstrapRequest as FlowRequest,
    InstallerAuthBootstrapState as FlowState, PostgresFlowRepository,
};
use marty_organization::{
    installer_auth_bootstrap::{
        InstallerAuthBootstrapError as OrgError, InstallerAuthBootstrapOperation as OrgOp,
        InstallerAuthBootstrapRequest as OrgRequest,
    },
    migration::migrate_organization_schema,
    postgres::PostgresOrganizationStore,
    reconcile_organization_startup, InstallerAuthBootstrapState as OrgState,
};
use marty_service_contracts::oidc_provider_registry::configured_registry;
use sqlx::{postgres::PgConnectOptions, PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const ORG: &str = "33333333-3333-4333-8333-333333333333";

async fn clock(pool: &PgPool) -> Result<OffsetDateTime> {
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?)
}

// SHARE allows the initial owner lookup but blocks the receipt INSERT.
// Observe the actual wait before letting the database clock cross expiry.
async fn hold_until_expired(
    mut lock: Transaction<'_, Postgres>,
    deadline: OffsetDateTime,
) -> Result<()> {
    loop {
        let (waiting, now): (bool, OffsetDateTime) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND mode='RowExclusiveLock'
             AND pg_backend_pid() = ANY(pg_blocking_pids(pid))), clock_timestamp()",
        )
        .fetch_one(&mut *lock)
        .await?;
        assert!(
            now < deadline,
            "receipt insert did not reach the lock before expiry"
        );
        if waiting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    sqlx::query("SELECT pg_sleep_until($1)")
        .bind(deadline)
        .execute(&mut *lock)
        .await?;
    lock.rollback().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires fresh local managed_auth_owner_test and one scoped test registration"]
async fn registered_owners_roll_back_expired_writes_and_preserve_receipts() -> Result<()> {
    owner_scenario(true).await
}

#[tokio::test]
#[ignore = "requires fresh local managed_auth_owner_test and one scoped test registration"]
async fn registered_owners_reverse_completed_bootstrap_after_expiry() -> Result<()> {
    owner_scenario(false).await
}

async fn fresh_database(tenant: Uuid) -> Result<PgPool> {
    let options: PgConnectOptions = std::env::var("FLOW_POSTGRES_TEST_URL")?.parse()?;
    assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
    // This fresh database is independent of Flow's shared schema-reset suite.
    // Its session lock would conflict with the Organization migration lock.
    assert_eq!(options.get_database(), Some("managed_auth_owner_test"));
    let pool = PgPool::connect_with(options.options([("lock_timeout", "10s")])).await?;
    let empty: bool = sqlx::query_scalar(
        "SELECT to_regnamespace('organization_service') IS NULL
         AND to_regnamespace('deployment_profile_service') IS NULL
         AND to_regnamespace('flow_service') IS NULL",
    )
    .fetch_one(&pool)
    .await?;
    assert!(empty, "requires a fresh database");
    migrate_organization_schema(&pool).await?;
    // Supply only the unrelated deployment schema used by the existing Flow seed.
    sqlx::raw_sql("CREATE SCHEMA deployment_profile_service;
        CREATE TABLE deployment_profile_service.deployment_profiles (
            id text PRIMARY KEY, organization_id text NOT NULL, enabled_flow_ids jsonb NOT NULL DEFAULT '[]'::jsonb
        );").execute(&pool).await?;
    migrate_flow_schema_for_organization(&pool, tenant).await?;
    Ok(pool)
}

async fn owner_scenario(block_receipts: bool) -> Result<()> {
    let registry = configured_registry()?.expect("set OIDC_PROVIDER_REGISTRY_FILE");
    let mut catalog = registry.catalog(ORG, "oidc-login")?;
    assert_eq!(catalog.len(), 1);
    let provider = catalog.pop().unwrap();
    let tenant = Uuid::parse_str(ORG)?;
    let pool = fresh_database(tenant).await?;
    let store = PostgresOrganizationStore::new(pool.clone());
    let flows = PostgresFlowRepository::new(pool.clone());
    let email = "owner@fixture.invalid";
    reconcile_organization_startup(
        &store,
        tenant,
        "Owner fixture",
        "owner-fixture",
        Some(email),
        None,
        clock(&pool).await?,
    )
    .await?;
    let member = store
        .member_by_email_and_organization(email, tenant)
        .await?
        .unwrap();
    assert!(member.user_id.is_empty());
    let now = clock(&pool).await?;
    let mut org = OrgRequest {
        schema: "elevenid.installer-managed-auth-organization/v1".into(),
        operation: OrgOp::Apply,
        installation_id: Uuid::new_v4().to_string(),
        request_id: Uuid::new_v4().to_string(),
        authorization_sha256: "a".repeat(64),
        organization_id: ORG.into(),
        member_id: member.id.to_string(),
        principal_id: Uuid::new_v4().to_string(),
        issuer: provider.issuer.clone(),
        subject: "fixture-account".into(),
        created_at: now,
        expires_at: now + Duration::seconds(2),
    };
    if block_receipts {
        let mut lock = pool.begin().await?;
        sqlx::query(
            "LOCK TABLE organization_service.installer_auth_bootstrap_receipts IN SHARE MODE",
        )
        .execute(&mut *lock)
        .await?;
        let (result, held) = tokio::join!(
            store.installer_auth_bootstrap(&org),
            hold_until_expired(lock, org.expires_at)
        );
        held?;
        assert!(matches!(result, Err(OrgError::Unavailable)));
        org.operation = OrgOp::Status;
        let absent = store.installer_auth_bootstrap_status(&org).await?;
        assert!(matches!(absent.state, OrgState::NotApplied) && absent.receipt.is_none());
        assert!(store
            .member_by_email_and_organization(email, tenant)
            .await?
            .unwrap()
            .user_id
            .is_empty());

        // The owner operation that expired is never replayed. Use a distinct test request.
        org.operation = OrgOp::Apply;
        org.request_id = Uuid::new_v4().to_string();
        org.authorization_sha256 = "b".repeat(64);
    }
    org.created_at = clock(&pool).await?;
    org.expires_at = org.created_at + Duration::seconds(3);
    let linked = store.installer_auth_bootstrap(&org).await?;
    assert!(linked.linked && !linked.automatic_replay_allowed);
    org.operation = OrgOp::Status;
    let applied = store.installer_auth_bootstrap_status(&org).await?;
    assert!(matches!(applied.state, OrgState::Applied) && applied.read_only);
    assert_eq!(applied.receipt.as_ref(), Some(&linked));
    assert_eq!(
        store.member_by_id(member.id).await?.unwrap().user_id,
        org.principal_id
    );
    let mut changed = org.clone();
    changed.authorization_sha256 = "c".repeat(64);
    let drift = store.installer_auth_bootstrap_status(&changed).await?;
    assert!(matches!(drift.state, OrgState::Drift) && drift.receipt.is_none());
    changed.operation = OrgOp::Rollback;
    assert!(matches!(
        store.installer_auth_bootstrap(&changed).await,
        Err(OrgError::Changed)
    ));

    let mut flow = FlowRequest {
        schema: "elevenid.installer-managed-auth-flow/v1".into(),
        operation: FlowOp::Apply,
        installation_id: org.installation_id.clone(),
        request_id: org.request_id.clone(),
        authorization_sha256: org.authorization_sha256.clone(),
        organization_id: ORG.into(),
        principal_id: org.principal_id.clone(),
        application_id: "oidc-login".into(),
        issuer: provider.issuer,
        client_id: provider.client_id,
        provider_registration: Some(provider.provider_registration),
        created_at: org.created_at,
        expires_at: org.expires_at,
        flow_definition_id: Uuid::new_v4().to_string(),
        flow_definition_version: 1,
        flow_definition_name: "Registered login".into(),
        expected_binding_revision: 0,
    };
    if block_receipts {
        let mut lock = pool.begin().await?;
        sqlx::query("LOCK TABLE flow_service.installer_auth_bootstrap_receipts IN SHARE MODE")
            .execute(&mut *lock)
            .await?;
        let (result, held) = tokio::join!(
            flows.installer_auth_bootstrap(&flow, flow.created_at),
            hold_until_expired(lock, flow.expires_at)
        );
        held?;
        assert!(matches!(
            result,
            Err(ApplicationFlowBindingError::Unavailable)
        ));
        flow.operation = FlowOp::Status;
        let absent = flows.installer_auth_bootstrap_status(&flow).await?;
        assert_eq!(absent.state, FlowState::NotApplied);
        assert!(absent.read_only && absent.receipt.is_none() && !absent.automatic_replay_allowed);
    } else {
        apply_and_reverse_flow(&flows, &pool, flow).await?;
    }
    assert!(clock(&pool).await? >= org.expires_at);
    org.operation = OrgOp::Apply;
    assert_eq!(store.installer_auth_bootstrap(&org).await?, linked);
    org.operation = OrgOp::Rollback;
    let revoked = store.installer_auth_bootstrap(&org).await?;
    assert!(!revoked.linked);
    org.operation = OrgOp::Status;
    let observed = store.installer_auth_bootstrap_status(&org).await?;
    assert!(matches!(observed.state, OrgState::RolledBack));
    assert_eq!(observed.receipt, Some(revoked));
    org.operation = OrgOp::Apply;
    assert!(matches!(
        store.installer_auth_bootstrap(&org).await,
        Err(OrgError::Changed)
    ));
    Ok(())
}

async fn apply_and_reverse_flow(
    flows: &PostgresFlowRepository,
    pool: &PgPool,
    mut flow: FlowRequest,
) -> Result<()> {
    let bound = flows
        .installer_auth_bootstrap(&flow, clock(pool).await?)
        .await?;
    assert!(bound.enabled && !bound.automatic_replay_allowed);
    assert_eq!(bound.provider_registration, flow.provider_registration);
    assert_eq!(bound.principal_id, flow.principal_id);
    flow.operation = FlowOp::Status;
    let observed = flows.installer_auth_bootstrap_status(&flow).await?;
    assert_eq!(observed.state, FlowState::Applied);
    assert_eq!(observed.receipt.as_ref(), Some(&bound));
    assert!(observed.read_only && !observed.automatic_replay_allowed);
    let mut changed = flow.clone();
    changed.authorization_sha256 = "c".repeat(64);
    let drift = flows.installer_auth_bootstrap_status(&changed).await?;
    assert_eq!(drift.state, FlowState::Drift);
    assert!(drift.receipt.is_none());
    changed.operation = FlowOp::Rollback;
    assert!(matches!(
        flows
            .installer_auth_bootstrap(&changed, clock(pool).await?)
            .await,
        Err(ApplicationFlowBindingError::Changed)
    ));

    sqlx::query("SELECT pg_sleep_until($1)")
        .bind(flow.expires_at)
        .execute(pool)
        .await?;
    flow.operation = FlowOp::Apply;
    assert_eq!(
        flows
            .installer_auth_bootstrap(&flow, clock(pool).await?)
            .await?,
        bound
    );
    flow.operation = FlowOp::Rollback;
    let disabled = flows
        .installer_auth_bootstrap(&flow, clock(pool).await?)
        .await?;
    assert!(!disabled.enabled);
    assert_eq!(disabled.binding_revision, bound.binding_revision + 1);
    flow.operation = FlowOp::Status;
    let observed = flows.installer_auth_bootstrap_status(&flow).await?;
    assert_eq!(observed.state, FlowState::RolledBack);
    assert_eq!(observed.receipt, Some(disabled));
    flow.operation = FlowOp::Apply;
    assert!(matches!(
        flows
            .installer_auth_bootstrap(&flow, clock(pool).await?)
            .await,
        Err(ApplicationFlowBindingError::Unavailable)
    ));
    Ok(())
}
