use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

const MIGRATION_VERSION: &str = "rust_flow_0002";
const ADVISORY_LOCK_ID: i64 = 718_431_211;
const DEFAULT_ORGANIZATION_ID: Uuid = Uuid::from_u128(1);
const BUILTIN_DEFINITION_IDS: &[&str] = &[
    "71000000-0000-0000-0000-000000000001",
    "72000000-0000-0000-0000-000000000010",
    "72000000-0000-0000-0000-000000000040",
];

#[derive(Debug, Error)]
pub enum FlowMigrationError {
    #[error("FLOW.MIGRATION_DATABASE: {0}")]
    Database(#[from] sqlx::Error),
    #[error("FLOW.MIGRATION_INCOMPATIBLE: {0}")]
    Incompatible(String),
}

/// Schema commands load the configured tenant without service or Redis secrets.
pub fn flow_seed_organization_id(value: Option<&str>) -> Result<Uuid, FlowMigrationError> {
    marty_service_runtime::config::trimmed_nonempty(value)
        .map(str::parse)
        .transpose()
        .map_err(|_| incompatible("MARTY_ORG_ID is invalid"))
        .map(|value| value.unwrap_or(DEFAULT_ORGANIZATION_ID))
}

pub async fn migrate_flow_schema(pool: &PgPool) -> Result<(), FlowMigrationError> {
    migrate_flow_schema_for_organization(pool, DEFAULT_ORGANIZATION_ID).await
}

pub async fn migrate_flow_schema_for_organization(
    pool: &PgPool,
    organization_id: Uuid,
) -> Result<(), FlowMigrationError> {
    apalis_postgres::PostgresStorage::<()>::setup(pool)
        .await
        .map_err(|_| incompatible("native callback queue setup failed"))?;
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ADVISORY_LOCK_ID)
        .execute(&mut *transaction)
        .await?;
    let legacy: bool = sqlx::query_scalar(
        "SELECT to_regclass('flow_service.flow_callback_outbox') IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM information_schema.columns WHERE table_schema='flow_service'
         AND table_name='flow_callback_outbox' AND column_name='native_job_id')",
    )
    .fetch_one(&mut *transaction)
    .await?;
    if legacy && std::env::var("FLOW_CALLBACK_APALIS_CUTOVER_CONFIRMED").as_deref() != Ok("true") {
        return Err(incompatible(
            "stop all legacy Flow writers/workers, back up and reconcile in-flight callbacks, then set FLOW_CALLBACK_APALIS_CUTOVER_CONFIRMED=true for the schema migration",
        ));
    }
    sqlx::raw_sql(include_str!("../migrations/0001_flow_schema.sql"))
        .execute(&mut *transaction)
        .await?;
    // Preserve the historical seed file. Its fixed tenant slots become a
    // transaction-local, bound value; no operator text is interpolated as SQL.
    sqlx::query("SELECT set_config('marty.flow_seed_organization_id', $1, true)")
        .bind(organization_id.to_string())
        .execute(&mut *transaction)
        .await?;
    // Audited: this transformation accepts no arguments and only combines
    // checked-in SQL with fixed SQL literals. The tenant remains a bind value.
    sqlx::raw_sql(sqlx::AssertSqlSafe(configured_builtin_seed_sql()?))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0003_physical_start_intents.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0004_public_verification_retention.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0005_delegated_use_retention.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!("../migrations/0006_delegated_use_ingress.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!("../migrations/0007_delegated_use_locks.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0008_application_flow_bindings.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0009_registered_verification.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0009_managed_oidc_authentication.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0010_installer_auth_bootstrap.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0011_authentication_composition.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0012_authentication_approval.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!("../migrations/0013_oidc_issuer_grants.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0014_oidc_credential_method.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    // Only historical rows need the current configured limit; new native
    // enqueues use each event's persisted max attempts.
    let callback_max_attempts = crate::CallbackDeliveryConfig::from_env()
        .map_err(|_| incompatible("invalid callback delivery configuration"))?
        .max_attempts;
    sqlx::query("SELECT set_config('marty.flow_callback_max_attempts', $1, true)")
        .bind(callback_max_attempts.to_string())
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!("../migrations/0015_native_callback_queue.sql"))
        .execute(&mut *transaction)
        .await?;
    validate_connection(&mut transaction).await?;
    validate_builtin_ownership(&mut transaction, organization_id).await?;
    transaction.commit().await?;
    Ok(())
}

pub async fn validate_flow_schema(pool: &PgPool) -> Result<(), FlowMigrationError> {
    validate_flow_schema_for_organization(pool, DEFAULT_ORGANIZATION_ID).await
}

pub async fn validate_flow_schema_for_organization(
    pool: &PgPool,
    organization_id: Uuid,
) -> Result<(), FlowMigrationError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *transaction)
        .await?;
    validate_connection_for_organization(&mut transaction, organization_id).await?;
    transaction.commit().await?;
    Ok(())
}

/// Validate an existing schema in the caller's snapshot without migration or
/// opening a second transaction. The caller owns the transaction's read mode.
pub(crate) async fn validate_connection_for_organization(
    connection: &mut sqlx::PgConnection,
    organization_id: Uuid,
) -> Result<(), FlowMigrationError> {
    validate_connection(connection).await?;
    sqlx::query("SELECT id, claim_token, expires_at FROM apalis.jobs WHERE false")
        .execute(&mut *connection)
        .await?;
    validate_builtin_ownership(connection, organization_id).await
}

fn configured_builtin_seed_sql() -> Result<String, FlowMigrationError> {
    let historical = include_str!("../migrations/0002_builtin_flows.sql");
    let tenant = "'00000000-0000-0000-0000-000000000001'";
    let deployment = "WHERE id = '70000000-0000-0000-0000-000000000001';";
    if historical.matches(tenant).count() != 3 || historical.matches(deployment).count() != 1 {
        return Err(incompatible("historical Flow seed parameter slots changed"));
    }
    Ok(historical
        .replace(tenant, "current_setting('marty.flow_seed_organization_id')")
        .replace(
            deployment,
            "WHERE id = '70000000-0000-0000-0000-000000000001'
               AND organization_id = current_setting('marty.flow_seed_organization_id');",
        ))
}

async fn validate_builtin_ownership(
    connection: &mut sqlx::PgConnection,
    organization_id: Uuid,
) -> Result<(), FlowMigrationError> {
    let organization_id = organization_id.to_string();
    let owners: Vec<String> = sqlx::query_scalar(
        "SELECT organization_id FROM flow_service.flow_definitions WHERE id=ANY($1::text[])",
    )
    .bind(BUILTIN_DEFINITION_IDS)
    .fetch_all(&mut *connection)
    .await?;
    if owners.len() != BUILTIN_DEFINITION_IDS.len()
        || owners.iter().any(|owner| owner != &organization_id)
    {
        return Err(incompatible(
            "built-in Flow definition belongs to a different organization",
        ));
    }
    let bootstrap_owner: String = sqlx::query_scalar(
        "SELECT organization_id FROM flow_service.flow_instances
         WHERE id='71000000-0000-0000-0000-000000000101'
           AND flow_definition_id='71000000-0000-0000-0000-000000000001'",
    )
    .fetch_one(&mut *connection)
    .await?;
    if bootstrap_owner != organization_id {
        return Err(incompatible(
            "bootstrap Flow instance belongs to a different organization",
        ));
    }
    let deployment_table_exists: bool = sqlx::query_scalar(
        "SELECT to_regclass('deployment_profile_service.deployment_profiles') IS NOT NULL",
    )
    .fetch_one(&mut *connection)
    .await?;
    if deployment_table_exists {
        let deployment_owner: Option<String> = sqlx::query_scalar(
            "SELECT organization_id FROM deployment_profile_service.deployment_profiles
             WHERE id='70000000-0000-0000-0000-000000000001'",
        )
        .fetch_optional(&mut *connection)
        .await?;
        if deployment_owner.is_some_and(|owner| owner != organization_id) {
            return Err(incompatible(
                "login Flow deployment belongs to a different organization",
            ));
        }
    }
    Ok(())
}

async fn validate_connection(
    connection: &mut sqlx::PgConnection,
) -> Result<(), FlowMigrationError> {
    validate_delegated_use_lock_helpers(connection).await?;
    let version: Option<String> = sqlx::query_scalar(
        "SELECT version FROM flow_service.rust_schema_versions WHERE version=$1",
    )
    .bind(MIGRATION_VERSION)
    .fetch_optional(&mut *connection)
    .await?;
    if version.as_deref() != Some(MIGRATION_VERSION) {
        return Err(incompatible("Rust migration head is missing"));
    }
    let application_version: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM flow_service.rust_schema_versions WHERE version='rust_flow_application_bindings_0008')")
        .fetch_one(&mut *connection).await?;
    if !application_version {
        return Err(incompatible(
            "Application Flow binding migration is missing",
        ));
    }
    let registered_verification: bool = sqlx::query_scalar(
        "SELECT to_regclass('flow_service.registered_verification') IS NOT NULL
         AND EXISTS (SELECT 1 FROM flow_service.rust_schema_versions
                     WHERE version='rust_flow_registered_verification_0009')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !registered_verification {
        return Err(incompatible("Registered verification migration is missing"));
    }
    let oidc_version: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM flow_service.rust_schema_versions WHERE version='rust_flow_managed_oidc_0009')")
        .fetch_one(&mut *connection).await?;
    if !oidc_version {
        return Err(incompatible(
            "Managed OIDC authentication migration is missing",
        ));
    }
    // The issuer's refresh nonce pin relies on these existing admission-wide
    // uniqueness boundaries, including concurrent browser tabs before a grant.
    for (index, keys) in [
        (
            "flow_service.ux_flow_oidc_nonce",
            &[
                "organization_id",
                "application_id",
                "client_id",
                "nonce_digest",
            ][..],
        ),
        (
            "flow_service.ux_flow_oidc_session",
            &["organization_id", "client_id", "session_digest"][..],
        ),
    ] {
        let shape = sqlx::query(
            "SELECT i.indisunique,i.indisvalid,i.indisready,i.indnkeyatts,i.indnatts,
                    pg_get_expr(i.indpred,i.indrelid) AS predicate,
                    ARRAY(SELECT pg_get_indexdef(i.indexrelid,n,false)
                          FROM generate_series(1,i.indnkeyatts) AS key_number(n) ORDER BY n) AS keys
             FROM pg_index i WHERE i.indexrelid=to_regclass($1)
               AND i.indrelid=to_regclass('flow_service.flow_instances')",
        )
        .bind(index)
        .fetch_optional(&mut *connection)
        .await?;
        let shape =
            shape.ok_or_else(|| incompatible("Managed OIDC admission uniqueness is missing"))?;
        let expressions: Vec<String> = shape.try_get("keys")?;
        let predicate: Option<String> = shape.try_get("predicate")?;
        if !shape.try_get::<bool, _>("indisunique")?
            || !shape.try_get::<bool, _>("indisvalid")?
            || !shape.try_get::<bool, _>("indisready")?
            || usize::try_from(shape.try_get::<i16, _>("indnkeyatts")?).ok() != Some(keys.len())
            || usize::try_from(shape.try_get::<i16, _>("indnatts")?).ok() != Some(keys.len())
            || expressions.len() != keys.len()
            || expressions.iter().zip(keys).any(|(expression, key)| {
                let expected = if *key == "organization_id" {
                    "organization_id".into()
                } else {
                    format!("context->'_marty_oidc_authentication_v1'->>'{key}'")
                };
                oidc_index_expression(expression) != expected
            })
            || predicate.as_deref().map(oidc_index_expression).as_deref()
                != Some("context?'_marty_oidc_authentication_v1'")
        {
            return Err(incompatible(
                "Managed OIDC admission uniqueness has an incompatible shape",
            ));
        }
    }
    let authentication_composition: bool = sqlx::query_scalar(
        "SELECT to_regclass('flow_service.authentication_compositions') IS NOT NULL
         AND to_regclass('flow_service.authentication_credential_children') IS NOT NULL
         AND to_regclass('flow_service.authentication_approvals') IS NOT NULL
         AND EXISTS (SELECT 1 FROM flow_service.rust_schema_versions
             WHERE version='rust_flow_authentication_composition_0011')
         AND EXISTS (SELECT 1 FROM flow_service.rust_schema_versions
             WHERE version='rust_flow_authentication_approval_0012')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !authentication_composition {
        return Err(incompatible(
            "Authentication composition and approval migrations are missing",
        ));
    }
    let approval_constraints: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint WHERE conrelid=to_regclass('flow_service.authentication_approvals')
         AND convalidated AND conname IN ('authentication_approval_lifetime','authentication_approval_decision','authentication_approval_state')",
    ).fetch_one(&mut *connection).await?;
    let approval_guard: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_trigger t
         JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_namespace n ON n.oid=p.pronamespace
         WHERE t.tgrelid=to_regclass('flow_service.authentication_approvals')
           AND t.tgname='authentication_approval_mutation_guard' AND t.tgtype=19
           AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
           AND n.nspname='flow_service' AND p.proname='guard_authentication_approval_mutation'
           AND NOT p.prosecdef)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if approval_constraints != 3 || !approval_guard {
        return Err(incompatible(
            "Authentication approval lifetime, decision or immutable transition guards are missing",
        ));
    }
    let issuer_grants: bool = sqlx::query_scalar(
        "SELECT to_regclass('flow_service.oidc_issuer_grants') IS NOT NULL
         AND EXISTS (SELECT 1 FROM flow_service.rust_schema_versions WHERE version='rust_flow_oidc_issuer_grants_0013')",
    ).fetch_one(&mut *connection).await?;
    if !issuer_grants {
        return Err(incompatible("OIDC issuer grant migration is missing"));
    }
    for (name, expected) in [
        ("oidc_issuer_grant_instance_key", "UNIQUE (instance_id)"),
        ("oidc_issuer_grant_scope_key", "UNIQUE (scope_digest)"),
        (
            "oidc_issuer_grant_nonce_session_key",
            "UNIQUE (organization_id, application_id, client_id, authenticated_client_session_digest, user_session_digest, nonce_digest)",
        ),
    ] {
        let definition: Option<String> = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conrelid=to_regclass('flow_service.oidc_issuer_grants') AND conname=$1 AND contype='u' AND convalidated",
        ).bind(name).fetch_optional(&mut *connection).await?;
        if definition.as_deref() != Some(expected) {
            return Err(incompatible(
                "OIDC issuer grant scope, original instance or nonce uniqueness is missing",
            ));
        }
    }
    let issuer_guards: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
         WHERE t.tgrelid=to_regclass('flow_service.oidc_issuer_grants')
           AND ((t.tgname='oidc_issuer_grants_immutable' AND t.tgtype=27)
             OR (t.tgname='oidc_issuer_grants_no_truncate' AND t.tgtype=34))
           AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgqual IS NULL
           AND t.tgnargs=0 AND t.tgattr=''::int2vector
           AND t.tgfoid=to_regprocedure('flow_service.reject_oidc_issuer_grant_mutation()')
           AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]",
    )
    .fetch_one(&mut *connection)
    .await?;
    let issuer_lifetime: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('flow_service.oidc_issuer_grants')
         AND conname='oidc_issuer_grant_initial_lifetime' AND contype='c' AND convalidated)",
    ).fetch_one(&mut *connection).await?;
    if issuer_guards != 2 || !issuer_lifetime {
        return Err(incompatible(
            "OIDC issuer grant immutable history or initial lifetime guard is missing",
        ));
    }
    let credential_method: bool = sqlx::query_scalar(
        "SELECT to_regclass('flow_service.oidc_credential_children') IS NOT NULL
         AND EXISTS (SELECT 1 FROM flow_service.rust_schema_versions WHERE version='rust_flow_oidc_credential_method_0014')",
    ).fetch_one(&mut *connection).await?;
    if !credential_method {
        return Err(incompatible("OIDC credential method migration is missing"));
    }
    let credential_unique: Option<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=to_regclass('flow_service.oidc_credential_children')
         AND conname='oidc_credential_child_instance_key' AND contype='u' AND convalidated",
    ).fetch_optional(&mut *connection).await?;
    let credential_constraints: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint WHERE conrelid=to_regclass('flow_service.oidc_credential_children')
         AND conname IN ('oidc_credential_child_distinct','oidc_credential_child_lifetime',
             'oidc_credential_child_consumption','oidc_credential_child_cancellation') AND contype='c' AND convalidated",
    ).fetch_one(&mut *connection).await?;
    let credential_guards: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
         WHERE t.tgrelid=to_regclass('flow_service.oidc_credential_children')
           AND ((t.tgname='oidc_credential_child_mutation_guard' AND t.tgtype=27)
             OR (t.tgname='oidc_credential_child_no_truncate' AND t.tgtype=34))
           AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgqual IS NULL
           AND t.tgnargs=0 AND t.tgattr=''::int2vector
           AND t.tgfoid=to_regprocedure('flow_service.guard_oidc_credential_child_mutation()')
           AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]",
    )
    .fetch_one(&mut *connection)
    .await?;
    if credential_unique.as_deref() != Some("UNIQUE (child_instance_id)")
        || credential_constraints != 4
        || credential_guards != 2
    {
        return Err(incompatible(
            "OIDC credential child uniqueness, lifetime or immutable consumption guards are missing",
        ));
    }
    let retention_version: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM flow_service.rust_schema_versions WHERE version='rust_flow_public_retention_0001')")
        .fetch_one(&mut *connection).await?;
    if !retention_version {
        return Err(incompatible(
            "Public verification retention migration is missing",
        ));
    }
    let delegated_version: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM flow_service.rust_schema_versions WHERE version='rust_flow_delegated_use_0005')")
        .fetch_one(&mut *connection).await?;
    if !delegated_version {
        return Err(incompatible("Delegated-use retention migration is missing"));
    }
    let delegated_guards: i64 = sqlx::query_scalar(
        "WITH expected(table_name,trigger_name,function_name,trigger_type,deferred) AS (
           SELECT name,name||'_immutable','reject_delegated_use_mutation',27,false FROM unnest(ARRAY[
             'delegated_use_storage_identity','delegated_challenge_bindings','delegated_proof_submissions','delegated_use_consumptions']) name
           UNION ALL SELECT name,name||'_no_truncate','reject_delegated_use_mutation',34,false FROM unnest(ARRAY[
             'delegated_use_storage_identity','delegated_challenge_bindings','delegated_proof_submissions','delegated_use_consumptions']) name
           UNION ALL VALUES
             ('delegated_challenge_bindings','delegated_challenge_binding_guard','guard_delegated_challenge_binding',7,false),
             ('delegated_proof_submissions','delegated_proof_submission_guard','guard_delegated_proof_submission',7,false),
             ('delegated_challenge_bindings','delegated_challenge_commit','check_delegated_use_commit',5,true),
             ('delegated_use_consumptions','delegated_consumption_commit','check_delegated_use_commit',5,true),
             ('flow_instances','delegated_flow_mutation_guard','guard_delegated_flow_mutation',25,true)
         ) SELECT count(*) FROM expected e JOIN pg_trigger t
           ON t.tgrelid=to_regclass('flow_service.'||e.table_name) AND t.tgname=e.trigger_name
         JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_language l ON l.oid=p.prolang
         WHERE NOT t.tgisinternal AND t.tgenabled='O' AND t.tgqual IS NULL AND t.tgtype=e.trigger_type
           AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgdeferrable=e.deferred AND t.tginitdeferred=e.deferred
           AND (t.tgconstraint<>0)=e.deferred AND t.tgfoid=to_regprocedure('flow_service.'||e.function_name||'()')
           AND NOT p.prosecdef AND p.prorettype='trigger'::regtype AND p.prokind='f'
           AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]",
    ).fetch_one(&mut *connection).await?;
    if delegated_guards != 13 {
        return Err(incompatible(
            "Delegated-use immutable/commit guards are missing",
        ));
    }
    crate::delegation_use_ingress::validate_delegated_use_ingress_connection(connection)
        .await
        .map_err(|_| incompatible("Delegated-use ingress schema or guards are missing"))?;
    let seed: Option<String> = sqlx::query_scalar(
        "SELECT version FROM flow_service.rust_seed_versions \
         WHERE version='rust_flow_seed_0001'",
    )
    .fetch_optional(&mut *connection)
    .await?;
    if seed.as_deref() != Some("rust_flow_seed_0001") {
        return Err(incompatible("Rust seed head is missing"));
    }
    let seeded_definitions = sqlx::query_scalar::<_, String>(
        "SELECT id FROM flow_service.flow_definitions WHERE id IN (
           '71000000-0000-0000-0000-000000000001',
           '72000000-0000-0000-0000-000000000010',
           '72000000-0000-0000-0000-000000000040')",
    )
    .fetch_all(&mut *connection)
    .await?;
    for expected in [
        "71000000-0000-0000-0000-000000000001",
        "72000000-0000-0000-0000-000000000010",
        "72000000-0000-0000-0000-000000000040",
    ] {
        if !seeded_definitions.iter().any(|id| id == expected) {
            return Err(incompatible("Rust seeded flow definition is missing"));
        }
    }
    let bootstrap: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM flow_service.flow_instances
         WHERE id='71000000-0000-0000-0000-000000000101'
           AND flow_definition_id='71000000-0000-0000-0000-000000000001')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !bootstrap {
        return Err(incompatible("Rust bootstrap flow instance is missing"));
    }

    let expected = [
        ("oidc_credential_children", "child_instance_id"),
        ("oidc_credential_children", "binding_digest"),
        ("oidc_credential_children", "parent_scope_digest"),
        ("oidc_credential_children", "request_projection"),
        ("oidc_credential_children", "subject_id"),
        ("oidc_credential_children", "receipt_digest"),
        ("oidc_credential_children", "consumed_at"),
        ("oidc_credential_children", "valid_until"),
        ("oidc_credential_children", "nonce_consumed_at"),
        ("oidc_credential_children", "nonce_retained_until"),
        ("oidc_credential_children", "cancelled_at"),
        ("oidc_issuer_grants", "authentication_session_digest"),
        ("oidc_issuer_grants", "authenticated_client_session_digest"),
        ("oidc_issuer_grants", "user_session_digest"),
        ("oidc_issuer_grants", "nonce_digest"),
        ("oidc_issuer_grants", "base_completion_digest"),
        ("oidc_issuer_grants", "scope_digest"),
        ("oidc_issuer_grants", "provider_registration"),
        ("oidc_issuer_grants", "challenge_expires_at"),
        ("authentication_compositions", "authentication_instance_id"),
        ("authentication_compositions", "definition_snapshot"),
        ("authentication_credential_children", "child_instance_id"),
        ("authentication_credential_children", "receipt_digest"),
        ("authentication_credential_children", "valid_until"),
        ("authentication_approvals", "parent_scope_digest"),
        ("authentication_approvals", "policy_digest"),
        ("authentication_approvals", "revision"),
        ("authentication_approvals", "consumed_at"),
        (
            "application_flow_bindings",
            "composition_definition_snapshot",
        ),
        ("installer_auth_bootstrap_receipts", "request_digest"),
        ("installer_auth_bootstrap_receipts", "binding_snapshot"),
        ("installer_auth_bootstrap_receipts", "rolled_back"),
        ("application_flow_bindings", "definition_snapshot"),
        ("application_flow_bindings", "policy_configuration_digest"),
        (
            "application_flow_bindings",
            "dependency_configuration_digest",
        ),
        ("flow_definitions", "retry_cooldown_minutes"),
        ("flow_instances", "state_history"),
        ("flow_instance_artifacts", "credential_offer_uris"),
        ("flow_callback_outbox", "native_job_id"),
        ("public_verification_receipts", "instance_id"),
        ("public_verification_receipts", "payload_delete_after"),
        ("public_verification_receipts", "receipt_delete_after"),
        ("flow_application_event_receipts", "payload_sha256"),
        ("physical_start_intents", "request_hash"),
        ("physical_start_intents", "definition_snapshot"),
        ("physical_start_intents", "initial_actor"),
        ("physical_start_intents", "original_deadline_at"),
        ("physical_start_intents", "key_source"),
        ("delegated_use_storage_identity", "storage_id"),
        ("delegated_challenge_bindings", "instance_snapshot"),
        ("delegated_proof_submissions", "proof_digest"),
        ("delegated_use_consumptions", "receipt_digest"),
    ];
    let rows = sqlx::query(
        "SELECT table_name, column_name FROM information_schema.columns \
         WHERE table_schema='flow_service'",
    )
    .fetch_all(&mut *connection)
    .await?;
    for (table, column) in expected {
        if !rows.iter().any(|row| {
            row.get::<String, _>("table_name") == table
                && row.get::<String, _>("column_name") == column
        }) {
            return Err(incompatible(&format!("{table}.{column} is missing")));
        }
    }
    let acl_guard_shape: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM pg_proc AS procedure
           JOIN pg_namespace AS namespace ON namespace.oid=procedure.pronamespace
           JOIN pg_language AS language ON language.oid=procedure.prolang
           WHERE namespace.nspname='flow_service'
             AND procedure.proname='physical_start_acl_ready'
             AND procedure.pronargs=0 AND procedure.prorettype='boolean'::regtype
             AND language.lanname='sql' AND NOT procedure.prosecdef)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !acl_guard_shape {
        return Err(incompatible("Physical start ACL guard is missing"));
    }
    let fenced_app: bool = sqlx::query_scalar(
        "SELECT current_user='marty' AND EXISTS (
           SELECT 1 FROM pg_namespace WHERE nspname='passport_cutover')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if fenced_app {
        let acl_ready: bool = sqlx::query_scalar("SELECT flow_service.physical_start_acl_ready()")
            .fetch_one(&mut *connection)
            .await?;
        if !acl_ready {
            return Err(incompatible(
                "Fenced physical start intent access is incomplete",
            ));
        }
    }
    for (table, key) in [
        (
            "flow_service.oidc_credential_children",
            "parent_instance_id",
        ),
        ("flow_service.oidc_issuer_grants", "grant_id"),
        (
            "flow_service.authentication_compositions",
            "parent_instance_id",
        ),
        (
            "flow_service.authentication_credential_children",
            "parent_instance_id",
        ),
        (
            "flow_service.authentication_approvals",
            "parent_instance_id",
        ),
        (
            "flow_service.application_flow_bindings",
            "organization_id, application_id",
        ),
        ("flow_service.delegated_challenge_bindings", "challenge_id"),
        ("flow_service.delegated_proof_submissions", "submission_id"),
        ("flow_service.delegated_use_consumptions", "challenge_id"),
        ("flow_service.flow_nonce_consumptions", "nonce_digest"),
        ("flow_service.public_verification_receipts", "instance_id"),
        (
            "flow_service.physical_start_intents",
            "organization_id, key_hash",
        ),
        (
            "flow_service.flow_application_event_receipts",
            "event_id_sha256",
        ),
    ] {
        let definition: Option<String> = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conrelid=to_regclass($1) AND contype='p' AND convalidated",
        )
        .bind(table)
        .fetch_optional(&mut *connection)
        .await?;
        let expected_definition = format!("PRIMARY KEY ({key})");
        if definition.as_deref() != Some(expected_definition.as_str()) {
            return Err(incompatible("Rust Flow replay primary key is missing"));
        }
    }
    for (table, keys) in [
        (
            "flow_service.delegated_challenge_bindings",
            "organization_id, verifier_id, nonce_digest",
        ),
        (
            "flow_service.delegated_proof_submissions",
            "challenge_id, proof_digest",
        ),
        (
            "flow_service.delegated_use_consumptions",
            "proof_submission_id",
        ),
    ] {
        let present: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_constraint c JOIN pg_index i ON i.indexrelid=c.conindid
             WHERE c.conrelid=to_regclass($1) AND c.contype='u' AND c.convalidated AND NOT c.condeferrable
               AND pg_get_constraintdef(c.oid)=$2 AND i.indisunique AND i.indisvalid AND i.indisready
               AND i.indpred IS NULL AND i.indexprs IS NULL)",
        ).bind(table).bind(format!("UNIQUE ({keys})")).fetch_one(&mut *connection).await?;
        if !present {
            return Err(incompatible("Delegated-use replay uniqueness is missing"));
        }
    }
    for (index, table, first_key, second_key) in [
        (
            "flow_service.ux_flow_instances_org_application_flow_key",
            "flow_service.flow_instances",
            "organization_id",
            Some("application_flow_key_hash"),
        ),
        (
            "flow_service.ux_flow_instance_artifacts_issuance_transaction_id",
            "flow_service.flow_instance_artifacts",
            "issuance_transaction_id",
            None,
        ),
    ] {
        let shape = sqlx::query(
            "SELECT indisunique, indisvalid, indisready, indnkeyatts, indnatts,
                    pg_get_indexdef(indexrelid, 1, false) AS first_key,
                    pg_get_indexdef(indexrelid, 2, false) AS second_key,
                    pg_get_expr(indpred, indrelid) AS predicate
             FROM pg_index
             WHERE indexrelid=to_regclass($1) AND indrelid=to_regclass($2)",
        )
        .bind(index)
        .bind(table)
        .fetch_optional(&mut *connection)
        .await?;
        let Some(shape) = shape else {
            return Err(incompatible("Rust Flow unique index is missing"));
        };
        if !shape.try_get::<bool, _>("indisunique")?
            || !shape.try_get::<bool, _>("indisvalid")?
            || !shape.try_get::<bool, _>("indisready")?
            || shape.try_get::<i16, _>("indnkeyatts")? != if second_key.is_some() { 2 } else { 1 }
            || shape.try_get::<i16, _>("indnatts")? != if second_key.is_some() { 2 } else { 1 }
            || shape.try_get::<String, _>("first_key")? != first_key
            || shape
                .try_get::<Option<String>, _>("second_key")?
                .as_deref()
                .filter(|value| !value.is_empty())
                != second_key
            || shape.try_get::<Option<String>, _>("predicate")?.is_some()
        {
            return Err(incompatible("Rust Flow unique index is incompatible"));
        }
    }
    Ok(())
}

// PostgreSQL's catalog renderer inserts harmless casts and parentheses around
// these two fixed JSON index expressions. All operators, keys and predicates
// still have to match the checked-in admission indexes exactly.
fn oidc_index_expression(value: &str) -> String {
    value
        .replace("::jsonb", "")
        .replace("::text", "")
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && !matches!(*character, '(' | ')'))
        .collect()
}

fn incompatible(message: &str) -> FlowMigrationError {
    FlowMigrationError::Incompatible(message.into())
}

/// Verify only the exact lock helpers required by the internal use writer.
/// This reads metadata through a restricted Flow connection and changes no data.
pub async fn validate_delegated_use_lock_schema(pool: &PgPool) -> Result<(), FlowMigrationError> {
    let mut connection = pool.acquire().await?;
    validate_delegated_use_lock_helpers(&mut connection).await
}

async fn validate_delegated_use_lock_helpers(
    connection: &mut sqlx::PgConnection,
) -> Result<(), FlowMigrationError> {
    let migration = include_str!("../migrations/0007_delegated_use_locks.sql");
    let marker: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM flow_service.rust_schema_versions WHERE version='rust_flow_delegated_use_locks_0007')")
        .fetch_one(&mut *connection).await?;
    if !marker {
        return Err(incompatible(
            "delegated-use serving lock migration is missing",
        ));
    }
    for (name, signature, table) in [
        (
            "lock_delegated_use_definition",
            "text,text",
            "flow_definitions",
        ),
        (
            "lock_delegated_use_proof",
            "uuid,uuid,uuid",
            "delegated_proof_submissions",
        ),
    ] {
        let marker = format!("CREATE OR REPLACE FUNCTION flow_service.{name}(");
        let expected = migration
            .split_once(&marker)
            .and_then(|(_, rest)| rest.split_once("AS $lock$"))
            .and_then(|(_, rest)| rest.split_once("$lock$;"))
            .map(|(body, _)| body)
            .ok_or_else(|| incompatible("delegated-use lock helper definition is missing"))?;
        let valid: bool = sqlx::query_scalar(
            "SELECT EXISTS(
          SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
          JOIN pg_language l ON l.oid=p.prolang JOIN pg_class t ON t.oid=to_regclass($3)
          WHERE p.oid=to_regprocedure($1) AND p.prosrc=$2 AND p.prosecdef
            AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
            AND p.proretset AND NOT p.proisstrict AND p.pronargdefaults=0
            AND p.prorettype=t.reltype AND l.lanname='sql'
            AND p.proconfig=ARRAY['search_path=pg_catalog']::TEXT[]
            AND p.proowner=n.nspowner AND t.relowner=n.nspowner
            AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                           WHERE a.grantee=0 AND a.privilege_type='EXECUTE'))",
        )
        .bind(format!("flow_service.{name}({signature})"))
        .bind(expected)
        .bind(format!("flow_service.{table}"))
        .fetch_one(&mut *connection)
        .await?;
        if !valid {
            return Err(incompatible("delegated-use lock helper changed"));
        }
    }
    Ok(())
}
