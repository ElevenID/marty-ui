use sqlx::{PgConnection, PgPool, Row};
use thiserror::Error;

const MIGRATION_VERSION: &str = "rust_organization_0001";
pub(crate) const ADVISORY_LOCK_ID: i64 = 718_431_212;

#[derive(Debug, Error)]
pub enum OrganizationMigrationError {
    #[error("ORGANIZATION.MIGRATION_DATABASE: {0}")]
    Database(#[from] sqlx::Error),
    #[error("ORGANIZATION.MIGRATION_INCOMPATIBLE: {0}")]
    Incompatible(String),
}

pub async fn migrate_organization_schema(pool: &PgPool) -> Result<(), OrganizationMigrationError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ADVISORY_LOCK_ID)
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!("../migrations/0001_organization_schema.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0002_offline_audit_receipts.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!("../migrations/0003_agent_directory.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0004_managed_agent_enrollment.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!("../migrations/0005_machine_registry.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0006_machine_authorization_policy.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!("../migrations/0007_machine_use_access.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!("../migrations/0008_delegation_use_policy.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!("../migrations/0009_oidc_identity_links.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!("../migrations/0010_identity_lifecycle.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0011_installer_auth_bootstrap.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    validate_connection(&mut transaction).await?;

    // Keep the directory extension after all core identity migrations,
    // under the same advisory lock and atomic schema transaction.
    for migration in [
        include_str!("../migrations/0012_midpoint_shadow_mapping.sql"),
        include_str!("../migrations/0016_midpoint_role_mapping.sql"),
        include_str!("../migrations/0017_midpoint_directory_bindings.sql"),
        include_str!("../migrations/0018_retire_join_codes.sql"),
        include_str!("../migrations/0019_retire_midpoint_approval_copies.sql"),
        include_str!("../migrations/0020_retire_midpoint_local_admission.sql"),
        include_str!("../migrations/0021_service_permission_limit.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&mut *transaction).await?;
    }
    validate_midpoint_schema(&mut transaction).await?;
    transaction.commit().await?;
    Ok(())
}

pub async fn validate_organization_schema(pool: &PgPool) -> Result<(), OrganizationMigrationError> {
    let mut connection = pool.acquire().await?;
    validate_connection(&mut connection).await?;
    validate_midpoint_schema(&mut connection).await
}

pub(crate) async fn validate_connection(
    connection: &mut PgConnection,
) -> Result<(), OrganizationMigrationError> {
    let version: Option<String> = sqlx::query_scalar(
        "SELECT version FROM organization_service.rust_schema_versions WHERE version=$1",
    )
    .bind(MIGRATION_VERSION)
    .fetch_optional(&mut *connection)
    .await?;
    if version.as_deref() != Some(MIGRATION_VERSION) {
        return Err(incompatible("Rust migration head is missing"));
    }

    let expected_tables = [
        "organizations",
        "members",
        "oidc_identity_links",
        "oidc_ownership_evidence",
        "api_keys",
        "console_context_preferences",
        "permissions",
        "roles",
        "role_permissions",
        "member_roles",
        "policy_sets",
        "audit_events",
        "agent_identities",
        "agent_identity_keys",
        "agent_identity_history",
        "agent_enrollment_challenges",
        "agent_enrollment_outcomes",
        "agent_enrollment_invalidations",
    ];
    let expected_columns = [
        ("organizations", "owner_id"),
        ("organizations", "plan"),
        ("members", "user_id"),
        ("api_keys", "scope_type"),
        ("api_keys", "deployment_profile_id"),
        ("api_keys", "enabled"),
        ("api_keys", "updated_at"),
        ("roles", "is_default_for_new_members"),
        ("policy_sets", "cedar_schema_version"),
        ("audit_events", "metadata"),
    ];
    validate_inventory(connection, &expected_tables, &expected_columns).await?;
    let offline_indexes: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_index i ON i.indexrelid=c.oid WHERE n.nspname='organization_service' AND i.indrelid='organization_service.audit_events'::regclass AND i.indisunique AND i.indisvalid AND i.indnkeyatts=2 AND i.indpred IS NOT NULL",
    ).fetch_all(&mut *connection).await?;
    for required in [
        "uq_offline_audit_organization_event",
        "uq_offline_audit_organization_verification",
    ] {
        if !offline_indexes.iter().any(|index| index == required) {
            return Err(incompatible(&format!(
                "offline audit index {required} is missing"
            )));
        }
    }
    let agent_version: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM organization_service.rust_schema_versions WHERE version='rust_organization_agent_directory_0003')",
    ).fetch_one(&mut *connection).await?;
    // A matching trigger name does not establish its protected operations or
    // execution timing. In particular, inventory completeness must run at commit
    // and must be bound to the reviewed function, not an unrelated trigger.
    // pg_trigger.tgtype uses ROW=1, BEFORE=2, INSERT=4, DELETE=8, UPDATE=16,
    // TRUNCATE=32. These explicit shapes match migration 0003.
    let agent_guards: i64 = sqlx::query_scalar(
        "WITH expected(table_name, trigger_name, function_name, trigger_type, deferred) AS (VALUES
            ('agent_identities','agent_identity_guard','guard_agent_identity',23,false),
            ('agent_identities','agent_identity_no_removal','reject_agent_directory_mutation',42,false),
            ('agent_identities','agent_identity_complete','check_agent_inventory_complete',21,true),
            ('agent_identity_keys','agent_key_guard','guard_agent_key',23,false),
            ('agent_identity_keys','agent_key_no_removal','reject_agent_directory_mutation',42,false),
            ('agent_identity_keys','agent_keys_complete','check_agent_inventory_complete',21,true),
            ('agent_identity_history','agent_history_guard','guard_agent_history',7,false),
            ('agent_identity_history','agent_history_immutable','reject_agent_directory_mutation',58,false)
         )
         SELECT count(*) FROM expected e
         JOIN pg_trigger t ON t.tgrelid=to_regclass('organization_service.' || e.table_name)
             AND t.tgname=e.trigger_name
         JOIN pg_proc p ON p.oid=t.tgfoid
         JOIN pg_language l ON l.oid=p.prolang
         WHERE NOT t.tgisinternal AND t.tgenabled='O' AND t.tgqual IS NULL
             AND t.tgtype=e.trigger_type AND t.tgnargs=0 AND t.tgattr=''::int2vector
             AND t.tgdeferrable=e.deferred AND t.tginitdeferred=e.deferred
             AND (t.tgconstraint<>0)=e.deferred
             AND t.tgfoid=to_regprocedure('organization_service.' || e.function_name || '()')
             AND NOT p.prosecdef AND p.prorettype='trigger'::regtype AND p.prokind='f'
             AND l.lanname='plpgsql'
             AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]",
    ).fetch_one(&mut *connection).await?;
    let active_key_index: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_index i
            JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam
            WHERE i.indexrelid=to_regclass('organization_service.agent_identity_one_active_key')
                AND i.indrelid='organization_service.agent_identity_keys'::regclass
                AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive
                AND NOT i.indisexclusion AND i.indnkeyatts=2 AND i.indnatts=2
                AND i.indexprs IS NULL AND am.amname='btree'
                AND pg_get_indexdef(i.indexrelid,1,true)='organization_id'
                AND pg_get_indexdef(i.indexrelid,2,true)='agent_id'
                AND pg_get_expr(i.indpred,i.indrelid)='(status = ''ACTIVE''::text)')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !agent_version || agent_guards != 8 || !active_key_index {
        return Err(incompatible(
            "agent directory migration or lifecycle guards are missing",
        ));
    }
    let enrollment_version: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM organization_service.rust_schema_versions WHERE version='rust_organization_managed_enrollment_0004')",
    ).fetch_one(&mut *connection).await?;
    let enrollment_guards: i64 = sqlx::query_scalar(
        "WITH expected(table_name,trigger_name,function_name,trigger_type,deferred) AS (VALUES
            ('agent_enrollment_challenges','agent_enrollment_challenge_guard','guard_agent_enrollment_challenge',7,false),
            ('agent_enrollment_challenges','agent_enrollment_challenge_immutable','reject_agent_directory_mutation',58,false),
            ('agent_enrollment_challenges','agent_enrollment_challenge_commit','check_agent_enrollment_commit',5,true),
            ('agent_enrollment_outcomes','agent_enrollment_outcome_guard','guard_agent_enrollment_outcome',7,false),
            ('agent_enrollment_outcomes','agent_enrollment_outcome_immutable','reject_agent_directory_mutation',58,false),
            ('agent_enrollment_outcomes','agent_enrollment_outcome_commit','check_agent_enrollment_commit',5,true),
            ('agent_enrollment_invalidations','agent_enrollment_invalidation_guard','guard_agent_enrollment_invalidation',7,false),
            ('agent_enrollment_invalidations','agent_enrollment_invalidation_immutable','reject_agent_directory_mutation',58,false)
        ) SELECT count(*) FROM expected e
          JOIN pg_trigger t ON t.tgrelid=to_regclass('organization_service.'||e.table_name) AND t.tgname=e.trigger_name
          JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_language l ON l.oid=p.prolang
          WHERE NOT t.tgisinternal AND t.tgenabled='O' AND t.tgqual IS NULL AND t.tgtype=e.trigger_type
            AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgdeferrable=e.deferred AND t.tginitdeferred=e.deferred
            AND (t.tgconstraint<>0)=e.deferred
            AND t.tgfoid=to_regprocedure('organization_service.'||e.function_name||'()')
            AND NOT p.prosecdef AND p.prorettype='trigger'::regtype AND p.prokind='f'
            AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]",
    ).fetch_one(&mut *connection).await?;
    if !enrollment_version || enrollment_guards != 8 {
        return Err(incompatible(
            "managed enrollment retention or commit guards are missing",
        ));
    }
    crate::machine_registry::validate_schema(connection)
        .await
        .map_err(|_| incompatible("full machine registry schema or guards are missing"))?;
    crate::machine_authorization::validate_machine_authorization_schema(connection)
        .await
        .map_err(|_| incompatible("machine authorization policy schema or guards are missing"))?;
    crate::machine_use_access::validate_machine_use_access_schema(connection)
        .await
        .map_err(|_| incompatible("machine use access schema or guards are missing"))?;
    crate::delegation_use_policy::validate_delegation_use_policy_schema(connection)
        .await
        .map_err(|_| incompatible("delegation use policy schema or guards are missing"))?;
    let oidc_links_valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM organization_service.rust_schema_versions
                       WHERE version='rust_organization_oidc_identity_links_0009')
           AND EXISTS(SELECT 1 FROM pg_constraint
                      WHERE conrelid='organization_service.oidc_identity_links'::regclass
                        AND conname='oidc_identity_links_pkey' AND contype='p' AND convalidated)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !oidc_links_valid {
        return Err(incompatible(
            "OIDC identity link schema or unique key is missing",
        ));
    }
    crate::identity_lifecycle::validate_schema(connection)
        .await
        .map_err(|_| incompatible("identity lifecycle evidence schema or guards are missing"))?;
    crate::installer_auth_bootstrap::validate_schema(connection)
        .await
        .map_err(|_| {
            incompatible("installer administrator ownership schema or keys are missing")
        })?;
    Ok(())
}

async fn validate_midpoint_schema(
    connection: &mut PgConnection,
) -> Result<(), OrganizationMigrationError> {
    let expected_tables = ["midpoint_object_mappings", "midpoint_directory_bindings"];
    let expected_columns = [
        ("api_keys", "service_permission_limit"),
        ("midpoint_object_mappings", "instance_id"),
        ("midpoint_object_mappings", "remote_oid"),
        ("midpoint_object_mappings", "organization_id"),
        ("midpoint_object_mappings", "principal_id"),
        ("midpoint_object_mappings", "role_id"),
        ("midpoint_object_mappings", "role_organization_id"),
        ("midpoint_directory_bindings", "organization_id"),
        ("midpoint_directory_bindings", "instance_id"),
    ];
    validate_inventory(connection, &expected_tables, &expected_columns).await?;
    let mapping_guards: bool = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_constraint
          WHERE conrelid='organization_service.midpoint_object_mappings'::regclass
            AND convalidated AND NOT condeferrable
            AND (conname,contype) IN (('midpoint_object_kind','c'),
                ('midpoint_unique_role','u'),('midpoint_role_scope','f')))=3
          AND EXISTS (SELECT 1 FROM pg_trigger
            WHERE tgrelid='organization_service.midpoint_object_mappings'::regclass
              AND tgname='midpoint_mapping_immutable' AND tgtype=58 AND tgenabled='O'
              AND tgfoid=to_regprocedure('organization_service.reject_midpoint_mapping_mutation()'))
          AND EXISTS (SELECT 1 FROM pg_constraint
            WHERE conrelid='organization_service.midpoint_directory_bindings'::regclass
              AND confrelid='organization_service.midpoint_object_mappings'::regclass
              AND conname='midpoint_directory_scope' AND contype='f'
              AND convalidated AND NOT condeferrable)
          AND EXISTS (SELECT 1 FROM pg_trigger
            WHERE tgrelid='organization_service.midpoint_directory_bindings'::regclass
              AND tgname='midpoint_directory_immutable' AND tgtype=58 AND tgenabled='O'
              AND tgqual IS NULL AND tgnargs=0
              AND tgfoid=to_regprocedure('organization_service.reject_midpoint_mapping_mutation()'))",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !mapping_guards {
        return Err(incompatible("midPoint mapping guards are missing"));
    }
    // Only historical installations with retained evidence need these guards.
    let retained: bool = sqlx::query_scalar(
        "SELECT to_regclass('organization_service.midpoint_revocation_intents') IS NOT NULL
         OR EXISTS (SELECT FROM organization_service.rust_schema_versions
                    WHERE version='rust_organization_midpoint_retained_fences_0019')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !retained {
        return Ok(());
    }
    validate_retained_revocations(connection).await
}

async fn validate_retained_revocations(
    connection: &mut PgConnection,
) -> Result<(), OrganizationMigrationError> {
    let expected_tables = [
        "midpoint_revocation_intents",
        "midpoint_revocation_plans",
        "midpoint_revocation_readbacks",
        "midpoint_native_case_bindings",
    ];
    let expected_columns = [
        ("midpoint_revocation_intents", "operation_id"),
        ("midpoint_revocation_intents", "member_id"),
        ("midpoint_revocation_intents", "local_status"),
        ("midpoint_native_case_bindings", "case_oid"),
        ("midpoint_native_case_bindings", "work_item_id"),
        ("midpoint_native_case_bindings", "case_version"),
    ];
    validate_inventory(connection, &expected_tables, &expected_columns).await?;
    let midpoint_fence: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_constraint
            WHERE conrelid='organization_service.midpoint_revocation_intents'::regclass
              AND conname='midpoint_revocation_member_fence' AND contype='f'
              AND confrelid='organization_service.members'::regclass
              AND convalidated AND NOT condeferrable)
          AND (SELECT count(*) FROM pg_trigger
               WHERE NOT tgisinternal AND tgenabled='O' AND (
                   (tgrelid='organization_service.member_roles'::regclass
                     AND tgname='midpoint_fenced_member_role' AND tgtype=23)
                   OR (tgrelid='organization_service.midpoint_revocation_intents'::regclass
                     AND ((tgname='midpoint_revocation_intent_guard' AND tgtype=7)
                       OR (tgname='midpoint_revocation_intent_immutable' AND tgtype=58)))
               ))=3",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !midpoint_fence {
        return Err(incompatible("midPoint revocation fence is missing"));
    }
    let case_guards: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger
         WHERE tgrelid='organization_service.midpoint_native_case_bindings'::regclass
           AND NOT tgisinternal AND tgenabled='O' AND tgqual IS NULL AND tgnargs=0
           AND ((tgname='midpoint_native_case_binding_guard' AND tgtype=7
                 AND tgfoid=to_regprocedure('organization_service.guard_midpoint_native_case_binding()'))
             OR (tgname='midpoint_native_case_binding_immutable' AND tgtype=58
                 AND tgfoid=to_regprocedure('organization_service.reject_midpoint_mapping_mutation()')))",
    )
    .fetch_one(&mut *connection)
    .await?;
    if case_guards != 2 {
        return Err(incompatible("midPoint native case guards are missing"));
    }
    Ok(())
}

async fn validate_inventory(
    connection: &mut PgConnection,
    expected_tables: &[&str],
    expected_columns: &[(&str, &str)],
) -> Result<(), OrganizationMigrationError> {
    let table_rows = sqlx::query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema='organization_service'",
    )
    .fetch_all(&mut *connection)
    .await?;
    for &table in expected_tables {
        if !table_rows
            .iter()
            .any(|row| row.get::<String, _>("table_name") == table)
        {
            return Err(incompatible(&format!("table {table} is missing")));
        }
    }
    let column_rows = sqlx::query(
        "SELECT table_name, column_name FROM information_schema.columns \
         WHERE table_schema='organization_service'",
    )
    .fetch_all(&mut *connection)
    .await?;
    for &(table, column) in expected_columns {
        if !column_rows.iter().any(|row| {
            row.get::<String, _>("table_name") == table
                && row.get::<String, _>("column_name") == column
        }) {
            return Err(incompatible(&format!("{table}.{column} is missing")));
        }
    }
    Ok(())
}

fn incompatible(message: &str) -> OrganizationMigrationError {
    OrganizationMigrationError::Incompatible(message.to_owned())
}
