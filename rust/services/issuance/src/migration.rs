use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

const RUST_BASELINE_VERSION: &str = "issuance_service_baseline_v2";
const HISTORICAL_ALEMBIC_ERROR: &str =
    "historical issuance Alembic schema is unsupported; start with a fresh KMS-only database";
const BASE_CATALOG: &str = include_str!("../migrations/0000_issuance_service_catalog.json");
const NATIVE_MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_oid4vci_public_protocol",
        include_str!("../migrations/0001_oid4vci_public_protocol.sql"),
    ),
    (
        "0002_physical_document_jobs",
        include_str!("../migrations/0002_physical_document_jobs.sql"),
    ),
    (
        "0003_passport_bureau_provider_binding",
        include_str!("../migrations/0003_passport_bureau_provider_binding.sql"),
    ),
    (
        "0004_passport_submission_intent",
        include_str!("../migrations/0004_passport_submission_intent.sql"),
    ),
    (
        "0005_passport_submission_provenance",
        include_str!("../migrations/0005_passport_submission_provenance.sql"),
    ),
    (
        "0006_passport_beta_batch_identity",
        include_str!("../migrations/0006_passport_beta_batch_identity.sql"),
    ),
    (
        "0007_passport_beta_batch_provenance",
        include_str!("../migrations/0007_passport_beta_batch_provenance.sql"),
    ),
    (
        "0008_passport_beta_batch_wire_evidence",
        include_str!("../migrations/0008_passport_beta_batch_wire_evidence.sql"),
    ),
    (
        "0009_authenticated_mdoc_status_binding",
        include_str!("../migrations/0009_authenticated_mdoc_status_binding.sql"),
    ),
    (
        "0010_passport_start_idempotency",
        include_str!("../migrations/0010_passport_start_idempotency.sql"),
    ),
    (
        "0011_passport_administrative_cancellation",
        include_str!("../migrations/0011_passport_administrative_cancellation.sql"),
    ),
    (
        "0012_membership_achievement_criteria",
        include_str!("../migrations/0012_membership_achievement_criteria.sql"),
    ),
    (
        "0013_explicit_jwt_vc_profile",
        include_str!("../migrations/0013_explicit_jwt_vc_profile.sql"),
    ),
    (
        crate::external_observation_schema::JOURNAL_VERSION,
        crate::external_observation_schema::MIGRATION_SQL,
    ),
    (
        crate::external_observation_schema::VERSION,
        crate::external_observation_schema::LOCK_MIGRATION_SQL,
    ),
    (
        crate::application_ownership_schema::VERSION,
        crate::application_ownership::MIGRATION_SQL,
    ),
    (
        crate::external_association_schema::VERSION,
        crate::external_association::MIGRATION_SQL,
    ),
    (
        crate::verification_prerequisite::MIGRATION_VERSION,
        crate::verification_prerequisite::MIGRATION_SQL,
    ),
    (
        crate::external_observation_schema::MATERIALIZATION_VERSION,
        crate::external_observation_schema::MATERIALIZATION_MIGRATION_SQL,
    ),
    (
        crate::verification_prerequisite::TEMPLATE_LOCK_VERSION,
        crate::verification_prerequisite::TEMPLATE_LOCK_SQL,
    ),
    (
        "0021_issuer_key_binding",
        include_str!("../migrations/0021_issuer_key_binding.sql"),
    ),
];
const BASE_TABLES: &[&str] = &[
    "application_templates",
    "applications",
    "authorization_sessions",
    "credential_delivery_records",
    "evidence_fact_heads",
    "evidence_facts",
    "evidence_policy_reviews",
    "issuance_events",
    "issuance_transactions",
    "issued_credentials",
    "oid4vci_client_assertions",
    "oid4vci_ephemeral_capabilities",
    "oid4vci_registered_clients",
    "organization_integration_secrets",
    "physical_document_jobs",
];

/// The migration command needs only the tenant identity, not service credentials.
pub fn seed_organization_id(value: Option<&str>) -> Result<Uuid, sqlx::Error> {
    marty_service_runtime::config::trimmed_nonempty(value)
        .unwrap_or("00000000-0000-0000-0000-000000000001")
        .parse()
        .map_err(|_| sqlx::Error::Protocol("MARTY_ORG_ID is invalid".into()))
}

/// Claim the Rust-owned issuance schema under one database lock. A fresh
/// database receives the checked-in baseline; a Rust-owned database must have
/// its baseline ledger. Historical Alembic schemas are not supported.
pub async fn migrate_owned_schema(pool: &PgPool, organization_id: Uuid) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('issuance_schema_owner_v1', 0))")
        .execute(&mut *transaction)
        .await?;

    let has_schema: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'issuance_service')",
    )
    .fetch_one(&mut *transaction)
    .await?;
    // The shared db-migrate job pre-creates service namespaces before this
    // owner runs. An otherwise empty namespace is still a fresh database.
    let empty_schema: bool = if has_schema {
        sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'issuance_service')
                 AND NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'issuance_service')
                 AND NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = 'issuance_service')",
        )
        .fetch_one(&mut *transaction)
        .await?
    } else {
        true
    };
    if empty_schema {
        sqlx::raw_sql(include_str!(
            "../migrations/0000_issuance_service_baseline.sql"
        ))
        .execute(&mut *transaction)
        .await?;
        crate::migration_seed::seed_marty_application_templates(&mut transaction, organization_id)
            .await?;
    } else {
        let has_alembic: bool = sqlx::query_scalar(
            "SELECT to_regclass('issuance_service.alembic_version') IS NOT NULL",
        )
        .fetch_one(&mut *transaction)
        .await?;
        let has_ledger: bool = sqlx::query_scalar(
            "SELECT to_regclass('issuance_service.rust_schema_migrations') IS NOT NULL",
        )
        .fetch_one(&mut *transaction)
        .await?;
        if has_alembic {
            return Err(sqlx::Error::Protocol(HISTORICAL_ALEMBIC_ERROR.into()));
        }
        if !has_ledger {
            return Err(sqlx::Error::Protocol(
                "issuance schema has no Rust migration ledger".into(),
            ));
        }
        let baseline_claimed: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM issuance_service.rust_schema_migrations
                 WHERE version = $1)",
        )
        .bind(RUST_BASELINE_VERSION)
        .fetch_one(&mut *transaction)
        .await?;
        if !baseline_claimed {
            return Err(sqlx::Error::Protocol(
                "issuance schema requires baseline v2; legacy upgrade is not implemented; no data was changed".into(),
            ));
        }
    }

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS issuance_service.rust_schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )",
    )
    .execute(&mut *transaction)
    .await?;
    let existing_versions: Vec<String> =
        sqlx::query_scalar("SELECT version FROM issuance_service.rust_schema_migrations")
            .fetch_all(&mut *transaction)
            .await?;
    if existing_versions.iter().any(|version| {
        version != RUST_BASELINE_VERSION
            && !NATIVE_MIGRATIONS.iter().any(|(known, _)| version == known)
    }) {
        return Err(sqlx::Error::Protocol(format!(
            "unknown issuance Rust schema versions: {existing_versions:?}"
        )));
    }
    sqlx::query(
        "INSERT INTO issuance_service.rust_schema_migrations (version)
         VALUES ($1) ON CONFLICT (version) DO NOTHING",
    )
    .bind(RUST_BASELINE_VERSION)
    .execute(&mut *transaction)
    .await?;

    for &(version, migration) in NATIVE_MIGRATIONS {
        if existing_versions.iter().any(|applied| applied == version) {
            continue;
        }
        sqlx::raw_sql(migration).execute(&mut *transaction).await?;
        sqlx::query("INSERT INTO issuance_service.rust_schema_migrations (version) VALUES ($1)")
            .bind(version)
            .execute(&mut *transaction)
            .await?;
    }
    validate_base_tables(&mut transaction).await?;
    validate_issuer_key_binding_connection(&mut transaction).await?;
    validate_jwt_vc_profile_connection(&mut transaction).await?;
    crate::verification_prerequisite::validate_connection(&mut transaction).await?;
    crate::external_observation_schema::validate(&mut transaction).await?;
    crate::external_observation_schema::validate_materialization_locks(&mut transaction).await?;
    crate::application_ownership_schema::validate(&mut transaction).await?;
    crate::external_association_schema::validate(&mut transaction).await?;
    validate_oid4vci(&mut transaction).await?;
    validate_passport_connection(&mut transaction, PassportValidation::Migration).await?;
    transaction.commit().await
}

/// Verify the protected schema handoff as the application role. This path is
/// read-only so a fenced deployment never needs schema DDL privileges.
pub async fn verify_owned_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *transaction)
        .await?;
    let has_alembic: bool =
        sqlx::query_scalar("SELECT to_regclass('issuance_service.alembic_version') IS NOT NULL")
            .fetch_one(&mut *transaction)
            .await?;
    if has_alembic {
        return Err(sqlx::Error::Protocol(HISTORICAL_ALEMBIC_ERROR.into()));
    }
    let mut actual: Vec<String> =
        sqlx::query_scalar("SELECT version FROM issuance_service.rust_schema_migrations")
            .fetch_all(&mut *transaction)
            .await?;
    let mut expected: Vec<String> = std::iter::once(RUST_BASELINE_VERSION.to_owned())
        .chain(
            NATIVE_MIGRATIONS
                .iter()
                .map(|(version, _)| (*version).to_owned()),
        )
        .collect();
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(sqlx::Error::Protocol(format!(
            "issuance Rust migration ledger differs from protected schema: {actual:?}"
        )));
    }
    validate_base_tables(&mut transaction).await?;
    validate_issuer_key_binding_connection(&mut transaction).await?;
    validate_jwt_vc_profile_connection(&mut transaction).await?;
    crate::verification_prerequisite::validate_connection(&mut transaction).await?;
    crate::external_observation_schema::validate(&mut transaction).await?;
    crate::external_observation_schema::validate_materialization_locks(&mut transaction).await?;
    crate::application_ownership_schema::validate(&mut transaction).await?;
    crate::external_association_schema::validate(&mut transaction).await?;
    validate_oid4vci(&mut transaction).await?;
    validate_passport_connection(&mut transaction, PassportValidation::Application).await?;
    transaction.commit().await
}

/// Upgrade the legacy explicit migration mode as well as the owned ledger.
pub async fn migrate_issuer_key_binding(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('issuance_oid4vci_public_v1', 0))")
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!("../migrations/0021_issuer_key_binding.sql"))
        .execute(&mut *transaction)
        .await?;
    validate_issuer_key_binding_connection(&mut transaction).await?;
    transaction.commit().await
}

pub async fn validate_issuer_key_binding(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    validate_issuer_key_binding_connection(&mut conn).await
}

async fn validate_issuer_key_binding_connection(
    connection: &mut sqlx::PgConnection,
) -> Result<(), sqlx::Error> {
    let binding_column: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
          WHERE table_schema = 'issuance_service' AND table_name = 'issuance_transactions'
            AND column_name = 'issuer_key_binding' AND udt_name = 'jsonb' AND is_nullable = 'YES')
          AND EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'issuance_service.issuance_transactions'::regclass
             AND conname = 'ck_issuance_transaction_issuer_key_binding' AND convalidated)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !binding_column {
        return Err(sqlx::Error::Protocol(
            "missing issuance key binding column".into(),
        ));
    }
    Ok(())
}

async fn validate_base_tables(connection: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    let private_key_storage: Option<String> = sqlx::query_scalar(
        "SELECT 'table:' || table_name
         FROM information_schema.tables
         WHERE table_schema = 'issuance_service'
           AND (table_name = 'issuer_signing_keys' OR table_name ILIKE '%private_key%'
                OR table_name ILIKE '%private_jwk%' OR table_name ILIKE '%secret_key%')
         UNION ALL
         SELECT 'column:' || table_name || '.' || column_name
         FROM information_schema.columns
         WHERE table_schema = 'issuance_service'
           AND (column_name ILIKE '%private_key%' OR column_name ILIKE '%private_jwk%'
                OR column_name ILIKE '%encrypted_jwk%' OR column_name ILIKE '%secret_key%'
                OR column_name ILIKE '%key_material%')
         LIMIT 1",
    )
    .fetch_optional(&mut *connection)
    .await?;
    if let Some(object) = private_key_storage {
        return Err(sqlx::Error::Protocol(format!(
            "issuance schema contains retired private-key storage: {object}"
        )));
    }
    let actual: Vec<String> =
        sqlx::query_scalar("SELECT tablename FROM pg_tables WHERE schemaname = 'issuance_service'")
            .fetch_all(&mut *connection)
            .await?;
    for table in BASE_TABLES {
        if !actual.iter().any(|name| name == table) {
            return Err(sqlx::Error::Protocol(format!(
                "issuance baseline table {table} is missing"
            )));
        }
    }
    validate_base_catalog(connection).await?;
    Ok(())
}

async fn validate_base_catalog(connection: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    let expected: Value = serde_json::from_str(BASE_CATALOG)
        .map_err(|error| sqlx::Error::Protocol(format!("invalid issuance catalog: {error}")))?;
    let actual: Value = sqlx::query_scalar(
        r#"WITH columns AS (
            SELECT jsonb_agg(jsonb_build_object(
                'table', table_name, 'name', column_name, 'udt', udt_name,
                'nullable', is_nullable, 'default', column_default,
                'length', character_maximum_length,
                'precision', numeric_precision, 'scale', numeric_scale
            )) AS value
            FROM information_schema.columns
            WHERE table_schema = 'issuance_service'
              AND table_name NOT IN ('alembic_version', 'rust_schema_migrations')
        ), constraints AS (
            SELECT jsonb_agg(jsonb_build_object(
                'table', t.relname, 'name', c.conname, 'type', c.contype,
                'validated', c.convalidated, 'deferrable', c.condeferrable,
                'definition', pg_get_constraintdef(c.oid)
            )) AS value
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = 'issuance_service'
              AND t.relname NOT IN ('alembic_version', 'rust_schema_migrations')
        ), indexes AS (
            SELECT jsonb_agg(jsonb_build_object(
                'table', t.relname, 'name', i.relname, 'unique', x.indisunique,
                'valid', x.indisvalid, 'ready', x.indisready,
                'primary', x.indisprimary, 'key_count', x.indnkeyatts,
                'definition', pg_get_indexdef(i.oid)
            )) AS value
            FROM pg_index x
            JOIN pg_class i ON i.oid = x.indexrelid
            JOIN pg_class t ON t.oid = x.indrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = 'issuance_service'
              AND t.relname NOT IN ('alembic_version', 'rust_schema_migrations')
        )
        SELECT jsonb_build_object(
            'columns', columns.value, 'constraints', constraints.value,
            'indexes', indexes.value
        ) FROM columns, constraints, indexes"#,
    )
    .fetch_one(&mut *connection)
    .await?;
    for group in ["columns", "constraints", "indexes"] {
        let required = expected[group].as_array().ok_or_else(|| {
            sqlx::Error::Protocol(format!("issuance baseline catalog {group} is invalid"))
        })?;
        let found = actual[group].as_array().ok_or_else(|| {
            sqlx::Error::Protocol(format!("issuance database catalog {group} is missing"))
        })?;
        for object in required {
            let alternate = object.get("alternate_definition").cloned();
            let mut canonical = object.clone();
            if let Some(map) = canonical.as_object_mut() {
                map.remove("alternate_definition");
            }
            let present = found.iter().any(|candidate| {
                candidate["table"] == object["table"]
                    && candidate["name"] == object["name"]
                    && (candidate == &canonical
                        || alternate.as_ref().is_some_and(|definition| {
                            let mut variant = canonical.clone();
                            variant["definition"] = definition.clone();
                            candidate == &variant
                        }))
            });
            if !present {
                return Err(sqlx::Error::Protocol(format!(
                    "issuance baseline {group} object changed or is missing: {}.{}",
                    object["table"], object["name"]
                )));
            }
        }
    }
    Ok(())
}

const REQUIRED_COLUMNS: &[(&str, &str)] = &[
    ("issuance_transactions", "access_token_expires_at"),
    ("authorization_sessions", "access_token_expires_at"),
];

const PASSPORT_REQUIRED_COLUMNS: &[&str] = &[
    "id",
    "organization_id",
    "flow_execution_id",
    "application_id",
    "application_template_id",
    "credential_template_id",
    "revocation_profile_id",
    "delivery_destination_profile_id",
    "document_type",
    "country_code",
    "issuer_did",
    "secure_artifact_ciphertext",
    "secure_artifact_reference",
    "start_idempotency_key_hash",
    "start_idempotency_request_hash",
    "sod_sha256",
    "bureau_job_id",
    "bureau_provider_profile_id",
    "submission_intent_id",
    "submission_intent_started_at",
    "submission_intent_provider_profile_id",
    "submission_intent_bureau_endpoint_sha256",
    "submission_intent_signing_provenance",
    "submission_batch_id",
    "submission_batch_selected_flow_instance_id",
    "submission_batch_selected_job_id",
    "submission_batch_companion_job_id",
    "submission_batch_signing_provenance",
    "submission_batch_bureau_endpoint_sha256",
    "submission_batch_material_digests",
    "tracking_number",
    "status",
    "quality_result",
    "error_code",
    "error_message",
    "submitted_at",
    "completed_at",
    "created_at",
    "updated_at",
];

const BATCH_REQUIRED_COLUMNS: &[(&str, &str)] = &[
    ("batch_id", "uuid"),
    ("organization_id", "text"),
    ("selected_flow_instance_id", "varchar"),
    ("selected_job_id", "text"),
    ("companion_job_id", "text"),
    ("created_at", "timestamptz"),
    ("last_send_started_at", "timestamptz"),
    ("send_attempts", "int2"),
    ("last_receipt_completion_started_at", "timestamptz"),
    ("receipt_completion_attempts", "int8"),
    ("first_dispatch_response_seen_at", "timestamptz"),
    ("first_dispatch_wire_ciphertext", "text"),
    ("first_dispatch_request_commitment", "text"),
    ("first_dispatch_response_commitment", "text"),
    ("first_dispatch_wire_key_sha256", "text"),
];

// PostgreSQL 15 canonical definitions. The two batch-identity hashes cover
// the released Python varchar ID and a fresh Rust text ID respectively.
const PASSPORT_REQUIRED_CHECKS: &[(&str, &str, &[&str])] = &[
    (
        "physical_document_jobs",
        "ck_physical_document_jobs_bureau_provider_binding",
        &["e60c22bee2eb6afeb00c8c004d8fc81d"],
    ),
    (
        "physical_document_jobs",
        "ck_physical_document_jobs_submission_intent_pair",
        &["a74f1c20745f053beef95dd60e8b8789"],
    ),
    (
        "physical_document_jobs",
        "ck_physical_document_jobs_submission_provenance_intent",
        &["25ed6ef0a104d3e10c31f4ac531a03ec"],
    ),
    (
        "physical_document_jobs",
        "ck_physical_document_jobs_submission_batch_identity",
        &[
            "bfbe9a0308c2d9593af5ee10393f83cc",
            "6948f18c79146c671a0589c8e53fda78",
        ],
    ),
    (
        "physical_document_jobs",
        "ck_physical_document_jobs_batch_provenance_identity",
        &["dccf75fd58810c8444258b069e1e9102"],
    ),
    (
        "passport_beta_batch_intents",
        "ck_passport_beta_batch_distinct_jobs",
        &["1b7ce4fd845d4154e28f4c21abc628e0"],
    ),
    (
        "passport_beta_batch_intents",
        "ck_passport_beta_batch_send_attempts",
        &["aff09f544ce7945092a277ae62760407"],
    ),
    (
        "passport_beta_batch_intents",
        "ck_passport_beta_batch_wire_evidence",
        &["85bc12edf6f5c6ec031b5ea444fcd78d"],
    ),
];

pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('issuance_oid4vci_public_v1', 0))")
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0001_oid4vci_public_protocol.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0009_authenticated_mdoc_status_binding.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    validate_oid4vci(&mut transaction).await?;
    transaction.commit().await
}

/// Validate a pre-migrated schema without acquiring a write transaction.
pub async fn validate(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *transaction)
        .await?;
    validate_oid4vci(&mut transaction).await?;
    transaction.commit().await
}

async fn validate_oid4vci(connection: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    validate_mdoc_status_binding(connection).await?;
    let rows = sqlx::query(
        "SELECT table_name, column_name, udt_name
         FROM information_schema.columns
         WHERE table_schema = 'issuance_service'
           AND column_name = 'access_token_expires_at'",
    )
    .fetch_all(&mut *connection)
    .await?;
    for &(table, column) in REQUIRED_COLUMNS {
        if !rows.iter().any(|row| {
            matches!(row.try_get::<String, _>("table_name"), Ok(value) if value == table)
                && matches!(row.try_get::<String, _>("column_name"), Ok(value) if value == column)
                && matches!(row.try_get::<String, _>("udt_name"), Ok(value) if value == "timestamptz")
        }) {
            return Err(sqlx::Error::Protocol(format!(
                "OID4VCI migration did not create compatible timestamptz {table}.{column}"
            )));
        }
    }

    let binding_index = sqlx::query(
        "SELECT index.indisunique, index.indisvalid, index.indisready,
                index.indnkeyatts,
                pg_get_indexdef(index.indexrelid, 1, false) AS indexed_expression,
                pg_get_expr(index.indpred, index.indrelid) AS predicate
         FROM pg_index AS index
         JOIN pg_class AS relation ON relation.oid = index.indexrelid
         JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
         WHERE namespace.nspname = 'issuance_service'
           AND relation.relname = 'ux_issuance_events_oid4vci_notification_id'
           AND index.indrelid = 'issuance_service.issuance_events'::regclass",
    )
    .fetch_optional(&mut *connection)
    .await?;
    let Some(binding_index) = binding_index else {
        return Err(sqlx::Error::Protocol(
            "OID4VCI notification binding index is missing".into(),
        ));
    };
    let expression = binding_index.try_get::<String, _>("indexed_expression")?;
    let predicate = binding_index
        .try_get::<Option<String>, _>("predicate")?
        .unwrap_or_default();
    if !binding_index.try_get::<bool, _>("indisunique")?
        || !binding_index.try_get::<bool, _>("indisvalid")?
        || !binding_index.try_get::<bool, _>("indisready")?
        || binding_index.try_get::<i16, _>("indnkeyatts")? != 1
        || normalize_catalog_expression(&expression) != "metadata->>'notification_id'"
        || normalize_catalog_expression(&predicate) != "event_type='oid4vci_notification_binding'"
    {
        return Err(sqlx::Error::Protocol(
            "OID4VCI notification binding index is incompatible".into(),
        ));
    }
    Ok(())
}

async fn validate_mdoc_status_binding(
    connection: &mut sqlx::PgConnection,
) -> Result<(), sqlx::Error> {
    let column: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
         WHERE table_schema='issuance_service' AND table_name='issued_credentials'
           AND column_name='mdoc_status_reference' AND udt_name='text' AND is_nullable='YES')",
    )
    .fetch_one(&mut *connection)
    .await?;
    type MdocStatusIndexCatalogRow = (bool, bool, bool, i16, String, String, Option<String>);
    let index: Option<MdocStatusIndexCatalogRow> = sqlx::query_as(
        "SELECT i.indisunique,i.indisvalid,i.indisready,i.indnkeyatts,
                pg_get_indexdef(i.indexrelid,1,false),pg_get_indexdef(i.indexrelid,2,false),
                pg_get_expr(i.indpred,i.indrelid)
         FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
         JOIN pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='issuance_service' AND c.relname='issued_credentials_tenant_mdoc_status_reference'
           AND i.indrelid='issuance_service.issued_credentials'::regclass",
    ).fetch_optional(&mut *connection).await?;
    let valid = index.is_some_and(|(unique, valid, ready, count, first, second, predicate)| {
        unique
            && valid
            && ready
            && count == 2
            && first == "organization_id"
            && second == "mdoc_status_reference"
            && predicate.is_some_and(|value| {
                normalize_catalog_expression(&value)
                    .eq_ignore_ascii_case("mdoc_status_referenceisnotnull")
            })
    });
    if !column || !valid {
        return Err(sqlx::Error::Protocol(
            "Authenticated mdoc status index is missing or incompatible".into(),
        ));
    }
    Ok(())
}

/// Upgrade the physical-document table only when native passport HTTP is
/// enabled. The released Python table remains in place during the cutover.
pub async fn migrate_passport(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('issuance_passport_native_v1', 0))")
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0002_physical_document_jobs.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0003_passport_bureau_provider_binding.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0004_passport_submission_intent.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0005_passport_submission_provenance.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0006_passport_beta_batch_identity.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0007_passport_beta_batch_provenance.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0008_passport_beta_batch_wire_evidence.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0010_passport_start_idempotency.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0011_passport_administrative_cancellation.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    validate_passport_connection(&mut transaction, PassportValidation::Migration).await?;
    transaction.commit().await
}

/// Validate the passport schema after the official migration image has run.
pub async fn validate_passport(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *transaction)
        .await?;
    validate_passport_connection(&mut transaction, PassportValidation::Application).await?;
    transaction.commit().await
}

#[derive(Clone, Copy)]
enum PassportValidation {
    // The existing protected ACL finalizer follows committed DDL migrations.
    Migration,
    Application,
}

async fn validate_passport_connection(
    connection: &mut sqlx::PgConnection,
    mode: PassportValidation,
) -> Result<(), sqlx::Error> {
    let columns = sqlx::query_scalar::<_, String>(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema='issuance_service' AND table_name='physical_document_jobs'",
    )
    .fetch_all(&mut *connection)
    .await?;
    for column in PASSPORT_REQUIRED_COLUMNS {
        if !columns.iter().any(|existing| existing.as_str() == *column) {
            return Err(sqlx::Error::Protocol(format!(
                "physical_document_jobs is missing required column {column}"
            )));
        }
    }
    let batch_columns = sqlx::query(
        "SELECT column_name, udt_name FROM information_schema.columns
         WHERE table_schema='issuance_service' AND table_name='passport_beta_batch_intents'",
    )
    .fetch_all(&mut *connection)
    .await?;
    for &(column, udt) in BATCH_REQUIRED_COLUMNS {
        if !batch_columns.iter().any(|row| {
            matches!(row.try_get::<String, _>("column_name"), Ok(value) if value == column)
                && matches!(row.try_get::<String, _>("udt_name"), Ok(value) if value == udt)
        }) {
            return Err(sqlx::Error::Protocol(format!(
                "passport beta batch intents is missing compatible {column}"
            )));
        }
    }
    let batch_access: bool = sqlx::query_scalar(
        "SELECT has_table_privilege(current_user, \
                    'issuance_service.passport_beta_batch_intents', 'SELECT')
                AND has_table_privilege(current_user, \
                    'issuance_service.passport_beta_batch_intents', 'INSERT')
                AND has_table_privilege(current_user, \
                    'issuance_service.passport_beta_batch_intents', 'UPDATE')
                AND has_table_privilege(current_user, \
                    'issuance_service.passport_beta_batch_intents', 'DELETE')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if !batch_access {
        return Err(sqlx::Error::Protocol(
            "passport beta batch intents lacks application CRUD privileges".into(),
        ));
    }
    let checks = sqlx::query_as::<_, (String, String, String)>(
        "SELECT relation.relname, con.conname,
                md5(pg_get_constraintdef(con.oid))
         FROM pg_constraint AS con
         JOIN pg_class AS relation ON relation.oid=con.conrelid
         JOIN pg_namespace AS namespace ON namespace.oid=relation.relnamespace
         WHERE namespace.nspname='issuance_service'
           AND relation.relname IN ('physical_document_jobs', 'passport_beta_batch_intents')
           AND con.convalidated AND con.contype='c'",
    )
    .fetch_all(&mut *connection)
    .await?;
    for &(table, name, expected_definitions) in PASSPORT_REQUIRED_CHECKS {
        if !checks
            .iter()
            .any(|(actual_table, actual_name, definition)| {
                actual_table == table
                    && actual_name == name
                    && expected_definitions.contains(&definition.as_str())
            })
        {
            return Err(sqlx::Error::Protocol(format!(
                "passport migration check {name} is missing or incompatible"
            )));
        }
    }
    const REQUIRED_KEYS: &[(&str, &str, &str)] = &[
        ("physical_document_jobs", "id", "p"),
        ("physical_document_jobs", "application_id", "u"),
        ("passport_beta_batch_intents", "batch_id", "p"),
    ];
    let keys = sqlx::query(
        "SELECT relation.relname AS table_name, rule.contype::text AS key_type,
                index.indisunique, index.indisprimary, index.indisvalid,
                index.indisready, index.indnkeyatts, index.indnatts,
                index.indpred IS NULL AS unfiltered,
                index.indexprs IS NULL AS plain_columns,
                pg_get_indexdef(index.indexrelid, 1, false) AS first_key
         FROM pg_constraint AS rule
         JOIN pg_class AS relation ON relation.oid = rule.conrelid
         JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
         JOIN pg_index AS index ON index.indexrelid = rule.conindid
         WHERE namespace.nspname = 'issuance_service'
           AND relation.relname IN ('physical_document_jobs', 'passport_beta_batch_intents')
           AND rule.contype IN ('p', 'u')",
    )
    .fetch_all(&mut *connection)
    .await?;
    for &(table, column, kind) in REQUIRED_KEYS {
        if !keys.iter().any(|key| {
            matches!(key.try_get::<String, _>("table_name"), Ok(value) if value == table)
                && matches!(key.try_get::<String, _>("key_type"), Ok(value) if value == kind)
                && matches!(key.try_get::<String, _>("first_key"), Ok(value) if normalize_catalog_expression(&value) == column)
                && matches!(key.try_get::<bool, _>("indisunique"), Ok(true))
                && matches!(key.try_get::<bool, _>("indisprimary"), Ok(value) if value == (kind == "p"))
                && matches!(key.try_get::<bool, _>("indisvalid"), Ok(true))
                && matches!(key.try_get::<bool, _>("indisready"), Ok(true))
                && matches!(key.try_get::<bool, _>("unfiltered"), Ok(true))
                && matches!(key.try_get::<bool, _>("plain_columns"), Ok(true))
                && matches!(key.try_get::<i16, _>("indnkeyatts"), Ok(1))
                && matches!(key.try_get::<i16, _>("indnatts"), Ok(1))
        }) {
            return Err(sqlx::Error::Protocol(format!(
                "passport schema is missing compatible {table}.{column} key"
            )));
        }
    }
    let start_key_index = sqlx::query(
        "SELECT indisunique, indisvalid, indisready, indnkeyatts, indnatts,
                pg_get_indexdef(indexrelid, 1, false) AS first_key,
                pg_get_indexdef(indexrelid, 2, false) AS second_key,
                pg_get_expr(indpred, indrelid) AS predicate
         FROM pg_index
         WHERE indexrelid=to_regclass('issuance_service.ux_physical_document_jobs_org_start_key')
           AND indrelid=to_regclass('issuance_service.physical_document_jobs')",
    )
    .fetch_optional(&mut *connection)
    .await?;
    let Some(start_key_index) = start_key_index else {
        return Err(sqlx::Error::Protocol(
            "passport start key index is missing".into(),
        ));
    };
    if !start_key_index.try_get::<bool, _>("indisunique")?
        || !start_key_index.try_get::<bool, _>("indisvalid")?
        || !start_key_index.try_get::<bool, _>("indisready")?
        || start_key_index.try_get::<i16, _>("indnkeyatts")? != 2
        || start_key_index.try_get::<i16, _>("indnatts")? != 2
        || normalize_catalog_expression(&start_key_index.try_get::<String, _>("first_key")?)
            != "organization_id"
        || normalize_catalog_expression(&start_key_index.try_get::<String, _>("second_key")?)
            != "start_idempotency_key_hash"
        || start_key_index
            .try_get::<Option<String>, _>("predicate")?
            .as_deref()
            .map(normalize_catalog_expression)
            .as_deref()
            != Some("start_idempotency_key_hashISNOTNULL")
    {
        return Err(sqlx::Error::Protocol(
            "passport start key index is incompatible".into(),
        ));
    }
    let intent_guard = sqlx::query(
        "SELECT t.tgenabled::text AS tgenabled, t.tgtype::integer AS trigger_type,
                md5(pg_get_triggerdef(t.oid)) AS trigger_md5,
                md5(replace(pg_get_functiondef(p.oid), E'\r\n', E'\n')) AS function_md5
         FROM pg_trigger AS t
         JOIN pg_proc AS p ON p.oid=t.tgfoid
         JOIN pg_namespace AS namespace ON namespace.oid=p.pronamespace
         WHERE t.tgrelid=to_regclass('issuance_service.physical_document_jobs')
           AND t.tgname='trg_physical_document_submission_intent'
           AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgattr::text='' AND t.tgnargs=0
           AND namespace.nspname='issuance_service'
           AND p.proname='guard_physical_document_submission_intent'",
    )
    .fetch_optional(&mut *connection)
    .await?;
    let Some(intent_guard) = intent_guard else {
        return Err(sqlx::Error::Protocol(
            "passport submission intent guard trigger is missing".into(),
        ));
    };
    let enabled = intent_guard.try_get::<String, _>("tgenabled")?;
    if !["O", "A"].contains(&enabled.as_str())
        || intent_guard.try_get::<i32, _>("trigger_type")? != 19
        || intent_guard.try_get::<String, _>("trigger_md5")? != "2cf46bf0d5d5d2794b8eb6346ef30622"
        || intent_guard.try_get::<String, _>("function_md5")? != "936f63e7df56a3d116b98dadc7645158"
    {
        return Err(sqlx::Error::Protocol(
            "passport submission intent guard trigger is incompatible".into(),
        ));
    }
    let batch_index: Option<bool> = sqlx::query_scalar(
        "SELECT indisvalid AND indisready FROM pg_index
         WHERE indexrelid=to_regclass('issuance_service.ix_physical_document_jobs_submission_batch')
           AND indrelid=to_regclass('issuance_service.physical_document_jobs')",
    )
    .fetch_optional(&mut *connection)
    .await?;
    if batch_index != Some(true) {
        return Err(sqlx::Error::Protocol(
            "passport submission batch index is missing or invalid".into(),
        ));
    }
    let binding_index = sqlx::query(
        "SELECT index.indisunique, index.indisvalid, index.indisready,
                index.indnkeyatts, index.indnatts,
                pg_get_indexdef(index.indexrelid, 1, false) AS first_key,
                pg_get_indexdef(index.indexrelid, 2, false) AS second_key,
                pg_get_expr(index.indpred, index.indrelid) AS predicate
         FROM pg_index AS index
         WHERE index.indrelid = 'issuance_service.physical_document_jobs'::regclass
           AND index.indexrelid = to_regclass(
               'issuance_service.ux_physical_document_jobs_bureau_provider_job'
           )",
    )
    .fetch_optional(&mut *connection)
    .await?;
    let Some(binding_index) = binding_index else {
        return Err(sqlx::Error::Protocol(
            "passport bureau provider/job index is missing".into(),
        ));
    };
    let first_key = binding_index.try_get::<String, _>("first_key")?;
    let second_key = binding_index.try_get::<String, _>("second_key")?;
    let predicate = binding_index
        .try_get::<Option<String>, _>("predicate")?
        .unwrap_or_default();
    if !binding_index.try_get::<bool, _>("indisunique")?
        || !binding_index.try_get::<bool, _>("indisvalid")?
        || !binding_index.try_get::<bool, _>("indisready")?
        || binding_index.try_get::<i16, _>("indnkeyatts")? != 2
        || binding_index.try_get::<i16, _>("indnatts")? != 2
        || normalize_catalog_expression(&first_key) != "bureau_provider_profile_id"
        || normalize_catalog_expression(&second_key) != "bureau_job_id"
        || ![
            "bureau_provider_profile_idISNOTNULLANDbureau_job_idISNOTNULL",
            "bureau_job_idISNOTNULLANDbureau_provider_profile_idISNOTNULL",
        ]
        .contains(&normalize_catalog_expression(&predicate).as_str())
    {
        return Err(sqlx::Error::Protocol(
            "passport bureau provider/job index is incompatible".into(),
        ));
    }
    crate::passport_repository::validate_administrative_cancellation_schema(connection).await?;
    if matches!(mode, PassportValidation::Application) {
        let fenced: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='passport_cutover')",
        )
        .fetch_one(&mut *connection)
        .await?;
        if fenced {
            let ready: bool = sqlx::query_scalar(
                "SELECT current_user='marty' AND issuance_service.passport_cancellation_acl_ready()",
            ).fetch_one(&mut *connection).await?;
            if !ready {
                return Err(sqlx::Error::Protocol(
                    "fenced passport application requires marty append-only cancellation access"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Normalize catalog rendering only outside quoted SQL values/identifiers.
/// Spaces, parentheses, and casts inside literals remain part of the contract.
pub(crate) fn normalize_catalog_expression(value: &str) -> String {
    let mut output = String::new();
    let mut remaining = value;
    while !remaining.is_empty() {
        let character = remaining.chars().next().expect("nonempty remainder");
        if matches!(character, '\'' | '"') {
            let quote = character;
            output.push(quote);
            remaining = &remaining[quote.len_utf8()..];
            while let Some(next) = remaining.chars().next() {
                output.push(next);
                remaining = &remaining[next.len_utf8()..];
                if next == '\\' {
                    // Preserve escaped delimiters conservatively (including E literals).
                    if let Some(escaped) = remaining.chars().next() {
                        output.push(escaped);
                        remaining = &remaining[escaped.len_utf8()..];
                    }
                } else if next == quote {
                    if remaining.starts_with(quote) {
                        output.push(quote);
                        remaining = &remaining[quote.len_utf8()..];
                    } else {
                        break;
                    }
                }
            }
        } else if remaining.starts_with("::text")
            && !remaining[6..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
        {
            remaining = &remaining[6..];
        } else {
            if !character.is_ascii_whitespace() && !matches!(character, '(' | ')') {
                output.push(character);
            }
            remaining = &remaining[character.len_utf8()..];
        }
    }
    output
}

/// Add only the explicit profile boundary during ordinary schema startup.
/// Protected schema-owner migration also installs this same source migration.
pub async fn migrate_jwt_vc_profile(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('issuance_schema_owner_v1', 0))")
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0013_explicit_jwt_vc_profile.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    validate_jwt_vc_profile_connection(&mut transaction).await?;
    transaction.commit().await
}

pub async fn validate_jwt_vc_profile(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *transaction)
        .await?;
    validate_jwt_vc_profile_connection(&mut transaction).await?;
    transaction.commit().await
}

async fn validate_jwt_vc_profile_connection(
    connection: &mut sqlx::PgConnection,
) -> Result<(), sqlx::Error> {
    sqlx::query("SET LOCAL search_path = pg_catalog")
        .execute(&mut *connection)
        .await?;

    let columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns
        WHERE table_schema='issuance_service' AND table_name='issuance_transactions'
        AND column_name IN ('jwt_vc_profile','jwt_vc_signing_timing') AND udt_name='jsonb'
        AND is_nullable='YES' AND column_default IS NULL",
    )
    .fetch_one(&mut *connection)
    .await?;
    let check: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid=to_regclass('issuance_service.issuance_transactions')
        AND conname='ck_issuance_explicit_jwt_vc_profile' AND contype='c' AND convalidated)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if columns != 2 || !check {
        return Err(sqlx::Error::Protocol(
            "explicit JWT-VC storage boundary is missing".into(),
        ));
    }
    let source = include_str!("../migrations/0013_explicit_jwt_vc_profile.sql");
    let expected_body = source
        .split_once("AS $profile_check$")
        .and_then(|(_, rest)| rest.split_once("$profile_check$;"))
        .map(|(body, _)| body)
        .ok_or_else(|| {
            sqlx::Error::Protocol("explicit JWT-VC predicate source is invalid".into())
        })?;
    let function_valid: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
        WHERE p.oid=to_regprocedure('issuance_service.issuance_explicit_jwt_vc_profile_valid(jsonb,jsonb,text,text,text,text,text,text,jsonb,boolean,text)')
        AND p.proargnames=ARRAY['jwt_vc_profile','jwt_vc_signing_timing','credential_payload_format','credential_type','credential_template_id','application_id','renewal_of_credential_id','delivery_mode','wallet_configs','renewable','status']::text[] AND p.proargmodes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
        AND p.prosrc=$1 AND p.prorettype='boolean'::regtype AND p.provolatile='i' AND NOT p.proisstrict
        AND NOT p.prosecdef AND p.proconfig IS NULL AND p.prokind='f' AND l.lanname='plpgsql')")
        .bind(expected_body).fetch_one(&mut *connection).await?;
    let dependency_valid: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_constraint c JOIN pg_depend d
        ON d.classid='pg_constraint'::regclass AND d.objid=c.oid
        WHERE c.conrelid=to_regclass('issuance_service.issuance_transactions') AND c.conname='ck_issuance_explicit_jwt_vc_profile'
        AND d.refclassid='pg_proc'::regclass AND d.refobjid=to_regprocedure('issuance_service.issuance_explicit_jwt_vc_profile_valid(jsonb,jsonb,text,text,text,text,text,text,jsonb,boolean,text)'))")
        .fetch_one(&mut *connection).await?;
    let actual_call: String = sqlx::query_scalar("SELECT pg_get_constraintdef(oid) FROM pg_constraint
        WHERE conrelid=to_regclass('issuance_service.issuance_transactions') AND conname='ck_issuance_explicit_jwt_vc_profile'")
        .fetch_one(&mut *connection).await?;
    let expected_call = source
        .split_once("ADD CONSTRAINT ck_issuance_explicit_jwt_vc_profile ")
        .and_then(|(_, rest)| rest.split_once(';'))
        .map(|(call, _)| call)
        .ok_or_else(|| sqlx::Error::Protocol("explicit JWT-VC check source is invalid".into()))?;
    if !function_valid
        || !dependency_valid
        || normalize_profile_check_call(&actual_call) != normalize_profile_check_call(expected_call)
    {
        return Err(sqlx::Error::Protocol(
            "explicit JWT-VC check changed".into(),
        ));
    }
    for (table, name) in [
        ("issuance_transactions", "guard_explicit_jwt_vc_transaction"),
        (
            "authorization_sessions",
            "guard_explicit_jwt_vc_authorization",
        ),
    ] {
        let marker = format!("CREATE OR REPLACE FUNCTION issuance_service.{name}()\nRETURNS trigger LANGUAGE plpgsql AS $$");
        let expected = source
            .split_once(&marker)
            .and_then(|(_, rest)| rest.split_once("$$;"))
            .map(|(body, _)| body)
            .ok_or_else(|| {
                sqlx::Error::Protocol("explicit JWT-VC guard source is invalid".into())
            })?;
        let valid: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_trigger t
            JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_namespace n ON n.oid=p.pronamespace
            JOIN pg_language l ON l.oid=p.prolang
            WHERE t.tgrelid=to_regclass('issuance_service.' || $1) AND t.tgname=$2
            AND t.tgenabled='O' AND t.tgtype=23 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgattr::text='' AND t.tgnargs=0
            AND n.nspname='issuance_service' AND p.proname=$2 AND p.pronargs=0
            AND NOT p.prosecdef AND p.proconfig IS NULL AND p.prorettype='trigger'::regtype
            AND p.prokind='f' AND p.provolatile='v' AND NOT p.proisstrict AND l.lanname='plpgsql' AND p.prosrc=$3)")
            .bind(table).bind(name).bind(expected).fetch_one(&mut *connection).await?;
        if !valid {
            return Err(sqlx::Error::Protocol(
                "explicit JWT-VC database guard is missing or changed".into(),
            ));
        }
    }
    Ok(())
}

// The accepted expression is one qualified predicate call plus IS TRUE. Only
// formatting and the fixed built-in casts differ across json/jsonb/varchar storage.
fn normalize_profile_check_call(value: &str) -> String {
    value
        .replace("::text", "")
        .replace("::jsonb", "")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '(' && *c != ')')
        .collect()
}
