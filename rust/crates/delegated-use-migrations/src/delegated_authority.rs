use sqlx::PgPool;

use crate::{checksum, MigrationError};

pub const MIGRATIONS: &[(i32, &str)] = &[
    (1, include_str!("../../../services/delegated-authority/migrations/0001_delegation_grants.sql")),
    (
        2,
        include_str!("../../../services/delegated-authority/migrations/0002_atomic_lifecycle_journal.sql"),
    ),
    (
        3,
        include_str!("../../../services/delegated-authority/migrations/0003_trusted_consent_evidence.sql"),
    ),
    (4, include_str!("../../../services/delegated-authority/migrations/0004_command_results.sql")),
    (
        5,
        include_str!("../../../services/delegated-authority/migrations/0005_organization_approval.sql"),
    ),
    (
        6,
        include_str!("../../../services/delegated-authority/migrations/0006_retained_use_commands.sql"),
    ),
    (
        7,
        include_str!("../../../services/delegated-authority/migrations/0007_machine_authentication_evidence.sql"),
    ),
    (
        8,
        include_str!("../../../services/delegated-authority/migrations/0008_machine_authorization_evidence.sql"),
    ),
    (9, include_str!("../../../services/delegated-authority/migrations/0009_use_serving_locks.sql")),
];
// A service-specific transaction advisory lock serializes concurrent startup.
const MIGRATION_LOCK: i64 = 0x4d41_5254_5944_4101;

/// Applies the bundled migrations transactionally under a database lock.
/// Run with the migration role, before handing a restricted pool to the service.
pub async fn migrate(pool: &PgPool) -> Result<(), MigrationError> {
    let mut transaction = pool.begin().await.map_err(|_| MigrationError::Database)?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *transaction)
        .await
        .map_err(|_| MigrationError::Database)?;
    sqlx::raw_sql(
        "CREATE SCHEMA IF NOT EXISTS delegated_authority_service;
         CREATE TABLE IF NOT EXISTS delegated_authority_service.schema_migrations (
             version INTEGER PRIMARY KEY,
             checksum TEXT NOT NULL,
             applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
         );",
    )
    .execute(&mut *transaction)
    .await
    .map_err(|_| MigrationError::Database)?;
    // A legacy 0001 writer does not participate in the migration advisory
    // lock. Drain it before 0002's empty-table check, then hold this table
    // lock until every guard and migration checksum commits. Do not change
    // the historical migration bytes or manufacture a missing journal.
    let grant_table_exists: bool = sqlx::query_scalar(
        "SELECT to_regclass('delegated_authority_service.delegation_grants') IS NOT NULL",
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| MigrationError::Database)?;
    if grant_table_exists {
        sqlx::query("SET LOCAL lock_timeout = '5s'")
            .execute(&mut *transaction)
            .await
            .map_err(|_| MigrationError::Database)?;
        sqlx::query(
            "LOCK TABLE delegated_authority_service.delegation_grants IN ACCESS EXCLUSIVE MODE",
        )
        .execute(&mut *transaction)
        .await
        .map_err(|_| MigrationError::Database)?;
    }
    for (version, sql) in MIGRATIONS {
        let expected_checksum = checksum(sql);
        let stored = sqlx::query_scalar::<_, String>(
            "SELECT checksum FROM delegated_authority_service.schema_migrations WHERE version=$1",
        )
        .bind(version)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| MigrationError::Database)?;
        match stored {
            Some(actual) if actual != expected_checksum => {
                return Err(MigrationError::ChecksumMismatch);
            }
            Some(_) => {}
            None => {
                sqlx::raw_sql(*sql)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|_| MigrationError::Database)?;
                sqlx::query(
                    "INSERT INTO delegated_authority_service.schema_migrations (version,checksum)
                     VALUES ($1,$2)",
                )
                .bind(version)
                .bind(expected_checksum)
                .execute(&mut *transaction)
                .await
                .map_err(|_| MigrationError::Database)?;
            }
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| MigrationError::Database)
}
