use sqlx::PgPool;

use crate::{checksum, MigrationError};

pub const MACHINE_CREDENTIAL_SOURCE_MIGRATION: &str =
    include_str!("../../machine-credential-source/migrations/0001_machine_credential_source.sql");
pub const MIGRATION_VERSION: &str = "machine-credential-source-v1";

/// Installation is a separate operator operation. Runtime constructors only
/// inspect schema and permissions and never migrate or provision an owner.
pub async fn run_migrations(pool: &PgPool) -> Result<(), MigrationError> {
    let mut transaction = pool.begin().await.map_err(|_| MigrationError::Database)?;
    sqlx::query("SELECT pg_advisory_xact_lock(80042026112141)")
        .execute(&mut *transaction)
        .await
        .map_err(|_| MigrationError::Database)?;
    let exists: bool =
        sqlx::query_scalar("SELECT to_regnamespace('machine_credential_source') IS NOT NULL")
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| MigrationError::Database)?;
    let digest = migration_digest();
    if exists {
        let recorded: Option<String> = sqlx::query_scalar(
            "SELECT content_digest FROM machine_credential_source.schema_migrations WHERE version=$1",
        ).bind(MIGRATION_VERSION).fetch_optional(&mut *transaction).await.map_err(|_| MigrationError::Database)?;
        if recorded.as_deref() != Some(digest.as_str()) {
            return Err(MigrationError::ChecksumMismatch);
        }
    } else {
        sqlx::raw_sql(MACHINE_CREDENTIAL_SOURCE_MIGRATION)
            .execute(&mut *transaction)
            .await
            .map_err(|_| MigrationError::Database)?;
        sqlx::query("INSERT INTO machine_credential_source.schema_migrations(version,content_digest) VALUES($1,$2)")
            .bind(MIGRATION_VERSION).bind(digest).execute(&mut *transaction).await.map_err(|_| MigrationError::Database)?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| MigrationError::Database)?;
    Ok(())
}

pub fn migration_digest() -> String {
    checksum(MACHINE_CREDENTIAL_SOURCE_MIGRATION)
}
