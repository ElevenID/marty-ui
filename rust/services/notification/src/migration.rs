use crate::webhook::WebhookSecretEnvelope;
use sqlx::{PgPool, Row};
use thiserror::Error;

const HEAD: &str = "20261231_0004";

#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("notification migration storage failure: {0}")]
    Database(#[from] sqlx::Error),
    #[error("legacy webhook secrets require available remote KMS protection: {0}")]
    Envelope(String),
    #[error("notification schema is incompatible: {0}")]
    Incompatible(String),
}

pub async fn migrate(
    pool: &PgPool,
    envelope: &WebhookSecretEnvelope,
) -> Result<(), MigrationError> {
    apalis_postgres::PostgresStorage::<()>::setup(pool)
        .await
        .map_err(|_| MigrationError::Incompatible("native webhook queue setup failed".into()))?;
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(718431207)")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("CREATE SCHEMA IF NOT EXISTS notification_service")
        .execute(&mut *transaction)
        .await?;
    let legacy: bool = sqlx::query_scalar(
        "SELECT to_regclass('notification_service.webhook_outbox') IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM information_schema.columns WHERE table_schema='notification_service'
         AND table_name='webhook_outbox' AND column_name='native_job_id')",
    )
    .fetch_one(&mut *transaction)
    .await?;
    if legacy
        && std::env::var("NOTIFICATION_WEBHOOK_APALIS_CUTOVER_CONFIRMED").as_deref() != Ok("true")
    {
        return Err(MigrationError::Incompatible("stop legacy Notification producers/workers, back up and reconcile in-flight HTTP deliveries before confirming cutover".into()));
    }
    let endpoint_exists: bool = sqlx::query_scalar(
        "SELECT to_regclass('notification_service.webhook_endpoints') IS NOT NULL",
    )
    .fetch_one(&mut *transaction)
    .await?;
    let mut legacy_secrets = false;
    if endpoint_exists {
        let columns = sqlx::query("SELECT column_name FROM information_schema.columns WHERE table_schema='notification_service' AND table_name='webhook_endpoints'")
            .fetch_all(&mut *transaction).await?.into_iter().map(|row| row.get::<String, _>("column_name")).collect::<Vec<_>>();
        legacy_secrets = columns.iter().any(|value| value == "secret");
        if legacy_secrets {
            sqlx::query("ALTER TABLE notification_service.webhook_endpoints ADD COLUMN IF NOT EXISTS secret_envelope text, ADD COLUMN IF NOT EXISTS secret_hint varchar(8)").execute(&mut *transaction).await?;
        }
    }
    sqlx::raw_sql(include_str!("../migrations/0001_notification_schema.sql"))
        .execute(&mut *transaction)
        .await?;
    sqlx::raw_sql(include_str!(
        "../migrations/0002_webhook_delivery_correlation.sql"
    ))
    .execute(&mut *transaction)
    .await?;
    sqlx::raw_sql(include_str!("../migrations/0003_webhook_aws_envelope.sql"))
        .execute(&mut *transaction)
        .await?;
    // Install the forward constraint before backfilling either provider. The
    // historical schema retains its original vault-only constraint unchanged.
    if legacy_secrets {
        let rows = sqlx::query("SELECT id, organization_id, secret FROM notification_service.webhook_endpoints WHERE secret_envelope IS NULL").fetch_all(&mut *transaction).await?;
        for row in rows {
            let id: String = row.try_get("id")?;
            let organization_id: String = row.try_get("organization_id")?;
            let secret: String = row.try_get("secret")?;
            let ciphertext = envelope
                .wrap(&organization_id, &id, &secret)
                .await
                .map_err(|error| MigrationError::Envelope(error.to_string()))?;
            sqlx::query("UPDATE notification_service.webhook_endpoints SET secret_envelope=$1, secret_hint=$2 WHERE id=$3")
                .bind(ciphertext).bind(secret.chars().take(4).collect::<String>()).bind(id).execute(&mut *transaction).await?;
        }
        sqlx::query("ALTER TABLE notification_service.webhook_endpoints ALTER COLUMN secret_envelope SET NOT NULL, ALTER COLUMN secret_hint SET NOT NULL, DROP COLUMN secret")
            .execute(&mut *transaction).await?;
    }
    sqlx::raw_sql(include_str!("../migrations/0004_native_webhook_queue.sql"))
        .execute(&mut *transaction)
        .await?;
    validate_connection(&mut transaction).await?;
    transaction.commit().await?;
    Ok(())
}

pub async fn validate(pool: &PgPool) -> Result<(), MigrationError> {
    let mut connection = pool.acquire().await?;
    validate_connection(&mut connection).await
}

async fn validate_connection(connection: &mut sqlx::PgConnection) -> Result<(), MigrationError> {
    let version: Option<String> =
        sqlx::query_scalar("SELECT version_num FROM notification_service.alembic_version LIMIT 1")
            .fetch_optional(&mut *connection)
            .await?;
    if version.as_deref() != Some(HEAD) {
        return Err(MigrationError::Incompatible(
            "migration head is missing".into(),
        ));
    }
    let forbidden: i64 = sqlx::query_scalar("SELECT count(*) FROM information_schema.columns WHERE table_schema='notification_service' AND ((table_name='webhook_endpoints' AND column_name='secret') OR (table_name='webhook_deliveries' AND column_name='response_body'))")
        .fetch_one(&mut *connection).await?;
    if forbidden != 0 {
        return Err(MigrationError::Incompatible(
            "plaintext secret or receiver-body storage remains".into(),
        ));
    }
    let protected: i64 = sqlx::query_scalar("SELECT count(*) FROM information_schema.columns WHERE table_schema='notification_service' AND table_name='webhook_endpoints' AND column_name IN ('secret_envelope','secret_hint')")
        .fetch_one(&mut *connection).await?;
    if protected != 2 {
        return Err(MigrationError::Incompatible(
            "protected webhook secret columns are missing".into(),
        ));
    }
    let checks: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_constraint WHERE conrelid='notification_service.webhook_endpoints'::regclass AND conname IN ('ck_webhook_endpoints_secret_envelope','ck_webhook_endpoints_secret_hint')")
        .fetch_one(&mut *connection).await?;
    if checks != 2 {
        return Err(MigrationError::Incompatible(
            "webhook secret storage constraints are missing".into(),
        ));
    }
    let envelope_constraint: Option<String> = sqlx::query_scalar("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='notification_service.webhook_endpoints'::regclass AND conname='ck_webhook_endpoints_secret_envelope'")
        .fetch_optional(&mut *connection).await?;
    if !envelope_constraint.is_some_and(|definition| {
        definition.contains("vault:%") && definition.contains("aws-kms:v1:%")
    }) {
        return Err(MigrationError::Incompatible(
            "selected-provider webhook secret constraint is missing".into(),
        ));
    }
    let delivery_correlation: i64 = sqlx::query_scalar("SELECT count(*) FROM information_schema.columns WHERE table_schema='notification_service' AND table_name='webhook_deliveries' AND column_name='correlation_id' AND data_type='character varying' AND character_maximum_length=64")
        .fetch_one(&mut *connection).await?;
    if delivery_correlation != 1 {
        return Err(MigrationError::Incompatible(
            "webhook delivery correlation column is missing".into(),
        ));
    }
    let native: bool = sqlx::query_scalar(
        "SELECT to_regclass('apalis.jobs') IS NOT NULL
         AND EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='notification_service'
          AND table_name='webhook_outbox' AND column_name='native_job_id')
         AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='notification_service'
          AND table_name='webhook_outbox' AND column_name IN ('lease_token','lease_expires_at'))",
    ).fetch_one(&mut *connection).await?;
    if !native {
        return Err(MigrationError::Incompatible(
            "native webhook queue contract missing".into(),
        ));
    }
    Ok(())
}
