use super::*;
use crate::registered_verification::{
    is_same_registered_start, RegisteredStart, VerificationRegistration, REGISTRATION_CONTEXT,
};

impl PostgresFlowRepository {
    pub(crate) async fn verification_registration(
        &self,
        organization_id: &str,
        registration_id: &str,
    ) -> Result<Option<VerificationRegistration>, RepositoryError> {
        sqlx::query(
            "SELECT * FROM flow_service.registered_verification
                     WHERE organization_id=$1 AND registration_id=$2",
        )
        .bind(organization_id)
        .bind(registration_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage)?
        .map(|row| registration_from_row(&row))
        .transpose()
    }

    pub(crate) async fn create_verification_registration(
        &self,
        registration: &VerificationRegistration,
    ) -> Result<bool, RepositoryError> {
        let mut tx = self.pool.begin().await.map_err(storage)?;
        if !definition_matches(&mut tx, registration).await? {
            return Ok(false);
        }
        let inserted = sqlx::query("INSERT INTO flow_service.registered_verification
            (organization_id,registration_id,definition_id,definition_snapshot,issuer_did,policy_digest,protocol,expiry_minutes)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING")
            .bind(&registration.definition.organization_id)
            .bind(&registration.id)
            .bind(&registration.definition.id)
            .bind(json(&registration.definition)?)
            .bind(&registration.issuer_did)
            .bind(&registration.policy_digest)
            .bind(json(&registration.protocol)?)
        .bind(registration.expiry_minutes.map(i16::try_from).transpose().map_err(number_storage)?)
            .execute(&mut *tx)
            .await
            .map_err(storage)?
            .rows_affected() == 1;
        tx.commit().await.map_err(storage)?;
        Ok(inserted)
    }

    pub(crate) async fn disable_verification_registration(
        &self,
        organization_id: &str,
        registration_id: &str,
    ) -> Result<bool, RepositoryError> {
        Ok(sqlx::query(
            "UPDATE flow_service.registered_verification SET disabled=true
                        WHERE organization_id=$1 AND registration_id=$2",
        )
        .bind(organization_id)
        .bind(registration_id)
        .execute(&self.pool)
        .await
        .map_err(storage)?
        .rows_affected()
            == 1)
    }

    pub(crate) async fn commit_registered_verification(
        &self,
        registration: &VerificationRegistration,
        instance: &FlowInstanceRecord,
    ) -> Result<RegisteredStart, RepositoryError> {
        reject_delegation_context(instance)?;
        validate_instance_record(instance)?;
        if registration.disabled
            || instance.organization_id != registration.definition.organization_id
            || instance.flow_definition_id != registration.definition.id
            || instance.context[REGISTRATION_CONTEXT].as_str() != Some(&registration.id)
        {
            return Err(record("registered verification identity changed"));
        }
        let mut tx = self.pool.begin().await.map_err(storage)?;
        if !definition_matches(&mut tx, registration).await? {
            return Ok(RegisteredStart::Unavailable);
        }
        let current = sqlx::query(
            "SELECT * FROM flow_service.registered_verification
                                   WHERE organization_id=$1 AND registration_id=$2 FOR SHARE",
        )
        .bind(&registration.definition.organization_id)
        .bind(&registration.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?
        .map(|row| registration_from_row(&row))
        .transpose()?;
        let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
        if current.as_ref() != Some(registration)
            || instance
                .expires_at
                .is_none_or(|expires_at| expires_at <= now)
        {
            return Ok(RegisteredStart::Unavailable);
        }
        let outcome = if insert_started_instance(&mut tx, instance).await? {
            RegisteredStart::Created
        } else {
            let previous = sqlx::query(
                "SELECT * FROM flow_service.flow_instances
                 WHERE id=$1 AND organization_id=$2 AND flow_definition_id=$3 FOR SHARE",
            )
            .bind(&instance.id)
            .bind(&instance.organization_id)
            .bind(&instance.flow_definition_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage)?
            .map(|row| instance_from_row(&row))
            .transpose()?;
            let replay_at: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .map_err(storage)?;
            match previous {
                Some(previous) if is_same_registered_start(&previous, instance, replay_at) => {
                    RegisteredStart::Replay(Box::new(previous))
                }
                _ => RegisteredStart::Unavailable,
            }
        };
        tx.commit().await.map_err(storage)?;
        Ok(outcome)
    }
}

async fn definition_matches(
    connection: &mut sqlx::PgConnection,
    registration: &VerificationRegistration,
) -> Result<bool, RepositoryError> {
    let current = sqlx::query(
        "SELECT * FROM flow_service.flow_definitions
                              WHERE id=$1 AND organization_id=$2 FOR SHARE",
    )
    .bind(&registration.definition.id)
    .bind(&registration.definition.organization_id)
    .fetch_optional(connection)
    .await
    .map_err(storage)?
    .map(|row| definition_from_row(&row))
    .transpose()?;
    Ok(current.as_ref() == Some(&registration.definition))
}

fn registration_from_row(row: &PgRow) -> Result<VerificationRegistration, RepositoryError> {
    Ok(VerificationRegistration {
        id: row.try_get("registration_id").map_err(storage)?,
        definition: serde_json::from_value(row.try_get("definition_snapshot").map_err(storage)?)
            .map_err(|_| record("registered definition snapshot"))?,
        issuer_did: row.try_get("issuer_did").map_err(storage)?,
        policy_digest: row.try_get("policy_digest").map_err(storage)?,
        protocol: serde_json::from_value(row.try_get("protocol").map_err(storage)?)
            .map_err(|_| record("registered verification protocol"))?,
        expiry_minutes: row
            .try_get::<Option<i16>, _>("expiry_minutes")
            .map_err(storage)?
            .map(u16::try_from)
            .transpose()
            .map_err(number_storage)?,
        disabled: row.try_get("disabled").map_err(storage)?,
    })
}
