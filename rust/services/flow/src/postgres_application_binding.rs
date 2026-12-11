use super::*;
use crate::{ApplicationFlowBinding, VerificationDefinitionBinding};

impl PostgresFlowRepository {
    pub async fn application_flow_binding(
        &self,
        organization_id: &str,
        application_id: &str,
    ) -> Result<Option<ApplicationFlowBinding>, RepositoryError> {
        sqlx::query("SELECT * FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2")
            .bind(organization_id).bind(application_id).fetch_optional(&self.pool).await.map_err(storage)?
            .map(|row| binding_from_row(&row)).transpose()
    }

    pub async fn save_application_flow_binding(
        &self,
        binding: &ApplicationFlowBinding,
        expected_revision: u64,
    ) -> Result<bool, RepositoryError> {
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        if binding.enabled {
            let current = locked_definition(&mut transaction, &binding.definition).await?;
            if current.as_ref() != Some(&binding.definition_snapshot) {
                transaction.rollback().await.map_err(storage)?;
                return Ok(false);
            }
        }
        if binding.revision
            != expected_revision
                .checked_add(1)
                .ok_or_else(|| record("application binding revision"))?
        {
            return Err(record("application binding revision"));
        }
        // Compare-and-swap includes the absent-row case. A stale update can
        // never silently create a binding after another operator removed it.
        let changed = if expected_revision == 0 {
            sqlx::query("INSERT INTO flow_service.application_flow_bindings \
                (organization_id,application_id,definition_id,definition_version,definition_snapshot,issuer_did,policy_configuration_digest,account_policy,enabled,revision,updated_at,dependency_configuration_digest) \
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING")
        } else {
            sqlx::query("UPDATE flow_service.application_flow_bindings SET definition_id=$3,definition_version=$4,definition_snapshot=$5,issuer_did=$6,policy_configuration_digest=$7,account_policy=$8,enabled=$9,revision=$10,updated_at=$11,dependency_configuration_digest=$12 \
                WHERE organization_id=$1 AND application_id=$2 AND revision=$10-1")
        };
        let changed = changed
            .bind(&binding.organization_id)
            .bind(&binding.application_id)
            .bind(&binding.definition.definition_id)
            .bind(i32::try_from(binding.definition.version).map_err(number_storage)?)
            .bind(json(&binding.definition_snapshot)?)
            .bind(&binding.issuer_did)
            .bind(&binding.policy_configuration_digest)
            .bind(&binding.account_policy)
            .bind(binding.enabled)
            .bind(i64::try_from(binding.revision).map_err(number_storage)?)
            .bind(binding.updated_at)
            .bind(&binding.dependency_configuration_digest)
            .execute(&mut *transaction)
            .await
            .map_err(storage)?
            .rows_affected()
            == 1;
        transaction.commit().await.map_err(storage)?;
        Ok(changed)
    }

    pub(crate) async fn save_bound_verification_start(
        &self,
        prepared: &crate::application_binding::PreparedBoundVerification,
    ) -> Result<bool, RepositoryError> {
        self.save_started_instance_with_intent(
            &prepared.verification.instance,
            None,
            None,
            None,
            None,
            None,
            Some(prepared),
        )
        .await
    }
}

pub(super) async fn validate_start(
    connection: &mut sqlx::PgConnection,
    prepared: &crate::application_binding::PreparedBoundVerification,
) -> Result<(), RepositoryError> {
    // Lock in the same order as updates: definition, then application binding.
    let definition = locked_definition(connection, &prepared.binding.definition)
        .await?
        .ok_or_else(|| record("bound verification definition unavailable"))?;
    let current = sqlx::query("SELECT * FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2 FOR SHARE")
        .bind(&prepared.binding.organization_id).bind(&prepared.binding.application_id)
        .fetch_optional(&mut *connection).await.map_err(storage)?
        .map(|row| binding_from_row(&row)).transpose()?;
    if current.as_ref() != Some(&prepared.binding) {
        return Err(record("application Flow binding changed"));
    }
    prepared
        .binding
        .validate_selection(
            &prepared.binding.organization_id,
            &prepared.binding.application_id,
            &definition,
        )
        .map_err(|_| record("bound verification definition changed"))?;
    let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(storage)?;
    if prepared
        .verification
        .instance
        .expires_at
        .is_none_or(|expiry| expiry <= now)
        || prepared.verification.instance.organization_id != prepared.binding.organization_id
        || prepared.verification.instance.flow_definition_id
            != prepared.binding.definition.definition_id
    {
        return Err(record("bound verification expired or mismatched"));
    }
    Ok(())
}

async fn locked_definition(
    connection: &mut sqlx::PgConnection,
    binding: &VerificationDefinitionBinding,
) -> Result<Option<FlowDefinitionRecord>, RepositoryError> {
    sqlx::query(
        "SELECT * FROM flow_service.flow_definitions WHERE id=$1 AND organization_id=$2 FOR SHARE",
    )
    .bind(&binding.definition_id)
    .bind(&binding.organization_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(storage)?
    .map(|row| definition_from_row(&row))
    .transpose()
}

fn binding_from_row(row: &PgRow) -> Result<ApplicationFlowBinding, RepositoryError> {
    let organization_id: String = row.try_get("organization_id").map_err(storage)?;
    let definition_snapshot: Value = row.try_get("definition_snapshot").map_err(storage)?;
    Ok(ApplicationFlowBinding {
        definition: VerificationDefinitionBinding {
            organization_id: organization_id.clone(),
            definition_id: row.try_get("definition_id").map_err(storage)?,
            version: u32::try_from(
                row.try_get::<i32, _>("definition_version")
                    .map_err(storage)?,
            )
            .map_err(number_storage)?,
        },
        organization_id,
        application_id: row.try_get("application_id").map_err(storage)?,
        issuer_did: row.try_get("issuer_did").map_err(storage)?,
        policy_configuration_digest: row
            .try_get("policy_configuration_digest")
            .map_err(storage)?,
        account_policy: row.try_get("account_policy").map_err(storage)?,
        enabled: row.try_get("enabled").map_err(storage)?,
        revision: u64::try_from(row.try_get::<i64, _>("revision").map_err(storage)?)
            .map_err(number_storage)?,
        updated_at: row.try_get("updated_at").map_err(storage)?,
        definition_snapshot: serde_json::from_value(definition_snapshot)
            .map_err(|_| record("application definition snapshot"))?,
        dependency_configuration_digest: row
            .try_get("dependency_configuration_digest")
            .map_err(storage)?,
    })
}
