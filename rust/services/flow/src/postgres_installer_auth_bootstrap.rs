use super::*;
use crate::{
    ApplicationFlowBinding, ApplicationFlowBindingError, InstallerAuthBootstrapOperation,
    InstallerAuthBootstrapReceipt, InstallerAuthBootstrapRequest, UpdateApplicationFlowBinding,
};

impl PostgresFlowRepository {
    /// Persist the initial definition, active binding and installation receipt
    /// together. The ordinary definition writer and binding CAS remain owners.
    pub async fn installer_auth_bootstrap(
        &self,
        request: &InstallerAuthBootstrapRequest,
        now: time::OffsetDateTime,
    ) -> Result<InstallerAuthBootstrapReceipt, ApplicationFlowBindingError> {
        request.validate_shape()?;
        if request.operation == InstallerAuthBootstrapOperation::Status {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        let now = now
            .replace_nanosecond(now.nanosecond() / 1_000 * 1_000)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let request_digest = request.request_digest()?;
        let installation_id = Uuid::parse_str(&request.installation_id)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let request_id = Uuid::parse_str(&request.request_id)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!(
                "marty.flow/installer-auth-bootstrap/{}/{}",
                request.organization_id, request.application_id
            ))
            .execute(&mut *transaction)
            .await
            .map_err(storage)?;
        let prior = sqlx::query(
            "SELECT organization_id, application_id, request_digest, flow_definition_id, \
             binding_snapshot, receipt, rolled_back \
             FROM flow_service.installer_auth_bootstrap_receipts \
             WHERE installation_id=$1 AND request_id=$2 FOR UPDATE",
        )
        .bind(installation_id)
        .bind(request_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(storage)?;

        let receipt = if let Some(prior) = prior {
            let recorded_digest: String = prior.try_get("request_digest").map_err(storage)?;
            if recorded_digest != request_digest {
                return Err(ApplicationFlowBindingError::Changed);
            }
            let expected: ApplicationFlowBinding = serde_json::from_value(
                prior
                    .try_get::<Value, _>("binding_snapshot")
                    .map_err(storage)?,
            )
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
            // Follow the same definition -> binding lock order as normal use.
            let definition =
                application_binding::locked_definition(&mut transaction, &expected.definition)
                    .await?
                    .ok_or(ApplicationFlowBindingError::Unavailable)?;
            let current = application_binding::locked_binding(
                &mut transaction,
                &request.organization_id,
                &request.application_id,
            )
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
            let (rolled_back, receipt) = matching_receipt(request, &prior, &current, &definition)
                .ok_or(ApplicationFlowBindingError::Changed)?;
            match request.operation {
                InstallerAuthBootstrapOperation::Apply if rolled_back || !current.enabled => {
                    return Err(ApplicationFlowBindingError::Unavailable);
                }
                InstallerAuthBootstrapOperation::Rollback if !rolled_back => {
                    let input = UpdateApplicationFlowBinding {
                        organization_id: current.organization_id.clone(),
                        flow_definition_id: current.definition.definition_id.clone(),
                        flow_definition_version: current.definition.version,
                        issuer_did: current.issuer_did.clone(),
                        oidc: current.oidc.clone(),
                        account_policy: current.account_policy.clone(),
                        enabled: false,
                        expected_revision: current.revision,
                    };
                    let expected_revision = current.revision;
                    let disabled = current.disabled_revision(&input, now)?;
                    if !application_binding::write_application_flow_binding(
                        &mut transaction,
                        &disabled,
                        expected_revision,
                    )
                    .await?
                    {
                        return Err(ApplicationFlowBindingError::Changed);
                    }
                    let receipt = request.receipt(&disabled);
                    sqlx::query(
                        "UPDATE flow_service.installer_auth_bootstrap_receipts \
                         SET binding_snapshot=$3, receipt=$4, rolled_back=true, updated_at=$5 \
                         WHERE installation_id=$1 AND request_id=$2 AND NOT rolled_back",
                    )
                    .bind(installation_id)
                    .bind(request_id)
                    .bind(owned_binding_snapshot(&disabled)?)
                    .bind(json(&receipt)?)
                    .bind(now)
                    .execute(&mut *transaction)
                    .await
                    .map_err(storage)?;
                    receipt
                }
                // Preserve the legacy diagnostic operation without changing
                // its durable owner receipt. Exact mutation retries return
                // the already validated receipt, including after expiry.
                InstallerAuthBootstrapOperation::Inspect => request.receipt(&current),
                _ => receipt,
            }
        } else {
            if request.operation != InstallerAuthBootstrapOperation::Apply {
                return Err(ApplicationFlowBindingError::Unavailable);
            }
            let already_owned: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM flow_service.installer_auth_bootstrap_receipts \
                 WHERE organization_id=$1 AND application_id=$2)",
            )
            .bind(&request.organization_id)
            .bind(&request.application_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(storage)?;
            if already_owned {
                return Err(ApplicationFlowBindingError::Changed);
            }
            // Lock and owner-check waits cannot extend the signed grant. The
            // first mutation uses the current database clock, not caller time.
            let now = application_binding::database_time(&mut transaction).await?;
            let (definition, binding) = request.prepare(now)?;
            // Insert-only refuses an existing definition, including one in a
            // different tenant. No accepted bootstrap may overwrite a Flow.
            write_definition(&mut transaction, &definition, true).await?;
            if !application_binding::write_application_flow_binding(&mut transaction, &binding, 0)
                .await?
            {
                return Err(ApplicationFlowBindingError::Changed);
            }
            let receipt = request.receipt(&binding);
            sqlx::query(
                "INSERT INTO flow_service.installer_auth_bootstrap_receipts \
                 (installation_id, request_id, organization_id, application_id, request_digest, \
                  flow_definition_id, binding_snapshot, receipt, created_at, updated_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)",
            )
            .bind(installation_id)
            .bind(request_id)
            .bind(&request.organization_id)
            .bind(&request.application_id)
            .bind(&request_digest)
            .bind(&request.flow_definition_id)
            .bind(owned_binding_snapshot(&binding)?)
            .bind(json(&receipt)?)
            .bind(now)
            .execute(&mut *transaction)
            .await
            .map_err(storage)?;
            // Any wait in the canonical writers or receipt insert must leave
            // the original grant live; refusal rolls all three writes back.
            request.require_live(application_binding::database_time(&mut transaction).await?)?;
            receipt
        };
        transaction.commit().await.map_err(storage)?;
        Ok(receipt)
    }
}

pub(super) fn matching_receipt(
    request: &InstallerAuthBootstrapRequest,
    prior: &PgRow,
    current: &ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
) -> Option<(bool, InstallerAuthBootstrapReceipt)> {
    if prior.try_get::<String, _>("organization_id").ok()? != request.organization_id
        || prior.try_get::<String, _>("application_id").ok()? != request.application_id
        || prior.try_get::<String, _>("flow_definition_id").ok()? != request.flow_definition_id
        || prior.try_get::<String, _>("request_digest").ok()? != request.request_digest().ok()?
    {
        return None;
    }
    let expected: ApplicationFlowBinding =
        serde_json::from_value(prior.try_get::<Value, _>("binding_snapshot").ok()?).ok()?;
    let receipt: InstallerAuthBootstrapReceipt =
        serde_json::from_value(prior.try_get::<Value, _>("receipt").ok()?).ok()?;
    let rolled_back: bool = prior.try_get("rolled_back").ok()?;
    request
        .validate_owned_receipt(&expected, current, definition, &receipt, rolled_back)
        .ok()?;
    Some((rolled_back, receipt))
}

fn owned_binding_snapshot(binding: &ApplicationFlowBinding) -> Result<Value, RepositoryError> {
    // Public binding serialization intentionally omits these private fields.
    // The durable owner receipt retains them for exact drift detection.
    let mut value = json(binding)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| record("installer binding snapshot"))?;
    object.insert(
        "definition_snapshot".into(),
        json(&binding.definition_snapshot)?,
    );
    object.insert(
        "dependency_configuration_digest".into(),
        json(&binding.dependency_configuration_digest)?,
    );
    object.insert(
        "composition_definition_snapshot".into(),
        json(&binding.composition_definition_snapshot)?,
    );
    Ok(value)
}
