//! Read-only observation of the exact installation-owned bootstrap outcome.
//! Absence is distinct from drift; neither observation authorizes replay.

use super::*;
use crate::{
    ApplicationFlowBinding, ApplicationFlowBindingError, InstallerAuthBootstrapOperation,
    InstallerAuthBootstrapReceipt, InstallerAuthBootstrapRequest, InstallerAuthBootstrapState,
    InstallerAuthBootstrapStatus,
};

impl PostgresFlowRepository {
    pub async fn installer_auth_bootstrap_status(
        &self,
        request: &InstallerAuthBootstrapRequest,
    ) -> Result<InstallerAuthBootstrapStatus, ApplicationFlowBindingError> {
        request.validate_shape()?;
        if request.operation != InstallerAuthBootstrapOperation::Status {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        if let Some(reference) = &request.provider_registration {
            reference
                .validate()
                .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        }
        let installation_id = Uuid::parse_str(&request.installation_id)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let request_id = Uuid::parse_str(&request.request_id)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let organization_id = Uuid::parse_str(&request.organization_id)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        // Establish one snapshot before validating schema and owner records.
        // No advisory lock, FOR SHARE/UPDATE, migration, or write is permitted.
        let observed_at = sqlx::query_scalar("SELECT transaction_timestamp()")
            .fetch_one(&mut *transaction)
            .await
            .map_err(unavailable)?;
        crate::migration::validate_connection_for_organization(&mut transaction, organization_id)
            .await
            .map_err(|_| ApplicationFlowBindingError::Unavailable)?;
        let prior = sqlx::query(
            "SELECT organization_id, application_id, request_digest, flow_definition_id, \
             binding_snapshot, receipt, rolled_back \
             FROM flow_service.installer_auth_bootstrap_receipts \
             WHERE installation_id=$1 AND request_id=$2",
        )
        .bind(installation_id)
        .bind(request_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let conflicting_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM flow_service.installer_auth_bootstrap_receipts \
             WHERE ((organization_id=$1 AND application_id=$2) OR flow_definition_id=$3) \
               AND (installation_id<>$4 OR request_id<>$5))",
        )
        .bind(&request.organization_id)
        .bind(&request.application_id)
        .bind(&request.flow_definition_id)
        .bind(installation_id)
        .bind(request_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let binding = sqlx::query(
            "SELECT * FROM flow_service.application_flow_bindings \
             WHERE organization_id=$1 AND application_id=$2",
        )
        .bind(&request.organization_id)
        .bind(&request.application_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        // The definition identifier is globally unique. A foreign definition
        // occupying it is drift too, even when this tenant has no binding yet.
        let definition = sqlx::query("SELECT * FROM flow_service.flow_definitions WHERE id=$1")
            .bind(&request.flow_definition_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(unavailable)?;
        let (state, receipt) =
            if !conflicting_owner && prior.is_none() && binding.is_none() && definition.is_none() {
                (InstallerAuthBootstrapState::NotApplied, None)
            } else if !conflicting_owner {
                matching_receipt(
                    request,
                    prior.as_ref(),
                    binding.as_ref(),
                    definition.as_ref(),
                )
                .map_or(
                    (InstallerAuthBootstrapState::Drift, None),
                    |(rolled_back, receipt)| {
                        (
                            if rolled_back {
                                InstallerAuthBootstrapState::RolledBack
                            } else {
                                InstallerAuthBootstrapState::Applied
                            },
                            Some(receipt),
                        )
                    },
                )
            } else {
                (InstallerAuthBootstrapState::Drift, None)
            };
        let status = InstallerAuthBootstrapStatus::new(request, observed_at, state, receipt)?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(status)
    }
}

fn unavailable(_: sqlx::Error) -> ApplicationFlowBindingError {
    ApplicationFlowBindingError::Unavailable
}

fn matching_receipt(
    request: &InstallerAuthBootstrapRequest,
    prior: Option<&PgRow>,
    binding: Option<&PgRow>,
    definition: Option<&PgRow>,
) -> Option<(bool, InstallerAuthBootstrapReceipt)> {
    let prior = prior?;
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
    let current = application_binding::binding_from_row(binding?).ok()?;
    let definition = definition_from_row(definition?).ok()?;
    request.validate_owned_binding(&expected).ok()?;
    let mut original = request.clone();
    original.operation = if rolled_back {
        InstallerAuthBootstrapOperation::Rollback
    } else {
        InstallerAuthBootstrapOperation::Apply
    };
    if current != expected
        || definition != expected.definition_snapshot
        || expected.organization_id != request.organization_id
        || expected.application_id != request.application_id
        || expected.definition.organization_id != request.organization_id
        || expected.definition.definition_id != request.flow_definition_id
        || expected.definition.version != request.flow_definition_version
        || expected.enabled == rolled_back
        || expected.revision != if rolled_back { 2 } else { 1 }
        || receipt != original.receipt(&expected)
    {
        return None;
    }
    Some((rolled_back, receipt))
}
