//! Read-only observation of the exact installation-owned bootstrap outcome.
//! Absence is distinct from drift; neither observation authorizes replay.

use super::*;
use crate::{
    ApplicationFlowBindingError, InstallerAuthBootstrapOperation, InstallerAuthBootstrapReceipt,
    InstallerAuthBootstrapRequest, InstallerAuthBootstrapState, InstallerAuthBootstrapStatus,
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
    let current = application_binding::binding_from_row(binding?).ok()?;
    let definition = definition_from_row(definition?).ok()?;
    super::installer_auth_bootstrap::matching_receipt(request, prior?, &current, &definition)
}
