//! Read-only reconciliation of a durable first-administrator owner receipt.
//! A matching legacy tuple is unowned; observation never adopts it or grants
//! permission to replay an interrupted installer job.

use serde::Serialize;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    installer_auth_bootstrap::{
        decode_owned_record, InstallerAuthBootstrapError, InstallerAuthBootstrapLinkSnapshot,
        InstallerAuthBootstrapOperation, InstallerAuthBootstrapReceipt,
        InstallerAuthBootstrapRequest,
    },
    oidc_bootstrap_status::{observe_identity, BootstrapState, ObservedBootstrapIdentity},
    postgres::PostgresOrganizationStore,
};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerAuthBootstrapState {
    NotApplied,
    Applied,
    RolledBack,
    Unowned,
    Drift,
}

#[derive(Serialize)]
pub struct InstallerAuthBootstrapStatus {
    pub schema: &'static str,
    pub installation_id: String,
    pub request_id: String,
    pub authorization_sha256: String,
    pub organization_id: String,
    pub member_id: String,
    pub principal_id: String,
    pub issuer: String,
    pub identity_digest: String,
    pub request_digest: String,
    pub state: InstallerAuthBootstrapState,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub observed_at: OffsetDateTime,
    pub read_only: bool,
    pub automatic_replay_allowed: bool,
    pub receipt: Option<InstallerAuthBootstrapReceipt>,
}

impl PostgresOrganizationStore {
    pub async fn installer_auth_bootstrap_status(
        &self,
        request: &InstallerAuthBootstrapRequest,
    ) -> Result<InstallerAuthBootstrapStatus, InstallerAuthBootstrapError> {
        request.validate_shape()?;
        if request.operation != InstallerAuthBootstrapOperation::Status {
            return Err(InstallerAuthBootstrapError::Invalid);
        }
        let installation_id = Uuid::parse_str(&request.installation_id)
            .map_err(|_| InstallerAuthBootstrapError::Invalid)?;
        let request_id = Uuid::parse_str(&request.request_id)
            .map_err(|_| InstallerAuthBootstrapError::Invalid)?;
        let organization_id = Uuid::parse_str(&request.organization_id)
            .map_err(|_| InstallerAuthBootstrapError::Invalid)?;
        let member_id = Uuid::parse_str(&request.member_id)
            .map_err(|_| InstallerAuthBootstrapError::Invalid)?;
        let identity_digest = request.identity_digest()?;
        let request_digest = request.request_digest()?;
        let mut transaction = self.pool().begin().await.map_err(unavailable)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        let observed_at = sqlx::query_scalar("SELECT transaction_timestamp()")
            .fetch_one(&mut *transaction)
            .await
            .map_err(unavailable)?;
        crate::migration::validate_connection(&mut transaction)
            .await
            .map_err(|_| InstallerAuthBootstrapError::Unavailable)?;
        let prior = sqlx::query(
            "SELECT * FROM organization_service.installer_auth_bootstrap_receipts
             WHERE installation_id=$1 AND request_id=$2",
        )
        .bind(installation_id)
        .bind(request_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let conflicting_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM organization_service.installer_auth_bootstrap_receipts
             WHERE organization_id=$1 AND (installation_id<>$2 OR request_id<>$3))",
        )
        .bind(organization_id)
        .bind(installation_id)
        .bind(request_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let identity = observe_identity(
            self,
            &mut transaction,
            &request.principal_id,
            organization_id,
            member_id,
            &identity_digest,
        )
        .await
        .map_err(|_| InstallerAuthBootstrapError::Unavailable)?;
        let (state, receipt) = if conflicting_owner {
            (InstallerAuthBootstrapState::Drift, None)
        } else if let Some(prior) = prior.as_ref() {
            matching_receipt(prior, &identity, request).map_or(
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
            let state = match identity.state {
                BootstrapState::Unbound => InstallerAuthBootstrapState::NotApplied,
                BootstrapState::Linked | BootstrapState::Revoked => {
                    if unowned_identity_matches(&identity, request) {
                        InstallerAuthBootstrapState::Unowned
                    } else {
                        InstallerAuthBootstrapState::Drift
                    }
                }
                BootstrapState::Drift => InstallerAuthBootstrapState::Drift,
            };
            (state, None)
        };
        transaction.commit().await.map_err(unavailable)?;
        Ok(InstallerAuthBootstrapStatus {
            schema: "elevenid.installer-managed-auth-organization-owned-status/v1",
            installation_id: request.installation_id.clone(),
            request_id: request.request_id.clone(),
            authorization_sha256: request.authorization_sha256.clone(),
            organization_id: request.organization_id.clone(),
            member_id: request.member_id.clone(),
            principal_id: request.principal_id.clone(),
            issuer: request.issuer.clone(),
            identity_digest,
            request_digest,
            state,
            observed_at,
            read_only: true,
            automatic_replay_allowed: false,
            receipt,
        })
    }
}

fn unavailable(_: sqlx::Error) -> InstallerAuthBootstrapError {
    InstallerAuthBootstrapError::Unavailable
}

fn unowned_identity_matches(
    identity: &ObservedBootstrapIdentity,
    request: &InstallerAuthBootstrapRequest,
) -> bool {
    let Some(link) = identity
        .link
        .as_ref()
        .and_then(|row| InstallerAuthBootstrapLinkSnapshot::from_row(row).ok())
    else {
        return false;
    };
    let Ok(digest) = request.identity_digest() else {
        return false;
    };
    // Legacy tuples need not have been created during this request's grant.
    // Validate their live structure without inferring installer ownership.
    link.organization_id.to_string() == request.organization_id
        && link.member_id.to_string() == request.member_id
        && link.principal_id == request.principal_id
        && link.identity_digest == digest
        && link
            .issuer
            .as_deref()
            .is_none_or(|issuer| issuer == request.issuer)
        && link
            .revoked_at
            .is_none_or(|revoked_at| revoked_at >= link.created_at)
        && link.revoked_at.is_some() == (identity.state == BootstrapState::Revoked)
}

fn matching_receipt(
    prior: &PgRow,
    identity: &ObservedBootstrapIdentity,
    request: &InstallerAuthBootstrapRequest,
) -> Option<(bool, InstallerAuthBootstrapReceipt)> {
    let current = InstallerAuthBootstrapLinkSnapshot::from_row(identity.link.as_ref()?).ok()?;
    let (_, rolled_back, receipt) = decode_owned_record(prior, request, &current).ok()?;
    let expected_state = if rolled_back {
        BootstrapState::Revoked
    } else {
        BootstrapState::Linked
    };
    if identity.state != expected_state {
        return None;
    }
    Some((rolled_back, receipt))
}
