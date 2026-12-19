//! Read-only local discovery for a signed installation bootstrap review.
//! The correlation identifiers and receipt are not an authorization capability.
//! The later bootstrap write rechecks its live, locked eligibility independently.
use std::{
    error::Error,
    io::{self, Read},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    ConnectOptions,
};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    oidc_identity_links::{bootstrap_admin_member_eligible, bootstrap_admin_organization_eligible},
    postgres::PostgresOrganizationStore,
};

const REQUEST_SCHEMA: &str = "elevenid.installer-managed-auth-organization-inspect/v1";
const RECEIPT_SCHEMA: &str = "elevenid.installer-managed-auth-organization-inspection/v1";
const MAX_REQUEST_BYTES: u64 = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectionRequest {
    schema: String,
    installation_id: String,
    request_id: String,
    organization_id: String,
}

#[derive(Serialize)]
struct InspectionReceipt {
    schema: &'static str,
    installation_id: String,
    request_id: String,
    organization_id: String,
    member_id: String,
    automatic_replay_allowed: bool,
}

#[derive(Debug, Error)]
enum InspectionError {
    #[error("Organization bootstrap inspection request is invalid")]
    Invalid,
    #[error("Organization bootstrap inspection requires the exact installation organization")]
    WrongOrganization,
    #[error("Organization bootstrap inspection requires the existing owned schema")]
    Schema,
    #[error("Organization bootstrap inspection is unavailable for this organization state")]
    Ineligible,
    #[error("Organization bootstrap inspection storage is unavailable")]
    Storage,
}

fn canonical_id(value: &str) -> Result<Uuid, InspectionError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == value)
        .ok_or(InspectionError::Invalid)
}

async fn inspect(
    store: &PostgresOrganizationStore,
    request: InspectionRequest,
    organization_id: Uuid,
) -> Result<InspectionReceipt, InspectionError> {
    let mut tx = store
        .pool()
        .begin()
        .await
        .map_err(|_| InspectionError::Storage)?;
    // One repeatable read-only snapshot, including schema validation. No row
    // locking, migrations, roles, memberships, links, or receipts are written.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|_| InspectionError::Storage)?;
    crate::migration::validate_connection(&mut tx)
        .await
        .map_err(|_| InspectionError::Schema)?;
    let organization = store
        .organization_by_id_in_transaction(&mut tx, organization_id)
        .await
        .map_err(|_| InspectionError::Storage)?
        .ok_or(InspectionError::Ineligible)?;
    if !bootstrap_admin_organization_eligible(&organization) {
        return Err(InspectionError::Ineligible);
    }
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM organization_service.members
                       WHERE organization_id=$1 AND COALESCE(user_id,'') <> '')
           OR EXISTS(SELECT 1 FROM organization_service.oidc_identity_links WHERE organization_id=$1)",
    ).bind(organization_id).fetch_one(&mut *tx).await.map_err(|_| InspectionError::Storage)?;
    if occupied {
        return Err(InspectionError::Ineligible);
    }
    let candidates = store
        .unbound_startup_admins_in_transaction(&mut tx, organization_id)
        .await
        .map_err(|_| InspectionError::Storage)?;
    let [member] = candidates.as_slice() else {
        return Err(InspectionError::Ineligible);
    };
    if member.id.is_nil()
        || !member.user_id.is_empty()
        || !bootstrap_admin_member_eligible(member, organization_id)
    {
        return Err(InspectionError::Ineligible);
    }
    let member_id = member.id.to_string();
    tx.commit().await.map_err(|_| InspectionError::Storage)?;
    Ok(InspectionReceipt {
        schema: RECEIPT_SCHEMA,
        installation_id: request.installation_id,
        request_id: request.request_id,
        organization_id: request.organization_id,
        member_id,
        automatic_replay_allowed: false,
    })
}

pub async fn run_oidc_bootstrap_inspect() -> Result<(), Box<dyn Error>> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err(InspectionError::Invalid.into());
    }
    let request: InspectionRequest =
        serde_json::from_slice(&bytes).map_err(|_| InspectionError::Invalid)?;
    if request.schema != REQUEST_SCHEMA {
        return Err(InspectionError::Invalid.into());
    }
    canonical_id(&request.installation_id)?;
    canonical_id(&request.request_id)?;
    let organization_id = canonical_id(&request.organization_id)?;
    if std::env::var("MARTY_ORG_ID").ok().as_deref() != Some(request.organization_id.as_str()) {
        return Err(InspectionError::WrongOrganization.into());
    }
    let database = std::env::var("DATABASE_URL").map_err(|_| InspectionError::Storage)?;
    let options = database
        .parse::<PgConnectOptions>()
        .map_err(|_| InspectionError::Storage)?
        .disable_statement_logging();
    let receipt = tokio::time::timeout(Duration::from_secs(30), async {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await
            .map_err(|_| InspectionError::Storage)?;
        let result = inspect(
            &PostgresOrganizationStore::new(pool.clone()),
            request,
            organization_id,
        )
        .await;
        pool.close().await;
        result
    })
    .await
    .map_err(|_| InspectionError::Storage)??;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}
