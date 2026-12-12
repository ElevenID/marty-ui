//! Read-only local observation of the exact reviewed bootstrap identity.
//!
//! This tuple diagnostic does not consult durable installer ownership records.
//! Correlation fields identify the requested observation; they do not prove that
//! this installation created the link or authorize replay, recovery or rollback.

use std::{
    error::Error,
    io::{self, Read},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgRow},
    ConnectOptions, Postgres, Row, Transaction,
};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    oidc_identity_links::{
        bootstrap_admin_member_eligible, bootstrap_admin_organization_eligible, identity_digest,
    },
    postgres::PostgresOrganizationStore,
};

const REQUEST_SCHEMA: &str = "elevenid.installer-managed-auth-organization-status-request/v1";
const STATUS_SCHEMA: &str = "elevenid.installer-managed-auth-organization-status/v1";
const MAX_REQUEST_BYTES: u64 = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusRequest {
    schema: String,
    installation_id: String,
    request_id: String,
    authorization_sha256: String,
    organization_id: String,
    member_id: String,
    principal_id: String,
    issuer: String,
    subject: String,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BootstrapState {
    Unbound,
    Linked,
    Revoked,
    Drift,
}

pub(crate) struct ObservedBootstrapIdentity {
    pub(crate) state: BootstrapState,
    pub(crate) link: Option<PgRow>,
}

impl ObservedBootstrapIdentity {
    fn without_link(state: BootstrapState) -> Self {
        Self { state, link: None }
    }
}

#[derive(Serialize)]
struct BootstrapStatus {
    schema: &'static str,
    installation_id: String,
    request_id: String,
    authorization_sha256: String,
    organization_id: String,
    member_id: String,
    principal_id: String,
    issuer: String,
    identity_digest: String,
    state: BootstrapState,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    observed_at: OffsetDateTime,
    read_only: bool,
    automatic_replay_allowed: bool,
}

#[derive(Debug, Error)]
pub(crate) enum StatusError {
    #[error("Organization bootstrap status request is invalid")]
    Invalid,
    #[error("Organization bootstrap status requires the exact installation organization")]
    WrongOrganization,
    #[error("Organization bootstrap status requires the existing owned schema")]
    Schema,
    #[error("Organization bootstrap status storage is unavailable")]
    Storage,
}

fn canonical_id(value: &str) -> Result<Uuid, StatusError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == value)
        .ok_or(StatusError::Invalid)
}

pub(crate) async fn observe_identity(
    store: &PostgresOrganizationStore,
    tx: &mut Transaction<'_, Postgres>,
    principal_id: &str,
    organization_id: Uuid,
    member_id: Uuid,
    digest: &str,
) -> Result<ObservedBootstrapIdentity, StatusError> {
    let organization = store
        .organization_by_id_in_transaction(tx, organization_id)
        .await
        .map_err(|_| StatusError::Storage)?;
    if !organization
        .as_ref()
        .is_some_and(bootstrap_admin_organization_eligible)
    {
        return Ok(ObservedBootstrapIdentity::without_link(
            BootstrapState::Drift,
        ));
    }
    let member = store
        .member_by_id_in_transaction(tx, member_id)
        .await
        .map_err(|_| StatusError::Storage)?;
    let Some(member) =
        member.filter(|member| bootstrap_admin_member_eligible(member, organization_id))
    else {
        return Ok(ObservedBootstrapIdentity::without_link(
            BootstrapState::Drift,
        ));
    };
    let link = sqlx::query(
        "SELECT *, revoked_at IS NOT NULL AS revoked
         FROM organization_service.oidc_identity_links
         WHERE organization_id=$1 AND identity_digest=$2",
    )
    .bind(organization_id)
    .bind(digest)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| StatusError::Storage)?;
    if let Some(link) = link {
        let linked_member: Uuid = link
            .try_get("member_id")
            .map_err(|_| StatusError::Storage)?;
        let linked_principal: String = link
            .try_get("principal_id")
            .map_err(|_| StatusError::Storage)?;
        let revoked: bool = link.try_get("revoked").map_err(|_| StatusError::Storage)?;
        if linked_member != member_id
            || linked_principal != principal_id
            || member.user_id != principal_id
        {
            return Ok(ObservedBootstrapIdentity::without_link(
                BootstrapState::Drift,
            ));
        }
        return Ok(ObservedBootstrapIdentity {
            state: if revoked {
                BootstrapState::Revoked
            } else {
                BootstrapState::Linked
            },
            link: Some(link),
        });
    }
    if !member.user_id.is_empty() {
        return Ok(ObservedBootstrapIdentity::without_link(
            BootstrapState::Drift,
        ));
    }
    // An unbound target alone is not an untouched first-admin installation.
    // Preserve the original inspection's refusal of occupied or ambiguous state.
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM organization_service.members
                       WHERE organization_id=$1 AND COALESCE(user_id,'') <> '')
           OR EXISTS(SELECT 1 FROM organization_service.oidc_identity_links WHERE organization_id=$1)",
    )
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| StatusError::Storage)?;
    if occupied {
        return Ok(ObservedBootstrapIdentity::without_link(
            BootstrapState::Drift,
        ));
    }
    let candidates = store
        .unbound_startup_admins_in_transaction(tx, organization_id)
        .await
        .map_err(|_| StatusError::Storage)?;
    Ok(ObservedBootstrapIdentity::without_link(
        match candidates.as_slice() {
            [candidate] if candidate.id == member_id => BootstrapState::Unbound,
            _ => BootstrapState::Drift,
        },
    ))
}

async fn observe(
    store: &PostgresOrganizationStore,
    request: StatusRequest,
    organization_id: Uuid,
    member_id: Uuid,
    identity_digest: String,
) -> Result<BootstrapStatus, StatusError> {
    let mut tx = store
        .pool()
        .begin()
        .await
        .map_err(|_| StatusError::Storage)?;
    // Schema, membership, roles and the exact link share one nonlocking snapshot.
    // No migration, ownership record or other application data is written.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|_| StatusError::Storage)?;
    crate::migration::validate_connection(&mut tx)
        .await
        .map_err(|_| StatusError::Schema)?;
    let observed_at: OffsetDateTime = sqlx::query_scalar("SELECT transaction_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| StatusError::Storage)?;
    let identity = observe_identity(
        store,
        &mut tx,
        &request.principal_id,
        organization_id,
        member_id,
        &identity_digest,
    )
    .await?;
    tx.commit().await.map_err(|_| StatusError::Storage)?;
    Ok(BootstrapStatus {
        schema: STATUS_SCHEMA,
        installation_id: request.installation_id,
        request_id: request.request_id,
        authorization_sha256: request.authorization_sha256,
        organization_id: request.organization_id,
        member_id: request.member_id,
        principal_id: request.principal_id,
        issuer: request.issuer,
        identity_digest,
        state: identity.state,
        observed_at,
        read_only: true,
        automatic_replay_allowed: false,
    })
}

pub async fn run_oidc_bootstrap_status() -> Result<(), Box<dyn Error>> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err(StatusError::Invalid.into());
    }
    let request: StatusRequest =
        serde_json::from_slice(&bytes).map_err(|_| StatusError::Invalid)?;
    if request.schema != REQUEST_SCHEMA
        || request.authorization_sha256.len() != 64
        || !request
            .authorization_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || canonical_id(&request.principal_id)?.get_version_num() != 4
        || request.principal_id == request.subject
    {
        return Err(StatusError::Invalid.into());
    }
    canonical_id(&request.installation_id)?;
    canonical_id(&request.request_id)?;
    let organization_id = canonical_id(&request.organization_id)?;
    let member_id = canonical_id(&request.member_id)?;
    let digest =
        identity_digest(&request.issuer, &request.subject).map_err(|_| StatusError::Invalid)?;
    if std::env::var("MARTY_ORG_ID").ok().as_deref() != Some(request.organization_id.as_str()) {
        return Err(StatusError::WrongOrganization.into());
    }
    let database = std::env::var("DATABASE_URL").map_err(|_| StatusError::Storage)?;
    let options = database
        .parse::<PgConnectOptions>()
        .map_err(|_| StatusError::Storage)?
        .disable_statement_logging();
    let status = tokio::time::timeout(Duration::from_secs(30), async {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await
            .map_err(|_| StatusError::Storage)?;
        let result = observe(
            &PostgresOrganizationStore::new(pool.clone()),
            request,
            organization_id,
            member_id,
            digest,
        )
        .await;
        pool.close().await;
        result
    })
    .await
    .map_err(|_| StatusError::Storage)??;
    println!("{}", serde_json::to_string(&status)?);
    Ok(())
}
