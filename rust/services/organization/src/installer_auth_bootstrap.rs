//! Local signed-installer ownership of the existing first-administrator writer.
//! The installer admits the exact signed grant, image, inputs and setup job.
//! Request digests correlate that authority; they are not signature verification.

use std::{
    error::Error,
    io::{self, Read},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgRow},
    ConnectOptions, PgConnection, Postgres, Row, Transaction,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    oidc_bootstrap_status::{observe_identity, BootstrapState},
    oidc_identity_links::{
        bootstrap_admin_member_eligible, bootstrap_admin_organization_eligible, identity_digest,
        OidcIdentityLinkAction, OidcIdentityLinkCommand,
    },
    postgres::PostgresOrganizationStore,
};

const REQUEST_SCHEMA: &str = "elevenid.installer-managed-auth-organization/v1";
const RECEIPT_SCHEMA: &str = "elevenid.installer-managed-auth-organization-receipt/v1";
const MAX_REQUEST_BYTES: u64 = 16_384;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerAuthBootstrapOperation {
    Apply,
    Status,
    Rollback,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerAuthBootstrapRequest {
    pub schema: String,
    pub operation: InstallerAuthBootstrapOperation,
    pub installation_id: String,
    pub request_id: String,
    pub authorization_sha256: String,
    pub organization_id: String,
    pub member_id: String,
    pub principal_id: String,
    pub issuer: String,
    pub subject: String,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub expires_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerAuthBootstrapReceipt {
    pub schema: String,
    pub operation: InstallerAuthBootstrapOperation,
    pub installation_id: String,
    pub request_id: String,
    pub authorization_sha256: String,
    pub organization_id: String,
    pub member_id: String,
    pub principal_id: String,
    pub issuer: String,
    pub identity_digest: String,
    pub request_digest: String,
    pub linked: bool,
    pub automatic_replay_allowed: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum InstallerAuthBootstrapError {
    #[error("ORGANIZATION.INSTALLER_AUTH_BOOTSTRAP_INVALID")]
    Invalid,
    #[error("ORGANIZATION.INSTALLER_AUTH_BOOTSTRAP_UNAVAILABLE")]
    Unavailable,
    #[error("ORGANIZATION.INSTALLER_AUTH_BOOTSTRAP_CHANGED")]
    Changed,
}

type Result<T> = std::result::Result<T, InstallerAuthBootstrapError>;

fn canonical_id(value: &str) -> Result<Uuid> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == value)
        .ok_or(InstallerAuthBootstrapError::Invalid)
}

fn unavailable(_: sqlx::Error) -> InstallerAuthBootstrapError {
    InstallerAuthBootstrapError::Unavailable
}

impl InstallerAuthBootstrapRequest {
    pub(crate) fn validate_shape(&self) -> Result<()> {
        let lifetime = self.expires_at - self.created_at;
        if self.schema != REQUEST_SCHEMA
            || canonical_id(&self.installation_id)?.get_version_num() != 4
            || canonical_id(&self.request_id)?.get_version_num() != 4
            || canonical_id(&self.principal_id)?.get_version_num() != 4
            || self.principal_id == self.subject
            || !crate::identity_lifecycle::valid_digest(&self.authorization_sha256)
            || !(time::Duration::seconds(1)..=time::Duration::seconds(900)).contains(&lifetime)
        {
            return Err(InstallerAuthBootstrapError::Invalid);
        }
        canonical_id(&self.organization_id)?;
        canonical_id(&self.member_id)?;
        self.identity_digest()?;
        Ok(())
    }

    pub(crate) fn identity_digest(&self) -> Result<String> {
        identity_digest(&self.issuer, &self.subject)
            .map_err(|_| InstallerAuthBootstrapError::Invalid)
    }

    pub(crate) fn request_digest(&self) -> Result<String> {
        let mut value =
            serde_json::to_value(self).map_err(|_| InstallerAuthBootstrapError::Invalid)?;
        let fields = value
            .as_object_mut()
            .ok_or(InstallerAuthBootstrapError::Invalid)?;
        fields.insert("operation".into(), Value::String("apply".into()));
        fields.remove("subject");
        fields.insert(
            "identity_digest".into(),
            Value::String(self.identity_digest()?),
        );
        value.sort_all_objects();
        let encoded =
            serde_json::to_vec(&value).map_err(|_| InstallerAuthBootstrapError::Invalid)?;
        let mut digest = Sha256::new();
        digest.update(b"marty.organization/installer-auth-bootstrap/v1\0");
        digest.update(encoded);
        Ok(format!("sha256:{:x}", digest.finalize()))
    }

    pub(crate) fn receipt(
        &self,
        operation: InstallerAuthBootstrapOperation,
        linked: bool,
    ) -> Result<InstallerAuthBootstrapReceipt> {
        if !matches!(
            (operation, linked),
            (InstallerAuthBootstrapOperation::Apply, true)
                | (InstallerAuthBootstrapOperation::Rollback, false)
        ) {
            return Err(InstallerAuthBootstrapError::Invalid);
        }
        Ok(InstallerAuthBootstrapReceipt {
            schema: RECEIPT_SCHEMA.into(),
            operation,
            installation_id: self.installation_id.clone(),
            request_id: self.request_id.clone(),
            authorization_sha256: self.authorization_sha256.clone(),
            organization_id: self.organization_id.clone(),
            member_id: self.member_id.clone(),
            principal_id: self.principal_id.clone(),
            issuer: self.issuer.clone(),
            identity_digest: self.identity_digest()?,
            request_digest: self.request_digest()?,
            linked,
            automatic_replay_allowed: false,
        })
    }

    fn require_live(&self, now: OffsetDateTime) -> Result<()> {
        if now < self.created_at || now >= self.expires_at {
            return Err(InstallerAuthBootstrapError::Unavailable);
        }
        Ok(())
    }

    fn command(&self, action: OidcIdentityLinkAction) -> Result<OidcIdentityLinkCommand> {
        Ok(OidcIdentityLinkCommand {
            action,
            organization_id: canonical_id(&self.organization_id)?,
            member_id: canonical_id(&self.member_id)?,
            principal_id: self.principal_id.clone(),
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
        })
    }
}

/// Exact owner state, including lifecycle metadata. No subject is retained.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallerAuthBootstrapLinkSnapshot {
    pub(crate) organization_id: Uuid,
    pub(crate) identity_digest: String,
    pub(crate) member_id: Uuid,
    pub(crate) principal_id: String,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub(crate) created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp::option")]
    pub(crate) revoked_at: Option<OffsetDateTime>,
    pub(crate) issuer: Option<String>,
    pub(crate) ownership_evidence_id: Option<Uuid>,
}

impl InstallerAuthBootstrapLinkSnapshot {
    pub(crate) fn from_row(row: &PgRow) -> Result<Self> {
        Ok(Self {
            organization_id: row.try_get("organization_id").map_err(unavailable)?,
            identity_digest: row.try_get("identity_digest").map_err(unavailable)?,
            member_id: row.try_get("member_id").map_err(unavailable)?,
            principal_id: row.try_get("principal_id").map_err(unavailable)?,
            created_at: row.try_get("created_at").map_err(unavailable)?,
            revoked_at: row.try_get("revoked_at").map_err(unavailable)?,
            issuer: row.try_get("issuer").map_err(unavailable)?,
            ownership_evidence_id: row.try_get("ownership_evidence_id").map_err(unavailable)?,
        })
    }

    pub(crate) fn matches_request(&self, request: &InstallerAuthBootstrapRequest) -> Result<bool> {
        Ok(
            self.organization_id == canonical_id(&request.organization_id)?
                && self.member_id == canonical_id(&request.member_id)?
                && self.principal_id == request.principal_id
                && self.identity_digest == request.identity_digest()?
                && self
                    .issuer
                    .as_deref()
                    .is_none_or(|issuer| issuer == request.issuer)
                && self.ownership_evidence_id.is_none()
                && self.created_at >= request.created_at
                && self.created_at < request.expires_at
                && self
                    .revoked_at
                    .is_none_or(|revoked| revoked >= self.created_at),
        )
    }
}

/// Shared pure consistency check for mutation and read-only status. The caller
/// separately proves the current Organization/member eligibility in its snapshot.
pub(crate) fn decode_owned_record(
    prior: &PgRow,
    request: &InstallerAuthBootstrapRequest,
    current: &InstallerAuthBootstrapLinkSnapshot,
) -> Result<(
    InstallerAuthBootstrapLinkSnapshot,
    bool,
    InstallerAuthBootstrapReceipt,
)> {
    let expected: InstallerAuthBootstrapLinkSnapshot =
        serde_json::from_value(prior.try_get("link_snapshot").map_err(unavailable)?)
            .map_err(|_| InstallerAuthBootstrapError::Changed)?;
    let receipt: InstallerAuthBootstrapReceipt =
        serde_json::from_value(prior.try_get("receipt").map_err(unavailable)?)
            .map_err(|_| InstallerAuthBootstrapError::Changed)?;
    let rolled_back: bool = prior.try_get("rolled_back").map_err(unavailable)?;
    let operation = if rolled_back {
        InstallerAuthBootstrapOperation::Rollback
    } else {
        InstallerAuthBootstrapOperation::Apply
    };
    if prior
        .try_get::<Uuid, _>("installation_id")
        .map_err(unavailable)?
        != canonical_id(&request.installation_id)?
        || prior
            .try_get::<Uuid, _>("request_id")
            .map_err(unavailable)?
            != canonical_id(&request.request_id)?
        || prior
            .try_get::<Uuid, _>("organization_id")
            .map_err(unavailable)?
            != canonical_id(&request.organization_id)?
        || prior.try_get::<Uuid, _>("member_id").map_err(unavailable)?
            != canonical_id(&request.member_id)?
        || prior
            .try_get::<String, _>("principal_id")
            .map_err(unavailable)?
            != request.principal_id
        || prior.try_get::<String, _>("issuer").map_err(unavailable)? != request.issuer
        || prior
            .try_get::<String, _>("identity_digest")
            .map_err(unavailable)?
            != request.identity_digest()?
        || prior
            .try_get::<String, _>("authorization_sha256")
            .map_err(unavailable)?
            != request.authorization_sha256
        || prior
            .try_get::<String, _>("request_digest")
            .map_err(unavailable)?
            != request.request_digest()?
        || !expected.matches_request(request)?
        || current != &expected
        || expected.revoked_at.is_some() != rolled_back
        || prior
            .try_get::<OffsetDateTime, _>("created_at")
            .map_err(unavailable)?
            != expected.created_at
        || prior
            .try_get::<OffsetDateTime, _>("updated_at")
            .map_err(unavailable)?
            != expected.revoked_at.unwrap_or(expected.created_at)
        || receipt != request.receipt(operation, !rolled_back)?
    {
        return Err(InstallerAuthBootstrapError::Changed);
    }
    Ok((expected, rolled_back, receipt))
}

async fn database_now(tx: &mut Transaction<'_, Postgres>) -> Result<OffsetDateTime> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await
        .map_err(unavailable)
}

async fn locked_link(
    tx: &mut Transaction<'_, Postgres>,
    request: &InstallerAuthBootstrapRequest,
) -> Result<Option<InstallerAuthBootstrapLinkSnapshot>> {
    sqlx::query("SELECT * FROM organization_service.oidc_identity_links WHERE organization_id=$1 AND identity_digest=$2 FOR UPDATE")
        .bind(canonical_id(&request.organization_id)?).bind(request.identity_digest()?)
        .fetch_optional(&mut **tx).await.map_err(unavailable)?
        .as_ref().map(InstallerAuthBootstrapLinkSnapshot::from_row).transpose()
}

fn encoded(value: &impl Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| InstallerAuthBootstrapError::Invalid)
}

impl PostgresOrganizationStore {
    /// Bind the initial principal, identity link and installation receipt in one
    /// transaction using the canonical link writer. Existing unowned links are
    /// never adopted, and a rolled-back request can never reactivate its link.
    pub async fn installer_auth_bootstrap(
        &self,
        request: &InstallerAuthBootstrapRequest,
    ) -> Result<InstallerAuthBootstrapReceipt> {
        request.validate_shape()?;
        if request.operation == InstallerAuthBootstrapOperation::Status {
            return Err(InstallerAuthBootstrapError::Invalid);
        }
        let installation_id = canonical_id(&request.installation_id)?;
        let request_id = canonical_id(&request.request_id)?;
        let organization_id = canonical_id(&request.organization_id)?;
        let member_id = canonical_id(&request.member_id)?;
        let digest = request.identity_digest()?;
        let request_digest = request.request_digest()?;
        let mut tx = self.pool().begin().await.map_err(unavailable)?;
        crate::migration::validate_connection(&mut tx)
            .await
            .map_err(|_| InstallerAuthBootstrapError::Unavailable)?;
        // The canonical bootstrap and identity-lifecycle owners take this parent first.
        let organization = self
            .organization_by_id_for_update_in_transaction(&mut tx, organization_id)
            .await
            .map_err(|_| InstallerAuthBootstrapError::Unavailable)?;
        if !organization
            .as_ref()
            .is_some_and(bootstrap_admin_organization_eligible)
        {
            return Err(InstallerAuthBootstrapError::Changed);
        }
        let member = self
            .member_by_id_for_update_in_transaction(&mut tx, member_id)
            .await
            .map_err(|_| InstallerAuthBootstrapError::Unavailable)?
            .filter(|member| bootstrap_admin_member_eligible(member, organization_id))
            .ok_or(InstallerAuthBootstrapError::Changed)?;
        let current = locked_link(&mut tx, request).await?;
        let prior = sqlx::query("SELECT * FROM organization_service.installer_auth_bootstrap_receipts WHERE installation_id=$1 AND request_id=$2 FOR UPDATE")
            .bind(installation_id).bind(request_id).fetch_optional(&mut *tx).await.map_err(unavailable)?;
        let conflicting_owner: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organization_service.installer_auth_bootstrap_receipts WHERE organization_id=$1 AND (installation_id<>$2 OR request_id<>$3))")
            .bind(organization_id).bind(installation_id).bind(request_id).fetch_one(&mut *tx).await.map_err(unavailable)?;
        if conflicting_owner {
            return Err(InstallerAuthBootstrapError::Changed);
        }
        let receipt = if let Some(prior) = prior {
            let (expected, rolled_back, receipt) = decode_owned_record(
                &prior,
                request,
                current
                    .as_ref()
                    .ok_or(InstallerAuthBootstrapError::Changed)?,
            )?;
            if member.user_id != request.principal_id {
                return Err(InstallerAuthBootstrapError::Changed);
            }
            if request.operation == InstallerAuthBootstrapOperation::Apply && rolled_back {
                return Err(InstallerAuthBootstrapError::Changed);
            }
            if request.operation == InstallerAuthBootstrapOperation::Rollback && !rolled_back {
                if !self
                    .apply_oidc_identity_link_in_transaction(
                        &mut tx,
                        &request.command(OidcIdentityLinkAction::Revoke)?,
                    )
                    .await
                    .map_err(|_| InstallerAuthBootstrapError::Unavailable)?
                {
                    return Err(InstallerAuthBootstrapError::Changed);
                }
                let revoked = locked_link(&mut tx, request)
                    .await?
                    .ok_or(InstallerAuthBootstrapError::Changed)?;
                let mut expected_revoked = expected;
                expected_revoked.revoked_at = revoked.revoked_at;
                if revoked.revoked_at.is_none()
                    || revoked != expected_revoked
                    || !revoked.matches_request(request)?
                {
                    return Err(InstallerAuthBootstrapError::Changed);
                }
                let receipt = request.receipt(InstallerAuthBootstrapOperation::Rollback, false)?;
                let changed = sqlx::query("UPDATE organization_service.installer_auth_bootstrap_receipts SET link_snapshot=$3,receipt=$4,rolled_back=true,updated_at=$5 WHERE installation_id=$1 AND request_id=$2 AND NOT rolled_back")
                    .bind(installation_id).bind(request_id).bind(encoded(&revoked)?).bind(encoded(&receipt)?)
                    .bind(revoked.revoked_at.ok_or(InstallerAuthBootstrapError::Changed)?)
                    .execute(&mut *tx).await.map_err(unavailable)?.rows_affected();
                if changed != 1 {
                    return Err(InstallerAuthBootstrapError::Changed);
                }
                receipt
            } else {
                // The original durable match is sufficient after grant expiry.
                // No link or receipt is rewritten by an exact repeated request.
                receipt
            }
        } else {
            if request.operation != InstallerAuthBootstrapOperation::Apply
                || current.is_some()
                || !member.user_id.is_empty()
            {
                return Err(InstallerAuthBootstrapError::Changed);
            }
            request.require_live(database_now(&mut tx).await?)?;
            let observation = observe_identity(
                self,
                &mut tx,
                &request.principal_id,
                organization_id,
                member_id,
                &digest,
            )
            .await
            .map_err(|_| InstallerAuthBootstrapError::Unavailable)?;
            if observation.state != BootstrapState::Unbound {
                return Err(InstallerAuthBootstrapError::Changed);
            }
            if !self
                .apply_oidc_identity_link_in_transaction(
                    &mut tx,
                    &request.command(OidcIdentityLinkAction::BootstrapAdmin)?,
                )
                .await
                .map_err(|_| InstallerAuthBootstrapError::Unavailable)?
            {
                return Err(InstallerAuthBootstrapError::Changed);
            }
            let link = locked_link(&mut tx, request)
                .await?
                .ok_or(InstallerAuthBootstrapError::Changed)?;
            if !link.matches_request(request)? || link.revoked_at.is_some() {
                return Err(InstallerAuthBootstrapError::Changed);
            }
            let receipt = request.receipt(InstallerAuthBootstrapOperation::Apply, true)?;
            sqlx::query("INSERT INTO organization_service.installer_auth_bootstrap_receipts (installation_id,request_id,organization_id,member_id,principal_id,issuer,identity_digest,authorization_sha256,request_digest,link_snapshot,receipt,rolled_back,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,false,$12,$12)")
                .bind(installation_id).bind(request_id).bind(organization_id).bind(member_id)
                .bind(&request.principal_id).bind(&request.issuer).bind(&digest).bind(&request.authorization_sha256)
                .bind(&request_digest).bind(encoded(&link)?).bind(encoded(&receipt)?).bind(link.created_at)
                .execute(&mut *tx).await.map_err(unavailable)?;
            // Waits in the canonical writer or receipt insertion cannot extend
            // the grant. Failure rolls back principal, link and receipt together.
            request.require_live(database_now(&mut tx).await?)?;
            receipt
        };
        tx.commit().await.map_err(unavailable)?;
        Ok(receipt)
    }
}

pub(crate) async fn validate_schema(connection: &mut PgConnection) -> Result<()> {
    let version: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organization_service.rust_schema_versions WHERE version='rust_organization_installer_auth_bootstrap_0011')")
        .fetch_one(&mut *connection).await.map_err(unavailable)?;
    if !version {
        return Err(InstallerAuthBootstrapError::Unavailable);
    }
    let columns: i64 = sqlx::query_scalar(
        "WITH expected(name,kind) AS (VALUES ('installation_id','uuid'),('request_id','uuid'),('organization_id','uuid'),('member_id','uuid'),('principal_id','text'),('issuer','text'),('identity_digest','text'),('authorization_sha256','text'),('request_digest','text'),('link_snapshot','jsonb'),('receipt','jsonb'),('rolled_back','bool'),('created_at','timestamptz'),('updated_at','timestamptz'))
         SELECT count(*) FROM expected e JOIN information_schema.columns c ON c.column_name=e.name AND c.udt_name=e.kind
         WHERE c.table_schema='organization_service' AND c.table_name='installer_auth_bootstrap_receipts' AND c.is_nullable='NO'",
    ).fetch_one(&mut *connection).await.map_err(unavailable)?;
    let keys: i64 = sqlx::query_scalar(
        "WITH expected(kind,names) AS (VALUES ('p',ARRAY['installation_id','request_id']::text[]),('u',ARRAY['organization_id']::text[]))
         SELECT count(*) FROM expected e JOIN pg_constraint c ON c.contype::text=e.kind
         JOIN pg_index i ON i.indexrelid=c.conindid
         WHERE c.conrelid=to_regclass('organization_service.installer_auth_bootstrap_receipts') AND c.convalidated
           AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indpred IS NULL AND i.indexprs IS NULL
           AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(num,ord)
                     JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.num ORDER BY k.ord)=e.names",
    ).fetch_one(&mut *connection).await.map_err(unavailable)?;
    if columns != 14 || keys != 2 {
        return Err(InstallerAuthBootstrapError::Unavailable);
    }
    Ok(())
}

pub async fn run_installer_auth_bootstrap() -> std::result::Result<(), Box<dyn Error>> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err(InstallerAuthBootstrapError::Invalid.into());
    }
    let request: InstallerAuthBootstrapRequest =
        serde_json::from_slice(&bytes).map_err(|_| InstallerAuthBootstrapError::Invalid)?;
    request.validate_shape()?;
    if std::env::var("MARTY_ORG_ID").ok().as_deref() != Some(request.organization_id.as_str()) {
        return Err(InstallerAuthBootstrapError::Invalid.into());
    }
    let options = std::env::var("DATABASE_URL")
        .map_err(|_| InstallerAuthBootstrapError::Unavailable)?
        .parse::<PgConnectOptions>()
        .map_err(|_| InstallerAuthBootstrapError::Unavailable)?
        .disable_statement_logging();
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await
            .map_err(unavailable)?;
        let store = PostgresOrganizationStore::new(pool.clone());
        let result = if request.operation == InstallerAuthBootstrapOperation::Status {
            store
                .installer_auth_bootstrap_status(&request)
                .await
                .and_then(|status| encoded(&status))
        } else {
            store
                .installer_auth_bootstrap(&request)
                .await
                .and_then(|receipt| encoded(&receipt))
        };
        pool.close().await;
        result
    })
    .await
    .map_err(|_| InstallerAuthBootstrapError::Unavailable)??;
    println!(
        "{}",
        serde_json::to_string(&outcome).map_err(|_| InstallerAuthBootstrapError::Invalid)?
    );
    Ok(())
}
