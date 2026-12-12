//! Explicit provider-to-member links owned by Organization.
//!
//! The local migration command is an operator action, not browser login,
//! enrollment, or proof of the external identity. Never infer a link from
//! email equality or a provider subject coinciding with a Marty principal.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use thiserror::Error;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use crate::{
    postgres::PostgresOrganizationStore, Member, MemberStatus, Organization, OrganizationStatus,
};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcIdentityLinkAction {
    Register,
    Revoke,
    BootstrapAdmin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcIdentityLinkCommand {
    pub action: OidcIdentityLinkAction,
    pub organization_id: Uuid,
    pub member_id: Uuid,
    pub principal_id: String,
    pub issuer: String,
    pub subject: String,
}

#[derive(Debug, Error)]
pub enum OidcIdentityLinkError {
    #[error("ORGANIZATION.OIDC_IDENTITY_LINK_INVALID")]
    Invalid,
    #[error("ORGANIZATION.OIDC_IDENTITY_LINK_STORAGE_UNAVAILABLE")]
    Storage,
}

fn storage(_: sqlx::Error) -> OidcIdentityLinkError {
    OidcIdentityLinkError::Storage
}

fn graphic(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|b| b.is_ascii_graphic())
}

/// Domain-separated, unambiguous digest of the exact issuer and subject.
pub(crate) fn identity_digest(
    issuer: &str,
    subject: &str,
) -> Result<String, OidcIdentityLinkError> {
    if !graphic(issuer, 2048)
        || !graphic(subject, 255)
        || !Url::parse(issuer).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some_and(|host| !host.contains('*'))
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
    {
        return Err(OidcIdentityLinkError::Invalid);
    }
    let mut digest = Sha256::new();
    digest.update(b"marty.organization/oidc-identity-link/v1\0");
    digest.update(issuer.as_bytes());
    digest.update(b"\0");
    digest.update(subject.as_bytes());
    Ok(format!("{:x}", digest.finalize()))
}

pub(crate) fn bootstrap_admin_organization_eligible(organization: &Organization) -> bool {
    organization.status == OrganizationStatus::Active && organization.owner_id.is_empty()
}

pub(crate) fn bootstrap_admin_member_eligible(member: &Member, organization_id: Uuid) -> bool {
    member.organization_id == organization_id
        && member.status == MemberStatus::Active
        && member.invited_by.is_none()
        && member.joined_at.is_some()
        && member.roles.iter().any(|role| {
            role.organization_id == organization_id && role.is_system && role.name == "admin"
        })
}

impl PostgresOrganizationStore {
    /// Trusted installation-operator migration. The exact member must already
    /// exist; a retired/conflicting link cannot be reassigned. No role mutation.
    /// First-admin bootstrap is a distinct, explicitly selected operation.
    pub async fn apply_oidc_identity_link(
        &self,
        input: &OidcIdentityLinkCommand,
    ) -> Result<bool, OidcIdentityLinkError> {
        validate_command(input)?;
        let mut tx = self.pool().begin().await.map_err(storage)?;
        let changed = self
            .apply_oidc_identity_link_in_transaction(&mut tx, input)
            .await?;
        if changed {
            tx.commit().await.map_err(storage)?;
        }
        Ok(changed)
    }

    /// The caller owns commit/rollback. In particular, a false result must not
    /// commit a first principal whose link insertion did not succeed.
    pub(crate) async fn apply_oidc_identity_link_in_transaction(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        input: &OidcIdentityLinkCommand,
    ) -> Result<bool, OidcIdentityLinkError> {
        let digest = validate_command(input)?;
        let bootstrap = matches!(input.action, OidcIdentityLinkAction::BootstrapAdmin);
        let changed = match input.action {
            OidcIdentityLinkAction::Register | OidcIdentityLinkAction::BootstrapAdmin => {
                if bootstrap {
                    // The caller supplies a new canonical principal, not a
                    // provider subject, email, workload or API-key identity.
                    let canonical = Uuid::parse_str(&input.principal_id)
                        .map_err(|_| OidcIdentityLinkError::Invalid)?;
                    if canonical.get_version_num() != 4
                        || canonical.to_string() != input.principal_id
                        || input.principal_id == input.subject
                    {
                        return Err(OidcIdentityLinkError::Invalid);
                    }
                    // Fence concurrent first-administrator operations and
                    // membership inserts against the same organization.
                    let organization = self
                        .organization_by_id_for_update_in_transaction(tx, input.organization_id)
                        .await
                        .map_err(|_| OidcIdentityLinkError::Storage)?;
                    if !organization
                        .as_ref()
                        .is_some_and(bootstrap_admin_organization_eligible)
                    {
                        return Ok(false);
                    }
                    let Some(mut member) = self
                        .member_by_id_for_update_in_transaction(tx, input.member_id)
                        .await
                        .map_err(|_| OidcIdentityLinkError::Storage)?
                    else {
                        return Ok(false);
                    };
                    if !bootstrap_admin_member_eligible(&member, input.organization_id) {
                        return Ok(false);
                    }
                    // An exact retry is read-only. Never resurrect a tombstone
                    // or restore a role that has since been removed.
                    if !member.user_id.is_empty() {
                        if member.user_id != input.principal_id {
                            return Ok(false);
                        }
                        return sqlx::query_scalar(
                            "SELECT EXISTS (SELECT 1 FROM organization_service.oidc_identity_links
                             WHERE organization_id=$1 AND identity_digest=$2 AND member_id=$3
                               AND principal_id=$4 AND revoked_at IS NULL)",
                        )
                        .bind(input.organization_id)
                        .bind(&digest)
                        .bind(input.member_id)
                        .bind(&input.principal_id)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(storage);
                    }
                    // Only a first canonical membership can be established
                    // here. Lock the existing membership set before checking
                    // it; the parent lock prevents new FK-referencing inserts.
                    sqlx::query_scalar::<_, Uuid>(
                        "SELECT id FROM organization_service.members
                         WHERE organization_id=$1 ORDER BY id FOR UPDATE",
                    )
                    .bind(input.organization_id)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(storage)?;
                    let occupied: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM organization_service.members
                         WHERE organization_id=$1 AND COALESCE(user_id,'') <> '')
                         OR EXISTS (SELECT 1 FROM organization_service.oidc_identity_links
                         WHERE organization_id=$1)",
                    )
                    .bind(input.organization_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(storage)?;
                    if occupied {
                        return Ok(false);
                    }
                    // The role was granted by Organization startup, not by
                    // an external identity claim. Preserve it unchanged.
                    member.user_id = input.principal_id.clone();
                    member.updated_at = OffsetDateTime::now_utc();
                    self.save_member_in_transaction(tx, &member)
                        .await
                        .map_err(|_| OidcIdentityLinkError::Storage)?;
                }
                // The row lock fences deletion or a concurrent member change.
                let target: Option<String> = sqlx::query_scalar(
                    "SELECT user_id FROM organization_service.members
                     WHERE id=$1 AND organization_id=$2 AND user_id=$3
                       AND status='active' FOR SHARE",
                )
                .bind(input.member_id)
                .bind(input.organization_id)
                .bind(&input.principal_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(storage)?;
                if target.as_deref() != Some(input.principal_id.as_str()) {
                    return Ok(false);
                }
                sqlx::query(
                    "INSERT INTO organization_service.oidc_identity_links
                     (organization_id,identity_digest,member_id,principal_id)
                     VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                )
                .bind(input.organization_id)
                .bind(&digest)
                .bind(input.member_id)
                .bind(&input.principal_id)
                .execute(&mut **tx)
                .await
                .map_err(storage)?
                .rows_affected()
            }
            OidcIdentityLinkAction::Revoke => sqlx::query(
                "UPDATE organization_service.oidc_identity_links SET revoked_at=clock_timestamp()
                 WHERE organization_id=$1 AND identity_digest=$2 AND member_id=$3
                   AND principal_id=$4 AND revoked_at IS NULL",
            )
            .bind(input.organization_id)
            .bind(&digest)
            .bind(input.member_id)
            .bind(&input.principal_id)
            .execute(&mut **tx)
            .await
            .map_err(storage)?
            .rows_affected(),
        };
        if bootstrap && changed != 1 {
            // Do not commit a canonical principal without its exact link.
            return Ok(false);
        }
        Ok(changed == 1)
    }

    /// Return only the pinned canonical ID of a currently active member.
    /// An exact provider identity must be linked within the requested tenant.
    pub async fn resolve_oidc_identity_link(
        &self,
        organization_id: Uuid,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<String>, OidcIdentityLinkError> {
        let digest = identity_digest(issuer, subject)?;
        if organization_id.is_nil() {
            return Err(OidcIdentityLinkError::Invalid);
        }
        sqlx::query_scalar(
            "SELECT l.principal_id FROM organization_service.oidc_identity_links l
             JOIN organization_service.members m
               ON m.id=l.member_id AND m.organization_id=l.organization_id
               AND m.user_id=l.principal_id
             WHERE l.organization_id=$1 AND l.identity_digest=$2
               AND l.revoked_at IS NULL AND m.status='active'",
        )
        .bind(organization_id)
        .bind(digest)
        .fetch_optional(self.pool())
        .await
        .map_err(storage)
    }
}

fn validate_command(input: &OidcIdentityLinkCommand) -> Result<String, OidcIdentityLinkError> {
    let digest = identity_digest(&input.issuer, &input.subject)?;
    if input.organization_id.is_nil()
        || input.member_id.is_nil()
        || !graphic(&input.principal_id, 255)
        || input.principal_id.starts_with("api_key:")
    {
        return Err(OidcIdentityLinkError::Invalid);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_issuer_subject_pair_is_required() {
        let issuer = "https://project.supabase.invalid/auth/v1";
        let digest = identity_digest(issuer, "subject").unwrap();
        assert_ne!(digest, identity_digest(issuer, "Subject").unwrap());
        assert_ne!(
            digest,
            identity_digest("https://other.supabase.invalid/auth/v1", "subject").unwrap()
        );
        for invalid in [
            "http://project.supabase.invalid/auth/v1",
            "https://user@project.supabase.invalid/auth/v1",
            "https://project.supabase.invalid/auth/v1?client=other",
            "https://project.supabase.invalid/auth/v1#fragment",
        ] {
            assert!(identity_digest(invalid, "subject").is_err());
        }
        assert!(identity_digest(issuer, "").is_err());
        assert!(identity_digest(issuer, "invalid\0subject").is_err());
    }
}
