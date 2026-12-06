//! Explicit provider-to-member links owned by Organization.
//!
//! The local migration command is an operator action, not browser login,
//! enrollment, or proof of the external identity. Never infer a link from
//! email equality or a provider subject coinciding with a Marty principal.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::postgres::PostgresOrganizationStore;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcIdentityLinkAction {
    Register,
    Revoke,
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
fn identity_digest(issuer: &str, subject: &str) -> Result<String, OidcIdentityLinkError> {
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

impl PostgresOrganizationStore {
    /// Trusted installation-operator migration. The exact member must already
    /// exist; a retired/conflicting link cannot be reassigned. No role mutation.
    pub async fn apply_oidc_identity_link(
        &self,
        input: &OidcIdentityLinkCommand,
    ) -> Result<bool, OidcIdentityLinkError> {
        let digest = identity_digest(&input.issuer, &input.subject)?;
        if input.organization_id.is_nil()
            || input.member_id.is_nil()
            || !graphic(&input.principal_id, 255)
            || input.principal_id.starts_with("api_key:")
        {
            return Err(OidcIdentityLinkError::Invalid);
        }
        let mut tx = self.pool().begin().await.map_err(storage)?;
        let changed = match input.action {
            OidcIdentityLinkAction::Register => {
                // The row lock fences deletion or a concurrent member change.
                let target: Option<String> = sqlx::query_scalar(
                    "SELECT user_id FROM organization_service.members
                     WHERE id=$1 AND organization_id=$2 AND user_id=$3
                       AND status='active' FOR SHARE",
                )
                .bind(input.member_id)
                .bind(input.organization_id)
                .bind(&input.principal_id)
                .fetch_optional(&mut *tx)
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
                .execute(&mut *tx)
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
            .execute(&mut *tx)
            .await
            .map_err(storage)?
            .rows_affected(),
        };
        tx.commit().await.map_err(storage)?;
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
