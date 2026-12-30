//! Session-authorized lifecycle for explicit external identity links.
//!
//! Auth attests account control; Organization retains authority over the target
//! member, administrator, tenant and mutation. Evidence is never an independent
//! bearer capability, and retired issuer/subject tuples remain reserved.
use marty_service_contracts::utc_timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{postgres::PgRow, PgConnection, Postgres, Row, Transaction};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    authorize_forwarded_principal, oidc_identity_links::identity_digest, ForwardedPrincipal,
    Member, MemberStatus, OrganizationApplication, OrganizationApplicationError, OrganizationEvent,
    OrganizationEventKind, OrganizationStatus,
};

const MAX_EVIDENCE_LIFETIME_MS: i64 = 300_000;
const MAX_FUTURE_CLOCK_SKEW_MS: i64 = 30_000;

#[derive(Debug, Error)]
pub enum IdentityLifecycleError {
    #[error("ORGANIZATION.IDENTITY_LINK_INVALID")]
    Invalid,
    #[error("ORGANIZATION.IDENTITY_LINK_SESSION_REQUIRED")]
    SessionRequired,
    #[error("ORGANIZATION.IDENTITY_LINK_NOT_AUTHORIZED")]
    Denied,
    #[error("ORGANIZATION.IDENTITY_LINK_NOT_FOUND")]
    NotFound,
    #[error("ORGANIZATION.IDENTITY_LINK_CONFLICT")]
    Conflict,
    #[error("ORGANIZATION.IDENTITY_OWNERSHIP_EVIDENCE_UNAVAILABLE")]
    EvidenceUnavailable,
    #[error("ORGANIZATION.IDENTITY_LINK_STORAGE_UNAVAILABLE")]
    Storage(#[from] sqlx::Error),
    #[error("ORGANIZATION.IDENTITY_LINK_BACKEND_UNAVAILABLE")]
    BackendUnavailable,
    #[error("ORGANIZATION.IDENTITY_LINK_AUDIT_UNAVAILABLE")]
    Audit(#[from] OrganizationApplicationError),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityOwnershipPurpose {
    Register,
    Migrate,
    Recover,
}

impl IdentityOwnershipPurpose {
    pub fn parse(value: &str) -> Result<Self, IdentityLifecycleError> {
        match value {
            "register" => Ok(Self::Register),
            "migrate" => Ok(Self::Migrate),
            "recover" => Ok(Self::Recover),
            _ => Err(IdentityLifecycleError::Invalid),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Migrate => "migrate",
            Self::Recover => "recover",
        }
    }
}

/// Only the private, mutually authenticated Auth RPC accepts this attestation.
/// A browser cannot create evidence through the management HTTP surface.
pub struct RecordIdentityOwnershipEvidence {
    pub organization_id: Uuid,
    pub member_id: Uuid,
    pub principal_id: String,
    pub actor_principal_id: String,
    pub issuer: String,
    pub subject: String,
    pub purpose: IdentityOwnershipPurpose,
    pub verification_id: Uuid,
    pub verified_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
    pub expected_identity_digest: Option<String>,
}

#[derive(Serialize)]
pub struct RecordedIdentityOwnershipEvidence {
    pub evidence_id: Uuid,
    pub expires_at_unix_ms: i64,
    pub identity_digest: String,
}

pub struct EnrollIdentityLink {
    pub issuer: String,
    pub subject: String,
    pub ownership_evidence_id: Uuid,
    pub purpose: IdentityOwnershipPurpose,
    pub expected_identity_digest: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Serialize)]
pub struct IdentityLinkView {
    pub organization_id: Uuid,
    pub member_id: Uuid,
    pub principal_id: String,
    pub identity_digest: String,
    /// Legacy operator-created links deliberately have no reconstructed issuer.
    pub issuer: Option<String>,
    pub status: &'static str,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp::option")]
    pub revoked_at: Option<OffsetDateTime>,
    pub ownership_evidence_id: Option<Uuid>,
}

#[derive(Serialize)]
pub struct IdentityLinkPage {
    pub items: Vec<IdentityLinkView>,
    pub next_cursor: Option<String>,
}

#[derive(Serialize)]
pub struct IdentityLinkMutation {
    pub link: IdentityLinkView,
    pub revoked_identity_digests: Vec<String>,
}

impl OrganizationApplication {
    pub async fn record_identity_ownership_evidence(
        &self,
        input: RecordIdentityOwnershipEvidence,
    ) -> Result<RecordedIdentityOwnershipEvidence, IdentityLifecycleError> {
        let digest = identity_digest(&input.issuer, &input.subject)
            .map_err(|_| IdentityLifecycleError::Invalid)?;
        validate_purpose(
            input.purpose,
            input.expected_identity_digest.as_deref(),
            &digest,
        )?;
        if input.verification_id.get_version_num() != 4
            || !principal_text(&input.principal_id)
            || !principal_text(&input.actor_principal_id)
        {
            return Err(IdentityLifecycleError::Invalid);
        }
        let verified_at = utc_timestamp::from_unix_millis(input.verified_at_unix_ms)
            .ok_or(IdentityLifecycleError::Invalid)?;
        let expires_at = utc_timestamp::from_unix_millis(input.expires_at_unix_ms)
            .ok_or(IdentityLifecycleError::Invalid)?;
        let lifetime = input
            .expires_at_unix_ms
            .checked_sub(input.verified_at_unix_ms)
            .ok_or(IdentityLifecycleError::Invalid)?;
        if input.verified_at_unix_ms <= 0 || !(1..=MAX_EVIDENCE_LIFETIME_MS).contains(&lifetime) {
            return Err(IdentityLifecycleError::Invalid);
        }
        let actor = ForwardedPrincipal::User {
            user_id: input.actor_principal_id.clone(),
        };
        let (mut tx, member) = self
            .lock_identity_scope(
                input.organization_id,
                input.member_id,
                &actor,
                "team:manage",
                true,
            )
            .await?;
        if member.user_id != input.principal_id {
            return Err(IdentityLifecycleError::Denied);
        }
        let now = database_now(&mut tx).await?;
        let now_ms = utc_timestamp::unix_millis(now);
        if input.verified_at_unix_ms > now_ms.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS)
            || input.verified_at_unix_ms < now_ms.saturating_sub(MAX_EVIDENCE_LIFETIME_MS)
            || input.expires_at_unix_ms <= now_ms
        {
            return Err(IdentityLifecycleError::EvidenceUnavailable);
        }
        let evidence_id = Uuid::new_v4();
        // A verification ID is globally unique, including across organizations.
        // ON CONFLICT never replaces an existing scope or extends its lifetime.
        let inserted = sqlx::query(
            "INSERT INTO organization_service.oidc_ownership_evidence
             (id,verification_id,organization_id,member_id,principal_id,actor_principal_id,
              identity_digest,issuer,purpose,expected_identity_digest,verified_at,expires_at,recorded_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
             ON CONFLICT (verification_id) DO NOTHING",
        )
        .bind(evidence_id).bind(input.verification_id).bind(input.organization_id)
        .bind(input.member_id).bind(&input.principal_id).bind(&input.actor_principal_id)
        .bind(&digest).bind(&input.issuer).bind(input.purpose.as_str())
        .bind(&input.expected_identity_digest).bind(verified_at).bind(expires_at).bind(now)
        .execute(&mut *tx).await?.rows_affected();
        if inserted == 0 {
            let row = sqlx::query(
                "SELECT * FROM organization_service.oidc_ownership_evidence
                 WHERE verification_id=$1 FOR UPDATE",
            )
            .bind(input.verification_id)
            .fetch_one(&mut *tx)
            .await?;
            let matches = row.try_get::<Uuid, _>("organization_id")? == input.organization_id
                && row.try_get::<Uuid, _>("member_id")? == input.member_id
                && row.try_get::<String, _>("principal_id")? == input.principal_id
                && row.try_get::<String, _>("actor_principal_id")? == input.actor_principal_id
                && row.try_get::<String, _>("identity_digest")? == digest
                && row.try_get::<String, _>("issuer")? == input.issuer
                && row.try_get::<String, _>("purpose")? == input.purpose.as_str()
                && row.try_get::<Option<String>, _>("expected_identity_digest")?
                    == input.expected_identity_digest
                && row.try_get::<OffsetDateTime, _>("verified_at")? == verified_at
                && row.try_get::<OffsetDateTime, _>("expires_at")? == expires_at
                && row
                    .try_get::<Option<OffsetDateTime>, _>("consumed_at")?
                    .is_none();
            if !matches || expires_at <= database_now(&mut tx).await? {
                return Err(IdentityLifecycleError::EvidenceUnavailable);
            }
            let result = RecordedIdentityOwnershipEvidence {
                evidence_id: row.try_get("id")?,
                expires_at_unix_ms: input.expires_at_unix_ms,
                identity_digest: digest,
            };
            tx.commit().await?;
            return Ok(result);
        }
        self.identity_lifecycle_event(
            &mut tx,
            OrganizationEventKind::IdentityOwnershipEvidenceRecorded,
            input.organization_id,
            &member,
            &input.actor_principal_id,
            &digest,
            Some(evidence_id),
            input.purpose.as_str(),
            input.expected_identity_digest.as_deref(),
            &[],
            None,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(RecordedIdentityOwnershipEvidence {
            evidence_id,
            expires_at_unix_ms: input.expires_at_unix_ms,
            identity_digest: digest,
        })
    }

    pub async fn list_identity_links(
        &self,
        organization_id: Uuid,
        member_id: Uuid,
        actor: &ForwardedPrincipal,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<IdentityLinkPage, IdentityLifecycleError> {
        if !(1..=100).contains(&limit) || cursor.is_some_and(|value| !valid_digest(value)) {
            return Err(IdentityLifecycleError::Invalid);
        }
        let (mut tx, member) = self
            .lock_identity_scope(organization_id, member_id, actor, "team:view", false)
            .await?;
        let rows = sqlx::query(
            "SELECT * FROM organization_service.oidc_identity_links
             WHERE organization_id=$1 AND member_id=$2 AND principal_id=$3
               AND ($4::text IS NULL OR identity_digest > $4)
             ORDER BY identity_digest LIMIT $5",
        )
        .bind(organization_id)
        .bind(member_id)
        .bind(&member.user_id)
        .bind(cursor)
        .bind(i64::from(limit) + 1)
        .fetch_all(&mut *tx)
        .await?;
        let mut items = rows.iter().map(link_view).collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|item| item.identity_digest.clone())
        } else {
            None
        };
        tx.commit().await?;
        Ok(IdentityLinkPage { items, next_cursor })
    }

    pub async fn get_identity_link(
        &self,
        organization_id: Uuid,
        member_id: Uuid,
        digest: &str,
        actor: &ForwardedPrincipal,
    ) -> Result<IdentityLinkView, IdentityLifecycleError> {
        if !valid_digest(digest) {
            return Err(IdentityLifecycleError::Invalid);
        }
        let (mut tx, member) = self
            .lock_identity_scope(organization_id, member_id, actor, "team:view", false)
            .await?;
        let link = scoped_link(&mut tx, &member, digest).await?;
        tx.commit().await?;
        Ok(link)
    }

    pub async fn enroll_identity_link(
        &self,
        organization_id: Uuid,
        member_id: Uuid,
        actor: &ForwardedPrincipal,
        input: EnrollIdentityLink,
    ) -> Result<IdentityLinkMutation, IdentityLifecycleError> {
        let digest = identity_digest(&input.issuer, &input.subject)
            .map_err(|_| IdentityLifecycleError::Invalid)?;
        validate_purpose(
            input.purpose,
            input.expected_identity_digest.as_deref(),
            &digest,
        )?;
        if input.ownership_evidence_id.get_version_num() != 4
            || (input.purpose != IdentityOwnershipPurpose::Register
                && !input.reason.as_deref().is_some_and(valid_reason))
            || input
                .reason
                .as_deref()
                .is_some_and(|value| !valid_reason(value))
        {
            return Err(IdentityLifecycleError::Invalid);
        }
        let (mut tx, member) = self
            .lock_identity_scope(organization_id, member_id, actor, "team:manage", true)
            .await?;
        let actor_id = session_principal(actor)?;
        let now = database_now(&mut tx).await?;
        let evidence = sqlx::query(
            "SELECT * FROM organization_service.oidc_ownership_evidence
             WHERE id=$1 AND organization_id=$2 AND member_id=$3 AND principal_id=$4
               AND actor_principal_id=$5 FOR UPDATE",
        )
        .bind(input.ownership_evidence_id)
        .bind(organization_id)
        .bind(member_id)
        .bind(&member.user_id)
        .bind(actor_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(IdentityLifecycleError::EvidenceUnavailable)?;
        if evidence.try_get::<String, _>("identity_digest")? != digest
            || evidence.try_get::<String, _>("issuer")? != input.issuer
            || evidence.try_get::<String, _>("purpose")? != input.purpose.as_str()
            || evidence.try_get::<Option<String>, _>("expected_identity_digest")?
                != input.expected_identity_digest
            || evidence
                .try_get::<Option<OffsetDateTime>, _>("consumed_at")?
                .is_some()
            || evidence.try_get::<OffsetDateTime, _>("expires_at")? <= now
        {
            return Err(IdentityLifecycleError::EvidenceUnavailable);
        }
        let mut revoked_identity_digests = Vec::new();
        if let Some(previous) = input.expected_identity_digest.as_deref() {
            let previous_link = scoped_link(&mut tx, &member, previous).await?;
            if previous_link.revoked_at.is_some() {
                return Err(IdentityLifecycleError::Conflict);
            }
            revoked_identity_digests.push(previous.to_owned());
        } else if input.purpose == IdentityOwnershipPurpose::Recover {
            // Recovery closes every active login route for this member. It does
            // not change the member, roles, organization owner, or principal ID.
            revoked_identity_digests = sqlx::query_scalar(
                "SELECT identity_digest FROM organization_service.oidc_identity_links
                 WHERE organization_id=$1 AND member_id=$2 AND principal_id=$3 AND revoked_at IS NULL
                 ORDER BY identity_digest FOR UPDATE",
            ).bind(organization_id).bind(member_id).bind(&member.user_id)
                .fetch_all(&mut *tx).await?;
        }
        // No upsert: an active conflict and a revoked tombstone both refuse.
        let inserted = sqlx::query(
            "INSERT INTO organization_service.oidc_identity_links
             (organization_id,identity_digest,member_id,principal_id,created_at,issuer,ownership_evidence_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
        ).bind(organization_id).bind(&digest).bind(member_id).bind(&member.user_id)
            .bind(now).bind(&input.issuer).bind(input.ownership_evidence_id)
            .execute(&mut *tx).await?.rows_affected();
        if inserted != 1 {
            return Err(IdentityLifecycleError::Conflict);
        }
        if !revoked_identity_digests.is_empty() {
            sqlx::query(
                "UPDATE organization_service.oidc_identity_links SET revoked_at=$4
                 WHERE organization_id=$1 AND member_id=$2 AND principal_id=$3
                   AND identity_digest=ANY($5) AND revoked_at IS NULL",
            )
            .bind(organization_id)
            .bind(member_id)
            .bind(&member.user_id)
            .bind(now)
            .bind(&revoked_identity_digests)
            .execute(&mut *tx)
            .await?;
        }
        // Compare again using the database clock: lock waits cannot extend a
        // proof's usable lifetime. Failure rolls back link changes and audit.
        let consumed = sqlx::query(
            "UPDATE organization_service.oidc_ownership_evidence SET consumed_at=clock_timestamp()
             WHERE id=$1 AND consumed_at IS NULL AND expires_at > clock_timestamp()",
        )
        .bind(input.ownership_evidence_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if consumed != 1 {
            return Err(IdentityLifecycleError::EvidenceUnavailable);
        }
        let kind = match input.purpose {
            IdentityOwnershipPurpose::Register => OrganizationEventKind::IdentityLinkRegistered,
            IdentityOwnershipPurpose::Migrate => OrganizationEventKind::IdentityLinkMigrated,
            IdentityOwnershipPurpose::Recover => OrganizationEventKind::IdentityLinkRecovered,
        };
        self.identity_lifecycle_event(
            &mut tx,
            kind,
            organization_id,
            &member,
            actor_id,
            &digest,
            Some(input.ownership_evidence_id),
            input.purpose.as_str(),
            input.expected_identity_digest.as_deref(),
            &revoked_identity_digests,
            input.reason.as_deref(),
            now,
        )
        .await?;
        let link = scoped_link(&mut tx, &member, &digest).await?;
        tx.commit().await?;
        Ok(IdentityLinkMutation {
            link,
            revoked_identity_digests,
        })
    }

    pub async fn revoke_identity_link(
        &self,
        organization_id: Uuid,
        member_id: Uuid,
        digest: &str,
        actor: &ForwardedPrincipal,
        reason: &str,
    ) -> Result<IdentityLinkMutation, IdentityLifecycleError> {
        if !valid_digest(digest) || !valid_reason(reason) {
            return Err(IdentityLifecycleError::Invalid);
        }
        let (mut tx, member) = self
            .lock_identity_scope(organization_id, member_id, actor, "team:manage", false)
            .await?;
        let mut link = scoped_link(&mut tx, &member, digest).await?;
        if link.revoked_at.is_none() {
            let now = database_now(&mut tx).await?;
            sqlx::query(
                "UPDATE organization_service.oidc_identity_links SET revoked_at=$4
                 WHERE organization_id=$1 AND member_id=$2 AND identity_digest=$3 AND revoked_at IS NULL",
            ).bind(organization_id).bind(member_id).bind(digest).bind(now)
                .execute(&mut *tx).await?;
            self.identity_lifecycle_event(
                &mut tx,
                OrganizationEventKind::IdentityLinkRevoked,
                organization_id,
                &member,
                session_principal(actor)?,
                digest,
                link.ownership_evidence_id,
                "revoke",
                None,
                &[digest.to_owned()],
                Some(reason),
                now,
            )
            .await?;
            link.revoked_at = Some(now);
            link.status = "revoked";
        }
        tx.commit().await?;
        Ok(IdentityLinkMutation {
            link,
            revoked_identity_digests: vec![digest.to_owned()],
        })
    }

    async fn lock_identity_scope(
        &self,
        organization_id: Uuid,
        member_id: Uuid,
        actor: &ForwardedPrincipal,
        permission: &str,
        active_target: bool,
    ) -> Result<(Transaction<'static, Postgres>, Member), IdentityLifecycleError> {
        let actor_id = session_principal(actor)?;
        if organization_id.is_nil() || member_id.is_nil() {
            return Err(IdentityLifecycleError::Invalid);
        }
        // Consult midPoint before taking a connection or holding row locks.
        // The database can further restrict this decision, never expand it.
        let mut verified_target = None;
        let projected = if self.native_directory(organization_id).is_some() {
            let current = self
                .get_membership(actor_id, organization_id)
                .await
                .map_err(directory_error)?
                .ok_or(IdentityLifecycleError::Denied)?;
            authorize_forwarded_principal(
                organization_id,
                actor,
                permission,
                false,
                Some(&current),
            )
            .map_err(|_| IdentityLifecycleError::Denied)?;
            if active_target {
                verified_target = Some(if member_id == current.id {
                    current.user_id.clone()
                } else {
                    self.get_member(organization_id, member_id)
                        .await
                        .map_err(directory_error)?
                        .filter(|member| member.status == MemberStatus::Active)
                        .ok_or(IdentityLifecycleError::Denied)?
                        .user_id
                });
            }
            Some(current)
        } else {
            None
        };
        let mut tx = self.store.pool().begin().await?;
        // Parent first, then the live actor's member/role/permission rows. This
        // order matches Organization membership writes and audit FK locking.
        let organization = self
            .store
            .organization_by_id_for_update_in_transaction(&mut tx, organization_id)
            .await
            .map_err(|_| IdentityLifecycleError::BackendUnavailable)?
            .ok_or(IdentityLifecycleError::NotFound)?;
        if organization.status != OrganizationStatus::Active {
            return Err(IdentityLifecycleError::Denied);
        }
        let mut actor_member =
            crate::locked_membership::load(&self.store, &mut tx, actor_id, organization_id)
                .await
                .map_err(|_| IdentityLifecycleError::BackendUnavailable)?;
        if let Some(current) = projected {
            let locked = actor_member
                .as_mut()
                .filter(|member| member.id == current.id)
                .ok_or(IdentityLifecycleError::Denied)?;
            if current.is_owner() && organization.owner_id != actor_id {
                return Err(IdentityLifecycleError::Denied);
            }
            locked.roles.retain(|role| current.roles.contains(role));
        }
        let authorization = authorize_forwarded_principal(
            organization_id,
            actor,
            permission,
            false,
            actor_member.as_ref(),
        )
        .map_err(|_| IdentityLifecycleError::Denied)?;
        let target = self
            .store
            .member_by_id_for_update_in_transaction(&mut tx, member_id)
            .await
            .map_err(|_| IdentityLifecycleError::BackendUnavailable)?
            .filter(|member| {
                member.organization_id == organization_id && principal_text(&member.user_id)
            })
            .ok_or(IdentityLifecycleError::NotFound)?;
        if (active_target && target.status != MemberStatus::Active)
            || verified_target.is_some_and(|principal| principal != target.user_id)
            || (permission == "team:manage" && target.is_owner() && !authorization.is_owner)
        {
            return Err(IdentityLifecycleError::Denied);
        }
        Ok((tx, target))
    }

    #[allow(clippy::too_many_arguments)]
    async fn identity_lifecycle_event(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        kind: OrganizationEventKind,
        organization_id: Uuid,
        member: &Member,
        actor_id: &str,
        digest: &str,
        evidence_id: Option<Uuid>,
        purpose: &str,
        expected_identity_digest: Option<&str>,
        revoked_digests: &[String],
        reason: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), IdentityLifecycleError> {
        let data = json!({
            "member_id": member.id,
            "principal_id": member.user_id,
            "actor_id": actor_id,
            "identity_digest": digest,
            "ownership_evidence_id": evidence_id,
            "purpose": purpose,
            "expected_identity_digest": expected_identity_digest,
            "revoked_identity_digests": revoked_digests,
            "reason": reason,
        });
        let event = OrganizationEvent::new(
            kind,
            organization_id,
            data.as_object().cloned().unwrap_or_default(),
            now,
        )
        .map_err(OrganizationApplicationError::from)?;
        self.persist_event_in_transaction(tx, &event).await?;
        Ok(())
    }
}

fn directory_error(error: OrganizationApplicationError) -> IdentityLifecycleError {
    match error {
        OrganizationApplicationError::ActionNotAuthorized => IdentityLifecycleError::Denied,
        _ => IdentityLifecycleError::BackendUnavailable,
    }
}

fn session_principal(actor: &ForwardedPrincipal) -> Result<&str, IdentityLifecycleError> {
    match actor {
        ForwardedPrincipal::User { user_id } if principal_text(user_id) => Ok(user_id),
        _ => Err(IdentityLifecycleError::SessionRequired),
    }
}

fn principal_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.starts_with("api_key:")
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_reason(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn validate_purpose(
    purpose: IdentityOwnershipPurpose,
    previous: Option<&str>,
    digest: &str,
) -> Result<(), IdentityLifecycleError> {
    match (purpose, previous) {
        (IdentityOwnershipPurpose::Migrate, Some(previous))
            if valid_digest(previous) && previous != digest =>
        {
            Ok(())
        }
        (IdentityOwnershipPurpose::Register | IdentityOwnershipPurpose::Recover, None) => Ok(()),
        _ => Err(IdentityLifecycleError::Invalid),
    }
}

async fn database_now(tx: &mut Transaction<'_, Postgres>) -> Result<OffsetDateTime, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await
}

async fn scoped_link(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    digest: &str,
) -> Result<IdentityLinkView, IdentityLifecycleError> {
    let row = sqlx::query(
        "SELECT * FROM organization_service.oidc_identity_links
         WHERE organization_id=$1 AND member_id=$2 AND principal_id=$3 AND identity_digest=$4 FOR UPDATE",
    ).bind(member.organization_id).bind(member.id).bind(&member.user_id).bind(digest)
        .fetch_optional(&mut **tx).await?.ok_or(IdentityLifecycleError::NotFound)?;
    link_view(&row)
}

fn link_view(row: &PgRow) -> Result<IdentityLinkView, IdentityLifecycleError> {
    let revoked_at: Option<OffsetDateTime> = row.try_get("revoked_at")?;
    Ok(IdentityLinkView {
        organization_id: row.try_get("organization_id")?,
        member_id: row.try_get("member_id")?,
        principal_id: row.try_get("principal_id")?,
        identity_digest: row.try_get("identity_digest")?,
        issuer: row.try_get("issuer")?,
        status: if revoked_at.is_some() {
            "revoked"
        } else {
            "active"
        },
        created_at: row.try_get("created_at")?,
        revoked_at,
        ownership_evidence_id: row.try_get("ownership_evidence_id")?,
    })
}

pub(crate) async fn validate_schema(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM organization_service.rust_schema_versions
                       WHERE version='rust_organization_identity_lifecycle_0010')
           AND (SELECT count(*)=5 FROM pg_constraint
                WHERE conrelid='organization_service.oidc_ownership_evidence'::regclass
                  AND conname IN ('oidc_ownership_evidence_pkey','oidc_ownership_evidence_verification_id_key',
                    'oidc_ownership_evidence_lifetime','oidc_ownership_evidence_source','oidc_ownership_evidence_consumption')
                  AND convalidated)
           AND (SELECT count(*)=2 FROM information_schema.columns
                WHERE table_schema='organization_service' AND table_name='oidc_identity_links'
                  AND column_name IN ('issuer','ownership_evidence_id'))",
    ).fetch_one(connection).await?;
    if valid {
        Ok(())
    } else {
        Err(sqlx::Error::Protocol(
            "identity lifecycle schema is incomplete".into(),
        ))
    }
}
