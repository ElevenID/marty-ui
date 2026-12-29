//! First lifecycle-write checkpoint: stage a local membership revocation.
//!
//! No route invokes this method and no remote writer is enabled. An intent is
//! durable and leaves the membership fenced until a future qualified protocol.

use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    application::member_removed_event, authorize_forwarded_principal, locked_membership,
    postgres::RepositoryError, ForwardedPrincipal, MemberStatus, MutationResult,
    OrganizationApplication, OrganizationApplicationError, OrganizationEventError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageMidpointRevocation {
    pub operation_id: Uuid,
    pub instance_id: Uuid,
    pub organization_id: Uuid,
    pub member_id: Uuid,
    pub principal_id: Uuid,
}

#[derive(Debug, Error)]
pub enum MidpointRevocationError {
    #[error("Invalid midPoint revocation request")]
    Invalid,
    #[error("Only the current organization owner can stage a revocation")]
    Forbidden,
    #[error("No exact active mapped membership")]
    NotMapped,
    #[error("Conflicting midPoint revocation intent")]
    Conflict,
    #[error("midPoint revocation storage unavailable")]
    Storage(#[from] sqlx::Error),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
    #[error(transparent)]
    Application(#[from] OrganizationApplicationError),
    #[error(transparent)]
    Event(#[from] OrganizationEventError),
}

impl OrganizationApplication {
    /// The actor is an already authenticated forwarded session principal, not
    /// a raw browser token or midPoint identity. Recheck owner and permission
    /// under the existing membership/role locks in the same transaction.
    pub async fn stage_midpoint_revocation(
        &self,
        actor: &ForwardedPrincipal,
        command: StageMidpointRevocation,
    ) -> Result<MutationResult<Uuid>, MidpointRevocationError> {
        let ForwardedPrincipal::User { user_id } = actor else {
            return Err(MidpointRevocationError::Forbidden);
        };
        let principal = command.principal_id.to_string();
        if user_id == &principal
            || [
                command.operation_id,
                command.instance_id,
                command.organization_id,
                command.member_id,
            ]
            .iter()
            .any(Uuid::is_nil)
            || command.principal_id.get_version_num() != 4
            || command.principal_id.get_variant() != uuid::Variant::RFC4122
        {
            return Err(MidpointRevocationError::Invalid);
        }

        let mut tx = self.store.begin_transaction().await?;
        let owner = locked_membership::load(&self.store, &mut tx, user_id, command.organization_id)
            .await
            .map_err(|error| match error {
                locked_membership::Error::MemberRead => MidpointRevocationError::Forbidden,
                locked_membership::Error::RoleLock(error) => {
                    MidpointRevocationError::Storage(error)
                }
            })?;
        authorize_forwarded_principal(
            command.organization_id,
            actor,
            "team:manage",
            true,
            owner.as_ref(),
        )
        .map_err(|_| MidpointRevocationError::Forbidden)?;

        let mut member = self
            .store
            .member_by_id_for_update_in_transaction(&mut tx, command.member_id)
            .await?
            .filter(|member| {
                member.organization_id == command.organization_id && member.user_id == principal
            })
            .ok_or(MidpointRevocationError::NotMapped)?;
        let organization = self
            .store
            .organization_by_id_for_update_in_transaction(&mut tx, command.organization_id)
            .await?
            .ok_or(MidpointRevocationError::NotMapped)?;
        if organization.owner_id != *user_id
            || member.user_id == organization.owner_id
            || member.is_owner()
        {
            return Err(MidpointRevocationError::Forbidden);
        }

        // Exact retries do not enqueue another event or mutate membership.
        let retry: Option<bool> = sqlx::query_scalar(
            "SELECT instance_id=$2 AND organization_id=$3 AND member_id=$4
               AND principal_key=$5 AND actor_key=$6
             FROM organization_service.midpoint_revocation_intents WHERE operation_id=$1",
        )
        .bind(command.operation_id)
        .bind(command.instance_id)
        .bind(command.organization_id)
        .bind(command.member_id)
        .bind(&principal)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(exact) = retry {
            if !exact || member.status != MemberStatus::Deactivated || !member.roles.is_empty() {
                return Err(MidpointRevocationError::Conflict);
            }
            tx.commit().await?;
            let warnings = self
                .invalidate_member_after_commit(&principal, command.organization_id)
                .await;
            return Ok(MutationResult {
                value: command.operation_id,
                warnings,
            });
        }
        if member.status != MemberStatus::Active {
            return Err(MidpointRevocationError::Conflict);
        }
        let (remote_org, remote_person): (Uuid, Uuid) = sqlx::query_as(
            "SELECT o.remote_oid,p.remote_oid
             FROM organization_service.midpoint_object_mappings o
             JOIN organization_service.midpoint_object_mappings p
               ON p.instance_id=o.instance_id AND p.principal_id=$3
             WHERE o.instance_id=$1 AND o.organization_id=$2",
        )
        .bind(command.instance_id)
        .bind(command.organization_id)
        .bind(command.principal_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(MidpointRevocationError::NotMapped)?;

        let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;
        member.deactivate(now);
        member.roles.clear();
        self.store
            .set_member_roles_in_transaction(&mut tx, member.id, &[])
            .await?;
        self.store
            .save_member_in_transaction(&mut tx, &member)
            .await?;

        let inserted = sqlx::query(
            "INSERT INTO organization_service.midpoint_revocation_intents
             (operation_id,instance_id,remote_org,remote_person,organization_id,member_id,
              principal_key,actor_key,staged_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING",
        )
        .bind(command.operation_id)
        .bind(command.instance_id)
        .bind(remote_org)
        .bind(remote_person)
        .bind(command.organization_id)
        .bind(command.member_id)
        .bind(&principal)
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted != 1 {
            return Err(MidpointRevocationError::Conflict);
        }
        // Reuse the existing local revocation event and transactional outbox.
        // A remote operation is not implied by this event.
        let mut event = member_removed_event(&member, now)?;
        event.correlation_id = Some(command.operation_id.to_string());
        event.data.insert(
            "removed_by".into(),
            serde_json::Value::String(user_id.clone()),
        );
        self.persist_event_in_transaction(&mut tx, &event).await?;
        tx.commit().await?;
        let warnings = self
            .invalidate_member_after_commit(&principal, command.organization_id)
            .await;
        Ok(MutationResult {
            value: command.operation_id,
            warnings,
        })
    }
}
