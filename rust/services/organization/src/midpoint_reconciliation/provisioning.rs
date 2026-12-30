//! Only explicitly reviewed pairs may follow native assignments. The observer
//! never writes to midPoint or creates login identities.

use std::collections::BTreeSet;

use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::projection::binding_error;
use crate::{
    application::{member_added_event, member_removed_event},
    locked_membership,
    midpoint_mapping::{MidpointBindings, MidpointMembershipMapping},
    postgres::{PostgresOrganizationStore, RepositoryError},
    Member, MemberStatus, MutationResult, OrganizationApplication,
    OrganizationApplicationError as Error, OrganizationEvent, OrganizationEventKind as Kind,
    OrganizationStatus, Role,
};

pub struct MidpointProvisioning<'a> {
    application: &'a OrganizationApplication,
    mapping: MidpointMembershipMapping,
    roles: BTreeSet<Uuid>,
}

impl OrganizationApplication {
    pub(super) async fn prepare_midpoint_provisioning(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        bindings: &MidpointBindings,
    ) -> Result<Vec<MidpointProvisioning<'_>>, Error> {
        let mut targets = Vec::new();
        let mut members = BTreeSet::new();
        let mut pairs = BTreeSet::new();
        for &m in &bindings.provision {
            let roles: BTreeSet<_> = bindings
                .roles
                .iter()
                .filter(|r| r.organization_id == m.organization_id)
                .map(|r| r.role_id)
                .collect();
            if roles.is_empty()
                || self
                    .native_directory(m.organization_id)
                    .is_none_or(|c| c.instance_id() != m.instance_id)
                || !members.insert(m.member_id)
                || !pairs.insert((m.organization_id, m.principal_id))
                || bindings.memberships.iter().any(|other| {
                    other.member_id == m.member_id
                        || (other.organization_id, other.principal_id)
                            == (m.organization_id, m.principal_id)
                })
            {
                return Err(Error::InvalidCommand("invalid midPoint provision target"));
            }
            let valid: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM organization_service.organizations
                   WHERE id=$1 AND status='active' AND owner_id IS DISTINCT FROM $2)
                 AND NOT EXISTS(SELECT 1 FROM organization_service.members
                   WHERE (id=$3 OR (organization_id=$1 AND user_id=$2))
                     AND (id<>$3 OR organization_id<>$1 OR user_id IS DISTINCT FROM $2))",
            )
            .bind(m.organization_id)
            .bind(m.principal_id.to_string())
            .bind(m.member_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(RepositoryError::from)?;
            if !valid {
                return Err(Error::InvalidCommand(
                    "conflicting midPoint provision target",
                ));
            }
            PostgresOrganizationStore::reserve_midpoint_pair(tx, m)
                .await
                .map_err(binding_error)?;
            targets.push(MidpointProvisioning {
                application: self,
                mapping: m,
                roles,
            });
        }
        Ok(targets)
    }
}

impl MidpointProvisioning<'_> {
    /// Return true only after committing a change. The native effective
    /// state is authoritative within the reviewed set of custom roles.
    pub async fn reconcile(&self) -> Result<MutationResult<bool>, Error> {
        let m = self.mapping;
        let app = self.application;
        let store = app.store();
        let client = app
            .native_directory(m.organization_id)
            .filter(|c| c.instance_id() == m.instance_id)
            .ok_or(Error::ActionNotAuthorized)?;
        // Require the committed tenant and object reservations before HTTP.
        // All three mappings are immutable, including across cold starts.
        let pinned: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM organization_service.midpoint_directory_bindings d
             JOIN organization_service.midpoint_object_mappings o
               ON o.instance_id=d.instance_id AND o.organization_id=d.organization_id
             JOIN organization_service.midpoint_object_mappings p ON p.instance_id=d.instance_id
             WHERE d.instance_id=$1 AND d.organization_id=$2 AND o.remote_oid=$3
               AND p.principal_id=$4 AND p.remote_oid=$5)",
        )
        .bind(m.instance_id)
        .bind(m.organization_id)
        .bind(m.remote_org)
        .bind(m.principal_id)
        .bind(m.remote_person)
        .fetch_one(store.pool())
        .await
        .map_err(RepositoryError::from)?;
        if !pinned {
            return Err(Error::ActionNotAuthorized);
        }
        let principal = m.principal_id.to_string();
        let before = store
            .member_by_user_and_organization(&principal, m.organization_id)
            .await?;
        let unchanged = MutationResult {
            value: false,
            warnings: Vec::new(),
        };
        if let Some(member) = &before {
            if member.id != m.member_id
                || member.user_id != principal
                || member.roles.iter().any(|r| {
                    !self.roles.contains(&r.id)
                        || r.is_system
                        || r.name.trim().eq_ignore_ascii_case("owner")
                })
            {
                return Err(Error::ActionNotAuthorized);
            }
            // Never reactivate a staged, disabled, pending or invited member.
            if member.status != MemberStatus::Active {
                return Ok(unchanged);
            }
        }
        let mut observation = store
            .observe_midpoint(client, m.organization_id, m.remote_org, m.remote_person)
            .await
            .map_err(binding_error)?;
        observation.projected.retain(|id| self.roles.contains(id));
        if before.is_none() && observation.projected.is_empty() {
            return Ok(unchanged);
        }

        let mut tx = store.begin_transaction().await?;
        let current = locked_membership::load(store, &mut tx, &principal, m.organization_id)
            .await
            .map_err(|_| Error::DirectoryUnavailable)?;
        if current != before {
            return Err(Error::DirectoryUnavailable);
        }
        store
            .organization_by_id_for_update_in_transaction(&mut tx, m.organization_id)
            .await?
            .filter(|o| o.status == OrganizationStatus::Active && o.owner_id != principal)
            .ok_or(Error::ActionNotAuthorized)?;
        sqlx::query(
            "SELECT id FROM organization_service.roles
             WHERE organization_id=$1 AND id=ANY($2) ORDER BY id FOR SHARE",
        )
        .bind(m.organization_id)
        .bind(&observation.projected)
        .fetch_all(&mut *tx)
        .await
        .map_err(RepositoryError::from)?;
        let roles = store
            .verified_roles(&mut tx, m.organization_id, &observation)
            .await
            .map_err(binding_error)?;
        let now = OffsetDateTime::now_utc();
        let mut events = Vec::new();
        if let Some(mut member) = current {
            role_changes(&member, &roles, m.instance_id, now, &mut events)?;
            if !observation.active {
                member.deactivate(now);
                events.push(member_removed_event(&member, now)?);
            }
            if events.is_empty() {
                return Ok(unchanged);
            }
            member.updated_at = now;
            store.save_member_in_transaction(&mut tx, &member).await?;
        } else {
            // No upsert. A concurrent registration or ID collision must
            // never overwrite an unrelated member or a revocation fence.
            sqlx::query(
                "INSERT INTO organization_service.members
                 (id,organization_id,user_id,status,joined_at,created_at,updated_at)
                 VALUES ($1,$2,$3,'active',$4,$4,$4)",
            )
            .bind(m.member_id)
            .bind(m.organization_id)
            .bind(&principal)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(RepositoryError::from)?;
            let mut member = Member::create(
                m.organization_id,
                &principal,
                None,
                MemberStatus::Active,
                now,
            );
            member.id = m.member_id;
            member.roles = roles;
            events.push(member_added_event(&member, now)?);
        }
        store
            .set_member_roles_in_transaction(&mut tx, m.member_id, &observation.projected)
            .await?;
        for mut event in events {
            event.data.insert(
                "midpoint_instance_id".into(),
                m.instance_id.to_string().into(),
            );
            event.data.insert(
                "midpoint_person_version".into(),
                observation.version.clone().into(),
            );
            app.persist_event_in_transaction(&mut tx, &event).await?;
        }
        tx.commit().await.map_err(RepositoryError::from)?;
        Ok(MutationResult {
            value: true,
            warnings: app
                .invalidate_member_after_commit(&principal, m.organization_id)
                .await,
        })
    }
}

fn role_changes(
    member: &Member,
    roles: &[Role],
    instance: Uuid,
    now: OffsetDateTime,
    events: &mut Vec<OrganizationEvent>,
) -> Result<(), Error> {
    let previous = member.roles.as_slice();
    for (from, to, kind, actor) in [
        (previous, roles, Kind::RoleRemovedFromMember, "removed_by"),
        (roles, previous, Kind::RoleAssigned, "assigned_by"),
    ] {
        for role in from {
            if to.iter().any(|r| r.id == role.id) {
                continue;
            }
            let data = serde_json::json!({
                "member_id": member.id,
                "role_id": role.id,
                "role_name": role.name,
                (actor): format!("midpoint:{instance}"),
            });
            events.push(OrganizationEvent::new(
                kind,
                member.organization_id,
                data.as_object().expect("role event object").clone(),
                now,
            )?);
        }
    }
    Ok(())
}
