//! Operator-reviewed, shadow-only mappings. No endpoint or authorization path
//! invokes these operations. Never register a mapping from provider claims.

use sqlx::{Postgres, Transaction};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    midpoint::{EffectiveOrgLink, MidpointClient, MidpointError},
    postgres::{PostgresOrganizationStore, RepositoryError},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MidpointMembershipMapping {
    pub instance_id: Uuid,
    pub remote_org: Uuid,
    pub remote_person: Uuid,
    pub organization_id: Uuid,
    pub member_id: Uuid,
    pub principal_id: Uuid,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MidpointMembershipObservation {
    pub local_status: String,
    pub remote_link: EffectiveOrgLink,
}

#[derive(Debug, Error)]
pub enum MidpointMappingError {
    #[error("Invalid canonical midPoint mapping")]
    Invalid,
    #[error("No exact current Marty membership or mapped object pair")]
    NotMapped,
    #[error("midPoint object or Marty identity is already mapped differently")]
    Conflict,
    #[error("Cannot project unverified midPoint role evidence")]
    Unverified,
    #[error(transparent)]
    Repository(#[from] RepositoryError),
    #[error("midPoint mapping storage unavailable")]
    Storage(#[from] sqlx::Error),
    #[error(transparent)]
    Observation(#[from] MidpointError),
}

impl PostgresOrganizationStore {
    /// A trusted migration operator supplies both reviewed remote OIDs and the
    /// existing canonical Marty member/principal. This is not identity proof.
    /// Both mappings commit together; an exact retry is a no-op, never a remap.
    pub async fn record_midpoint_membership_mapping(
        &self,
        mapping: MidpointMembershipMapping,
    ) -> Result<(), MidpointMappingError> {
        validate_mapping(mapping)?;
        let mut tx = self.pool().begin().await?;
        let principal = mapping.principal_id.to_string();
        let local: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM organization_service.members
             WHERE id=$1 AND organization_id=$2 AND user_id COLLATE \"C\"=$3 FOR SHARE",
        )
        .bind(mapping.member_id)
        .bind(mapping.organization_id)
        .bind(&principal)
        .fetch_optional(&mut *tx)
        .await?;
        if local.as_deref() != Some(principal.as_str()) {
            return Err(MidpointMappingError::NotMapped);
        }
        reserve_object(
            &mut tx,
            mapping.instance_id,
            mapping.remote_org,
            Binding::Organization(mapping.organization_id),
        )
        .await?;
        reserve_object(
            &mut tx,
            mapping.instance_id,
            mapping.remote_person,
            Binding::Person(mapping.principal_id),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Operator-reviewed OID binding. A name, provider claim or display label
    /// can never select a local permission bundle.
    pub async fn record_midpoint_role_mapping(
        &self,
        instance_id: Uuid,
        organization_id: Uuid,
        role_id: Uuid,
        remote_role: Uuid,
    ) -> Result<(), MidpointMappingError> {
        if [instance_id, organization_id, role_id, remote_role]
            .iter()
            .any(Uuid::is_nil)
        {
            return Err(MidpointMappingError::Invalid);
        }
        let mut tx = self.pool().begin().await?;
        let role = sqlx::query_scalar::<_, Uuid>(
            "SELECT r.id FROM organization_service.roles r
             JOIN organization_service.midpoint_object_mappings o
               ON o.instance_id=$1 AND o.organization_id=r.organization_id
             WHERE r.organization_id=$2 AND r.id=$3 AND NOT r.is_system
               AND lower(btrim(r.name)) <> 'owner' FOR SHARE OF r",
        )
        .bind(instance_id)
        .bind(organization_id)
        .bind(role_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(MidpointMappingError::NotMapped)?;
        reserve_object(
            &mut tx,
            instance_id,
            remote_role,
            Binding::Role(role, organization_id),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Resolve the exact local member and both mappings under one database
    /// snapshot. No remote query is made for an unmapped/mismatched member.
    /// Remote reads happen after the query; the result is diagnostic only.
    pub async fn observe_midpoint_membership(
        &self,
        client: &MidpointClient,
        organization_id: Uuid,
        member_id: Uuid,
        principal_id: Uuid,
    ) -> Result<MidpointMembershipObservation, MidpointMappingError> {
        let (remote_org, remote_person, local_status) = self
            .midpoint_member(client, organization_id, member_id, principal_id)
            .await?;
        let remote_link = client.observe_org_link(remote_person, remote_org).await?;
        Ok(MidpointMembershipObservation {
            local_status,
            remote_link,
        })
    }

    pub(crate) async fn midpoint_member(
        &self,
        client: &MidpointClient,
        organization_id: Uuid,
        member_id: Uuid,
        principal_id: Uuid,
    ) -> Result<(Uuid, Uuid, String), MidpointMappingError> {
        validate_principal(principal_id)?;
        let row: Option<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT o.remote_oid, p.remote_oid, m.status
             FROM organization_service.members m
             JOIN organization_service.midpoint_object_mappings o
               ON o.instance_id=$1 AND o.organization_id=m.organization_id
             JOIN organization_service.midpoint_object_mappings p
               ON p.instance_id=o.instance_id AND p.principal_id=$4
             WHERE m.organization_id=$2 AND m.id=$3 AND m.user_id COLLATE \"C\"=$5",
        )
        .bind(client.instance_id())
        .bind(organization_id)
        .bind(member_id)
        .bind(principal_id)
        .bind(principal_id.to_string())
        .fetch_optional(self.pool())
        .await?;
        row.ok_or(MidpointMappingError::NotMapped)
    }
}

fn validate_principal(principal: Uuid) -> Result<(), MidpointMappingError> {
    if principal.get_version_num() != 4 || principal.get_variant() != uuid::Variant::RFC4122 {
        return Err(MidpointMappingError::Invalid);
    }
    Ok(())
}

fn validate_mapping(mapping: MidpointMembershipMapping) -> Result<(), MidpointMappingError> {
    validate_principal(mapping.principal_id)?;
    if [
        mapping.instance_id,
        mapping.remote_org,
        mapping.remote_person,
        mapping.organization_id,
        mapping.member_id,
    ]
    .iter()
    .any(Uuid::is_nil)
        || mapping.remote_org == mapping.remote_person
    {
        return Err(MidpointMappingError::Invalid);
    }
    Ok(())
}

enum Binding {
    Organization(Uuid),
    Person(Uuid),
    Role(Uuid, Uuid),
}

async fn reserve_object(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: Uuid,
    remote_oid: Uuid,
    binding: Binding,
) -> Result<(), MidpointMappingError> {
    let (organization_id, principal_id, role_id, scope) = match binding {
        Binding::Organization(id) => (Some(id), None, None, None),
        Binding::Person(id) => (None, Some(id), None, None),
        Binding::Role(id, org) => (None, None, Some(id), Some(org)),
    };
    sqlx::query(
        "INSERT INTO organization_service.midpoint_object_mappings
         (instance_id,remote_oid,organization_id,principal_id,role_id,role_organization_id)
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
    )
    .bind(instance_id)
    .bind(remote_oid)
    .bind(organization_id)
    .bind(principal_id)
    .bind(role_id)
    .bind(scope)
    .execute(&mut **tx)
    .await?;
    // A separate statement sees a concurrent insert after waiting on its
    // uniqueness constraint. No conflicting value is overwritten.
    let exact: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM organization_service.midpoint_object_mappings
         WHERE instance_id=$1 AND remote_oid=$2
           AND organization_id IS NOT DISTINCT FROM $3
           AND principal_id IS NOT DISTINCT FROM $4
           AND role_id IS NOT DISTINCT FROM $5
           AND role_organization_id IS NOT DISTINCT FROM $6)",
    )
    .bind(instance_id)
    .bind(remote_oid)
    .bind(organization_id)
    .bind(principal_id)
    .bind(role_id)
    .bind(scope)
    .fetch_one(&mut **tx)
    .await?;
    if !exact {
        return Err(MidpointMappingError::Conflict);
    }
    Ok(())
}
