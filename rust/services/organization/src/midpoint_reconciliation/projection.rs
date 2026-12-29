//! Compare direct, effective midPoint role assignments with the local read model.
//! Observations never update a member, grant permission or release a fence.

use std::collections::BTreeSet;

use serde::Deserialize;
use uuid::Uuid;

use super::{Activation, Reference, User, UserResponse};
use crate::{
    locked_membership, midpoint::MidpointClient, midpoint_mapping::MidpointMappingError as Error,
    postgres::PostgresOrganizationStore, MemberStatus, OrganizationStatus,
};

/// A difference report, deliberately unusable as an authorized Member.
#[derive(Debug, PartialEq, Eq)]
pub struct MidpointPermissionComparison {
    pub person_version: String,
    pub projected_roles: BTreeSet<Uuid>,
    pub local_only: BTreeSet<String>,
    pub midpoint_only: BTreeSet<String>,
}

#[derive(Deserialize)]
struct OrgResponse {
    org: Focus,
}

#[derive(Deserialize)]
struct RoleResponse {
    role: Focus,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Focus {
    oid: Uuid,
    version: String,
    activation: Activation,
    #[serde(default, deserialize_with = "crate::midpoint::one_or_many")]
    parent_org_ref: Vec<Reference>,
}

impl Focus {
    fn verify(&self, expected: Uuid) -> Result<(), Error> {
        if self.oid != expected
            || !super::valid_version(&self.version)
            || self.activation.effective_status != "enabled"
        {
            return Err(Error::Unverified);
        }
        Ok(())
    }
}

impl User {
    // An indirect membership alone cannot activate a mapped Marty role.
    // An ambiguous, filtered or ineffective direct assignment requires review.
    fn direct_effective(&self, target: Uuid, kind: &str) -> Result<bool, Error> {
        let direct = self.matching(target);
        let mut effective = self.role_membership_ref.iter().filter(|r| r.oid == target);
        match (direct.as_slice(), effective.next(), effective.next()) {
            ([], None, None) => Ok(false),
            ([a], Some(r), None)
                if r.ordinary(kind) && a.target_ref.as_ref().is_some_and(|t| t.ordinary(kind)) =>
            {
                Ok(true)
            }
            _ => Err(Error::Unverified),
        }
    }

    fn verify_scope(&self, person: Uuid, org: Uuid) -> Result<(), Error> {
        self.validate(person).map_err(|_| Error::Unverified)?;
        if !self
            .activation
            .as_ref()
            .is_some_and(|a| a.effective_status == "enabled")
            || !self.direct_effective(org, "OrgType")?
            || !self
                .parent_org_ref
                .iter()
                .any(|r| r.oid == org && r.ordinary("OrgType"))
        {
            return Err(Error::Unverified);
        }
        Ok(())
    }
}

impl PostgresOrganizationStore {
    /// Compare only operator-bound roles for one active, non-owner member.
    /// No database transaction spans HTTP. The final local read rechecks
    /// membership under the same locks as an authorized organization write.
    pub async fn compare_midpoint_permissions(
        &self,
        client: &MidpointClient,
        organization_id: Uuid,
        member_id: Uuid,
        principal_id: Uuid,
    ) -> Result<MidpointPermissionComparison, Error> {
        let (org, person, status) = self
            .midpoint_member(client, organization_id, member_id, principal_id)
            .await?;
        if status != "active" {
            return Err(Error::Unverified);
        }
        let bindings: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT remote_oid,role_id FROM organization_service.midpoint_object_mappings
             WHERE instance_id=$1 AND role_organization_id=$2 ORDER BY remote_oid",
        )
        .bind(client.instance_id())
        .bind(organization_id)
        .fetch_all(self.pool())
        .await?;
        if bindings.is_empty() {
            return Err(Error::NotMapped);
        }
        let tenant: OrgResponse = client.get("orgs", org).await?;
        tenant.org.verify(org)?;
        let user = client.get::<UserResponse>("users", person).await?.user;
        user.verify_scope(person, org)?;
        let mut projected = Vec::new();
        for (oid, local) in bindings {
            if !user.direct_effective(oid, "RoleType")? {
                continue;
            }
            let role = client.get::<RoleResponse>("roles", oid).await?.role;
            role.verify(oid)?;
            if !matches!(role.parent_org_ref.as_slice(), [r] if r.oid == org && r.ordinary("OrgType"))
            {
                return Err(Error::Unverified);
            }
            projected.push(local);
        }
        // A concurrent assignment change invalidates the whole observation.
        let latest = client.get::<UserResponse>("users", person).await?.user;
        latest.verify_scope(person, org)?;
        if user != latest {
            return Err(Error::Unverified);
        }
        let mut tx = self.pool().begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;
        let principal = principal_id.to_string();
        let mut member = locked_membership::load(self, &mut tx, &principal, organization_id)
            .await
            .map_err(|error| match error {
                locked_membership::Error::MemberRead => Error::Unverified,
                locked_membership::Error::RoleLock(error) => Error::Storage(error),
            })?
            .filter(|m| m.id == member_id && m.status == MemberStatus::Active && !m.is_owner())
            .ok_or(Error::Unverified)?;
        self.organization_by_id_for_update_in_transaction(&mut tx, organization_id)
            .await?
            .filter(|o| o.status == OrganizationStatus::Active && o.owner_id != principal)
            .ok_or(Error::Unverified)?;
        let current = member.effective_permissions();
        member.roles = self
            .roles_by_ids_for_organization_in_transaction(&mut tx, organization_id, &projected)
            .await?;
        if member.roles.len() != projected.len()
            || member
                .roles
                .iter()
                .any(|r| r.is_system || r.name.trim().eq_ignore_ascii_case("owner"))
        {
            return Err(Error::Unverified);
        }
        let candidate = member.effective_permissions();
        tx.commit().await?;
        Ok(MidpointPermissionComparison {
            person_version: user.version,
            projected_roles: projected.into_iter().collect(),
            local_only: current.difference(&candidate).cloned().collect(),
            midpoint_only: candidate.difference(&current).cloned().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn comparisons_require_enabled_direct_effective_ordinary_assignments() {
        let [person, org, role] = [1, 2, 3].map(Uuid::from_u128);
        let tenant = json!({"oid":org, "type":"c:OrgType", "relation":"org:default"});
        let access = json!({"oid":role, "type":"RoleType", "relation":"default"});
        let source = json!({
            "oid":person, "version":"2", "activation":{"effectiveStatus":"enabled"},
            "parentOrgRef":tenant, "roleMembershipRef":[tenant,access],
            "assignment":[{"@id":1,"targetRef":tenant},{"@id":2,"targetRef":access}]
        });
        let verify = |value| {
            let user: User = serde_json::from_value(value).unwrap();
            user.verify_scope(person, org)?;
            user.direct_effective(role, "RoleType")
        };
        assert!(verify(source.clone()).unwrap());
        for (path, change) in [
            ("/activation/effectiveStatus", json!("disabled")),
            ("/parentOrgRef/relation", json!("org:manager")),
            ("/assignment/1/targetRef/relation", json!("org:owner")),
            ("/roleMembershipRef/1/type", json!("c:OrgType")),
            ("/roleMembershipRef", tenant.clone()),
            ("/assignment/1/@id", json!(1)),
            ("/assignment", json!({"@id":1,"targetRef":tenant})),
            ("/roleMembershipRef", json!([tenant, access, access])),
        ] {
            let mut changed = source.clone();
            *changed.pointer_mut(path).unwrap() = change;
            assert!(verify(changed).is_err(), "{path}");
        }
        let mut removed = source;
        removed["roleMembershipRef"] = tenant.clone();
        removed["assignment"] = json!({"@id":1,"targetRef":tenant});
        assert!(!verify(removed).unwrap());
    }
}
