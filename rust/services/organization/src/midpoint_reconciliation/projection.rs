//! Compare verified midPoint role assignments with the local read model.
//! Observations never update a member, grant permission or release a fence.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{provisioning::MidpointProvisioning, Activation, Reference, User, UserResponse};
use crate::{
    locked_membership,
    midpoint::MidpointClient,
    midpoint_mapping::{
        validate_principal, MidpointBindings, MidpointBootstrap, MidpointMappingError as Error,
        MidpointMembershipMapping,
    },
    postgres::{PostgresOrganizationStore, RepositoryError},
    Member, MemberStatus, Organization, OrganizationApplication,
    OrganizationApplicationError as AppError, OrganizationCreationPlan, OrganizationEnvironment,
    OrganizationStatus, OrganizationType,
};

/// A difference report, deliberately unusable as an authorized Member.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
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

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Focus {
    oid: Uuid,
    version: String,
    activation: Activation,
    #[serde(default)]
    name: serde_json::Value,
    #[serde(default, deserialize_with = "crate::midpoint::one_or_many")]
    parent_org_ref: Vec<Reference>,
    #[serde(default)]
    inducement: serde_json::Value,
}

impl Focus {
    // Accept only the single ordinary, first-order user default qualified in the lab.
    fn default_role(&self) -> Option<Uuid> {
        let rule = super::single(&self.inducement)?;
        let order = super::single(&rule["orderConstraint"])?;
        let role = Reference::deserialize(&rule["targetRef"]).ok()?;
        (role.ordinary("RoleType")
            && rule["focusType"] == "c:UserType"
            && order["order"] == 1
            && order["relation"] == "org:default")
            .then_some(role.oid)
    }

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

async fn scoped_role(client: &MidpointClient, oid: Uuid, org: Uuid) -> Result<Focus, Error> {
    let role = client.get::<RoleResponse>("roles", oid).await?.role;
    role.verify(oid)?;
    if !matches!(role.parent_org_ref.as_slice(), [r] if r.oid == org && r.ordinary("OrgType")) {
        return Err(Error::Unverified);
    }
    Ok(role)
}

impl MidpointBootstrap {
    // The native approval policy controls this direct, effective assignment.
    // Never infer the owner from a name, manager relation or induced role.
    async fn verify(&self, client: &MidpointClient, name: &str) -> Result<(), Error> {
        let org = self.remote_org;
        let person = self.remote_person;
        let tenant = client.get::<OrgResponse>("orgs", org).await?.org;
        tenant.verify(org)?;
        let native_name = tenant
            .name
            .as_str()
            .or_else(|| tenant.name["orig"].as_str());
        let user = client.get::<UserResponse>("users", person).await?.user;
        if native_name != Some(name)
            // A temporary grant cannot establish a permanent primary owner.
            || user.in_scope(person, org)? != Grant::Permanent
            || user.effective_assignment(self.remote_role, "RoleType", None)? != Grant::Permanent
        {
            return Err(Error::Unverified);
        }
        let role = scoped_role(client, self.remote_role, org).await?;
        if tenant != client.get::<OrgResponse>("orgs", org).await?.org
            || role != scoped_role(client, self.remote_role, org).await?
            || user != client.get::<UserResponse>("users", person).await?.user
        {
            return Err(Error::Unverified);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Grant {
    Absent,
    Permanent,
    Until(OffsetDateTime),
}

impl super::AssignmentActivation {
    // Native validity scans can lag. A time window can narrow a direct
    // effective grant but can never make an assignment effective by itself.
    fn grant(&self, now: OffsetDateTime) -> Result<Grant, Error> {
        if self
            .valid_from
            .zip(self.valid_to)
            .is_some_and(|(a, b)| a >= b)
        {
            return Err(Error::Unverified);
        }
        for status in [&self.administrative_status, &self.effective_status] {
            match status.as_deref() {
                None | Some("enabled") => {}
                Some("disabled") => return Ok(Grant::Absent),
                _ => return Err(Error::Unverified),
            }
        }
        if self.valid_from.is_some_and(|start| now < start)
            || self.valid_to.is_some_and(|end| now >= end)
        {
            return Ok(Grant::Absent);
        }
        Ok(self.valid_to.map_or(Grant::Permanent, Grant::Until))
    }
}

impl User {
    // An ambiguous, filtered or ineffective direct assignment requires review.
    fn effective_assignment(
        &self,
        target: Uuid,
        kind: &str,
        default_role: Option<Uuid>,
    ) -> Result<Grant, Error> {
        let direct = self.matching(target);
        let mut effective = self.role_membership_ref.iter().filter(|r| r.oid == target);
        match (direct.as_slice(), effective.next(), effective.next()) {
            ([], None, None) => Ok(Grant::Absent),
            ([], Some(r), None) if default_role == Some(target) && r.ordinary("RoleType") => {
                Ok(Grant::Permanent)
            }
            ([a], link, None)
                if link.is_none_or(|r| r.ordinary(kind))
                    && a.target_ref.as_ref().is_some_and(|t| t.ordinary(kind)) =>
            {
                let grant = a.activation.grant(OffsetDateTime::now_utc())?;
                // A scheduled organization assignment is not proof of departure.
                if (link.is_none() && grant != Grant::Absent)
                    || (kind == "OrgType" && grant == Grant::Absent)
                {
                    return Err(Error::Unverified);
                }
                Ok(grant)
            }
            _ => Err(Error::Unverified),
        }
    }

    // Distinguish explicit loss of scope from a partial or ambiguous answer.
    fn in_scope(&self, person: Uuid, org: Uuid) -> Result<Grant, Error> {
        self.validate(person)?;
        match self
            .activation
            .as_ref()
            .map(|a| a.effective_status.as_str())
        {
            Some("disabled") => return Ok(Grant::Absent),
            Some("enabled") => {}
            _ => return Err(Error::Unverified),
        }
        let assigned = self.effective_assignment(org, "OrgType", None)?;
        let mut parents = self.parent_org_ref.iter().filter(|r| r.oid == org);
        match (assigned, parents.next(), parents.next()) {
            (Grant::Absent, None, None) => Ok(Grant::Absent),
            (grant, Some(r), None) if grant != Grant::Absent && r.ordinary("OrgType") => Ok(grant),
            _ => Err(Error::Unverified),
        }
    }
}

pub(crate) fn binding_error(error: Error) -> AppError {
    match error {
        Error::Repository(error) => AppError::Repository(error),
        Error::Storage(error) => AppError::Repository(error.into()),
        Error::Observation(_) => AppError::DirectoryUnavailable,
        _ => AppError::InvalidCommand("unverified or conflicting midPoint binding"),
    }
}

impl OrganizationApplication {
    /// One trusted observer, scoped to explicitly selected tenants. Local
    /// permissions remain the ceiling for each tenant independently.
    pub fn with_midpoint_directory(
        mut self,
        environment: OrganizationEnvironment,
        organization_ids: Vec<Uuid>,
        client: MidpointClient,
        bootstrap: Option<MidpointBootstrap>,
    ) -> Result<Self, AppError> {
        let count = organization_ids.len();
        let ids: BTreeSet<_> = organization_ids.into_iter().collect();
        if environment.is_deployed()
            || count == 0
            || ids.len() != count
            || ids.contains(&Uuid::nil())
            || self
                .marty_organization_id
                .is_some_and(|id| ids.contains(&id))
            || self.midpoint_directory.is_some()
        {
            return Err(AppError::InvalidCommand("invalid midPoint directory scope"));
        }
        if let Some(b) = bootstrap {
            let oids = BTreeSet::from([b.remote_org, b.remote_person, b.remote_role]);
            if !ids.contains(&b.organization_id)
                || validate_principal(b.principal_id).is_err()
                || oids.len() != 3
                || oids.contains(&Uuid::nil())
            {
                return Err(AppError::InvalidCommand("invalid midPoint bootstrap"));
            }
        }
        self.midpoint_bootstrap = bootstrap;
        self.midpoint_directory = Some((ids, Arc::new(client)));
        Ok(self)
    }

    pub(crate) async fn authorize_bootstrap(
        &self,
        plan: &mut OrganizationCreationPlan,
    ) -> Result<Option<MidpointMembershipMapping>, AppError> {
        let Some((_, client)) = &self.midpoint_directory else {
            return Ok(None);
        };
        let b = self
            .midpoint_bootstrap
            .ok_or(AppError::ActionNotAuthorized)?;
        let org = &mut plan.organization;
        if org.owner_id != b.principal_id.to_string()
            || Some(b.organization_id) == self.marty_organization_id
            || org.display_name.as_ref() != Some(&org.name)
            || org.org_type != OrganizationType::Startup
            || org.description.is_some()
            || org.contact_email.is_some()
        {
            return Err(AppError::ActionNotAuthorized);
        }
        b.verify(client, &org.name).await.map_err(|err| match err {
            Error::Observation(_) => AppError::DirectoryUnavailable,
            _ => AppError::ActionNotAuthorized,
        })?;
        org.id = b.organization_id;
        plan.owner.organization_id = org.id;
        Ok(Some(MidpointMembershipMapping {
            instance_id: client.instance_id(),
            organization_id: org.id,
            member_id: plan.owner.id,
            remote_org: b.remote_org,
            remote_person: b.remote_person,
            principal_id: b.principal_id,
        }))
    }

    pub(crate) async fn bootstrap_replay(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        mapping: MidpointMembershipMapping,
        requested: &Organization,
    ) -> Result<Organization, AppError> {
        if !mapping.is_pinned(&mut **tx).await? {
            return Err(AppError::ActionNotAuthorized);
        }
        let existing = self
            .store
            .organization_by_id_in_transaction(tx, requested.id)
            .await?
            .filter(|o| {
                o.status == OrganizationStatus::Active
                    && o.owner_id == requested.owner_id
                    && o.name == requested.name
            })
            .ok_or(AppError::ActionNotAuthorized)?;
        self.store
            .member_by_user_and_organization_for_update_in_transaction(
                tx,
                &existing.owner_id,
                existing.id,
            )
            .await?
            .filter(|m| m.status == MemberStatus::Active && m.is_owner())
            .map(|_| existing)
            .ok_or(AppError::ActionNotAuthorized)
    }

    /// Serialize cold starts. Once a tenant is enrolled, a missing or narrowed
    /// configuration must never restore the stale local role assignments.
    pub async fn pin_midpoint_directory(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        bindings: &MidpointBindings,
    ) -> Result<Vec<MidpointProvisioning<'_>>, AppError> {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(crate::migration::ADVISORY_LOCK_ID)
            .execute(&mut **transaction)
            .await
            .map_err(RepositoryError::from)?;
        let pinned = sqlx::query_as::<_, (Uuid, Uuid)>(
            "SELECT organization_id, instance_id FROM organization_service.midpoint_directory_bindings",
        )
        .fetch_all(&mut **transaction)
        .await
        .map_err(RepositoryError::from)?;
        for (org, instance) in pinned {
            if self.native_directory(org).map(MidpointClient::instance_id) != Some(instance) {
                return Err(AppError::InvalidCommand(
                    "midPoint directory binding required",
                ));
            }
        }
        if let Some(b) = self.midpoint_bootstrap {
            let client = self
                .native_directory(b.organization_id)
                .ok_or(AppError::ActionNotAuthorized)?;
            let conflict: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM organization_service.organizations o
                   WHERE o.id=$1 AND NOT EXISTS (
                     SELECT 1 FROM organization_service.midpoint_directory_bindings d
                     WHERE d.organization_id=o.id))
                 OR EXISTS(SELECT 1 FROM organization_service.midpoint_object_mappings
                   WHERE instance_id=$2 AND remote_oid=$3)",
            )
            .bind(b.organization_id)
            .bind(client.instance_id())
            .bind(b.remote_role)
            .fetch_one(&mut **transaction)
            .await
            .map_err(RepositoryError::from)?;
            if conflict
                || bindings
                    .roles
                    .iter()
                    .any(|r| r.remote_role == b.remote_role)
            {
                return Err(AppError::InvalidCommand("conflicting midPoint bootstrap"));
            }
        }
        // Import all reviewed pairs under the same lock as the tenant pins.
        // A mismatched instance, unknown member or role conflict aborts both.
        let accepts = |org, instance| {
            self.native_directory(org).map(MidpointClient::instance_id) == Some(instance)
        };
        for member in &bindings.memberships {
            if !accepts(member.organization_id, member.instance_id) {
                return Err(AppError::InvalidCommand(
                    "invalid midPoint membership scope",
                ));
            }
            PostgresOrganizationStore::bind_membership(transaction, *member)
                .await
                .map_err(binding_error)?;
        }
        let targets = self
            .prepare_midpoint_provisioning(transaction, bindings)
            .await?;
        for role in &bindings.roles {
            if !accepts(role.organization_id, role.instance_id) {
                return Err(AppError::InvalidCommand("invalid midPoint role scope"));
            }
            PostgresOrganizationStore::bind_role(transaction, *role)
                .await
                .map_err(binding_error)?;
        }
        if let Some((ids, client)) = &self.midpoint_directory {
            if self
                .marty_organization_id
                .is_some_and(|id| ids.contains(&id))
            {
                return Err(AppError::InvalidCommand("invalid midPoint directory scope"));
            }
            // The owner request commits the first pin with the tenant and outbox.
            let existing = ids
                .iter()
                .copied()
                .filter(|id| {
                    self.midpoint_bootstrap
                        .is_none_or(|b| *id != b.organization_id)
                })
                .collect::<Vec<_>>();
            sqlx::query(
                "INSERT INTO organization_service.midpoint_directory_bindings(instance_id, organization_id)
                 SELECT $1, unnest($2::uuid[]) ON CONFLICT (organization_id) DO NOTHING",
            )
            .bind(client.instance_id())
            .bind(existing)
            .execute(&mut **transaction)
            .await
            .map_err(RepositoryError::from)?;
        }
        Ok(targets)
    }

    /// Operator diagnostic for the exact retained pairs in the input.
    /// Do not run migrations, import new bindings or return a partial report.
    pub async fn compare_midpoint_bindings(
        &self,
        bindings: &MidpointBindings,
    ) -> Result<BTreeMap<Uuid, MidpointPermissionComparison>, Error> {
        if bindings.memberships.is_empty() && bindings.provision.is_empty() {
            return Err(Error::Invalid);
        }
        let mut reports = BTreeMap::new();
        for m in bindings.memberships.iter().chain(&bindings.provision) {
            let client = self
                .native_directory(m.organization_id)
                .filter(|client| client.instance_id() == m.instance_id)
                .ok_or(Error::Invalid)?;
            let (org, person, _) = self
                .store
                .midpoint_member(client, m.organization_id, m.member_id, m.principal_id)
                .await?;
            if (org, person) != (m.remote_org, m.remote_person) {
                return Err(Error::Conflict);
            }
            let report = self
                .store
                .compare_midpoint_permissions(
                    client,
                    m.organization_id,
                    m.member_id,
                    m.principal_id,
                )
                .await?;
            reports.insert(m.member_id, report);
        }
        Ok(reports)
    }

    pub(crate) fn native_directory(&self, organization_id: Uuid) -> Option<&MidpointClient> {
        self.midpoint_directory
            .as_ref()
            .and_then(|(ids, client)| ids.contains(&organization_id).then_some(client.as_ref()))
    }

    pub(crate) fn require_local_directory(&self, organization_id: Uuid) -> Result<(), AppError> {
        if self.native_directory(organization_id).is_some() {
            return Err(AppError::ActionNotAuthorized);
        }
        Ok(())
    }

    // A revoked membership must not hide unrelated organizations or members.
    // Propagate outages so a partial directory is never reported as complete.
    pub(crate) async fn visible_member(
        &self,
        mut member: Member,
    ) -> Result<Option<Member>, AppError> {
        match self.project_directory_member(&mut member).await {
            Ok(_) => Ok(Some(member)),
            Err(AppError::ActionNotAuthorized) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn project_directory_member(
        &self,
        member: &mut Member,
    ) -> Result<Option<OffsetDateTime>, AppError> {
        let Some(client) = self.native_directory(member.organization_id) else {
            return Ok(None);
        };
        if member.status != MemberStatus::Active {
            member.roles.clear();
            return Ok(None);
        }
        // Ongoing ownership is local. A role label alone is insufficient.
        if member.is_owner() {
            return self
                .store
                .organization_by_id(member.organization_id)
                .await?
                .filter(|o| o.status == OrganizationStatus::Active && o.owner_id == member.user_id)
                .map(|_| None)
                .ok_or(AppError::ActionNotAuthorized);
        }
        let principal =
            Uuid::parse_str(&member.user_id).map_err(|_| AppError::ActionNotAuthorized)?;
        let (mut current, report, valid_until) = self
            .store
            .observe_directory_roles(client, member.organization_id, member.id, principal)
            .await
            .map_err(|error| match error {
                Error::Invalid | Error::Unverified | Error::NotMapped => {
                    AppError::ActionNotAuthorized
                }
                _ => AppError::DirectoryUnavailable,
            })?;
        current
            .roles
            .retain(|role| report.projected_roles.contains(&role.id));
        *member = current;
        Ok(valid_until)
    }
}

pub(super) struct Observation {
    pub(super) version: String,
    pub(super) active: bool,
    pub(super) projected: Vec<Uuid>,
    inherited: Option<Uuid>,
    valid_until: Option<OffsetDateTime>,
}

impl PostgresOrganizationStore {
    pub(super) async fn observe_midpoint(
        &self,
        client: &MidpointClient,
        organization_id: Uuid,
        org: Uuid,
        person: Uuid,
    ) -> Result<Observation, Error> {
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
        let membership = user.in_scope(person, org)?;
        let active = membership != Grant::Absent;
        let mut valid_until = match membership {
            Grant::Until(end) => Some(end),
            _ => None,
        };
        let default_role = tenant
            .org
            .default_role()
            .filter(|oid| user.matching(*oid).is_empty());
        let mut inherited = None;
        let mut projected = Vec::new();
        for (oid, local) in bindings {
            if !active {
                break;
            }
            match user.effective_assignment(oid, "RoleType", default_role)? {
                Grant::Absent => continue,
                Grant::Permanent => {}
                Grant::Until(end) => valid_until = Some(valid_until.map_or(end, |t| t.min(end))),
            }
            if default_role == Some(oid) {
                inherited = Some(local);
            }
            scoped_role(client, oid, org).await?;
            projected.push(local);
        }
        // Check the organization again only when its policy contributed a role.
        if inherited.is_some() && client.get::<OrgResponse>("orgs", org).await?.org != tenant.org {
            return Err(Error::Unverified);
        }
        // A concurrent assignment change invalidates the whole observation.
        let latest = client.get::<UserResponse>("users", person).await?.user;
        if user != latest {
            return Err(Error::Unverified);
        }
        Ok(Observation {
            version: user.version,
            active,
            projected,
            inherited,
            valid_until,
        })
    }

    pub(super) async fn verified_roles(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        organization_id: Uuid,
        observation: &Observation,
    ) -> Result<Vec<crate::Role>, Error> {
        let roles = self
            .roles_by_ids_for_organization_in_transaction(
                tx,
                organization_id,
                &observation.projected,
            )
            .await?;
        // A role may expire during remote reads or while waiting for local locks.
        if observation
            .valid_until
            .is_some_and(|end| OffsetDateTime::now_utc() >= end)
            || roles.len() != observation.projected.len()
            || roles.iter().any(|r| {
                r.is_system
                    || r.name.trim().eq_ignore_ascii_case("owner")
                    || (observation.inherited == Some(r.id) && !r.is_default_for_new_members)
            })
        {
            return Err(Error::Unverified);
        }
        Ok(roles)
    }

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
        self.observe_directory_roles(client, organization_id, member_id, principal_id)
            .await
            .map(|(_, report, _)| report)
    }

    async fn observe_directory_roles(
        &self,
        client: &MidpointClient,
        organization_id: Uuid,
        member_id: Uuid,
        principal_id: Uuid,
    ) -> Result<(Member, MidpointPermissionComparison, Option<OffsetDateTime>), Error> {
        let (org, person, status) = self
            .midpoint_member(client, organization_id, member_id, principal_id)
            .await?;
        if status != "active" {
            return Err(Error::Unverified);
        }
        let observation = self
            .observe_midpoint(client, organization_id, org, person)
            .await?;
        if !observation.active {
            return Err(Error::Unverified);
        }
        let mut tx = self.pool().begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;
        let principal = principal_id.to_string();
        let member = locked_membership::load(self, &mut tx, &principal, organization_id)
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
        let roles = self
            .verified_roles(&mut tx, organization_id, &observation)
            .await?;
        let candidate: BTreeSet<_> = roles
            .iter()
            .flat_map(crate::Role::permission_keys)
            .collect();
        tx.commit().await?;
        let report = MidpointPermissionComparison {
            person_version: observation.version,
            projected_roles: observation.projected.into_iter().collect(),
            local_only: current.difference(&candidate).cloned().collect(),
            midpoint_only: candidate.difference(&current).cloned().collect(),
        };
        Ok((member, report, observation.valid_until))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn native_windows_are_half_open_and_cannot_extend_an_expired_grant() {
        use time::macros::datetime;
        let window = |value| serde_json::from_value::<super::super::AssignmentActivation>(value);
        let end = datetime!(2027-01-01 00:30 UTC);
        let timed = window(json!({
            "validFrom":"2026-12-31T17:00:00-07:00",
            "validTo":"2027-01-01T00:30:00Z",
            "effectiveStatus":"enabled"
        }))
        .unwrap();
        assert_eq!(
            timed.grant(datetime!(2026-12-31 23:59 UTC)).unwrap(),
            Grant::Absent
        );
        assert_eq!(
            timed.grant(datetime!(2027-01-01 00:00 UTC)).unwrap(),
            Grant::Until(end)
        );
        assert_eq!(timed.grant(end).unwrap(), Grant::Absent);
        assert!(window(json!({"validTo":"unknown"})).is_err());
        assert!(window(
            json!({"validFrom":"2027-02-01T00:00:00Z", "validTo":"2027-01-01T00:00:00Z"})
        )
        .unwrap()
        .grant(end)
        .is_err());
    }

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
            if user.in_scope(person, org)? == Grant::Absent {
                return Err(Error::Unverified);
            }
            user.effective_assignment(role, "RoleType", None)
        };
        assert_eq!(verify(source.clone()).unwrap(), Grant::Permanent);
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
        for activation in [
            json!({"administrativeStatus":"disabled"}),
            json!({"effectiveStatus":"disabled"}),
            json!({"effectiveStatus":"enabled","validTo":"2001-01-01T00:00:00Z"}),
            json!({"validFrom":"9999-01-01T00:00:00Z"}),
        ] {
            let mut timed = source.clone();
            timed["assignment"][1]["activation"] = activation;
            assert_eq!(verify(timed.clone()).unwrap(), Grant::Absent);
            timed["roleMembershipRef"] = tenant.clone();
            assert_eq!(verify(timed).unwrap(), Grant::Absent);
        }
        let mut removed = source;
        removed["roleMembershipRef"] = tenant.clone();
        removed["assignment"] = json!({"@id":1,"targetRef":tenant});
        assert_eq!(verify(removed).unwrap(), Grant::Absent);
    }
}
