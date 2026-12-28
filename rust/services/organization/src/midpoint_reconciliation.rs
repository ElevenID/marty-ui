//! Versioned deletion candidates and diagnostic readbacks. The stock REST
//! interface's atomic version precondition must be qualified before any
//! dispatcher can consume these plans. Nothing here performs a remote write.

use serde::Deserialize;
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    midpoint::{MidpointClient, MidpointError},
    postgres::PostgresOrganizationStore,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MidpointRevocationPlan {
    pub operation_id: Uuid,
    pub assignment_id: i64,
    pub observed_version: String,
    pub candidate_etag: Option<String>,
}

impl MidpointRevocationPlan {
    /// For inspection and disposable qualification only. midPoint interprets
    /// an ID-only delete against the current container; without proven CAS,
    /// applying a stale candidate may remove the wrong assignment.
    #[must_use]
    pub fn candidate_delta(&self) -> Value {
        json!({"objectModification": {"itemDelta": {
            "modificationType": "delete", "path": "assignment",
            "value": {"@id": self.assignment_id}
        }}})
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadbackResult {
    Unchanged,
    StillReported,
    Changed,
    NotReported,
}

impl ReadbackResult {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::StillReported => "still_reported",
            Self::Changed => "changed",
            Self::NotReported => "not_reported",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct MidpointReadback {
    pub receipt_id: Uuid,
    pub observed_version: String,
    pub result: ReadbackResult,
}

#[derive(Debug, Error)]
pub enum MidpointReconciliationError {
    #[error("No staged revocation or plan for this midPoint instance")]
    Missing,
    #[error("No unambiguous ordinary direct assignment")]
    Ambiguous,
    #[error("midPoint reconciliation storage unavailable")]
    Storage(#[from] sqlx::Error),
    #[error(transparent)]
    Observation(#[from] MidpointError),
}

#[derive(Deserialize)]
struct UserResponse {
    user: User,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    oid: Uuid,
    version: String,
    #[serde(deserialize_with = "crate::midpoint::one_or_many")]
    assignment: Vec<Assignment>,
    #[serde(deserialize_with = "crate::midpoint::one_or_many")]
    parent_org_ref: Vec<Reference>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Assignment {
    #[serde(rename = "@id")]
    id: i64,
    target_ref: Option<Reference>,
}

#[derive(Deserialize)]
struct Reference {
    oid: Uuid,
    #[serde(rename = "type")]
    object_type: Option<String>,
    relation: Option<String>,
}

impl User {
    fn validate(&self, person: Uuid) -> Result<(), MidpointReconciliationError> {
        let mut ids = std::collections::BTreeSet::new();
        if self.oid != person
            || self.version.is_empty()
            || self.version.len() > 128
            || !self.version.bytes().all(|byte| byte.is_ascii_graphic())
            || self
                .assignment
                .iter()
                .any(|assignment| assignment.id <= 0 || !ids.insert(assignment.id))
        {
            return Err(MidpointReconciliationError::Ambiguous);
        }
        Ok(())
    }

    fn matching(&self, org: Uuid) -> Vec<&Assignment> {
        self.assignment
            .iter()
            .filter(|assignment| {
                assignment
                    .target_ref
                    .as_ref()
                    .is_some_and(|reference| reference.oid == org)
            })
            .collect()
    }

    fn effective(&self, org: Uuid) -> bool {
        self.parent_org_ref
            .iter()
            .any(|reference| reference.oid == org)
    }
}

fn ordinary(assignment: &Assignment) -> bool {
    assignment.target_ref.as_ref().is_some_and(|reference| {
        matches!(
            reference.object_type.as_deref(),
            Some("c:OrgType" | "OrgType")
        ) && matches!(
            reference.relation.as_deref(),
            None | Some("org:default" | "default")
        )
    })
}

fn plan(
    operation_id: Uuid,
    user: &User,
    person: Uuid,
    org: Uuid,
    etag: Option<String>,
) -> Result<MidpointRevocationPlan, MidpointReconciliationError> {
    user.validate(person)?;
    let matching = user.matching(org);
    let [assignment] = matching.as_slice() else {
        return Err(MidpointReconciliationError::Ambiguous);
    };
    if !ordinary(assignment) || !user.effective(org) {
        return Err(MidpointReconciliationError::Ambiguous);
    }
    Ok(MidpointRevocationPlan {
        operation_id,
        assignment_id: assignment.id,
        observed_version: user.version.clone(),
        candidate_etag: etag,
    })
}

fn readback(
    plan: &MidpointRevocationPlan,
    user: &User,
    person: Uuid,
    org: Uuid,
) -> Result<ReadbackResult, MidpointReconciliationError> {
    user.validate(person)?;
    let matching = user.matching(org);
    let exact = matches!(matching.as_slice(), [assignment] if assignment.id == plan.assignment_id && ordinary(assignment))
        && user.effective(org);
    if user.version == plan.observed_version {
        // A contradictory response at the same version is not evidence of a
        // removal. Treat it as ambiguous, not an unchanged successful read.
        return if exact {
            Ok(ReadbackResult::Unchanged)
        } else {
            Err(MidpointReconciliationError::Ambiguous)
        };
    }
    Ok(if exact {
        ReadbackResult::StillReported
    } else if matching.is_empty()
        && !user.effective(org)
        && !user
            .assignment
            .iter()
            .any(|assignment| assignment.id == plan.assignment_id)
    {
        // Even an explicit absence at a different version is only a readback,
        // not proof of a committed mutation or unfiltered data.
        ReadbackResult::NotReported
    } else {
        ReadbackResult::Changed
    })
}

impl PostgresOrganizationStore {
    async fn revocation_target(
        &self,
        client: &MidpointClient,
        operation: Uuid,
    ) -> Result<(Uuid, Uuid), MidpointReconciliationError> {
        sqlx::query_as(
            "SELECT remote_person,remote_org FROM organization_service.midpoint_revocation_intents
             WHERE operation_id=$1 AND instance_id=$2",
        )
        .bind(operation)
        .bind(client.instance_id())
        .fetch_optional(self.pool())
        .await?
        .ok_or(MidpointReconciliationError::Missing)
    }

    async fn retained_plan(
        &self,
        operation: Uuid,
    ) -> Result<Option<MidpointRevocationPlan>, MidpointReconciliationError> {
        let row: Option<(i64, String, Option<String>)> = sqlx::query_as(
            "SELECT assignment_id,observed_version,candidate_etag
             FROM organization_service.midpoint_revocation_plans WHERE operation_id=$1",
        )
        .bind(operation)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(
            |(assignment_id, observed_version, candidate_etag)| MidpointRevocationPlan {
                operation_id: operation,
                assignment_id,
                observed_version,
                candidate_etag,
            },
        ))
    }

    /// Freeze the first observed deletion candidate. Never re-plan a retry
    /// against a different remote version or assignment ID.
    pub async fn prepare_midpoint_revocation(
        &self,
        client: &MidpointClient,
        operation: Uuid,
    ) -> Result<MidpointRevocationPlan, MidpointReconciliationError> {
        let (person, org) = self.revocation_target(client, operation).await?;
        if let Some(existing) = self.retained_plan(operation).await? {
            return Ok(existing);
        }
        let (response, etag): (UserResponse, _) = client.get_versioned("users", person).await?;
        let candidate = plan(operation, &response.user, person, org, etag)?;
        sqlx::query(
            "INSERT INTO organization_service.midpoint_revocation_plans
             (operation_id,assignment_id,observed_version,candidate_etag)
             VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        )
        .bind(operation)
        .bind(candidate.assignment_id)
        .bind(&candidate.observed_version)
        .bind(&candidate.candidate_etag)
        .execute(self.pool())
        .await?;
        self.retained_plan(operation)
            .await?
            .ok_or(MidpointReconciliationError::Missing)
    }

    /// Retain diagnostic evidence only; never complete an intent or release
    /// its local fence, including on a reported absence.
    pub async fn readback_midpoint_revocation(
        &self,
        client: &MidpointClient,
        operation: Uuid,
    ) -> Result<MidpointReadback, MidpointReconciliationError> {
        let (person, org) = self.revocation_target(client, operation).await?;
        let plan = self
            .retained_plan(operation)
            .await?
            .ok_or(MidpointReconciliationError::Missing)?;
        let (response, _): (UserResponse, _) = client.get_versioned("users", person).await?;
        let result = readback(&plan, &response.user, person, org)?;
        let receipt_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO organization_service.midpoint_revocation_readbacks
             (receipt_id,operation_id,observed_version,result) VALUES ($1,$2,$3,$4)",
        )
        .bind(receipt_id)
        .bind(operation)
        .bind(&response.user.version)
        .bind(result.as_str())
        .execute(self.pool())
        .await?;
        Ok(MidpointReadback {
            receipt_id,
            observed_version: response.user.version,
            result,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(person: Uuid, version: &str, assignments: Value, refs: Value) -> User {
        serde_json::from_value(json!({
            "oid": person, "version": version, "assignment": assignments,
            "parentOrgRef": refs
        }))
        .unwrap()
    }

    fn assignment(id: i64, org: Uuid) -> Value {
        json!({"@id":id,"targetRef":{"oid":org,"type":"c:OrgType","relation":"org:default"}})
    }

    #[test]
    fn plans_only_the_mapped_direct_assignment_and_never_releases_from_a_readback() {
        let person = Uuid::from_u128(1);
        let academy = Uuid::from_u128(2);
        let workforce = Uuid::from_u128(3);
        let operation = Uuid::from_u128(4);
        let refs = json!([{"oid":academy},{"oid":workforce}]);
        let initial = user(
            person,
            "7",
            json!([assignment(5, academy), assignment(6, workforce)]),
            refs.clone(),
        );
        let candidate = plan(operation, &initial, person, academy, Some("\"7\"".into())).unwrap();
        assert_eq!(candidate.assignment_id, 5);
        assert_eq!(
            candidate.candidate_delta(),
            json!({"objectModification":{"itemDelta":{
                "modificationType":"delete","path":"assignment","value":{"@id":5}
            }}})
        );
        assert_eq!(
            readback(&candidate, &initial, person, academy).unwrap(),
            ReadbackResult::Unchanged
        );
        let changed = user(
            person,
            "8",
            json!([assignment(5, academy), assignment(6, workforce)]),
            refs.clone(),
        );
        assert_eq!(
            readback(&candidate, &changed, person, academy).unwrap(),
            ReadbackResult::StillReported
        );
        let removed = user(
            person,
            "9",
            assignment(6, workforce),
            json!({"oid":workforce}),
        );
        assert_eq!(
            readback(&candidate, &removed, person, academy).unwrap(),
            ReadbackResult::NotReported
        );
        let retargeted = user(
            person,
            "9",
            json!([assignment(5, workforce)]),
            json!([{"oid":workforce}]),
        );
        assert_eq!(
            readback(&candidate, &retargeted, person, academy).unwrap(),
            ReadbackResult::Changed
        );
        let replaced = user(
            person,
            "9",
            json!([assignment(10, academy), assignment(6, workforce)]),
            refs.clone(),
        );
        assert_eq!(
            readback(&candidate, &replaced, person, academy).unwrap(),
            ReadbackResult::Changed
        );
        let inconsistent = user(
            person,
            "7",
            json!([assignment(6, workforce)]),
            json!([{"oid":workforce}]),
        );
        assert!(readback(&candidate, &inconsistent, person, academy).is_err());
        let duplicate = user(
            person,
            "7",
            json!([assignment(5, academy), assignment(6, academy)]),
            refs.clone(),
        );
        assert!(plan(operation, &duplicate, person, academy, None).is_err());
        let duplicate_id = user(
            person,
            "7",
            json!([assignment(5, academy), assignment(5, workforce)]),
            refs.clone(),
        );
        assert!(plan(operation, &duplicate_id, person, academy, None).is_err());
        let mut manager = assignment(5, academy);
        manager["targetRef"]["relation"] = json!("org:manager");
        let manager = user(person, "7", json!([manager]), refs);
        assert!(plan(operation, &manager, person, academy, None).is_err());
        assert!(plan(operation, &initial, Uuid::from_u128(10), academy, None).is_err());
        assert!(serde_json::from_value::<User>(
            json!({"oid":person,"version":"10","assignment":[]})
        )
        .is_err());
    }
}
