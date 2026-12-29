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
    #[error("Pending midPoint case does not match the fenced operation")]
    CaseMismatch,
    #[error("Conflicting retained midPoint case binding")]
    CaseConflict,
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


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MidpointCaseBinding {
    pub case_oid: Uuid,
    pub work_item_id: i64,
    pub case_version: String,
}

// Prism emits singleton objects or arrays. Never silently accept a second item.
fn single(value: &Value) -> Option<&Value> {
    match value {
        Value::Array(items) if items.len() == 1 && items[0].is_object() => items.first(),
        Value::Object(_) => Some(value),
        _ => None,
    }
}

fn oid(value: &Value) -> Option<Uuid> {
    Uuid::parse_str(value.as_str()?).ok()
}

fn correlate_case(
    response: &Value,
    case_oid: Uuid,
    person: Uuid,
    org: Uuid,
    requester: Uuid,
    gate: Uuid,
    assignment_id: i64,
) -> Result<MidpointCaseBinding, MidpointReconciliationError> {
    let invalid = || MidpointReconciliationError::CaseMismatch;
    let case = response.get("case").ok_or_else(invalid)?;
    let version = case["version"].as_str().filter(|v| {
        !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| b.is_ascii_graphic())
    }).ok_or_else(invalid)?;
    if case_oid.is_nil() || gate.is_nil() || gate == requester || gate == person
        || oid(&case["oid"]) != Some(case_oid)
        || case["state"].as_str() != Some("open")
        || oid(&case["objectRef"]["oid"]) != Some(person)
        || oid(&case["targetRef"]["oid"]) != Some(org)
        || oid(&case["requestorRef"]["oid"]) != Some(requester)
    {
        return Err(invalid());
    }
    let deltas = case["approvalContext"]["deltasToApprove"].as_object().ok_or_else(invalid)?;
    if deltas.len() != 1 { return Err(invalid()); }
    let delta = deltas.get("focusPrimaryDelta").ok_or_else(invalid)?;
    if oid(&delta["oid"]) != Some(person)
        || delta["changeType"].as_str() != Some("modify")
        || !matches!(delta["objectType"].as_str(), Some("c:UserType" | "UserType"))
    { return Err(invalid()); }
    let item = single(&delta["itemDelta"]).ok_or_else(invalid)?;
    if item["modificationType"].as_str() != Some("delete")
        || !matches!(item["path"].as_str(), Some("assignment" | "c:assignment"))
    { return Err(invalid()); }
    let value = single(&item["value"]).ok_or_else(invalid)?;
    if value["@id"].as_i64() != Some(assignment_id) || assignment_id <= 0 {
        return Err(invalid());
    }
    if let Some(target) = value.get("targetRef") {
        if oid(&target["oid"]) != Some(org)
            || !matches!(target["type"].as_str(), Some("c:OrgType" | "OrgType"))
            || !(target.get("relation").is_none()
                || matches!(target["relation"].as_str(), Some("org:default" | "default")))
        { return Err(invalid()); }
    }

    let work_items = &case["workItem"];
    let items = match work_items {
        Value::Array(items) if items.iter().all(Value::is_object) => items.iter().collect::<Vec<_>>(),
        Value::Object(_) => vec![work_items],
        _ => return Err(invalid()),
    };
    let open = items.into_iter().filter(|item| item["closeTimestamp"].is_null()).collect::<Vec<_>>();
    let [work] = open.as_slice() else { return Err(invalid()); };
    let assignee = single(&work["assigneeRef"]).ok_or_else(invalid)?;
    let work_item_id = work["@id"].as_i64().filter(|id| *id > 0).ok_or_else(invalid)?;
    if oid(&assignee["oid"]) != Some(gate) || !work["output"].is_null() {
        return Err(invalid());
    }
    Ok(MidpointCaseBinding { case_oid, work_item_id, case_version: version.to_owned() })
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


    /// Associate an observed, still-pending native approval with a committed
    /// local fence and the first retained assignment plan. The gate OID comes
    /// from reviewed instance configuration, never a request or token claim.
    /// Re-read on every retry; changed case versions require operator review.
    /// This returns diagnostic evidence only, never a completion capability.
    pub async fn bind_midpoint_native_case(
        &self,
        client: &MidpointClient,
        operation: Uuid,
        case_oid: Uuid,
        gate_oid: Uuid,
    ) -> Result<MidpointCaseBinding, MidpointReconciliationError> {
        let (person, org, requester): (Uuid, Uuid, Uuid) = sqlx::query_as(
            "SELECT i.remote_person,i.remote_org,m.remote_oid
             FROM organization_service.midpoint_revocation_intents i
             JOIN organization_service.midpoint_object_mappings m
               ON m.instance_id=i.instance_id AND m.principal_id::text=i.actor_key
             WHERE i.operation_id=$1 AND i.instance_id=$2",
        )
        .bind(operation)
        .bind(client.instance_id())
        .fetch_optional(self.pool()).await?
        .ok_or(MidpointReconciliationError::Missing)?;
        let retained = self.retained_plan(operation).await?
            .ok_or(MidpointReconciliationError::Missing)?;
        let (case, _): (Value, _) = client.get_versioned("cases", case_oid).await?;
        let binding = correlate_case(&case, case_oid, person, org, requester, gate_oid, retained.assignment_id)?;
        let (response, _): (UserResponse, _) = client.get_versioned("users", person).await?;
        if readback(&retained, &response.user, person, org)? != ReadbackResult::Unchanged {
            return Err(MidpointReconciliationError::CaseMismatch);
        }
        sqlx::query(
            "INSERT INTO organization_service.midpoint_native_case_bindings
             (operation_id,instance_id,case_oid,work_item_id,requester_oid,gate_oid,case_version)
             VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
        )
        .bind(operation).bind(client.instance_id()).bind(case_oid).bind(binding.work_item_id)
        .bind(requester).bind(gate_oid).bind(&binding.case_version)
        .execute(self.pool()).await?;
        let exact: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM organization_service.midpoint_native_case_bindings
             WHERE operation_id=$1 AND instance_id=$2 AND case_oid=$3 AND work_item_id=$4
               AND requester_oid=$5 AND gate_oid=$6 AND case_version=$7)",
        )
        .bind(operation).bind(client.instance_id()).bind(case_oid).bind(binding.work_item_id)
        .bind(requester).bind(gate_oid).bind(&binding.case_version)
        .fetch_one(self.pool()).await?;
        if !exact { return Err(MidpointReconciliationError::CaseConflict); }
        Ok(binding)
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
    fn native_case_correlation_fails_closed_on_scope_and_delta_changes() {
        let [case_oid, person, org, requester, gate, other] =
            [1, 2, 3, 4, 5, 6].map(Uuid::from_u128);
        let valid = json!({"case": {
            "oid":case_oid,"version":"7","state":"open",
            "objectRef":{"oid":person},"targetRef":{"oid":org},"requestorRef":{"oid":requester},
            "approvalContext":{"deltasToApprove":{"focusPrimaryDelta":{
                "oid":person,"changeType":"modify","objectType":"c:UserType",
                "itemDelta":{"modificationType":"delete","path":"assignment",
                    "value":{"@id":8,"targetRef":{"oid":org,"type":"c:OrgType"}}}
            }}},
            "workItem":{"@id":9,"assigneeRef":{"oid":gate}}
        }});
        let check = |v: &Value| correlate_case(v, case_oid, person, org, requester, gate, 8);
        assert_eq!(check(&valid).unwrap().work_item_id, 9);
        for (path, changed) in [
            ("/case/state", json!("closed")),
            ("/case/requestorRef/oid", json!(other)),
            ("/case/targetRef/oid", json!(other)),
            ("/case/workItem/assigneeRef/oid", json!(other)),
            ("/case/approvalContext/deltasToApprove/focusPrimaryDelta/itemDelta/value/@id", json!(10)),
            ("/case/approvalContext/deltasToApprove/focusPrimaryDelta/itemDelta/path", json!("fullName")),
            ("/case/approvalContext/deltasToApprove/focusPrimaryDelta/itemDelta/value/targetRef/oid", json!(other)),
        ] {
            let mut candidate = valid.clone();
            *candidate.pointer_mut(path).unwrap() = changed;
            assert!(check(&candidate).is_err(), "{path}");
        }
        let mut candidate = valid.clone();
        candidate["case"]["workItem"] = json!([valid["case"]["workItem"], valid["case"]["workItem"]]);
        assert!(check(&candidate).is_err());
        let mut candidate = valid.clone();
        candidate["case"]["approvalContext"]["deltasToApprove"]["projectionPrimaryDelta"] = json!({});
        assert!(check(&candidate).is_err());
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
