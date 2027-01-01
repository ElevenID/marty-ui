//! Read effective assignments from midPoint. Approval cases and their
//! decisions stay in the native work item service.

pub mod projection;
pub mod provisioning;

use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::midpoint_mapping::MidpointMappingError;

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Activation {
    effective_status: String,
}

#[derive(Deserialize)]
struct UserResponse {
    user: User,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct User {
    oid: Uuid,
    version: String,
    activation: Option<Activation>,
    #[serde(default, deserialize_with = "crate::midpoint::one_or_many")]
    role_membership_ref: Vec<Reference>,
    #[serde(deserialize_with = "crate::midpoint::one_or_many")]
    assignment: Vec<Assignment>,
    #[serde(deserialize_with = "crate::midpoint::one_or_many")]
    parent_org_ref: Vec<Reference>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Assignment {
    #[serde(rename = "@id")]
    id: i64,
    target_ref: Option<Reference>,
    #[serde(default)]
    activation: AssignmentActivation,
}

#[derive(Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct AssignmentActivation {
    administrative_status: Option<String>,
    effective_status: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    valid_from: Option<time::OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    valid_to: Option<time::OffsetDateTime>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct Reference {
    oid: Uuid,
    #[serde(rename = "type")]
    object_type: Option<String>,
    relation: Option<String>,
}

impl Reference {
    fn ordinary(&self, kind: &str) -> bool {
        let Some(raw) = self.object_type.as_deref() else {
            return false;
        };
        raw.strip_prefix("c:").unwrap_or(raw) == kind
            && matches!(
                self.relation.as_deref(),
                None | Some("org:default" | "default")
            )
    }
}

fn valid_version(version: &str) -> bool {
    !version.is_empty() && version.len() <= 128 && version.bytes().all(|b| b.is_ascii_graphic())
}

impl User {
    fn validate(&self, person: Uuid) -> Result<(), MidpointMappingError> {
        let mut ids = std::collections::BTreeSet::new();
        if self.oid != person
            || !valid_version(&self.version)
            || self
                .assignment
                .iter()
                .any(|assignment| assignment.id <= 0 || !ids.insert(assignment.id))
        {
            return Err(MidpointMappingError::Unverified);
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
}

fn single(value: &Value) -> Option<&Value> {
    match value {
        Value::Array(items) if items.len() == 1 && items[0].is_object() => items.first(),
        Value::Object(_) => Some(value),
        _ => None,
    }
}
