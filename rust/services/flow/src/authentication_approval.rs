//! Typed human approval for a managed authentication composition.
//! This adapter never creates applicant issuance artifacts or Marty sessions.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::{ApplicationFlowBindingError, FlowDefinitionRecord, FlowExtensionRequest};

pub const AUTHENTICATION_APPROVAL_STEP: &str = "approve_authentication";
pub const AUTHENTICATION_APPROVAL_PERMISSION: &str = "flow-instance:advance";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationApprovalPolicy {
    pub schema_version: u32,
    pub approver_principal_ids: Vec<String>,
    pub expires_after_seconds: u32,
}

impl AuthenticationApprovalPolicy {
    pub fn from_config(
        config: &BTreeMap<String, Value>,
    ) -> Result<Self, ApplicationFlowBindingError> {
        let policy: Self = serde_json::from_value(
            serde_json::to_value(config).map_err(|_| ApplicationFlowBindingError::Invalid)?,
        )
        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), ApplicationFlowBindingError> {
        if self.schema_version != 1
            || !(1..=32).contains(&self.approver_principal_ids.len())
            || !(30..=900).contains(&self.expires_after_seconds)
            || self
                .approver_principal_ids
                .iter()
                .any(|id| !human_principal(id))
            || self
                .approver_principal_ids
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn from_definition(
        definition: &FlowDefinitionRecord,
    ) -> Result<Self, ApplicationFlowBindingError> {
        let extension: FlowExtensionRequest = serde_json::from_value(
            definition
                .extension
                .clone()
                .ok_or(ApplicationFlowBindingError::Unavailable)?,
        )
        .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let mut steps = extension
            .steps
            .iter()
            .filter(|step| step.action == AUTHENTICATION_APPROVAL_STEP);
        let step = steps
            .next()
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        if step.step_id != AUTHENTICATION_APPROVAL_STEP || steps.next().is_some() {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Self::from_config(&step.config)
    }

    pub(crate) fn allows_principal(&self, principal_id: &str, subject_id: &str) -> bool {
        human_principal(principal_id)
            && principal_id != subject_id
            && self
                .approver_principal_ids
                .binary_search_by(|candidate| candidate.as_str().cmp(principal_id))
                .is_ok()
    }

    pub(crate) fn digest(&self) -> Result<String, ApplicationFlowBindingError> {
        self.validate()?;
        crate::oidc_authentication::digest(
            "marty.flow/authentication-approval-policy/v1",
            &serde_json::to_value(self).map_err(|_| ApplicationFlowBindingError::Invalid)?,
        )
    }
}

pub(crate) fn human_principal(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.starts_with("api_key:")
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Cancelled,
    Consumed,
}

impl AuthenticationApprovalStatus {
    pub(crate) fn parse(value: &str) -> Result<Self, ApplicationFlowBindingError> {
        match value {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "expired" => Ok(Self::Expired),
            "cancelled" => Ok(Self::Cancelled),
            "consumed" => Ok(Self::Consumed),
            _ => Err(ApplicationFlowBindingError::Invalid),
        }
    }
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Consumed => "consumed",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationApprovalDecision {
    Approve,
    Reject,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideAuthenticationApproval {
    pub decision: AuthenticationApprovalDecision,
    pub expected_revision: u64,
    pub reason: String,
}

impl DecideAuthenticationApproval {
    pub(crate) fn validate(&self) -> Result<(), ApplicationFlowBindingError> {
        if self.expected_revision == 0
            || self.expected_revision > i64::MAX as u64
            || self.reason.trim().is_empty()
            || self.reason.len() > 512
            || self.reason.chars().any(char::is_control)
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AuthenticationApprovalView {
    pub schema_version: u32,
    pub instance_id: String,
    pub organization_id: String,
    pub application_id: String,
    pub subject_principal_id: String,
    pub status: AuthenticationApprovalStatus,
    pub revision: u64,
    pub approver_principal_ids: Vec<String>,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp::option")]
    pub decided_at: Option<OffsetDateTime>,
    pub decided_by: Option<String>,
    pub reason: Option<String>,
    #[serde(with = "marty_service_contracts::utc_timestamp::option")]
    pub consumed_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthenticationApprovalEvidence {
    pub schema_version: u32,
    pub parent_instance_id: String,
    pub parent_scope_digest: String,
    pub policy_digest: String,
    pub reviewer_principal_id: String,
    pub consumed_revision: u64,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub approved_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub consumed_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub expires_at: OffsetDateTime,
}

impl AuthenticationApprovalEvidence {
    pub(crate) fn digest(&self) -> Result<String, ApplicationFlowBindingError> {
        crate::oidc_authentication::digest(
            "marty.flow/authentication-approval-receipt/v1",
            &serde_json::to_value(self).map_err(|_| ApplicationFlowBindingError::Invalid)?,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthenticationApprovalTerminal {
    Rejected,
    Expired,
    Cancelled,
    AlreadyConsumed,
    AuthorityChanged,
}

pub(crate) enum AuthenticationApprovalOutcome {
    Waiting,
    Granted(AuthenticationApprovalEvidence),
    Terminal(AuthenticationApprovalTerminal),
}

pub(crate) use crate::postgres::authentication_approval::{
    consumed_authentication_approval_matches, gate_authentication_approval,
    validate_consumed_authentication_approval,
};
