//! One durable human decision for one immutable authentication composition.
//! Lock order is the composition's definitions/binding/parent, then this row.
use marty_verification::flow::FlowInstanceStatus;
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::{Duration, OffsetDateTime};

use crate::authentication_approval::{
    AuthenticationApprovalDecision, AuthenticationApprovalEvidence, AuthenticationApprovalOutcome,
    AuthenticationApprovalPolicy, AuthenticationApprovalStatus, AuthenticationApprovalTerminal,
    AuthenticationApprovalView, DecideAuthenticationApproval, AUTHENTICATION_APPROVAL_PERMISSION,
    AUTHENTICATION_APPROVAL_STEP,
};
use crate::authentication_composition::{
    approval_scope_digest, AuthenticationCompositionAdmission, COMPOSITION_ACTOR,
};
use crate::{
    ApplicationFlowBindingError, FlowInstanceRecord, FlowProviderError, FlowProviderRegistry,
};

use super::{instance_from_row, storage, PostgresFlowRepository, INSTANCE_SELECT};

struct ApprovalRecord {
    parent_instance_id: String,
    organization_id: String,
    application_id: String,
    subject_principal_id: String,
    parent_scope_digest: String,
    policy_digest: String,
    policy: AuthenticationApprovalPolicy,
    status: AuthenticationApprovalStatus,
    revision: u64,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    decided_by: Option<String>,
    decided_at: Option<OffsetDateTime>,
    reason: Option<String>,
    consumed_at: Option<OffsetDateTime>,
    terminal_reason: Option<String>,
}

impl ApprovalRecord {
    fn from_row(row: PgRow) -> Result<Self, ApplicationFlowBindingError> {
        let policy: Value = row.try_get("policy").map_err(storage)?;
        let policy: AuthenticationApprovalPolicy =
            serde_json::from_value(policy).map_err(|_| ApplicationFlowBindingError::Invalid)?;
        policy.validate()?;
        let revision: i64 = row.try_get("revision").map_err(storage)?;
        let record = Self {
            parent_instance_id: row.try_get("parent_instance_id").map_err(storage)?,
            organization_id: row.try_get("organization_id").map_err(storage)?,
            application_id: row.try_get("application_id").map_err(storage)?,
            subject_principal_id: row.try_get("subject_principal_id").map_err(storage)?,
            parent_scope_digest: row.try_get("parent_scope_digest").map_err(storage)?,
            policy_digest: row.try_get("policy_digest").map_err(storage)?,
            policy,
            status: AuthenticationApprovalStatus::parse(row.try_get("status").map_err(storage)?)?,
            revision: u64::try_from(revision).map_err(|_| ApplicationFlowBindingError::Invalid)?,
            created_at: row.try_get("created_at").map_err(storage)?,
            expires_at: row.try_get("expires_at").map_err(storage)?,
            decided_by: row.try_get("decided_by").map_err(storage)?,
            decided_at: row.try_get("decided_at").map_err(storage)?,
            reason: row.try_get("reason").map_err(storage)?,
            consumed_at: row.try_get("consumed_at").map_err(storage)?,
            terminal_reason: row.try_get("terminal_reason").map_err(storage)?,
        };
        if record.revision == 0
            || record.policy_digest != record.policy.digest()?
            || record.expires_at <= record.created_at
            || record
                .created_at
                .checked_add(Duration::seconds(i64::from(
                    record.policy.expires_after_seconds,
                )))
                .is_none_or(|maximum| record.expires_at > maximum)
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Ok(record)
    }

    fn validate_scope(
        &self,
        parent: &FlowInstanceRecord,
        policy: &AuthenticationApprovalPolicy,
        scope_digest: &str,
    ) -> Result<(), ApplicationFlowBindingError> {
        let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
        if self.parent_instance_id != parent.id
            || self.organization_id != parent.organization_id
            || self.application_id != admission.application_id
            || parent.subject_id.as_deref() != Some(self.subject_principal_id.as_str())
            || self.parent_scope_digest != scope_digest
            || scope_digest != approval_scope_digest(parent)?
            || &self.policy != policy
            || self.policy_digest != policy.digest()?
            || self.created_at < parent.created_at
            || parent
                .expires_at
                .is_none_or(|expiry| self.expires_at > expiry)
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        Ok(())
    }

    fn view(&self) -> AuthenticationApprovalView {
        AuthenticationApprovalView {
            schema_version: 1,
            instance_id: self.parent_instance_id.clone(),
            organization_id: self.organization_id.clone(),
            application_id: self.application_id.clone(),
            subject_principal_id: self.subject_principal_id.clone(),
            status: self.status,
            revision: self.revision,
            approver_principal_ids: self.policy.approver_principal_ids.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            decided_at: self.decided_at,
            decided_by: self.decided_by.clone(),
            reason: self.reason.clone(),
            consumed_at: self.consumed_at,
        }
    }

    fn evidence(&self) -> Result<AuthenticationApprovalEvidence, ApplicationFlowBindingError> {
        if self.status != AuthenticationApprovalStatus::Consumed {
            return Err(ApplicationFlowBindingError::Changed);
        }
        Ok(AuthenticationApprovalEvidence {
            schema_version: 1,
            parent_instance_id: self.parent_instance_id.clone(),
            parent_scope_digest: self.parent_scope_digest.clone(),
            policy_digest: self.policy_digest.clone(),
            reviewer_principal_id: self
                .decided_by
                .clone()
                .ok_or(ApplicationFlowBindingError::Invalid)?,
            consumed_revision: self.revision,
            approved_at: self
                .decided_at
                .ok_or(ApplicationFlowBindingError::Invalid)?,
            consumed_at: self
                .consumed_at
                .ok_or(ApplicationFlowBindingError::Invalid)?,
            expires_at: self.expires_at,
        })
    }
}

async fn database_time(
    connection: &mut PgConnection,
) -> Result<OffsetDateTime, ApplicationFlowBindingError> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(storage)
        .map_err(Into::into)
}

async fn locked_record(
    connection: &mut PgConnection,
    instance_id: &str,
) -> Result<Option<ApprovalRecord>, ApplicationFlowBindingError> {
    sqlx::query("SELECT * FROM flow_service.authentication_approvals WHERE parent_instance_id=$1 FOR UPDATE")
        .bind(instance_id).fetch_optional(&mut *connection).await.map_err(storage)?
        .map(ApprovalRecord::from_row).transpose()
}

async fn reviewer_eligible(
    providers: &FlowProviderRegistry,
    policy: &AuthenticationApprovalPolicy,
    organization_id: &str,
    subject_id: &str,
    reviewer: &str,
) -> Result<bool, ApplicationFlowBindingError> {
    if providers.gateway_api_key_actor.is_some() || !policy.allows_principal(reviewer, subject_id) {
        return Ok(false);
    }
    let provider = providers
        .tenant_membership
        .as_ref()
        .ok_or(FlowProviderError::Unavailable {
            provider: "tenant_membership",
        })?;
    let membership = provider
        .membership(reviewer, organization_id)
        .await
        .map_err(|_| FlowProviderError::Unavailable {
            provider: "tenant_membership",
        })?;
    let Some(membership) = membership.filter(|membership| {
        membership.principal_id == reviewer
            && membership.tenant_id == organization_id
            && membership.status == "active"
    }) else {
        return Ok(false);
    };
    Ok(mmf_security::authorize_tenant_membership(
        AUTHENTICATION_APPROVAL_PERMISSION,
        reviewer,
        organization_id,
        Some(&membership),
        false,
    )
    .is_ok())
}

// Keep the kernel's final step entry last: advance_instance_record completes
// that entry. Audit events belong inside it and never manufacture a next step.
fn audit(
    parent: &mut FlowInstanceRecord,
    record: &ApprovalRecord,
    event: &str,
    actor: &str,
    now: OffsetDateTime,
) -> Result<(), ApplicationFlowBindingError> {
    let step_id = parent
        .current_step_id
        .as_deref()
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    let step = parent
        .step_history
        .iter_mut()
        .rev()
        .find(|entry| entry["step_id"] == step_id)
        .and_then(Value::as_object_mut)
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    let events = step
        .entry("authentication_approval_audit")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    events.push(json!({"event":event,"actor":actor,
        "timestamp":marty_service_contracts::utc_timestamp::format_with_offset(now),
        "revision":record.revision,"status":record.status,
        "parent_scope_digest":record.parent_scope_digest,"policy_digest":record.policy_digest,
        "reason":record.reason,"terminal_reason":record.terminal_reason}));
    parent.updated_at = now;
    Ok(())
}

async fn persist_transition(
    connection: &mut PgConnection,
    record: &mut ApprovalRecord,
    previous_status: AuthenticationApprovalStatus,
    previous_revision: u64,
) -> Result<(), ApplicationFlowBindingError> {
    record.revision = previous_revision
        .checked_add(1)
        .filter(|revision| *revision <= i64::MAX as u64)
        .ok_or(ApplicationFlowBindingError::Changed)?;
    let changed = sqlx::query(
        "UPDATE flow_service.authentication_approvals SET status=$1,revision=$2,decided_by=$3,
         decided_at=$4,reason=$5,consumed_at=$6,terminal_reason=$7
         WHERE parent_instance_id=$8 AND status=$9 AND revision=$10",
    )
    .bind(record.status.as_str())
    .bind(record.revision as i64)
    .bind(&record.decided_by)
    .bind(record.decided_at)
    .bind(&record.reason)
    .bind(record.consumed_at)
    .bind(&record.terminal_reason)
    .bind(&record.parent_instance_id)
    .bind(previous_status.as_str())
    .bind(previous_revision as i64)
    .execute(&mut *connection)
    .await
    .map_err(storage)?;
    if changed.rows_affected() != 1 {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

fn terminal_reason(record: &ApprovalRecord) -> Option<AuthenticationApprovalTerminal> {
    match record.status {
        AuthenticationApprovalStatus::Rejected => Some(AuthenticationApprovalTerminal::Rejected),
        AuthenticationApprovalStatus::Expired => Some(AuthenticationApprovalTerminal::Expired),
        AuthenticationApprovalStatus::Cancelled
            if record.terminal_reason.as_deref() == Some("reviewer_authority_changed") =>
        {
            Some(AuthenticationApprovalTerminal::AuthorityChanged)
        }
        AuthenticationApprovalStatus::Cancelled => Some(AuthenticationApprovalTerminal::Cancelled),
        AuthenticationApprovalStatus::Consumed => {
            Some(AuthenticationApprovalTerminal::AlreadyConsumed)
        }
        AuthenticationApprovalStatus::Pending | AuthenticationApprovalStatus::Approved => None,
    }
}

async fn terminate(
    connection: &mut PgConnection,
    parent: &mut FlowInstanceRecord,
    record: &mut ApprovalRecord,
    status: AuthenticationApprovalStatus,
    reason: &str,
    now: OffsetDateTime,
) -> Result<(), ApplicationFlowBindingError> {
    let previous_status = record.status;
    let previous_revision = record.revision;
    record.status = status;
    record.terminal_reason = Some(reason.into());
    persist_transition(connection, record, previous_status, previous_revision).await?;
    audit(parent, record, reason, COMPOSITION_ACTOR, now)
}

fn unfinished_terminal(
    parent: &FlowInstanceRecord,
    record: &ApprovalRecord,
    now: OffsetDateTime,
) -> Option<(AuthenticationApprovalStatus, &'static str)> {
    if now >= record.expires_at
        || parent.expires_at.is_none_or(|expiry| expiry <= now)
        || parent.status == FlowInstanceStatus::Expired
    {
        Some((
            AuthenticationApprovalStatus::Expired,
            "authentication_approval_expired",
        ))
    } else if parent.status != FlowInstanceStatus::InProgress {
        Some((
            AuthenticationApprovalStatus::Cancelled,
            "authentication_parent_unavailable",
        ))
    } else {
        None
    }
}

/// The caller has locked the exact composition definition/binding/parent and
/// persists the mutated parent in this same transaction for every outcome.
pub(crate) async fn gate_authentication_approval(
    connection: &mut PgConnection,
    parent: &mut FlowInstanceRecord,
    policy: &AuthenticationApprovalPolicy,
    scope_digest: &str,
    providers: &FlowProviderRegistry,
    now: OffsetDateTime,
) -> Result<AuthenticationApprovalOutcome, ApplicationFlowBindingError> {
    policy.validate()?;
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    if scope_digest != approval_scope_digest(parent)?
        || admission.consumed_at.is_some()
        || parent.context["current_step_name"].as_str() != Some(AUTHENTICATION_APPROVAL_STEP)
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    let mut record = match locked_record(connection, &parent.id).await? {
        Some(record) => record,
        None => {
            if parent.expires_at.is_none_or(|expiry| expiry <= now) {
                return Ok(AuthenticationApprovalOutcome::Terminal(
                    AuthenticationApprovalTerminal::Expired,
                ));
            }
            if parent.status != FlowInstanceStatus::InProgress {
                return Ok(AuthenticationApprovalOutcome::Terminal(
                    AuthenticationApprovalTerminal::Cancelled,
                ));
            }
            let expires_at = now
                .checked_add(Duration::seconds(i64::from(policy.expires_after_seconds)))
                .ok_or(ApplicationFlowBindingError::Invalid)?
                .min(
                    parent
                        .expires_at
                        .ok_or(ApplicationFlowBindingError::Invalid)?,
                );
            let row = sqlx::query(
                "INSERT INTO flow_service.authentication_approvals
                 (parent_instance_id,organization_id,application_id,subject_principal_id,parent_scope_digest,
                  policy_digest,policy,status,revision,created_at,expires_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',1,$8,$9) RETURNING *",
            ).bind(&parent.id).bind(&parent.organization_id).bind(&admission.application_id)
                .bind(&admission.principal_id).bind(scope_digest).bind(policy.digest()?).bind(json!(policy))
                .bind(now).bind(expires_at).fetch_one(&mut *connection).await.map_err(storage)?;
            let record = ApprovalRecord::from_row(row)?;
            audit(
                parent,
                &record,
                "authentication_approval_requested",
                COMPOSITION_ACTOR,
                now,
            )?;
            record
        }
    };
    record.validate_scope(parent, policy, scope_digest)?;
    if let Some(terminal) = terminal_reason(&record) {
        return Ok(AuthenticationApprovalOutcome::Terminal(terminal));
    }
    if let Some((status, reason)) = unfinished_terminal(parent, &record, now) {
        terminate(connection, parent, &mut record, status, reason, now).await?;
        return Ok(AuthenticationApprovalOutcome::Terminal(
            terminal_reason(&record).ok_or(ApplicationFlowBindingError::Invalid)?,
        ));
    }
    if record.status == AuthenticationApprovalStatus::Pending {
        return Ok(AuthenticationApprovalOutcome::Waiting);
    }
    let reviewer = record
        .decided_by
        .clone()
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    let eligible = reviewer_eligible(
        providers,
        policy,
        &parent.organization_id,
        &record.subject_principal_id,
        &reviewer,
    )
    .await?;
    let now = database_time(connection).await?;
    if let Some((status, reason)) = unfinished_terminal(parent, &record, now) {
        terminate(connection, parent, &mut record, status, reason, now).await?;
        return Ok(AuthenticationApprovalOutcome::Terminal(
            terminal_reason(&record).ok_or(ApplicationFlowBindingError::Invalid)?,
        ));
    }
    if !eligible {
        terminate(
            connection,
            parent,
            &mut record,
            AuthenticationApprovalStatus::Cancelled,
            "reviewer_authority_changed",
            now,
        )
        .await?;
        return Ok(AuthenticationApprovalOutcome::Terminal(
            AuthenticationApprovalTerminal::AuthorityChanged,
        ));
    }
    let previous_status = record.status;
    let previous_revision = record.revision;
    record.status = AuthenticationApprovalStatus::Consumed;
    record.consumed_at = Some(now);
    persist_transition(connection, &mut record, previous_status, previous_revision).await?;
    audit(
        parent,
        &record,
        "authentication_approval_consumed",
        COMPOSITION_ACTOR,
        now,
    )?;
    Ok(AuthenticationApprovalOutcome::Granted(record.evidence()?))
}

/// A previously granted gate is not a reusable bearer credential. The final
/// parent consumption checks its exact immutable receipt and current reviewer.
pub(crate) async fn validate_consumed_authentication_approval(
    connection: &mut PgConnection,
    parent: &FlowInstanceRecord,
    policy: &AuthenticationApprovalPolicy,
    scope_digest: &str,
    providers: &FlowProviderRegistry,
    now: OffsetDateTime,
) -> Result<bool, ApplicationFlowBindingError> {
    let Some(record) = locked_record(connection, &parent.id).await? else {
        return Ok(false);
    };
    record.validate_scope(parent, policy, scope_digest)?;
    if record.status != AuthenticationApprovalStatus::Consumed
        || now >= record.expires_at
        || parent.expires_at.is_none_or(|expiry| expiry <= now)
        || parent.status != FlowInstanceStatus::Completed
    {
        return Ok(false);
    }
    let evidence = record.evidence()?;
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    if admission.consumed_at.is_some()
        || admission.approval_receipt_digest.as_deref() != Some(evidence.digest()?.as_str())
    {
        return Ok(false);
    }
    let eligible = reviewer_eligible(
        providers,
        policy,
        &parent.organization_id,
        &record.subject_principal_id,
        &evidence.reviewer_principal_id,
    )
    .await?;
    let now = database_time(connection).await?;
    Ok(eligible && now < record.expires_at && parent.expires_at.is_some_and(|expiry| now < expiry))
}

/// Established sessions retain their original consumed proof. A transaction's
/// later challenge expiry does not revoke a session or create a second grant.
pub(crate) async fn consumed_authentication_approval_matches(
    connection: &mut PgConnection,
    parent: &FlowInstanceRecord,
    policy: &AuthenticationApprovalPolicy,
    scope_digest: &str,
) -> Result<bool, ApplicationFlowBindingError> {
    // Consumed rows are immutable. This read also works in a read-only session
    // validation transaction and does not take a new exclusive approval lock.
    let row = sqlx::query(
        "SELECT * FROM flow_service.authentication_approvals WHERE parent_instance_id=$1",
    )
    .bind(&parent.id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(storage)?;
    let Some(row) = row else {
        return Ok(false);
    };
    let record = ApprovalRecord::from_row(row)?;
    record.validate_scope(parent, policy, scope_digest)?;
    if record.status != AuthenticationApprovalStatus::Consumed
        || parent.status != FlowInstanceStatus::Completed
    {
        return Ok(false);
    }
    let evidence = record.evidence()?;
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    Ok(
        admission.approval_receipt_digest.as_deref() == Some(evidence.digest()?.as_str())
            && admission.consumed_at.is_some_and(|consumed_at| {
                consumed_at >= evidence.consumed_at
                    && consumed_at < evidence.expires_at
                    && parent.expires_at.is_some_and(|expiry| consumed_at < expiry)
            }),
    )
}

impl PostgresFlowRepository {
    /// Pure read projection. Expiry/cancellation may be shown before the owner
    /// persists the terminal state; reading cannot create or consume approval.
    pub(crate) async fn authentication_approval_view(
        &self,
        found: &FlowInstanceRecord,
    ) -> Result<AuthenticationApprovalView, ApplicationFlowBindingError> {
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *transaction)
            .await
            .map_err(storage)?;
        let row = sqlx::query(INSTANCE_SELECT)
            .bind(&found.id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(storage)?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let parent = instance_from_row(&row)?;
        if parent.organization_id != found.organization_id {
            return Err(ApplicationFlowBindingError::Changed);
        }
        let row = sqlx::query(
            "SELECT * FROM flow_service.authentication_approvals WHERE parent_instance_id=$1",
        )
        .bind(&parent.id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(storage)?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let record = ApprovalRecord::from_row(row)?;
        record.validate_scope(&parent, &record.policy, &approval_scope_digest(&parent)?)?;
        let now = database_time(&mut transaction).await?;
        let mut view = record.view();
        if terminal_reason(&record).is_none() {
            if let Some((status, _)) = unfinished_terminal(&parent, &record, now) {
                view.status = status;
            }
        }
        transaction.commit().await.map_err(storage)?;
        Ok(view)
    }

    pub(crate) async fn decide_authentication_approval(
        &self,
        found: &FlowInstanceRecord,
        actor: &str,
        input: &DecideAuthenticationApproval,
        providers: &FlowProviderRegistry,
    ) -> Result<AuthenticationApprovalView, ApplicationFlowBindingError> {
        input.validate()?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (mut parent, _, definition, _, now) =
            super::authentication_composition::locked_authentication_composition(
                &mut transaction,
                found,
            )
            .await?;
        let policy = AuthenticationApprovalPolicy::from_definition(&definition)?;
        let scope_digest = approval_scope_digest(&parent)?;
        let mut record = locked_record(&mut transaction, &parent.id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        record.validate_scope(&parent, &policy, &scope_digest)?;
        if terminal_reason(&record).is_some()
            || record.status != AuthenticationApprovalStatus::Pending
            || record.revision != input.expected_revision
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        if let Some((status, reason)) = unfinished_terminal(&parent, &record, now) {
            terminate(
                &mut transaction,
                &mut parent,
                &mut record,
                status,
                reason,
                now,
            )
            .await?;
            write_parent_audit(&mut transaction, &parent).await?;
            transaction.commit().await.map_err(storage)?;
            return Err(ApplicationFlowBindingError::Changed);
        }
        if parent
            .current_step_id
            .as_deref()
            .and_then(|step| crate::definition_protocol_step(&definition, step))
            != Some(AUTHENTICATION_APPROVAL_STEP)
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        if !reviewer_eligible(
            providers,
            &policy,
            &parent.organization_id,
            &record.subject_principal_id,
            actor,
        )
        .await?
        {
            return Err(FlowProviderError::Rejected { provider:"tenant_membership",
                message:"Authentication review requires an eligible active reviewer other than the subject".into() }.into());
        }
        let now = database_time(&mut transaction).await?;
        if let Some((status, reason)) = unfinished_terminal(&parent, &record, now) {
            terminate(
                &mut transaction,
                &mut parent,
                &mut record,
                status,
                reason,
                now,
            )
            .await?;
            write_parent_audit(&mut transaction, &parent).await?;
            transaction.commit().await.map_err(storage)?;
            return Err(ApplicationFlowBindingError::Changed);
        }
        let previous_revision = record.revision;
        record.status = match input.decision {
            AuthenticationApprovalDecision::Approve => AuthenticationApprovalStatus::Approved,
            AuthenticationApprovalDecision::Reject => AuthenticationApprovalStatus::Rejected,
        };
        record.decided_by = Some(actor.into());
        record.decided_at = Some(now);
        record.reason = Some(input.reason.trim().into());
        persist_transition(
            &mut transaction,
            &mut record,
            AuthenticationApprovalStatus::Pending,
            previous_revision,
        )
        .await?;
        audit(
            &mut parent,
            &record,
            "authentication_approval_decided",
            actor,
            now,
        )?;
        write_parent_audit(&mut transaction, &parent).await?;
        let view = record.view();
        transaction.commit().await.map_err(storage)?;
        Ok(view)
    }
}

async fn write_parent_audit(
    connection: &mut PgConnection,
    parent: &FlowInstanceRecord,
) -> Result<(), ApplicationFlowBindingError> {
    let changed = sqlx::query("UPDATE flow_service.flow_instances SET step_history=$1,updated_at=$2 WHERE id=$3 AND organization_id=$4")
        .bind(json!(parent.step_history)).bind(parent.updated_at).bind(&parent.id).bind(&parent.organization_id)
        .execute(&mut *connection).await.map_err(storage)?;
    if changed.rows_affected() != 1 {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}
