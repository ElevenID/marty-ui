use super::*;
use crate::authentication_composition::{
    AuthenticationCompositionAdmission, AuthenticationCredentialRequirement,
};
use crate::authentication_credential::{
    binding_digest, parent_scope_digest, require_child_principal,
};
use crate::{ApplicationFlowBinding, ApplicationFlowBindingError, FlowProviderRegistry};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChildRequestProjection {
    instance_id: String,
    flow_definition_id: String,
    request_uri: String,
    qr_code_data: String,
    presentation_policy_id: String,
    nonce: String,
    expires_at: String,
    status: String,
}

impl From<&crate::VerificationRequestResponse> for ChildRequestProjection {
    fn from(value: &crate::VerificationRequestResponse) -> Self {
        Self {
            instance_id: value.instance_id.clone(),
            flow_definition_id: value.flow_definition_id.clone(),
            request_uri: value.request_uri.clone(),
            qr_code_data: value.qr_code_data.clone(),
            presentation_policy_id: value.presentation_policy_id.clone(),
            nonce: value.nonce.clone(),
            expires_at: value.expires_at.clone(),
            status: value.status.clone(),
        }
    }
}

impl From<ChildRequestProjection> for crate::flow_proto::VerificationRequestResponse {
    fn from(value: ChildRequestProjection) -> Self {
        Self {
            instance_id: value.instance_id,
            flow_definition_id: value.flow_definition_id,
            request_uri: value.request_uri,
            qr_code_data: value.qr_code_data,
            presentation_policy_id: value.presentation_policy_id,
            nonce: value.nonce,
            expires_at: value.expires_at,
            status: value.status,
        }
    }
}

pub(super) enum CredentialOutcome {
    Waiting,
    Granted(String, OffsetDateTime),
    Rejected,
    Cancelled,
    Expired,
}

pub(super) struct RecoveredCredential {
    pub committed: crate::CommittedVerificationFinalization,
    pub valid_until: OffsetDateTime,
    pub nonce_consumed_at: OffsetDateTime,
    pub nonce_retained_until: OffsetDateTime,
}

/// Both credential owners use the same sealed canonical finalization and
/// durable nonce row. Callers must already hold the child instance row lock.
pub(super) async fn recover_current_credential(
    connection: &mut sqlx::PgConnection,
    child: FlowInstanceRecord,
    providers: &FlowProviderRegistry,
) -> Result<RecoveredCredential, ApplicationFlowBindingError> {
    crate::defined_verification::validate_defined_submission(providers, &child).await?;
    let frozen = crate::presentation_request::load_frozen_flow_presentation_request(&child)
        .map_err(|_| ApplicationFlowBindingError::Unavailable)?;
    let nonce = crate::verification_submission::sha256_hex(frozen.nonce.as_bytes());
    let consumed = sqlx::query("SELECT consumed_at,expires_at FROM flow_service.flow_nonce_consumptions WHERE nonce_digest=$1 AND flow_instance_id=$2 FOR SHARE")
        .bind(&nonce).bind(&child.id).fetch_optional(&mut *connection).await.map_err(storage)?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(storage)?;
    recover_checkpoint_credential(
        child,
        consumed.try_get("consumed_at").map_err(storage)?,
        consumed.try_get("expires_at").map_err(storage)?,
        now,
    )
}

/// A historical checkpoint is accepted only from an immutable owner-consumed
/// link, never from a caller or a wallet payload. It cannot revive a challenge.
pub(super) fn recover_checkpoint_credential(
    child: FlowInstanceRecord,
    nonce_consumed_at: OffsetDateTime,
    nonce_retained_until: OffsetDateTime,
    checkpoint: OffsetDateTime,
) -> Result<RecoveredCredential, ApplicationFlowBindingError> {
    if nonce_consumed_at > checkpoint {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    let committed = crate::verification_receipt::recover_owner_finalization(
        child,
        nonce_consumed_at,
        nonce_retained_until,
        checkpoint,
    )?;
    let receipt = committed.receipt();
    let mut valid_until = committed
        .instance()
        .expires_at
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    for deadline in [
        Some(receipt.nonce_retention_expires_at_epoch_micros),
        receipt.policy_valid_until_epoch_micros,
    ]
    .into_iter()
    .flatten()
    {
        let deadline = OffsetDateTime::from_unix_timestamp_nanos(i128::from(deadline) * 1_000)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        valid_until = valid_until.min(deadline);
    }
    Ok(RecoveredCredential {
        committed,
        valid_until,
        nonce_consumed_at,
        nonce_retained_until,
    })
}

pub(super) async fn credential_outcome(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
    providers: &FlowProviderRegistry,
    now: OffsetDateTime,
    consume: bool,
) -> Result<CredentialOutcome, ApplicationFlowBindingError> {
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    let requirement = admission
        .credential
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    let link = sqlx::query("SELECT * FROM flow_service.authentication_credential_children WHERE parent_instance_id=$1 AND organization_id=$2 FOR UPDATE")
        .bind(&parent.id).bind(&parent.organization_id).fetch_optional(&mut *connection).await.map_err(storage)?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let child_id: String = link.try_get("child_instance_id").map_err(storage)?;
    let expected_scope = parent_scope_digest(parent)?;
    let actual_binding = binding_digest(binding)?;
    if link
        .try_get::<String, _>("application_id")
        .map_err(storage)?
        != requirement.application_id
        || link
            .try_get::<i64, _>("binding_revision")
            .map_err(storage)?
            != i64::try_from(requirement.binding_revision).map_err(number_storage)?
        || link
            .try_get::<String, _>("binding_digest")
            .map_err(storage)?
            != actual_binding
        || link
            .try_get::<String, _>("parent_scope_digest")
            .map_err(storage)?
            != expected_scope
        || admission.credential_instance_id.as_deref() != Some(child_id.as_str())
    {
        return Ok(CredentialOutcome::Rejected);
    }
    let child = sqlx::query(
        "SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2 FOR UPDATE",
    )
    .bind(&child_id)
    .bind(&parent.organization_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(storage)?
    .map(|row| instance_from_row(&row))
    .transpose()?
    .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if child.expires_at.is_none_or(|expiry| expiry <= now) {
        return Ok(CredentialOutcome::Expired);
    }
    match child.status {
        FlowInstanceStatus::Failed => return Ok(CredentialOutcome::Rejected),
        FlowInstanceStatus::Cancelled => return Ok(CredentialOutcome::Cancelled),
        FlowInstanceStatus::Expired => return Ok(CredentialOutcome::Expired),
        FlowInstanceStatus::Completed => {}
        _ => return Ok(CredentialOutcome::Waiting),
    }
    let recovered = match recover_current_credential(connection, child, providers).await {
        Ok(recovered) => recovered,
        Err(ApplicationFlowBindingError::Repository(
            RepositoryError::InvalidVerificationReceipt,
        )) => return Ok(CredentialOutcome::Rejected),
        Err(error) => return Err(error),
    };
    let fresh: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(storage)?;
    if parent.expires_at.is_none_or(|expiry| expiry <= fresh) {
        return Ok(CredentialOutcome::Expired);
    }
    let committed = recovered.committed;
    if require_child_principal(parent, &committed).is_err()
        || committed.instance().flow_definition_id != binding.definition.definition_id
        || committed.receipt().policy.content_digest != binding.policy_configuration_digest
        || committed.instance().context
            [crate::authentication_credential::AUTHENTICATION_CREDENTIAL_CONTEXT]["binding_digest"]
            .as_str()
            != Some(actual_binding.as_str())
    {
        return Ok(CredentialOutcome::Rejected);
    }
    let digest = committed.receipt().receipt_digest.clone();
    let valid_until = recovered.valid_until;
    let previous: Option<String> = link.try_get("receipt_digest").map_err(storage)?;
    if consume {
        if previous.is_some() {
            return Ok(CredentialOutcome::Rejected);
        }
        let changed = sqlx::query("UPDATE flow_service.authentication_credential_children SET receipt_digest=$2,consumed_at=clock_timestamp(),valid_until=$3 WHERE parent_instance_id=$1 AND consumed_at IS NULL AND clock_timestamp() < $3")
            .bind(&parent.id).bind(&digest).bind(valid_until).execute(&mut *connection).await.map_err(storage)?.rows_affected();
        if changed != 1 {
            return Err(ApplicationFlowBindingError::Changed);
        }
    } else if previous.as_deref() != Some(digest.as_str())
        || admission.credential_receipt_digest.as_deref() != Some(digest.as_str())
        || link
            .try_get::<Option<OffsetDateTime>, _>("valid_until")
            .map_err(storage)?
            != Some(valid_until)
    {
        return Ok(CredentialOutcome::Rejected);
    }
    Ok(CredentialOutcome::Granted(digest, valid_until))
}

pub(super) async fn insert_child(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
    prepared: &crate::application_binding::PreparedBoundVerification,
) -> Result<(), ApplicationFlowBindingError> {
    let child = &prepared.verification.instance;
    let response = &prepared.verification.response;
    if !insert_instance(connection, child).await? {
        return Err(ApplicationFlowBindingError::Changed);
    }
    let projection = ChildRequestProjection::from(response);
    sqlx::query("INSERT INTO flow_service.authentication_credential_children \
        (parent_instance_id,child_instance_id,organization_id,application_id,binding_revision,binding_digest,parent_scope_digest,request_projection) \
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(&parent.id).bind(&child.id).bind(&parent.organization_id).bind(&prepared.binding.application_id)
        .bind(i64::try_from(prepared.binding.revision).map_err(number_storage)?)
        .bind(binding_digest(&prepared.binding)?).bind(parent_scope_digest(parent)?)
        .bind(json(&projection)?).execute(connection).await.map_err(storage)?;
    Ok(())
}

pub(super) async fn cancel_child(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
    now: OffsetDateTime,
) -> Result<(), ApplicationFlowBindingError> {
    sqlx::query("UPDATE flow_service.flow_instances SET status='cancelled',completed_at=$2,updated_at=$2,error='authentication_parent_cancelled' \
        WHERE id=(SELECT child_instance_id FROM flow_service.authentication_credential_children WHERE parent_instance_id=$1) \
        AND status IN ('pending','in_progress','awaiting_wallet')")
        .bind(&parent.id).bind(now).execute(connection).await.map_err(storage)?;
    Ok(())
}

impl PostgresFlowRepository {
    pub(crate) async fn validate_authentication_credential_selection(
        &self,
        organization_id: &str,
        application_id: &str,
        requirement: Option<&AuthenticationCredentialRequirement>,
    ) -> Result<(), ApplicationFlowBindingError> {
        let Some(requirement) = requirement else {
            return Ok(());
        };
        let binding = self
            .application_flow_binding(organization_id, &requirement.application_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let definition = self
            .definition(&binding.definition.definition_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        crate::authentication_credential::validate_selection(
            organization_id,
            application_id,
            requirement,
            &binding,
            &definition,
        )
    }
}

pub(super) async fn projection(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
) -> Result<Option<crate::flow_proto::VerificationRequestResponse>, ApplicationFlowBindingError> {
    let value: Option<Value> = sqlx::query_scalar("SELECT request_projection FROM flow_service.authentication_credential_children WHERE parent_instance_id=$1 AND organization_id=$2")
        .bind(&parent.id).bind(&parent.organization_id).fetch_optional(connection).await.map_err(storage)?;
    value
        .map(|value| {
            serde_json::from_value::<ChildRequestProjection>(value)
                .map(Into::into)
                .map_err(|_| ApplicationFlowBindingError::Invalid)
        })
        .transpose()
}
