//! Private Keycloak credential owner. Selection locks precede the original
//! OIDC instance, immutable child link, child instance and canonical nonce row.

use super::*;
use crate::authentication_credential::{binding_digest, validate_selection};
use crate::oidc_authentication::{require_active_member, OidcAdmission, OIDC_CONTEXT};
use crate::oidc_credential::{
    parent_scope_digest, require_child_scope, verified_subject, CredentialAction,
    OidcCredentialReceipt, OidcCredentialRequest, OidcCredentialResponse,
};
use crate::{ApplicationFlowBinding, ApplicationFlowBindingError, FlowProviderRegistry};
use mmf_push::WebhookDestinationRegistry;
use time::OffsetDateTime;

use super::authentication_credential::{
    recover_checkpoint_credential, recover_current_credential, ChildRequestProjection,
    RecoveredCredential,
};

impl PostgresFlowRepository {
    /// Only canonical wallet request/retry/decline/expiry handlers call this
    /// entry. Generic workflow advancement remains unable to mutate a child.
    pub(crate) async fn save_canonical_verification_snapshot(
        &self,
        instance: &FlowInstanceRecord,
        expected_status: FlowInstanceStatus,
        expected_updated_at: OffsetDateTime,
    ) -> Result<bool, RepositoryError> {
        if instance
            .context
            .get(crate::oidc_credential::OIDC_CREDENTIAL_CONTEXT)
            .is_none()
        {
            return self
                .compare_and_swap_instance(instance, expected_status, expected_updated_at)
                .await;
        }
        reject_oidc_context(instance)?;
        reject_delegation_context(instance)?;
        validate_instance_record(instance)?;
        if !matches!(
            expected_status,
            FlowInstanceStatus::InProgress | FlowInstanceStatus::AwaitingWallet
        ) || !matches!(
            instance.status,
            FlowInstanceStatus::InProgress
                | FlowInstanceStatus::AwaitingWallet
                | FlowInstanceStatus::Cancelled
                | FlowInstanceStatus::Expired
        ) || instance.updated_at <= expected_updated_at
            || instance.subject_id.is_some()
            || instance.result.as_ref().is_some_and(|result| {
                result.as_object().is_none_or(|object| {
                    object
                        .keys()
                        .any(|key| key != marty_oid4vp_contract::LAST_PRESENTATION_ATTEMPT)
                })
            })
        {
            return Err(record("OIDC credential canonical snapshot is invalid"));
        }
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let stored = sqlx::query("SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2 FOR UPDATE")
            .bind(&instance.id).bind(&instance.organization_id).fetch_optional(&mut *transaction).await.map_err(storage)?
            .map(|row| instance_from_row(&row)).transpose()?;
        let Some(stored) = stored else {
            return Ok(false);
        };
        reject_oidc_context(&stored)?;
        reject_delegation_context(&stored)?;
        if stored.status != expected_status || stored.updated_at != expected_updated_at {
            return Ok(false);
        }
        // The verifier may record its request message/cache and retry outcome.
        // Every original authority field, deadline, identity, callback and
        // parent/child scope stays byte-for-byte equal to the admitted record.
        let mut stored_context = stored.context.clone();
        let mut next_context = instance.context.clone();
        for context in [&mut stored_context, &mut next_context] {
            let object = context
                .as_object_mut()
                .ok_or_else(|| record("OIDC credential snapshot context"))?;
            object.remove("mip_messages");
            object.remove("paired_wallet_signed_request_v1");
        }
        if stored
            .context
            .get(crate::oidc_credential::OIDC_CREDENTIAL_CONTEXT)
            .is_none()
            || stored_context != next_context
            || stored
                .context
                .get("paired_wallet_signed_request_v1")
                .is_some_and(|request| {
                    instance.context.get("paired_wallet_signed_request_v1") != Some(request)
                })
        {
            return Err(record("OIDC credential snapshot changed authority"));
        }
        let mut permitted = stored.clone();
        permitted.status = instance.status;
        permitted
            .current_step_id
            .clone_from(&instance.current_step_id);
        permitted.context.clone_from(&instance.context);
        permitted.step_history.clone_from(&instance.step_history);
        permitted.state_history.clone_from(&instance.state_history);
        permitted.completed_at = instance.completed_at;
        permitted.result.clone_from(&instance.result);
        permitted.error.clone_from(&instance.error);
        permitted.updated_at = instance.updated_at;
        if permitted != *instance {
            return Err(record("OIDC credential snapshot changed scope"));
        }
        let changed = bind_instance_write(
            "UPDATE flow_service.flow_instances SET flow_definition_id=$2,organization_id=$3,status=$4,current_step_id=$5,
             context=$6,step_history=$7,state_history=$8,subject_id=$9,subject_type=$10,external_reference=$11,
             application_flow_key_hash=$12,started_at=$13,completed_at=$14,expires_at=$15,result=$16,error=$17,
             created_at=$18,updated_at=$19 WHERE id=$1 AND status IN ('in_progress','awaiting_wallet')",
            instance)?.execute(&mut *transaction).await.map_err(storage)?.rows_affected();
        transaction.commit().await.map_err(storage)?;
        Ok(changed == 1)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn oidc_credential_action(
        &self,
        providers: &FlowProviderRegistry,
        callbacks: &WebhookDestinationRegistry,
        options: &crate::VerificationStartOptions,
        public_base_url: &str,
        allow_http_loopback: bool,
        input: &OidcCredentialRequest,
        action: CredentialAction,
    ) -> Result<OidcCredentialResponse, ApplicationFlowBindingError> {
        if providers.gateway_api_key_actor.is_some() {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        let found = self
            .instance(&input.instance_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        input.validate(&found)?;
        let admitted = OidcAdmission::from_instance(&found)?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let selected = super::oidc_selection::locked_selection(
            &mut transaction,
            &found.organization_id,
            &admitted.application_id,
        )
        .await?;
        let child_binding = selected
            .credential_method
            .as_ref()
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let parent = locked_instance(&mut transaction, &found.organization_id, &found.id).await?;
        require_parent(&parent, &selected.binding)?;
        input.validate(&parent)?;
        let mut link = locked_link(&mut transaction, &parent).await?;
        let now = clock(&mut transaction).await?;
        if link.is_none() {
            let admission = OidcAdmission::from_instance(&parent)?;
            if action != CredentialAction::Start
                || parent.status != FlowInstanceStatus::InProgress
                || parent.subject_id.is_some()
                || admission.consumed_at.is_some()
                || admission.credential_receipt.is_some()
                || parent.expires_at.is_none_or(|expiry| expiry <= now)
            {
                return Err(ApplicationFlowBindingError::Unavailable);
            }
            let prepared = crate::oidc_credential::prepare_child(
                providers,
                callbacks,
                &parent,
                &selected.binding,
                child_binding.clone(),
                &child_binding.definition_snapshot,
                options,
                public_base_url,
                allow_http_loopback,
                now,
            )
            .await?;
            let child = &prepared.verification.instance;
            if !insert_instance(&mut transaction, child).await? {
                return Err(ApplicationFlowBindingError::Changed);
            }
            sqlx::query("INSERT INTO flow_service.oidc_credential_children
                (parent_instance_id,child_instance_id,organization_id,application_id,binding_revision,
                 binding_digest,parent_scope_digest,request_projection,created_at,expires_at)
                SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10 WHERE clock_timestamp() < $10")
                .bind(&parent.id).bind(&child.id).bind(&parent.organization_id).bind(&child_binding.application_id)
                .bind(i64::try_from(child_binding.revision).map_err(number_storage)?)
                .bind(binding_digest(child_binding)?).bind(parent_scope_digest(&parent)?)
                .bind(json(&ChildRequestProjection::from(&prepared.verification.response))?)
                .bind(child.created_at).bind(child.expires_at.ok_or(ApplicationFlowBindingError::Invalid)?)
                .execute(&mut *transaction).await.map_err(storage)?;
            link = locked_link(&mut transaction, &parent).await?;
        }
        let link = link.ok_or(ApplicationFlowBindingError::Unavailable)?;
        let child = locked_instance(
            &mut transaction,
            &parent.organization_id,
            &link
                .try_get::<String, _>("child_instance_id")
                .map_err(storage)?,
        )
        .await?;
        validate_link(&parent, child_binding, &child, &link)?;
        let proof = OidcAdmission::from_instance(&parent)?.credential_receipt;
        let mut deadline = link
            .try_get::<OffsetDateTime, _>("expires_at")
            .map_err(storage)?;
        if let Some(proof) = &proof {
            deadline = deadline.min(proof.valid_until);
        }
        let now = clock(&mut transaction).await?;
        let status = if link
            .try_get::<Option<OffsetDateTime>, _>("cancelled_at")
            .map_err(storage)?
            .is_some()
            || parent.status == FlowInstanceStatus::Cancelled
            || child.status == FlowInstanceStatus::Cancelled
        {
            Some("cancelled")
        } else if deadline <= now
            || parent.expires_at.is_none_or(|expiry| expiry <= now)
            || matches!(parent.status, FlowInstanceStatus::Expired)
            || child.status == FlowInstanceStatus::Expired
        {
            Some("expired")
        } else if parent.status == FlowInstanceStatus::Failed
            || child.status == FlowInstanceStatus::Failed
        {
            Some("rejected")
        } else {
            None
        };
        if let Some(status) = status {
            let response = response(&parent, &child, &link, status, deadline, None)?;
            transaction.commit().await.map_err(storage)?;
            return Ok(response);
        }
        if action == CredentialAction::Cancel && proof.is_none() {
            let changed = sqlx::query(
                "UPDATE flow_service.oidc_credential_children SET cancelled_at=$2
                WHERE parent_instance_id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL",
            )
            .bind(&parent.id)
            .bind(now)
            .execute(&mut *transaction)
            .await
            .map_err(storage)?
            .rows_affected();
            if changed != 1 {
                return Err(ApplicationFlowBindingError::Changed);
            }
            sqlx::query("UPDATE flow_service.flow_instances SET status='cancelled',completed_at=$2,updated_at=$2,error='oidc_credential_cancelled'
                WHERE id IN ($1,$3) AND status IN ('pending','in_progress','awaiting_wallet')")
                .bind(&parent.id).bind(now).bind(&child.id).execute(&mut *transaction).await.map_err(storage)?;
            let response = response(&parent, &child, &link, "cancelled", deadline, None)?;
            transaction.commit().await.map_err(storage)?;
            return Ok(response);
        }
        if !matches!(
            parent.status,
            FlowInstanceStatus::InProgress | FlowInstanceStatus::Completed
        ) {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        if child.status != FlowInstanceStatus::Completed {
            if proof.is_some()
                || link
                    .try_get::<Option<OffsetDateTime>, _>("consumed_at")
                    .map_err(storage)?
                    .is_some()
            {
                return Err(ApplicationFlowBindingError::Changed);
            }
            let response = response(&parent, &child, &link, "pending", deadline, None)?;
            transaction.commit().await.map_err(storage)?;
            return Ok(response);
        }
        let recovered =
            match recover_current_credential(&mut transaction, child.clone(), providers).await {
                Ok(recovered) => recovered,
                Err(ApplicationFlowBindingError::Repository(
                    RepositoryError::InvalidVerificationReceipt,
                )) => {
                    let response = response(&parent, &child, &link, "rejected", deadline, None)?;
                    transaction.commit().await.map_err(storage)?;
                    return Ok(response);
                }
                Err(error) => return Err(error),
            };
        require_receipt(child_binding, &recovered)?;
        let subject = verified_subject(&recovered.committed)?;
        deadline = deadline.min(recovered.valid_until);
        let consumed = if let Some(proof) = &proof {
            validate_consumption(&parent, child_binding, &link, proof, &subject, &recovered)?;
            true
        } else {
            if link
                .try_get::<Option<OffsetDateTime>, _>("consumed_at")
                .map_err(storage)?
                .is_some()
                || parent.status != FlowInstanceStatus::InProgress
            {
                return Err(ApplicationFlowBindingError::Changed);
            }
            false
        };
        if action != CredentialAction::Consume {
            let now = clock(&mut transaction).await?;
            let status = if deadline <= now {
                "expired"
            } else if consumed {
                "consumed"
            } else {
                "ready"
            };
            let response = response(&parent, &child, &link, status, deadline, None)?;
            transaction.commit().await.map_err(storage)?;
            return Ok(response);
        }
        require_active_member(providers, &parent.organization_id, &subject).await?;
        selected.binding.validate_selection(
            &parent.organization_id,
            &selected.binding.application_id,
            &selected.binding.definition_snapshot,
        )?;
        let now = clock(&mut transaction).await?;
        if deadline <= now {
            let response = response(&parent, &child, &link, "expired", deadline, None)?;
            transaction.commit().await.map_err(storage)?;
            return Ok(response);
        }
        if !consumed {
            let proof = OidcCredentialReceipt {
                child_instance_id: child.id.clone(),
                binding_digest: binding_digest(child_binding)?,
                receipt_digest: recovered.committed.receipt().receipt_digest.clone(),
                subject: subject.clone(),
                consumed_at: now,
                valid_until: deadline,
            };
            let changed = sqlx::query("UPDATE flow_service.oidc_credential_children
                SET subject_id=$2,receipt_digest=$3,consumed_at=$4,valid_until=$5,nonce_consumed_at=$6,nonce_retained_until=$7
                WHERE parent_instance_id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL AND clock_timestamp() < $5")
                .bind(&parent.id).bind(&proof.subject).bind(&proof.receipt_digest).bind(now).bind(deadline)
                .bind(recovered.nonce_consumed_at).bind(recovered.nonce_retained_until)
                .execute(&mut *transaction).await.map_err(storage)?.rows_affected();
            if changed != 1 {
                return Err(ApplicationFlowBindingError::Changed);
            }
            let mut admission = OidcAdmission::from_instance(&parent)?;
            admission.credential_receipt = Some(proof);
            let mut context = parent.context.clone();
            context[OIDC_CONTEXT] = serde_json::json!(admission);
            let changed = sqlx::query(
                "UPDATE flow_service.flow_instances SET context=$2,updated_at=$3
                WHERE id=$1 AND status='in_progress' AND context::jsonb=$4::jsonb
                AND expires_at > clock_timestamp() AND clock_timestamp() < $5",
            )
            .bind(&parent.id)
            .bind(context)
            .bind(now)
            .bind(&parent.context)
            .bind(deadline)
            .execute(&mut *transaction)
            .await
            .map_err(storage)?
            .rows_affected();
            if changed != 1 {
                return Err(ApplicationFlowBindingError::Changed);
            }
        }
        if deadline <= clock(&mut transaction).await? {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        let response = response(&parent, &child, &link, "consumed", deadline, Some(subject))?;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }
}

/// Initial completion/issue requires the actual live proof deadline. Refresh
/// and Auth session checks validate the same owner checkpoint as history; they
/// never consume a new proof or extend the original child or RP composition.
pub(super) async fn require_evidence(
    connection: &mut sqlx::PgConnection,
    providers: Option<&FlowProviderRegistry>,
    parent: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
    subject: &str,
    live: bool,
) -> Result<Option<OffsetDateTime>, ApplicationFlowBindingError> {
    let admission = OidcAdmission::from_instance(parent)?;
    let Some(requirement) = binding
        .oidc
        .as_ref()
        .and_then(|oidc| oidc.credential_method.as_ref())
    else {
        return if admission.credential_receipt.is_none() {
            Ok(None)
        } else {
            Err(ApplicationFlowBindingError::Changed)
        };
    };
    require_parent(parent, binding)?;
    let proof = admission
        .credential_receipt
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let child_binding = super::oidc_selection::selected_binding(
        connection,
        &parent.organization_id,
        &requirement.application_id,
    )
    .await?;
    validate_selection(
        &parent.organization_id,
        &binding.application_id,
        requirement,
        &child_binding,
        &child_binding.definition_snapshot,
    )?;
    let link = locked_link(connection, parent)
        .await?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let child = locked_instance(
        connection,
        &parent.organization_id,
        &proof.child_instance_id,
    )
    .await?;
    validate_link(parent, &child_binding, &child, &link)?;
    if link
        .try_get::<Option<OffsetDateTime>, _>("cancelled_at")
        .map_err(storage)?
        .is_some()
    {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    let recovered = if live {
        recover_current_credential(
            connection,
            child,
            providers.ok_or(ApplicationFlowBindingError::Unavailable)?,
        )
        .await?
    } else {
        if let Some(providers) = providers {
            crate::defined_verification::validate_defined_submission(providers, &child).await?;
        }
        recover_checkpoint_credential(
            child,
            link.try_get::<Option<OffsetDateTime>, _>("nonce_consumed_at")
                .map_err(storage)?
                .ok_or(ApplicationFlowBindingError::Unavailable)?,
            link.try_get::<Option<OffsetDateTime>, _>("nonce_retained_until")
                .map_err(storage)?
                .ok_or(ApplicationFlowBindingError::Unavailable)?,
            proof.consumed_at,
        )?
    };
    require_receipt(&child_binding, &recovered)?;
    validate_consumption(parent, &child_binding, &link, proof, subject, &recovered)?;
    let now = clock(connection).await?;
    if proof.consumed_at > now || live && proof.valid_until <= now {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    Ok(Some(proof.valid_until))
}

pub(super) async fn session_credential_current(
    connection: &mut sqlx::PgConnection,
    binding: &ApplicationFlowBinding,
    receipt: &crate::flow_proto::BoundOidcAuthenticationResponse,
) -> Result<bool, RepositoryError> {
    if binding
        .oidc
        .as_ref()
        .is_none_or(|oidc| oidc.credential_method.is_none())
    {
        return Ok(true);
    }
    let parent = sqlx::query(
        "SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2 FOR SHARE",
    )
    .bind(&receipt.instance_id)
    .bind(&binding.organization_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(storage)?
    .map(|row| instance_from_row(&row))
    .transpose()?;
    let Some(parent) = parent else {
        return Ok(false);
    };
    let Some(subject) = parent.subject_id.as_deref() else {
        return Ok(false);
    };
    if parent.status != FlowInstanceStatus::Completed
        || OidcAdmission::from_instance(&parent)
            .map_or(true, |admission| admission.consumed_at.is_none())
    {
        return Ok(false);
    }
    match require_evidence(connection, None, &parent, binding, subject, false).await {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(ApplicationFlowBindingError::Repository(error)) => Err(error),
        Err(_) => Ok(false),
    }
}

fn require_parent(
    parent: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
) -> Result<(), ApplicationFlowBindingError> {
    let admission = OidcAdmission::from_instance(parent)?;
    let oidc = binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if oidc.credential_method.is_none()
        || oidc.external_issuer.is_some()
        || oidc.identity_provider.is_some()
        || admission.external_issuer.is_some()
        || admission.external_subject_digest.is_some()
        || parent.organization_id != binding.organization_id
        || parent.flow_definition_id != binding.definition.definition_id
        || admission.application_id != binding.application_id
        || admission.client_id != oidc.client_id
        || admission.binding_revision != binding.revision
        || admission.configuration_digest != binding.policy_configuration_digest
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

fn validate_link(
    parent: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
    child: &FlowInstanceRecord,
    link: &PgRow,
) -> Result<(), ApplicationFlowBindingError> {
    require_child_scope(parent, child, binding)?;
    if link
        .try_get::<String, _>("parent_instance_id")
        .map_err(storage)?
        != parent.id
        || link
            .try_get::<String, _>("child_instance_id")
            .map_err(storage)?
            != child.id
        || link
            .try_get::<String, _>("organization_id")
            .map_err(storage)?
            != parent.organization_id
        || link
            .try_get::<String, _>("application_id")
            .map_err(storage)?
            != binding.application_id
        || link
            .try_get::<i64, _>("binding_revision")
            .map_err(storage)?
            != i64::try_from(binding.revision).map_err(number_storage)?
        || link
            .try_get::<String, _>("binding_digest")
            .map_err(storage)?
            != binding_digest(binding)?
        || link
            .try_get::<String, _>("parent_scope_digest")
            .map_err(storage)?
            != parent_scope_digest(parent)?
        || link
            .try_get::<OffsetDateTime, _>("created_at")
            .map_err(storage)?
            != child.created_at
        || Some(
            link.try_get::<OffsetDateTime, _>("expires_at")
                .map_err(storage)?,
        ) != child.expires_at
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

fn require_receipt(
    binding: &ApplicationFlowBinding,
    recovered: &RecoveredCredential,
) -> Result<(), ApplicationFlowBindingError> {
    if recovered.committed.receipt().policy.content_digest != binding.policy_configuration_digest
        || recovered.committed.instance().flow_definition_id != binding.definition.definition_id
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

fn validate_consumption(
    parent: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
    link: &PgRow,
    proof: &OidcCredentialReceipt,
    subject: &str,
    recovered: &RecoveredCredential,
) -> Result<(), ApplicationFlowBindingError> {
    if proof.child_instance_id != recovered.committed.instance().id
        || proof.binding_digest != binding_digest(binding)?
        || proof.receipt_digest != recovered.committed.receipt().receipt_digest
        || proof.subject != subject
        || proof.subject != verified_subject(&recovered.committed)?
        || parent
            .subject_id
            .as_ref()
            .is_some_and(|subject| subject != &proof.subject)
        || proof.valid_until != recovered.valid_until
        || proof.consumed_at >= proof.valid_until
        || proof.consumed_at < recovered.nonce_consumed_at
        || link
            .try_get::<Option<String>, _>("subject_id")
            .map_err(storage)?
            .as_deref()
            != Some(proof.subject.as_str())
        || link
            .try_get::<Option<String>, _>("receipt_digest")
            .map_err(storage)?
            .as_deref()
            != Some(proof.receipt_digest.as_str())
        || link
            .try_get::<Option<OffsetDateTime>, _>("consumed_at")
            .map_err(storage)?
            != Some(proof.consumed_at)
        || link
            .try_get::<Option<OffsetDateTime>, _>("valid_until")
            .map_err(storage)?
            != Some(proof.valid_until)
        || link
            .try_get::<Option<OffsetDateTime>, _>("nonce_consumed_at")
            .map_err(storage)?
            != Some(recovered.nonce_consumed_at)
        || link
            .try_get::<Option<OffsetDateTime>, _>("nonce_retained_until")
            .map_err(storage)?
            != Some(recovered.nonce_retained_until)
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

fn response(
    parent: &FlowInstanceRecord,
    child: &FlowInstanceRecord,
    link: &PgRow,
    status: &'static str,
    deadline: OffsetDateTime,
    subject: Option<String>,
) -> Result<OidcCredentialResponse, ApplicationFlowBindingError> {
    let authorization_url = if status == "pending" {
        let projection: ChildRequestProjection =
            serde_json::from_value(link.try_get("request_projection").map_err(storage)?)
                .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let projection: crate::flow_proto::VerificationRequestResponse = projection.into();
        let uri = url::Url::parse(&projection.qr_code_data)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        if projection.instance_id != child.id
            || projection.flow_definition_id != child.flow_definition_id
            || uri.scheme() != "openid4vp"
            || uri.host_str() != Some("authorize")
            || uri.username() != ""
            || uri.password().is_some()
            || uri.fragment().is_some()
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        Some(projection.qr_code_data)
    } else {
        None
    };
    Ok(OidcCredentialResponse {
        instance_id: parent.id.clone(),
        credential_instance_id: child.id.clone(),
        status,
        authorization_url,
        expires_at: marty_service_contracts::utc_timestamp::format_with_offset(deadline),
        subject,
    })
}

async fn locked_link(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
) -> Result<Option<PgRow>, ApplicationFlowBindingError> {
    sqlx::query("SELECT * FROM flow_service.oidc_credential_children WHERE parent_instance_id=$1 AND organization_id=$2 FOR UPDATE")
        .bind(&parent.id).bind(&parent.organization_id).fetch_optional(connection).await.map_err(storage).map_err(Into::into)
}

async fn locked_instance(
    connection: &mut sqlx::PgConnection,
    organization: &str,
    id: &str,
) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
    sqlx::query(
        "SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2 FOR UPDATE",
    )
    .bind(id)
    .bind(organization)
    .fetch_optional(connection)
    .await
    .map_err(storage)?
    .map(|row| instance_from_row(&row))
    .transpose()?
    .ok_or(ApplicationFlowBindingError::Unavailable)
}

async fn clock(
    connection: &mut sqlx::PgConnection,
) -> Result<OffsetDateTime, ApplicationFlowBindingError> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(connection)
        .await
        .map_err(storage)
        .map_err(Into::into)
}
