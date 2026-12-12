use super::*;
use crate::authentication_composition::{
    advance_composition_step, approval_scope_digest, composition_digest,
    prepare_composition_parent, terminal_parent, validate_composition_definition,
    AuthenticationCompositionAdmission, AuthenticationCompositionPlan,
};
use crate::flow_proto::{
    BoundOidcAuthenticationResponse, BoundOidcCompositionProgress, BoundOidcCompositionRequest,
};
use crate::{ApplicationFlowBinding, ApplicationFlowBindingError, FlowProviderRegistry};
use marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference;
use mmf_push::WebhookDestinationRegistry;
use time::OffsetDateTime;

struct LockedSelection {
    binding: ApplicationFlowBinding,
    definition: FlowDefinitionRecord,
    plan: AuthenticationCompositionPlan,
    credential: Option<ApplicationFlowBinding>,
}

impl PostgresFlowRepository {
    pub(crate) async fn consume_authentication_composition(
        &self,
        providers: &FlowProviderRegistry,
        input: &BoundOidcCompositionRequest,
        registration: Option<&OidcProviderRegistrationReference>,
    ) -> Result<BoundOidcAuthenticationResponse, ApplicationFlowBindingError> {
        use super::authentication_credential::CredentialOutcome;
        let found = self.composition_for_request(input).await?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (mut parent, binding, definition, mut admission, now) =
            locked_authentication_composition(&mut transaction, &found).await?;
        let original = locked_original(
            &mut transaction,
            &parent.organization_id,
            &admission.authentication_instance_id,
        )
        .await?;
        require_request(input, &original, &binding, registration)?;
        if parent.status != FlowInstanceStatus::Completed
            || admission.consumed_at.is_some()
            || parent.expires_at.is_none_or(|expiry| expiry <= now)
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        crate::oidc_authentication::require_active_member(
            providers,
            &parent.organization_id,
            &admission.principal_id,
        )
        .await?;
        let mut valid = true;
        let mut evidence_deadline = parent
            .expires_at
            .ok_or(ApplicationFlowBindingError::Invalid)?;
        let plan = validate_composition_definition(&admission.definition, &definition)?;
        if let Some(policy) = &plan.approval {
            let scope = approval_scope_digest(&parent)?;
            let approval_now = clock(&mut transaction).await?;
            valid = valid
                && crate::authentication_approval::validate_consumed_authentication_approval(
                    &mut transaction,
                    &parent,
                    policy,
                    &scope,
                    providers,
                    approval_now,
                )
                .await?;
            let approval_deadline: Option<OffsetDateTime> = sqlx::query_scalar(
                "SELECT expires_at FROM flow_service.authentication_approvals WHERE parent_instance_id=$1 AND status='consumed'")
                .bind(&parent.id).fetch_optional(&mut *transaction).await.map_err(storage)?;
            if let Some(deadline) = approval_deadline {
                evidence_deadline = evidence_deadline.min(deadline);
            } else {
                valid = false;
            }
        }
        // Credential validation follows reviewer/network reads. Retain its
        // actual policy/nonce deadline through the final database write.
        if let Some(requirement) = &admission.credential {
            let child = selected_binding(
                &mut transaction,
                &parent.organization_id,
                &requirement.application_id,
            )
            .await?;
            let credential_now = clock(&mut transaction).await?;
            match super::authentication_credential::credential_outcome(
                &mut transaction,
                &parent,
                &child,
                providers,
                credential_now,
                false,
            )
            .await?
            {
                CredentialOutcome::Granted(_, deadline) => {
                    evidence_deadline = evidence_deadline.min(deadline)
                }
                _ => valid = false,
            }
        }
        let now = clock(&mut transaction).await?;
        if !valid || evidence_deadline <= now {
            let status = if evidence_deadline <= now {
                FlowInstanceStatus::Expired
            } else {
                FlowInstanceStatus::Failed
            };
            terminal_parent(
                &mut parent,
                status,
                "authentication_composition_final_authority_changed",
                now,
            );
            write_parent(&mut transaction, &parent).await?;
            transaction.commit().await.map_err(storage)?;
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        admission.consumed_at = Some(now);
        admission.store(&mut parent);
        parent.updated_at = now;
        write_parent(&mut transaction, &parent).await?;
        let committed_at = clock(&mut transaction).await?;
        if committed_at >= evidence_deadline {
            admission.consumed_at = None;
            admission.store(&mut parent);
            terminal_parent(
                &mut parent,
                FlowInstanceStatus::Expired,
                "authentication_composition_expired",
                committed_at,
            );
            write_parent(&mut transaction, &parent).await?;
            transaction.commit().await.map_err(storage)?;
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        let mut response = input
            .authentication
            .clone()
            .ok_or(ApplicationFlowBindingError::Invalid)?;
        response.composition_instance_id = parent.id;
        response.composition_definition_id = admission.definition.definition_id;
        response.composition_definition_version = admission.definition.version;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_authentication_composition(
        &self,
        providers: &FlowProviderRegistry,
        callbacks: &WebhookDestinationRegistry,
        verification: &crate::VerificationStartOptions,
        public_base_url: &str,
        input: &BoundOidcCompositionRequest,
        registration: Option<&OidcProviderRegistrationReference>,
    ) -> Result<BoundOidcCompositionProgress, ApplicationFlowBindingError> {
        if !input.composition_instance_id.is_empty() {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        let receipt = input
            .authentication
            .as_ref()
            .ok_or(ApplicationFlowBindingError::Invalid)?;
        let binding = self
            .application_flow_binding(&receipt.organization_id, &receipt.application_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        binding.validate_selection(
            &receipt.organization_id,
            &receipt.application_id,
            &binding.definition_snapshot,
        )?;
        self.validate_oidc_composition_reference(&binding).await?;
        let original = self
            .instance(&receipt.instance_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        require_request(input, &original, &binding, registration)?;
        let existing: Option<String> = sqlx::query_scalar("SELECT parent_instance_id FROM flow_service.authentication_compositions WHERE authentication_instance_id=$1 AND organization_id=$2")
            .bind(&original.id).bind(&original.organization_id).fetch_optional(&self.pool).await.map_err(storage)?;
        if let Some(id) = existing {
            let mut continuation = input.clone();
            continuation.composition_instance_id = id;
            return self
                .authentication_composition_progress(&continuation, registration)
                .await;
        }
        let definition = binding
            .composition_definition_snapshot
            .as_ref()
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let prepared_at: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.pool)
            .await
            .map_err(storage)?;
        let mut parent = prepare_composition_parent(&binding, definition, &original, prepared_at)?;
        let mut admission = AuthenticationCompositionAdmission::from_instance(&parent)?;
        let prepared_child = if let Some(requirement) = &admission.credential {
            let child_binding = self
                .application_flow_binding(&parent.organization_id, &requirement.application_id)
                .await?
                .ok_or(ApplicationFlowBindingError::Unavailable)?;
            let child_definition = self
                .definition(&child_binding.definition.definition_id)
                .await?
                .ok_or(ApplicationFlowBindingError::Unavailable)?;
            let prepared = crate::authentication_credential::prepare_child(
                providers,
                callbacks,
                &parent,
                child_binding,
                &child_definition,
                verification,
                public_base_url,
            )
            .await?;
            admission.credential_instance_id = Some(prepared.verification.instance.id.clone());
            admission.store(&mut parent);
            Some(prepared)
        } else {
            None
        };
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let selected = locked_selection(
            &mut transaction,
            &binding.organization_id,
            &binding.application_id,
        )
        .await?;
        if selected.binding != binding
            || &selected.definition != definition
            || prepared_child.as_ref().map(|child| &child.binding) != selected.credential.as_ref()
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        let original =
            locked_original(&mut transaction, &original.organization_id, &original.id).await?;
        require_request(input, &original, &selected.binding, registration)?;
        crate::oidc_authentication::require_active_member(
            providers,
            &parent.organization_id,
            &admission.principal_id,
        )
        .await?;
        let now = clock(&mut transaction).await?;
        let consumed_at = require_origin(&original, &selected.binding)?
            .consumed_at
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        if consumed_at > now
            || (now - consumed_at).whole_seconds() > 60
            || original.expires_at.is_none_or(|expiry| expiry <= now)
            || parent.expires_at.is_none_or(|expiry| expiry <= now)
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        if !insert_instance(&mut transaction, &parent).await? {
            return Err(ApplicationFlowBindingError::Changed);
        }
        let inserted = sqlx::query("INSERT INTO flow_service.authentication_compositions \
            (parent_instance_id,authentication_instance_id,organization_id,definition_snapshot,created_at,expires_at) \
            VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (authentication_instance_id) DO NOTHING")
            .bind(&parent.id).bind(&original.id).bind(&parent.organization_id).bind(json(definition)?)
            .bind(parent.created_at).bind(parent.expires_at).execute(&mut *transaction).await.map_err(storage)?.rows_affected();
        if inserted != 1 {
            transaction.rollback().await.map_err(storage)?;
            let id: String = sqlx::query_scalar("SELECT parent_instance_id FROM flow_service.authentication_compositions WHERE authentication_instance_id=$1 AND organization_id=$2")
                .bind(&original.id).bind(&original.organization_id).fetch_one(&self.pool).await.map_err(storage)?;
            let mut continuation = input.clone();
            continuation.composition_instance_id = id;
            return self
                .authentication_composition_progress(&continuation, registration)
                .await;
        }
        if let Some(child) = &prepared_child {
            super::authentication_credential::insert_child(&mut transaction, &parent, child)
                .await?;
        } else {
            advance_locked(
                &mut transaction,
                &mut parent,
                &selected.binding,
                definition,
                providers,
            )
            .await?;
        }
        write_parent(&mut transaction, &parent).await?;
        let now = clock(&mut transaction).await?;
        let response = progress(&mut transaction, &parent, definition, now).await?;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }

    pub(crate) async fn authentication_composition_progress(
        &self,
        input: &BoundOidcCompositionRequest,
        registration: Option<&OidcProviderRegistrationReference>,
    ) -> Result<BoundOidcCompositionProgress, ApplicationFlowBindingError> {
        let found = self.composition_for_request(input).await?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (parent, binding, definition, _, now) =
            locked_authentication_composition(&mut transaction, &found).await?;
        let original = locked_original(
            &mut transaction,
            &binding.organization_id,
            &input
                .authentication
                .as_ref()
                .ok_or(ApplicationFlowBindingError::Invalid)?
                .instance_id,
        )
        .await?;
        require_request(input, &original, &binding, registration)?;
        let response = progress(&mut transaction, &parent, &definition, now).await?;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }

    async fn composition_for_request(
        &self,
        input: &BoundOidcCompositionRequest,
    ) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
        let id = uuid::Uuid::parse_str(&input.composition_instance_id)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        if id.is_nil() || id.to_string() != input.composition_instance_id {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        let found = self
            .instance(&input.composition_instance_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let admission = AuthenticationCompositionAdmission::from_instance(&found)?;
        if input.authentication.as_ref().is_none_or(|receipt| {
            receipt.instance_id != admission.authentication_instance_id
                || receipt.organization_id != found.organization_id
                || receipt.application_id != admission.application_id
        }) {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        Ok(found)
    }
}

pub(super) async fn session_composition_current(
    connection: &mut sqlx::PgConnection,
    binding: &ApplicationFlowBinding,
    receipt: &BoundOidcAuthenticationResponse,
) -> Result<bool, RepositoryError> {
    let configured = binding
        .oidc
        .as_ref()
        .and_then(|oidc| oidc.composition.as_ref());
    let Some(reference) = configured else {
        return Ok(receipt.composition_instance_id.is_empty()
            && receipt.composition_definition_id.is_empty()
            && receipt.composition_definition_version == 0);
    };
    if receipt.composition_instance_id.is_empty()
        || receipt.composition_definition_id != reference.flow_definition_id
        || receipt.composition_definition_version != reference.flow_definition_version
    {
        return Ok(false);
    }
    let found =
        sqlx::query("SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2")
            .bind(&receipt.composition_instance_id)
            .bind(&binding.organization_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(storage)?
            .map(|row| instance_from_row(&row))
            .transpose()?;
    let Some(found) = found else {
        return Ok(false);
    };
    let (parent, current, definition, admission, _) =
        match locked_authentication_composition(connection, &found).await {
            Ok(value) => value,
            Err(ApplicationFlowBindingError::Repository(error)) => return Err(error),
            Err(_) => return Ok(false),
        };
    // A consumed transaction is a historical authentication fact. Its challenge
    // expiry is not the lifetime of the resulting Auth session.
    if current != *binding
        || parent.status != FlowInstanceStatus::Completed
        || admission.consumed_at.is_none()
        || admission.authentication_instance_id != receipt.instance_id
        || admission.definition.definition_id != receipt.composition_definition_id
        || admission.definition.version != receipt.composition_definition_version
    {
        return Ok(false);
    }
    if admission.credential.is_some() {
        let stored = sqlx::query("SELECT child_instance_id,receipt_digest,consumed_at FROM flow_service.authentication_credential_children WHERE parent_instance_id=$1 AND organization_id=$2")
            .bind(&parent.id).bind(&parent.organization_id).fetch_optional(&mut *connection).await.map_err(storage)?;
        let Some(stored) = stored else {
            return Ok(false);
        };
        if stored
            .try_get::<Option<OffsetDateTime>, _>("consumed_at")
            .map_err(storage)?
            .is_none()
            || stored
                .try_get::<Option<String>, _>("receipt_digest")
                .map_err(storage)?
                != admission.credential_receipt_digest
            || Some(
                stored
                    .try_get::<String, _>("child_instance_id")
                    .map_err(storage)?,
            ) != admission.credential_instance_id
        {
            return Ok(false);
        }
    }
    let plan = validate_composition_definition(&admission.definition, &definition)
        .map_err(|_| record("composition definition changed"))?;
    if let Some(policy) = &plan.approval {
        let scope =
            approval_scope_digest(&parent).map_err(|_| record("composition approval scope"))?;
        return crate::authentication_approval::consumed_authentication_approval_matches(
            connection, &parent, policy, &scope,
        )
        .await
        .map_err(|_| record("composition approval receipt"));
    }
    Ok(true)
}

pub(super) async fn locked_authentication_composition(
    connection: &mut sqlx::PgConnection,
    found: &FlowInstanceRecord,
) -> Result<
    (
        FlowInstanceRecord,
        ApplicationFlowBinding,
        FlowDefinitionRecord,
        AuthenticationCompositionAdmission,
        OffsetDateTime,
    ),
    ApplicationFlowBindingError,
> {
    let previous = AuthenticationCompositionAdmission::from_instance(found)?;
    let selected =
        locked_selection(connection, &found.organization_id, &previous.application_id).await?;
    let original = locked_original(
        connection,
        &found.organization_id,
        &previous.authentication_instance_id,
    )
    .await?;
    let provider = require_origin(&original, &selected.binding)?;
    let parent = sqlx::query(
        "SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2 FOR UPDATE",
    )
    .bind(&found.id)
    .bind(&found.organization_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(storage)?
    .map(|row| instance_from_row(&row))
    .transpose()?
    .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let admission = AuthenticationCompositionAdmission::from_instance(&parent)?;
    let oidc = selected
        .binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let reference = oidc
        .composition
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let stored = sqlx::query("SELECT authentication_instance_id,definition_snapshot FROM flow_service.authentication_compositions WHERE parent_instance_id=$1 AND organization_id=$2")
        .bind(&parent.id).bind(&parent.organization_id).fetch_optional(&mut *connection).await.map_err(storage)?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if stored
        .try_get::<String, _>("authentication_instance_id")
        .map_err(storage)?
        != original.id
        || stored
            .try_get::<Value, _>("definition_snapshot")
            .map_err(storage)?
            != json(&selected.definition)?
        || admission.authentication_instance_id != original.id
        || parent.subject_id != original.subject_id
        || admission.application_id != selected.binding.application_id
        || admission.client_id != oidc.client_id
        || admission.external_issuer != oidc.external_issuer.as_deref().unwrap_or_default()
        || Some(&admission.provider_registration) != oidc.provider_registration.as_ref()
        || admission.binding_revision != selected.binding.revision
        || admission.configuration_digest != selected.binding.policy_configuration_digest
        || admission.dependency_configuration_digest
            != selected.binding.dependency_configuration_digest
        || admission.definition != reference.selected(&parent.organization_id)
        || admission.definition_digest != composition_digest(&selected.definition)?
        || admission.nonce_digest != provider.nonce_digest
        || admission.credential != selected.plan.credential
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    let now = clock(connection).await?;
    Ok((
        parent,
        selected.binding,
        selected.definition,
        admission,
        now,
    ))
}

async fn write_parent(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
) -> Result<(), ApplicationFlowBindingError> {
    validate_instance_record(parent)?;
    AuthenticationCompositionAdmission::from_instance(parent)?;
    let status = parent.status.to_string();
    let changed = sqlx::query("UPDATE flow_service.flow_instances SET status=$3,current_step_id=$4,context=$5,step_history=$6,state_history=$7,completed_at=$8,result=$9,error=$10,updated_at=$11 \
        WHERE id=$1 AND organization_id=$2 AND context::jsonb ? '_marty_authentication_composition_v1'")
        .bind(&parent.id).bind(&parent.organization_id).bind(status).bind(&parent.current_step_id)
        .bind(&parent.context).bind(json(&parent.step_history)?).bind(json(&parent.state_history)?)
        .bind(parent.completed_at).bind(&parent.result).bind(&parent.error).bind(parent.updated_at)
        .execute(connection).await.map_err(storage)?.rows_affected();
    if changed != 1 {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

async fn progress(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
    definition: &FlowDefinitionRecord,
    now: OffsetDateTime,
) -> Result<BoundOidcCompositionProgress, ApplicationFlowBindingError> {
    let admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    let deadline = effective_deadline(connection, parent).await?;
    let action = definition
        .steps
        .iter()
        .find(|step| step["id"].as_str() == parent.current_step_id.as_deref())
        .and_then(|step| step["config"]["extension_action"].as_str());
    let status = if admission.consumed_at.is_some() {
        "consumed"
    } else if parent.status == FlowInstanceStatus::Cancelled {
        "cancelled"
    } else if parent.status == FlowInstanceStatus::Failed {
        "rejected"
    } else if deadline <= now || parent.status == FlowInstanceStatus::Expired {
        "expired"
    } else if parent.status == FlowInstanceStatus::Completed {
        "completed"
    } else if action == Some("verify_authentication_credential") {
        "awaiting_credential"
    } else if action == Some("approve_authentication") {
        "awaiting_approval"
    } else {
        return Err(ApplicationFlowBindingError::Invalid);
    };
    let credential = if status == "awaiting_credential" {
        super::authentication_credential::projection(connection, parent).await?
    } else {
        None
    };
    Ok(BoundOidcCompositionProgress {
        instance_id: parent.id.clone(),
        status: status.into(),
        flow_definition_id: admission.definition.definition_id,
        flow_definition_version: admission.definition.version,
        expires_at: marty_service_contracts::utc_timestamp::format_with_offset(deadline),
        credential,
    })
}

async fn effective_deadline(
    connection: &mut sqlx::PgConnection,
    parent: &FlowInstanceRecord,
) -> Result<OffsetDateTime, ApplicationFlowBindingError> {
    let expiry = parent
        .expires_at
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    let deadline: Option<OffsetDateTime> = sqlx::query_scalar("SELECT LEAST($2::timestamptz,child.expires_at,link.valid_until,approval.expires_at) \
        FROM flow_service.authentication_compositions AS composition \
        LEFT JOIN flow_service.authentication_credential_children AS link ON link.parent_instance_id=composition.parent_instance_id \
        LEFT JOIN flow_service.flow_instances AS child ON child.id=link.child_instance_id \
        LEFT JOIN flow_service.authentication_approvals AS approval ON approval.parent_instance_id=composition.parent_instance_id \
        WHERE composition.parent_instance_id=$1")
        .bind(&parent.id).bind(expiry).fetch_optional(connection).await.map_err(storage)?;
    deadline.ok_or(ApplicationFlowBindingError::Unavailable)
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

async fn selected_binding(
    connection: &mut sqlx::PgConnection,
    organization: &str,
    application: &str,
) -> Result<ApplicationFlowBinding, ApplicationFlowBindingError> {
    sqlx::query("SELECT * FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2")
        .bind(organization).bind(application).fetch_optional(connection).await.map_err(storage)?
        .map(|row| super::application_binding::binding_from_row(&row)).transpose()?
        .ok_or(ApplicationFlowBindingError::Unavailable)
}

async fn locked_selection(
    connection: &mut sqlx::PgConnection,
    organization: &str,
    application: &str,
) -> Result<LockedSelection, ApplicationFlowBindingError> {
    let selected =
        super::oidc_selection::locked_selection(connection, organization, application).await?;
    Ok(LockedSelection {
        binding: selected.binding,
        definition: selected
            .composition_definition
            .ok_or(ApplicationFlowBindingError::Unavailable)?,
        plan: selected
            .composition_plan
            .ok_or(ApplicationFlowBindingError::Unavailable)?,
        credential: selected.composition_credential,
    })
}

fn require_origin(
    original: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
) -> Result<crate::oidc_authentication::OidcAdmission, ApplicationFlowBindingError> {
    let admission = crate::oidc_authentication::OidcAdmission::from_instance(original)?;
    let oidc = binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if original.status != FlowInstanceStatus::Completed
        || admission.consumed_at.is_none()
        || original
            .subject_id
            .as_deref()
            .is_none_or(|value| !crate::authentication_composition::bounded_principal(value))
        || original.organization_id != binding.organization_id
        || original.flow_definition_id != binding.definition.definition_id
        || admission.application_id != binding.application_id
        || admission.client_id != oidc.client_id
        || admission.external_issuer != oidc.external_issuer
        || admission.binding_revision != binding.revision
        || admission.configuration_digest != binding.policy_configuration_digest
    {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(admission)
}

fn require_request(
    input: &BoundOidcCompositionRequest,
    original: &FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
    registration: Option<&OidcProviderRegistrationReference>,
) -> Result<(), ApplicationFlowBindingError> {
    let receipt = input
        .authentication
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Invalid)?;
    let admission = require_origin(original, binding)?;
    let oidc = binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if !receipt.composition_instance_id.is_empty()
        || !receipt.composition_definition_id.is_empty()
        || receipt.composition_definition_version != 0
        || receipt.instance_id != original.id
        || receipt.organization_id != binding.organization_id
        || receipt.application_id != binding.application_id
        || receipt.flow_definition_id != binding.definition.definition_id
        || receipt.flow_definition_version != binding.definition.version
        || receipt.binding_revision != binding.revision
        || input.client_id != oidc.client_id
        || input.external_issuer != oidc.external_issuer.as_deref().unwrap_or_default()
        || original.subject_id.as_deref() != Some(input.principal_id.as_str())
        || !(16..=512).contains(&input.nonce.len())
        || !input.nonce.bytes().all(|byte| byte.is_ascii_graphic())
        || admission.nonce_digest
            != crate::oidc_authentication::digest(
                "marty.flow/oidc-nonce/v1",
                &serde_json::json!(input.nonce),
            )?
        || registration.is_none()
        || oidc.provider_registration.as_ref() != registration
    {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    Ok(())
}

async fn locked_original(
    connection: &mut sqlx::PgConnection,
    organization: &str,
    id: &str,
) -> Result<FlowInstanceRecord, ApplicationFlowBindingError> {
    sqlx::query(
        "SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2 FOR SHARE",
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

async fn advance_locked(
    connection: &mut sqlx::PgConnection,
    parent: &mut FlowInstanceRecord,
    binding: &ApplicationFlowBinding,
    definition: &FlowDefinitionRecord,
    providers: &FlowProviderRegistry,
) -> Result<(), ApplicationFlowBindingError> {
    use super::authentication_credential::CredentialOutcome;
    use crate::authentication_approval::{
        AuthenticationApprovalOutcome, AuthenticationApprovalTerminal,
    };
    let mut admission = AuthenticationCompositionAdmission::from_instance(parent)?;
    let now = clock(connection).await?;
    if admission.consumed_at.is_some()
        || matches!(
            parent.status,
            FlowInstanceStatus::Completed
                | FlowInstanceStatus::Failed
                | FlowInstanceStatus::Cancelled
                | FlowInstanceStatus::Expired
        )
    {
        return Ok(());
    }
    if effective_deadline(connection, parent).await? <= now {
        terminal_parent(
            parent,
            FlowInstanceStatus::Expired,
            "authentication_composition_expired",
            now,
        );
        return Ok(());
    }
    crate::oidc_authentication::require_active_member(
        providers,
        &parent.organization_id,
        &admission.principal_id,
    )
    .await?;
    if let Some(requirement) = &admission.credential {
        if admission.credential_receipt_digest.is_none() {
            let child_binding = selected_binding(
                connection,
                &parent.organization_id,
                &requirement.application_id,
            )
            .await?;
            match super::authentication_credential::credential_outcome(
                connection,
                parent,
                &child_binding,
                providers,
                now,
                true,
            )
            .await?
            {
                CredentialOutcome::Waiting => return Ok(()),
                CredentialOutcome::Granted(receipt, _) => {
                    admission.credential_receipt_digest = Some(receipt);
                    admission.store(parent);
                    *parent = advance_composition_step(
                        definition,
                        parent,
                        "success",
                        clock(connection).await?,
                    )?;
                }
                CredentialOutcome::Expired => {
                    terminal_parent(
                        parent,
                        FlowInstanceStatus::Expired,
                        "authentication_credential_expired",
                        clock(connection).await?,
                    );
                    return Ok(());
                }
                CredentialOutcome::Cancelled => {
                    terminal_parent(
                        parent,
                        FlowInstanceStatus::Cancelled,
                        "authentication_credential_cancelled",
                        clock(connection).await?,
                    );
                    return Ok(());
                }
                CredentialOutcome::Rejected => {
                    terminal_parent(
                        parent,
                        FlowInstanceStatus::Failed,
                        "authentication_credential_rejected",
                        clock(connection).await?,
                    );
                    return Ok(());
                }
            }
        }
    }
    if parent.status == FlowInstanceStatus::Completed {
        return Ok(());
    }
    let plan = validate_composition_definition(&admission.definition, definition)?;
    if let Some(policy) = &plan.approval {
        let scope = approval_scope_digest(parent)?;
        let now = clock(connection).await?;
        match crate::authentication_approval::gate_authentication_approval(
            connection, parent, policy, &scope, providers, now,
        )
        .await?
        {
            AuthenticationApprovalOutcome::Waiting => {}
            AuthenticationApprovalOutcome::Granted(evidence) => {
                admission = AuthenticationCompositionAdmission::from_instance(parent)?;
                admission.approval_receipt_digest = Some(evidence.digest()?);
                admission.store(parent);
                let completed_at = clock(connection)
                    .await?
                    .max(evidence.consumed_at)
                    .max(parent.updated_at);
                if parent
                    .expires_at
                    .is_none_or(|expiry| expiry <= completed_at)
                {
                    terminal_parent(
                        parent,
                        FlowInstanceStatus::Expired,
                        "authentication_composition_expired",
                        completed_at,
                    );
                } else {
                    *parent = advance_composition_step(
                        definition,
                        parent,
                        "approval_granted",
                        completed_at,
                    )?;
                }
            }
            AuthenticationApprovalOutcome::Terminal(reason) => {
                let status = match reason {
                    AuthenticationApprovalTerminal::Expired => FlowInstanceStatus::Expired,
                    AuthenticationApprovalTerminal::Cancelled => FlowInstanceStatus::Cancelled,
                    _ => FlowInstanceStatus::Failed,
                };
                terminal_parent(
                    parent,
                    status,
                    "authentication_approval_refused",
                    clock(connection).await?,
                );
            }
        }
    } else {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    // Keep the selected binding visibly used here; its locked snapshot is the
    // authority for the parent context and all child/approval stages.
    if admission.binding_revision != binding.revision {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

impl PostgresFlowRepository {
    pub(crate) async fn validate_oidc_composition_reference(
        &self,
        binding: &ApplicationFlowBinding,
    ) -> Result<(), ApplicationFlowBindingError> {
        let reference = binding
            .oidc
            .as_ref()
            .and_then(|oidc| oidc.composition.as_ref());
        let Some(reference) = reference else {
            return Ok(());
        };
        let definition = self
            .definition(&reference.flow_definition_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        if binding.composition_definition_snapshot.as_ref() != Some(&definition) {
            return Err(ApplicationFlowBindingError::Changed);
        }
        let plan = validate_composition_definition(
            &reference.selected(&binding.organization_id),
            &definition,
        )?;
        self.validate_authentication_credential_selection(
            &binding.organization_id,
            &binding.application_id,
            plan.credential.as_ref(),
        )
        .await
    }

    pub(crate) async fn advance_authentication_composition(
        &self,
        providers: &FlowProviderRegistry,
        input: &BoundOidcCompositionRequest,
        registration: Option<&OidcProviderRegistrationReference>,
    ) -> Result<BoundOidcCompositionProgress, ApplicationFlowBindingError> {
        let found = self.composition_for_request(input).await?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (mut parent, binding, definition, admission, _) =
            locked_authentication_composition(&mut transaction, &found).await?;
        let original = locked_original(
            &mut transaction,
            &parent.organization_id,
            &admission.authentication_instance_id,
        )
        .await?;
        require_request(input, &original, &binding, registration)?;
        advance_locked(
            &mut transaction,
            &mut parent,
            &binding,
            &definition,
            providers,
        )
        .await?;
        write_parent(&mut transaction, &parent).await?;
        let now = clock(&mut transaction).await?;
        let response = progress(&mut transaction, &parent, &definition, now).await?;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }

    pub(crate) async fn cancel_authentication_composition(
        &self,
        input: &BoundOidcCompositionRequest,
        registration: Option<&OidcProviderRegistrationReference>,
    ) -> Result<BoundOidcCompositionProgress, ApplicationFlowBindingError> {
        let found = self.composition_for_request(input).await?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (mut parent, binding, definition, admission, now) =
            locked_authentication_composition(&mut transaction, &found).await?;
        let original = locked_original(
            &mut transaction,
            &parent.organization_id,
            &admission.authentication_instance_id,
        )
        .await?;
        require_request(input, &original, &binding, registration)?;
        if admission.consumed_at.is_some() {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        if !matches!(
            parent.status,
            FlowInstanceStatus::Cancelled
                | FlowInstanceStatus::Failed
                | FlowInstanceStatus::Expired
        ) {
            terminal_parent(
                &mut parent,
                FlowInstanceStatus::Cancelled,
                "authentication_composition_cancelled",
                now,
            );
            super::authentication_credential::cancel_child(&mut transaction, &parent, now).await?;
            sqlx::query("UPDATE flow_service.authentication_approvals SET status='cancelled',revision=revision+1,terminal_reason='authentication_parent_cancelled' WHERE parent_instance_id=$1 AND status IN ('pending','approved')")
                .bind(&parent.id).execute(&mut *transaction).await.map_err(storage)?;
            write_parent(&mut transaction, &parent).await?;
        }
        let response = progress(&mut transaction, &parent, &definition, now).await?;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }
}
