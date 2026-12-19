use super::*;
use crate::oidc_authentication::{
    complete_oidc_instance, digest, prepare_oidc_start_for, require_active_member,
    CompleteOidcAuthentication, OidcAdmission, StartOidcAuthentication, OIDC_CONTEXT,
};
use crate::{ApplicationFlowBinding, VerificationDefinitionBinding};
use crate::{ApplicationFlowBindingError, FlowProviderRegistry};
use time::OffsetDateTime;

impl PostgresFlowRepository {
    pub async fn application_flow_binding(
        &self,
        organization_id: &str,
        application_id: &str,
    ) -> Result<Option<ApplicationFlowBinding>, RepositoryError> {
        sqlx::query("SELECT * FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2")
            .bind(organization_id).bind(application_id).fetch_optional(&self.pool).await.map_err(storage)?
            .map(|row| binding_from_row(&row)).transpose()
    }

    pub async fn save_application_flow_binding(
        &self,
        binding: &ApplicationFlowBinding,
        expected_revision: u64,
    ) -> Result<bool, RepositoryError> {
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let changed =
            write_application_flow_binding(&mut transaction, binding, expected_revision).await?;
        transaction.commit().await.map_err(storage)?;
        Ok(changed)
    }

    pub(crate) async fn save_bound_verification_start(
        &self,
        prepared: &crate::application_binding::PreparedBoundVerification,
    ) -> Result<bool, RepositoryError> {
        self.save_started_instance_with_intent(
            &prepared.verification.instance,
            None,
            None,
            None,
            None,
            None,
            Some(prepared),
        )
        .await
    }

    /// Auth may admit a registered external provider only for its exact
    /// organization/application binding. No provider URL is contacted here.
    #[cfg(test)]
    pub(crate) async fn start_external_oidc_authentication(
        &self,
        input: &crate::flow_proto::StartBoundExternalOidcAuthenticationRequest,
    ) -> Result<crate::flow_proto::BoundOidcAuthenticationResponse, ApplicationFlowBindingError>
    {
        self.start_registered_external_oidc_authentication(input, None)
            .await
    }

    pub(crate) async fn start_registered_external_oidc_authentication(
        &self,
        input: &crate::flow_proto::StartBoundExternalOidcAuthenticationRequest,
        registration: Option<
            &marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference,
        >,
    ) -> Result<crate::flow_proto::BoundOidcAuthenticationResponse, ApplicationFlowBindingError>
    {
        let binding = self
            .application_flow_binding(&input.organization_id, &input.application_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        require_provider_registration(&binding, registration)?;
        let definition = self
            .definition(&binding.definition.definition_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let instance = prepare_oidc_start_for(
            &binding,
            &definition,
            &StartOidcAuthentication {
                organization_id: input.organization_id.clone(),
                application_id: input.application_id.clone(),
                client_id: input.client_id.clone(),
                authentication_session_id: input.authentication_session_id.clone(),
                nonce: input.nonce.clone(),
            },
            Some(&input.issuer),
            OffsetDateTime::now_utc(),
        )?;
        if !self.save_oidc_start(&binding, &instance).await? {
            return Err(ApplicationFlowBindingError::Changed);
        }
        Ok(oidc_response(instance.id, binding))
    }

    pub(crate) async fn save_oidc_start(
        &self,
        binding: &ApplicationFlowBinding,
        instance: &FlowInstanceRecord,
    ) -> Result<bool, RepositoryError> {
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let current = super::oidc_selection::locked_selection(
            &mut transaction,
            &binding.organization_id,
            &binding.application_id,
        )
        .await
        .map_err(|_| record("OIDC dependency selection changed"))?;
        if current.binding != *binding {
            return Err(record("OIDC binding changed"));
        }
        binding
            .validate_selection(
                &instance.organization_id,
                &binding.application_id,
                &current.binding.definition_snapshot,
            )
            .map_err(|_| record("OIDC definition changed"))?;
        OidcAdmission::from_instance(instance)
            .and_then(|admission| admission.validate_binding(instance, binding))
            .map_err(|_| record("OIDC admission invalid"))?;
        let now = database_time(&mut transaction).await?;
        if instance.expires_at.is_none_or(|expiry| expiry <= now)
            || instance.status != FlowInstanceStatus::InProgress
            || instance.subject_id.is_some()
            || OidcAdmission::from_instance(instance)
                .map_or(true, |admission| admission.credential_receipt.is_some())
        {
            return Err(record("OIDC admission expired or completed"));
        }
        let inserted = insert_instance(&mut transaction, instance).await?;
        let committed_at = database_time(&mut transaction).await?;
        if instance
            .expires_at
            .is_none_or(|expiry| expiry <= committed_at)
        {
            return Err(record("OIDC admission expired"));
        }
        transaction.commit().await.map_err(storage)?;
        Ok(inserted)
    }

    pub(crate) async fn complete_oidc_authentication(
        &self,
        providers: &FlowProviderRegistry,
        input: &CompleteOidcAuthentication,
    ) -> Result<(), ApplicationFlowBindingError> {
        let found = self
            .instance(&input.instance_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (instance, binding, definition, _) =
            locked_oidc_instance(&mut transaction, &found).await?;
        // The Keycloak bridge cannot complete an external Auth admission.
        if OidcAdmission::from_instance(&instance)?
            .external_issuer
            .is_some()
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        require_active_member(providers, &instance.organization_id, &input.subject).await?;
        let credential_deadline = super::oidc_credential::require_evidence(
            &mut transaction,
            Some(providers),
            &instance,
            &binding,
            &input.subject,
            true,
        )
        .await?;
        binding.validate_selection(
            &instance.organization_id,
            &binding.application_id,
            &definition,
        )?;
        let now = database_time(&mut transaction).await?;
        let completed = complete_oidc_instance(&definition, &instance, input, now)?;
        if instance.status != FlowInstanceStatus::Completed {
            write_oidc_completion(&mut transaction, &completed).await?;
        }
        if let Some(deadline) = credential_deadline {
            if deadline <= database_time(&mut transaction).await? {
                return Err(ApplicationFlowBindingError::Unavailable);
            }
        }
        transaction.commit().await.map_err(storage)?;
        Ok(())
    }

    /// The authenticated Auth workload supplies a verified issuer/subject
    /// and its explicitly linked canonical member. This is an internal
    /// evidence handoff, not an OIDC token validator or a public link API.
    /// Completion and one-use consumption share the same row locks and
    /// transaction; an external admission cannot be consumed by Keycloak.
    #[cfg(test)]
    pub(crate) async fn complete_external_oidc_authentication(
        &self,
        providers: &FlowProviderRegistry,
        input: &crate::flow_proto::CompleteBoundExternalOidcAuthenticationRequest,
    ) -> Result<crate::flow_proto::BoundOidcAuthenticationResponse, ApplicationFlowBindingError>
    {
        self.complete_registered_external_oidc_authentication(providers, input, None)
            .await
    }

    pub(crate) async fn complete_registered_external_oidc_authentication(
        &self,
        providers: &FlowProviderRegistry,
        input: &crate::flow_proto::CompleteBoundExternalOidcAuthenticationRequest,
        registration: Option<
            &marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference,
        >,
    ) -> Result<crate::flow_proto::BoundOidcAuthenticationResponse, ApplicationFlowBindingError>
    {
        if input.external_subject.is_empty()
            || input.external_subject.len() > 255
            || !input
                .external_subject
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        let found = self
            .instance(&input.instance_id)
            .await?
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (instance, binding, definition, _) =
            locked_oidc_instance(&mut transaction, &found).await?;
        require_provider_registration(&binding, registration)?;
        let admission = OidcAdmission::from_instance(&instance)?;
        if instance.status != FlowInstanceStatus::InProgress
            || instance.organization_id != input.organization_id
            || admission.application_id != input.application_id
            || admission.client_id != input.client_id
            || admission.external_issuer.as_deref() != Some(input.issuer.as_str())
            || admission.nonce_digest
                != digest("marty.flow/oidc-nonce/v1", &serde_json::json!(input.nonce))?
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        // Auth owns verified provider evidence and the trusted identity link;
        // Flow independently requires the mapped member to still be active.
        require_active_member(providers, &instance.organization_id, &input.principal_id).await?;
        let now = database_time(&mut transaction).await?;
        let assurance_evidence = validate_relying_party_assurance(
            &binding,
            &admission,
            &input.external_subject,
            input.assurance_evidence.as_ref(),
            now,
        )?;
        let completed = complete_oidc_instance(
            &definition,
            &instance,
            &CompleteOidcAuthentication {
                instance_id: input.instance_id.clone(),
                authentication_session_id: input.authentication_session_id.clone(),
                subject: input.principal_id.clone(),
            },
            now,
        )?;
        write_oidc_completion(&mut transaction, &completed).await?;
        let mut admission = admission;
        admission.assurance_evidence = assurance_evidence;
        admission.external_subject_digest = Some(digest(
            "marty.flow/oidc-external-subject/v1",
            &serde_json::json!({"issuer": input.issuer, "subject": input.external_subject}),
        )?);
        let response =
            consume_locked_oidc(&mut transaction, completed, binding, admission, now).await?;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }

    /// Check only the live policy for a receipt held by the authenticated Auth
    /// workload. The one-use admission/completion path remains the authority
    /// for issuing a receipt. Its transaction expiry is not a session expiry.
    #[cfg(test)]
    pub(crate) async fn validate_bound_oidc_authentication(
        &self,
        input: &crate::flow_proto::ValidateBoundOidcAuthenticationRequest,
    ) -> Result<bool, RepositoryError> {
        self.validate_registered_bound_oidc_authentication(input, None)
            .await
    }

    pub(crate) async fn validate_registered_bound_oidc_authentication(
        &self,
        input: &crate::flow_proto::ValidateBoundOidcAuthenticationRequest,
        registration: Option<
            &marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference,
        >,
    ) -> Result<bool, RepositoryError> {
        let Some(receipt) = input.authentication.as_ref() else {
            return Ok(false);
        };
        if receipt.instance_id.is_empty()
            || receipt.instance_id.len() > 255
            || receipt.flow_definition_id.is_empty()
            || receipt.flow_definition_id.len() > 255
            || receipt.flow_definition_version == 0
            || receipt.binding_revision == 0
            || receipt.organization_id.is_empty()
            || receipt.organization_id.len() > 255
            || !crate::application_binding::valid_application_id(&receipt.application_id)
            || input.client_id.is_empty()
            || input.client_id.len() > 128
            || input.external_issuer.len() > 2048
        {
            return Ok(false);
        }
        let selected = VerificationDefinitionBinding {
            organization_id: receipt.organization_id.clone(),
            definition_id: receipt.flow_definition_id.clone(),
            version: receipt.flow_definition_version,
        };
        // All provider/RP dependencies precede instance locks. Repository
        // unavailability remains an error, not definitive session invalidation.
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let locked = match super::oidc_selection::locked_selection(
            &mut transaction,
            &receipt.organization_id,
            &receipt.application_id,
        )
        .await
        {
            Ok(locked) => locked,
            Err(ApplicationFlowBindingError::Repository(error)) => return Err(error),
            Err(_) => return Ok(false),
        };
        let binding = locked.binding;
        let definition = &binding.definition_snapshot;
        let current = require_provider_registration(&binding, registration).is_ok()
            && binding.revision == receipt.binding_revision
            && binding.definition.definition_id == selected.definition_id
            && binding.definition.version == selected.version
            && binding.oidc.as_ref().is_some_and(|oidc| {
                oidc.client_id == input.client_id
                    && oidc.external_issuer.as_deref().unwrap_or_default() == input.external_issuer
            })
            && binding
                .validate_selection(
                    &receipt.organization_id,
                    &receipt.application_id,
                    definition,
                )
                .is_ok();
        let current = current
            && super::oidc_credential::session_credential_current(
                &mut transaction,
                &binding,
                receipt,
            )
            .await?;
        let current = current
            && super::authentication_composition::session_composition_current(
                &mut transaction,
                &binding,
                receipt,
            )
            .await?;
        transaction.commit().await.map_err(storage)?;
        Ok(current)
    }

    #[cfg(test)]
    pub(crate) async fn consume_oidc_authentication(
        &self,
        input: &crate::flow_proto::ConsumeBoundOidcAuthenticationRequest,
    ) -> Result<crate::flow_proto::BoundOidcAuthenticationResponse, ApplicationFlowBindingError>
    {
        self.consume_registered_oidc_authentication(input, None)
            .await
    }

    pub(crate) async fn consume_registered_oidc_authentication(
        &self,
        input: &crate::flow_proto::ConsumeBoundOidcAuthenticationRequest,
        registration: Option<
            &marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference,
        >,
    ) -> Result<crate::flow_proto::BoundOidcAuthenticationResponse, ApplicationFlowBindingError>
    {
        if input.nonce.len() < 16
            || input.nonce.len() > 512
            || input.subject.is_empty()
            || input.subject.len() > 255
            || input.client_id.len() > 128
            || !crate::application_binding::valid_application_id(&input.application_id)
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        let nonce_digest = digest("marty.flow/oidc-nonce/v1", &serde_json::json!(input.nonce))?;
        let found = sqlx::query(
            "SELECT * FROM flow_service.flow_instances WHERE organization_id=$1 \
             AND context::jsonb->'_marty_oidc_authentication_v1'->>'application_id'=$2 \
             AND context::jsonb->'_marty_oidc_authentication_v1'->>'client_id'=$3 \
             AND context::jsonb->'_marty_oidc_authentication_v1'->>'nonce_digest'=$4",
        )
        .bind(&input.organization_id)
        .bind(&input.application_id)
        .bind(&input.client_id)
        .bind(&nonce_digest)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage)?
        .map(|row| instance_from_row(&row))
        .transpose()?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let (instance, binding, _, now) = locked_oidc_instance(&mut transaction, &found).await?;
        require_provider_registration(&binding, registration)?;
        let admission = OidcAdmission::from_instance(&instance)?;
        if admission.external_issuer.is_some()
            || instance.status != FlowInstanceStatus::Completed
            || instance.subject_id.as_deref() != Some(input.subject.as_str())
            || instance.organization_id != input.organization_id
            || admission.application_id != input.application_id
            || admission.client_id != input.client_id
            || admission.nonce_digest != nonce_digest
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        // Auth is consuming the provider's already completed authentication;
        // the credential proof remains pinned historical evidence, not a new
        // wallet operation or a replacement for Auth's OIDC token checks.
        super::oidc_credential::require_evidence(
            &mut transaction,
            None,
            &instance,
            &binding,
            &input.subject,
            false,
        )
        .await?;
        let assurance_evidence = validate_relying_party_assurance(
            &binding,
            &admission,
            &input.subject,
            input.assurance_evidence.as_ref(),
            now,
        )?;
        let mut admission = admission;
        admission.assurance_evidence = assurance_evidence;
        let response =
            consume_locked_oidc(&mut transaction, instance, binding, admission, now).await?;
        transaction.commit().await.map_err(storage)?;
        Ok(response)
    }
}

fn validate_relying_party_assurance(
    binding: &ApplicationFlowBinding,
    admission: &OidcAdmission,
    subject: &str,
    evidence: Option<&crate::flow_proto::OidcRelyingPartyAssuranceEvidence>,
    now: OffsetDateTime,
) -> Result<
    Option<marty_service_contracts::oidc_assurance::OidcRelyingPartyAssuranceEvidence>,
    ApplicationFlowBindingError,
> {
    use marty_service_contracts::oidc_assurance::{
        OidcNativePasswordTotpEvidence, OidcRelyingPartyAssuranceEvidence,
    };
    let oidc = binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let Some(policy) = &oidc.assurance else {
        return if evidence.is_none() {
            Ok(None)
        } else {
            Err(ApplicationFlowBindingError::Changed)
        };
    };
    let evidence = evidence.ok_or(ApplicationFlowBindingError::Unavailable)?;
    let registry = marty_service_contracts::oidc_provider_registry::configured_registry()
        .map_err(|_| ApplicationFlowBindingError::Unavailable)?
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    let registration = registry
        .validate_selection(
            &binding.organization_id,
            &binding.application_id,
            oidc.provider_registration
                .as_ref()
                .ok_or(ApplicationFlowBindingError::Unavailable)?,
            &oidc.client_id,
            oidc.external_issuer.as_deref(),
        )
        .map_err(|_| ApplicationFlowBindingError::Changed)?;
    let evidence = OidcRelyingPartyAssuranceEvidence {
        schema_version: evidence.schema_version,
        issuer: evidence.issuer.clone(),
        subject: evidence.subject.clone(),
        nonce_digest: evidence.nonce_digest.clone(),
        authentication_started_at: evidence.authentication_started_at,
        authentication_verified_at: evidence.authentication_verified_at,
        authenticated_at: evidence.authenticated_at,
        native_password_totp: evidence.native_password_totp.as_ref().map(|native| {
            OidcNativePasswordTotpEvidence {
                provider_session_id: native.provider_session_id.clone(),
                password_authenticated_at: native.password_authenticated_at,
                factor_authenticated_at: native.factor_authenticated_at,
            }
        }),
    };
    policy
        .validate_evidence(
            &evidence,
            &registration.issuer,
            subject,
            &admission.nonce_digest,
            now.unix_timestamp(),
        )
        .map_err(|_| ApplicationFlowBindingError::Unavailable)?;
    Ok(Some(evidence))
}

fn require_provider_registration(
    binding: &ApplicationFlowBinding,
    expected: Option<
        &marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference,
    >,
) -> Result<(), ApplicationFlowBindingError> {
    let oidc = binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if oidc.provider_registration.as_ref() != expected {
        return Err(ApplicationFlowBindingError::Changed);
    }
    oidc.validate_registration(&binding.organization_id, &binding.application_id)
}

fn oidc_response(
    instance_id: String,
    binding: ApplicationFlowBinding,
) -> crate::flow_proto::BoundOidcAuthenticationResponse {
    crate::flow_proto::BoundOidcAuthenticationResponse {
        instance_id,
        flow_definition_id: binding.definition.definition_id,
        flow_definition_version: binding.definition.version,
        binding_revision: binding.revision,
        organization_id: binding.organization_id,
        application_id: binding.application_id,
        composition_instance_id: String::new(),
        composition_definition_id: String::new(),
        composition_definition_version: 0,
    }
}

async fn write_oidc_completion(
    connection: &mut sqlx::PgConnection,
    completed: &FlowInstanceRecord,
) -> Result<(), ApplicationFlowBindingError> {
    validate_instance_record(completed)?;
    let changed = bind_instance_write(
        "UPDATE flow_service.flow_instances SET flow_definition_id=$2, organization_id=$3, \
         status=$4, current_step_id=$5, context=$6, step_history=$7, state_history=$8, \
         subject_id=$9, subject_type=$10, external_reference=$11, application_flow_key_hash=$12, \
         started_at=$13, completed_at=$14, expires_at=$15, result=$16, error=$17, \
         created_at=$18, updated_at=$19 WHERE id=$1 AND status='in_progress' \
         AND organization_id=$3 AND flow_definition_id=$2 AND expires_at > clock_timestamp() \
         AND context::jsonb->'_marty_oidc_authentication_v1' = $6::jsonb->'_marty_oidc_authentication_v1'",
        completed,
    )?.execute(connection).await.map_err(storage)?.rows_affected();
    if changed != 1 {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(())
}

async fn consume_locked_oidc(
    connection: &mut sqlx::PgConnection,
    mut instance: FlowInstanceRecord,
    binding: ApplicationFlowBinding,
    mut admission: OidcAdmission,
    now: OffsetDateTime,
) -> Result<crate::flow_proto::BoundOidcAuthenticationResponse, ApplicationFlowBindingError> {
    admission.consumed_at = Some(now);
    instance.context[OIDC_CONTEXT] = serde_json::json!(admission);
    let changed = sqlx::query("UPDATE flow_service.flow_instances SET context=$2,updated_at=$3 WHERE id=$1 AND status='completed' AND expires_at > clock_timestamp()")
        .bind(&instance.id).bind(&instance.context).bind(now).execute(connection).await.map_err(storage)?.rows_affected();
    if changed != 1 {
        return Err(ApplicationFlowBindingError::Changed);
    }
    Ok(oidc_response(instance.id, binding))
}

pub(super) async fn database_time(
    connection: &mut sqlx::PgConnection,
) -> Result<OffsetDateTime, RepositoryError> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(connection)
        .await
        .map_err(storage)
}

pub(super) async fn locked_binding(
    connection: &mut sqlx::PgConnection,
    organization_id: &str,
    application_id: &str,
) -> Result<Option<ApplicationFlowBinding>, RepositoryError> {
    sqlx::query("SELECT * FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2 FOR SHARE")
        .bind(organization_id).bind(application_id).fetch_optional(connection).await.map_err(storage)?
        .map(|row| binding_from_row(&row)).transpose()
}

async fn locked_oidc_instance(
    connection: &mut sqlx::PgConnection,
    found: &FlowInstanceRecord,
) -> Result<
    (
        FlowInstanceRecord,
        ApplicationFlowBinding,
        FlowDefinitionRecord,
        OffsetDateTime,
    ),
    ApplicationFlowBindingError,
> {
    let admitted = OidcAdmission::from_instance(found)?;
    let selected = super::oidc_selection::locked_selection(
        connection,
        &found.organization_id,
        &admitted.application_id,
    )
    .await?;
    let binding = selected.binding;
    let definition = binding.definition_snapshot.clone();
    let instance = sqlx::query(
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
    OidcAdmission::from_instance(&instance)?.validate_binding(&instance, &binding)?;
    let now = database_time(connection).await?;
    if instance.expires_at.is_none_or(|expiry| expiry <= now) {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    Ok((instance, binding, definition, now))
}

pub(super) async fn validate_start(
    connection: &mut sqlx::PgConnection,
    prepared: &crate::application_binding::PreparedBoundVerification,
) -> Result<(), RepositoryError> {
    // Lock in the same order as updates: definition, then application binding.
    let definition = locked_definition(connection, &prepared.binding.definition)
        .await?
        .ok_or_else(|| record("bound verification definition unavailable"))?;
    let current = sqlx::query("SELECT * FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2 FOR SHARE")
        .bind(&prepared.binding.organization_id).bind(&prepared.binding.application_id)
        .fetch_optional(&mut *connection).await.map_err(storage)?
        .map(|row| binding_from_row(&row)).transpose()?;
    if current.as_ref() != Some(&prepared.binding) {
        return Err(record("application Flow binding changed"));
    }
    prepared
        .binding
        .validate_selection(
            &prepared.binding.organization_id,
            &prepared.binding.application_id,
            &definition,
        )
        .map_err(|_| record("bound verification definition changed"))?;
    let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await
        .map_err(storage)?;
    if prepared
        .verification
        .instance
        .expires_at
        .is_none_or(|expiry| expiry <= now)
        || prepared.verification.instance.organization_id != prepared.binding.organization_id
        || prepared.verification.instance.flow_definition_id
            != prepared.binding.definition.definition_id
    {
        return Err(record("bound verification expired or mismatched"));
    }
    Ok(())
}

pub(super) async fn locked_definition(
    connection: &mut sqlx::PgConnection,
    binding: &VerificationDefinitionBinding,
) -> Result<Option<FlowDefinitionRecord>, RepositoryError> {
    sqlx::query(
        "SELECT * FROM flow_service.flow_definitions WHERE id=$1 AND organization_id=$2 FOR SHARE",
    )
    .bind(&binding.definition_id)
    .bind(&binding.organization_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(storage)?
    .map(|row| definition_from_row(&row))
    .transpose()
}

pub(super) fn binding_from_row(row: &PgRow) -> Result<ApplicationFlowBinding, RepositoryError> {
    let organization_id: String = row.try_get("organization_id").map_err(storage)?;
    let definition_snapshot: Value = row.try_get("definition_snapshot").map_err(storage)?;
    Ok(ApplicationFlowBinding {
        definition: VerificationDefinitionBinding {
            organization_id: organization_id.clone(),
            definition_id: row.try_get("definition_id").map_err(storage)?,
            version: u32::try_from(
                row.try_get::<i32, _>("definition_version")
                    .map_err(storage)?,
            )
            .map_err(number_storage)?,
        },
        organization_id,
        application_id: row.try_get("application_id").map_err(storage)?,
        issuer_did: row.try_get("issuer_did").map_err(storage)?,
        oidc: row
            .try_get::<Option<Value>, _>("oidc_configuration")
            .map_err(storage)?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| record("OIDC application configuration"))?,
        policy_configuration_digest: row
            .try_get("policy_configuration_digest")
            .map_err(storage)?,
        account_policy: row.try_get("account_policy").map_err(storage)?,
        enabled: row.try_get("enabled").map_err(storage)?,
        revision: u64::try_from(row.try_get::<i64, _>("revision").map_err(storage)?)
            .map_err(number_storage)?,
        updated_at: row.try_get("updated_at").map_err(storage)?,
        definition_snapshot: serde_json::from_value(definition_snapshot)
            .map_err(|_| record("application definition snapshot"))?,
        dependency_configuration_digest: row
            .try_get("dependency_configuration_digest")
            .map_err(storage)?,
        composition_definition_snapshot: row
            .try_get::<Option<Value>, _>("composition_definition_snapshot")
            .map_err(storage)?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| record("composition definition snapshot"))?,
    })
}

pub(super) async fn write_application_flow_binding(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    binding: &ApplicationFlowBinding,
    expected_revision: u64,
) -> Result<bool, RepositoryError> {
    if binding.enabled {
        match super::oidc_selection::lock_binding_write(transaction, binding).await {
            Ok(()) => {}
            Err(ApplicationFlowBindingError::Repository(error)) => return Err(error),
            Err(_) => return Ok(false),
        }
    }
    if binding.revision
        != expected_revision
            .checked_add(1)
            .ok_or_else(|| record("application binding revision"))?
    {
        return Err(record("application binding revision"));
    }
    // Compare-and-swap includes the absent-row case. A stale update can
    // never silently create a binding after another operator removed it.
    let changed = if expected_revision == 0 {
        sqlx::query("INSERT INTO flow_service.application_flow_bindings \
            (organization_id,application_id,definition_id,definition_version,definition_snapshot,issuer_did,policy_configuration_digest,account_policy,enabled,revision,updated_at,dependency_configuration_digest,oidc_configuration,composition_definition_snapshot) \
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING")
    } else {
        sqlx::query("UPDATE flow_service.application_flow_bindings SET definition_id=$3,definition_version=$4,definition_snapshot=$5,issuer_did=$6,policy_configuration_digest=$7,account_policy=$8,enabled=$9,revision=$10,updated_at=$11,dependency_configuration_digest=$12,oidc_configuration=$13,composition_definition_snapshot=$14 \
            WHERE organization_id=$1 AND application_id=$2 AND revision=$10-1")
    };
    let changed = changed
        .bind(&binding.organization_id)
        .bind(&binding.application_id)
        .bind(&binding.definition.definition_id)
        .bind(i32::try_from(binding.definition.version).map_err(number_storage)?)
        .bind(json(&binding.definition_snapshot)?)
        .bind(&binding.issuer_did)
        .bind(&binding.policy_configuration_digest)
        .bind(&binding.account_policy)
        .bind(binding.enabled)
        .bind(i64::try_from(binding.revision).map_err(number_storage)?)
        .bind(binding.updated_at)
        .bind(&binding.dependency_configuration_digest)
        .bind(binding.oidc.as_ref().map(json).transpose()?)
        .bind(
            binding
                .composition_definition_snapshot
                .as_ref()
                .map(json)
                .transpose()?,
        )
        .execute(&mut **transaction)
        .await
        .map_err(storage)?
        .rows_affected()
        == 1;
    Ok(changed)
}
