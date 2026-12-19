//! Durable issuer grants. All selection locks precede the original instance
//! and grant locks; this path never updates or consumes the Auth-owned receipt.
use marty_verification::flow::FlowInstanceStatus;
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::oidc_authentication::{digest, require_active_member, OidcAdmission};
use crate::oidc_issuer::{AuthorizeOidcIssuer, OidcIssuerGrantResponse};
use crate::{
    ApplicationFlowBinding, ApplicationFlowBindingError, FlowInstanceRecord, FlowProviderRegistry,
};

use super::{instance_from_row, storage, PostgresFlowRepository};

struct GrantScope {
    authentication_session_digest: String,
    authenticated_client_session_digest: String,
    user_session_digest: String,
    nonce_digest: String,
    base_completion_digest: String,
    scope_digest: String,
    provider_registration: Option<Value>,
    completed_at: OffsetDateTime,
    challenge_expires_at: OffsetDateTime,
    binding_revision: i64,
}

impl GrantScope {
    fn from_completed_base(
        input: &AuthorizeOidcIssuer,
        instance: &FlowInstanceRecord,
        binding: &ApplicationFlowBinding,
    ) -> Result<Self, ApplicationFlowBindingError> {
        let admission = OidcAdmission::from_instance(instance)?;
        let oidc = binding
            .oidc
            .as_ref()
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let authentication_session_digest = input.authentication_session_digest()?;
        let completed_at = instance
            .completed_at
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        let mut challenge_expires_at = instance
            .expires_at
            .ok_or(ApplicationFlowBindingError::Unavailable)?;
        match (&oidc.credential_method, &admission.credential_receipt) {
            (Some(_), Some(proof))
                if proof.subject == input.subject && proof.consumed_at <= completed_at =>
            {
                challenge_expires_at = challenge_expires_at.min(proof.valid_until);
            }
            (None, None) => {}
            _ => return Err(ApplicationFlowBindingError::Changed),
        }
        // OidcAdmission::validate_binding intentionally rejects consumed results.
        // Here consumption is independent: a later exact token-code retry or
        // refresh must still identify the same completed Keycloak base record.
        if instance.id != input.instance_id
            || instance.organization_id != input.organization_id
            || instance.organization_id != binding.organization_id
            || instance.flow_definition_id != binding.definition.definition_id
            || instance.status != FlowInstanceStatus::Completed
            || instance.subject_type != "principal"
            || instance.subject_id.as_deref() != Some(input.subject.as_str())
            || instance
                .result
                .as_ref()
                .and_then(|value| value["authenticated"].as_bool())
                != Some(true)
            || completed_at >= challenge_expires_at
            || admission.application_id != input.application_id
            || admission.application_id != binding.application_id
            || admission.client_id != input.client_id
            || oidc.client_id != input.client_id
            || admission.external_issuer.is_some()
            || oidc.external_issuer.is_some()
            || admission.external_subject_digest.is_some()
            || admission.binding_revision != binding.revision
            || admission.configuration_digest != binding.policy_configuration_digest
            || admission.session_digest != authentication_session_digest
            || !valid_digest(&admission.nonce_digest)
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        let authenticated_client_session_digest = input.client_session_digest()?;
        let user_session_digest = input.user_session_digest()?;
        let provider_registration = oidc
            .provider_registration
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        // Deliberately exclude consumed_at and RP assurance evidence, which Auth
        // records after the first issuer token exchange. These fields identify
        // the immutable original completion and its complete selected policy.
        let mut completion = json!({
            "schema_version":1,"instance_id":instance.id,"organization_id":instance.organization_id,
            "application_id":admission.application_id,"client_id":admission.client_id,
            "subject":input.subject,"definition":binding.definition,
            "definition_snapshot":binding.definition_snapshot,"binding_revision":binding.revision,
            "configuration_digest":binding.policy_configuration_digest,
            "dependency_configuration_digest":binding.dependency_configuration_digest,
            "provider_registration":provider_registration,"nonce_digest":admission.nonce_digest,
            "authentication_session_digest":authentication_session_digest,
            "completed_at":marty_service_contracts::utc_timestamp::format_with_offset(completed_at),
            "challenge_expires_at":marty_service_contracts::utc_timestamp::format_with_offset(challenge_expires_at),
        });
        // Keep existing native completion digests unchanged. A credential
        // method adds its exact owner-consumed receipt, subject and deadline.
        if let Some(proof) = &admission.credential_receipt {
            completion["credential_receipt"] = json!(proof);
        }
        let base_completion_digest =
            digest("marty.flow/keycloak-issuer-completion/v1", &completion)?;
        let scope_digest = digest(
            "marty.flow/keycloak-issuer-grant/v1",
            &json!({
                "base_completion_digest":base_completion_digest,
                "authenticated_client_session_digest":authenticated_client_session_digest,
                "user_session_digest":user_session_digest,
            }),
        )?;
        Ok(Self {
            authentication_session_digest,
            authenticated_client_session_digest,
            user_session_digest,
            nonce_digest: admission.nonce_digest,
            base_completion_digest,
            scope_digest,
            provider_registration,
            completed_at,
            challenge_expires_at,
            binding_revision: i64::try_from(binding.revision)
                .map_err(|_| ApplicationFlowBindingError::Invalid)?,
        })
    }

    fn matching_grant(
        &self,
        row: &PgRow,
        input: &AuthorizeOidcIssuer,
        binding: &ApplicationFlowBinding,
        now: OffsetDateTime,
    ) -> Result<Uuid, ApplicationFlowBindingError> {
        let id: Uuid = row.try_get("grant_id").map_err(storage)?;
        let created_at: OffsetDateTime = row.try_get("created_at").map_err(storage)?;
        if id.is_nil()
            || created_at < self.completed_at
            || created_at >= self.challenge_expires_at
            || created_at > now
            || row.try_get::<String, _>("instance_id").map_err(storage)? != input.instance_id
            || row
                .try_get::<String, _>("organization_id")
                .map_err(storage)?
                != input.organization_id
            || row
                .try_get::<String, _>("application_id")
                .map_err(storage)?
                != input.application_id
            || row.try_get::<String, _>("client_id").map_err(storage)? != input.client_id
            || row.try_get::<String, _>("subject_id").map_err(storage)? != input.subject
            || row
                .try_get::<String, _>("authentication_session_digest")
                .map_err(storage)?
                != self.authentication_session_digest
            || row
                .try_get::<String, _>("authenticated_client_session_digest")
                .map_err(storage)?
                != self.authenticated_client_session_digest
            || row
                .try_get::<String, _>("user_session_digest")
                .map_err(storage)?
                != self.user_session_digest
            || row.try_get::<String, _>("nonce_digest").map_err(storage)? != self.nonce_digest
            || row.try_get::<String, _>("definition_id").map_err(storage)?
                != binding.definition.definition_id
            || row
                .try_get::<i64, _>("definition_version")
                .map_err(storage)?
                != i64::from(binding.definition.version)
            || row.try_get::<i64, _>("binding_revision").map_err(storage)? != self.binding_revision
            || row
                .try_get::<String, _>("configuration_digest")
                .map_err(storage)?
                != binding.policy_configuration_digest
            || row
                .try_get::<String, _>("dependency_configuration_digest")
                .map_err(storage)?
                != binding.dependency_configuration_digest
            || row
                .try_get::<String, _>("base_completion_digest")
                .map_err(storage)?
                != self.base_completion_digest
            || row.try_get::<String, _>("scope_digest").map_err(storage)? != self.scope_digest
            || row
                .try_get::<Option<Value>, _>("provider_registration")
                .map_err(storage)?
                != self.provider_registration
            || row
                .try_get::<OffsetDateTime, _>("base_completed_at")
                .map_err(storage)?
                != self.completed_at
            || row
                .try_get::<OffsetDateTime, _>("challenge_expires_at")
                .map_err(storage)?
                != self.challenge_expires_at
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
        Ok(id)
    }
}

impl PostgresFlowRepository {
    pub(crate) async fn authorize_oidc_issuer(
        &self,
        providers: &FlowProviderRegistry,
        input: &AuthorizeOidcIssuer,
    ) -> Result<OidcIssuerGrantResponse, ApplicationFlowBindingError> {
        self.checked_oidc_issuer_grant(providers, input, None).await
    }

    pub(crate) async fn refresh_oidc_issuer(
        &self,
        providers: &FlowProviderRegistry,
        input: &AuthorizeOidcIssuer,
        grant_id: Uuid,
    ) -> Result<OidcIssuerGrantResponse, ApplicationFlowBindingError> {
        self.checked_oidc_issuer_grant(providers, input, Some(grant_id))
            .await
    }

    async fn checked_oidc_issuer_grant(
        &self,
        providers: &FlowProviderRegistry,
        input: &AuthorizeOidcIssuer,
        expected_grant: Option<Uuid>,
    ) -> Result<OidcIssuerGrantResponse, ApplicationFlowBindingError> {
        input.validate()?;
        if providers.gateway_api_key_actor.is_some() || expected_grant.is_some_and(|id| id.is_nil())
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        let mut transaction = self.pool.begin().await.map_err(storage)?;
        let binding = locked_issuer_binding(&mut transaction, input).await?;
        // Definition(s), then binding(s), then the original instance, then grant.
        // Do not call the ordinary consume helper: its one-use state and expiry
        // belong to Auth's separate callback and subsequent composition.
        let row = sqlx::query("SELECT * FROM flow_service.flow_instances WHERE id=$1 AND organization_id=$2 FOR UPDATE")
            .bind(&input.instance_id).bind(&input.organization_id).fetch_optional(&mut *transaction)
            .await.map_err(storage)?.ok_or(ApplicationFlowBindingError::Unavailable)?;
        let instance = instance_from_row(&row)?;
        let scope = GrantScope::from_completed_base(input, &instance, &binding)?;
        let existing = sqlx::query(
            "SELECT * FROM flow_service.oidc_issuer_grants WHERE instance_id=$1 FOR SHARE",
        )
        .bind(&input.instance_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(storage)?;
        if expected_grant.is_some() && existing.is_none() {
            return Err(ApplicationFlowBindingError::Unavailable);
        }

        require_active_member(providers, &input.organization_id, &input.subject).await?;
        super::oidc_credential::require_evidence(
            &mut transaction,
            Some(providers),
            &instance,
            &binding,
            &input.subject,
            expected_grant.is_none(),
        )
        .await?;
        // The remote membership lookup may cross a registry reload. Definition
        // and binding rows remain locked; reload and check their registration.
        binding.validate_selection(
            &input.organization_id,
            &input.application_id,
            &binding.definition_snapshot,
        )?;
        let now = database_time(&mut transaction).await?;
        if scope.completed_at > now
            || (expected_grant.is_none() && scope.challenge_expires_at <= now)
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        let grant_id = match existing {
            Some(row) => {
                let id = scope.matching_grant(&row, input, &binding, now)?;
                if expected_grant.is_some_and(|expected| expected != id) {
                    return Err(ApplicationFlowBindingError::Changed);
                }
                id
            }
            None => {
                let id = Uuid::new_v4();
                let row = sqlx::query(
                    "INSERT INTO flow_service.oidc_issuer_grants
                     (grant_id,instance_id,organization_id,application_id,client_id,subject_id,
                      authentication_session_digest,authenticated_client_session_digest,user_session_digest,
                      nonce_digest,definition_id,definition_version,binding_revision,configuration_digest,
                      dependency_configuration_digest,base_completion_digest,scope_digest,provider_registration,
                      base_completed_at,challenge_expires_at,created_at)
                     SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
                     WHERE clock_timestamp() < $20
                     ON CONFLICT DO NOTHING RETURNING *",
                ).bind(id).bind(&input.instance_id).bind(&input.organization_id).bind(&input.application_id)
                    .bind(&input.client_id).bind(&input.subject).bind(&scope.authentication_session_digest)
                    .bind(&scope.authenticated_client_session_digest).bind(&scope.user_session_digest)
                    .bind(&scope.nonce_digest).bind(&binding.definition.definition_id).bind(i64::from(binding.definition.version))
                    .bind(scope.binding_revision).bind(&binding.policy_configuration_digest)
                    .bind(&binding.dependency_configuration_digest).bind(&scope.base_completion_digest)
                    .bind(&scope.scope_digest).bind(&scope.provider_registration).bind(scope.completed_at)
                    .bind(scope.challenge_expires_at).bind(now)
                    .fetch_optional(&mut *transaction).await.map_err(storage)?
                    .ok_or(ApplicationFlowBindingError::Changed)?;
                scope.matching_grant(&row, input, &binding, now)?
            }
        };
        if expected_grant.is_none()
            && scope.challenge_expires_at <= database_time(&mut transaction).await?
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        transaction.commit().await.map_err(storage)?;
        Ok(OidcIssuerGrantResponse {
            grant_id: grant_id.to_string(),
            instance_id: input.instance_id.clone(),
        })
    }
}

async fn locked_issuer_binding(
    connection: &mut PgConnection,
    input: &AuthorizeOidcIssuer,
) -> Result<ApplicationFlowBinding, ApplicationFlowBindingError> {
    let selected = super::oidc_selection::locked_selection(
        connection,
        &input.organization_id,
        &input.application_id,
    )
    .await?;
    let oidc = selected
        .binding
        .oidc
        .as_ref()
        .ok_or(ApplicationFlowBindingError::Unavailable)?;
    if oidc.external_issuer.is_some() || oidc.client_id != input.client_id {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    Ok(selected.binding)
}

async fn database_time(
    connection: &mut PgConnection,
) -> Result<OffsetDateTime, ApplicationFlowBindingError> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(connection)
        .await
        .map_err(storage)
        .map_err(Into::into)
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
