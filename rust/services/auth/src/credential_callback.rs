use std::sync::Arc;

use serde_json::Value;
use thiserror::Error;

use crate::{
    credential_user_from_member, CallbackClaim, CredentialCallbackHeaders,
    CredentialLoginStateStore, CredentialStateError, CredentialVerifiedPayload,
    ManagedCredentialPrincipalResolver, PortError, Session, SessionRepository, SessionSpec,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialCallbackConfig {
    pub session_ttl_seconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialCallbackContext {
    pub nonce: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialCallbackResult {
    Completed { session_id: String },
    Denied { reason_code: String },
    AlreadyProcessed,
}

#[derive(Debug, Error)]
pub enum CredentialCallbackError {
    #[error(transparent)]
    State(#[from] CredentialStateError),
    #[error("AUTH.CREDENTIAL_CALLBACK_PORT: {0}")]
    Port(#[from] PortError),
}

pub struct CredentialCallbackApplication {
    state: Arc<CredentialLoginStateStore>,
    sessions: Arc<dyn SessionRepository>,
    principals: Arc<dyn ManagedCredentialPrincipalResolver>,
    config: CredentialCallbackConfig,
}

impl CredentialCallbackApplication {
    #[must_use]
    pub fn new(
        state: Arc<CredentialLoginStateStore>,
        sessions: Arc<dyn SessionRepository>,
        principals: Arc<dyn ManagedCredentialPrincipalResolver>,
        config: CredentialCallbackConfig,
    ) -> Self {
        Self {
            state,
            sessions,
            principals,
            config,
        }
    }

    pub async fn handle(
        &self,
        payload: &CredentialVerifiedPayload,
        headers: &CredentialCallbackHeaders,
        context: &CredentialCallbackContext,
        now: time::OffsetDateTime,
    ) -> Result<CredentialCallbackResult, CredentialCallbackError> {
        self.state.verify_callback(payload, headers, now)?;
        let now_ms = u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))
            .unwrap_or_default();
        let pending = match self
            .state
            .claim_callback(&context.nonce, payload, now_ms)
            .await?
        {
            CallbackClaim::AlreadyProcessed => {
                return Ok(CredentialCallbackResult::AlreadyProcessed);
            }
            CallbackClaim::Claimed(pending) => pending,
        };
        if payload.decision != "allow" || payload.result != "passed" {
            let reason =
                nonempty(&payload.decision_reason).unwrap_or("Credential verification failed");
            return self.deny(payload, context, reason, now_ms).await;
        }

        let organization_id = &pending.organization_id;
        let Some(subject) = payload
            .verified_claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|subject| !subject.is_empty() && subject.trim() == *subject)
        else {
            return self
                .deny(payload, context, "managed_subject_required", now_ms)
                .await;
        };
        let member = match self
            .principals
            .resolve_existing_principal(organization_id, subject)
            .await
        {
            Ok(Some(member))
                if member.sub == subject
                    && member.organization_id.as_deref() == Some(organization_id.as_str())
                    && !member.email.trim().is_empty() =>
            {
                member
            }
            Ok(_) => {
                return self
                    .deny(payload, context, "managed_principal_not_eligible", now_ms)
                    .await;
            }
            Err(_) => {
                return self
                    .deny(payload, context, "managed_principal_unavailable", now_ms)
                    .await;
            }
        };
        // The exact active membership supplies all account attributes and roles.
        // Callback claims supply only the issuer-authenticated local subject;
        // there is no email lookup, account linking, provisioning, or token exchange.
        let mut session = Session::create(SessionSpec {
            user: credential_user_from_member(&member),
            ttl_seconds: self.config.session_ttl_seconds,
            now,
            ip_address: context.ip_address.clone(),
            user_agent: context.user_agent.clone(),
            id_token: None,
            refresh_token: None,
            oidc_claims: None,
        });
        session.session_id = self
            .state
            .callback_session_id(&payload.flow_instance_id, &context.nonce)
            .to_string();
        self.sessions.save(&session).await?;
        let revocation_checked = payload
            .verified_claims
            .get("revocation_checked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let revocation_status = payload
            .verified_claims
            .get("revocation_status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        self.state
            .complete(
                &context.nonce,
                &payload.flow_instance_id,
                &session.session_id,
                revocation_checked,
                revocation_status,
                now_ms,
            )
            .await?;
        Ok(CredentialCallbackResult::Completed {
            session_id: session.session_id,
        })
    }

    async fn deny(
        &self,
        payload: &CredentialVerifiedPayload,
        context: &CredentialCallbackContext,
        reason: &str,
        now_ms: u64,
    ) -> Result<CredentialCallbackResult, CredentialCallbackError> {
        let failure = self
            .state
            .fail(&context.nonce, &payload.flow_instance_id, reason, now_ms)
            .await?;
        Ok(CredentialCallbackResult::Denied {
            reason_code: failure
                .reason_code
                .unwrap_or_else(|| "verification_failed".into()),
        })
    }
}

fn nonempty(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}
