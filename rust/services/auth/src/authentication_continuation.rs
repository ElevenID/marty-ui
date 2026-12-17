//! Cookie-bound, pre-session continuation for a composed authentication Flow.
//! Upstream protocol proof is retained only in Auth's existing private cache;
//! credential and approval outcomes remain owned and consumed by Flow.

use super::*;
use crate::{
    ManagedOidcCompositionContext, ManagedOidcCompositionOperation, ManagedOidcCompositionProgress,
    ManagedOidcCompositionReference, ManagedOidcCompositionStatus, NativeAuthenticationEvidence,
    OidcUserInfo,
};
use marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

pub enum AuthCallbackOutcome {
    Authenticated(Box<HandleCallbackResult>),
    Continue(AuthenticationContinuationIssued),
}

impl AuthCallbackOutcome {
    pub(crate) fn authenticated(result: HandleCallbackResult) -> Self {
        Self::Authenticated(Box::new(result))
    }
}

// No Debug: the continuation secret is a short-lived browser capability.
pub struct AuthenticationContinuationIssued {
    pub cookie_secret: String,
    pub redirect_uri: String,
    pub expires_at: OffsetDateTime,
}

pub(super) fn completed_callback(
    outcome: AuthCallbackOutcome,
) -> Result<HandleCallbackResult, AuthApplicationError> {
    match outcome {
        AuthCallbackOutcome::Authenticated(result) => Ok(*result),
        AuthCallbackOutcome::Continue(_) => Err(port(
            "continue authentication",
            continuation_error("authentication_continuation_required"),
        )),
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingAuthentication {
    pub scope: ManagedOidcCompositionContext,
    pub definition: ManagedOidcCompositionReference,
    pub provider_registration: OidcProviderRegistrationReference,
    pub provider_subject: String,
    pub id_token_claims: Value,
    pub id_token: Option<String>,
    pub refresh_token: Option<String>,
    pub native_authentication: Option<NativeAuthenticationEvidence>,
    pub redirect_uri: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub expires_at: OffsetDateTime,
}

fn continuation_error(code: &'static str) -> PortError {
    PortError::new(
        code,
        "Authentication cannot continue; return to sign-in and start again",
    )
}

fn cache_key(secret: &str) -> Result<String, PortError> {
    if !(32..=128).contains(&secret.len())
        || !secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(continuation_error("authentication_continuation_missing"));
    }
    Ok(format!(
        "auth-composition:{:x}",
        Sha256::digest(secret.as_bytes())
    ))
}

fn cache_now(now: OffsetDateTime) -> Result<u64, PortError> {
    u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))
        .map_err(|_| continuation_error("authentication_continuation_unavailable"))
}

fn decode(bytes: &[u8]) -> Result<PendingAuthentication, PortError> {
    if bytes.is_empty() || bytes.len() > 262_144 {
        return Err(continuation_error(
            "authentication_continuation_unavailable",
        ));
    }
    serde_json::from_slice(bytes)
        .map_err(|_| continuation_error("authentication_continuation_unavailable"))
}

fn progress_matches(
    pending: &PendingAuthentication,
    progress: &ManagedOidcCompositionProgress,
) -> bool {
    progress.definition == pending.definition
        && !progress.instance_id.is_empty()
        && (pending.scope.composition_instance_id.is_empty()
            || progress.instance_id == pending.scope.composition_instance_id)
        && progress.expires_at > pending.created_at
}

impl AuthApplication {
    fn continuation_store(&self) -> Result<&dyn mmf_data::CacheStore, PortError> {
        self.continuation_cache
            .as_deref()
            .ok_or_else(|| continuation_error("authentication_continuation_unavailable"))
    }

    pub(super) async fn begin_authentication_continuation(
        &self,
        mut pending: PendingAuthentication,
        now: OffsetDateTime,
    ) -> Result<AuthenticationContinuationIssued, PortError> {
        pending.definition.validate()?;
        pending
            .provider_registration
            .validate()
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?;
        pending
            .scope
            .authentication
            .validate(&pending.scope.context)?;
        if pending.scope.authentication.composition.is_some()
            || self.provider_registration.as_ref() != Some(&pending.provider_registration)
            || self.provider_composition.as_ref() != Some(&pending.definition)
        {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        let cache = self.continuation_store()?;
        let progress = self
            .managed_authentication
            .composition_progress(ManagedOidcCompositionOperation::Start, &pending.scope)
            .await?;
        if !progress_matches(&pending, &progress) {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        pending.scope.composition_instance_id = progress.instance_id;
        pending.expires_at = pending.expires_at.min(progress.expires_at);
        // Waiting never extends the already verified ID token's lifetime.
        let token_expiry = pending
            .id_token_claims
            .get("exp")
            .and_then(Value::as_i64)
            .and_then(|value| OffsetDateTime::from_unix_timestamp(value).ok())
            .ok_or_else(|| continuation_error("authentication_continuation_unavailable"))?;
        pending.expires_at = pending.expires_at.min(token_expiry);
        if pending.expires_at <= now {
            return Err(continuation_error("authentication_continuation_expired"));
        }
        let cookie_secret = random_urlsafe_token(32);
        let key = cache_key(&cookie_secret)?;
        let encoded = serde_json::to_vec(&pending)
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?;
        if encoded.len() > 262_144 {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        let ttl = u64::try_from((pending.expires_at - now).whole_seconds())
            .unwrap_or(0)
            .saturating_add(1);
        if !cache
            .set_if_absent(&key, encoded, Some(ttl), cache_now(now)?)
            .await
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?
        {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        Ok(AuthenticationContinuationIssued {
            cookie_secret,
            redirect_uri: pending.redirect_uri,
            expires_at: pending.expires_at,
        })
    }

    async fn load_continuation(
        &self,
        secret: &str,
        now: OffsetDateTime,
    ) -> Result<PendingAuthentication, PortError> {
        let raw = self
            .continuation_store()?
            .get(&cache_key(secret)?, cache_now(now)?)
            .await
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?
            .ok_or_else(|| continuation_error("authentication_continuation_missing"))?;
        let pending = decode(&raw)?;
        if pending.created_at > now
            || pending.expires_at <= now
            || pending.expires_at - pending.created_at > Duration::minutes(15)
        {
            return Err(continuation_error("authentication_continuation_expired"));
        }
        Ok(pending)
    }

    fn continuation_application(&self, pending: &PendingAuthentication) -> Result<Self, PortError> {
        pending.definition.validate()?;
        let mut selected = self
            .select_provider_reference(Some(&pending.provider_registration))
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?;
        if selected.authentication_context != pending.scope.context
            || selected.oidc.external_issuer() != pending.scope.external_issuer.as_deref()
            || pending.scope.authentication.composition.is_some()
            || pending.scope.composition_instance_id.is_empty()
        {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        selected.provider_composition = Some(pending.definition.clone());
        selected.provider_binding_revision = Some(pending.scope.authentication.binding_revision);
        Ok(selected)
    }

    async fn continuation_member(
        &self,
        pending: &PendingAuthentication,
    ) -> Result<OidcUserInfo, PortError> {
        let scope = &pending.scope;
        let member = self
            .principals
            .resolve_existing_principal(&scope.context.organization_id, &scope.principal_id)
            .await?
            .filter(|member| {
                member.sub == scope.principal_id
                    && member.organization_id.as_deref()
                        == Some(scope.context.organization_id.as_str())
                    && !member.email.trim().is_empty()
            })
            .ok_or_else(|| continuation_error("authentication_continuation_denied"))?;
        if let Some(issuer) = &scope.external_issuer {
            let principal = self
                .principals
                .resolve_external_subject(
                    &scope.context.organization_id,
                    issuer,
                    &pending.provider_subject,
                )
                .await?;
            if principal.as_deref() != Some(scope.principal_id.as_str()) {
                return Err(continuation_error("authentication_continuation_denied"));
            }
        } else if pending.provider_subject != scope.principal_id {
            return Err(continuation_error("authentication_continuation_denied"));
        }
        Ok(member)
    }

    pub async fn authentication_continuation_progress(
        &self,
        secret: &str,
        advance: bool,
        now: OffsetDateTime,
    ) -> Result<Value, PortError> {
        let pending = self.load_continuation(secret, now).await?;
        let application = self.continuation_application(&pending)?;
        application.continuation_member(&pending).await?;
        let progress = application
            .managed_authentication
            .composition_progress(
                if advance {
                    ManagedOidcCompositionOperation::Advance
                } else {
                    ManagedOidcCompositionOperation::Read
                },
                &pending.scope,
            )
            .await?;
        if !progress_matches(&pending, &progress) {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        let expires_at = pending.expires_at.min(progress.expires_at);
        let status = if expires_at <= now {
            "expired"
        } else {
            match progress.status {
                ManagedOidcCompositionStatus::AwaitingCredential => "credential_required",
                ManagedOidcCompositionStatus::AwaitingApproval => "awaiting_approval",
                ManagedOidcCompositionStatus::Completed => "ready",
                ManagedOidcCompositionStatus::Expired => "expired",
                ManagedOidcCompositionStatus::Consumed
                | ManagedOidcCompositionStatus::Rejected
                | ManagedOidcCompositionStatus::Cancelled => "denied",
            }
        };
        let credential = status == "credential_required";
        Ok(json!({
            "schema_version":1, "status":status,
            "expires_at_unix_ms":marty_service_contracts::utc_timestamp::unix_millis(expires_at),
            "authorization_url":if credential { progress.authorization_url } else { None },
            "verification_session_id":if credential { progress.verification_session_id } else { None },
        }))
    }

    pub async fn cancel_authentication_continuation(
        &self,
        secret: &str,
        now: OffsetDateTime,
    ) -> Result<(), PortError> {
        let raw = self
            .continuation_store()?
            .take(&cache_key(secret)?, cache_now(now)?)
            .await
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?;
        let Some(raw) = raw else {
            return Ok(());
        };
        let pending = decode(&raw)?;
        let application = self.continuation_application(&pending)?;
        // The local browser capability is destroyed even if Flow is unavailable.
        // The bound parent then remains unusable and expires at its original time.
        application
            .managed_authentication
            .composition_progress(ManagedOidcCompositionOperation::Cancel, &pending.scope)
            .await?;
        Ok(())
    }

    pub async fn finish_authentication_continuation(
        &self,
        secret: &str,
        now: OffsetDateTime,
    ) -> Result<HandleCallbackResult, PortError> {
        let pending = self.load_continuation(secret, now).await?;
        let application = self.continuation_application(&pending)?;
        let progress = application
            .managed_authentication
            .composition_progress(ManagedOidcCompositionOperation::Read, &pending.scope)
            .await?;
        if !progress_matches(&pending, &progress)
            || progress.status != ManagedOidcCompositionStatus::Completed
            || progress.expires_at <= now
        {
            return Err(continuation_error("authentication_continuation_not_ready"));
        }
        let proof_deadline = pending.expires_at.min(progress.expires_at);
        application.continuation_member(&pending).await?;
        // Claim the browser capability once. Uncertain final outcomes require a
        // new sign-in; a retry cannot mint another application session.
        let raw = self
            .continuation_store()?
            .take(&cache_key(secret)?, cache_now(now)?)
            .await
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?
            .ok_or_else(|| continuation_error("authentication_continuation_missing"))?;
        let claimed = decode(&raw)?;
        if claimed.scope.composition_instance_id != pending.scope.composition_instance_id
            || claimed.provider_registration != pending.provider_registration
        {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        let managed = application
            .managed_authentication
            .consume_composition(&pending.scope)
            .await?;
        let mut base = managed.clone();
        let composition = base
            .composition
            .take()
            .ok_or_else(|| continuation_error("authentication_continuation_unavailable"))?;
        if base != pending.scope.authentication
            || composition.definition != pending.definition
            || composition.instance_id != pending.scope.composition_instance_id
        {
            return Err(continuation_error(
                "authentication_continuation_unavailable",
            ));
        }
        let member = application.continuation_member(&pending).await?;
        let binding_current = application
            .managed_authentication
            .validate_binding(
                &pending.scope.context,
                pending.scope.external_issuer.as_deref(),
                &managed,
            )
            .await?;
        let issued_at = OffsetDateTime::now_utc();
        if !binding_current || issued_at >= proof_deadline {
            return Err(continuation_error("authentication_continuation_denied"));
        }
        let mut session = Session::create(SessionSpec {
            user: credential_user_from_member(&member),
            ttl_seconds: application.session_ttl_seconds,
            now: issued_at,
            ip_address: pending.ip_address,
            user_agent: pending.user_agent,
            id_token: pending.id_token,
            refresh_token: pending.refresh_token,
            oidc_claims: Some(pending.id_token_claims),
        });
        session.provider_registration = Some(pending.provider_registration);
        session.managed_authentication = Some(managed);
        session.native_authentication = pending.native_authentication;
        application.sessions.save(&session).await?;
        application
            .publish_login_events(&session)
            .await
            .map_err(|_| continuation_error("authentication_continuation_unavailable"))?;
        let audit_warning = if let Some(audit) = &application.audit {
            audit
                .record_authentication(&session, "oidc_composed")
                .await
                .err()
        } else {
            None
        };
        Ok(HandleCallbackResult {
            session,
            redirect_uri: pending.redirect_uri,
            audit_warning,
        })
    }
}
