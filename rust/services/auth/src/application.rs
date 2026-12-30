use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::Duration;

use crate::domain::{
    generate_pkce_pair, random_urlsafe_token, OidcValidatedIdentity, PasskeyEnrollmentBinding,
    PkceState, Session, SessionSpec,
};
use crate::{
    credential_user_from_member, ExternalOidcAttempt, ExternalOidcEvidence,
    ManagedAuthenticationContext, ManagedCredentialPrincipalResolver, ManagedOidcAuthentication,
    ManagedOidcAuthenticationConsumer, OidcAuthenticationFreshness, OidcProviderCapabilities,
};

#[path = "authentication_continuation.rs"]
mod continuation;
use continuation::completed_callback;
pub use continuation::{AuthCallbackOutcome, AuthenticationContinuationIssued};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {message}")]
pub struct PortError {
    pub code: String,
    pub message: String,
}

impl PortError {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Error)]
pub enum AuthApplicationError {
    #[error("invalid or expired OIDC state")]
    InvalidState,
    #[error("OIDC state has expired")]
    ExpiredState,
    #[error("OIDC nonce is missing from login state")]
    MissingNonce,
    #[error("OIDC provider did not return an access token")]
    MissingAccessToken,
    #[error("OIDC provider did not return an ID token")]
    MissingIdToken,
    #[error("passkey enrollment is unavailable for this session")]
    PasskeyEnrollmentUnavailable,
    #[error("passkey enrollment account or session changed")]
    PasskeyEnrollmentMismatch,
    #[error("{operation} failed: {source}")]
    Port {
        operation: &'static str,
        #[source]
        source: PortError,
    },
}

fn port(operation: &'static str, source: PortError) -> AuthApplicationError {
    AuthApplicationError::Port { operation, source }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitiateLoginCommand {
    pub redirect_uri: Option<String>,
    pub oidc_redirect_uri: Option<String>,
    pub ui_locales: Option<String>,
    pub reauthenticate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitiateLoginResult {
    pub authorization_url: String,
    pub state: String,
}

/// Account settings use the exact principal established by managed OIDC.
/// Wallet-only sessions do not imply a Keycloak browser session or account link.
fn keycloak_subject(session: &Session) -> Option<&str> {
    session
        .oidc_claims
        .as_ref()?
        .get("sub")?
        .as_str()
        .filter(|subject| !subject.is_empty() && *subject == session.user.user_id)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleCallbackCommand {
    pub code: String,
    pub state: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

// Intentionally no Debug: the native bearer is transient request material.
pub struct NativeCallbackCommand {
    pub callback: HandleCallbackCommand,
    pub native_access_token: String,
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HandleCallbackResult {
    pub session: Session,
    pub redirect_uri: String,
    pub audit_warning: Option<PortError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutResult {
    pub success: bool,
    pub sso_logout_url: Option<String>,
    pub audit_warning: Option<PortError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcAuthorizationRequest {
    pub state: String,
    pub code_challenge: oauth2::PkceCodeChallenge,
    pub nonce: String,
    pub redirect_uri: Option<String>,
    pub registration: bool,
    pub ui_locales: Option<String>,
    pub reauthenticate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcTokenSet {
    pub access_token: String,
    pub id_token: Option<String>,
    pub refresh_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcCodeExchange {
    pub code: String,
    pub code_verifier: String,
    pub redirect_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcLogoutRequest {
    pub id_token: Option<String>,
    pub post_logout_redirect_uri: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthEvent {
    UserAuthenticated {
        user_id: String,
        email: String,
        organization_id: Option<String>,
        ip_address: Option<String>,
    },
    SessionCreated {
        session_id: String,
        user_id: String,
        organization_id: Option<String>,
        #[serde(with = "marty_service_contracts::utc_timestamp")]
        expires_at: time::OffsetDateTime,
    },
    UserLoggedOut {
        user_id: String,
        session_id: String,
        logout_type: String,
        organization_id: Option<String>,
    },
    SessionRevoked {
        session_id: String,
        user_id: String,
        revoked_by: String,
        reason: String,
        organization_id: Option<String>,
    },
}

#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn save(&self, session: &Session) -> Result<(), PortError>;
    async fn get(&self, session_id: &str) -> Result<Option<Session>, PortError>;
    async fn delete(&self, session_id: &str) -> Result<(), PortError>;
    async fn get_by_user(&self, user_id: &str) -> Result<Vec<Session>, PortError>;
    async fn delete_all_for_user(&self, user_id: &str) -> Result<usize, PortError>;
}

#[async_trait]
pub trait PkceStateRepository: Send + Sync {
    async fn save(&self, state: &PkceState) -> Result<(), PortError>;
    async fn take(&self, state: &str) -> Result<Option<PkceState>, PortError>;
    async fn claim_native_authentication(
        &self,
        _evidence: &crate::NativeAuthenticationEvidence,
    ) -> Result<bool, PortError> {
        Err(PortError::new(
            "native_replay_store_unavailable",
            "Native authentication replay protection is unavailable",
        ))
    }
}

#[async_trait]
pub trait OidcProvider: Send + Sync {
    fn native_authentication_origin(&self) -> Option<&str> {
        None
    }

    async fn validate_native_authentication(
        &self,
        _token: &str,
        _identity: &OidcValidatedIdentity,
        _started_at: i64,
        _now: i64,
    ) -> Result<crate::NativeAuthenticationEvidence, PortError> {
        Err(PortError::new(
            "native_authentication_unsupported",
            "Native authentication is not configured",
        ))
    }

    async fn revoke_native_authentication(&self, _token: &str) -> Result<(), PortError> {
        Err(PortError::new(
            "native_authentication_unsupported",
            "Native authentication is not configured",
        ))
    }

    /// The validated issuer of this protocol adapter, when known.
    fn issuer(&self) -> Option<&str> {
        None
    }

    /// External providers are admitted by Auth before redirect, not by the
    /// Keycloak-side issuer bridge. No browser input selects this value.
    fn external_issuer(&self) -> Option<&str> {
        None
    }

    /// Provider-specific assurance must be verified from signed evidence,
    /// separately from the ID-token identity. Unsupported providers fail closed.
    async fn validate_external_assurance(
        &self,
        _identity: &OidcValidatedIdentity,
        _access_token: &str,
        _started_at: time::OffsetDateTime,
        _now: time::OffsetDateTime,
    ) -> Result<(), PortError> {
        Err(PortError::new(
            "external_authentication_assurance_unavailable",
            "External authentication has no qualified assurance verifier",
        ))
    }

    fn capabilities(&self) -> Result<OidcProviderCapabilities, PortError> {
        Err(PortError::new(
            "oidc_capabilities_unavailable",
            "OIDC provider capabilities are unavailable",
        ))
    }
    fn authentication_freshness(
        &self,
        _request: &OidcAuthorizationRequest,
    ) -> Option<OidcAuthenticationFreshness> {
        None
    }
    fn authorization_url(&self, request: &OidcAuthorizationRequest) -> Result<String, PortError>;
    fn supports_passkey_enrollment(&self) -> bool {
        false
    }
    fn passkey_enrollment_url(
        &self,
        _request: &OidcAuthorizationRequest,
        _id_token_hint: &str,
    ) -> Result<String, PortError> {
        Err(PortError::new(
            "passkey_enrollment_unsupported",
            "Provider does not support native passkey enrollment",
        ))
    }
    async fn exchange_code(&self, request: &OidcCodeExchange) -> Result<OidcTokenSet, PortError>;
    async fn validate_tokens(
        &self,
        id_token: &str,
        access_token: &str,
        expected_nonce: &str,
    ) -> Result<OidcValidatedIdentity, PortError>;
    fn logout_url(&self, request: &OidcLogoutRequest) -> Result<Option<String>, PortError>;
}

#[async_trait]
pub trait AuthEventPublisher: Send + Sync {
    async fn publish(&self, event: &AuthEvent) -> Result<(), PortError>;
}

#[async_trait]
pub trait AuthAuditSink: Send + Sync {
    async fn record_authentication(
        &self,
        session: &Session,
        authentication_method: &str,
    ) -> Result<(), PortError>;
    async fn record_logout(&self, session: &Session) -> Result<(), PortError>;
}

#[derive(Clone)]
pub struct AuthApplication {
    passkeys_enabled: bool,
    sessions: Arc<dyn SessionRepository>,
    pkce_states: Arc<dyn PkceStateRepository>,
    oidc: Arc<dyn OidcProvider>,
    provider_registry: Option<Arc<crate::RegisteredOidcProviders>>,
    provider_registration:
        Option<marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference>,
    provider_metadata:
        Option<marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationMetadata>,
    provider_redirect_uri: Option<String>,
    provider_assurance: Option<marty_service_contracts::oidc_assurance::OidcRelyingPartyAssurance>,
    provider_composition: Option<crate::ManagedOidcCompositionReference>,
    provider_binding_revision: Option<u64>,
    continuation_cache: Option<Arc<dyn mmf_data::CacheStore>>,
    managed_authentication: Arc<dyn ManagedOidcAuthenticationConsumer>,
    principals: Arc<dyn ManagedCredentialPrincipalResolver>,
    authentication_context: ManagedAuthenticationContext,
    credential_login_organization_id: String,
    events: Arc<dyn AuthEventPublisher>,
    audit: Option<Arc<dyn AuthAuditSink>>,
    session_ttl_seconds: i64,
    post_logout_redirect_uri: String,
}

#[derive(Clone)]
pub struct AuthApplicationPorts {
    pub sessions: Arc<dyn SessionRepository>,
    pub pkce_states: Arc<dyn PkceStateRepository>,
    pub oidc: Arc<dyn OidcProvider>,
    pub managed_authentication: Arc<dyn ManagedOidcAuthenticationConsumer>,
    pub principals: Arc<dyn ManagedCredentialPrincipalResolver>,
    pub events: Arc<dyn AuthEventPublisher>,
    pub audit: Option<Arc<dyn AuthAuditSink>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthApplicationConfig {
    pub authentication_context: ManagedAuthenticationContext,
    pub passkeys_enabled: bool,
    pub session_ttl_seconds: i64,
    pub post_logout_redirect_uri: String,
}

impl AuthApplication {
    #[must_use]
    pub fn with_provider_registry(
        mut self,
        registry: Option<Arc<crate::RegisteredOidcProviders>>,
    ) -> Self {
        self.provider_registry = registry;
        self
    }

    /// Credential login may use a separately configured tenant. Session
    /// validation must keep that deployment-owned scope instead of selecting
    /// an organization from cached account attributes.
    #[must_use]
    pub fn with_credential_login_organization(mut self, organization_id: String) -> Self {
        self.credential_login_organization_id = organization_id;
        self
    }

    #[must_use]
    pub fn with_continuation_cache(mut self, cache: Arc<dyn mmf_data::CacheStore>) -> Self {
        self.continuation_cache = Some(cache);
        self
    }

    fn select_provider_reference(
        &self,
        reference: Option<
            &marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference,
        >,
    ) -> Result<Self, AuthApplicationError> {
        match (&self.provider_registry, reference) {
            (Some(registry), Some(reference)) => {
                let selected = registry
                    .resolve_reference(
                        &self.authentication_context.organization_id,
                        &self.authentication_context.application_id,
                        reference,
                    )
                    .map_err(|error| port("resolve registered OIDC provider", error))?;
                let mut application = self.clone();
                application.oidc = selected.provider;
                application.authentication_context.client_id =
                    selected.registration.client_id.clone();
                application.managed_authentication = self
                    .managed_authentication
                    .for_provider_registration(reference)
                    .map_err(|error| port("bind registered OIDC provider", error))?;
                application.passkeys_enabled &= selected.registration.qualified_capabilities.contains(
                    &marty_service_contracts::oidc_provider_registry::QualifiedOidcCapability::KeycloakPasskeyEnrollment,
                );
                application.provider_registration = Some(reference.clone());
                application.provider_metadata = Some(selected.registration);
                application.provider_redirect_uri = Some(selected.redirect_uri);
                application.provider_registry = None;
                Ok(application)
            }
            (None, reference) if self.provider_registration.as_ref() == reference => {
                Ok(self.clone())
            }
            _ => Err(AuthApplicationError::InvalidState),
        }
    }

    async fn select_current_provider(&self) -> Result<Self, AuthApplicationError> {
        let Some(registry) = &self.provider_registry else {
            return Ok(self.clone());
        };
        let selection = self
            .managed_authentication
            .resolve_provider(&self.authentication_context)
            .await
            .map_err(|error| port("resolve bound OIDC provider", error))?;
        if selection.organization_id != self.authentication_context.organization_id
            || selection.application_id != self.authentication_context.application_id
            || selection.binding_revision == 0
        {
            return Err(AuthApplicationError::InvalidState);
        }
        registry
            .resolve_selection(&selection)
            .map_err(|error| port("validate bound OIDC provider", error))?;
        let mut selected =
            self.select_provider_reference(Some(&selection.provider_registration))?;
        selected.provider_assurance = selection.assurance;
        if let Some(composition) = &selection.composition {
            composition
                .validate()
                .map_err(|error| port("select authentication composition", error))?;
        }
        selected.provider_composition = selection.composition;
        selected.provider_binding_revision = Some(selection.binding_revision);
        Ok(selected)
    }

    fn assured_consumer(
        &self,
        identity: &OidcValidatedIdentity,
        native: Option<&crate::NativeAuthenticationEvidence>,
        nonce: &str,
        started_at: time::OffsetDateTime,
        now: time::OffsetDateTime,
    ) -> Result<Arc<dyn ManagedOidcAuthenticationConsumer>, AuthApplicationError> {
        let Some(policy) = &self.provider_assurance else {
            return Ok(self.managed_authentication.clone());
        };
        let evidence = crate::oidc_assurance::verified_relying_party_assurance(
            policy, identity, native, nonce, started_at, now,
        )
        .map_err(|error| port("verify relying-party assurance", error))?;
        self.managed_authentication
            .with_assurance_evidence(&evidence)
            .map_err(|error| port("attest relying-party assurance", error))
    }

    pub async fn current_provider_capabilities(
        &self,
    ) -> Result<OidcProviderCapabilities, PortError> {
        self.select_current_provider()
            .await
            .map_err(|_| {
                PortError::new(
                    "oidc_provider_unavailable",
                    "The application's registered authentication provider is unavailable",
                )
            })?
            .provider_capabilities()
    }

    pub fn native_authentication_origin_allowed(&self, origin: &str) -> bool {
        match &self.provider_registry {
            Some(registry) => registry.native_origin_allowed(
                &self.authentication_context.organization_id,
                &self.authentication_context.application_id,
                origin,
            ),
            None => self.native_authentication_origin() == Some(origin),
        }
    }

    pub fn native_authentication_enabled(&self) -> bool {
        match &self.provider_registry {
            Some(registry) => registry.has_native_provider(
                &self.authentication_context.organization_id,
                &self.authentication_context.application_id,
            ),
            None => self.native_authentication_origin().is_some(),
        }
    }

    pub fn native_authentication_origin(&self) -> Option<&str> {
        self.oidc.native_authentication_origin()
    }

    pub fn provider_capabilities(&self) -> Result<OidcProviderCapabilities, PortError> {
        let mut capabilities = self.oidc.capabilities()?;
        capabilities.passkey_enrollment_supported &= self.passkeys_enabled;
        if let Some(metadata) = &self.provider_metadata {
            capabilities.provider_name = metadata.display_name.clone();
            capabilities.provider_logout_supported &= metadata.qualified_capabilities.contains(
                &marty_service_contracts::oidc_provider_registry::QualifiedOidcCapability::ProviderLogout,
            );
        }
        Ok(capabilities)
    }

    #[must_use]
    pub fn new(ports: AuthApplicationPorts, config: AuthApplicationConfig) -> Self {
        Self {
            passkeys_enabled: config.passkeys_enabled,
            sessions: ports.sessions,
            pkce_states: ports.pkce_states,
            oidc: ports.oidc,
            provider_registry: None,
            provider_registration: None,
            provider_metadata: None,
            provider_redirect_uri: None,
            provider_assurance: None,
            provider_composition: None,
            provider_binding_revision: None,
            continuation_cache: None,
            managed_authentication: ports.managed_authentication,
            principals: ports.principals,
            credential_login_organization_id: config.authentication_context.organization_id.clone(),
            authentication_context: config.authentication_context,
            events: ports.events,
            audit: ports.audit,
            session_ttl_seconds: config.session_ttl_seconds,
            post_logout_redirect_uri: config.post_logout_redirect_uri,
        }
    }

    pub async fn initiate_login(
        &self,
        command: InitiateLoginCommand,
        now: time::OffsetDateTime,
    ) -> Result<InitiateLoginResult, AuthApplicationError> {
        self.select_current_provider()
            .await?
            .initiate(command, false, None, now)
            .await
    }

    pub async fn initiate_registration(
        &self,
        command: InitiateLoginCommand,
        now: time::OffsetDateTime,
    ) -> Result<InitiateLoginResult, AuthApplicationError> {
        let _ = (command, now);
        Err(port(
            "start registration",
            PortError::new(
                "oidc_registration_unsupported",
                "Authentication requires an existing organization member; use the organization enrollment process",
            ),
        ))
    }

    #[must_use]
    pub fn passkey_enrollment_available(&self, session: &Session) -> bool {
        if self.provider_registry.is_some() {
            return self
                .select_provider_reference(session.provider_registration.as_ref())
                .is_ok_and(|selected| selected.passkey_enrollment_available(session));
        }
        self.passkeys_enabled
            && self.oidc.external_issuer().is_none()
            && self.oidc.supports_passkey_enrollment()
            && session
                .user
                .impersonation
                .as_ref()
                .is_none_or(|context| !context.active)
            && keycloak_subject(session).is_some()
            && session
                .id_token
                .as_ref()
                .is_some_and(|token| !token.is_empty())
            && session
                .managed_authentication
                .as_ref()
                .is_some_and(|managed| managed.validate(&self.authentication_context).is_ok())
    }

    pub async fn initiate_passkey_enrollment(
        &self,
        session_id: &str,
        command: InitiateLoginCommand,
        now: time::OffsetDateTime,
    ) -> Result<InitiateLoginResult, AuthApplicationError> {
        let session = self
            .validate_session(session_id, now)
            .await?
            .filter(|session| self.passkey_enrollment_available(session))
            .ok_or(AuthApplicationError::PasskeyEnrollmentUnavailable)?;
        let selected = self.select_current_provider().await?;
        if selected.provider_registration != session.provider_registration {
            return Err(AuthApplicationError::PasskeyEnrollmentUnavailable);
        }
        if selected.provider_binding_revision.is_some_and(|revision| {
            session
                .managed_authentication
                .as_ref()
                .is_none_or(|managed| managed.binding_revision != revision)
        }) {
            return Err(AuthApplicationError::PasskeyEnrollmentUnavailable);
        }
        selected.initiate(command, false, Some(&session), now).await
    }

    async fn initiate(
        &self,
        command: InitiateLoginCommand,
        registration: bool,
        enrollment: Option<&Session>,
        now: time::OffsetDateTime,
    ) -> Result<InitiateLoginResult, AuthApplicationError> {
        if command.oidc_redirect_uri.as_ref().is_some_and(|redirect| {
            self.provider_redirect_uri
                .as_ref()
                .is_some_and(|registered| registered != redirect)
        }) {
            return Err(AuthApplicationError::InvalidState);
        }
        let pkce = generate_pkce_pair();
        let state = random_urlsafe_token(32);
        let nonce = random_urlsafe_token(32);
        let mut stored = PkceState {
            state: state.clone(),
            code_verifier: pkce.verifier,
            redirect_uri: command.redirect_uri.unwrap_or_else(|| "/".to_owned()),
            oidc_redirect_uri: command.oidc_redirect_uri.clone(),
            nonce: Some(nonce.clone()),
            authentication_freshness: None,
            authentication_context: Some(self.authentication_context.clone()),
            provider_registration: self.provider_registration.clone(),
            provider_binding_revision: self.provider_binding_revision,
            assurance: self.provider_assurance.clone(),
            composition: self.provider_composition.clone(),
            external_oidc_admission: None,
            native_proof_origin: self.oidc.native_authentication_origin().map(str::to_owned),
            passkey_enrollment: enrollment.map(|session| PasskeyEnrollmentBinding {
                session_id: session.session_id.clone(),
                subject: keycloak_subject(session).unwrap_or_default().to_owned(),
            }),
            created_at: now,
            expires_at: now + Duration::minutes(10),
        };
        let request = OidcAuthorizationRequest {
            state: state.clone(),
            code_challenge: pkce.challenge,
            nonce,
            redirect_uri: command.oidc_redirect_uri,
            registration,
            ui_locales: command.ui_locales,
            reauthenticate: command.reauthenticate || enrollment.is_some(),
        };
        stored.authentication_freshness = self.oidc.authentication_freshness(&request);
        if let Some(assurance) = &self.provider_assurance {
            let freshness = stored
                .authentication_freshness
                .as_mut()
                .ok_or(AuthApplicationError::InvalidState)?;
            if freshness.max_age_seconds != 0 {
                return Err(AuthApplicationError::InvalidState);
            }
            freshness.leeway_seconds = freshness
                .leeway_seconds
                .min(u64::from(assurance.maximum_clock_skew_seconds));
        }
        if let Some(issuer) = self.oidc.external_issuer() {
            if enrollment.is_some() || stored.authentication_freshness.is_none() {
                return Err(port(
                    "admit external authentication",
                    PortError::new(
                        "external_authentication_policy_unavailable",
                        "External OIDC requires an approved freshness policy and cannot use Keycloak account actions",
                    ),
                ));
            }
            let admission = self
                .managed_authentication
                .admit_external(&ExternalOidcAttempt {
                    context: &self.authentication_context,
                    issuer,
                    state: &request.state,
                    nonce: &request.nonce,
                })
                .await
                .map_err(|error| port("admit external authentication", error))?;
            admission
                .flow
                .validate(&self.authentication_context)
                .map_err(|error| port("admit external authentication", error))?;
            if admission.issuer != issuer
                || self
                    .provider_binding_revision
                    .is_some_and(|revision| admission.flow.binding_revision != revision)
            {
                return Err(AuthApplicationError::InvalidState);
            }
            stored.external_oidc_admission = Some(admission);
        }
        let authorization_url = if let Some(session) = enrollment {
            self.oidc
                .passkey_enrollment_url(&request, session.id_token.as_deref().unwrap_or_default())
        } else {
            self.oidc.authorization_url(&request)
        }
        .map_err(|error| port("build OIDC authorization URL", error))?;
        self.pkce_states
            .save(&stored)
            .await
            .map_err(|error| port("save OIDC state", error))?;
        Ok(InitiateLoginResult {
            authorization_url,
            state,
        })
    }

    pub async fn handle_callback(
        &self,
        command: HandleCallbackCommand,
        now: time::OffsetDateTime,
    ) -> Result<HandleCallbackResult, AuthApplicationError> {
        completed_callback(self.handle_callback_outcome(command, now).await?)
    }

    pub async fn handle_callback_outcome(
        &self,
        command: HandleCallbackCommand,
        now: time::OffsetDateTime,
    ) -> Result<AuthCallbackOutcome, AuthApplicationError> {
        self.handle_callback_with_native(command, None, now).await
    }

    pub async fn handle_native_callback(
        &self,
        command: NativeCallbackCommand,
        now: time::OffsetDateTime,
    ) -> Result<HandleCallbackResult, AuthApplicationError> {
        completed_callback(self.handle_native_callback_outcome(command, now).await?)
    }

    pub async fn handle_native_callback_outcome(
        &self,
        command: NativeCallbackCommand,
        now: time::OffsetDateTime,
    ) -> Result<AuthCallbackOutcome, AuthApplicationError> {
        self.handle_callback_with_native(
            command.callback,
            Some((command.native_access_token, command.origin)),
            now,
        )
        .await
    }

    async fn handle_callback_with_native(
        &self,
        command: HandleCallbackCommand,
        native: Option<(String, String)>,
        now: time::OffsetDateTime,
    ) -> Result<AuthCallbackOutcome, AuthApplicationError> {
        let state = self
            .pkce_states
            .take(&command.state)
            .await
            .map_err(|error| port("consume OIDC state", error))?
            .ok_or(AuthApplicationError::InvalidState)?;
        let mut selected = self.select_provider_reference(state.provider_registration.as_ref())?;
        if state.provider_registration.is_some() != state.provider_binding_revision.is_some()
            || state.provider_binding_revision == Some(0)
        {
            return Err(AuthApplicationError::InvalidState);
        }
        selected.provider_binding_revision = state.provider_binding_revision;
        if let Some(assurance) = &state.assurance {
            let metadata = selected
                .provider_metadata
                .as_ref()
                .ok_or(AuthApplicationError::InvalidState)?;
            assurance
                .validate_capabilities(&metadata.qualified_capabilities)
                .map_err(|_| AuthApplicationError::InvalidState)?;
            if state
                .authentication_freshness
                .as_ref()
                .is_none_or(|freshness| {
                    freshness.max_age_seconds != 0
                        || freshness.leeway_seconds
                            > u64::from(assurance.maximum_clock_skew_seconds)
                })
            {
                return Err(AuthApplicationError::InvalidState);
            }
        }
        selected.provider_assurance = state.assurance.clone();
        if let Some(composition) = &state.composition {
            composition
                .validate()
                .map_err(|error| port("validate authentication composition", error))?;
            if state.provider_registration.is_none() {
                return Err(AuthApplicationError::InvalidState);
            }
        }
        selected.provider_composition = state.composition.clone();
        selected
            .handle_callback_with_state(command, native, state, now)
            .await
    }

    async fn handle_callback_with_state(
        &self,
        command: HandleCallbackCommand,
        native: Option<(String, String)>,
        state: PkceState,
        now: time::OffsetDateTime,
    ) -> Result<AuthCallbackOutcome, AuthApplicationError> {
        if !state.is_valid_at(now) {
            return Err(AuthApplicationError::ExpiredState);
        }
        // Old unbound attempts and attempts started for another provider or
        // trusted application cannot fall back to a different login path.
        if state.provider_registration != self.provider_registration
            || state.oidc_redirect_uri.as_ref().is_some_and(|redirect| {
                self.provider_redirect_uri
                    .as_ref()
                    .is_some_and(|registered| registered != redirect)
            })
            || state.authentication_context.as_ref() != Some(&self.authentication_context)
            || state
                .external_oidc_admission
                .as_ref()
                .map(|admission| admission.issuer.as_str())
                != self.oidc.external_issuer()
            || (state.external_oidc_admission.is_some()
                && (state.authentication_freshness.is_none() || state.passkey_enrollment.is_some()))
        {
            return Err(AuthApplicationError::InvalidState);
        }
        let required_origin = self.oidc.native_authentication_origin();
        if state.native_proof_origin.as_deref() != required_origin
            || native.as_ref().map(|(_, origin)| origin.as_str()) != required_origin
            || (native.is_some() && state.external_oidc_admission.is_none())
        {
            return Err(port(
                "validate native proof policy",
                PortError::new(
                    "native_authentication_required",
                    "The configured native authentication callback is required",
                ),
            ));
        }
        let nonce = state
            .nonce
            .as_deref()
            .ok_or(AuthApplicationError::MissingNonce)?;
        use crate::oidc_proof::ProofFailure;
        let proof = crate::oidc_proof::verify_staged_oidc_proof(
            self.oidc.as_ref(),
            OidcCodeExchange {
                code: command.code,
                code_verifier: state.code_verifier,
                redirect_uri: state.oidc_redirect_uri,
            },
            nonce,
            state.authentication_freshness.as_ref(),
            state.created_at,
            now,
        )
        .await
        .map_err(|failure| match failure {
            ProofFailure::Exchange(error) => port("exchange OIDC code", error),
            ProofFailure::Validation(error) => port("validate OIDC tokens", error),
            ProofFailure::Proof(error) => match error.code.as_str() {
                "oidc_access_token_missing" => AuthApplicationError::MissingAccessToken,
                "oidc_id_token_missing" => AuthApplicationError::MissingIdToken,
                _ => port("verify OIDC protocol proof", error),
            },
        })?;
        let identity = proof.identity;
        let tokens = proof.tokens;
        let id_token = tokens
            .id_token
            .ok_or(AuthApplicationError::MissingIdToken)?;
        let mut native_evidence = None;
        let (principal_id, managed) = if let Some(admission) = &state.external_oidc_admission {
            admission
                .flow
                .validate(&self.authentication_context)
                .map_err(|error| port("validate external admission", error))?;
            if identity
                .id_token_claims
                .get("iss")
                .and_then(serde_json::Value::as_str)
                != Some(admission.issuer.as_str())
                || identity
                    .id_token_claims
                    .get("sub")
                    .and_then(serde_json::Value::as_str)
                    != Some(identity.user_info.sub.as_str())
                || identity.user_info.sub.trim().is_empty()
                || identity.user_info.sub.trim() != identity.user_info.sub
            {
                return Err(AuthApplicationError::InvalidState);
            }
            if let Some((token, _)) = &native {
                let evidence = self
                    .oidc
                    .validate_native_authentication(
                        token,
                        &identity,
                        state.created_at.unix_timestamp(),
                        now.unix_timestamp(),
                    )
                    .await
                    .map_err(|error| port("verify external assurance", error))?;
                if evidence.issuer != admission.issuer || evidence.subject != identity.user_info.sub
                {
                    return Err(AuthApplicationError::InvalidState);
                }
                native_evidence = Some(evidence);
            } else {
                self.oidc
                    .validate_external_assurance(
                        &identity,
                        &tokens.access_token,
                        state.created_at,
                        now,
                    )
                    .await
                    .map_err(|error| port("verify external assurance", error))?;
            }
            let principal = self
                .principals
                .resolve_external_subject(
                    &self.authentication_context.organization_id,
                    &admission.issuer,
                    &identity.user_info.sub,
                )
                .await
                .map_err(|error| port("resolve external identity link", error))?
                .filter(|id| !id.is_empty() && id.trim() == id.as_str())
                .ok_or_else(|| {
                    port(
                        "resolve external identity link",
                        PortError::new(
                            "managed_principal_unavailable",
                            "External authentication requires an explicit issuer and subject link",
                        ),
                    )
                })?;
            if let (Some(evidence), Some((token, _))) = (&native_evidence, &native) {
                if !self
                    .pkce_states
                    .claim_native_authentication(evidence)
                    .await
                    .map_err(|error| port("claim native authentication", error))?
                {
                    return Err(port(
                        "claim native authentication",
                        PortError::new(
                            "native_authentication_replayed",
                            "Native authentication was already consumed",
                        ),
                    ));
                }
                self.oidc
                    .revoke_native_authentication(token)
                    .await
                    .map_err(|error| port("revoke bootstrap provider sessions", error))?;
            }
            let completed = self
                .assured_consumer(
                    &identity,
                    native_evidence.as_ref(),
                    nonce,
                    state.created_at,
                    now,
                )?
                .complete_external(
                    &ExternalOidcAttempt {
                        context: &self.authentication_context,
                        issuer: &admission.issuer,
                        state: &state.state,
                        nonce,
                    },
                    admission,
                    &ExternalOidcEvidence {
                        external_subject: &identity.user_info.sub,
                        principal_id: &principal,
                    },
                )
                .await
                .map_err(|error| port("complete external authentication", error))?;
            if completed != admission.flow {
                return Err(AuthApplicationError::InvalidState);
            }
            (principal, completed)
        } else {
            let completed = self
                .assured_consumer(&identity, None, nonce, state.created_at, now)?
                .consume(&self.authentication_context, nonce, &identity.user_info.sub)
                .await
                .map_err(|error| port("consume managed authentication", error))?;
            (identity.user_info.sub.clone(), completed)
        };
        managed
            .validate(&self.authentication_context)
            .map_err(|error| port("consume managed authentication", error))?;
        if self
            .provider_binding_revision
            .is_some_and(|revision| managed.binding_revision != revision)
        {
            return Err(AuthApplicationError::InvalidState);
        }
        let member = self
            .principals
            .resolve_existing_principal(&self.authentication_context.organization_id, &principal_id)
            .await
            .map_err(|error| port("resolve managed principal", error))?
            .filter(|member| {
                !principal_id.is_empty()
                    && principal_id.trim() == principal_id
                    && member.sub == principal_id
                    && member.organization_id.as_deref()
                        == Some(self.authentication_context.organization_id.as_str())
                    && !member.email.trim().is_empty()
            })
            .ok_or_else(|| {
                port(
                    "resolve managed principal",
                    PortError::new(
                        "managed_principal_unavailable",
                        "Authentication requires the exact existing active organization member",
                    ),
                )
            })?;
        // Re-read the explicit link after completion and current member lookup.
        // A retired or replaced link cannot establish a new session.
        if let Some(admission) = &state.external_oidc_admission {
            let linked = self
                .principals
                .resolve_external_subject(
                    &self.authentication_context.organization_id,
                    &admission.issuer,
                    &identity.user_info.sub,
                )
                .await
                .map_err(|error| port("resolve external identity link", error))?;
            if linked.as_deref() != Some(principal_id.as_str()) {
                return Err(AuthApplicationError::InvalidState);
            }
        }
        // A composed login has only its upstream-stage receipt here. Its
        // workload-only Start rechecks the current binding before opening the
        // pending parent; ordinary session validation intentionally refuses
        // that incomplete receipt until composition is consumed.
        if self.provider_composition.is_none() && !self.oidc_binding_is_current(&managed).await? {
            return Err(port(
                "validate managed authentication binding",
                PortError::new(
                    "managed_authentication_binding_changed",
                    "The approved authentication Flow binding is no longer current",
                ),
            ));
        }
        if let Some(binding) = state.passkey_enrollment {
            // The ID-token hint constrains Keycloak before the required action.
            // Independently bind the callback before returning or issuing any
            // application session. Account settings must not switch accounts or
            // replace the original session's roles/organization context.
            if identity.user_info.sub != binding.subject {
                return Err(AuthApplicationError::PasskeyEnrollmentMismatch);
            }
            let session = self
                .validate_session(&binding.session_id, now)
                .await?
                .filter(|session| {
                    self.passkey_enrollment_available(session)
                        && keycloak_subject(session) == Some(binding.subject.as_str())
                })
                .ok_or(AuthApplicationError::PasskeyEnrollmentMismatch)?;
            return Ok(AuthCallbackOutcome::authenticated(HandleCallbackResult {
                session,
                redirect_uri: state.redirect_uri,
                audit_warning: None,
            }));
        }
        if let Some(composition) = &self.provider_composition {
            let pending = continuation::PendingAuthentication {
                scope: crate::ManagedOidcCompositionContext {
                    context: self.authentication_context.clone(),
                    authentication: managed,
                    external_issuer: self.oidc.external_issuer().map(str::to_owned),
                    nonce: nonce.into(),
                    principal_id,
                    composition_instance_id: String::new(),
                },
                definition: composition.clone(),
                provider_registration: self
                    .provider_registration
                    .clone()
                    .ok_or(AuthApplicationError::InvalidState)?,
                provider_subject: identity.user_info.sub,
                id_token_claims: identity.id_token_claims,
                id_token: native_evidence.is_none().then_some(id_token),
                refresh_token: if native_evidence.is_some() {
                    None
                } else {
                    tokens.refresh_token
                },
                native_authentication: native_evidence,
                redirect_uri: state.redirect_uri,
                ip_address: command.ip_address,
                user_agent: command.user_agent,
                created_at: now,
                expires_at: now + Duration::minutes(15),
            };
            return self
                .begin_authentication_continuation(pending, now)
                .await
                .map(AuthCallbackOutcome::Continue)
                .map_err(|error| port("start authentication composition", error));
        }
        // Provider claims establish identity only. Organization membership owns
        // account data and authorization; authentication never provisions users.
        let mut session = Session::create(SessionSpec {
            user: credential_user_from_member(&member),
            ttl_seconds: self.session_ttl_seconds,
            now,
            ip_address: command.ip_address,
            user_agent: command.user_agent,
            id_token: native_evidence.is_none().then_some(id_token),
            refresh_token: if native_evidence.is_some() {
                None
            } else {
                tokens.refresh_token
            },
            oidc_claims: Some(identity.id_token_claims),
        });
        session.managed_authentication = Some(managed);
        session.provider_registration = self.provider_registration.clone();
        session.native_authentication = native_evidence;
        self.sessions
            .save(&session)
            .await
            .map_err(|error| port("save authenticated session", error))?;
        self.publish_login_events(&session).await?;
        let audit_warning = if let Some(audit) = &self.audit {
            audit.record_authentication(&session, "oidc").await.err()
        } else {
            None
        };
        Ok(AuthCallbackOutcome::authenticated(HandleCallbackResult {
            session,
            redirect_uri: state.redirect_uri,
            audit_warning,
        }))
    }

    async fn publish_login_events(&self, session: &Session) -> Result<(), AuthApplicationError> {
        self.events
            .publish(&AuthEvent::UserAuthenticated {
                user_id: session.user.user_id.clone(),
                email: session.user.email.clone(),
                organization_id: session.user.organization_id.clone(),
                ip_address: session.ip_address.clone(),
            })
            .await
            .map_err(|error| port("publish authentication event", error))?;
        self.events
            .publish(&AuthEvent::SessionCreated {
                session_id: session.session_id.clone(),
                user_id: session.user.user_id.clone(),
                organization_id: session.user.organization_id.clone(),
                expires_at: session.expires_at,
            })
            .await
            .map_err(|error| port("publish session-created event", error))
    }

    async fn oidc_binding_is_current(
        &self,
        managed: &ManagedOidcAuthentication,
    ) -> Result<bool, AuthApplicationError> {
        self.managed_authentication
            .validate_binding(
                &self.authentication_context,
                self.oidc.external_issuer(),
                managed,
            )
            .await
            .map_err(|error| port("validate managed authentication binding", error))
    }

    pub async fn validate_session(
        &self,
        session_id: &str,
        now: time::OffsetDateTime,
    ) -> Result<Option<Session>, AuthApplicationError> {
        let Some(session) = self
            .sessions
            .get(session_id)
            .await
            .map_err(|error| port("load session", error))?
        else {
            return Ok(None);
        };
        // Credential sessions use their independent authority. OIDC sessions
        // require their exact registered provider even after deployment rotation.
        let selected = if session.oidc_claims.is_some() {
            match self.select_provider_reference(session.provider_registration.as_ref()) {
                Ok(selected) => selected,
                Err(_) => {
                    self.sessions
                        .delete(session_id)
                        .await
                        .map_err(|error| port("delete stale provider session", error))?;
                    return Ok(None);
                }
            }
        } else {
            self.clone()
        };
        selected.validate_loaded_session(session, now).await
    }

    async fn validate_loaded_session(
        &self,
        mut session: Session,
        now: time::OffsetDateTime,
    ) -> Result<Option<Session>, AuthApplicationError> {
        let session_id = session.session_id.clone();
        let managed_oidc = session.oidc_claims.is_none()
            || (self.session_issuer_matches(&session)
                && session
                    .managed_authentication
                    .as_ref()
                    .is_some_and(|managed| managed.validate(&self.authentication_context).is_ok()));
        // Link retirement must not preserve an external login as another member.
        let linked = if let (Some(issuer), Some(claims)) =
            (self.oidc.external_issuer(), &session.oidc_claims)
        {
            match claims.get("sub").and_then(serde_json::Value::as_str) {
                Some(subject) if managed_oidc => {
                    self.principals
                        .resolve_external_subject(
                            &self.authentication_context.organization_id,
                            issuer,
                            subject,
                        )
                        .await
                        .map_err(|error| port("resolve external identity link", error))?
                        .as_deref()
                        == Some(session.user.user_id.as_str())
                }
                _ => false,
            }
        } else {
            true
        };
        let native_assurance = session.oidc_claims.is_none()
            || self.oidc.native_authentication_origin().is_none()
            || session
                .native_authentication
                .as_ref()
                .is_some_and(|evidence| {
                    session.oidc_claims.as_ref().is_some_and(|claims| {
                        claims.get("iss").and_then(serde_json::Value::as_str)
                            == Some(evidence.issuer.as_str())
                            && claims.get("sub").and_then(serde_json::Value::as_str)
                                == Some(evidence.subject.as_str())
                    })
                });
        let mut current = if session.is_valid_at(now) && managed_oidc && linked && native_assurance
        {
            match (&session.oidc_claims, &session.managed_authentication) {
                (Some(_), Some(managed)) => self.oidc_binding_is_current(managed).await?,
                (Some(_), None) => false,
                // Credential login does not acquire OIDC authority. Both
                // session types still require current membership below.
                (None, _) => true,
            }
        } else {
            false
        };
        if current {
            // Neither provider nor credential proof preserves a removed
            // membership or stale roles. Reuse the exact active member lookup
            // from sign-in; owner unavailability must not delete the session.
            let organization_id = if session.oidc_claims.is_some() {
                &self.authentication_context.organization_id
            } else {
                &self.credential_login_organization_id
            };
            let member = if !organization_id.is_empty()
                && !session.user.user_id.is_empty()
                && session.user.organization_id.as_deref() == Some(organization_id.as_str())
            {
                self.principals
                    .resolve_existing_principal(organization_id, &session.user.user_id)
                    .await
                    .map_err(|error| port("resolve current session member", error))?
                    .filter(|member| {
                        member.sub == session.user.user_id
                            && member.organization_id.as_deref() == Some(organization_id.as_str())
                            && !member.email.trim().is_empty()
                    })
            } else {
                None
            };
            if let Some(member) = member {
                let current_user = credential_user_from_member(&member);
                session.user.email = current_user.email;
                session.user.roles = current_user.roles;
                session.user.user_type = current_user.user_type;
            } else {
                current = false;
            }
        }
        if !current {
            self.sessions
                .delete(&session_id)
                .await
                .map_err(|error| port("delete invalid session", error))?;
            return Ok(None);
        }
        session.touch_at(now);
        self.sessions
            .save(&session)
            .await
            .map_err(|error| port("refresh session activity", error))?;
        Ok(Some(session))
    }

    pub async fn invalidate_session(&self, session_id: &str) -> Result<bool, AuthApplicationError> {
        let exists = self
            .sessions
            .get(session_id)
            .await
            .map_err(|error| port("load session", error))?
            .is_some();
        if exists {
            self.sessions
                .delete(session_id)
                .await
                .map_err(|error| port("delete session", error))?;
        }
        Ok(exists)
    }

    fn session_issuer_matches(&self, session: &Session) -> bool {
        self.oidc.issuer().is_none_or(|issuer| {
            session
                .oidc_claims
                .as_ref()
                .and_then(|claims| claims.get("iss"))
                .and_then(serde_json::Value::as_str)
                == Some(issuer)
        })
    }

    pub async fn logout(&self, session_id: &str) -> Result<LogoutResult, AuthApplicationError> {
        let Some(mut session) = self
            .sessions
            .get(session_id)
            .await
            .map_err(|error| port("load logout session", error))?
        else {
            return Ok(LogoutResult {
                success: true,
                sso_logout_url: None,
                audit_warning: None,
            });
        };
        session.revoke();
        self.sessions
            .delete(session_id)
            .await
            .map_err(|error| port("delete logout session", error))?;
        // Never send a previously verified token to a replacement issuer.
        let selected = self
            .select_provider_reference(session.provider_registration.as_ref())
            .ok();
        let sso_logout_url = if let Some(selected) = selected.filter(|selected| selected.session_issuer_matches(&session)
            && selected.provider_metadata.as_ref().is_none_or(|metadata| metadata.qualified_capabilities.contains(
                &marty_service_contracts::oidc_provider_registry::QualifiedOidcCapability::ProviderLogout,
            ))) {
            match selected.oidc
                .logout_url(&OidcLogoutRequest {
                    id_token: session.id_token.clone(),
                    post_logout_redirect_uri: self.post_logout_redirect_uri.clone(),
                })
            {
                Ok(url) => url,
                Err(_) => {
                    // Local revocation has already committed. Preserve that
                    // outcome even when provider navigation is unavailable.
                    tracing::warn!(code = "auth_logout_provider_navigation_unavailable");
                    None
                }
            }
        } else {
            None
        };
        if self.publish_logout_events(&session).await.is_err() {
            tracing::warn!(code = "auth_logout_event_publication_failed");
        }
        let audit_warning = if let Some(audit) = &self.audit {
            audit.record_logout(&session).await.err()
        } else {
            None
        };
        Ok(LogoutResult {
            success: true,
            sso_logout_url,
            audit_warning,
        })
    }

    async fn publish_logout_events(&self, session: &Session) -> Result<(), AuthApplicationError> {
        let logged_out = self
            .events
            .publish(&AuthEvent::UserLoggedOut {
                user_id: session.user.user_id.clone(),
                session_id: session.session_id.clone(),
                logout_type: "user_initiated".to_owned(),
                organization_id: session.user.organization_id.clone(),
            })
            .await
            .map_err(|error| port("publish logout event", error));
        // Attempt both publications and the audit record even if one event
        // sink fails after the authoritative session deletion.
        let revoked = self
            .events
            .publish(&AuthEvent::SessionRevoked {
                session_id: session.session_id.clone(),
                user_id: session.user.user_id.clone(),
                revoked_by: session.user.user_id.clone(),
                reason: "User initiated logout".to_owned(),
                organization_id: session.user.organization_id.clone(),
            })
            .await
            .map_err(|error| port("publish session-revoked event", error));
        logged_out.and(revoked)
    }
}
