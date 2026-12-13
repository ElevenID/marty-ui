use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use marty_auth::{
    AuthApplication, AuthApplicationConfig, AuthApplicationError, AuthApplicationPorts,
    AuthAuditSink, AuthEvent, AuthEventPublisher, AuthenticatedUser, ExternalOidcAdmission,
    ExternalOidcAttempt, ExternalOidcEvidence, HandleCallbackCommand, InitiateLoginCommand,
    ManagedAuthenticationContext, ManagedCredentialPrincipalResolver, ManagedOidcAuthentication,
    ManagedOidcAuthenticationConsumer, OidcAuthorizationRequest, OidcCodeExchange,
    OidcLogoutRequest, OidcProvider, OidcTokenSet, OidcUserInfo, OidcValidatedIdentity, PkceState,
    PkceStateRepository, PortError, Session, SessionRepository, SessionSpec, UserType,
};
use serde_json::json;
use time::Duration;

fn now() -> time::OffsetDateTime {
    marty_service_contracts::utc_timestamp::parse("2026-08-20T12:00:00Z").expect("timestamp")
}

fn user() -> AuthenticatedUser {
    AuthenticatedUser {
        user_id: "user-1".to_owned(),
        email: "alice@example.com".to_owned(),
        username: Some("alice".to_owned()),
        given_name: Some("Alice".to_owned()),
        family_name: Some("Smith".to_owned()),
        user_type: UserType::Applicant,
        applicant_id: Some("applicant-1".to_owned()),
        roles: vec!["applicant".to_owned()],
        organization_id: Some("org-1".to_owned()),
        organization_name: Some("Acme".to_owned()),
        organization: None,
        default_organization_id: Some("org-1".to_owned()),
        default_organization_name: Some("Acme".to_owned()),
        organizations: Vec::new(),
        organization_context_unavailable: false,
        organization_context_error: None,
        onboarding_completed: None,
        picture: None,
        impersonation: None,
        did_subject: None,
    }
}

#[derive(Default)]
struct MemorySessions(Mutex<HashMap<String, Session>>);

#[async_trait]
impl SessionRepository for MemorySessions {
    async fn save(&self, session: &Session) -> Result<(), PortError> {
        self.0
            .lock()
            .expect("sessions lock")
            .insert(session.session_id.clone(), session.clone());
        Ok(())
    }

    async fn get(&self, session_id: &str) -> Result<Option<Session>, PortError> {
        Ok(self
            .0
            .lock()
            .expect("sessions lock")
            .get(session_id)
            .cloned())
    }

    async fn delete(&self, session_id: &str) -> Result<(), PortError> {
        self.0.lock().expect("sessions lock").remove(session_id);
        Ok(())
    }

    async fn get_by_user(&self, user_id: &str) -> Result<Vec<Session>, PortError> {
        Ok(self
            .0
            .lock()
            .expect("sessions lock")
            .values()
            .filter(|session| session.user.user_id == user_id)
            .cloned()
            .collect())
    }

    async fn delete_all_for_user(&self, user_id: &str) -> Result<usize, PortError> {
        let mut sessions = self.0.lock().expect("sessions lock");
        let before = sessions.len();
        sessions.retain(|_, session| session.user.user_id != user_id);
        Ok(before - sessions.len())
    }
}

#[derive(Default)]
struct MemoryStates(Mutex<HashMap<String, PkceState>>);

#[async_trait]
impl PkceStateRepository for MemoryStates {
    async fn save(&self, state: &PkceState) -> Result<(), PortError> {
        self.0
            .lock()
            .expect("states lock")
            .insert(state.state.clone(), state.clone());
        Ok(())
    }

    async fn take(&self, state: &str) -> Result<Option<PkceState>, PortError> {
        Ok(self.0.lock().expect("states lock").remove(state))
    }
}

#[derive(Default)]
struct FakeOidc {
    external_issuer: Option<String>,
    external_assurance: Mutex<bool>,
    exchanges: Mutex<Vec<OidcCodeExchange>>,
    enrollment_hint: Mutex<Option<String>>,
    authorization: Mutex<Option<OidcAuthorizationRequest>>,
    validated_nonce: Mutex<Option<String>>,
    freshness: Mutex<Option<marty_auth::OidcAuthenticationFreshness>>,
    claims: Mutex<Option<serde_json::Value>>,
}

#[async_trait]
impl OidcProvider for FakeOidc {
    fn issuer(&self) -> Option<&str> {
        self.external_issuer.as_deref()
    }

    fn external_issuer(&self) -> Option<&str> {
        self.external_issuer.as_deref()
    }

    async fn validate_external_assurance(
        &self,
        _identity: &OidcValidatedIdentity,
        _access_token: &str,
        _started_at: time::OffsetDateTime,
        _now: time::OffsetDateTime,
    ) -> Result<(), PortError> {
        if *self.external_assurance.lock().unwrap() {
            Ok(())
        } else {
            Err(PortError::new(
                "assurance_unavailable",
                "missing verified assurance",
            ))
        }
    }

    fn authentication_freshness(
        &self,
        _request: &OidcAuthorizationRequest,
    ) -> Option<marty_auth::OidcAuthenticationFreshness> {
        self.freshness.lock().unwrap().clone()
    }
    fn supports_passkey_enrollment(&self) -> bool {
        true
    }
    fn passkey_enrollment_url(
        &self,
        request: &OidcAuthorizationRequest,
        id_token_hint: &str,
    ) -> Result<String, PortError> {
        *self.enrollment_hint.lock().unwrap() = Some(id_token_hint.to_owned());
        self.authorization_url(request)
    }
    fn authorization_url(&self, request: &OidcAuthorizationRequest) -> Result<String, PortError> {
        *self.authorization.lock().expect("authorization lock") = Some(request.clone());
        Ok(format!(
            "https://login.example/auth?state={}",
            request.state
        ))
    }

    async fn exchange_code(&self, request: &OidcCodeExchange) -> Result<OidcTokenSet, PortError> {
        self.exchanges.lock().unwrap().push(request.clone());
        Ok(OidcTokenSet {
            access_token: "access-token".to_owned(),
            id_token: Some("id-token".to_owned()),
            refresh_token: Some("refresh-token".to_owned()),
        })
    }

    async fn validate_tokens(
        &self,
        _id_token: &str,
        _access_token: &str,
        expected_nonce: &str,
    ) -> Result<OidcValidatedIdentity, PortError> {
        *self.validated_nonce.lock().expect("nonce lock") = Some(expected_nonce.to_owned());
        let claims = self.claims.lock().unwrap().clone().unwrap_or_else(
            || json!({"sub": "user-1", "email": "alice@example.com", "trusted": true}),
        );
        Ok(OidcValidatedIdentity {
            user_info: OidcUserInfo::from_claims(&claims, None),
            id_token_claims: claims,
            access_token_claims: json!({"sub": "user-1"}),
        })
    }

    fn logout_url(&self, request: &OidcLogoutRequest) -> Result<Option<String>, PortError> {
        Ok(request
            .id_token
            .as_ref()
            .map(|_| "https://login.example/logout".to_owned()))
    }
}

fn authentication_context() -> ManagedAuthenticationContext {
    ManagedAuthenticationContext {
        organization_id: "org-1".into(),
        application_id: "oidc-login".into(),
        client_id: "marty-ui".into(),
    }
}

fn managed_result() -> ManagedOidcAuthentication {
    ManagedOidcAuthentication {
        instance_id: "managed-instance".into(),
        flow_definition_id: "oidc-definition".into(),
        flow_definition_version: 3,
        binding_revision: 2,
        organization_id: "org-1".into(),
        application_id: "oidc-login".into(),
        composition: None,
    }
}

struct FakeManagedAuthentication {
    external_starts: Mutex<Vec<(String, String, String)>>,
    external_completions: Mutex<Vec<(String, String)>>,
    calls: Mutex<Vec<(ManagedAuthenticationContext, String, String)>>,
    result: Mutex<Result<ManagedOidcAuthentication, PortError>>,
    binding_current: Mutex<Result<bool, PortError>>,
}

impl Default for FakeManagedAuthentication {
    fn default() -> Self {
        Self {
            external_starts: Mutex::new(Vec::new()),
            external_completions: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
            result: Mutex::new(Ok(managed_result())),
            binding_current: Mutex::new(Ok(true)),
        }
    }
}

#[async_trait]
impl ManagedOidcAuthenticationConsumer for FakeManagedAuthentication {
    async fn validate_binding(
        &self,
        context: &ManagedAuthenticationContext,
        _external_issuer: Option<&str>,
        authentication: &ManagedOidcAuthentication,
    ) -> Result<bool, PortError> {
        authentication.validate(context)?;
        self.binding_current.lock().unwrap().clone()
    }

    async fn admit_external(
        &self,
        attempt: &ExternalOidcAttempt<'_>,
    ) -> Result<ExternalOidcAdmission, PortError> {
        self.external_starts.lock().unwrap().push((
            attempt.issuer.into(),
            attempt.state.into(),
            attempt.nonce.into(),
        ));
        Ok(ExternalOidcAdmission {
            issuer: attempt.issuer.into(),
            flow: self.result.lock().unwrap().clone()?,
        })
    }

    async fn complete_external(
        &self,
        _attempt: &ExternalOidcAttempt<'_>,
        _admission: &ExternalOidcAdmission,
        evidence: &ExternalOidcEvidence<'_>,
    ) -> Result<ManagedOidcAuthentication, PortError> {
        self.external_completions.lock().unwrap().push((
            evidence.external_subject.into(),
            evidence.principal_id.into(),
        ));
        self.result.lock().unwrap().clone()
    }

    async fn consume(
        &self,
        context: &ManagedAuthenticationContext,
        nonce: &str,
        subject: &str,
    ) -> Result<ManagedOidcAuthentication, PortError> {
        self.calls
            .lock()
            .unwrap()
            .push((context.clone(), nonce.into(), subject.into()));
        self.result.lock().unwrap().clone()
    }
}

struct FakePrincipals {
    external_link: Mutex<Option<String>>,
    member: Mutex<Option<OidcUserInfo>>,
    error: Mutex<Option<PortError>>,
    calls: Mutex<Vec<(String, String)>>,
}

impl Default for FakePrincipals {
    fn default() -> Self {
        Self {
            external_link: Mutex::new(None),
            member: Mutex::new(Some(OidcUserInfo::from_claims(
                &json!({
                    "sub": "user-1", "email": "member@example.com", "organization_id": "org-1",
                    "roles": ["applicant"]
                }),
                None,
            ))),
            error: Mutex::new(None),
            calls: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl ManagedCredentialPrincipalResolver for FakePrincipals {
    async fn resolve_external_subject(
        &self,
        organization_id: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<String>, PortError> {
        if (organization_id, issuer, subject) == ("org-1", EXTERNAL_ISSUER, "upstream-user") {
            Ok(self.external_link.lock().unwrap().clone())
        } else {
            Ok(None)
        }
    }

    async fn resolve_existing_principal(
        &self,
        organization_id: &str,
        subject: &str,
    ) -> Result<Option<OidcUserInfo>, PortError> {
        self.calls
            .lock()
            .unwrap()
            .push((organization_id.into(), subject.into()));
        if let Some(error) = self.error.lock().unwrap().clone() {
            return Err(error);
        }
        Ok(self.member.lock().unwrap().clone())
    }
}

#[derive(Default)]
struct MemoryEvents(Mutex<Vec<AuthEvent>>);

#[async_trait]
impl AuthEventPublisher for MemoryEvents {
    async fn publish(&self, event: &AuthEvent) -> Result<(), PortError> {
        self.0.lock().expect("events lock").push(event.clone());
        Ok(())
    }
}

struct FailingAudit;

#[async_trait]
impl AuthAuditSink for FailingAudit {
    async fn record_authentication(
        &self,
        _session: &Session,
        _method: &str,
    ) -> Result<(), PortError> {
        Err(PortError::new("audit_unavailable", "audit offline"))
    }

    async fn record_logout(&self, _session: &Session) -> Result<(), PortError> {
        Err(PortError::new("audit_unavailable", "audit offline"))
    }
}

struct Harness {
    app: AuthApplication,
    sessions: Arc<MemorySessions>,
    states: Arc<MemoryStates>,
    oidc: Arc<FakeOidc>,
    events: Arc<MemoryEvents>,
    managed: Arc<FakeManagedAuthentication>,
    principals: Arc<FakePrincipals>,
}

fn harness() -> Harness {
    harness_with_passkeys(true)
}

fn harness_with_passkeys(passkeys_enabled: bool) -> Harness {
    harness_with_provider(passkeys_enabled, None)
}

const EXTERNAL_ISSUER: &str = "https://project.supabase.invalid/auth/v1";

fn harness_with_provider(passkeys_enabled: bool, external_issuer: Option<String>) -> Harness {
    let sessions = Arc::new(MemorySessions::default());
    let states = Arc::new(MemoryStates::default());
    let oidc = Arc::new(FakeOidc {
        external_issuer,
        ..Default::default()
    });
    let managed = Arc::new(FakeManagedAuthentication::default());
    let principals = Arc::new(FakePrincipals::default());
    let events = Arc::new(MemoryEvents::default());
    let app = AuthApplication::new(
        AuthApplicationPorts {
            sessions: sessions.clone(),
            pkce_states: states.clone(),
            oidc: oidc.clone(),
            managed_authentication: managed.clone(),
            principals: principals.clone(),
            events: events.clone(),
            audit: Some(Arc::new(FailingAudit)),
        },
        AuthApplicationConfig {
            authentication_context: authentication_context(),
            passkeys_enabled,
            session_ttl_seconds: 86_400,
            post_logout_redirect_uri: "https://ui.example/".to_owned(),
        },
    );
    Harness {
        app,
        sessions,
        states,
        oidc,
        events,
        managed,
        principals,
    }
}

#[tokio::test]
async fn login_and_callback_bind_nonce_consume_state_and_persist_only_validated_claims() {
    let harness = harness();
    let initiated = harness
        .app
        .initiate_login(
            InitiateLoginCommand {
                ui_locales: None,
                reauthenticate: false,
                redirect_uri: Some("/console".to_owned()),
                oidc_redirect_uri: Some("https://ui.example/v1/auth/callback".to_owned()),
            },
            now(),
        )
        .await
        .expect("initiate login");
    let request = harness
        .oidc
        .authorization
        .lock()
        .expect("authorization lock")
        .clone()
        .expect("request");
    assert!(!request.registration);
    assert!(!request.nonce.is_empty());
    assert!(!request.code_challenge.as_str().is_empty());

    let result = harness
        .app
        .handle_callback(
            HandleCallbackCommand {
                code: "code-1".to_owned(),
                state: initiated.state.clone(),
                ip_address: Some("127.0.0.1".to_owned()),
                user_agent: Some("browser".to_owned()),
            },
            now(),
        )
        .await
        .expect("callback");
    assert_eq!(result.redirect_uri, "/console");
    assert_eq!(
        result.session.oidc_claims,
        Some(json!({"sub": "user-1", "email": "alice@example.com", "trusted": true}))
    );
    assert_eq!(
        *harness.oidc.validated_nonce.lock().expect("nonce lock"),
        Some(request.nonce)
    );
    assert!(
        result.audit_warning.is_some(),
        "audit failures remain observable but do not discard a valid login"
    );
    assert_eq!(harness.events.0.lock().expect("events lock").len(), 2);
    assert!(harness
        .sessions
        .0
        .lock()
        .expect("sessions lock")
        .contains_key(&result.session.session_id));

    let replay = harness
        .app
        .handle_callback(
            HandleCallbackCommand {
                code: "code-2".to_owned(),
                state: initiated.state,
                ip_address: None,
                user_agent: None,
            },
            now(),
        )
        .await
        .expect_err("state replay must fail");
    assert!(matches!(replay, AuthApplicationError::InvalidState));
}

#[tokio::test]
async fn fixed_api_callback_and_console_return_survive_the_real_pkce_application_flow() {
    let harness = harness();
    let console_return = "https://console.elevenid.example/console/profile?tab=security";
    let callback = "https://api.elevenid.example/v1/auth/callback";
    let initiated = harness
        .app
        .initiate_login(
            InitiateLoginCommand {
                redirect_uri: Some(console_return.into()),
                oidc_redirect_uri: Some(callback.into()),
                ui_locales: None,
                reauthenticate: false,
            },
            now(),
        )
        .await
        .unwrap();
    let stored = harness
        .states
        .0
        .lock()
        .unwrap()
        .get(&initiated.state)
        .cloned()
        .unwrap();
    assert_eq!(stored.redirect_uri, console_return);
    assert_eq!(stored.oidc_redirect_uri.as_deref(), Some(callback));
    assert_eq!(
        harness
            .oidc
            .authorization
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .redirect_uri
            .as_deref(),
        Some(callback)
    );
    let command = HandleCallbackCommand {
        code: "synthetic-code".into(),
        state: initiated.state.clone(),
        ip_address: None,
        user_agent: None,
    };
    let result = harness
        .app
        .handle_callback(command.clone(), now())
        .await
        .unwrap();
    assert_eq!(result.redirect_uri, console_return);
    let exchanges = harness.oidc.exchanges.lock().unwrap().clone();
    assert_eq!(exchanges.len(), 1);
    assert_eq!(exchanges[0].redirect_uri.as_deref(), Some(callback));
    assert_eq!(exchanges[0].code_verifier, stored.code_verifier);
    assert!(matches!(
        harness.app.handle_callback(command, now()).await,
        Err(AuthApplicationError::InvalidState)
    ));
    assert_eq!(harness.oidc.exchanges.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn pre_cutover_state_without_nonce_fails_closed_after_single_use_consumption() {
    let harness = harness();
    harness
        .states
        .save(&PkceState {
            authentication_freshness: None,
            authentication_context: Some(authentication_context()),
            provider_registration: None,
            provider_binding_revision: None,
            assurance: None,
            composition: None,
            external_oidc_admission: None,
            native_proof_origin: None,
            state: "legacy".to_owned(),
            code_verifier: "verifier".to_owned(),
            redirect_uri: "/".to_owned(),
            oidc_redirect_uri: None,
            nonce: None,
            passkey_enrollment: None,
            created_at: now(),
            expires_at: now() + Duration::minutes(5),
        })
        .await
        .expect("seed state");
    let error = harness
        .app
        .handle_callback(
            HandleCallbackCommand {
                code: "code".to_owned(),
                state: "legacy".to_owned(),
                ip_address: None,
                user_agent: None,
            },
            now(),
        )
        .await
        .expect_err("missing nonce must fail");
    assert!(matches!(error, AuthApplicationError::MissingNonce));
    assert!(!harness
        .states
        .0
        .lock()
        .expect("states lock")
        .contains_key("legacy"));
}

#[tokio::test]
async fn validation_touches_active_sessions_and_deletes_invalid_sessions() {
    let harness = harness();
    let session = Session::create(SessionSpec {
        user: user(),
        ttl_seconds: 60,
        now: now(),
        ip_address: None,
        user_agent: None,
        id_token: None,
        refresh_token: None,
        oidc_claims: None,
    });
    harness
        .sessions
        .save(&session)
        .await
        .expect("seed active session");
    let touched_at = now() + Duration::seconds(10);
    let valid = harness
        .app
        .validate_session(&session.session_id, touched_at)
        .await
        .expect("validate")
        .expect("active");
    assert_eq!(valid.last_activity, touched_at);

    let mut revoked = session.clone();
    revoked.session_id = "revoked".to_owned();
    revoked.revoke();
    harness
        .sessions
        .save(&revoked)
        .await
        .expect("seed revoked session");
    assert!(harness
        .app
        .validate_session("revoked", now())
        .await
        .expect("validate revoked")
        .is_none());
    assert!(!harness
        .sessions
        .0
        .lock()
        .expect("sessions lock")
        .contains_key("revoked"));
}

#[tokio::test]
async fn credential_session_uses_its_tenant_and_refreshes_authority_after_owner_outage() {
    let mut h = harness();
    h.app = h
        .app
        .with_credential_login_organization("credential-org".into());
    let mut cached_user = user();
    cached_user.organization_id = Some("credential-org".into());
    cached_user.roles = vec!["admin".into()];
    cached_user.user_type = UserType::Administrator;
    let session = Session::create(SessionSpec {
        user: cached_user,
        ttl_seconds: 60,
        now: now(),
        ip_address: None,
        user_agent: None,
        id_token: None,
        refresh_token: None,
        oidc_claims: None,
    });
    h.sessions.save(&session).await.unwrap();
    *h.principals.member.lock().unwrap() = Some(OidcUserInfo::from_claims(
        &json!({
            "sub": "user-1", "email": "current@example.com",
            "organization_id": "credential-org", "roles": ["vendor"]
        }),
        None,
    ));
    // Credential sessions do not acquire the OIDC binding's authority.
    *h.managed.binding_current.lock().unwrap() = Err(PortError::new(
        "binding_unavailable",
        "OIDC binding offline",
    ));
    *h.principals.error.lock().unwrap() =
        Some(PortError::new("organization_unavailable", "owner offline"));
    let checked_at = now() + Duration::seconds(10);
    assert!(h
        .app
        .validate_session(&session.session_id, checked_at)
        .await
        .is_err());
    assert_eq!(
        h.sessions.get(&session.session_id).await.unwrap(),
        Some(session.clone())
    );

    *h.principals.error.lock().unwrap() = None;
    let current = h
        .app
        .validate_session(&session.session_id, checked_at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.user.user_id, session.user.user_id);
    assert_eq!(
        current.user.organization_id.as_deref(),
        Some("credential-org")
    );
    assert_eq!(current.user.email, "current@example.com");
    assert_eq!(current.user.roles, ["vendor"]);
    assert_eq!(current.user.user_type, UserType::Vendor);
    assert_eq!(current.last_activity, checked_at);
    assert!(current.oidc_claims.is_none());
    assert!(current.managed_authentication.is_none());
    assert_eq!(
        h.sessions.get(&session.session_id).await.unwrap(),
        Some(current)
    );
    assert_eq!(
        *h.principals.calls.lock().unwrap(),
        vec![
            ("credential-org".to_owned(), "user-1".to_owned()),
            ("credential-org".to_owned(), "user-1".to_owned()),
        ]
    );
}

#[tokio::test]
async fn credential_session_rejects_removed_inactive_or_mismatched_membership() {
    use marty_auth::{managed_credential_principal, organization_proto::MemberResponse};

    for mutation in [
        "removed",
        "inactive",
        "member-subject",
        "member-tenant",
        "member-email",
        "cached-tenant",
        "missing-cached-tenant",
    ] {
        let mut h = harness();
        h.app = h
            .app
            .with_credential_login_organization("credential-org".into());
        let mut cached_user = user();
        cached_user.organization_id = Some("credential-org".into());
        let mut member = h.principals.member.lock().unwrap().clone();
        member.as_mut().unwrap().organization_id = Some("credential-org".into());
        match mutation {
            "removed" => member = None,
            "inactive" => {
                member = managed_credential_principal(
                    MemberResponse {
                        organization_id: "credential-org".into(),
                        user_id: "user-1".into(),
                        email: "member@example.com".into(),
                        status: "disabled".into(),
                        ..Default::default()
                    },
                    "credential-org",
                    "user-1",
                )
            }
            "member-subject" => member.as_mut().unwrap().sub = "other-principal".into(),
            "member-tenant" => member.as_mut().unwrap().organization_id = Some("org-1".into()),
            "member-email" => member.as_mut().unwrap().email = " ".into(),
            "cached-tenant" => cached_user.organization_id = Some("org-1".into()),
            "missing-cached-tenant" => cached_user.organization_id = None,
            _ => unreachable!(),
        }
        *h.principals.member.lock().unwrap() = member;
        let session = Session::create(SessionSpec {
            user: cached_user,
            ttl_seconds: 60,
            now: now(),
            ip_address: None,
            user_agent: None,
            id_token: None,
            refresh_token: None,
            oidc_claims: None,
        });
        h.sessions.save(&session).await.unwrap();
        assert!(
            h.app
                .validate_session(&session.session_id, now())
                .await
                .unwrap()
                .is_none(),
            "{mutation}"
        );
        assert!(
            h.sessions.get(&session.session_id).await.unwrap().is_none(),
            "{mutation}"
        );
        let expected_calls = if matches!(mutation, "cached-tenant" | "missing-cached-tenant") {
            Vec::new()
        } else {
            vec![("credential-org".to_owned(), "user-1".to_owned())]
        };
        assert_eq!(
            *h.principals.calls.lock().unwrap(),
            expected_calls,
            "{mutation}"
        );
    }
}

#[tokio::test]
async fn logout_is_idempotent_and_emits_both_domain_events() {
    let harness = harness();
    let session = Session::create(SessionSpec {
        user: user(),
        ttl_seconds: 60,
        now: now(),
        ip_address: None,
        user_agent: None,
        id_token: Some("id-token".to_owned()),
        refresh_token: None,
        oidc_claims: None,
    });
    harness.sessions.save(&session).await.expect("seed session");
    let result = harness
        .app
        .logout(&session.session_id)
        .await
        .expect("logout");
    assert_eq!(
        result.sso_logout_url.as_deref(),
        Some("https://login.example/logout")
    );
    assert!(result.audit_warning.is_some());
    assert_eq!(harness.events.0.lock().expect("events lock").len(), 2);
    assert!(!harness
        .sessions
        .0
        .lock()
        .expect("sessions lock")
        .contains_key(&session.session_id));

    let repeated = harness
        .app
        .logout(&session.session_id)
        .await
        .expect("repeated logout");
    assert!(repeated.success);
    assert!(repeated.sso_logout_url.is_none());
    assert_eq!(harness.events.0.lock().expect("events lock").len(), 2);
}

fn enrollment_session() -> Session {
    let mut enrolled_user = user();
    enrolled_user.email = "member@example.com".into();
    let mut session = Session::create(SessionSpec {
        user: enrolled_user,
        ttl_seconds: 600,
        now: now(),
        ip_address: None,
        user_agent: None,
        id_token: Some("original-id-token".into()),
        refresh_token: None,
        oidc_claims: Some(json!({"sub":"user-1"})),
    });
    session.managed_authentication = Some(managed_result());
    session
}

#[tokio::test]
async fn wallet_only_and_unbound_sessions_require_managed_oidc_before_passkey_enrollment() {
    for mutation in ["wallet", "unbound", "other-subject"] {
        let h = harness();
        let mut session = enrollment_session();
        match mutation {
            "wallet" => {
                session.id_token = None;
                session.oidc_claims = None;
                session.managed_authentication = None;
            }
            "unbound" => session.managed_authentication = None,
            _ => session.oidc_claims = Some(json!({"sub":"other"})),
        }
        h.sessions.save(&session).await.unwrap();
        assert!(!h.app.passkey_enrollment_available(&session));
        assert!(h
            .app
            .initiate_passkey_enrollment(&session.session_id, enrollment_command(), now())
            .await
            .is_err());
        assert!(h.states.0.lock().unwrap().is_empty());
        assert!(h.oidc.authorization.lock().unwrap().is_none());
    }
}

#[test]
fn enrollment_requires_an_enabled_bound_non_impersonated_session() {
    let enabled = harness();
    let disabled = harness_with_passkeys(false);
    let mut session = enrollment_session();
    assert!(enabled.app.passkey_enrollment_available(&session));
    assert!(!disabled.app.passkey_enrollment_available(&session));
    session.id_token = None;
    session.oidc_claims = None;
    assert!(!enabled.app.passkey_enrollment_available(&session));
    session = enrollment_session();
    session.user.impersonation = Some(serde_json::from_value(json!({"active":true})).unwrap());
    assert!(!enabled.app.passkey_enrollment_available(&session));
}

fn enrollment_command() -> InitiateLoginCommand {
    InitiateLoginCommand {
        ui_locales: None,
        reauthenticate: false,
        redirect_uri: Some("/console/profile".into()),
        oidc_redirect_uri: Some("https://ui.example/v1/auth/callback".into()),
    }
}

#[tokio::test]
async fn callback_enforces_retained_freshness_before_managed_completion_even_if_config_changes() {
    let started = now().unix_timestamp();
    for (auth_time, expected_success) in [
        (None, false),
        (Some(started - 61), false),
        (Some(started + 900), false),
        (Some(started), true),
        (Some(started + 240), true),
    ] {
        let harness = harness();
        *harness.oidc.freshness.lock().unwrap() = Some(marty_auth::OidcAuthenticationFreshness {
            max_age_seconds: 0,
            leeway_seconds: 60,
        });
        let mut claims =
            json!({"sub": "user-1", "email": "alice@example.com", "iat": started + 240});
        if let Some(auth_time) = auth_time {
            claims["auth_time"] = json!(auth_time);
        }
        *harness.oidc.claims.lock().unwrap() = Some(claims);
        let initiated = harness
            .app
            .initiate_login(enrollment_command(), now())
            .await
            .unwrap();
        let saved = harness
            .states
            .0
            .lock()
            .unwrap()
            .get(&initiated.state)
            .unwrap()
            .clone();
        assert_eq!(saved.authentication_freshness.unwrap().max_age_seconds, 0);
        // A changed runtime policy cannot downgrade the in-flight request.
        *harness.oidc.freshness.lock().unwrap() = None;
        let callback = HandleCallbackCommand {
            code: "code".into(),
            state: initiated.state,
            ip_address: None,
            user_agent: None,
        };
        let result = harness
            .app
            .handle_callback(callback.clone(), now() + Duration::minutes(5))
            .await;
        assert_eq!(result.is_ok(), expected_success);
        assert_eq!(
            harness.sessions.0.lock().unwrap().len(),
            usize::from(expected_success)
        );
        assert!(matches!(
            harness
                .app
                .handle_callback(callback, now() + Duration::minutes(5))
                .await,
            Err(AuthApplicationError::InvalidState)
        ));
    }
}

fn enrollment_callback(state: String) -> HandleCallbackCommand {
    HandleCallbackCommand {
        code: "enrollment-code".into(),
        state,
        ip_address: None,
        user_agent: None,
    }
}

#[tokio::test]
async fn enrollment_is_bound_to_original_session_subject_and_preserves_authorization() {
    let harness = harness();
    let mut original = enrollment_session();
    original.user.roles = vec!["original-role".into()];
    {
        let mut member = harness.principals.member.lock().unwrap();
        member.as_mut().unwrap().roles = original.user.roles.clone();
    }
    harness.sessions.save(&original).await.unwrap();
    let start = harness
        .app
        .initiate_passkey_enrollment(&original.session_id, enrollment_command(), now())
        .await
        .unwrap();
    let stored = harness
        .states
        .0
        .lock()
        .unwrap()
        .get(&start.state)
        .unwrap()
        .clone();
    let binding = stored.passkey_enrollment.unwrap();
    assert_eq!(binding.session_id, original.session_id);
    assert_eq!(binding.subject, "user-1");
    assert_eq!(
        harness.oidc.enrollment_hint.lock().unwrap().as_deref(),
        Some("original-id-token")
    );
    *harness.oidc.claims.lock().unwrap() = Some(json!({
        "sub": "user-1", "email": "provider@example.com",
        "organization_id": "provider-org", "roles": ["admin"]
    }));
    let result = harness
        .app
        .handle_callback(enrollment_callback(start.state.clone()), now())
        .await
        .unwrap();
    assert_eq!(result.session, original);
    assert_eq!(harness.sessions.0.lock().unwrap().len(), 1);
    assert!(harness.events.0.lock().unwrap().is_empty());
    assert!(matches!(
        harness
            .app
            .handle_callback(enrollment_callback(start.state), now())
            .await,
        Err(AuthApplicationError::InvalidState)
    ));
}

#[tokio::test]
async fn enrollment_rejects_account_switch_and_revoked_original_session_before_new_session_creation(
) {
    for mutation in ["subject", "revoked"] {
        let harness = harness();
        let mut original = enrollment_session();
        harness.sessions.save(&original).await.unwrap();
        let start = harness
            .app
            .initiate_passkey_enrollment(&original.session_id, enrollment_command(), now())
            .await
            .unwrap();
        if mutation == "subject" {
            *harness.oidc.claims.lock().unwrap() =
                Some(json!({"sub":"different-keycloak-subject"}));
            harness
                .principals
                .member
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .sub = "different-keycloak-subject".into();
        }
        if mutation == "revoked" {
            original.revoke();
            harness.sessions.save(&original).await.unwrap();
        }
        assert!(matches!(
            harness
                .app
                .handle_callback(enrollment_callback(start.state), now())
                .await,
            Err(AuthApplicationError::PasskeyEnrollmentMismatch)
        ));
        let sessions = harness.sessions.0.lock().unwrap();
        if mutation == "revoked" {
            assert!(sessions.is_empty());
        } else {
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions.get(&original.session_id), Some(&original));
        }
        assert!(harness.events.0.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn enrollment_unavailable_sessions_cannot_create_state_or_authorization_requests() {
    for mutation in [
        "no-hint",
        "no-identity",
        "expired",
        "impersonated",
        "disabled",
    ] {
        let harness = harness_with_passkeys(mutation != "disabled");
        let mut original = enrollment_session();
        match mutation {
            "no-hint" => original.id_token = None,
            "no-identity" => original.oidc_claims = None,
            "impersonated" => {
                original.user.impersonation =
                    Some(serde_json::from_value(json!({"active":true})).unwrap())
            }
            "disabled" => (),
            _ => original.expires_at = now(),
        }
        harness.sessions.save(&original).await.unwrap();
        assert!(matches!(
            harness
                .app
                .initiate_passkey_enrollment(&original.session_id, enrollment_command(), now())
                .await,
            Err(AuthApplicationError::PasskeyEnrollmentUnavailable)
        ));
        assert!(harness.states.0.lock().unwrap().is_empty());
        assert!(harness.oidc.authorization.lock().unwrap().is_none());
    }
}

#[tokio::test]
async fn managed_completion_is_required_before_membership_lookup_or_session_creation() {
    for variant in [
        "missing",
        "other-org",
        "other-app",
        "unversioned",
        "unreviewed",
        "missing-instance",
    ] {
        let h = harness();
        let mut receipt = managed_result();
        match variant {
            "other-org" => receipt.organization_id = "another-org".into(),
            "other-app" => receipt.application_id = "another-app".into(),
            "unversioned" => receipt.flow_definition_version = 0,
            "unreviewed" => receipt.binding_revision = 0,
            "missing-instance" => receipt.instance_id.clear(),
            _ => {}
        }
        *h.managed.result.lock().unwrap() = if variant == "missing" {
            Err(PortError::new(
                "managed_result_missing",
                "No completed managed Flow",
            ))
        } else {
            Ok(receipt)
        };
        let start = h
            .app
            .initiate_login(enrollment_command(), now())
            .await
            .unwrap();
        assert!(
            h.app
                .handle_callback(enrollment_callback(start.state), now())
                .await
                .is_err(),
            "{variant}"
        );
        assert_eq!(h.managed.calls.lock().unwrap().len(), 1);
        assert!(h.principals.calls.lock().unwrap().is_empty());
        assert!(h.sessions.0.lock().unwrap().is_empty());
        assert!(h.events.0.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn managed_login_uses_exact_membership_and_never_provider_authority_or_email_linking() {
    let h = harness();
    *h.oidc.claims.lock().unwrap() = Some(json!({
        "sub": "user-1", "email": "provider@example.com", "roles": ["admin"],
        "organization_id": "attacker-org"
    }));
    let start = h
        .app
        .initiate_login(enrollment_command(), now())
        .await
        .unwrap();
    let nonce = h
        .oidc
        .authorization
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .nonce
        .clone();
    let session = h
        .app
        .handle_callback(enrollment_callback(start.state), now())
        .await
        .unwrap()
        .session;
    assert_eq!(session.user.email, "member@example.com");
    assert_eq!(session.user.roles, ["applicant"]);
    assert_eq!(session.user.organization_id.as_deref(), Some("org-1"));
    assert_eq!(session.managed_authentication, Some(managed_result()));
    assert_eq!(
        *h.managed.calls.lock().unwrap(),
        [(authentication_context(), nonce, "user-1".into())]
    );
    assert_eq!(
        *h.principals.calls.lock().unwrap(),
        [("org-1".into(), "user-1".into())]
    );

    for variant in ["absent", "other-subject", "other-org", "missing-email"] {
        let h = harness();
        match variant {
            "absent" => *h.principals.member.lock().unwrap() = None,
            "other-subject" => {
                h.principals.member.lock().unwrap().as_mut().unwrap().sub = "other".into()
            }
            "other-org" => {
                h.principals
                    .member
                    .lock()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .organization_id = Some("other".into())
            }
            _ => h
                .principals
                .member
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .email
                .clear(),
        }
        let start = h
            .app
            .initiate_login(enrollment_command(), now())
            .await
            .unwrap();
        assert!(
            h.app
                .handle_callback(enrollment_callback(start.state), now())
                .await
                .is_err(),
            "{variant}"
        );
        assert!(h.sessions.0.lock().unwrap().is_empty());
        assert!(h.events.0.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn unbound_or_changed_application_state_and_legacy_oidc_sessions_cannot_authenticate() {
    for variant in ["unbound", "changed-org", "changed-app", "changed-client"] {
        let h = harness();
        let start = h
            .app
            .initiate_login(enrollment_command(), now())
            .await
            .unwrap();
        {
            let mut states = h.states.0.lock().unwrap();
            let state = states.get_mut(&start.state).unwrap();
            match variant {
                "unbound" => state.authentication_context = None,
                "changed-org" => {
                    state
                        .authentication_context
                        .as_mut()
                        .unwrap()
                        .organization_id = "other".into()
                }
                "changed-app" => {
                    state
                        .authentication_context
                        .as_mut()
                        .unwrap()
                        .application_id = "other".into()
                }
                _ => state.authentication_context.as_mut().unwrap().client_id = "other".into(),
            }
        }
        let callback = enrollment_callback(start.state);
        assert!(matches!(
            h.app.handle_callback(callback.clone(), now()).await,
            Err(AuthApplicationError::InvalidState)
        ));
        assert!(matches!(
            h.app.handle_callback(callback, now()).await,
            Err(AuthApplicationError::InvalidState)
        ));
        assert!(h.oidc.exchanges.lock().unwrap().is_empty());
        assert!(h.managed.calls.lock().unwrap().is_empty());
    }
    let h = harness();
    let mut old_session = enrollment_session();
    old_session.managed_authentication = None;
    h.sessions.save(&old_session).await.unwrap();
    assert!(h
        .app
        .validate_session(&old_session.session_id, now())
        .await
        .unwrap()
        .is_none());
    assert!(h
        .sessions
        .get(&old_session.session_id)
        .await
        .unwrap()
        .is_none());
    assert!(h
        .app
        .initiate_registration(enrollment_command(), now())
        .await
        .is_err());
    assert!(h.states.0.lock().unwrap().is_empty());
}

fn external_harness() -> Harness {
    let harness = harness_with_provider(false, Some(EXTERNAL_ISSUER.into()));
    *harness.oidc.external_assurance.lock().unwrap() = true;
    *harness.oidc.freshness.lock().unwrap() = Some(marty_auth::OidcAuthenticationFreshness {
        max_age_seconds: 0,
        leeway_seconds: 5,
    });
    *harness.oidc.claims.lock().unwrap() = Some(json!({
        "iss": EXTERNAL_ISSUER,
        "sub": "upstream-user",
        "email": "provider@example.com",
        "auth_time": now().unix_timestamp(),
        "iat": now().unix_timestamp(),
    }));
    *harness.principals.external_link.lock().unwrap() = Some("user-1".into());
    harness
}

async fn external_start(harness: &Harness) -> marty_auth::InitiateLoginResult {
    harness
        .app
        .initiate_login(
            InitiateLoginCommand {
                redirect_uri: Some("/console".into()),
                oidc_redirect_uri: None,
                ui_locales: None,
                reauthenticate: false,
            },
            now(),
        )
        .await
        .unwrap()
}

fn external_callback(state: String) -> HandleCallbackCommand {
    HandleCallbackCommand {
        code: "external-code".into(),
        state,
        ip_address: None,
        user_agent: None,
    }
}

#[tokio::test]
async fn external_login_requires_admission_assurance_explicit_link_and_same_completion() {
    let harness = external_harness();
    let initiated = external_start(&harness).await;
    assert_eq!(harness.managed.external_starts.lock().unwrap().len(), 1);
    assert_eq!(
        harness.managed.external_starts.lock().unwrap()[0].1,
        initiated.state
    );
    assert!(harness
        .managed
        .external_completions
        .lock()
        .unwrap()
        .is_empty());
    let result = harness
        .app
        .handle_callback(external_callback(initiated.state.clone()), now())
        .await
        .unwrap();
    assert_eq!(result.session.user.user_id, "user-1");
    assert_eq!(result.session.user.email, "member@example.com");
    assert_eq!(
        result.session.oidc_claims.as_ref().unwrap()["sub"],
        "upstream-user"
    );
    assert_eq!(
        harness
            .managed
            .external_completions
            .lock()
            .unwrap()
            .as_slice(),
        [(String::from("upstream-user"), String::from("user-1"))]
    );
    assert!(harness.managed.calls.lock().unwrap().is_empty());
    assert!(harness
        .app
        .handle_callback(external_callback(initiated.state), now())
        .await
        .is_err());
    *harness.principals.external_link.lock().unwrap() = None;
    assert!(harness
        .app
        .validate_session(&result.session.session_id, now())
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn oidc_binding_change_invalidates_sessions_but_authority_outage_does_not_destroy_them() {
    let harness = external_harness();
    let initiated = external_start(&harness).await;
    let result = harness
        .app
        .handle_callback(external_callback(initiated.state), now())
        .await
        .unwrap();
    let id = &result.session.session_id;

    *harness.managed.binding_current.lock().unwrap() =
        Err(PortError::new("binding_unavailable", "temporary outage"));
    assert!(harness.app.validate_session(id, now()).await.is_err());
    assert!(harness.sessions.0.lock().unwrap().contains_key(id));

    *harness.managed.binding_current.lock().unwrap() = Ok(true);
    assert!(harness
        .app
        .validate_session(id, now())
        .await
        .unwrap()
        .is_some());

    *harness.managed.binding_current.lock().unwrap() = Ok(false);
    assert!(harness
        .app
        .validate_session(id, now())
        .await
        .unwrap()
        .is_none());
    assert!(!harness.sessions.0.lock().unwrap().contains_key(id));

    let initiated = external_start(&harness).await;
    assert!(harness
        .app
        .handle_callback(external_callback(initiated.state), now())
        .await
        .is_err());
    assert!(harness.sessions.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn external_login_rejects_missing_link_assurance_wrong_issuer_and_changed_completion() {
    for mutation in [
        "missing-link",
        "missing-assurance",
        "wrong-issuer",
        "changed-completion",
    ] {
        let harness = external_harness();
        let initiated = external_start(&harness).await;
        match mutation {
            "missing-link" => *harness.principals.external_link.lock().unwrap() = None,
            "missing-assurance" => *harness.oidc.external_assurance.lock().unwrap() = false,
            "wrong-issuer" => {
                harness.oidc.claims.lock().unwrap().as_mut().unwrap()["iss"] =
                    json!("https://other.invalid");
            }
            _ => {
                let mut changed = managed_result();
                changed.binding_revision += 1;
                *harness.managed.result.lock().unwrap() = Ok(changed);
            }
        }
        assert!(
            harness
                .app
                .handle_callback(external_callback(initiated.state), now())
                .await
                .is_err(),
            "{mutation}"
        );
        assert!(harness.sessions.0.lock().unwrap().is_empty(), "{mutation}");
        assert!(
            harness.managed.calls.lock().unwrap().is_empty(),
            "{mutation}"
        );
    }
}

#[tokio::test]
async fn external_attempt_cannot_redirect_without_admission_or_exchange_after_issuer_change() {
    let harness = external_harness();
    *harness.managed.result.lock().unwrap() =
        Err(PortError::new("binding_unavailable", "missing binding"));
    assert!(harness
        .app
        .initiate_login(
            InitiateLoginCommand {
                redirect_uri: None,
                oidc_redirect_uri: None,
                ui_locales: None,
                reauthenticate: false,
            },
            now(),
        )
        .await
        .is_err());
    assert!(harness.states.0.lock().unwrap().is_empty());
    assert!(harness.oidc.authorization.lock().unwrap().is_none());
    *harness.managed.result.lock().unwrap() = Ok(managed_result());
    let initiated = external_start(&harness).await;
    harness
        .states
        .0
        .lock()
        .unwrap()
        .get_mut(&initiated.state)
        .unwrap()
        .external_oidc_admission
        .as_mut()
        .unwrap()
        .issuer = "https://other.invalid".into();
    assert!(harness
        .app
        .handle_callback(external_callback(initiated.state), now())
        .await
        .is_err());
    assert!(harness.oidc.exchanges.lock().unwrap().is_empty());
}
