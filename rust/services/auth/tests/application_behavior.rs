use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use marty_auth::{
    AuthApplication, AuthApplicationConfig, AuthApplicationError, AuthApplicationPorts,
    AuthAuditSink, AuthEvent, AuthEventPublisher, AuthenticatedUser, HandleCallbackCommand,
    InitiateLoginCommand, OidcAuthorizationRequest, OidcCodeExchange, OidcLogoutRequest,
    OidcProvider, OidcTokenSet, OidcUserInfo, OidcValidatedIdentity, PasskeyEmailEnrollment,
    PasskeyEnrollmentEmail, PasskeyEnrollmentStart, PkceState, PkceStateRepository, PortError,
    Session, SessionRepository, SessionSpec, UserProvisioner, UserType,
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
struct MemoryStates(
    Mutex<HashMap<String, PkceState>>,
    Mutex<std::collections::HashSet<String>>,
);

#[async_trait]
impl PkceStateRepository for MemoryStates {
    async fn claim_native_authentication(
        &self,
        evidence: &marty_auth::NativeAuthenticationEvidence,
    ) -> Result<bool, PortError> {
        Ok(self
            .1
            .lock()
            .unwrap()
            .insert(evidence.provider_session_id.clone()))
    }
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
    exchanges: Mutex<Vec<OidcCodeExchange>>,
    native_enabled: bool,
    native_revocation_fails: Mutex<bool>,
    native_revocations: Mutex<usize>,
    enrollment_hint: Mutex<Option<String>>,
    authorization: Mutex<Option<OidcAuthorizationRequest>>,
    validated_nonce: Mutex<Option<String>>,
    freshness: Mutex<Option<marty_auth::OidcAuthenticationFreshness>>,
    claims: Mutex<Option<serde_json::Value>>,
}

#[async_trait]
impl OidcProvider for FakeOidc {
    fn native_authentication_origin(&self) -> Option<&str> {
        self.native_enabled
            .then_some("https://authorization.example.invalid")
    }
    async fn validate_native_authentication(
        &self,
        token: &str,
        identity: &OidcValidatedIdentity,
        _started_at: i64,
        _now: i64,
    ) -> Result<marty_auth::NativeAuthenticationEvidence, PortError> {
        if token != "native-valid" {
            return Err(PortError::new("native_invalid", "invalid fixture proof"));
        }
        Ok(marty_auth::NativeAuthenticationEvidence {
            issuer: "https://identity.example.invalid/auth/v1".into(),
            subject: identity.user_info.sub.clone(),
            provider_session_id: "one-native-provider-session".into(),
            password_authenticated_at: now().unix_timestamp() - 2,
            factor_authenticated_at: now().unix_timestamp() - 1,
        })
    }
    async fn revoke_native_authentication(&self, _token: &str) -> Result<(), PortError> {
        *self.native_revocations.lock().unwrap() += 1;
        if *self.native_revocation_fails.lock().unwrap() {
            return Err(PortError::new(
                "revocation_failed",
                "fixture revocation failure",
            ));
        }
        Ok(())
    }
    fn authentication_freshness(
        &self,
        _request: &OidcAuthorizationRequest,
    ) -> Option<marty_auth::OidcAuthenticationFreshness> {
        self.freshness.lock().unwrap().clone()
    }
    fn passkey_management_url(&self, _return_uri: &str) -> Option<String> {
        Some("https://login.example/account/account-security/signing-in".into())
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

struct FakeProvisioner;

#[async_trait]
impl UserProvisioner for FakeProvisioner {
    async fn provision(
        &self,
        _identity: &OidcValidatedIdentity,
    ) -> Result<AuthenticatedUser, PortError> {
        Ok(user())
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
    emails: Arc<EnrollmentEmails>,
}

#[derive(Default)]
struct EnrollmentEmails {
    sent: Mutex<Vec<PasskeyEnrollmentEmail>>,
    fail: Mutex<bool>,
}

#[async_trait]
impl PasskeyEmailEnrollment for EnrollmentEmails {
    async fn send_enrollment_email(
        &self,
        request: &PasskeyEnrollmentEmail,
    ) -> Result<(), PortError> {
        if *self.fail.lock().unwrap() {
            return Err(PortError::new(
                "smtp_unavailable",
                "synthetic delivery failure",
            ));
        }
        self.sent.lock().unwrap().push(request.clone());
        Ok(())
    }
}

fn harness() -> Harness {
    harness_with_passkeys(true)
}

fn harness_with_passkeys(passkeys_enabled: bool) -> Harness {
    harness_with_native(passkeys_enabled, false)
}

fn harness_with_native(passkeys_enabled: bool, native_enabled: bool) -> Harness {
    let sessions = Arc::new(MemorySessions::default());
    let states = Arc::new(MemoryStates::default());
    let oidc = Arc::new(FakeOidc {
        native_enabled,
        ..FakeOidc::default()
    });
    let events = Arc::new(MemoryEvents::default());
    let emails = Arc::new(EnrollmentEmails::default());
    let app = AuthApplication::new(
        AuthApplicationPorts {
            passkey_email: Some(emails.clone()),
            sessions: sessions.clone(),
            pkce_states: states.clone(),
            oidc: oidc.clone(),
            provisioner: Arc::new(FakeProvisioner),
            events: events.clone(),
            audit: Some(Arc::new(FailingAudit)),
        },
        AuthApplicationConfig {
            passkeys_enabled,
            passkey_client_id: "marty-ui".into(),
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
        emails,
    }
}

async fn native_command(h: &Harness, token: &str) -> marty_auth::NativeCallbackCommand {
    let start = h
        .app
        .initiate_login(
            InitiateLoginCommand {
                redirect_uri: Some("/console".into()),
                oidc_redirect_uri: Some("https://ui.example/v1/auth/callback".into()),
                ui_locales: None,
                reauthenticate: true,
            },
            now(),
        )
        .await
        .unwrap();
    marty_auth::NativeCallbackCommand {
        callback: HandleCallbackCommand {
            code: "fixture-code".into(),
            state: start.state,
            ip_address: None,
            user_agent: None,
        },
        origin: "https://authorization.example.invalid".into(),
        native_access_token: token.into(),
    }
}

#[tokio::test]
async fn native_login_requires_post_proof_and_consumes_bypassed_state() {
    let h = harness_with_native(false, true);
    let command = native_command(&h, "native-valid").await;
    assert!(h
        .app
        .handle_callback(command.callback.clone(), now())
        .await
        .is_err());
    assert!(h.oidc.validated_nonce.lock().unwrap().is_none());
    assert!(matches!(
        h.app.handle_native_callback(command, now()).await,
        Err(AuthApplicationError::InvalidState)
    ));
    assert!(h.sessions.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn native_login_retains_separate_evidence_and_discards_provider_bearers() {
    let h = harness_with_native(false, true);
    let command = native_command(&h, "native-valid").await;
    let result = h.app.handle_native_callback(command, now()).await.unwrap();
    assert_eq!(*h.oidc.native_revocations.lock().unwrap(), 1);
    assert!(result.session.id_token.is_none());
    assert!(result.session.refresh_token.is_none());
    assert_eq!(
        result
            .session
            .native_authentication
            .unwrap()
            .factor_authenticated_at,
        now().unix_timestamp() - 1
    );
    assert!(result.session.oidc_claims.unwrap().get("aal").is_none());
    let again = native_command(&h, "native-valid").await;
    assert!(h.app.handle_native_callback(again, now()).await.is_err());
    assert_eq!(*h.oidc.native_revocations.lock().unwrap(), 1);
    assert_eq!(h.sessions.0.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn native_proof_validation_revocation_and_origin_failures_create_no_sessions() {
    for failure in ["invalid-proof", "revocation", "origin", "policy-change"] {
        let h = harness_with_native(false, true);
        let mut command = native_command(
            &h,
            if failure == "invalid-proof" {
                "native-invalid"
            } else {
                "native-valid"
            },
        )
        .await;
        if failure == "revocation" {
            *h.oidc.native_revocation_fails.lock().unwrap() = true;
        }
        if failure == "origin" {
            command.origin = "https://attacker.invalid".into();
        }
        if failure == "policy-change" {
            h.states
                .0
                .lock()
                .unwrap()
                .get_mut(&command.callback.state)
                .unwrap()
                .native_proof_origin = None;
        }
        assert!(
            h.app.handle_native_callback(command, now()).await.is_err(),
            "accepted {failure}"
        );
        assert!(h.sessions.0.lock().unwrap().is_empty());
        assert!(h.events.0.lock().unwrap().is_empty());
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
    assert!(!request.code_challenge.is_empty());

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
    Session::create(SessionSpec {
        user: user(),
        ttl_seconds: 600,
        now: now(),
        ip_address: None,
        user_agent: None,
        id_token: Some("original-id-token".into()),
        refresh_token: None,
        oidc_claims: Some(json!({"sub":"user-1"})),
    })
}

#[tokio::test]
async fn credential_accounts_enroll_via_native_email_with_no_local_password_or_invented_oidc_state()
{
    for exchanged_token in [false, true] {
        let harness = harness();
        let mut original = enrollment_session();
        original.user.user_id = "internal-application-id".into();
        original.keycloak_subject = Some("keycloak-account-id".into());
        original.id_token = exchanged_token.then(|| "exchanged-token".into());
        original.oidc_claims = exchanged_token.then(|| json!({"sub":"keycloak-account-id"}));
        harness.sessions.save(&original).await.unwrap();
        assert!(harness.app.passkey_enrollment_available(&original));
        let result = harness
            .app
            .initiate_passkey_enrollment(&original.session_id, enrollment_command(), now())
            .await
            .unwrap();
        assert_eq!(result, PasskeyEnrollmentStart::EmailSent);
        assert_eq!(
            harness.emails.sent.lock().unwrap().as_slice(),
            &[PasskeyEnrollmentEmail {
                subject: "keycloak-account-id".into(),
                expected_email: "alice@example.com".into(),
                client_id: "marty-ui".into(),
                redirect_uri: "https://ui.example/console/profile".into(),
            }]
        );
        assert_eq!(
            harness.sessions.get(&original.session_id).await.unwrap(),
            Some(original)
        );
        assert!(harness.states.0.lock().unwrap().is_empty());
        assert!(harness.oidc.authorization.lock().unwrap().is_none());
        assert!(harness.events.0.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn enrollment_email_rejects_stale_contradictory_and_cross_origin_bindings_and_delivery_failure(
) {
    for mutation in ["stale", "future", "conflict", "foreign", "delivery"] {
        let harness = harness();
        let mut original = enrollment_session();
        original.keycloak_subject = Some("keycloak-account-id".into());
        original.id_token = None;
        original.oidc_claims = None;
        if mutation == "stale" {
            original.created_at = now() - Duration::seconds(301);
        }
        if mutation == "future" {
            original.created_at = now() + Duration::seconds(1);
        }
        if mutation == "conflict" {
            original.oidc_claims = Some(json!({"sub":"other-account"}));
        }
        if mutation == "delivery" {
            *harness.emails.fail.lock().unwrap() = true;
        }
        let mut command = enrollment_command();
        if mutation == "foreign" {
            command.redirect_uri = Some("https://foreign.example/".into());
        }
        harness.sessions.save(&original).await.unwrap();
        assert!(harness
            .app
            .initiate_passkey_enrollment(&original.session_id, command, now())
            .await
            .is_err());
        assert!(harness.emails.sent.lock().unwrap().is_empty());
        assert!(harness.states.0.lock().unwrap().is_empty());
    }
}

#[test]
fn management_requires_an_enabled_bound_non_impersonated_session() {
    let enabled = harness();
    let disabled = harness_with_passkeys(false);
    let mut session = enrollment_session();
    let target = "https://ui.example/console/profile";
    assert!(enabled
        .app
        .passkey_management_url(&session, target)
        .is_some());
    assert!(disabled
        .app
        .passkey_management_url(&session, target)
        .is_none());
    session.id_token = None;
    session.oidc_claims = None;
    assert!(enabled
        .app
        .passkey_management_url(&session, target)
        .is_none());
    session.keycloak_subject = Some("trusted-badge-account".into());
    assert!(enabled
        .app
        .passkey_management_url(&session, target)
        .is_some());
    session.user.impersonation = Some(serde_json::from_value(json!({"active":true})).unwrap());
    assert!(enabled
        .app
        .passkey_management_url(&session, target)
        .is_none());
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
async fn callback_enforces_retained_freshness_before_provisioning_even_if_config_changes() {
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
    original.user.organization_id = Some("original-org".into());
    harness.sessions.save(&original).await.unwrap();
    let start = harness
        .app
        .initiate_passkey_enrollment(&original.session_id, enrollment_command(), now())
        .await
        .unwrap();
    let PasskeyEnrollmentStart::Authorization(start) = start else {
        panic!("OIDC enrollment must use PKCE");
    };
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
        if mutation == "subject" {
            original.oidc_claims = Some(json!({"sub":"different-keycloak-subject"}));
        }
        harness.sessions.save(&original).await.unwrap();
        let start = harness
            .app
            .initiate_passkey_enrollment(&original.session_id, enrollment_command(), now())
            .await
            .unwrap();
        let PasskeyEnrollmentStart::Authorization(start) = start else {
            panic!("OIDC enrollment must use PKCE");
        };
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
        assert_eq!(harness.sessions.0.lock().unwrap().len(), 1);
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
async fn native_fixed_api_callback_and_console_return_preserve_pkce_and_replay_guard() {
    let harness = harness_with_native(true, true);
    let console_return = "https://console.elevenid.example/console/profile?tab=security";
    let callback = "https://api.elevenid.example/v1/auth/callback";
    let initiated = harness
        .app
        .initiate_login(
            InitiateLoginCommand {
                redirect_uri: Some(console_return.into()),
                oidc_redirect_uri: Some(callback.into()),
                ui_locales: None,
                reauthenticate: true,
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
    {
        use base64::Engine as _;
        use sha2::Digest as _;
        let authorization = harness.oidc.authorization.lock().unwrap();
        let authorization = authorization.as_ref().unwrap();
        assert!(authorization.reauthenticate);
        assert_eq!(authorization.state, initiated.state);
        assert_eq!(Some(authorization.nonce.as_str()), stored.nonce.as_deref());
        assert_eq!(
            authorization.code_challenge,
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(stored.code_verifier.as_bytes()))
        );
    }
    let command = || marty_auth::NativeCallbackCommand {
        callback: HandleCallbackCommand {
            code: "synthetic-code".into(),
            state: initiated.state.clone(),
            ip_address: None,
            user_agent: None,
        },
        native_access_token: "native-valid".into(),
        origin: "https://authorization.example.invalid".into(),
    };
    let result = harness
        .app
        .handle_native_callback(command(), now())
        .await
        .unwrap();
    assert_eq!(result.redirect_uri, console_return);
    let exchanges = harness.oidc.exchanges.lock().unwrap().clone();
    assert_eq!(exchanges.len(), 1);
    assert_eq!(exchanges[0].redirect_uri.as_deref(), Some(callback));
    assert_eq!(exchanges[0].code_verifier, stored.code_verifier);
    assert!(matches!(
        harness.app.handle_native_callback(command(), now()).await,
        Err(AuthApplicationError::InvalidState)
    ));
    assert_eq!(harness.oidc.exchanges.lock().unwrap().len(), 1);
}
