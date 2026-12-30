#[path = "support/credential_flow.rs"]
pub mod credential_flow;

use async_trait::async_trait;
use credential_flow::{now, pending, policy, signed_payload};
use marty_auth::{
    CredentialCallbackApplication, CredentialCallbackConfig, CredentialCallbackContext,
    CredentialCallbackResult, CredentialLoginStateStore, ManagedCredentialPrincipalResolver,
    OidcUserInfo, PortError, Session, SessionRepository,
};
use mmf_data::MemoryCache;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Sessions(Mutex<Vec<Session>>);

#[async_trait]
impl SessionRepository for Sessions {
    async fn save(&self, session: &Session) -> Result<(), PortError> {
        let mut sessions = self.0.lock().unwrap();
        if let Some(existing) = sessions
            .iter_mut()
            .find(|candidate| candidate.session_id == session.session_id)
        {
            *existing = session.clone();
        } else {
            sessions.push(session.clone());
        }
        Ok(())
    }

    async fn get(&self, session_id: &str) -> Result<Option<Session>, PortError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|session| session.session_id == session_id)
            .cloned())
    }

    async fn delete(&self, session_id: &str) -> Result<(), PortError> {
        self.0
            .lock()
            .unwrap()
            .retain(|session| session.session_id != session_id);
        Ok(())
    }

    async fn get_by_user(&self, user_id: &str) -> Result<Vec<Session>, PortError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|session| session.user.user_id == user_id)
            .cloned()
            .collect())
    }

    async fn delete_all_for_user(&self, user_id: &str) -> Result<usize, PortError> {
        let mut sessions = self.0.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|session| session.user.user_id != user_id);
        Ok(before - sessions.len())
    }
}

struct Principals {
    outcome: &'static str,
    requests: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl ManagedCredentialPrincipalResolver for Principals {
    async fn resolve_existing_principal(
        &self,
        organization_id: &str,
        subject: &str,
    ) -> Result<Option<OidcUserInfo>, PortError> {
        self.requests
            .lock()
            .unwrap()
            .push((organization_id.into(), subject.into()));
        if self.outcome == "unavailable" {
            return Err(PortError::new(
                "membership_unavailable",
                "organization service unavailable",
            ));
        }
        if self.outcome == "missing" || subject != "member-1" {
            return Ok(None);
        }
        let mut user = OidcUserInfo::from_claims(
            &json!({
                "sub":"member-1", "email":"stored@example.com", "email_verified":false,
                "given_name":"Stored", "family_name":"Member", "organization_id":"org-1", "roles":["reviewer"]
            }),
            None,
        );
        match self.outcome {
            "wrong-subject" => user.sub = "other-member".into(),
            "wrong-org" => user.organization_id = Some("other-org".into()),
            "empty-email" => user.email.clear(),
            _ => {}
        }
        Ok(Some(user))
    }
}

async fn application(
    nonce: &str,
    outcome: &'static str,
) -> (
    CredentialCallbackApplication,
    Arc<Sessions>,
    Arc<Principals>,
) {
    let state = Arc::new(
        CredentialLoginStateStore::new(Arc::new(MemoryCache::default()), policy()).unwrap(),
    );
    state
        .save_pending(
            &pending(nonce),
            marty_service_contracts::utc_timestamp::unix_millis(now()) as u64,
        )
        .await
        .unwrap();
    let sessions = Arc::new(Sessions::default());
    let principals = Arc::new(Principals {
        outcome,
        requests: Mutex::new(vec![]),
    });
    (
        CredentialCallbackApplication::new(
            state,
            sessions.clone(),
            principals.clone(),
            CredentialCallbackConfig {
                session_ttl_seconds: 86_400,
            },
        ),
        sessions,
        principals,
    )
}

fn context(nonce: &str) -> CredentialCallbackContext {
    CredentialCallbackContext {
        nonce: nonce.into(),
        ip_address: Some("127.0.0.1".into()),
        user_agent: Some("callback-test".into()),
    }
}

#[tokio::test]
async fn credential_login_uses_only_existing_member_attributes_and_is_retry_idempotent() {
    let (app, sessions, principals) = application("member-login", "active").await;
    let (payload, headers) = signed_payload(
        json!({
            "sub":"member-1", "email":"attacker@example.com", "email_verified":true,
            "given_name":"Attacker", "role":"administrator", "roles":["owner"],
            "organization_id":"attacker-org", "organization":{"attacker-org":{"name":"Attacker"}},
            "member_id":"other-applicant", "credentialSubject":{"id":"did:example:attacker"},
            "auth_time":now().unix_timestamp(), "amr":["otp"], "acr":"2", "aal":"aal2",
            "revocation_checked":true, "revocation_status":"valid"
        }),
        "allow",
        "",
    );
    let result = app
        .handle(&payload, &headers, &context("member-login"), now())
        .await
        .unwrap();
    let CredentialCallbackResult::Completed { session_id } = result else {
        panic!("{result:?}")
    };
    assert_eq!(
        app.handle(&payload, &headers, &context("member-login"), now())
            .await
            .unwrap(),
        CredentialCallbackResult::AlreadyProcessed
    );
    let saved = sessions.0.lock().unwrap();
    assert_eq!(saved.len(), 1);
    let session = &saved[0];
    assert_eq!(session.session_id, session_id);
    assert_eq!(session.user.user_id, "member-1");
    assert_eq!(session.user.email, "stored@example.com");
    assert_eq!(session.user.given_name.as_deref(), Some("Stored"));
    assert_eq!(session.user.roles, ["reviewer"]);
    assert_eq!(session.user.organization_id.as_deref(), Some("org-1"));
    assert!(session.user.applicant_id.is_none());
    assert!(session.user.did_subject.is_none());
    assert!(session.managed_authentication.is_none());
    assert!(session.id_token.is_none());
    assert!(session.refresh_token.is_none());
    assert!(session.oidc_claims.is_none());
    assert_eq!(
        principals.requests.lock().unwrap().as_slice(),
        &[("org-1".into(), "member-1".into())]
    );
}

#[tokio::test]
async fn missing_inactive_mismatched_or_unavailable_membership_never_creates_a_session() {
    for outcome in [
        "missing",
        "unavailable",
        "wrong-subject",
        "wrong-org",
        "empty-email",
    ] {
        let (app, sessions, _) = application("member-login", outcome).await;
        let (payload, headers) = signed_payload(
            json!({"sub":"member-1", "email":"stored@example.com"}),
            "allow",
            "",
        );
        let result = app
            .handle(&payload, &headers, &context("member-login"), now())
            .await
            .unwrap();
        assert_eq!(
            result,
            CredentialCallbackResult::Denied {
                reason_code: if outcome == "unavailable" {
                    "managed_principal_unavailable"
                } else {
                    "managed_principal_not_eligible"
                }
                .into()
            },
            "{outcome}"
        );
        assert!(sessions.0.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn local_subject_is_mandatory_and_email_never_selects_an_account() {
    for subject in [
        Value::Null,
        json!(""),
        json!(" member-1"),
        json!(42),
        json!("other-member"),
    ] {
        let (app, sessions, principals) = application("member-login", "active").await;
        let (payload, headers) = signed_payload(
            json!({"sub":subject, "email":"stored@example.com", "email_verified":true}),
            "allow",
            "",
        );
        assert!(matches!(
            app.handle(&payload, &headers, &context("member-login"), now())
                .await
                .unwrap(),
            CredentialCallbackResult::Denied { .. }
        ));
        assert!(sessions.0.lock().unwrap().is_empty());
        if subject != json!("other-member") {
            assert!(principals.requests.lock().unwrap().is_empty());
        }
    }
    let (app, sessions, principals) = application("member-login", "active").await;
    let (payload, headers) = signed_payload(json!({"email":"stored@example.com"}), "allow", "");
    assert!(matches!(
        app.handle(&payload, &headers, &context("member-login"), now())
            .await
            .unwrap(),
        CredentialCallbackResult::Denied { .. }
    ));
    assert!(sessions.0.lock().unwrap().is_empty());
    assert!(principals.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn issuer_subject_resolves_existing_member_without_credential_email() {
    let (app, sessions, _) = application("member-login", "active").await;
    let (payload, headers) = signed_payload(json!({"sub":"member-1"}), "allow", "");
    assert!(matches!(
        app.handle(&payload, &headers, &context("member-login"), now())
            .await
            .unwrap(),
        CredentialCallbackResult::Completed { .. }
    ));
    assert_eq!(
        sessions.0.lock().unwrap()[0].user.email,
        "stored@example.com"
    );
}

#[tokio::test]
async fn denied_verification_does_not_resolve_membership_or_create_a_session() {
    let (app, sessions, principals) = application("member-login", "active").await;
    let (payload, headers) =
        signed_payload(json!({"sub":"member-1"}), "deny", "credential is revoked");
    assert_eq!(
        app.handle(&payload, &headers, &context("member-login"), now())
            .await
            .unwrap(),
        CredentialCallbackResult::Denied {
            reason_code: "credential_revoked".into()
        }
    );
    assert!(sessions.0.lock().unwrap().is_empty());
    assert!(principals.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn forged_callback_cannot_reach_membership_or_session_creation() {
    let (app, sessions, principals) = application("member-login", "active").await;
    let (mut payload, headers) = signed_payload(json!({"sub":"member-1"}), "allow", "");
    payload
        .verified_claims
        .insert("sub".into(), json!("other-member"));
    assert!(app
        .handle(&payload, &headers, &context("member-login"), now())
        .await
        .is_err());
    assert!(sessions.0.lock().unwrap().is_empty());
    assert!(principals.requests.lock().unwrap().is_empty());
}
