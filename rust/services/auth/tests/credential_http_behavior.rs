#[path = "support/credential_flow.rs"]
pub mod credential_flow;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use marty_auth::{
    CredentialCallbackApplication, CredentialCallbackConfig, CredentialHttpError,
    CredentialLoginHttpApplication, CredentialLoginPageInput, CredentialLoginPageRenderer,
    CredentialLoginPoll, CredentialLoginStartConfig, CredentialLoginStateStore,
    CredentialVerificationFlow, CredentialVerificationStarter, ManagedCredentialPrincipalResolver,
    OidcUserInfo, PortError, Session, SessionRepository, StartCredentialVerification,
};
use mmf_data::MemoryCache;

#[derive(Default)]
struct Sessions;

#[async_trait]
impl SessionRepository for Sessions {
    async fn save(&self, _: &Session) -> Result<(), PortError> {
        Ok(())
    }
    async fn get(&self, _: &str) -> Result<Option<Session>, PortError> {
        Ok(None)
    }
    async fn delete(&self, _: &str) -> Result<(), PortError> {
        Ok(())
    }
    async fn get_by_user(&self, _: &str) -> Result<Vec<Session>, PortError> {
        Ok(Vec::new())
    }
    async fn delete_all_for_user(&self, _: &str) -> Result<usize, PortError> {
        Ok(0)
    }
}

struct FlowStub {
    request: Mutex<Option<StartCredentialVerification>>,
    response: CredentialVerificationFlow,
}

#[async_trait]
impl CredentialVerificationStarter for FlowStub {
    async fn start(
        &self,
        request: &StartCredentialVerification,
    ) -> Result<CredentialVerificationFlow, PortError> {
        *self.request.lock().unwrap() = Some(request.clone());
        Ok(self.response.clone())
    }
}

struct Renderer;

impl CredentialLoginPageRenderer for Renderer {
    fn render(&self, input: &CredentialLoginPageInput) -> Result<String, PortError> {
        Ok(format!(
            "<html data-nonce=\"{}\" data-flow=\"{}\">{}</html>",
            input.nonce, input.flow_instance_id, input.oid4vp_uri
        ))
    }
}

struct NoPrincipals;
#[async_trait]
impl ManagedCredentialPrincipalResolver for NoPrincipals {
    async fn resolve_existing_principal(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Option<OidcUserInfo>, PortError> {
        panic!("login start must not resolve or provision an account")
    }
}

fn application(
    flow: Arc<FlowStub>,
) -> (
    CredentialLoginHttpApplication,
    Arc<CredentialLoginStateStore>,
) {
    let state = Arc::new(
        CredentialLoginStateStore::new(Arc::new(MemoryCache::default()), credential_flow::policy())
            .unwrap(),
    );
    let callback = Arc::new(CredentialCallbackApplication::new(
        state.clone(),
        Arc::new(Sessions),
        Arc::new(NoPrincipals),
        CredentialCallbackConfig {
            session_ttl_seconds: 86_400,
        },
    ));
    let application = CredentialLoginHttpApplication::new(
        state.clone(),
        callback,
        flow,
        Arc::new(Renderer),
        CredentialLoginStartConfig {
            application_id: "credential-login".into(),
            organization_id: "org-1".into(),
            auth_service_internal_url: "http://auth:8001/base/".into(),
        },
    )
    .unwrap();
    (application, state)
}

#[tokio::test]
async fn start_binds_flow_callback_persists_pending_state_and_renders_page() {
    let flow = Arc::new(FlowStub {
        request: Mutex::new(None),
        response: CredentialVerificationFlow {
            managed_binding: credential_flow::binding(),
            instance_id: "flow-1".into(),
            request_uri: "openid4vp://authorize?request_uri=https%3A%2F%2Fflow%2Frequest".into(),
            qr_code_data: String::new(),
        },
    });
    let (application, _) = application(flow.clone());
    let now = marty_service_contracts::utc_timestamp::parse("2026-08-21T12:00:00Z").unwrap();
    let result = application.start(now).await.unwrap();
    assert!(result.html.contains(&result.nonce));
    assert!(result.html.contains("flow-1"));
    let request = flow.request.lock().unwrap().clone().unwrap();
    assert_eq!(request.organization_id, "org-1");
    assert_eq!(request.application_id, "credential-login");
    assert_eq!(request.external_reference, result.nonce);
    assert_eq!(
        request.callback_url,
        format!(
            "http://auth:8001/base/internal/v1/auth/credential-verified?nonce={}",
            result.nonce
        )
    );
    assert!(matches!(
        application.poll(&result.nonce, now).await.unwrap(),
        CredentialLoginPoll::Pending
    ));
}

#[tokio::test]
async fn malformed_flow_success_fails_closed_without_rendering_completion() {
    let flow = Arc::new(FlowStub {
        request: Mutex::new(None),
        response: CredentialVerificationFlow {
            managed_binding: credential_flow::binding(),
            instance_id: "flow-1".into(),
            request_uri: String::new(),
            qr_code_data: String::new(),
        },
    });
    let (application, _) = application(flow);
    assert!(matches!(
        application.start(time::OffsetDateTime::now_utc()).await,
        Err(CredentialHttpError::Unavailable(_))
    ));
}

#[test]
fn unsafe_or_incomplete_start_configuration_is_rejected() {
    for url in ["file:///tmp/auth", "https://user:pass@auth.example"] {
        let config = CredentialLoginStartConfig {
            application_id: "credential-login".into(),
            organization_id: "org-1".into(),
            auth_service_internal_url: url.into(),
        };
        assert!(config.validate().is_err());
    }
}

#[tokio::test]
async fn start_passes_trusted_application_and_nonce_and_rejects_mismatched_binding() {
    use marty_auth::ManagedCredentialFlowBinding;
    let binding = ManagedCredentialFlowBinding {
        organization_id: "org-1".into(),
        application_id: "credential-login".into(),
        flow_definition_id: "definition-1".into(),
        flow_definition_version: 3,
        presentation_policy_id: "managed-policy".into(),
        policy_configuration_digest: format!("sha256:{}", "a".repeat(64)),
        binding_revision: 2,
        require_active_membership: true,
    };
    let response = CredentialVerificationFlow {
        instance_id: "managed-instance".into(),
        request_uri: "openid4vp://authorize?request_uri=request".into(),
        qr_code_data: String::new(),
        managed_binding: binding,
    };
    let flow = Arc::new(FlowStub {
        request: Mutex::new(None),
        response: response.clone(),
    });
    let (app, _) = application(flow.clone());
    let start = app.start(time::OffsetDateTime::now_utc()).await.unwrap();
    let request = flow.request.lock().unwrap().clone().unwrap();
    assert_eq!(request.application_id, "credential-login");
    assert_eq!(request.external_reference, start.nonce);
    assert_eq!(request.organization_id, "org-1");

    for mismatch in 0..4 {
        let mut changed = response.clone();
        match mismatch {
            0 => changed.managed_binding.require_active_membership = false,
            1 => changed.managed_binding.organization_id = "org-2".into(),
            2 => changed.managed_binding.application_id = "other-app".into(),
            _ => changed.managed_binding.policy_configuration_digest.clear(),
        }
        let (app, _) = application(Arc::new(FlowStub {
            request: Mutex::new(None),
            response: changed,
        }));
        assert!(app.start(time::OffsetDateTime::now_utc()).await.is_err());
    }
}
