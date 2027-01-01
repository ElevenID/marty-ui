use std::sync::Arc;

use marty_auth::{
    auth_event_message, credential_verification_request, domain_event, AuthEvent,
    AuthEventPublisher, AuthGrpcChannelFactories, MmfAuthEventPublisher,
    StartCredentialVerification,
};
use mmf_messaging::{
    EventFilter, MemoryTransport, MessageConsumer, MessageTransport, MessagingConfig, Subscription,
};
use mmf_platform::{GrpcChannelConfig, GrpcChannelFactory, GrpcTlsMaterial};
use serde_json::Value;

fn contract() -> Value {
    serde_json::from_str(include_str!(
        "../../../../contracts/auth-service-transport-behavior.json"
    ))
    .unwrap()
}

#[test]
fn flow_request_uses_only_the_application_binding_and_cannot_supply_policy_overrides() {
    let request = credential_verification_request(&StartCredentialVerification {
        application_id: "credential-login".into(),
        external_reference: "login-nonce".into(),
        organization_id: "org-1".into(),
        callback_url: "https://auth.example/callback".into(),
    });
    let expected = &contract()["flow_verification"];
    assert_eq!(expected["rpc"], "StartBoundVerification");
    assert_eq!(expected["static_policy_override"], false);
    assert_eq!(request.application_id, "credential-login");
    assert_eq!(request.external_reference, "login-nonce");
    assert_eq!(request.organization_id, "org-1");
    assert_eq!(request.callback_url, "https://auth.example/callback");
}

#[test]
fn managed_flow_response_must_match_tenant_application_and_definition() {
    use marty_auth::{
        flow_proto::{BoundVerificationResponse, VerificationRequestResponse},
        managed_credential_verification_flow,
    };
    let response = BoundVerificationResponse {
        verification: Some(VerificationRequestResponse {
            instance_id: "flow-1".into(),
            flow_definition_id: "definition-1".into(),
            presentation_policy_id: "policy-1".into(),
            request_uri: "openid4vp://authorize?request_uri=request".into(),
            ..Default::default()
        }),
        organization_id: "org-1".into(),
        application_id: "credential-login".into(),
        flow_definition_id: "definition-1".into(),
        flow_definition_version: 3,
        policy_configuration_digest: format!("sha256:{}", "a".repeat(64)),
        binding_revision: 7,
        require_active_membership: true,
    };
    let flow = managed_credential_verification_flow(response.clone(), "org-1", "credential-login")
        .unwrap();
    assert_eq!(flow.managed_binding.presentation_policy_id, "policy-1");
    for mutation in 0..10 {
        let mut changed = response.clone();
        match mutation {
            0 => changed.organization_id = "org-2".into(),
            1 => changed.application_id = "other-app".into(),
            2 => changed.flow_definition_version = 0,
            3 => changed.binding_revision = 0,
            4 => changed.require_active_membership = false,
            5 => changed.policy_configuration_digest = "not-a-digest".into(),
            6 => changed.verification.as_mut().unwrap().flow_definition_id = "other".into(),
            7 => changed.verification = None,
            8 => changed.verification.as_mut().unwrap().instance_id.clear(),
            _ => changed.verification.as_mut().unwrap().request_uri.clear(),
        }
        assert!(
            managed_credential_verification_flow(changed, "org-1", "credential-login").is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn managed_principal_requires_exact_active_membership_and_never_attests_email() {
    use marty_auth::{
        managed_credential_principal,
        organization_proto::{MemberResponse, RoleSummary},
    };
    let member = MemberResponse {
        organization_id: "org-1".into(),
        user_id: "principal-1".into(),
        email: "stored@example.com".into(),
        status: "ACTIVE".into(),
        roles: vec![RoleSummary {
            name: "reviewer".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let user = managed_credential_principal(member.clone(), "org-1", "principal-1").unwrap();
    assert_eq!(user.email, "stored@example.com");
    assert_eq!(user.roles, ["reviewer"]);
    assert!(!user.email_verified);
    for mutation in 0..5 {
        let mut changed = member.clone();
        match mutation {
            0 => changed.organization_id = "org-2".into(),
            1 => changed.user_id = "same-email-other-principal".into(),
            2 => changed.status = "invited".into(),
            3 => changed.status = "disabled".into(),
            _ => changed.email.clear(),
        }
        assert!(managed_credential_principal(changed, "org-1", "principal-1").is_none());
    }
}

#[tokio::test]
async fn both_grpc_clients_are_created_only_by_shared_mmf_factories() {
    fn factory(target: &str) -> GrpcChannelFactory {
        GrpcChannelFactory::new(
            GrpcChannelConfig {
                target: target.into(),
                ..GrpcChannelConfig::default()
            },
            GrpcTlsMaterial::default(),
        )
        .unwrap()
    }
    let clients = AuthGrpcChannelFactories {
        flow: factory("http://flow:9011"),
        organization: factory("http://organization:9002"),
        service_token: "s".repeat(32),
    }
    .connect_lazy()
    .unwrap();
    let _ = clients.credential_verification();
    let _ = clients.managed_credential_principals();
    let _ = clients.managed_oidc_authentication();
}

#[tokio::test]
async fn auth_events_use_one_mmf_envelope_and_transport() {
    let transport = Arc::new(MemoryTransport::new(MessagingConfig::default()).unwrap());
    transport.connect().await.unwrap();
    transport
        .subscribe(Subscription {
            id: "test".into(),
            topic: contract()["auth_events"]["topic"].as_str().unwrap().into(),
            consumer_group: None,
            filter: EventFilter::default(),
        })
        .await
        .unwrap();
    let publisher = MmfAuthEventPublisher::new(transport.clone());
    let events = [
        AuthEvent::UserAuthenticated {
            user_id: "user-1".into(),
            email: "alice@example.com".into(),
            organization_id: Some("org-1".into()),
            ip_address: Some("192.0.2.1".into()),
        },
        AuthEvent::SessionCreated {
            session_id: "session-1".into(),
            user_id: "user-1".into(),
            organization_id: Some("org-1".into()),
            expires_at: marty_service_contracts::utc_timestamp::parse("2026-08-22T00:00:00Z")
                .unwrap(),
        },
        AuthEvent::UserLoggedOut {
            user_id: "user-1".into(),
            session_id: "session-1".into(),
            logout_type: "user_initiated".into(),
            organization_id: Some("org-1".into()),
        },
        AuthEvent::SessionRevoked {
            session_id: "session-1".into(),
            user_id: "user-1".into(),
            revoked_by: "user-1".into(),
            reason: "logout".into(),
            organization_id: Some("org-1".into()),
        },
    ];
    for event in &events {
        publisher.publish(event).await.unwrap();
    }
    let messages = transport.poll("test", 10, u64::MAX - 1).await.unwrap();
    let behavior = contract();
    let expected = behavior["auth_events"]["message_types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    let actual = messages
        .iter()
        .map(|message| message.message_type.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(actual, expected);
    assert!(messages
        .iter()
        .all(|message| message.topic == "auth.events"));
    assert!(messages
        .iter()
        .all(|message| message.metadata.tenant_id.as_deref() == Some("org-1")));
    assert_eq!(
        auth_event_message(&events[0])
            .unwrap()
            .metadata
            .tenant_id
            .as_deref(),
        Some("org-1")
    );
    let event = domain_event(auth_event_message(&events[0]).unwrap()).unwrap();
    assert_eq!(event.event_type, "user_authenticated");
    assert_eq!(event.aggregate_id, "user-1");
    assert_eq!(event.aggregate_type, "auth");
    assert_eq!(event.organization_id, "org-1");
    assert_eq!(event.data["email"], "alice@example.com");
    let session_message = auth_event_message(&events[1]).unwrap();
    assert_eq!(
        session_message.payload["expires_at"],
        "2026-08-22T00:00:00Z"
    );
    assert_eq!(
        serde_json::from_value::<AuthEvent>(session_message.payload.clone()).unwrap(),
        events[1]
    );
    let session_event = domain_event(session_message).unwrap();
    assert_eq!(session_event.data["expires_at"], "2026-08-22T00:00:00Z");
}
