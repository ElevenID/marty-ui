#[path = "support/credential_flow.rs"]
pub mod credential_flow;

use std::sync::Arc;

use marty_auth::{
    credential_callback_session_id, failure_payload, verify_credential_callback, CallbackClaim,
    CredentialCallbackHeaders, CredentialLoginPoll, CredentialLoginStateStore,
    CredentialStateError, CredentialVerifiedPayload, AUTH_CALLBACK_AUDIENCE,
};
use mmf_data::MemoryCache;
use mmf_push::{canonical_event_bytes, sign_event, verify_event_signature};
use serde_json::{json, Value};

fn fixture() -> Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../contracts/auth-login-state-behavior.json"
    )))
    .expect("auth login-state fixture")
}

fn webhook_helper_reference() -> Value {
    let reference: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../contracts/auth-webhook-helper-ascii-reference.json"
    )))
    .expect("captured Python ASCII webhook helper contract");
    assert_eq!(
        reference["schema"],
        "marty.auth-webhook-helper-ascii-reference/v1"
    );
    reference
}

fn verify_reference_event(signature: &str, secret: &str, event: &Value) -> bool {
    verify_event_signature(
        signature,
        secret,
        event["audience"].as_str().unwrap(),
        event["event"].as_str().unwrap(),
        event["event_id"].as_str().unwrap(),
        event["timestamp"].as_str().unwrap(),
        &event["payload"],
    )
}

#[test]
fn callback_signature_matches_retired_python_ascii_contract() {
    let reference = webhook_helper_reference();
    let case = &reference["signed_event"];
    let event = &case["event"];
    let secret = case["secret"].as_str().unwrap();
    assert_eq!(event["audience"], AUTH_CALLBACK_AUDIENCE);
    let canonical = canonical_event_bytes(
        event["audience"].as_str().unwrap(),
        event["event"].as_str().unwrap(),
        event["event_id"].as_str().unwrap(),
        event["timestamp"].as_str().unwrap(),
        &event["payload"],
    )
    .unwrap();
    assert_eq!(
        canonical,
        case["canonical_event_utf8"].as_str().unwrap().as_bytes()
    );
    let signature = sign_event(
        secret,
        event["audience"].as_str().unwrap(),
        event["event"].as_str().unwrap(),
        event["event_id"].as_str().unwrap(),
        event["timestamp"].as_str().unwrap(),
        &event["payload"],
    )
    .unwrap();
    assert_eq!(signature, case["signature"].as_str().unwrap());
    assert_eq!(case["valid"], true);
    assert!(verify_reference_event(&signature, secret, event));
    let tampered = case["tampered"].as_array().unwrap();
    assert_eq!(tampered.len(), 2);
    for (mutation, field) in tampered.iter().zip(["event_id", "audience"]) {
        assert_eq!(mutation["field"], field);
        assert_eq!(mutation["valid"], false);
        let mut changed = event.clone();
        changed[field] = mutation["value"].clone();
        assert_ne!(changed[field], event[field]);
        assert!(!verify_reference_event(&signature, secret, &changed));
    }
}

#[test]
fn callback_signature_preserves_retired_python_weak_secret_rejection() {
    let reference = webhook_helper_reference();
    let case = &reference["weak_event"];
    let event = &case["event"];
    let secret = case["secret"].as_str().unwrap();
    let error = sign_event(
        secret,
        event["audience"].as_str().unwrap(),
        event["event"].as_str().unwrap(),
        event["event_id"].as_str().unwrap(),
        event["timestamp"].as_str().unwrap(),
        &event["payload"],
    )
    .expect_err("the Python reference rejects weak signing secrets");
    // Match the original test's diagnostic substring, not Python exception
    // identity or native error wrapping. All cryptography stays in mmf-push.
    let detail = case["sign_error_contains"].as_str().unwrap();
    assert_eq!(detail, "at least 32 bytes");
    assert!(case["sign_error"].as_str().unwrap().contains(detail));
    assert!(error.to_string().contains(detail));
    assert_eq!(case["valid"], false);
    assert!(!verify_reference_event(
        case["signature"].as_str().unwrap(),
        secret,
        event,
    ));
}

use credential_flow::{pending, policy};

fn test_nonce() -> String {
    format!("test-{}", uuid::Uuid::new_v4())
}

fn payload() -> CredentialVerifiedPayload {
    credential_flow::signed_payload(
        json!({"sub":"member-1", "email":"alice@example.com"}),
        "allow",
        "",
    )
    .0
}

#[test]
fn failure_and_session_id_kernels_match_shared_vectors() {
    let fixture = fixture();
    for case in fixture["session_id_vectors"].as_array().unwrap() {
        assert_eq!(
            credential_callback_session_id(
                case["secret"].as_str().unwrap(),
                case["flow_instance_id"].as_str().unwrap(),
                case["nonce"].as_str().unwrap(),
            )
            .to_string(),
            case["expected"].as_str().unwrap()
        );
    }
    for case in fixture["failure_cases"].as_array().unwrap() {
        let failure = failure_payload(case["reason"].as_str().unwrap());
        assert_eq!(failure.reason_code.as_deref(), case["reason_code"].as_str());
        assert!(failure
            .message
            .as_deref()
            .unwrap()
            .contains(case["message_contains"].as_str().unwrap()));
        assert_eq!(failure.detail.is_some(), case["detail"].as_bool().unwrap());
    }
}

#[test]
fn callback_authentication_is_digest_event_signature_and_time_bound() {
    let payload = payload();
    let now = marty_service_contracts::utc_timestamp::parse("2026-08-20T12:00:00Z").unwrap();
    let timestamp = marty_service_contracts::utc_timestamp::format_with_offset(now);
    let payload_value = serde_json::to_value(&payload).unwrap();
    let headers = CredentialCallbackHeaders {
        event: "flow.verification_completed".into(),
        audience: AUTH_CALLBACK_AUDIENCE.into(),
        event_id: payload.flow_instance_id.clone(),
        timestamp: timestamp.clone(),
        signature: sign_event(
            &policy().secret,
            AUTH_CALLBACK_AUDIENCE,
            "flow.verification_completed",
            &payload.flow_instance_id,
            &timestamp,
            &payload_value,
        )
        .unwrap(),
    };
    verify_credential_callback(&payload, &headers, &policy().secret, now, 300)
        .expect("fresh callback");
    let expired = now + time::Duration::seconds(301);
    assert!(matches!(
        verify_credential_callback(&payload, &headers, &policy().secret, expired, 300),
        Err(CredentialStateError::InvalidCallback(_))
    ));
    let mut tampered = payload;
    tampered
        .verified_claims
        .insert("email".into(), json!("mallory@example.com"));
    assert!(verify_credential_callback(&tampered, &headers, &policy().secret, now, 300).is_err());
}

#[tokio::test]
async fn callback_claim_completion_poll_and_finalize_are_single_use() {
    let store = CredentialLoginStateStore::new(Arc::new(MemoryCache::default()), policy()).unwrap();
    let nonce = test_nonce();
    store.save_pending(&pending(&nonce), 1_000).await.unwrap();
    assert_eq!(
        store.poll(&nonce, 1_000).await.unwrap(),
        CredentialLoginPoll::Pending
    );
    assert!(matches!(
        store
            .claim_callback(&nonce, &payload(), 1_000)
            .await
            .unwrap(),
        CallbackClaim::Claimed(_)
    ));
    assert_eq!(
        store.claim_callback(&nonce, &payload(), 1_000).await,
        Err(CredentialStateError::AlreadyClaimed)
    );
    store
        .complete(&nonce, "flow-1", "session-1", true, "valid", 1_000)
        .await
        .unwrap();
    assert_eq!(
        store
            .claim_callback(&nonce, &payload(), 1_000)
            .await
            .unwrap(),
        CallbackClaim::AlreadyProcessed
    );
    assert!(matches!(
        store.poll(&nonce, 1_000).await.unwrap(),
        CredentialLoginPoll::Completed {
            revocation_checked: true,
            ..
        }
    ));
    let completion = store.finalize(&nonce, 1_000).await.unwrap().unwrap();
    assert_eq!(completion.session_id.as_deref(), Some("session-1"));
    assert!(store.finalize(&nonce, 1_000).await.unwrap().is_none());
}

#[tokio::test]
async fn mismatched_callbacks_fail_before_acquiring_the_lease() {
    let store = CredentialLoginStateStore::new(Arc::new(MemoryCache::default()), policy()).unwrap();
    let nonce = test_nonce();
    store.save_pending(&pending(&nonce), 1_000).await.unwrap();
    let mut wrong = payload();
    wrong.presentation_policy_id = "policy-2".into();
    assert!(store.claim_callback(&nonce, &wrong, 1_000).await.is_err());
    assert!(matches!(
        store
            .claim_callback(&nonce, &payload(), 1_000)
            .await
            .unwrap(),
        CallbackClaim::Claimed(_)
    ));
}

#[tokio::test]
async fn old_pending_logins_without_a_managed_binding_cannot_be_saved_or_claimed() {
    use mmf_data::CacheStore;
    let cache = Arc::new(MemoryCache::default());
    let store = CredentialLoginStateStore::new(cache.clone(), policy()).unwrap();
    for absent in [true, false] {
        let nonce = test_nonce();
        let mut old = serde_json::to_value(pending(&nonce)).unwrap();
        if absent {
            old.as_object_mut().unwrap().remove("managed_binding");
        } else {
            old["managed_binding"] = serde_json::Value::Null;
        }
        assert!(serde_json::from_value::<marty_auth::PendingCredentialLogin>(old.clone()).is_err());
        cache
            .set(
                &format!("marty:cred_login:pending:{nonce}"),
                serde_json::to_vec(&old).unwrap(),
                Some(900),
                1_000,
            )
            .await
            .unwrap();
        assert!(matches!(
            store.claim_callback(&nonce, &payload(), 1_000).await,
            Err(CredentialStateError::Serialization(_))
        ));
    }
    let mut invalid = pending("invalid-selection");
    invalid.managed_binding.application_id = "other-app".into();
    assert_eq!(
        store.save_pending(&invalid, 1_000).await,
        Err(CredentialStateError::InvalidState)
    );
}

#[test]
fn every_credential_callback_requires_policy_revision_and_durable_receipt() {
    let original = serde_json::to_value(payload()).unwrap();
    for field in ["policy_revision", "verification_receipt"] {
        for absent in [true, false] {
            let mut changed = original.clone();
            if absent {
                changed.as_object_mut().unwrap().remove(field);
            } else {
                changed[field] = serde_json::Value::Null;
            }
            assert!(
                serde_json::from_value::<CredentialVerifiedPayload>(changed).is_err(),
                "{field}, absent={absent}"
            );
        }
    }
}

#[test]
fn managed_denials_have_stable_public_messages_without_account_linking_diagnostics() {
    for reason in [
        "managed_subject_required",
        "managed_principal_not_eligible",
        "managed_principal_unavailable",
    ] {
        let failure = failure_payload(reason);
        assert_eq!(failure.reason_code.as_deref(), Some(reason));
        assert!(failure.detail.is_none());
        assert!(!failure.message.as_deref().unwrap().contains("Keycloak"));
        assert!(!failure.message.as_deref().unwrap().contains("email"));
    }
    for retired in [
        "keycloak_user_not_found",
        "keycloak_user_not_eligible",
        "keycloak_admin_unavailable",
        "missing email claim",
    ] {
        assert_eq!(
            failure_payload(retired).reason_code.as_deref(),
            Some("verification_failed")
        );
    }
}
