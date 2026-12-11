use std::sync::Arc;

use marty_auth::{
    AuthCacheKeySpace, AuthCacheRepository, AuthenticatedUser, PkceState, PkceStateRepository,
    Session, SessionRepository, SessionSpec, UserType,
};
use mmf_data::{CacheStore, MemoryCache};
use time::Duration;

fn user(user_id: &str) -> AuthenticatedUser {
    AuthenticatedUser {
        user_id: user_id.to_owned(),
        email: format!("{user_id}@example.com"),
        username: None,
        given_name: None,
        family_name: None,
        user_type: UserType::Applicant,
        applicant_id: None,
        roles: Vec::new(),
        organization_id: None,
        organization_name: None,
        organization: None,
        default_organization_id: None,
        default_organization_name: None,
        organizations: Vec::new(),
        organization_context_unavailable: false,
        organization_context_error: None,
        onboarding_completed: None,
        picture: None,
        impersonation: None,
        did_subject: None,
    }
}

fn repository(cache: Arc<MemoryCache>) -> AuthCacheRepository {
    AuthCacheRepository::new(cache, AuthCacheKeySpace::default())
}

fn session(user_id: &str) -> Session {
    Session::create(SessionSpec {
        user: user(user_id),
        ttl_seconds: 3_600,
        now: time::OffsetDateTime::now_utc(),
        ip_address: Some("127.0.0.1".to_owned()),
        user_agent: Some("browser".to_owned()),
        id_token: Some("id-token".to_owned()),
        refresh_token: Some("refresh-token".to_owned()),
        oidc_claims: Some(serde_json::json!({"trusted": true})),
    })
}

#[tokio::test]
async fn sessions_round_trip_and_user_index_operations_preserve_behavior() {
    let repository = repository(Arc::new(MemoryCache::default()));
    let mut first = session("user-1");
    first.keycloak_subject = Some("keycloak-account-distinct-from-user-1".to_owned());
    let second = session("user-1");
    SessionRepository::save(&repository, &first)
        .await
        .expect("save first session");
    SessionRepository::save(&repository, &second)
        .await
        .expect("save second session");
    assert_eq!(
        repository.get(&first.session_id).await.expect("get first"),
        Some(first.clone())
    );
    assert_eq!(
        repository
            .get_by_user("user-1")
            .await
            .expect("sessions by user")
            .len(),
        2
    );
    assert_eq!(
        repository
            .delete_all_for_user("user-1")
            .await
            .expect("delete all"),
        2
    );
    assert!(repository
        .get(&first.session_id)
        .await
        .expect("deleted first")
        .is_none());
    assert!(repository
        .get_by_user("user-1")
        .await
        .expect("empty user sessions")
        .is_empty());
}

#[tokio::test]
async fn native_provider_session_claim_is_shared_and_atomic_without_token_storage() {
    let cache = Arc::new(MemoryCache::default());
    let first = repository(cache.clone());
    let second = repository(cache);
    let evidence = marty_auth::NativeAuthenticationEvidence {
        issuer: "https://project.example.invalid/auth/v1".into(),
        subject: "subject".into(),
        provider_session_id: "session".into(),
        password_authenticated_at: 1,
        factor_authenticated_at: 2,
    };
    let (left, right) = tokio::join!(
        first.claim_native_authentication(&evidence),
        second.claim_native_authentication(&evidence)
    );
    assert_ne!(left.unwrap(), right.unwrap());
    assert!(!first.claim_native_authentication(&evidence).await.unwrap());
    let mut other = evidence;
    other.issuer = "https://other.example.invalid/auth/v1".into();
    assert!(first.claim_native_authentication(&other).await.unwrap());
}

#[test]
fn legacy_sessions_without_account_binding_remain_readable() {
    let mut encoded = serde_json::to_value(session("legacy-user")).expect("serialize session");
    encoded
        .as_object_mut()
        .expect("session object")
        .remove("keycloak_subject");
    let decoded: Session = serde_json::from_value(encoded).expect("read legacy session");
    assert_eq!(decoded.keycloak_subject, None);
    assert_eq!(decoded.user.user_id, "legacy-user");
}

#[tokio::test]
async fn expired_sessions_are_not_persisted() {
    let repository = repository(Arc::new(MemoryCache::default()));
    let mut expired = session("user-1");
    expired.expires_at = time::OffsetDateTime::now_utc() - Duration::minutes(1);
    SessionRepository::save(&repository, &expired)
        .await
        .expect("ignore expired session");
    assert!(repository
        .get(&expired.session_id)
        .await
        .expect("expired absent")
        .is_none());
}

#[tokio::test]
async fn pkce_state_is_consumed_atomically() {
    let repository = repository(Arc::new(MemoryCache::default()));
    let now = time::OffsetDateTime::now_utc();
    let state = PkceState {
        authentication_freshness: None,
        native_proof_origin: None,
        state: "state-1".to_owned(),
        code_verifier: "verifier".to_owned(),
        redirect_uri: "/console".to_owned(),
        oidc_redirect_uri: Some("https://ui.example/v1/auth/callback".to_owned()),
        nonce: Some("nonce".to_owned()),
        passkey_enrollment: None,
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    PkceStateRepository::save(&repository, &state)
        .await
        .expect("save PKCE state");
    assert_eq!(
        repository.take("state-1").await.expect("take PKCE state"),
        Some(state)
    );
    assert_eq!(
        repository.take("state-1").await.expect("replay PKCE state"),
        None
    );
}

#[tokio::test]
async fn malformed_cached_state_fails_closed_with_typed_error() {
    let cache = Arc::new(MemoryCache::default());
    let now_ms = u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(
        time::OffsetDateTime::now_utc(),
    ))
    .expect("current time is positive");
    cache
        .set("pkce:bad", b"not-json".to_vec(), Some(600), now_ms)
        .await
        .expect("seed malformed PKCE state");
    let error = repository(cache)
        .take("bad")
        .await
        .expect_err("malformed state must fail closed");
    assert_eq!(error.code, "invalid_cached_pkce_state");
}
