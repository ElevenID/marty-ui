// Exercise the production dispatcher and Auth's callback verifier against the
// exact event that was committed with the decision, receipt and nonce.
use super::*;
use axum::{
    http::{HeaderMap, StatusCode},
    routing::post,
    Json,
};
use marty_auth::{
    AuthCacheRepository, CredentialCallbackApplication, CredentialCallbackConfig,
    CredentialCallbackContext, CredentialCallbackHeaders, CredentialCallbackPolicy,
    CredentialCallbackResult, CredentialLoginPoll, CredentialLoginStateStore,
    CredentialStateError, CredentialVerifiedPayload, ManagedCredentialFlowBinding,
    ManagedCredentialPrincipalResolver, PendingCredentialLogin,
};
use marty_flow::{deliver_due_callbacks, CallbackDeliveryConfig};

// An age-only presentation never supplies an account identifier.
struct NoPrincipal;

#[async_trait]
impl ManagedCredentialPrincipalResolver for NoPrincipal {
    async fn resolve_existing_principal(
        &self, _: &str, _: &str,
    ) -> Result<Option<marty_auth::OidcUserInfo>, marty_auth::PortError> {
        panic!("age verification attempted a principal lookup")
    }
}

pub(super) struct Login {
    state: Arc<CredentialLoginStateStore>,
    app: CredentialCallbackApplication,
    context: CredentialCallbackContext,
}

fn now_ms() -> u64 {
    time::OffsetDateTime::now_utc().unix_timestamp_nanos() as u64 / 1_000_000
}

// Fixture registration precedes the wallet decision. Nothing in the callback
// chooses the organization, application, policy digest or login nonce.
pub(super) async fn pending(policy: &pp::PresentationPolicy, id: &str, secret: String) -> Arc<Login> {
    let cache = Arc::new(mmf_data::MemoryCache::default());
    let org = policy.organization_id.to_string();
    let revision = pp::policy_revision(policy).unwrap();
    let app_id = "pilot-age".to_string();
    let state = Arc::new(CredentialLoginStateStore::new(cache.clone(), CredentialCallbackPolicy {
        secret, expected_organization_id: org.clone(), application_id: app_id.clone(),
        maximum_timestamp_skew_seconds: 60, pending_ttl_seconds: 120,
        completion_ttl_seconds: 120, claim_lease_seconds: 10,
    }).unwrap());
    let context = CredentialCallbackContext {
        nonce: uuid::Uuid::new_v4().to_string(), ip_address: None, user_agent: None,
    };
    state.save_pending(&PendingCredentialLogin {
        nonce: context.nonce.clone(), flow_instance_id: id.into(), organization_id: org.clone(),
        presentation_policy_id: revision.id.clone(), status: "pending".into(), revocation_checked: false,
        managed_binding: ManagedCredentialFlowBinding {
            organization_id: org, application_id: app_id, flow_definition_id: "__verification__".into(),
            flow_definition_version: 1, presentation_policy_id: revision.id,
            policy_configuration_digest: revision.content_digest, binding_revision: 1,
            require_active_membership: true,
        },
    }, now_ms()).await.unwrap();
    let app = CredentialCallbackApplication::new(
        state.clone(), Arc::new(AuthCacheRepository::new(cache, Default::default())),
        Arc::new(NoPrincipal), CredentialCallbackConfig { session_ttl_seconds: 60 },
    );
    Arc::new(Login { state, app, context })
}

pub(super) async fn deliver(
    pool: &PgPool,
    listener: tokio::net::TcpListener,
    options: &FlowHttpVerificationOptions,
    id: &str,
    login: Arc<Login>,
) {
    let snapshot = || {
        sqlx::query_scalar::<_, Value>(
            "SELECT to_jsonb(c) FROM flow_service.flow_callback_outbox c WHERE event_id=$1",
        )
        .bind(id)
        .fetch_one(pool)
    };
    let event = snapshot().await.unwrap();
    let payload = event["payload"].clone();
    let receiver_login = login.clone();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let receiver = post(move |headers: HeaderMap, Json(body): Json<Value>| {
        let login = receiver_login.clone();
        let calls = calls.clone();
        let payload = payload.clone();
        async move {
            assert!(body == payload);
            let signed = CredentialCallbackHeaders {
                event: headers["x-mip-event"].to_str().unwrap().into(),
                event_id: headers["x-mip-event-id"].to_str().unwrap().into(),
                audience: headers["x-mip-audience"].to_str().unwrap().into(),
                timestamp: headers["x-mip-timestamp"].to_str().unwrap().into(),
                signature: headers["x-mip-signature"].to_str().unwrap().into(),
            };
            let verified: CredentialVerifiedPayload = serde_json::from_value(body).unwrap();
            let result = login.app.handle(
                &verified, &signed, &login.context, time::OffsetDateTime::now_utc(),
            ).await.unwrap();
            let attempt = calls.fetch_add(1, Ordering::SeqCst) + 1;
            assert_eq!(headers["x-mip-delivery-attempt"], attempt.to_string());
            if attempt == 1 {
                let CredentialCallbackResult::Denied { reason_code } = result else {
                    panic!("age disclosure must not open a session")
                };
                if verified.decision == "allow" {
                    assert_eq!(reason_code, "managed_subject_required");
                }
                // Simulate a lost acknowledgement after Auth committed.
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                assert_eq!(result, CredentialCallbackResult::AlreadyProcessed);
                StatusCode::NO_CONTENT
            }
        }
    });
    let app = Router::new().route(&format!("/flows/{id}"), receiver);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let repo = PostgresFlowRepository::new(pool.clone());
    let config = CallbackDeliveryConfig {
        retry_base_seconds: 1,
        ..Default::default()
    };
    let dispatch = || {
        deliver_due_callbacks(
            &repo,
            &options.callback_destinations,
            options.callback_secret.as_deref().unwrap(),
            &config,
        )
    };
    let first = dispatch().await.unwrap();
    assert_eq!(
        (
            first.claimed,
            first.retry_scheduled,
            first.delivered,
            first.dead_lettered
        ),
        (1, 1, 0, 0)
    );
    let retry = snapshot().await.unwrap();
    assert_eq!(retry["status"], "retry");
    assert_eq!(retry["last_error_code"], "http_503");
    assert_eq!(retry["attempt_count"], 1);
    assert!(
        retry["payload"] == event["payload"]
            && retry["destination_url"] == event["destination_url"]
    );
    assert!(retry["lease_token"].is_null());
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let next = dispatch().await.unwrap();
    assert_eq!((next.claimed, next.delivered), (1, 1));
    let done = snapshot().await.unwrap();
    assert_eq!(done["status"], "delivered");
    assert_eq!(done["attempt_count"], 2);
    assert!(done["destination_url"] == "" && done["payload"] == json!({}));
    assert!(done["lease_token"].is_null() && done["last_error_code"].is_null());
    assert_eq!(dispatch().await.unwrap().claimed, 0);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    let nonce = &login.context.nonce;
    assert!(matches!(login.state.poll(nonce, now_ms()).await.unwrap(), CredentialLoginPoll::Failed { .. }));
    let verified = serde_json::from_value(event["payload"].clone()).unwrap();
    assert!(matches!(login.state.claim_callback(nonce, &verified, now_ms() + 121_000).await,
        Err(CredentialStateError::Expired)));
    server.abort();
}
