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
use marty_flow::{run_callback_dispatcher, CallbackDeliveryConfig};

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
            "SELECT to_jsonb(c) || jsonb_build_object(\n                'native_status', j.status, 'native_attempts', j.attempts,\n                'native_payload', convert_from(j.job, 'UTF8'))\n             FROM flow_service.flow_callback_outbox c\n             JOIN apalis.jobs j ON j.id=c.native_job_id AND j.job_type='flow.callbacks'\n             WHERE c.event_id=$1",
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
    assert_eq!(event["native_status"], "Pending");
    assert_eq!(event["native_attempts"], 0);
    assert_eq!(event["native_payload"], "null");
    let repo = PostgresFlowRepository::new(pool.clone());
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let mut worker = tokio::spawn(run_callback_dispatcher(
        repo,
        options.callback_destinations.clone(),
        options.callback_secret.as_ref().unwrap().clone(),
        CallbackDeliveryConfig {
            // Leave time to observe the committed retry before the next claim.
            retry_base_seconds: 5,
            poll_milliseconds: 100,
            batch_size: 1,
            ..Default::default()
        },
        shutdown,
    ));
    let wait_for = |expected: &'static str| async move {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let state = snapshot().await.unwrap();
                if state["status"] == expected {
                    return state;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }).await.expect("native callback did not reach expected status")
    };
    let retry = wait_for("retry").await;
    assert_eq!(retry["last_error_code"], "http_503");
    assert_eq!(retry["attempt_count"], 1);
    assert_eq!(retry["native_status"], "Failed");
    assert_eq!(retry["native_attempts"], 1);
    assert_eq!(retry["native_payload"], "null");
    assert!(
        retry["payload"] == event["payload"]
            && retry["destination_url"] == event["destination_url"]
    );
    let done = wait_for("delivered").await;
    assert_eq!(done["attempt_count"], 2);
    assert_eq!(done["native_status"], "Done");
    assert_eq!(done["native_attempts"], 2);
    assert_eq!(done["native_payload"], "null");
    assert!(done["destination_url"] == "" && done["payload"] == json!({}));
    assert!(done["last_error_code"].is_null());
    stop.send(true).unwrap();
    match tokio::time::timeout(std::time::Duration::from_secs(5), &mut worker).await {
        Ok(result) => result.unwrap().unwrap(),
        Err(_) => {
            worker.abort();
            panic!("native callback dispatcher failed to stop");
        }
    }
    assert_eq!(count.load(Ordering::SeqCst), 2);
    let nonce = &login.context.nonce;
    assert!(matches!(login.state.poll(nonce, now_ms()).await.unwrap(), CredentialLoginPoll::Failed { .. }));
    let verified = serde_json::from_value(event["payload"].clone()).unwrap();
    assert!(matches!(login.state.claim_callback(nonce, &verified, now_ms() + 121_000).await,
        Err(CredentialStateError::Expired)));
    server.abort();
}
