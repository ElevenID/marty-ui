// Exercise the production dispatcher and Auth's callback verifier against the
// exact event that was committed with the decision, receipt and nonce.
use super::*;
use axum::{
    http::{HeaderMap, StatusCode},
    routing::post,
    Json,
};
use marty_auth::{
    verify_credential_callback, CredentialCallbackHeaders, CredentialVerifiedPayload,
};
use marty_flow::{deliver_due_callbacks, CallbackDeliveryConfig};

pub(super) async fn deliver(
    pool: &PgPool,
    listener: tokio::net::TcpListener,
    options: &FlowHttpVerificationOptions,
    id: &str,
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
    let secret = options.callback_secret.clone().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let receiver = post(move |headers: HeaderMap, Json(body): Json<Value>| {
        let secret = secret.clone();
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
            verify_credential_callback(
                &verified,
                &signed,
                &secret,
                time::OffsetDateTime::now_utc(),
                60,
            )
            .unwrap();
            let attempt = calls.fetch_add(1, Ordering::SeqCst) + 1;
            assert_eq!(headers["x-mip-delivery-attempt"], attempt.to_string());
            if attempt == 1 {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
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
    server.abort();
}
