use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use marty_notification::{
    http::router,
    outbox::is_webhook_test_event,
    repository::{InMemoryNotificationRepository, NotificationRepository},
};
use serde_json::{json, Value};
use std::{
    env,
    sync::{Arc, LazyLock},
};
use tokio::sync::Mutex;
use tower::ServiceExt;

static ENVIRONMENT: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
const FIXTURE: &str = include_str!("../../../../contracts/notification_behavior.json");

fn assert_schema_fields(value: &Value, schema: &Value) {
    if value.is_null() {
        return;
    }
    let schema = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .and_then(|variants| variants.iter().find(|variant| variant["type"] != "null"))
        .unwrap_or(schema);
    if let (Some(object), Some(properties)) = (value.as_object(), schema["properties"].as_object())
    {
        assert_eq!(
            object.keys().collect::<std::collections::BTreeSet<_>>(),
            properties.keys().collect::<std::collections::BTreeSet<_>>(),
            "native notification/schema field drift"
        );
        for (key, value) in object {
            assert_schema_fields(value, &properties[key]);
        }
    }
    if let Some(items) = value.as_array() {
        for item in items {
            assert_schema_fields(item, &schema["items"]);
        }
    }
}

#[test]
fn nested_http_schemas_track_all_native_request_and_projection_fields() {
    let examples: Value = serde_json::from_str(include_str!(
        "../../../../contracts/notification-http-examples.json"
    ))
    .unwrap();
    let schemas: Value = serde_json::from_str(include_str!(
        "../../../../contracts/notification-http-schemas.json"
    ))
    .unwrap();
    let request: marty_notification::service::SendNotificationRequest =
        serde_json::from_value(examples["send"].clone()).unwrap();
    assert_schema_fields(
        &serde_json::to_value(request).unwrap(),
        &schemas["runtime__notification_send_request"],
    );
    let stored = marty_notification::domain::Notification {
        organization_id: Some("org-a".into()),
        target: Some(serde_json::from_value(examples["response"]["target"].clone()).unwrap()),
        link: Some("/console/org/notifications".into()),
        collapse_key: Some("collapse".into()),
        correlation_id: Some("correlation".into()),
        ..Default::default()
    };
    let response = marty_notification::service::NotificationResponse::from(&stored);
    assert_schema_fields(
        &serde_json::to_value(response).unwrap(),
        &schemas["runtime__notification_response"],
    );
}

fn app(repository: Arc<dyn NotificationRepository>) -> axum::Router {
    router(repository)
}

fn request(method: &str, uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&body).expect("fixture JSON serializes"),
        ))
        .expect("request is valid")
}

async fn json_body(response: axum::response::Response) -> Value {
    serde_json::from_slice(
        &to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("body reads"),
    )
    .expect("body is JSON")
}

#[tokio::test]
async fn operational_endpoints_report_the_native_backend() {
    let app = app(Arc::new(InMemoryNotificationRepository::default()));
    let health = app
        .clone()
        .oneshot(request("GET", "/health", Value::Null))
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(json_body(health).await["backend"], "rust");
    let metrics = app
        .oneshot(request("GET", "/metrics", Value::Null))
        .await
        .unwrap();
    let body = to_bytes(metrics.into_body(), 65_536).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("marty_notification_backend_info"));
}

#[tokio::test]
async fn send_contract_preserves_shape_priority_and_explicit_delivery_truth() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let repository: Arc<dyn NotificationRepository> =
        Arc::new(InMemoryNotificationRepository::default());
    let response = app(repository.clone())
        .oneshot(request(
            "POST",
            "/v1/notifications/send",
            fixture["valid_send"].clone(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["title"], "Credential ready");
    assert_eq!(body["priority"], "CRITICAL");
    assert_eq!(body["target"]["channels"], json!(["FCM", "SSE"]));
    let examples: Value = serde_json::from_str(include_str!(
        "../../../../contracts/notification-http-examples.json"
    ))
    .unwrap();
    assert_eq!(fixture["valid_send"], examples["send"]);
    let mut expected = examples["response"].clone();
    for field in ["id", "created_at"] {
        expected[field] = body[field].clone();
    }
    marty_service_contracts::utc_timestamp::parse(body["created_at"].as_str().unwrap()).unwrap();
    assert_eq!(body, expected);
    let stored = repository
        .get_notification(body["id"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.delivery_results.len(), 2);
    assert!(stored.delivery_results.iter().all(|result| !result.success));
    assert_eq!(
        stored.status,
        marty_notification::domain::NotificationStatus::Failed
    );
}

#[tokio::test]
async fn protected_credential_material_fails_closed() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let response = app(Arc::new(InMemoryNotificationRepository::default()))
        .oneshot(request(
            "POST",
            "/v1/notifications/send",
            fixture["protected_payload"].clone(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(json_body(response).await["detail"]
        .as_str()
        .unwrap()
        .contains("protected credential material"));
}

#[tokio::test]
async fn tenant_bound_read_and_unread_routes_preserve_behavior() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let app = app(Arc::new(InMemoryNotificationRepository::default()));
    let sent = app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/notifications/send",
            fixture["valid_send"].clone(),
        ))
        .await
        .unwrap();
    let id = json_body(sent).await["id"].as_str().unwrap().to_owned();
    let wrong = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v1/notifications/{id}?organization_id=org-b"),
            Value::Null,
        ))
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::NOT_FOUND);
    let read = app
        .clone()
        .oneshot(request(
            "PATCH",
            &format!("/v1/notifications/{id}/read?organization_id=org-a"),
            Value::Null,
        ))
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);
    let read = json_body(read).await;
    assert_eq!(read["read"], true);
    assert_eq!(read["organization_id"], "org-a");
    assert_eq!(read["body"], fixture["valid_send"]["message"]);
    let count = app
        .clone()
        .oneshot(request(
            "GET",
            "/v1/notifications/unread-count?organization_id=org-a&recipient_id=user-a",
            Value::Null,
        ))
        .await
        .unwrap();
    assert_eq!(json_body(count).await, json!({"count":0}));
    let unread = app
        .oneshot(request(
            "DELETE",
            &format!("/v1/notifications/{id}/read?organization_id=org-a"),
            Value::Null,
        ))
        .await
        .unwrap();
    assert_eq!(unread.status(), StatusCode::OK);
    assert_eq!(json_body(unread).await["read"], false);
}

#[tokio::test]
async fn invalid_nested_targets_and_unknown_fields_fail_before_notification_storage() {
    let examples: Value = serde_json::from_str(include_str!(
        "../../../../contracts/notification-http-examples.json"
    ))
    .unwrap();
    for case in [
        "unknown-root",
        "unknown-target",
        "foreign-target",
        "invalid-channel",
    ] {
        let repository = Arc::new(InMemoryNotificationRepository::default());
        let mut body = examples["send"].clone();
        match case {
            "unknown-root" => body["kms_key_id"] = json!("private-selector"),
            "unknown-target" => body["target"]["unrecognized"] = json!(true),
            "foreign-target" => body["target"]["organization_id"] = json!("org-b"),
            _ => body["target"]["channels"] = json!(["UNKNOWN"]),
        }
        let response = app(repository.clone())
            .oneshot(request("POST", "/v1/notifications/send", body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{case}"
        );
        assert!(repository
            .list_notifications(Some("org-a"), None, None)
            .await
            .unwrap()
            .is_empty());
        assert!(repository
            .list_notifications(Some("org-b"), None, None)
            .await
            .unwrap()
            .is_empty());
    }
}

#[tokio::test]
async fn webhook_secret_is_returned_only_on_creation_or_rotation() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let app = app(Arc::new(InMemoryNotificationRepository::default()));
    let created = app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/webhooks",
            fixture["valid_webhook"].clone(),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    let created = json_body(created).await;
    assert!(created.get("signing_secret").is_some());
    let id = created["id"].as_str().unwrap();
    let fetched = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v1/webhooks/{id}?organization_id=org-a"),
            Value::Null,
        ))
        .await
        .unwrap();
    assert!(json_body(fetched).await.get("signing_secret").is_none());
    let ordinary_update = app
        .clone()
        .oneshot(request(
            "PATCH",
            &format!("/v1/webhooks/{id}?organization_id=org-a"),
            json!({"secret":"abcdef0123456789abcdef0123456789"}),
        ))
        .await
        .unwrap();
    assert!(json_body(ordinary_update)
        .await
        .get("signing_secret")
        .is_none());
    let rotated = app
        .oneshot(request(
            "POST",
            &format!("/v1/webhooks/{id}/regenerate-secret?organization_id=org-a"),
            json!({}),
        ))
        .await
        .unwrap();
    let rotated = json_body(rotated).await;
    assert_ne!(
        rotated["signing_secret"],
        "abcdef0123456789abcdef0123456789"
    );
    assert!(rotated["signing_secret"].as_str().unwrap().len() >= 32);
}

#[tokio::test]
async fn public_webhook_catalog_test_and_rotation_routes_match_the_ui_contract() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let repository: Arc<dyn NotificationRepository> =
        Arc::new(InMemoryNotificationRepository::default());
    let app = app(repository.clone());
    let catalog = app
        .clone()
        .oneshot(request("GET", "/v1/webhooks/event-types", Value::Null))
        .await
        .unwrap();
    assert_eq!(catalog.status(), StatusCode::OK);
    assert!(json_body(catalog).await["event_types"]
        .as_array()
        .unwrap()
        .contains(&json!("application.approved")));

    let created = json_body(
        app.clone()
            .oneshot(request(
                "POST",
                "/v1/webhooks",
                fixture["valid_webhook"].clone(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let original_secret = created["signing_secret"].as_str().unwrap();
    let wrong_tenant_test = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v1/webhooks/{id}/test?organization_id=org-b"),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_tenant_test.status(), StatusCode::NOT_FOUND);
    let wrong_tenant_rotation = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v1/webhooks/{id}/regenerate-secret?organization_id=org-b"),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_tenant_rotation.status(), StatusCode::NOT_FOUND);
    let tested = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v1/webhooks/{id}/test?organization_id=org-a"),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(tested.status(), StatusCode::ACCEPTED);
    let tested = json_body(tested).await;
    assert_eq!(tested["status"], "QUEUED");
    let queued = repository
        .get_webhook_outbox_event(tested["delivery_id"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(is_webhook_test_event(&queued));

    let rotated = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v1/webhooks/{id}/regenerate-secret?organization_id=org-a"),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);
    let rotated = json_body(rotated).await;
    assert_ne!(rotated["signing_secret"], original_secret);
    assert!(rotated["signing_secret"].as_str().unwrap().len() >= 32);

    let disabled = app
        .clone()
        .oneshot(request(
            "PATCH",
            &format!("/v1/webhooks/{id}?organization_id=org-a"),
            json!({"enabled": false}),
        ))
        .await
        .unwrap();
    assert_eq!(disabled.status(), StatusCode::OK);
    let disabled_test = app
        .oneshot(request(
            "POST",
            &format!("/v1/webhooks/{id}/test?organization_id=org-a"),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(disabled_test.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn subscriptions_are_tenant_bound_and_enqueue_each_logical_delivery_once() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let repository: Arc<dyn NotificationRepository> =
        Arc::new(InMemoryNotificationRepository::default());
    let app = app(repository.clone());
    let webhook = json_body(
        app.clone()
            .oneshot(request(
                "POST",
                "/v1/webhooks",
                fixture["valid_webhook"].clone(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let mut subscription = fixture["valid_subscription"].clone();
    subscription["delivery_target_id"] = webhook["id"].clone();
    let subscription = app
        .clone()
        .oneshot(request("POST", "/v1/subscriptions", subscription))
        .await
        .unwrap();
    assert_eq!(subscription.status(), StatusCode::OK);
    let subscription = json_body(subscription).await;
    let wrong = app
        .clone()
        .oneshot(request(
            "GET",
            &format!(
                "/v1/subscriptions/{}?organization_id=org-b",
                subscription["id"].as_str().unwrap()
            ),
            Value::Null,
        ))
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::NOT_FOUND);

    let event: marty_notification::service::EventIngestRequest =
        serde_json::from_value(fixture["valid_internal_event"].clone()).unwrap();
    let service = marty_notification::service::NotificationService::new(repository.clone());
    assert_eq!(
        service.ingest_event(event.clone()).await.unwrap()["deliveries"],
        1
    );
    let logical = marty_notification::outbox::logical_webhook_delivery_id(
        event.event_id.as_str(),
        subscription["id"].as_str().unwrap(),
        webhook["id"].as_str().unwrap(),
    );
    let queued = repository
        .get_webhook_outbox_event(&logical)
        .await
        .unwrap()
        .expect("queued webhook");
    assert_eq!(
        queued.payload["correlation_id"],
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(service.ingest_event(event).await.unwrap()["deliveries"], 0);
}

#[tokio::test]
async fn webhook_wildcards_are_validated_and_preserve_delivery_semantics() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let repository: Arc<dyn NotificationRepository> =
        Arc::new(InMemoryNotificationRepository::default());
    let app = app(repository.clone());
    let mut webhook_request = fixture["valid_webhook"].clone();
    webhook_request["event_types"] =
        json!([fixture["event_pattern_contract"]["all_current_and_future_supported"]]);
    let webhook = app
        .clone()
        .oneshot(request("POST", "/v1/webhooks", webhook_request))
        .await
        .unwrap();
    assert_eq!(webhook.status(), StatusCode::OK);
    let webhook = json_body(webhook).await;

    let mut subscription_request = fixture["valid_subscription"].clone();
    subscription_request["delivery_target_id"] = webhook["id"].clone();
    subscription_request["event_types"] = json!([fixture["event_pattern_contract"]["category"]]);
    let subscription = app
        .clone()
        .oneshot(request("POST", "/v1/subscriptions", subscription_request))
        .await
        .unwrap();
    assert_eq!(subscription.status(), StatusCode::OK);
    let subscription = json_body(subscription).await;
    assert_eq!(subscription["delivery_target_id"], webhook["id"]);
    assert_eq!(subscription["delivery"]["target_id"], webhook["id"]);

    let event: marty_notification::service::EventIngestRequest =
        serde_json::from_value(fixture["valid_internal_event"].clone()).unwrap();
    let service = marty_notification::service::NotificationService::new(repository);
    assert_eq!(service.ingest_event(event).await.unwrap()["deliveries"], 1);

    let invalid_update = app
        .clone()
        .oneshot(request(
            "PATCH",
            &format!(
                "/v1/subscriptions/{}?organization_id=org-a",
                subscription["id"].as_str().unwrap()
            ),
            json!({
                "event_types": [fixture["event_pattern_contract"]["unsupported"]]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(invalid_update.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let mut invalid_webhook = fixture["valid_webhook"].clone();
    invalid_webhook["event_types"] = json!([fixture["event_pattern_contract"]["unsupported"]]);
    let invalid_webhook = app
        .oneshot(request("POST", "/v1/webhooks", invalid_webhook))
        .await
        .unwrap();
    assert_eq!(invalid_webhook.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn internal_auth_is_checked_before_malformed_body() {
    let _guard = ENVIRONMENT.lock().await;
    env::set_var(
        "NOTIFICATION_APPLICANT_EVENT_TOKEN",
        "0123456789abcdef0123456789abcdef",
    );
    env::remove_var("NOTIFICATION_APPLICANT_EVENT_TOKEN_FILE");
    let app = app(Arc::new(InMemoryNotificationRepository::default()));
    let invalid = Request::builder()
        .method("POST")
        .uri("/internal/events")
        .header("content-type", "application/json")
        .body(Body::from("not-json"))
        .unwrap();
    let response = app.clone().oneshot(invalid).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let valid_auth_invalid_body = Request::builder()
        .method("POST")
        .uri("/internal/events")
        .header("content-type", "application/json")
        .header("x-marty-event-producer", "applicant")
        .header("x-service-token", "0123456789abcdef0123456789abcdef")
        .body(Body::from("not-json"))
        .unwrap();
    assert_eq!(
        app.oneshot(valid_auth_invalid_body).await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    env::remove_var("NOTIFICATION_APPLICANT_EVENT_TOKEN");
}

#[tokio::test]
async fn webhook_urls_fail_closed_for_ambiguous_or_private_destinations() {
    let app = app(Arc::new(InMemoryNotificationRepository::default()));
    for url in [
        "http://example.com/hook",
        "https://127.0.0.1/hook",
        "https://user@example.com/hook",
        "https://example.com/hook#fragment",
    ] {
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/v1/webhooks",
                json!({"organization_id":"org-a","name":"bad","url":url}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{url}");
    }
}
