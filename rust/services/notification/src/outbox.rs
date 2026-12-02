use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const OUTBOX_NAMESPACE: Uuid = Uuid::from_u128(0xb431_a1c8_dfd9_44fa_b042_b633_f7d9_ec6c);
pub const WEBHOOK_TEST_EVENT_ID_PREFIX: &str = "webhook-test/";
pub const WEBHOOK_TEST_EVENT_TYPE: &str = "webhook.test";
pub const WEBHOOK_TEST_SUBSCRIPTION_ID: &str = "webhook-test";

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct WebhookOutboxEvent {
    pub id: String,
    pub organization_id: String,
    pub webhook_id: String,
    pub subscription_id: String,
    pub event_id: String,
    pub event_type: String,
    pub payload: Map<String, Value>,
    pub max_attempts: i32,
    pub initial_backoff_seconds: i32,
    pub max_backoff_seconds: i32,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub next_attempt_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub expires_at: OffsetDateTime,
    pub status: String,
    pub attempt_count: i32,
    pub lease_token: Option<String>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub lease_expires_at: Option<OffsetDateTime>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub delivered_at: Option<OffsetDateTime>,
    pub last_error_code: Option<String>,
    pub response_status_code: Option<i32>,
}

pub fn is_webhook_test_event(event: &WebhookOutboxEvent) -> bool {
    event.subscription_id == WEBHOOK_TEST_SUBSCRIPTION_ID
        && event.event_type == WEBHOOK_TEST_EVENT_TYPE
        && event
            .event_id
            .strip_prefix(WEBHOOK_TEST_EVENT_ID_PREFIX)
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
        && event.payload.get("id").and_then(Value::as_str) == Some(&event.event_id)
        && event.payload.get("type").and_then(Value::as_str) == Some(WEBHOOK_TEST_EVENT_TYPE)
        && event.payload.get("aggregate_id").and_then(Value::as_str) == Some(&event.webhook_id)
        && event.payload.get("aggregate_type").and_then(Value::as_str) == Some("webhook")
        && event
            .payload
            .get("data")
            .and_then(Value::as_object)
            .and_then(|data| data.get("test"))
            .and_then(Value::as_bool)
            == Some(true)
}

pub fn logical_webhook_delivery_id(
    event_id: &str,
    subscription_id: &str,
    webhook_id: &str,
) -> String {
    Uuid::new_v5(
        &OUTBOX_NAMESPACE,
        format!("{event_id}:{subscription_id}:{webhook_id}").as_bytes(),
    )
    .to_string()
}

#[allow(clippy::too_many_arguments)]
pub fn new_webhook_outbox_event(
    organization_id: String,
    webhook_id: String,
    subscription_id: String,
    event_id: String,
    event_type: String,
    payload: Map<String, Value>,
    max_attempts: i32,
    initial_backoff_seconds: i32,
    max_backoff_seconds: i32,
    created_at: OffsetDateTime,
    retention_seconds: i64,
) -> WebhookOutboxEvent {
    let id = logical_webhook_delivery_id(&event_id, &subscription_id, &webhook_id);
    WebhookOutboxEvent {
        id,
        organization_id,
        webhook_id,
        subscription_id,
        event_id,
        event_type,
        payload,
        max_attempts,
        initial_backoff_seconds,
        max_backoff_seconds,
        created_at,
        next_attempt_at: created_at,
        expires_at: created_at + Duration::seconds(retention_seconds),
        status: "pending".into(),
        attempt_count: 0,
        lease_token: None,
        lease_expires_at: None,
        delivered_at: None,
        last_error_code: None,
        response_status_code: None,
    }
}

pub fn webhook_retry_delay(event: &WebhookOutboxEvent) -> Duration {
    let exponent = (event.attempt_count - 1).clamp(0, 16);
    let multiplier = 1_i64 << u32::try_from(exponent).unwrap_or_default();
    let base = i64::from(event.max_backoff_seconds)
        .min(i64::from(event.initial_backoff_seconds).saturating_mul(multiplier));
    let digest = Sha256::digest(format!("{}:{}", event.id, event.attempt_count));
    let ratio = f64::from(u16::from_be_bytes([digest[0], digest[1]])) / 65_535.0;
    let room = i64::from(event.max_backoff_seconds).saturating_sub(base);
    #[allow(clippy::cast_possible_truncation)]
    let jitter = (base as f64 * 0.25 * ratio).min(room as f64) as i64;
    Duration::seconds(base.saturating_add(jitter.max(0)))
}
