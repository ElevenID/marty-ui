use crate::{
    domain::{ChannelType, DeliveryResult, Notification},
    outbox::{is_webhook_test_event, WebhookOutboxEvent, WEBHOOK_QUEUE},
    postgres::{Completion, PgNotificationRepository},
    repository::NotificationRepository,
    service::match_event_patterns,
    webhook::{
        canonical_signature, load_direct_webhook_signing_secret, pinned_client,
        resolve_webhook_destination, valid_webhook_signing_secret, WebhookError,
        WebhookSecretEnvelope,
    },
};
use apalis_core::{
    backend::{ext::BackendExt, persistence::ClaimToken},
    error::BoxDynError,
    task::{attempt::Attempt, data::Data, task_id::TaskId},
    worker::{builder::WorkerBuilder, context::WorkerContext},
};
use apalis_postgres::{
    queries::{self, ClaimedTask},
    Config, PostgresStorage,
};
use marty_service_contracts::utc_timestamp::format_with_offset;
use reqwest::StatusCode;
use serde_json::{Map, Value};
use std::{
    env,
    sync::Arc,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::{sync::watch, time::sleep};

#[derive(Debug, Clone)]
pub struct WebhookAttempt {
    pub success: bool,
    pub retryable: bool,
    pub error_code: Option<String>,
    pub response_status_code: Option<i32>,
    pub response_time_ms: i32,
}

impl WebhookAttempt {
    fn failed(code: impl Into<String>, retryable: bool) -> Self {
        Self {
            success: false,
            retryable,
            error_code: Some(code.into()),
            response_status_code: None,
            response_time_ms: 0,
        }
    }
}

fn bounded(name: &str, default: i64, minimum: i64, maximum: i64) -> Result<i64, String> {
    let value = env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map_or(Ok(default), |value| {
            value
                .parse::<i64>()
                .map_err(|_| format!("{name} must be an integer"))
        })?;
    if (minimum..=maximum).contains(&value) {
        Ok(value)
    } else {
        Err(format!("{name} must be between {minimum} and {maximum}"))
    }
}

pub fn outbox_retention_seconds() -> Result<i64, String> {
    bounded(
        "NOTIFICATION_WEBHOOK_OUTBOX_RETENTION_SECONDS",
        86_400,
        60,
        604_800,
    )
}
pub fn outbox_lease_seconds() -> Result<i64, String> {
    bounded("NOTIFICATION_WEBHOOK_OUTBOX_LEASE_SECONDS", 30, 5, 300)
}
pub fn outbox_poll_milliseconds() -> Result<u64, String> {
    bounded(
        "NOTIFICATION_WEBHOOK_OUTBOX_POLL_MILLISECONDS",
        1_000,
        100,
        60_000,
    )
    .and_then(|value| u64::try_from(value).map_err(|_| "poll interval is invalid".into()))
}
pub fn outbox_batch_size() -> Result<usize, String> {
    bounded("NOTIFICATION_WEBHOOK_OUTBOX_BATCH_SIZE", 25, 1, 100)
        .and_then(|value| usize::try_from(value).map_err(|_| "batch size is invalid".into()))
}

fn retryable_status(status: StatusCode) -> bool {
    status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429)
}

pub async fn attempt_webhook(
    payload: &Map<String, Value>,
    url: &str,
    secret: &str,
    delivery_id: &str,
    attempt: i32,
) -> WebhookAttempt {
    if !valid_webhook_signing_secret(secret) {
        return WebhookAttempt::failed("WEBHOOK_SIGNING_UNAVAILABLE", false);
    }
    let started = Instant::now();
    let (destination, addresses) = match resolve_webhook_destination(url).await {
        Ok(value) => value,
        Err(error) => return WebhookAttempt::failed(error.code(), error.retryable()),
    };
    let client = match pinned_client(&destination.hostname, &addresses) {
        Ok(value) => value,
        Err(error) => return WebhookAttempt::failed(error.code(), error.retryable()),
    };
    let mut request = client
        .post(destination.original)
        .json(payload)
        .header("X-MIP-Signature", canonical_signature(secret, payload))
        .header("X-MIP-Delivery-Id", delivery_id)
        .header("X-MIP-Delivery-Attempt", attempt.to_string());
    for (header, key) in [
        ("X-MIP-Event", "type"),
        ("X-MIP-Event-Id", "id"),
        ("X-MIP-Timestamp", "timestamp"),
    ] {
        if let Some(value) = payload.get(key).and_then(Value::as_str) {
            request = request.header(header, value);
        }
    }
    if let Some(event_type) = payload.get("event_type").and_then(Value::as_str) {
        request = request.header("X-MIP-Event-Type", event_type);
        if let Some(id) = payload.get("id").and_then(Value::as_str) {
            request = request.header("X-MIP-Notification-ID", id);
        }
    }
    let response = match request.send().await {
        Ok(value) => value,
        Err(_) => return WebhookAttempt::failed("WEBHOOK_DELIVERY_FAILED", true),
    };
    let elapsed = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);
    let code = i32::from(response.status().as_u16());
    if response.status().is_success() {
        return WebhookAttempt {
            success: true,
            retryable: false,
            error_code: None,
            response_status_code: Some(code),
            response_time_ms: elapsed,
        };
    }
    if response.status().is_redirection() {
        return WebhookAttempt {
            success: false,
            retryable: false,
            error_code: Some("WEBHOOK_REDIRECT_REJECTED".into()),
            response_status_code: Some(code),
            response_time_ms: elapsed,
        };
    }
    WebhookAttempt {
        success: false,
        retryable: retryable_status(response.status()),
        error_code: Some(format!("HTTP_{code}")),
        response_status_code: Some(code),
        response_time_ms: elapsed,
    }
}

pub async fn deliver_notification(
    notification: &Notification,
    now: OffsetDateTime,
) -> Vec<DeliveryResult> {
    let Some(target) = &notification.target else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for channel in &target.channels {
        if *channel == ChannelType::Email {
            results.extend(crate::email::deliver(notification, now).await);
            continue;
        }
        if *channel == ChannelType::Webhook {
            if target.webhook_endpoints.is_empty() {
                results.push(result(notification, *channel, now, "NO_WEBHOOK_TARGETS"));
                continue;
            }
            let Some(secret) = load_direct_webhook_signing_secret() else {
                results.extend(
                    target.webhook_endpoints.iter().map(|_| {
                        result(notification, *channel, now, "WEBHOOK_SIGNING_UNAVAILABLE")
                    }),
                );
                continue;
            };
            let payload = Map::from_iter([
                ("id".into(), Value::String(notification.id.clone())),
                ("title".into(), Value::String(notification.subject.clone())),
                ("body".into(), Value::String(notification.body.clone())),
                ("data".into(), Value::Object(notification.data.clone())),
                (
                    "event_type".into(),
                    Value::String(notification.event_type.clone()),
                ),
                (
                    "priority".into(),
                    Value::String(format!("{:?}", notification.priority).to_ascii_uppercase()),
                ),
                (
                    "correlation_id".into(),
                    notification
                        .correlation_id
                        .clone()
                        .map_or(Value::Null, Value::String),
                ),
                (
                    "created_at".into(),
                    Value::String(format_with_offset(notification.created_at)),
                ),
            ]);
            let max_attempts = bounded("DIRECT_WEBHOOK_MAX_RETRIES", 3, 1, 10).unwrap_or(3) as i32;
            for endpoint in &target.webhook_endpoints {
                let mut outcome = WebhookAttempt::failed("WEBHOOK_DELIVERY_FAILED", false);
                for attempt in 1..=max_attempts {
                    outcome =
                        attempt_webhook(&payload, endpoint, &secret, &notification.id, attempt)
                            .await;
                    if outcome.success || !outcome.retryable {
                        break;
                    }
                    if attempt < max_attempts {
                        sleep(
                            Duration::from_secs(
                                1_u64 << u32::try_from(attempt - 1).unwrap_or_default(),
                            )
                            .min(Duration::from_secs(30)),
                        )
                        .await;
                    }
                }
                results.push(DeliveryResult {
                    notification_id: notification.id.clone(),
                    channel: *channel,
                    success: outcome.success,
                    attempted_at: now,
                    delivered_at: outcome.success.then(OffsetDateTime::now_utc),
                    error_code: outcome.error_code,
                    should_retry: Some(false),
                    retry_after: None,
                });
            }
            continue;
        }
        let error = match channel {
            ChannelType::Email => unreachable!(),
            ChannelType::Fcm | ChannelType::Sse | ChannelType::Sms
                if target.device_tokens.is_empty()
                    && target.user_id.is_none()
                    && target.organization_id.is_none() =>
            {
                "NO_DEVICE_TARGETS"
            }
            ChannelType::Fcm => "FCM_ADAPTER_UNAVAILABLE",
            ChannelType::Sse => "SSE_ADAPTER_UNAVAILABLE",
            ChannelType::Sms => "SMS_ADAPTER_UNAVAILABLE",
            ChannelType::Webhook => unreachable!(),
        };
        results.push(result(notification, *channel, now, error));
    }
    results
}

fn result(
    notification: &Notification,
    channel: ChannelType,
    now: OffsetDateTime,
    code: &str,
) -> DeliveryResult {
    DeliveryResult {
        notification_id: notification.id.clone(),
        channel,
        success: false,
        attempted_at: now,
        delivered_at: None,
        error_code: Some(code.into()),
        should_retry: Some(false),
        retry_after: None,
    }
}

fn valid_payload(event: &WebhookOutboxEvent) -> bool {
    event.payload.get("id").and_then(Value::as_str) == Some(&event.event_id)
        && event.payload.get("type").and_then(Value::as_str) == Some(&event.event_type)
        && event.payload.get("organization_id").and_then(Value::as_str)
            == Some(&event.organization_id)
        && event
            .payload
            .get("timestamp")
            .and_then(Value::as_str)
            .is_some()
}

#[derive(Clone)]
struct WebhookWorker {
    repository: PgNotificationRepository,
    envelope: Arc<WebhookSecretEnvelope>,
    lease_seconds: u64,
    failure_threshold: i32,
}

async fn deliver_native(
    _: (),
    attempt: Attempt,
    state: Data<WebhookWorker>,
    task_id: TaskId,
    token: Data<ClaimToken>,
    worker: WorkerContext,
) -> Result<(), BoxDynError> {
    let repository = &state.repository;
    let claim = ClaimedTask {
        task_id,
        claim_token: token.0,
    };
    let Some(event) = repository.begin_delivery(worker.name(), &claim).await? else {
        repository
            .complete_delivery(
                worker.name(),
                claim,
                attempt.current(),
                None,
                Completion {
                    outcome: WebhookAttempt::failed("WEBHOOK_OUTBOX_ABSENT", false),
                    attempted: false,
                    circuit_until: None,
                    audit_allowed: false,
                    failure_threshold: state.failure_threshold,
                },
            )
            .await?;
        return Ok(());
    };
    let claimed_at = OffsetDateTime::now_utc();
    let subscription = repository.get_subscription(&event.subscription_id).await?;
    let test_delivery = is_webhook_test_event(&event);
    let webhook = repository.get_webhook(&event.webhook_id).await?;
    let mut attempted = false;
    let mut circuit_until = None;
    let outcome = if !valid_payload(&event) {
        WebhookAttempt::failed("WEBHOOK_PAYLOAD_INVALID", false)
    } else if !test_delivery && subscription.is_none() {
        WebhookAttempt::failed("WEBHOOK_SUBSCRIPTION_MISSING", false)
    } else if !test_delivery
        && subscription.as_ref().is_some_and(|value| {
            !value.enabled
                || value.organization_id != event.organization_id
                || value.delivery_target_id.as_deref() != Some(&event.webhook_id)
                || !match_event_patterns(&value.event_types, &event.event_type)
        })
    {
        WebhookAttempt::failed("WEBHOOK_SUBSCRIPTION_INVALID", false)
    } else if webhook.is_none() {
        WebhookAttempt::failed("WEBHOOK_ENDPOINT_MISSING", false)
    } else if webhook.as_ref().is_some_and(|value| {
        !value.enabled
            || value.organization_id != event.organization_id
            || (!test_delivery
                && !value.event_types.is_empty()
                && !match_event_patterns(&value.event_types, &event.event_type))
    }) {
        WebhookAttempt::failed("WEBHOOK_ENDPOINT_INVALID", false)
    } else if webhook
        .as_ref()
        .and_then(|value| value.circuit_breaker_open_until)
        .is_some_and(|until| until > claimed_at)
    {
        circuit_until = webhook
            .as_ref()
            .and_then(|value| value.circuit_breaker_open_until);
        WebhookAttempt::failed("WEBHOOK_CIRCUIT_OPEN", true)
    } else {
        let value = webhook.as_ref().expect("validated webhook exists");
        let secret = if let Some(ciphertext) = &value.secret_envelope {
            state
                .envelope
                .unwrap(&value.organization_id, &value.id, ciphertext)
                .await
        } else if valid_webhook_signing_secret(&value.secret) {
            Ok(value.secret.clone())
        } else {
            Err(WebhookError::InvalidEnvelope(
                "Webhook signing secret is unavailable".into(),
            ))
        };
        match secret {
            Ok(secret) => {
                // Fence immediately before the outbound effect; a long secret
                // lookup must not allow an expired claimant to deliver.
                if !queries::claim_is_current(
                    repository.pool(),
                    WEBHOOK_QUEUE,
                    worker.name(),
                    &claim,
                )
                .await?
                {
                    return Ok(());
                }
                attempted = true;
                tokio::time::timeout(
                    Duration::from_secs(state.lease_seconds.saturating_sub(1)),
                    attempt_webhook(
                        &event.payload,
                        &value.url,
                        &secret,
                        &event.id,
                        event.attempt_count,
                    ),
                )
                .await
                .unwrap_or_else(|_| WebhookAttempt::failed("WEBHOOK_DELIVERY_FAILED", true))
            }
            Err(WebhookError::InvalidEnvelope(_)) => WebhookAttempt::failed(
                if value.secret_envelope.is_some() {
                    "WEBHOOK_SECRET_ENVELOPE_INVALID"
                } else {
                    "WEBHOOK_SIGNING_UNAVAILABLE"
                },
                false,
            ),
            Err(_) => WebhookAttempt::failed("WEBHOOK_SECRET_KMS_UNAVAILABLE", true),
        }
    };
    repository
        .complete_delivery(
            worker.name(),
            claim,
            attempt.current(),
            Some(&event),
            Completion {
                outcome,
                attempted,
                circuit_until,
                audit_allowed: webhook
                    .as_ref()
                    .is_none_or(|value| value.organization_id == event.organization_id),
                failure_threshold: state.failure_threshold,
            },
        )
        .await?;
    Ok(())
}

/// Apalis alone owns polling, claims, retry scheduling and abandoned jobs.
pub async fn run_worker(
    repository: PgNotificationRepository,
    envelope: Arc<WebhookSecretEnvelope>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), BoxDynError> {
    let lease_seconds = u64::try_from(outbox_lease_seconds()?)?;
    let poll = Duration::from_millis(outbox_poll_milliseconds()?);
    let concurrency = outbox_batch_size()?;
    let config = Config::default()
        .queue(WEBHOOK_QUEUE)
        .batch_size(1)
        .claim_timeout(Duration::from_secs(lease_seconds))
        .persist_results(false);
    let backend = PostgresStorage::<()>::new(repository.pool())
        .with_config(config)
        .poll_with_interval(poll);
    let worker = WorkerBuilder::new(format!("notification-webhook-{}", uuid::Uuid::new_v4()))
        .backend(backend)
        .layer(tower::limit::ConcurrencyLimitLayer::new(concurrency))
        .data(WebhookWorker {
            repository: repository.clone(),
            envelope,
            lease_seconds,
            failure_threshold: bounded("WEBHOOK_CIRCUIT_BREAKER_THRESHOLD", 5, 1, 100)? as i32,
        })
        .build(deliver_native);
    let run = worker.run_with_ctx(move |ctx| {
        let mut shutdown = shutdown.clone();
        async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
            ctx.stop()
        }
    });
    // Domain payload retention cannot depend on a due delivery; this loop
    // only scrubs expiry/exhaustion and never claims or schedules work.
    tokio::select! {
        result=run => result.map_err(|_| "native webhook worker stopped".into()),
        _=async {
            let mut tick=tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if repository.sweep_webhook_retention().await.is_err() {
                    tracing::warn!("webhook retention sweep failed");
                }
            }
        } => Ok(()),
    }
}
