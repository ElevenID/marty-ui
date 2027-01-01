use crate::{
    delivery::WebhookAttempt,
    domain::{
        DeliveryResult, Notification, NotificationPriority, NotificationStatus, NotificationTarget,
        NotificationTemplate, NotificationType, Subscription, WebhookDelivery, WebhookEndpoint,
    },
    outbox::{webhook_retry_delay, WebhookOutboxEvent, WEBHOOK_QUEUE},
    repository::{reject_private_record, NotificationRepository, RepositoryError},
};
use apalis_core::{
    error::RetryAfterError,
    task::{builder::TaskBuilder, status::Status, task_id::TaskId},
};
use apalis_postgres::{
    queries::{self, ClaimedResult, ClaimedTask, ResultPayload},
    DeliveryOptions, RunAtMillis,
};
use async_trait::async_trait;
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, Executor, PgPool, Postgres, QueryBuilder, Row};
use std::time::Duration;
use time::OffsetDateTime;

#[derive(Debug, Clone)]
pub struct PgNotificationRepository {
    pool: PgPool,
}

impl PgNotificationRepository {
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn database(error: sqlx::Error) -> RepositoryError {
    RepositoryError::Unavailable(error.to_string())
}
fn invalid(error: impl ToString) -> RepositoryError {
    RepositoryError::Invalid(error.to_string())
}

fn notification_type(value: &str) -> Result<NotificationType, RepositoryError> {
    match value {
        "email" => Ok(NotificationType::Email),
        "push" => Ok(NotificationType::Push),
        "sms" => Ok(NotificationType::Sms),
        "webhook" => Ok(NotificationType::Webhook),
        _ => Err(invalid("invalid notification type")),
    }
}
fn notification_status(value: &str) -> Result<NotificationStatus, RepositoryError> {
    match value {
        "pending" => Ok(NotificationStatus::Pending),
        "sent" => Ok(NotificationStatus::Sent),
        "delivered" => Ok(NotificationStatus::Delivered),
        "failed" => Ok(NotificationStatus::Failed),
        _ => Err(invalid("invalid notification status")),
    }
}
fn type_name(value: NotificationType) -> &'static str {
    match value {
        NotificationType::Email => "email",
        NotificationType::Push => "push",
        NotificationType::Sms => "sms",
        NotificationType::Webhook => "webhook",
    }
}
fn status_name(value: NotificationStatus) -> &'static str {
    match value {
        NotificationStatus::Pending => "pending",
        NotificationStatus::Sent => "sent",
        NotificationStatus::Delivered => "delivered",
        NotificationStatus::Failed => "failed",
    }
}

fn compose_notification_data(item: &Notification) -> Result<Value, RepositoryError> {
    let mut data = item.data.clone();
    data.insert("__mip".into(), json!({"event_type":item.event_type,"ttl_seconds":item.ttl_seconds,
        "collapse_key":item.collapse_key,"correlation_id":item.correlation_id,"target":item.target,"delivery_results":item.delivery_results}));
    Ok(Value::Object(data))
}

fn row_notification(row: PgRow) -> Result<Notification, RepositoryError> {
    let stored_data: Value = row.try_get("data").map_err(database)?;
    reject_private_record(&stored_data)?;
    let mut data = stored_data.as_object().cloned().unwrap_or_default();
    let metadata = data
        .remove("__mip")
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    let target = metadata
        .get("target")
        .filter(|value| !value.is_null())
        .cloned()
        .map(serde_json::from_value::<NotificationTarget>)
        .transpose()
        .map_err(invalid)?;
    let delivery_results = metadata
        .get("delivery_results")
        .cloned()
        .map(serde_json::from_value::<Vec<DeliveryResult>>)
        .transpose()
        .map_err(invalid)?
        .unwrap_or_default();
    let priority =
        NotificationPriority::parse(&row.try_get::<String, _>("priority").map_err(database)?)
            .ok_or_else(|| invalid("invalid priority"))?;
    Ok(Notification {
        id: row.try_get("id").map_err(database)?,
        organization_id: row.try_get("organization_id").map_err(database)?,
        recipient_id: row.try_get("recipient_id").map_err(database)?,
        recipient_email: row.try_get("recipient_email").map_err(database)?,
        recipient_phone: row.try_get("recipient_phone").map_err(database)?,
        notification_type: notification_type(
            &row.try_get::<String, _>("notification_type")
                .map_err(database)?,
        )?,
        template_id: row.try_get("template_id").map_err(database)?,
        subject: row.try_get("subject").map_err(database)?,
        body: row.try_get("body").map_err(database)?,
        severity: row.try_get("severity").map_err(database)?,
        link: row.try_get("link").map_err(database)?,
        data,
        status: notification_status(&row.try_get::<String, _>("status").map_err(database)?)?,
        priority,
        event_type: metadata
            .get("event_type")
            .and_then(Value::as_str)
            .unwrap_or("custom")
            .into(),
        ttl_seconds: metadata
            .get("ttl_seconds")
            .and_then(Value::as_i64)
            .unwrap_or(86_400),
        collapse_key: metadata
            .get("collapse_key")
            .and_then(Value::as_str)
            .map(str::to_owned),
        correlation_id: metadata
            .get("correlation_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        target,
        delivery_results,
        attempts: row.try_get("attempts").map_err(database)?,
        last_attempt_at: row.try_get("last_attempt_at").map_err(database)?,
        delivered_at: row.try_get("delivered_at").map_err(database)?,
        error_message: row.try_get("error_message").map_err(database)?,
        created_at: row.try_get("created_at").map_err(database)?,
        scheduled_at: row.try_get("scheduled_at").map_err(database)?,
        read_at: row.try_get("read_at").map_err(database)?,
    })
}

fn row_template(row: PgRow) -> Result<NotificationTemplate, RepositoryError> {
    Ok(NotificationTemplate {
        id: row.try_get("id").map_err(database)?,
        organization_id: row.try_get("organization_id").map_err(database)?,
        name: row.try_get("name").map_err(database)?,
        notification_type: notification_type(
            &row.try_get::<String, _>("notification_type")
                .map_err(database)?,
        )?,
        subject_template: row.try_get("subject_template").map_err(database)?,
        body_template: row.try_get("body_template").map_err(database)?,
        active: row.try_get("active").map_err(database)?,
        created_at: row.try_get("created_at").map_err(database)?,
        updated_at: row.try_get("updated_at").map_err(database)?,
    })
}

fn row_subscription(row: PgRow) -> Result<Subscription, RepositoryError> {
    let stored_filter: Value = row.try_get("filter_config").map_err(database)?;
    reject_private_record(&stored_filter)?;
    Ok(Subscription {
        id: row.try_get("id").map_err(database)?,
        organization_id: row.try_get("organization_id").map_err(database)?,
        name: row.try_get("name").map_err(database)?,
        description: row.try_get("description").map_err(database)?,
        event_types: serde_json::from_value(
            row.try_get::<Value, _>("event_types").map_err(database)?,
        )
        .map_err(invalid)?,
        filter_config: stored_filter.as_object().cloned().unwrap_or_default(),
        retry_policy: serde_json::from_value(
            row.try_get::<Value, _>("retry_policy").map_err(database)?,
        )
        .map_err(invalid)?,
        delivery_target_id: row.try_get("delivery_target_id").map_err(database)?,
        enabled: row.try_get("enabled").map_err(database)?,
        created_at: row.try_get("created_at").map_err(database)?,
        updated_at: row.try_get("updated_at").map_err(database)?,
    })
}

fn row_webhook(row: PgRow) -> Result<WebhookEndpoint, RepositoryError> {
    Ok(WebhookEndpoint {
        id: row.try_get("id").map_err(database)?,
        organization_id: row.try_get("organization_id").map_err(database)?,
        name: row.try_get("name").map_err(database)?,
        url: row.try_get("url").map_err(database)?,
        secret: String::new(),
        secret_envelope: row.try_get("secret_envelope").map_err(database)?,
        secret_hint: row.try_get("secret_hint").map_err(database)?,
        description: row.try_get("description").map_err(database)?,
        event_types: serde_json::from_value(
            row.try_get::<Value, _>("event_types").map_err(database)?,
        )
        .map_err(invalid)?,
        enabled: row.try_get("enabled").map_err(database)?,
        failure_count: row.try_get("failure_count").map_err(database)?,
        last_failure_at: row.try_get("last_failure_at").map_err(database)?,
        last_triggered_at: row.try_get("last_triggered_at").map_err(database)?,
        circuit_breaker_open_until: row
            .try_get("circuit_breaker_open_until")
            .map_err(database)?,
        created_at: row.try_get("created_at").map_err(database)?,
        updated_at: row.try_get("updated_at").map_err(database)?,
    })
}

fn row_delivery(row: PgRow) -> Result<WebhookDelivery, RepositoryError> {
    Ok(WebhookDelivery {
        id: row.try_get("id").map_err(database)?,
        organization_id: row.try_get("organization_id").map_err(database)?,
        webhook_id: row.try_get("webhook_id").map_err(database)?,
        subscription_id: row.try_get("subscription_id").map_err(database)?,
        event_id: row.try_get("event_id").map_err(database)?,
        event_type: row.try_get("event_type").map_err(database)?,
        correlation_id: row.try_get("correlation_id").map_err(database)?,
        success: row.try_get("success").map_err(database)?,
        response_status_code: row.try_get("response_status_code").map_err(database)?,
        error_message: row.try_get("error_message").map_err(database)?,
        retry_count: row.try_get("retry_count").map_err(database)?,
        response_time_ms: row.try_get("response_time_ms").map_err(database)?,
        created_at: row.try_get("created_at").map_err(database)?,
    })
}

fn row_outbox(row: PgRow) -> Result<WebhookOutboxEvent, RepositoryError> {
    let stored_payload: Value = row.try_get("payload").map_err(database)?;
    reject_private_record(&stored_payload)?;
    Ok(WebhookOutboxEvent {
        id: row.try_get("id").map_err(database)?,
        organization_id: row.try_get("organization_id").map_err(database)?,
        webhook_id: row.try_get("webhook_id").map_err(database)?,
        subscription_id: row.try_get("subscription_id").map_err(database)?,
        event_id: row.try_get("event_id").map_err(database)?,
        event_type: row.try_get("event_type").map_err(database)?,
        payload: stored_payload.as_object().cloned().unwrap_or_default(),
        max_attempts: row.try_get("max_attempts").map_err(database)?,
        initial_backoff_seconds: row.try_get("initial_backoff_seconds").map_err(database)?,
        max_backoff_seconds: row.try_get("max_backoff_seconds").map_err(database)?,
        created_at: row.try_get("created_at").map_err(database)?,
        next_attempt_at: row.try_get("next_attempt_at").map_err(database)?,
        expires_at: row.try_get("expires_at").map_err(database)?,
        status: row.try_get("status").map_err(database)?,
        attempt_count: row.try_get("attempt_count").map_err(database)?,
        delivered_at: row.try_get("delivered_at").map_err(database)?,
        last_error_code: row.try_get("last_error_code").map_err(database)?,
        response_status_code: row.try_get("response_status_code").map_err(database)?,
    })
}

#[async_trait]
impl NotificationRepository for PgNotificationRepository {
    async fn save_notification(&self, item: Notification) -> Result<(), RepositoryError> {
        reject_private_record(&item)?;
        sqlx::query("INSERT INTO notification_service.notifications (id,organization_id,recipient_id,recipient_email,recipient_phone,notification_type,template_id,subject,body,severity,link,data,status,priority,attempts,last_attempt_at,delivered_at,error_message,created_at,scheduled_at,read_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21) ON CONFLICT(id) DO UPDATE SET organization_id=EXCLUDED.organization_id,recipient_id=EXCLUDED.recipient_id,recipient_email=EXCLUDED.recipient_email,recipient_phone=EXCLUDED.recipient_phone,notification_type=EXCLUDED.notification_type,template_id=EXCLUDED.template_id,subject=EXCLUDED.subject,body=EXCLUDED.body,severity=EXCLUDED.severity,link=EXCLUDED.link,data=EXCLUDED.data,status=EXCLUDED.status,priority=EXCLUDED.priority,attempts=EXCLUDED.attempts,last_attempt_at=EXCLUDED.last_attempt_at,delivered_at=EXCLUDED.delivered_at,error_message=EXCLUDED.error_message,scheduled_at=EXCLUDED.scheduled_at,read_at=EXCLUDED.read_at")
            .bind(&item.id).bind(&item.organization_id).bind(&item.recipient_id).bind(&item.recipient_email).bind(&item.recipient_phone).bind(type_name(item.notification_type))
            .bind(&item.template_id).bind(&item.subject).bind(&item.body).bind(&item.severity).bind(&item.link).bind(compose_notification_data(&item)?)
            .bind(status_name(item.status)).bind(item.priority.storage_name()).bind(item.attempts).bind(item.last_attempt_at).bind(item.delivered_at).bind(&item.error_message)
            .bind(item.created_at).bind(item.scheduled_at).bind(item.read_at).execute(&self.pool).await.map_err(database)?;
        Ok(())
    }
    async fn get_notification(&self, id: &str) -> Result<Option<Notification>, RepositoryError> {
        sqlx::query("SELECT * FROM notification_service.notifications WHERE id=$1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(database)?
            .map(row_notification)
            .transpose()
    }
    async fn delete_notification(&self, id: &str) -> Result<bool, RepositoryError> {
        Ok(
            sqlx::query("DELETE FROM notification_service.notifications WHERE id=$1")
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(database)?
                .rows_affected()
                == 1,
        )
    }
    async fn list_notifications(
        &self,
        organization_id: Option<&str>,
        recipient_id: Option<&str>,
        status: Option<NotificationStatus>,
    ) -> Result<Vec<Notification>, RepositoryError> {
        let mut query =
            QueryBuilder::new("SELECT * FROM notification_service.notifications WHERE 1=1");
        if let Some(value) = organization_id {
            query.push(" AND organization_id=").push_bind(value);
        }
        if let Some(value) = recipient_id {
            query.push(" AND recipient_id=").push_bind(value);
        }
        if let Some(value) = status {
            query.push(" AND status=").push_bind(status_name(value));
        }
        query.push(" ORDER BY created_at DESC");
        query
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(database)?
            .into_iter()
            .map(row_notification)
            .collect()
    }
    async fn save_template(&self, item: NotificationTemplate) -> Result<(), RepositoryError> {
        sqlx::query("INSERT INTO notification_service.notification_templates (id,organization_id,name,notification_type,subject_template,body_template,active,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO UPDATE SET organization_id=EXCLUDED.organization_id,name=EXCLUDED.name,notification_type=EXCLUDED.notification_type,subject_template=EXCLUDED.subject_template,body_template=EXCLUDED.body_template,active=EXCLUDED.active,updated_at=EXCLUDED.updated_at")
            .bind(item.id).bind(item.organization_id).bind(item.name).bind(type_name(item.notification_type)).bind(item.subject_template).bind(item.body_template).bind(item.active).bind(item.created_at).bind(item.updated_at).execute(&self.pool).await.map_err(database)?;
        Ok(())
    }
    async fn get_template(
        &self,
        id: &str,
    ) -> Result<Option<NotificationTemplate>, RepositoryError> {
        sqlx::query("SELECT * FROM notification_service.notification_templates WHERE id=$1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(database)?
            .map(row_template)
            .transpose()
    }
    async fn list_templates(
        &self,
        organization_id: Option<&str>,
    ) -> Result<Vec<NotificationTemplate>, RepositoryError> {
        let rows = if let Some(value) = organization_id { sqlx::query("SELECT * FROM notification_service.notification_templates WHERE organization_id IS NULL OR organization_id=$1 ORDER BY name").bind(value).fetch_all(&self.pool).await } else { sqlx::query("SELECT * FROM notification_service.notification_templates ORDER BY name").fetch_all(&self.pool).await }.map_err(database)?;
        rows.into_iter().map(row_template).collect()
    }
    async fn save_subscription(&self, item: Subscription) -> Result<(), RepositoryError> {
        reject_private_record(&item)?;
        sqlx::query("INSERT INTO notification_service.subscriptions (id,organization_id,name,description,event_types,delivery_channel,filter_config,retry_policy,delivery_target_id,enabled,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,'WEBHOOK',$6,$7,$8,$9,$10,$11) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,description=EXCLUDED.description,event_types=EXCLUDED.event_types,delivery_channel=EXCLUDED.delivery_channel,filter_config=EXCLUDED.filter_config,retry_policy=EXCLUDED.retry_policy,delivery_target_id=EXCLUDED.delivery_target_id,enabled=EXCLUDED.enabled,updated_at=EXCLUDED.updated_at")
            .bind(item.id).bind(item.organization_id).bind(item.name).bind(item.description).bind(json!(item.event_types)).bind(Value::Object(item.filter_config)).bind(json!(item.retry_policy)).bind(item.delivery_target_id).bind(item.enabled).bind(item.created_at).bind(item.updated_at).execute(&self.pool).await.map_err(database)?;
        Ok(())
    }
    async fn get_subscription(&self, id: &str) -> Result<Option<Subscription>, RepositoryError> {
        sqlx::query("SELECT * FROM notification_service.subscriptions WHERE id=$1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(database)?
            .map(row_subscription)
            .transpose()
    }
    async fn list_subscriptions(
        &self,
        organization_id: Option<&str>,
    ) -> Result<Vec<Subscription>, RepositoryError> {
        let rows = if let Some(value)=organization_id { sqlx::query("SELECT * FROM notification_service.subscriptions WHERE organization_id=$1 ORDER BY created_at DESC").bind(value).fetch_all(&self.pool).await } else { sqlx::query("SELECT * FROM notification_service.subscriptions ORDER BY created_at DESC").fetch_all(&self.pool).await }.map_err(database)?;
        rows.into_iter().map(row_subscription).collect()
    }
    async fn delete_subscription(&self, id: &str) -> Result<bool, RepositoryError> {
        Ok(
            sqlx::query("DELETE FROM notification_service.subscriptions WHERE id=$1")
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(database)?
                .rows_affected()
                == 1,
        )
    }
    async fn save_webhook(&self, item: WebhookEndpoint) -> Result<(), RepositoryError> {
        let envelope = item
            .secret_envelope
            .filter(|value| crate::webhook::storable_webhook_ciphertext(value))
            .ok_or_else(|| invalid("plaintext-only webhook persistence is forbidden"))?;
        let hint = item
            .secret_hint
            .filter(|value| value.chars().count() == 4)
            .ok_or_else(|| invalid("webhook secret hint is invalid"))?;
        sqlx::query("INSERT INTO notification_service.webhook_endpoints (id,organization_id,name,url,secret_envelope,secret_hint,description,event_types,enabled,failure_count,last_failure_at,last_triggered_at,circuit_breaker_open_until,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,url=EXCLUDED.url,secret_envelope=EXCLUDED.secret_envelope,secret_hint=EXCLUDED.secret_hint,description=EXCLUDED.description,event_types=EXCLUDED.event_types,enabled=EXCLUDED.enabled,failure_count=EXCLUDED.failure_count,last_failure_at=EXCLUDED.last_failure_at,last_triggered_at=EXCLUDED.last_triggered_at,circuit_breaker_open_until=EXCLUDED.circuit_breaker_open_until,updated_at=EXCLUDED.updated_at")
            .bind(item.id).bind(item.organization_id).bind(item.name).bind(item.url).bind(envelope).bind(hint).bind(item.description).bind(json!(item.event_types)).bind(item.enabled).bind(item.failure_count).bind(item.last_failure_at).bind(item.last_triggered_at).bind(item.circuit_breaker_open_until).bind(item.created_at).bind(item.updated_at).execute(&self.pool).await.map_err(database)?;
        Ok(())
    }
    async fn record_webhook_attempt(
        &self,
        id: &str,
        organization_id: &str,
        success: bool,
        completed: OffsetDateTime,
        failure_threshold: i32,
    ) -> Result<bool, RepositoryError> {
        record_attempt_on(
            &self.pool,
            id,
            organization_id,
            success,
            completed,
            failure_threshold,
        )
        .await
    }

    async fn get_webhook(&self, id: &str) -> Result<Option<WebhookEndpoint>, RepositoryError> {
        sqlx::query("SELECT * FROM notification_service.webhook_endpoints WHERE id=$1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(database)?
            .map(row_webhook)
            .transpose()
    }
    async fn list_webhooks(
        &self,
        organization_id: Option<&str>,
    ) -> Result<Vec<WebhookEndpoint>, RepositoryError> {
        let rows=if let Some(value)=organization_id{sqlx::query("SELECT * FROM notification_service.webhook_endpoints WHERE organization_id=$1 ORDER BY created_at DESC").bind(value).fetch_all(&self.pool).await}else{sqlx::query("SELECT * FROM notification_service.webhook_endpoints ORDER BY created_at DESC").fetch_all(&self.pool).await}.map_err(database)?;
        rows.into_iter().map(row_webhook).collect()
    }
    async fn delete_webhook(&self, id: &str) -> Result<bool, RepositoryError> {
        Ok(
            sqlx::query("DELETE FROM notification_service.webhook_endpoints WHERE id=$1")
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(database)?
                .rows_affected()
                == 1,
        )
    }
    async fn save_webhook_delivery(&self, item: WebhookDelivery) -> Result<(), RepositoryError> {
        save_delivery_on(&self.pool, item).await
    }
    async fn list_webhook_deliveries(
        &self,
        webhook_id: &str,
    ) -> Result<Vec<WebhookDelivery>, RepositoryError> {
        sqlx::query("SELECT * FROM notification_service.webhook_deliveries WHERE webhook_id=$1 ORDER BY created_at DESC").bind(webhook_id).fetch_all(&self.pool).await.map_err(database)?.into_iter().map(row_delivery).collect()
    }
    async fn enqueue_webhook_event(
        &self,
        item: WebhookOutboxEvent,
    ) -> Result<bool, RepositoryError> {
        reject_private_record(&item)?;
        let job_id = TaskId::from_ulid(uuid::Uuid::new_v4().as_u128().into());
        let mut tx = self.pool.begin().await.map_err(database)?;
        let inserted = sqlx::query(
            "INSERT INTO notification_service.webhook_outbox
             (id,organization_id,webhook_id,subscription_id,event_id,event_type,payload,max_attempts,
              initial_backoff_seconds,max_backoff_seconds,status,attempt_count,next_attempt_at,
              delivered_at,last_error_code,response_status_code,created_at,expires_at,native_job_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
             ON CONFLICT(event_id,subscription_id,webhook_id) DO NOTHING")
            .bind(item.id).bind(item.organization_id).bind(item.webhook_id).bind(item.subscription_id)
            .bind(item.event_id).bind(item.event_type).bind(Value::Object(item.payload))
            .bind(item.max_attempts).bind(item.initial_backoff_seconds).bind(item.max_backoff_seconds)
            .bind(item.status).bind(item.attempt_count).bind(item.next_attempt_at).bind(item.delivered_at)
            .bind(item.last_error_code).bind(item.response_status_code).bind(item.created_at)
            .bind(item.expires_at).bind(job_id.to_string()).execute(&mut *tx).await.map_err(database)?
            .rows_affected() == 1;
        if inserted {
            let millis = |value: OffsetDateTime| {
                u64::try_from(value.unix_timestamp_nanos() / 1_000_000).map_err(invalid)
            };
            let task = TaskBuilder::new(b"null".to_vec())
                .task_id(job_id)
                .data(RunAtMillis(millis(item.next_attempt_at)?))
                .data(DeliveryOptions {
                    expires_at_ms: Some(millis(item.expires_at)?),
                    ..Default::default()
                })
                .max_attempts(usize::try_from(item.max_attempts).map_err(invalid)?)
                .build();
            queries::push_tasks(&mut *tx, WEBHOOK_QUEUE, vec![task])
                .await
                .map_err(native_error)?;
        }
        tx.commit().await.map_err(database)?;
        Ok(inserted)
    }
    async fn get_webhook_outbox_event(
        &self,
        id: &str,
    ) -> Result<Option<WebhookOutboxEvent>, RepositoryError> {
        sqlx::query("SELECT * FROM notification_service.webhook_outbox WHERE id=$1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(database)?
            .map(row_outbox)
            .transpose()
    }
}

trait PriorityName {
    fn storage_name(self) -> &'static str;
}
impl PriorityName for NotificationPriority {
    fn storage_name(self) -> &'static str {
        match self {
            NotificationPriority::Low => "LOW",
            NotificationPriority::Normal => "NORMAL",
            NotificationPriority::High => "HIGH",
            NotificationPriority::Critical => "CRITICAL",
        }
    }
}

fn native_error(_: apalis_postgres::Error) -> RepositoryError {
    RepositoryError::Unavailable("native webhook queue unavailable".into())
}
async fn record_attempt_on<'e, E: Executor<'e, Database = Postgres>>(
    conn: E,
    id: &str,
    organization_id: &str,
    success: bool,
    completed: OffsetDateTime,
    failure_threshold: i32,
) -> Result<bool, RepositoryError> {
    // UPDATE, never UPSERT: an in-flight completion cannot recreate an endpoint
    // or overwrite a concurrent disable, secret rotation, URL or event change.
    Ok(sqlx::query("UPDATE notification_service.webhook_endpoints SET failure_count=CASE WHEN $3 THEN 0 ELSE failure_count+1 END,last_triggered_at=CASE WHEN $3 THEN $4 ELSE last_triggered_at END,last_failure_at=CASE WHEN $3 THEN last_failure_at ELSE $4 END,circuit_breaker_open_until=CASE WHEN $3 THEN NULL WHEN failure_count+1 >= $5 THEN $4 + INTERVAL '1 hour' ELSE circuit_breaker_open_until END,updated_at=GREATEST(updated_at,$4) WHERE id=$1 AND organization_id=$2")
            .bind(id).bind(organization_id).bind(success).bind(completed).bind(failure_threshold)
            .execute(conn).await.map_err(database)?.rows_affected() == 1)
}

async fn save_delivery_on<'e, E: Executor<'e, Database = Postgres>>(
    conn: E,
    item: WebhookDelivery,
) -> Result<(), RepositoryError> {
    sqlx::query("INSERT INTO notification_service.webhook_deliveries (id,organization_id,webhook_id,subscription_id,event_id,event_type,correlation_id,success,response_status_code,error_message,retry_count,response_time_ms,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT(id) DO UPDATE SET correlation_id=EXCLUDED.correlation_id,success=EXCLUDED.success,response_status_code=EXCLUDED.response_status_code,error_message=EXCLUDED.error_message,retry_count=EXCLUDED.retry_count,response_time_ms=EXCLUDED.response_time_ms") .bind(item.id).bind(item.organization_id).bind(item.webhook_id).bind(item.subscription_id).bind(item.event_id).bind(item.event_type).bind(item.correlation_id).bind(item.success).bind(item.response_status_code).bind(item.error_message).bind(item.retry_count).bind(item.response_time_ms).bind(item.created_at).execute(conn).await.map_err(database)?;
    Ok(())
}

pub(crate) struct Completion {
    pub outcome: WebhookAttempt,
    pub attempted: bool,
    pub circuit_until: Option<OffsetDateTime>,
    pub audit_allowed: bool,
    pub failure_threshold: i32,
}

impl PgNotificationRepository {
    pub(crate) async fn begin_delivery(
        &self,
        worker: &str,
        claim: &ClaimedTask,
    ) -> Result<Option<WebhookOutboxEvent>, RepositoryError> {
        let mut tx = self.pool.begin().await.map_err(database)?;
        let _ = sqlx::query("SELECT id FROM apalis.jobs WHERE id=$1 AND job_type=$2 FOR UPDATE")
            .bind(claim.task_id.to_string())
            .bind(WEBHOOK_QUEUE)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database)?;
        if !queries::claim_is_current(&mut *tx, WEBHOOK_QUEUE, worker, claim)
            .await
            .map_err(native_error)?
        {
            return Ok(None);
        }
        let event=sqlx::query("UPDATE notification_service.webhook_outbox SET status='delivering',attempt_count=attempt_count+1
             WHERE native_job_id=$1 AND expires_at>clock_timestamp() AND status IN ('pending','retry','delivering') RETURNING *")
            .bind(claim.task_id.to_string()).fetch_optional(&mut *tx).await.map_err(database)?.map(row_outbox).transpose()?;
        tx.commit().await.map_err(database)?;
        Ok(event)
    }

    pub(crate) async fn complete_delivery(
        &self,
        worker: &str,
        claim: ClaimedTask,
        attempt: usize,
        event: Option<&WebhookOutboxEvent>,
        completion: Completion,
    ) -> Result<(), RepositoryError> {
        let completed = OffsetDateTime::now_utc();
        let outcome = completion.outcome;
        let terminal = event.is_none_or(|event| {
            !outcome.retryable
                || (completion.circuit_until.is_none() && event.attempt_count >= event.max_attempts)
        });
        let status = if outcome.success {
            Status::Done
        } else if terminal {
            Status::Killed
        } else {
            Status::Failed
        };
        let next = event
            .map_or(completed, |event| completed + webhook_retry_delay(event))
            .max(completion.circuit_until.unwrap_or(completed));
        let delay = Duration::try_from(next - completed).map_err(invalid)?;
        let code = outcome
            .error_code
            .as_deref()
            .unwrap_or("WEBHOOK_DELIVERY_FAILED");
        let mut tx = self.pool.begin().await.map_err(database)?;
        let changed = if completion.circuit_until.is_some() && !terminal {
            queries::defer_claim(
                &mut *tx,
                WEBHOOK_QUEUE,
                worker,
                &claim,
                delay.max(Duration::from_millis(1)),
            )
            .await
            .map_err(native_error)?
        } else {
            let result = if outcome.success {
                Ok(Value::Null)
            } else if status == Status::Failed {
                Err(RetryAfterError::new(code.to_owned(), delay).to_string())
            } else {
                Err(code.to_owned())
            };
            queries::handle_results(
                &mut *tx,
                &[ClaimedResult {
                    claim_token: claim.claim_token.clone(),
                    result: ResultPayload {
                        task_id: claim.task_id.clone(),
                        attempt,
                        status,
                        result,
                    },
                }],
                worker,
            )
            .await
            .map_err(native_error)?
                == 1
        };
        if !changed {
            return Ok(());
        }
        if let Some(event) = event {
            let projection = if outcome.success {
                "delivered"
            } else if terminal {
                "dead_letter"
            } else {
                "retry"
            };
            let changed=sqlx::query("UPDATE notification_service.webhook_outbox
                SET status=$2,payload=CASE WHEN $2 IN ('delivered','dead_letter') THEN '{}'::json ELSE payload END,
                delivered_at=CASE WHEN $2='delivered' THEN $3 ELSE delivered_at END,
                next_attempt_at=$4,last_error_code=$5,response_status_code=$6
                WHERE native_job_id=$1 AND status='delivering'")
                .bind(claim.task_id.to_string()).bind(projection).bind(completed).bind(next)
                .bind(outcome.error_code.as_deref()).bind(outcome.response_status_code)
                .execute(&mut *tx).await.map_err(database)?.rows_affected()==1;
            if changed {
                if completion.attempted {
                    record_attempt_on(
                        &mut *tx,
                        &event.webhook_id,
                        &event.organization_id,
                        outcome.success,
                        completed,
                        completion.failure_threshold,
                    )
                    .await?;
                }
                if completion.audit_allowed {
                    save_delivery_on(
                        &mut *tx,
                        WebhookDelivery {
                            id: event.id.clone(),
                            organization_id: event.organization_id.clone(),
                            webhook_id: event.webhook_id.clone(),
                            subscription_id: Some(event.subscription_id.clone()),
                            event_id: event.event_id.clone(),
                            event_type: event.event_type.clone(),
                            correlation_id: event
                                .payload
                                .get("correlation_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            success: outcome.success,
                            response_status_code: outcome.response_status_code,
                            error_message: outcome.error_code,
                            retry_count: (event.attempt_count - 1).max(0),
                            response_time_ms: Some(outcome.response_time_ms),
                            created_at: event.created_at,
                        },
                    )
                    .await?;
                }
            }
        }
        tx.commit().await.map_err(database)?;
        Ok(())
    }

    pub async fn sweep_webhook_retention(&self) -> Result<(), RepositoryError> {
        let mut tx = self.pool.begin().await.map_err(database)?;
        queries::scrub_expired(&mut *tx, WEBHOOK_QUEUE, 100)
            .await
            .map_err(native_error)?;
        sqlx::query(
            "UPDATE notification_service.webhook_outbox c SET status='expired',payload='{}'::json,
           last_error_code='retention_expired' WHERE expires_at<=clock_timestamp()
           AND status IN ('pending','retry','delivering')",
        )
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        sqlx::query("UPDATE notification_service.webhook_outbox c SET status='dead_letter',payload='{}'::json,
           last_error_code='attempts_exhausted' FROM apalis.jobs j
           WHERE c.native_job_id=j.id AND j.job_type=$1 AND j.status='Failed' AND j.attempts>=j.max_attempts
           AND c.status IN ('pending','retry','delivering')")
           .bind(WEBHOOK_QUEUE).execute(&mut *tx).await.map_err(database)?;
        // The domain audit remains authoritative after native history is removed.
        // Retain native terminal metadata for the maximum supported outbox TTL.
        let cutoff = OffsetDateTime::now_utc() - time::Duration::days(7);
        let cutoff_ms =
            i64::try_from(cutoff.unix_timestamp_nanos() / 1_000_000).map_err(invalid)?;
        queries::cleanup_terminal(&mut *tx, WEBHOOK_QUEUE, cutoff_ms)
            .await
            .map_err(native_error)?;
        tx.commit().await.map_err(database)?;
        Ok(())
    }
}

#[cfg(test)]
mod native_webhook_tests {
    use super::*;
    use crate::outbox::new_webhook_outbox_event;
    use apalis_core::{backend::persistence::ClaimToken, worker::context::WorkerContext};
    use apalis_postgres::{Config, PostgresStorage};

    #[tokio::test]
    async fn native_notification_deferral_and_fencing_when_configured() {
        let Ok(url) = std::env::var("NOTIFICATION_NATIVE_TEST_URL") else {
            return;
        };
        let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
        assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
        assert_eq!(options.get_database(), Some("notification_native_test"));
        let pool = PgPool::connect_with(options).await.unwrap();
        PostgresStorage::<()>::setup(&pool).await.unwrap();
        for migration in [
            include_str!("../migrations/0001_notification_schema.sql"),
            include_str!("../migrations/0002_webhook_delivery_correlation.sql"),
            include_str!("../migrations/0003_webhook_aws_envelope.sql"),
            include_str!("../migrations/0004_native_webhook_queue.sql"),
        ] {
            sqlx::raw_sql(migration).execute(&pool).await.unwrap();
        }
        let repo = PgNotificationRepository::new(pool.clone());
        let now = OffsetDateTime::now_utc();
        let event = new_webhook_outbox_event(
            "org".into(),
            "endpoint".into(),
            "subscription".into(),
            "event".into(),
            "event.type".into(),
            serde_json::Map::from_iter([("id".into(), json!("event"))]),
            1,
            1,
            30,
            now - time::Duration::seconds(1),
            60,
        );
        assert!(repo.enqueue_webhook_event(event.clone()).await.unwrap());
        assert!(!repo.enqueue_webhook_event(event.clone()).await.unwrap());
        let name = "notification-native-test";
        sqlx::query(
            "INSERT INTO apalis.workers (id,worker_type,storage_name) VALUES ($1,$1,'postgres')",
        )
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
        let config = Config::default().queue(WEBHOOK_QUEUE).batch_size(1);
        let worker = WorkerContext::new(name);
        let claim = || async {
            let mut tx = pool.begin().await.unwrap();
            let tasks = queries::fetch_next(&mut *tx, &config, &worker)
                .await
                .unwrap();
            let task = &tasks[0];
            let claim = ClaimedTask {
                task_id: task.task_id().unwrap().clone(),
                claim_token: task.ctx().data().get::<ClaimToken>().unwrap().clone(),
            };
            tx.commit().await.unwrap();
            claim
        };
        let first = claim().await;
        let current = repo.begin_delivery(name, &first).await.unwrap().unwrap();
        assert_eq!(current.attempt_count, 1);
        let defer = Completion {
            outcome: WebhookAttempt {
                success: false,
                retryable: true,
                error_code: Some("WEBHOOK_CIRCUIT_OPEN".into()),
                response_status_code: None,
                response_time_ms: 0,
            },
            attempted: false,
            circuit_until: Some(now + time::Duration::seconds(30)),
            audit_allowed: false,
            failure_threshold: 5,
        };
        repo.complete_delivery(name, first.clone(), 1, Some(&current), defer)
            .await
            .unwrap();
        let deferred:(String,i32,String,i32,Vec<u8>)=sqlx::query_as("SELECT c.status,c.attempt_count,j.status,j.attempts,j.job
            FROM notification_service.webhook_outbox c JOIN apalis.jobs j ON j.id=c.native_job_id WHERE c.id=$1")
            .bind(&event.id).fetch_one(&pool).await.unwrap();
        assert_eq!(
            deferred,
            ("retry".into(), 1, "Pending".into(), 0, b"null".to_vec())
        );
        sqlx::query(
            "UPDATE apalis.jobs SET run_at=clock_timestamp()-interval '1 second' WHERE id=$1",
        )
        .bind(first.task_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
        let second = claim().await;
        assert_ne!(first.claim_token, second.claim_token);
        let current = repo.begin_delivery(name, &second).await.unwrap().unwrap();
        assert_eq!(current.attempt_count, 2);
        let success = || Completion {
            outcome: WebhookAttempt {
                success: true,
                retryable: false,
                error_code: None,
                response_status_code: Some(200),
                response_time_ms: 1,
            },
            attempted: false,
            circuit_until: None,
            audit_allowed: false,
            failure_threshold: 5,
        };
        repo.complete_delivery(name, first, 1, Some(&current), success())
            .await
            .unwrap();
        assert_eq!(
            repo.get_webhook_outbox_event(&event.id)
                .await
                .unwrap()
                .unwrap()
                .status,
            "delivering"
        );
        // A rejected domain projection must roll the native ACK back, too.
        sqlx::query("ALTER TABLE notification_service.webhook_outbox ADD CONSTRAINT fixture_reject_delivery CHECK(status<>'delivered')")
            .execute(&pool).await.unwrap();
        assert!(repo
            .complete_delivery(name, second.clone(), 1, Some(&current), success())
            .await
            .is_err());
        assert!(
            queries::claim_is_current(&pool, WEBHOOK_QUEUE, name, &second)
                .await
                .unwrap()
        );
        sqlx::query("ALTER TABLE notification_service.webhook_outbox DROP CONSTRAINT fixture_reject_delivery")
            .execute(&pool).await.unwrap();
        repo.complete_delivery(name, second.clone(), 1, Some(&current), success())
            .await
            .unwrap();
        let completed = repo
            .get_webhook_outbox_event(&event.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(completed.status, "delivered");
        assert!(completed.payload.is_empty());
        let status: (String, i32) =
            sqlx::query_as("SELECT status,attempts FROM apalis.jobs WHERE id=$1")
                .bind(second.task_id.to_string())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, ("Done".into(), 1));
    }
}
