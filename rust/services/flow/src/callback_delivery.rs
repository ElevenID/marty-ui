use std::{collections::BTreeMap, path::Path, time::Duration as StdDuration};

use apalis_core::{
    backend::{ext::BackendExt, persistence::ClaimToken},
    error::{BoxDynError, RetryAfterError},
    task::{attempt::Attempt, data::Data, status::Status, task_id::TaskId},
    worker::{builder::WorkerBuilder, context::WorkerContext},
};
use apalis_postgres::{
    queries::{self, ClaimedResult, ClaimedTask, ResultPayload},
    Config, PostgresStorage,
};
use mmf_push::WebhookDestinationRegistry;
use serde_json::Value;
use thiserror::Error;
use tokio::sync::watch;

pub(crate) const CALLBACK_QUEUE: &str = "flow.callbacks";

use crate::{
    CallbackEvent, PostgresFlowRepository, RepositoryError, CALLBACK_LEASE_SECONDS,
    CALLBACK_MAX_ATTEMPTS, CALLBACK_POLL_MILLISECONDS,
};

const DEFAULT_BATCH_SIZE: u32 = 10;
const CONNECT_TIMEOUT_SECONDS: u64 = 3;
const REQUEST_TIMEOUT_SECONDS: u64 = 10;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallbackDeliveryConfig {
    pub callback_ca_certificate_pem: Option<Vec<u8>>,
    pub max_attempts: u32,
    pub lease_seconds: u64,
    pub poll_milliseconds: u64,
    pub batch_size: u32,
    pub retention_seconds: u64,
    pub retry_base_seconds: u64,
    pub retry_cap_seconds: u64,
}

impl Default for CallbackDeliveryConfig {
    fn default() -> Self {
        Self {
            callback_ca_certificate_pem: None,
            max_attempts: CALLBACK_MAX_ATTEMPTS,
            lease_seconds: CALLBACK_LEASE_SECONDS,
            poll_milliseconds: CALLBACK_POLL_MILLISECONDS,
            batch_size: DEFAULT_BATCH_SIZE,
            retention_seconds: crate::CALLBACK_RETENTION_SECONDS,
            retry_base_seconds: crate::CALLBACK_RETRY_BASE_SECONDS,
            retry_cap_seconds: crate::CALLBACK_RETRY_CAP_SECONDS,
        }
    }
}

impl CallbackDeliveryConfig {
    pub fn from_env() -> Result<Self, CallbackDeliveryError> {
        Self::from_values(std::env::vars())
    }

    pub fn from_values(
        values: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, CallbackDeliveryError> {
        let values = values.into_iter().collect::<BTreeMap<_, _>>();
        let callback_ca_certificate_pem = values
            .get("FLOW_CALLBACK_CA_CERT_FILE")
            .map(|path| {
                if !Path::new(path).is_absolute() {
                    return Err(CallbackDeliveryError::Configuration(
                        "FLOW_CALLBACK_CA_CERT_FILE must be an absolute path".into(),
                    ));
                }
                let pem = std::fs::read(path).map_err(|_| {
                    CallbackDeliveryError::Configuration(
                        "FLOW_CALLBACK_CA_CERT_FILE is unreadable".into(),
                    )
                })?;
                if pem.len() > 64 * 1024 || reqwest::Certificate::from_pem(&pem).is_err() {
                    return Err(CallbackDeliveryError::Configuration(
                        "FLOW_CALLBACK_CA_CERT_FILE is not a valid CA certificate".into(),
                    ));
                }
                Ok(pem)
            })
            .transpose()?;
        Ok(Self {
            callback_ca_certificate_pem,
            max_attempts: bounded(
                &values,
                "FLOW_CALLBACK_MAX_ATTEMPTS",
                CALLBACK_MAX_ATTEMPTS,
                1,
                32,
            )?,
            lease_seconds: u64::from(bounded(
                &values,
                "FLOW_CALLBACK_LEASE_SECONDS",
                u32::try_from(CALLBACK_LEASE_SECONDS).unwrap_or(30),
                5,
                300,
            )?),
            poll_milliseconds: u64::from(bounded(
                &values,
                "FLOW_CALLBACK_POLL_MILLISECONDS",
                u32::try_from(CALLBACK_POLL_MILLISECONDS).unwrap_or(1_000),
                100,
                60_000,
            )?),
            batch_size: bounded(
                &values,
                "FLOW_CALLBACK_BATCH_SIZE",
                DEFAULT_BATCH_SIZE,
                1,
                100,
            )?,
            retention_seconds: u64::from(bounded(
                &values,
                "FLOW_CALLBACK_OUTBOX_RETENTION_SECONDS",
                u32::try_from(crate::CALLBACK_RETENTION_SECONDS).unwrap_or(900),
                60,
                86_400,
            )?),
            retry_base_seconds: u64::from(bounded(
                &values,
                "FLOW_CALLBACK_RETRY_BASE_SECONDS",
                u32::try_from(crate::CALLBACK_RETRY_BASE_SECONDS).unwrap_or(1),
                1,
                60,
            )?),
            retry_cap_seconds: u64::from(bounded(
                &values,
                "FLOW_CALLBACK_RETRY_CAP_SECONDS",
                u32::try_from(crate::CALLBACK_RETRY_CAP_SECONDS).unwrap_or(60),
                1,
                900,
            )?),
        })
    }
}

#[derive(Debug, Error)]
pub enum CallbackDeliveryError {
    #[error("FLOW.CALLBACK_CONFIGURATION: {0}")]
    Configuration(String),
    #[error("FLOW.CALLBACK_REPOSITORY_UNAVAILABLE")]
    Repository(#[from] RepositoryError),
    #[error("FLOW.CALLBACK_HTTP_CONFIGURATION")]
    HttpConfiguration,
}

#[derive(Clone)]
struct CallbackWorker {
    repository: PostgresFlowRepository,
    destinations: WebhookDestinationRegistry,
    secret: String,
    config: CallbackDeliveryConfig,
    client: reqwest::Client,
}

#[derive(sqlx::FromRow)]
struct CallbackRecord {
    event_id: String,
    flow_instance_id: String,
    organization_id: String,
    destination_url: String,
    audience: String,
    event_type: String,
    payload: Value,
    max_attempts: i32,
}

fn db_error(_: impl std::fmt::Display) -> RepositoryError {
    RepositoryError::Storage("native callback persistence failed".into())
}

impl CallbackWorker {
    async fn load(&self, claim: &ClaimedTask) -> Result<Option<CallbackRecord>, RepositoryError> {
        sqlx::query_as(
            "SELECT c.event_id,c.flow_instance_id,c.organization_id,c.destination_url,
             c.audience,c.event_type,c.payload,j.max_attempts
             FROM flow_service.flow_callback_outbox c
             JOIN apalis.jobs j ON j.id=c.native_job_id AND j.job_type=$2
             WHERE c.native_job_id=$1 AND c.expires_at>clock_timestamp()
             AND c.status IN ('pending','retry','delivering')",
        )
        .bind(claim.task_id.to_string())
        .bind(CALLBACK_QUEUE)
        .fetch_optional(self.repository.pool())
        .await
        .map_err(db_error)
    }

    async fn current(&self, worker: &str, claim: &ClaimedTask) -> Result<bool, RepositoryError> {
        queries::claim_is_current(self.repository.pool(), CALLBACK_QUEUE, worker, claim)
            .await
            .map_err(db_error)
    }

    async fn finish(
        &self,
        worker: &str,
        claim: ClaimedTask,
        attempt: usize,
        status: Status,
        code: Option<&str>,
        delay: u64,
    ) -> Result<(), RepositoryError> {
        let mut tx = self.repository.pool().begin().await.map_err(db_error)?;
        if !queries::claim_is_current(&mut *tx, CALLBACK_QUEUE, worker, &claim)
            .await
            .map_err(db_error)?
        {
            return Ok(());
        }
        let result = match code {
            None => Ok(Value::Null),
            Some(code) if status == Status::Failed => Err(RetryAfterError::new(
                code.to_owned(),
                StdDuration::from_millis(delay),
            )
            .to_string()),
            Some(code) => Err(code.to_owned()),
        };
        let callback_status = match status {
            Status::Done => "delivered",
            Status::Failed => "retry",
            _ => "dead_letter",
        };
        // The claim-fenced native update locks the job. The domain status and
        // delivery scrub then commit together; a stale ACK cannot mutate either.
        let id = claim.task_id.to_string();
        let affected = queries::handle_results(
            &mut *tx,
            &[ClaimedResult {
                claim_token: claim.claim_token,
                result: ResultPayload {
                    task_id: claim.task_id,
                    attempt,
                    status,
                    result,
                },
            }],
            worker,
        )
        .await
        .map_err(db_error)?;
        if affected == 1 {
            sqlx::query(
                "UPDATE flow_service.flow_callback_outbox
                 SET status=$2, attempt_count=$3,
                 next_attempt_at=clock_timestamp()+make_interval(secs=>$4::double precision/1000),
                 last_error_code=$5,
                 delivered_at=CASE WHEN $2='delivered' THEN clock_timestamp() ELSE delivered_at END,
                 destination_url=CASE WHEN $2='delivered' THEN '' ELSE destination_url END,
                 payload=CASE WHEN $2='delivered' THEN '{}'::json ELSE payload END
                 WHERE native_job_id=$1 AND status IN ('pending','retry','delivering')",
            )
            .bind(id)
            .bind(callback_status)
            .bind(i32::try_from(attempt).map_err(db_error)?)
            .bind(i64::try_from(delay).map_err(db_error)?)
            .bind(code)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        }
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }
}

async fn deliver(
    _: (),
    attempt: Attempt,
    state: Data<CallbackWorker>,
    task_id: TaskId,
    token: Data<ClaimToken>,
    worker: WorkerContext,
) -> Result<(), BoxDynError> {
    let claim = ClaimedTask {
        task_id,
        claim_token: token.0,
    };
    if !state.current(worker.name(), &claim).await? {
        return Ok(());
    }
    let Some(record) = state.load(&claim).await? else {
        // A parent deletion leaves only a random ID, never a callback payload.
        return Ok(state
            .finish(
                worker.name(),
                claim,
                attempt.current(),
                Status::Killed,
                Some("callback_absent"),
                0,
            )
            .await?);
    };
    let attempt_count = u32::try_from(attempt.current())?;
    let outcome = if state
        .destinations
        .require(&record.organization_id, &record.destination_url)
        .is_err()
    {
        Some(("destination_rejected".to_owned(), true))
    } else if crate::checked_public_record(record.payload.clone()).is_err() {
        Some(("payload_rejected".to_owned(), true))
    } else {
        let timestamp = marty_service_contracts::utc_timestamp::format_with_offset(
            time::OffsetDateTime::now_utc(),
        );
        let event = CallbackEvent {
            event_id: record.event_id,
            flow_instance_id: record.flow_instance_id,
            organization_id: record.organization_id,
            destination_url: record.destination_url,
            audience: record.audience,
            event_type: record.event_type,
            payload: record.payload,
            created_at_ms: 0,
            expires_at_ms: 0,
            max_attempts: u32::try_from(record.max_attempts)?,
        };
        let headers = event
            .delivery_headers(&state.secret, &timestamp, attempt_count)
            .map_err(|_| CallbackDeliveryError::Configuration("callback signing failed".into()))?;
        let mut request = state
            .client
            .post(&event.destination_url)
            .json(&event.payload);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        // Last possible native claim/expiry check before the external effect.
        // An HTTP receiver still needs to deduplicate the stable event ID.
        let domain_live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM flow_service.flow_callback_outbox
             WHERE native_job_id=$1 AND expires_at>clock_timestamp()
             AND status IN ('pending','retry','delivering'))",
        )
        .bind(claim.task_id.to_string())
        .fetch_one(state.repository.pool())
        .await
        .map_err(db_error)?;
        if !domain_live {
            state
                .finish(
                    worker.name(),
                    claim,
                    attempt.current(),
                    Status::Killed,
                    Some("callback_absent"),
                    0,
                )
                .await?;
            return Ok(());
        }
        if !state.current(worker.name(), &claim).await? {
            return Ok(());
        }
        match request.send().await {
            Ok(response) if response.status().is_success() => None,
            Ok(response) => Some((format!("http_{}", response.status().as_u16()), false)),
            Err(error) if error.is_timeout() => Some(("timeout".into(), false)),
            Err(_) => Some(("network_error".into(), false)),
        }
    };
    let (status, code, delay) = match outcome {
        None => (Status::Done, None, 0),
        Some((code, permanent)) => {
            // Use the persisted native attempt limit. A configuration reduction
            // may terminate earlier but may never extend a previously admitted job.
            let terminal = permanent
                || attempt_count >= state.config.max_attempts
                || attempt.current() >= usize::try_from(record.max_attempts)?;
            let delay = state
                .config
                .retry_base_seconds
                .saturating_mul(2_u64.saturating_pow(attempt_count.saturating_sub(1)))
                .min(state.config.retry_cap_seconds)
                * 1_000;
            (
                if terminal {
                    Status::Killed
                } else {
                    Status::Failed
                },
                Some(code),
                delay,
            )
        }
    };
    state
        .finish(
            worker.name(),
            claim,
            attempt.current(),
            status,
            code.as_deref(),
            delay,
        )
        .await?;
    Ok(())
}

pub async fn run_callback_dispatcher(
    repository: PostgresFlowRepository,
    destinations: WebhookDestinationRegistry,
    secret: String,
    config: CallbackDeliveryConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), CallbackDeliveryError> {
    if secret.len() < 32 {
        return Err(CallbackDeliveryError::Configuration(
            "FLOW_WEBHOOK_SECRET must contain at least 32 bytes".into(),
        ));
    }
    if *shutdown.borrow() {
        return Ok(());
    }
    // Bound network activity by the claim duration, including small configured leases.
    let request_timeout = REQUEST_TIMEOUT_SECONDS.min(config.lease_seconds.saturating_sub(1));
    let mut client_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(StdDuration::from_secs(
            CONNECT_TIMEOUT_SECONDS.min(request_timeout),
        ))
        .timeout(StdDuration::from_secs(request_timeout));
    if let Some(pem) = &config.callback_ca_certificate_pem {
        let certificate = reqwest::Certificate::from_pem(pem)
            .map_err(|_| CallbackDeliveryError::HttpConfiguration)?;
        client_builder = client_builder.add_root_certificate(certificate);
    }
    let client = client_builder
        .build()
        .map_err(|_| CallbackDeliveryError::HttpConfiguration)?;
    let native = Config::default()
        .queue(CALLBACK_QUEUE)
        // Avoid holding a batch of unstarted claims during serial HTTP I/O.
        .batch_size(1)
        .claim_timeout(StdDuration::from_secs(config.lease_seconds))
        // The handler explicitly commits the native ACK with the domain record.
        .persist_results(false);
    let backend = PostgresStorage::<()>::new(repository.pool())
        .with_config(native)
        .poll_with_interval(StdDuration::from_millis(config.poll_milliseconds));
    let concurrency = config.batch_size as usize;
    let worker = WorkerBuilder::new(format!("flow-callback-{}", uuid::Uuid::new_v4()))
        .backend(backend)
        .layer(tower::limit::ConcurrencyLimitLayer::new(concurrency))
        .data(CallbackWorker {
            repository,
            destinations,
            secret,
            config,
            client,
        })
        .build(deliver);
    worker
        .run_with_ctx(move |ctx| {
            let mut shutdown = shutdown.clone();
            async move {
                let _ = shutdown.wait_for(|stop| *stop).await;
                ctx.stop()
            }
        })
        .await
        .map_err(|_| db_error("native worker stopped"))?;
    Ok(())
}

/// Independent domain retention, including when callback delivery is disabled.
/// Native queue lease recovery is owned by Apalis; this only projects exhausted
/// job status and scrubs retained application payloads.
pub async fn sweep_callback_retention(
    repository: &PostgresFlowRepository,
) -> Result<(), RepositoryError> {
    let pool = repository.pool();
    let mut tx = pool.begin().await.map_err(db_error)?;
    queries::scrub_expired(&mut *tx, CALLBACK_QUEUE, 100)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    sqlx::query(
        "WITH expired AS (
          SELECT event_id FROM flow_service.flow_callback_outbox WHERE expires_at<=clock_timestamp()
          AND status IN ('pending','retry','delivering','dead_letter')
          ORDER BY expires_at,event_id LIMIT 100 FOR UPDATE SKIP LOCKED
         )
         UPDATE flow_service.flow_callback_outbox c SET status='expired', destination_url='',
          payload='{}'::json,last_error_code='retention_expired'
         FROM expired WHERE c.event_id=expired.event_id",
    )
    .execute(pool)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "WITH exhausted AS (
          SELECT c.event_id,j.attempts FROM flow_service.flow_callback_outbox c
          JOIN apalis.jobs j ON j.id=c.native_job_id AND j.job_type=$1
          WHERE j.status='Failed' AND j.attempts>=j.max_attempts
          AND c.status IN ('pending','retry','delivering')
          ORDER BY c.event_id LIMIT 100 FOR UPDATE OF c SKIP LOCKED
         ) UPDATE flow_service.flow_callback_outbox c SET status='dead_letter',
          attempt_count=exhausted.attempts,last_error_code='attempts_exhausted'
         FROM exhausted WHERE c.event_id=exhausted.event_id",
    )
    .bind(CALLBACK_QUEUE)
    .execute(pool)
    .await
    .map_err(db_error)?;
    // Native payload is always null. Remove old terminal job records using
    // backend-owned rules, independently of domain/receiver retention.
    let cutoff = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let cutoff_ms = i64::try_from(cutoff.unix_timestamp_nanos() / 1_000_000).map_err(db_error)?;
    queries::cleanup_terminal(pool, CALLBACK_QUEUE, cutoff_ms)
        .await
        .map_err(db_error)?;
    Ok(())
}

fn bounded(
    values: &BTreeMap<String, String>,
    name: &'static str,
    default: u32,
    minimum: u32,
    maximum: u32,
) -> Result<u32, CallbackDeliveryError> {
    let Some(raw) = values.get(name).filter(|value| !value.trim().is_empty()) else {
        return Ok(default);
    };
    let value = raw
        .parse::<u32>()
        .map_err(|_| CallbackDeliveryError::Configuration(format!("{name} must be an integer")))?;
    if (minimum..=maximum).contains(&value) {
        Ok(value)
    } else {
        Err(CallbackDeliveryError::Configuration(format!(
            "{name} must be between {minimum} and {maximum}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Dedicated disposable database only. Exercise the exact native worker
    // and transaction helper without requiring other Marty services.
    #[tokio::test]
    async fn native_callback_fencing_retry_and_retention_when_configured() {
        use apalis_core::task::builder::TaskBuilder;
        use apalis_postgres::{DeliveryOptions, RunAtMillis};
        use sqlx::postgres::PgConnectOptions;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let Ok(url) = std::env::var("FLOW_CALLBACK_APALIS_TEST_URL") else {
            return;
        };
        let options: PgConnectOptions = url.parse().unwrap();
        assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
        assert_eq!(options.get_database(), Some("flow_callback_native_test"));
        let pool = sqlx::PgPool::connect_with(options).await.unwrap();
        PostgresStorage::<()>::setup(&pool).await.unwrap();
        // Minimal parent and exact historical callback record, then actual migration.
        sqlx::raw_sql("CREATE SCHEMA flow_service; CREATE TABLE flow_service.flow_instances(id varchar(36) PRIMARY KEY);")
            .execute(&pool).await.unwrap();
        let historical = include_str!("../migrations/0001_flow_schema.sql");
        let start = historical
            .find("CREATE TABLE IF NOT EXISTS flow_service.flow_callback_outbox")
            .unwrap();
        let end = historical
            .find("CREATE TABLE IF NOT EXISTS flow_service.flow_application_event_receipts")
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(&historical[start..end]))
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("SELECT set_config('marty.flow_callback_max_attempts','10',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0015_native_callback_queue.sql"))
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let repo = PostgresFlowRepository::new(pool.clone());

        async fn seed(pool: &sqlx::PgPool, destination: &str) -> (String, TaskId) {
            let event = uuid::Uuid::new_v4().to_string();
            let id = TaskId::from_ulid(uuid::Uuid::new_v4().as_u128().into());
            let mut tx = pool.begin().await.unwrap();
            let expiry = time::OffsetDateTime::now_utc() + time::Duration::minutes(5);
            let expiry_ms = u64::try_from(expiry.unix_timestamp_nanos() / 1_000_000).unwrap();
            queries::push_tasks(
                &mut *tx,
                CALLBACK_QUEUE,
                vec![TaskBuilder::new(b"null".to_vec())
                    .task_id(id.clone())
                    .data(RunAtMillis(0))
                    .data(DeliveryOptions {
                        expires_at_ms: Some(expiry_ms),
                        ..Default::default()
                    })
                    .max_attempts(3)
                    .build()],
            )
            .await
            .unwrap();
            sqlx::query("INSERT INTO flow_service.flow_instances VALUES ($1)")
                .bind(&event)
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("INSERT INTO flow_service.flow_callback_outbox
                (event_id,flow_instance_id,organization_id,destination_url,audience,event_type,payload,next_attempt_at,expires_at,native_job_id)
                VALUES ($1,$1,'org',$2,'marty-auth-service','flow.verification_completed','{}',now(),$3,$4)")
                .bind(&event).bind(destination).bind(expiry).bind(id.to_string()).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            (event, id)
        }
        let (event, _) = seed(&pool, "https://example.invalid/callback").await;
        let state = CallbackWorker {
            repository: repo.clone(),
            destinations: WebhookDestinationRegistry::default(),
            secret: "0123456789abcdef0123456789abcdef".into(),
            config: CallbackDeliveryConfig::default(),
            client: reqwest::Client::new(),
        };
        let cfg = Config::default()
            .queue(CALLBACK_QUEUE)
            .batch_size(1)
            .claim_timeout(StdDuration::from_secs(30));
        let worker = WorkerContext::new("flow-fence-qualification");
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO apalis.workers (id,worker_type,storage_name) VALUES ($1,$2,'postgres')",
        )
        .bind(worker.name())
        .bind(CALLBACK_QUEUE)
        .execute(&mut *tx)
        .await
        .unwrap();
        let native = queries::fetch_next(&mut *tx, &cfg, &worker)
            .await
            .unwrap()
            .remove(0);
        let first = ClaimedTask {
            task_id: native.task_id().unwrap().clone(),
            claim_token: native.ctx().data().get::<ClaimToken>().unwrap().clone(),
        };
        queries::reenqueue_abandoned(
            &mut *tx,
            CALLBACK_QUEUE,
            worker.name(),
            std::slice::from_ref(&first),
        )
        .await
        .unwrap();
        let native = queries::fetch_next(&mut *tx, &cfg, &worker)
            .await
            .unwrap()
            .remove(0);
        let second = ClaimedTask {
            task_id: native.task_id().unwrap().clone(),
            claim_token: native.ctx().data().get::<ClaimToken>().unwrap().clone(),
        };
        let second_attempt = native.attempt() + 1;
        tx.commit().await.unwrap();
        state
            .finish(worker.name(), first, 1, Status::Done, None, 0)
            .await
            .unwrap();
        let status: String = sqlx::query_scalar(
            "SELECT status FROM flow_service.flow_callback_outbox WHERE event_id=$1",
        )
        .bind(&event)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "pending");
        // A rejected domain update must roll the native acknowledgement back.
        sqlx::query("ALTER TABLE flow_service.flow_callback_outbox ADD CONSTRAINT reject_delivery CHECK(status<>'delivered')")
            .execute(&pool).await.unwrap();
        assert!(state
            .finish(
                worker.name(),
                second.clone(),
                second_attempt,
                Status::Done,
                None,
                0
            )
            .await
            .is_err());
        assert!(state.current(worker.name(), &second).await.unwrap());
        sqlx::query(
            "ALTER TABLE flow_service.flow_callback_outbox DROP CONSTRAINT reject_delivery",
        )
        .execute(&pool)
        .await
        .unwrap();
        state
            .finish(worker.name(), second, second_attempt, Status::Done, None, 0)
            .await
            .unwrap();
        let result:(String,String,Value,String)=sqlx::query_as("SELECT c.status,c.destination_url,c.payload,j.status FROM flow_service.flow_callback_outbox c JOIN apalis.jobs j ON j.id=c.native_job_id WHERE event_id=$1")
            .bind(event).fetch_one(&pool).await.unwrap();
        assert_eq!(
            result,
            (
                "delivered".into(),
                String::new(),
                serde_json::json!({}),
                "Done".into()
            )
        );

        // Real HTTP retry: same event identity, increasing attempts, no payload
        // in the queue, then transactional success scrub.
        let received = Arc::new(AtomicUsize::new(0));
        let count = received.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = format!("http://{}/cb", listener.local_addr().unwrap());
        let (event, id) = seed(&pool, &destination).await;
        let expected = event.clone();
        let server = tokio::spawn(async move {
            let handler = move |headers: axum::http::HeaderMap| {
                let count = count.clone();
                let expected = expected.clone();
                async move {
                    let attempt = count.fetch_add(1, Ordering::SeqCst) + 1;
                    assert_eq!(headers["x-mip-event-id"], expected);
                    assert_eq!(headers["x-mip-delivery-attempt"], attempt.to_string());
                    assert!(headers["x-mip-signature"]
                        .to_str()
                        .unwrap()
                        .starts_with("sha256="));
                    if attempt == 1 {
                        axum::http::StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        axum::http::StatusCode::OK
                    }
                }
            };
            axum::serve(
                listener,
                axum::Router::new().route("/cb", axum::routing::post(handler)),
            )
            .await
            .unwrap();
        });
        let registry = WebhookDestinationRegistry::parse(&format!("org|{destination}")).unwrap();
        let (stop, shutdown) = watch::channel(false);
        let dispatcher = tokio::spawn(run_callback_dispatcher(
            repo.clone(),
            registry,
            "0123456789abcdef0123456789abcdef".into(),
            CallbackDeliveryConfig {
                poll_milliseconds: 100,
                ..Default::default()
            },
            shutdown,
        ));
        tokio::time::timeout(StdDuration::from_secs(15), async {
            loop {
                let status: String = sqlx::query_scalar(
                    "SELECT status FROM flow_service.flow_callback_outbox WHERE event_id=$1",
                )
                .bind(&event)
                .fetch_one(&pool)
                .await
                .unwrap();
                if status == "delivered" {
                    break;
                }
                tokio::time::sleep(StdDuration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        stop.send(true).unwrap();
        tokio::time::timeout(StdDuration::from_secs(5), dispatcher)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        server.abort();
        assert_eq!(received.load(Ordering::SeqCst), 2);
        let final_state: (String, i32, Vec<u8>) =
            sqlx::query_as("SELECT status,attempts,job FROM apalis.jobs WHERE id=$1")
                .bind(id.to_string())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(final_state, ("Done".into(), 2, b"null".to_vec()));

        let (event, id) = seed(&pool, "https://example.invalid/expired").await;
        sqlx::query("UPDATE flow_service.flow_callback_outbox SET expires_at=now()-interval '1 second' WHERE event_id=$1").bind(&event).execute(&pool).await.unwrap();
        sqlx::query("UPDATE apalis.jobs SET expires_at=now()-interval '1 second' WHERE id=$1")
            .bind(id.to_string())
            .execute(&pool)
            .await
            .unwrap();
        sweep_callback_retention(&repo).await.unwrap();
        let expired:(String,String,Value,String)=sqlx::query_as("SELECT c.status,c.destination_url,c.payload,j.status FROM flow_service.flow_callback_outbox c JOIN apalis.jobs j ON j.id=c.native_job_id WHERE event_id=$1").bind(event).fetch_one(&pool).await.unwrap();
        assert_eq!(
            expired,
            (
                "expired".into(),
                String::new(),
                serde_json::json!({}),
                "Killed".into()
            )
        );
    }

    #[test]
    fn callback_worker_configuration_preserves_released_bounds() {
        assert_eq!(
            CallbackDeliveryConfig::from_values(Vec::<(String, String)>::new()).unwrap(),
            CallbackDeliveryConfig::default()
        );
        let configured = CallbackDeliveryConfig::from_values([
            ("FLOW_CALLBACK_MAX_ATTEMPTS".into(), "32".into()),
            ("FLOW_CALLBACK_LEASE_SECONDS".into(), "300".into()),
            ("FLOW_CALLBACK_POLL_MILLISECONDS".into(), "60000".into()),
            ("FLOW_CALLBACK_BATCH_SIZE".into(), "100".into()),
            (
                "FLOW_CALLBACK_OUTBOX_RETENTION_SECONDS".into(),
                "86400".into(),
            ),
            ("FLOW_CALLBACK_RETRY_BASE_SECONDS".into(), "60".into()),
            ("FLOW_CALLBACK_RETRY_CAP_SECONDS".into(), "900".into()),
        ])
        .unwrap();
        assert_eq!(configured.max_attempts, 32);
        assert_eq!(configured.lease_seconds, 300);
        assert_eq!(configured.poll_milliseconds, 60_000);
        assert_eq!(configured.batch_size, 100);
        assert_eq!(configured.retention_seconds, 86_400);
        assert_eq!(configured.retry_base_seconds, 60);
        assert_eq!(configured.retry_cap_seconds, 900);
        assert!(CallbackDeliveryConfig::from_values([(
            "FLOW_CALLBACK_CA_CERT_FILE".into(),
            "relative-ca.pem".into()
        )])
        .is_err());
        assert!(CallbackDeliveryConfig::from_values([(
            "FLOW_CALLBACK_LEASE_SECONDS".into(),
            "4".into()
        )])
        .is_err());
    }
}
