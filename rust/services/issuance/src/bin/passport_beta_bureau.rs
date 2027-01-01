//! Beta-only, non-physical personalization simulator. It never stores MRZ,
//! data groups, certificates, or SOD bytes and cannot start outside beta.

use std::{env, fs, net::SocketAddr, time::Duration};

use apalis_core::{
    backend::{
        ext::BackendExt,
        persistence::{ClaimToken, DeferredTask},
    },
    error::{BoxDynError, RetryAfterError},
    task::{attempt::Attempt, data::Data, metadata::Meta, status::Status, task_id::TaskId},
    worker::{builder::WorkerBuilder, context::WorkerContext},
};
use apalis_postgres::{
    complete_workflow_step,
    queries::{self, ClaimedResult, ClaimedTask, ResultPayload},
    PostgresStorage,
};
use apalis_workflow::sequential::WorkflowContext;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use marty_issuance_service::passport_beta_material::material_digests;
use marty_issuance_service::passport_callback_handoff::sign_and_deliver;
use reqwest::{redirect::Policy, Client, Url};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const BETA_PROVIDER_PROFILE_ID: &str = "passport-beta-bureau";
const SCHEMA: &str = include_str!("passport_beta_bureau_schema.sql");

#[derive(Clone)]
struct Config {
    listen: SocketAddr,
    database_url: String,
    service_token: String,
    signing_api_key: String,
    signing_url: Url,
    callback_url: Url,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        if !beta_gate(
            env::var("ENVIRONMENT").ok().as_deref(),
            env::var("PASSPORT_BETA_BUREAU_ENABLED").ok().as_deref(),
        ) {
            return Err(
                "passport bureau simulator is beta-only and must be explicitly enabled".into(),
            );
        }
        let service_token = required_secret("GRPC_SERVICE_TOKEN")?;
        if service_token.len() < 32 || service_token.starts_with("dev-") {
            return Err("a non-development internal service token is required".into());
        }
        let signing_api_key = required_secret("SIGNING_KEYS_INTERNAL_API_KEY")?;
        if signing_api_key.starts_with("dev-") {
            return Err("a non-development signing-keys internal credential is required".into());
        }
        let signing_base = required_url("SIGNING_KEYS_INTERNAL_URL")?;
        if !private_signing_gateway(&signing_base) {
            return Err(
                "SIGNING_KEYS_INTERNAL_URL must name the isolated beta callback signer".into(),
            );
        }
        let callback_url = required_url("PASSPORT_BUREAU_CALLBACK_URL")?;
        if !private_selected_callback(
            &callback_url,
            env::var("PASSPORT_BETA_BUREAU_GATEWAY_CALLBACK_ENABLED")
                .ok()
                .as_deref(),
        )? {
            return Err(
                "PASSPORT_BUREAU_CALLBACK_URL must name the selected private callback route".into(),
            );
        }
        let listen = env::var("PASSPORT_BETA_BUREAU_LISTEN")
            .unwrap_or_else(|_| "0.0.0.0:8020".into())
            .parse()
            .map_err(|_| "invalid PASSPORT_BETA_BUREAU_LISTEN")?;
        let database_url =
            required_secret("DATABASE_URL")?.replacen("postgresql+asyncpg://", "postgresql://", 1);
        if !private_beta_database(&database_url) {
            return Err("DATABASE_URL must name the private beta database".into());
        }
        Ok(Self {
            listen,
            database_url,
            service_token,
            signing_api_key,
            signing_url: signing_base,
            callback_url,
        })
    }
}

fn beta_gate(environment: Option<&str>, enabled: Option<&str>) -> bool {
    environment == Some("beta") && enabled == Some("true")
}

fn private_signing_gateway(url: &Url) -> bool {
    url.as_str().trim_end_matches('/') == "http://passport-callback-signer:8018/internal/documents"
}

fn private_native_callback(url: &Url) -> bool {
    url.as_str() == "http://issuance-native:8005/v1/passport/webhooks/personalization"
}

fn private_gateway_callback(url: &Url) -> bool {
    url.as_str() == "http://gateway:8000/v1/passport/webhooks/personalization"
}

fn private_selected_callback(url: &Url, gateway_enabled: Option<&str>) -> Result<bool, String> {
    match gateway_enabled {
        None | Some("false") => Ok(private_native_callback(url)),
        Some("true") => Ok(private_gateway_callback(url)),
        _ => Err("PASSPORT_BETA_BUREAU_GATEWAY_CALLBACK_ENABLED is invalid".into()),
    }
}

fn private_beta_database(value: &str) -> bool {
    Url::parse(value).ok().is_some_and(|url| {
        matches!(url.scheme(), "postgres" | "postgresql")
            && url.host_str() == Some("postgres")
            && url.port() == Some(5432)
            && url.path() == "/marty"
            && url.username() == "marty"
            && url.password().is_some_and(|password| !password.is_empty())
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn required(name: &str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("{name} is required"))
}

fn required_secret(name: &str) -> Result<String, String> {
    secret_value(
        name,
        env::var(name).ok(),
        env::var(format!("{name}_FILE")).ok(),
    )
}

fn secret_value(
    name: &str,
    direct: Option<String>,
    file: Option<String>,
) -> Result<String, String> {
    match (direct, file) {
        (Some(_), Some(_)) => Err(format!("{name} and {name}_FILE are mutually exclusive")),
        (Some(value), None) if !value.trim().is_empty() => Ok(value),
        (None, Some(path)) if !path.trim().is_empty() => {
            let value = fs::read_to_string(path)
                .map_err(|_| format!("{name}_FILE is not a readable UTF-8 file"))?;
            let value = value.trim_end_matches(['\r', '\n']);
            if value.trim().is_empty() {
                Err(format!("{name}_FILE is empty"))
            } else {
                Ok(value.to_owned())
            }
        }
        _ => Err(format!("{name} or {name}_FILE is required")),
    }
}

fn required_url(name: &str) -> Result<Url, String> {
    let value = required(name)?;
    let url = Url::parse(&value).map_err(|_| format!("{name} is invalid"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!("{name} must be a credential-free HTTP URL"));
    }
    Ok(url)
}

#[derive(Clone)]
struct AppState {
    config: Config,
    pool: PgPool,
    http: Client,
}

#[derive(Debug)]
enum ApiError {
    Unauthorized,
    Invalid,
    Conflict,
    Unavailable,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, detail) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "Unauthorized"),
            Self::Invalid => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Invalid personalization job",
            ),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "Job id already used with different content",
            ),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "Bureau unavailable"),
        };
        (status, Json(json!({"detail": detail}))).into_response()
    }
}

fn authorize(headers: &HeaderMap, expected: &str) -> Result<(), ApiError> {
    let supplied = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if supplied.len() == expected.len()
        && supplied.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() == 1
    {
        Ok(())
    } else {
        Err(ApiError::Unauthorized)
    }
}

struct JobInput<'a> {
    organization_id: &'a str,
    job_id: &'a str,
    content_digest: Vec<u8>,
    legacy_digest: Vec<u8>,
    sod_der_sha256: Option<Vec<u8>>,
    dsc_der_sha256: Option<Vec<u8>>,
    dsc_pem_wire_sha256: Vec<u8>,
    document_type: Option<&'a str>,
}

fn nonempty_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, ApiError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty() && text.len() <= 256)
        .ok_or(ApiError::Invalid)
}

fn nonempty_document_field(value: &Value, field: &str) -> Result<(), ApiError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(|_| ())
        .ok_or(ApiError::Invalid)
}

fn validate_job<'a>(
    value: &'a Value,
    inherited_organization_id: Option<&'a str>,
) -> Result<JobInput<'a>, ApiError> {
    let organization_id = inherited_organization_id
        .map(Ok)
        .unwrap_or_else(|| nonempty_field(value, "organization_id"))?;
    if let Some(explicit) = value.get("organization_id") {
        if explicit.as_str() != Some(organization_id) {
            return Err(ApiError::Invalid);
        }
    }
    let job_id = nonempty_field(value, "job_id")?;
    let _ = nonempty_field(value, "application_id")?;
    let country = nonempty_field(value, "country_code")?;
    if country.len() != 3 || !country.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(ApiError::Invalid);
    }
    // The frozen batch client omits document_type. Accept it there for wire
    // compatibility, while requiring the explicit type on single submissions.
    let document_type = value.get("document_type").and_then(Value::as_str);
    if !(matches!(document_type, Some("TD1" | "TD2" | "TD3"))
        || (inherited_organization_id.is_some() && document_type.is_none()))
    {
        return Err(ApiError::Invalid);
    }
    if !value.get("data_groups").is_some_and(Value::is_object)
        || nonempty_document_field(value, "sod_der_base64").is_err()
        || nonempty_document_field(value, "dsc_cert_pem").is_err()
        || value.get("mrz").is_none_or(|mrz| {
            nonempty_field(mrz, "line_1").is_err() || nonempty_field(mrz, "line_2").is_err()
        })
    {
        return Err(ApiError::Invalid);
    }
    // SOD signatures and the accompanying public DSC may change when an
    // accepted request is retried after its response is lost. The document
    // content and tenant-bound source job must remain identical.
    let digests = material_digests(value, organization_id, job_id, country, document_type)
        .map_err(|_| ApiError::Invalid)?;
    Ok(JobInput {
        organization_id,
        job_id,
        content_digest: digests.content_sha256,
        legacy_digest: digests.legacy_request_sha256,
        sod_der_sha256: digests.sod_der_sha256,
        dsc_der_sha256: digests.dsc_der_sha256,
        dsc_pem_wire_sha256: digests.dsc_pem_wire_sha256,
        document_type,
    })
}

async fn upsert_job(pool: &PgPool, job: &JobInput<'_>) -> Result<Uuid, ApiError> {
    let proposed = Uuid::new_v4();
    let task = scheduled_step(WorkflowContext::default()).map_err(|_| ApiError::Unavailable)?;
    let mut tx = pool.begin().await.map_err(|_| ApiError::Unavailable)?;
    let row = sqlx::query(
        "INSERT INTO issuance_service.passport_beta_bureau_jobs
         (bureau_job_id, organization_id, source_job_id, request_sha256,
          content_sha256, sod_der_sha256, dsc_der_sha256, dsc_pem_wire_sha256,
          document_type, status, workflow_job_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'QUEUED', $10)
         ON CONFLICT (organization_id, source_job_id) DO UPDATE
         SET document_type = COALESCE(
             issuance_service.passport_beta_bureau_jobs.document_type,
             EXCLUDED.document_type)
         WHERE issuance_service.passport_beta_bureau_jobs.content_sha256 = EXCLUDED.content_sha256
           AND (issuance_service.passport_beta_bureau_jobs.document_type IS NULL
             OR EXCLUDED.document_type IS NULL
             OR issuance_service.passport_beta_bureau_jobs.document_type = EXCLUDED.document_type)
         RETURNING bureau_job_id",
    )
    .bind(proposed)
    .bind(job.organization_id)
    .bind(job.job_id)
    .bind(&job.legacy_digest)
    .bind(&job.content_digest)
    .bind(&job.sod_der_sha256)
    .bind(&job.dsc_der_sha256)
    .bind(&job.dsc_pem_wire_sha256)
    .bind(job.document_type)
    .bind(task.task_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Unavailable)?;
    let id: Uuid = row
        .ok_or(ApiError::Conflict)?
        .try_get("bureau_job_id")
        .map_err(|_| ApiError::Unavailable)?;
    if proposed == id {
        queries::push_tasks(&mut *tx, QUEUE, vec![task.into_task()])
            .await
            .map_err(|_| ApiError::Unavailable)?;
    }
    tx.commit().await.map_err(|_| ApiError::Unavailable)?;
    Ok(id)
}

async fn submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    authorize(&headers, &state.config.service_token)?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| ApiError::Invalid)?;
    let job = validate_job(&value, None)?;
    let bureau_job_id = upsert_job(&state.pool, &job).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "bureau_job_id": bureau_job_id,
            "status": "QUEUED"
        })),
    ))
}

async fn submit_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    authorize(&headers, &state.config.service_token)?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| ApiError::Invalid)?;
    let organization_id = nonempty_field(&value, "organization_id")?;
    let _ = nonempty_field(&value, "batch_id")?;
    let jobs = value
        .get("jobs")
        .and_then(Value::as_array)
        .filter(|jobs| !jobs.is_empty() && jobs.len() <= 100)
        .ok_or(ApiError::Invalid)?;
    let validated = jobs
        .iter()
        .map(|job| validate_job(job, Some(organization_id)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut outcomes = Vec::with_capacity(validated.len());
    for job in &validated {
        let bureau_job_id = upsert_job(&state.pool, job).await?;
        outcomes.push(
            json!({"job_id": job.job_id, "bureau_job_id": bureau_job_id, "status": "QUEUED"}),
        );
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"status": "QUEUED", "jobs": outcomes})),
    ))
}

async fn poll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(bureau_job_id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    authorize(&headers, &state.config.service_token)?;
    let row = sqlx::query(
        "SELECT status, callback_receipt_sha256 FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id = $1",
    )
    .bind(bureau_job_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| ApiError::Unavailable)?
    .ok_or(ApiError::Invalid)?;
    let status: String = row.try_get("status").map_err(|_| ApiError::Unavailable)?;
    let tracking = (status == "SHIPPED").then(|| format!("BETA-SIM-{}", bureau_job_id.simple()));
    let stored_receipt: Option<Vec<u8>> = row
        .try_get("callback_receipt_sha256")
        .map_err(|_| ApiError::Unavailable)?;
    let receipt = match stored_receipt {
        Some(digest) if digest.len() == 32 => Some(hex::encode(digest)),
        Some(_) => return Err(ApiError::Unavailable),
        None => None, // Existing simulator jobs predate signed receipt recording.
    };
    Ok(Json(json!({"status": status, "tracking_number": tracking,
        "callback_receipt_sha256": receipt})))
}

const QUEUE: &str = "passport.beta.callbacks";
const STAGES: [&str; 5] = ["QUEUED", "PRINTING", "ENCODING", "QUALITY_CHECK", "SHIPPED"];

async fn migrate_bureau(pool: &PgPool, confirmed: bool) -> Result<(), BoxDynError> {
    PostgresStorage::<()>::setup(pool).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(718431208)")
        .execute(&mut *tx)
        .await?;
    if !confirmed && sqlx::query_scalar::<_,bool>("SELECT EXISTS (SELECT FROM information_schema.columns WHERE table_schema='issuance_service' AND table_name='passport_beta_bureau_jobs' AND column_name='callback_lease_token')").fetch_one(&mut *tx).await? {
        return Err("stop legacy bureau workers and reconcile in-flight receipts before confirming cutover".into());
    }
    sqlx::raw_sql(SCHEMA).execute(&mut *tx).await?;
    sqlx::raw_sql(include_str!("passport_beta_bureau_workflow.sql"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

fn scheduled_step(context: WorkflowContext) -> Result<DeferredTask, BoxDynError> {
    let id = TaskId::from_ulid(Uuid::new_v4().as_u128().into());
    let mut task = context.deferred_task(id, b"null".to_vec())?;
    // Match the simulator's indefinite retry policy. Round up so delivery
    // never precedes the existing five-second delay.
    task.max_attempts = Some(i32::MAX as usize);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    task.run_at = Some(now.as_secs() + 5 + u64::from(now.subsec_nanos() != 0));
    Ok(task)
}

async fn advance(
    state: &AppState,
    worker: &str,
    claim: ClaimedTask,
    attempt: usize,
    context: WorkflowContext,
) -> Result<(), BoxDynError> {
    let (&from, &next, successor) = context.linear_transition(&STAGES)?;
    let row = sqlx::query("SELECT bureau_job_id,organization_id FROM issuance_service.passport_beta_bureau_jobs WHERE workflow_job_id=$1 AND status=$2")
        .bind(claim.task_id.to_string()).bind(from).fetch_optional(&state.pool).await?;
    let Some(row) = row else {
        return Err("workflow step does not match bureau state".into());
    };
    let bureau_job_id: Uuid = row.try_get("bureau_job_id")?;
    let organization_id: String = row.try_get("organization_id")?;
    if !queries::claim_is_current(&state.pool, QUEUE, worker, &claim).await? {
        return Ok(());
    }
    let mut callback = json!({
        "organization_id": organization_id,
        "provider_profile_id": BETA_PROVIDER_PROFILE_ID,
        "bureau_job_id": bureau_job_id,
        "status": next
    });
    if next == "SHIPPED" {
        callback["tracking_number"] = json!(format!("BETA-SIM-{}", bureau_job_id.simple()));
    }
    let body = serde_json::to_vec(&callback)?;
    let receipt = match sign_and_deliver(
        &state.http,
        &state.config.signing_url,
        &state.config.signing_api_key,
        &state.config.callback_url,
        &organization_id,
        &body,
    )
    .await
    {
        Ok(receipt) => receipt,
        Err(_) => {
            queries::handle_results(
                &mut *state.pool.acquire().await?,
                &[ClaimedResult {
                    claim_token: claim.claim_token,
                    result: ResultPayload {
                        task_id: claim.task_id,
                        attempt,
                        status: Status::Failed,
                        result: Err(RetryAfterError::new(
                            "callback failed".to_owned(),
                            Duration::from_secs(30),
                        )
                        .to_string()),
                    },
                }],
                worker,
            )
            .await?;
            return Ok(());
        }
    };
    let child = successor.map(scheduled_step).transpose()?;
    let child_id = child.as_ref().map(|t| t.task_id.to_string());
    let parent_id = claim.task_id.to_string();
    let ack = ClaimedResult {
        claim_token: claim.claim_token,
        result: ResultPayload {
            task_id: claim.task_id,
            attempt,
            status: Status::Done,
            result: Ok(Value::Null),
        },
    };
    let mut tx = state.pool.begin().await?;
    if !complete_workflow_step(&mut tx, QUEUE, worker, ack, child.into_iter().collect()).await? {
        return Ok(());
    }
    let updated=sqlx::query("UPDATE issuance_service.passport_beta_bureau_jobs SET status=$1, workflow_job_id=$2,
        callback_receipt_sha256=$3, updated_at=NOW() WHERE bureau_job_id=$4 AND organization_id=$5 AND status=$6 AND workflow_job_id=$7")
        .bind(next).bind(child_id).bind(receipt.sha256.as_slice()).bind(bureau_job_id).bind(&organization_id).bind(from).bind(parent_id)
        .execute(&mut *tx).await?;
    if updated.rows_affected() != 1 {
        return Err("bureau projection changed during delivery".into());
    }
    tx.commit().await?;
    if next == "SHIPPED" {
        let cutoff =
            (time::OffsetDateTime::now_utc() - time::Duration::days(7)).unix_timestamp() * 1000;
        if queries::cleanup_terminal(&state.pool, QUEUE, cutoff)
            .await
            .is_err()
        {
            tracing::warn!("bureau terminal job cleanup failed");
        }
    }
    info!(%bureau_job_id,status=next,"beta passport simulation advanced");
    Ok(())
}

async fn callback_step(
    _: (),
    state: Data<AppState>,
    worker: WorkerContext,
    id: TaskId,
    token: Data<ClaimToken>,
    attempt: Attempt,
    context: Meta<WorkflowContext>,
) -> Result<(), BoxDynError> {
    advance(
        &state,
        worker.name(),
        ClaimedTask {
            task_id: id,
            claim_token: token.0,
        },
        attempt.current(),
        context.0,
    )
    .await
}

fn queue_config() -> apalis_postgres::Config {
    apalis_postgres::Config::default()
        .queue(QUEUE)
        .batch_size(1)
        .claim_timeout(Duration::from_secs(30))
        .persist_results(false)
}

async fn run_callbacks(state: AppState) -> Result<(), BoxDynError> {
    let backend = PostgresStorage::<()>::new(&state.pool)
        .with_config(queue_config())
        .poll_with_interval(Duration::from_secs(2));
    WorkerBuilder::new(format!("passport-beta-{}", Uuid::new_v4()))
        .backend(backend)
        .data(state)
        .build(callback_step)
        .run()
        .await?;
    Ok(())
}

async fn health() -> &'static str {
    "ok"
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/personalization/jobs", post(submit))
        .route("/v1/personalization/batches", post(submit_batch))
        .route("/v1/personalization/jobs/{bureau_job_id}", get(poll))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    marty_service_runtime::install_tls_crypto_provider();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let config = Config::from_env().map_err(|reason| {
        error!(reason, "invalid beta passport bureau configuration");
        reason
    })?;
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&config.database_url)
        .await?;
    migrate_bureau(
        &pool,
        env::var("PASSPORT_BUREAU_APALIS_CUTOVER_CONFIRMED").as_deref() == Ok("true"),
    )
    .await
    .map_err(|e| e.to_string())?;
    let http = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let listen = config.listen;
    let state = AppState { config, pool, http };
    let app = router(state.clone());
    let listener = TcpListener::bind(listen).await?;
    info!(%listen, "starting beta-only non-physical passport bureau simulator");
    tokio::select! {
        result = run_callbacks(state) => {
            result.map_err(|e|e.to_string())?;
            return Err("passport callback worker stopped".into());
        }
        result = axum::serve(listener, app).with_graceful_shutdown(marty_service_runtime::shutdown_signal_best_effort()) => result?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use marty_crypto::certificate::load_certificate_pem;
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    #[test]
    fn disposable_secret_files_preserve_beta_environment_compatibility() {
        let path = env::temp_dir().join(format!("passport-bureau-secret-{}", Uuid::new_v4()));
        fs::write(&path, "synthetic-file-secret\n").unwrap();
        let mounted = path.to_str().unwrap().to_owned();
        assert_eq!(
            secret_value("GRPC_SERVICE_TOKEN", None, Some(mounted.clone())).unwrap(),
            "synthetic-file-secret"
        );
        assert_eq!(
            secret_value(
                "GRPC_SERVICE_TOKEN",
                Some("synthetic-env-secret".into()),
                None
            )
            .unwrap(),
            "synthetic-env-secret"
        );
        assert!(secret_value(
            "GRPC_SERVICE_TOKEN",
            Some("synthetic-env-secret".into()),
            Some(mounted)
        )
        .is_err());
        fs::remove_file(path).unwrap();
    }

    async fn ensure_test_schema(pool: &PgPool) {
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(0x6d617274795f7062_i64)
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query("CREATE SCHEMA IF NOT EXISTS issuance_service")
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
    }

    fn disposable_database_url(value: &str) -> bool {
        Url::parse(value).ok().is_some_and(|url| {
            matches!(url.scheme(), "postgres" | "postgresql")
                && url.host_str() == Some("127.0.0.1")
                && url.path() == "/marty_passport_bureau_test"
        })
    }

    #[test]
    fn bureau_database_contract_refuses_nonlocal_or_wrong_database() {
        assert!(disposable_database_url(
            "postgresql://postgres@127.0.0.1:5432/marty_passport_bureau_test"
        ));
        for value in [
            "postgresql://postgres@127.0.0.1:5432/marty",
            "postgresql://postgres@test.example:5432/marty_passport_bureau_test",
            "postgresql://postgres@localhost:5432/marty_passport_bureau_test",
            "postgresql://postgres@127.0.0.1:5432/marty_passport_bureau_test_extra",
            "https://127.0.0.1/marty_passport_bureau_test",
        ] {
            assert!(
                !disposable_database_url(value),
                "unexpected database URL accepted"
            );
        }
    }

    #[test]
    fn startup_database_must_match_the_private_beta_compose_target() {
        assert!(private_beta_database(
            "postgresql://marty:synthetic@postgres:5432/marty"
        ));
        for value in [
            "postgresql://marty:synthetic@production.example:5432/marty",
            "postgresql://marty:synthetic@postgres:5432/production",
            "postgresql://admin:synthetic@postgres:5432/marty",
            "postgresql://marty@postgres:5432/marty",
            "postgresql://marty:synthetic@postgres:5432/marty?sslmode=disable",
            "postgresql://marty:synthetic@postgres:5432/marty#other",
            "postgresql://marty:synthetic@postgres/marty",
        ] {
            assert!(
                !private_beta_database(value),
                "unexpected database URL accepted"
            );
        }
    }

    async fn synthetic_sign(
        Path(organization_id): Path<String>,
        headers: HeaderMap,
        Json(request): Json<Value>,
    ) -> Json<Value> {
        assert_eq!(headers.get("x-api-key").unwrap(), "synthetic-signing-auth");
        assert_eq!(organization_id, "test-org-a");
        let body = STANDARD
            .decode(request["body_b64"].as_str().unwrap())
            .unwrap();
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["organization_id"], "test-org-a");
        assert_eq!(event["provider_profile_id"], BETA_PROVIDER_PROFILE_ID);
        assert!(STAGES[1..].contains(&event["status"].as_str().unwrap()));
        Json(json!({"signature": format!("vault:v1:{}", STANDARD.encode([7u8; 32]))}))
    }

    async fn synthetic_callback(headers: HeaderMap, body: Bytes) -> StatusCode {
        assert!(headers
            .get("x-personalization-signature")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("vault:v1:"));
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["organization_id"], "test-org-a");
        assert_eq!(event["provider_profile_id"], BETA_PROVIDER_PROFILE_ID);
        assert!(STAGES[1..].contains(&event["status"].as_str().unwrap()));
        StatusCode::NO_CONTENT
    }

    #[test]
    fn rejects_missing_credentials_and_beta_gate() {
        let mut headers = HeaderMap::new();
        assert!(matches!(
            authorize(&headers, "synthetic-token"),
            Err(ApiError::Unauthorized)
        ));
        headers.insert("authorization", "Bearer synthetic-token".parse().unwrap());
        assert!(authorize(&headers, "synthetic-token").is_ok());
        assert!(matches!(
            authorize(&headers, "synthetic-other"),
            Err(ApiError::Unauthorized)
        ));
        assert!(beta_gate(Some("beta"), Some("true")));
        assert!(!beta_gate(Some("production"), Some("true")));
        assert!(!beta_gate(Some("beta"), None));
        assert!(private_signing_gateway(
            &Url::parse("http://passport-callback-signer:8018/internal/documents").unwrap()
        ));
        assert!(!private_signing_gateway(
            &Url::parse("http://gateway:8000/internal/signing-keys").unwrap()
        ));
        assert!(private_native_callback(
            &Url::parse("http://issuance-native:8005/v1/passport/webhooks/personalization")
                .unwrap()
        ));
        assert!(!private_native_callback(
            &Url::parse("http://external.example/v1/passport/webhooks/personalization").unwrap()
        ));
        let contract: Value = serde_json::from_str(include_str!(
            "../../../../../contracts/passport-beta-bureau-behavior.json"
        ))
        .unwrap();
        let disposable = &contract["callback"]["disposable_gateway_transport"];
        assert_eq!(
            disposable["enabled_by"],
            "PASSPORT_BETA_BUREAU_GATEWAY_CALLBACK_ENABLED=true"
        );
        assert_eq!(
            disposable["exact_url"],
            "http://gateway:8000/v1/passport/webhooks/personalization"
        );
        assert!(private_gateway_callback(
            &Url::parse(disposable["exact_url"].as_str().unwrap()).unwrap()
        ));
        assert!(!private_gateway_callback(
            &Url::parse("http://external.example/v1/passport/webhooks/personalization").unwrap()
        ));
        let gateway = Url::parse(disposable["exact_url"].as_str().unwrap()).unwrap();
        let native =
            Url::parse("http://issuance-native:8005/v1/passport/webhooks/personalization").unwrap();
        assert_eq!(private_selected_callback(&gateway, Some("true")), Ok(true));
        assert_eq!(private_selected_callback(&native, Some("true")), Ok(false));
        assert_eq!(private_selected_callback(&native, None), Ok(true));
        assert_eq!(private_selected_callback(&gateway, None), Ok(false));
        assert!(private_selected_callback(&gateway, Some("TRUE")).is_err());
    }

    #[test]
    fn validates_tenant_and_sensitive_payload_without_retaining_it() {
        let value = json!({
            "job_id": "job-1", "application_id": "app-1", "organization_id": "org-1",
            "country_code": "USA", "document_type": "TD3", "data_groups": {"DG1": "sensitive"},
            "sod_der_base64": "c29k", "dsc_cert_pem": "public-cert",
            "mrz": {"line_1": "private-1", "line_2": "private-2"}
        });
        let job = validate_job(&value, None).unwrap();
        assert_eq!(job.organization_id, "org-1");
        assert_eq!(job.content_digest.len(), 32);
        assert_eq!(job.legacy_digest.len(), 32);
        assert_eq!(job.sod_der_sha256, Some(Sha256::digest(b"sod").to_vec()));
        assert_eq!(job.dsc_der_sha256, None);
        assert_eq!(
            job.dsc_pem_wire_sha256,
            Sha256::digest(b"public-cert").to_vec()
        );
        assert!(!job.content_digest.windows(7).any(|part| part == b"private"));
        let mut resigned = value.clone();
        resigned["sod_der_base64"] = json!("other-signature");
        resigned["dsc_cert_pem"] = json!("renewed-public-cert");
        assert_eq!(
            validate_job(&resigned, None).unwrap().content_digest,
            job.content_digest
        );
        resigned["mrz"]["line_2"] = json!("changed-document");
        assert_ne!(
            validate_job(&resigned, None).unwrap().content_digest,
            job.content_digest
        );
        let mut batch_wire = value.clone();
        batch_wire.as_object_mut().unwrap().remove("document_type");
        let batch = validate_job(&batch_wire, Some("org-1")).unwrap();
        assert_eq!(batch.content_digest, job.content_digest);
        assert_ne!(batch.legacy_digest, job.legacy_digest);
        assert_eq!(batch.document_type, None);
        assert!(validate_job(&value, Some("foreign-org")).is_err());
        let mut wrong = value;
        wrong["document_type"] = json!("VISA");
        assert!(validate_job(&wrong, None).is_err());
    }

    #[test]
    fn canonical_material_receipt_hashes_the_received_sod_and_dsc() {
        let certificate = rcgen::generate_simple_self_signed(vec!["passport.test".into()])
            .unwrap()
            .cert;
        let encoded = STANDARD.encode(certificate.der().as_ref());
        let lines = encoded
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let dsc = format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n");
        let value = json!({
            "job_id": "job-1", "application_id": "app-1", "organization_id": "org-1",
            "country_code": "USA", "document_type": "TD3", "data_groups": {"DG1": "sensitive"},
            "sod_der_base64": STANDARD.encode(b"signed-sod"), "dsc_cert_pem": dsc,
            "mrz": {"line_1": "private-1", "line_2": "private-2"}
        });
        let job = validate_job(&value, None).unwrap();
        assert_eq!(
            job.sod_der_sha256,
            Some(Sha256::digest(b"signed-sod").to_vec())
        );
        let expected_dsc_der = load_certificate_pem(&dsc).unwrap();
        assert_eq!(
            job.dsc_der_sha256,
            Some(Sha256::digest(expected_dsc_der).to_vec())
        );
        assert_eq!(
            job.dsc_pem_wire_sha256,
            Sha256::digest(dsc.as_bytes()).to_vec()
        );
    }

    #[test]
    fn simulation_has_closed_nonphysical_status_sequence() {
        let contract: Value = serde_json::from_str(include_str!(
            "../../../../../contracts/passport-beta-bureau-behavior.json"
        ))
        .unwrap();
        assert_eq!(contract["startup_gate"]["ENVIRONMENT"], "beta");
        assert_eq!(
            contract["callback"]["provider_profile_id"],
            BETA_PROVIDER_PROFILE_ID
        );
        assert_eq!(
            contract["security"]["maximum_request_bytes"],
            MAX_REQUEST_BYTES
        );
        let frozen = contract["status_sequence"].as_array().unwrap();
        let actual = STAGES;
        assert_eq!(frozen, &actual.map(|status| json!(status)));
        assert_eq!(
            contract["callback"]["signed_receipt_digest"]["algorithm"],
            "SHA-256"
        );
        assert!(contract["persisted_fields"]
            .as_array()
            .unwrap()
            .contains(&json!("callback_receipt_sha256")));
        assert!(WorkflowContext { step_index: 4 }
            .linear_transition(&STAGES)
            .is_err());
    }

    #[tokio::test]
    async fn prior_beta_table_gains_receipt_constraint_when_configured() {
        let Ok(database_url) = env::var("PASSPORT_BUREAU_TEST_DATABASE_URL") else {
            return;
        };
        assert!(disposable_database_url(&database_url));
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .unwrap();
        let nonce = Uuid::new_v4().simple().to_string();
        let table = format!("passport_bureau_mig_{}", &nonce[..12]);
        let index = format!("ix_passport_bureau_mig_{}", &nonce[..12]);
        ensure_test_schema(&pool).await;
        PostgresStorage::<()>::setup(&pool).await.unwrap();
        let mut transaction = pool.begin().await.unwrap();
        let old_table = format!(
            "CREATE TABLE issuance_service.{table} (
                bureau_job_id uuid PRIMARY KEY,
                organization_id varchar(256) NOT NULL,
                source_job_id varchar(256) NOT NULL,
                request_sha256 bytea NOT NULL,
                status varchar(32) NOT NULL,
                next_transition_at timestamptz,
                callback_lease_token uuid,
                callback_lease_until timestamptz,
                created_at timestamptz NOT NULL DEFAULT NOW(),
                updated_at timestamptz NOT NULL DEFAULT NOW(),
                UNIQUE (organization_id, source_job_id)
            )"
        );
        // Identifiers below are derived only from a freshly generated UUID;
        // SQL data values remain bound parameters.
        sqlx::query(sqlx::AssertSqlSafe(old_table))
            .execute(&mut *transaction)
            .await
            .unwrap();
        let migrated_schema = SCHEMA.replace("passport_beta_bureau_jobs", &table);
        sqlx::raw_sql(sqlx::AssertSqlSafe(migrated_schema.as_str()))
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(migrated_schema.as_str()))
            .execute(&mut *transaction)
            .await
            .unwrap();
        let historical = format!("INSERT INTO issuance_service.{table}
            (bureau_job_id,organization_id,source_job_id,request_sha256,status,next_transition_at,callback_lease_until)
            VALUES ($1,'migration','one',$2,'ENCODING',now(),now()+interval '30 seconds'),
                   ($3,'migration','two',$2,'SHIPPED',NULL,NULL)");
        sqlx::query(sqlx::AssertSqlSafe(historical.as_str()))
            .bind(Uuid::new_v4())
            .bind(vec![7u8; 32])
            .bind(Uuid::new_v4())
            .execute(&mut *transaction)
            .await
            .unwrap();
        let cutover = include_str!("passport_beta_bureau_workflow.sql")
            .replace("passport_beta_bureau_jobs", &table)
            .replace("ix_passport_beta_workflow", &index);
        for _ in 0..2 {
            sqlx::raw_sql(sqlx::AssertSqlSafe(cutover.as_str()))
                .execute(&mut *transaction)
                .await
                .unwrap();
        }
        let check=format!("SELECT j.metadata->>'apalis_workflow.context.step_index',j.run_at>=now()+interval '30 seconds', j.job FROM issuance_service.{table} b JOIN apalis.jobs j ON b.workflow_job_id=j.id");
        let resumed: Vec<(String, bool, Vec<u8>)> =
            sqlx::query_as(sqlx::AssertSqlSafe(check.as_str()))
                .fetch_all(&mut *transaction)
                .await
                .unwrap();
        assert_eq!(resumed, vec![("2".to_owned(), true, b"null".to_vec())]);
        let relation = format!("issuance_service.{table}");
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_constraint
             WHERE conrelid = $1::regclass
               AND conname = 'ck_passport_beta_bureau_callback_receipt_sha256'",
        )
        .bind(&relation)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        assert_eq!(count, 1);
        let invalid_insert = format!(
            "INSERT INTO issuance_service.{table}
             (bureau_job_id, organization_id, source_job_id, request_sha256, status, callback_receipt_sha256)
             VALUES ($1, 'test-org', 'test-job', $2, 'QUEUED', $3)"
        );
        assert!(sqlx::query(sqlx::AssertSqlSafe(invalid_insert))
            .bind(Uuid::new_v4())
            .bind(vec![7_u8; 32])
            .bind(vec![9_u8; 1])
            .execute(&mut *transaction)
            .await
            .is_err());
        transaction.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn postgres_bureau_jobs_are_durable_idempotent_and_tenant_bound_when_configured() {
        let Ok(database_url) = env::var("PASSPORT_BUREAU_TEST_DATABASE_URL") else {
            return;
        };
        assert!(
            disposable_database_url(&database_url),
            "refuse a nonlocal or non-disposable database"
        );
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        ensure_test_schema(&pool).await;
        migrate_bureau(&pool, true).await.unwrap();
        migrate_bureau(&pool, false).await.unwrap();
        let source = format!("test-{}", Uuid::new_v4());
        let first = JobInput {
            organization_id: "test-org-a",
            job_id: &source,
            content_digest: vec![7; 32],
            legacy_digest: vec![7; 32],
            sod_der_sha256: Some(vec![1; 32]),
            dsc_der_sha256: Some(vec![2; 32]),
            dsc_pem_wire_sha256: vec![3; 32],
            document_type: Some("TD3"),
        };
        let other = JobInput {
            organization_id: "test-org-b",
            job_id: &source,
            content_digest: vec![8; 32],
            legacy_digest: vec![8; 32],
            sod_der_sha256: Some(vec![4; 32]),
            dsc_der_sha256: Some(vec![5; 32]),
            dsc_pem_wire_sha256: vec![6; 32],
            document_type: Some("TD3"),
        };
        let first_id = upsert_job(&pool, &first).await.unwrap();
        assert_eq!(upsert_job(&pool, &first).await.unwrap(), first_id);
        let second_id = upsert_job(&pool, &other).await.unwrap();
        assert_ne!(first_id, second_id);
        let race_source = format!("{source}-receipt-race");
        let race_a = JobInput {
            organization_id: "test-org-a",
            job_id: &race_source,
            content_digest: vec![21; 32],
            legacy_digest: vec![21; 32],
            sod_der_sha256: Some(vec![22; 32]),
            dsc_der_sha256: Some(vec![23; 32]),
            dsc_pem_wire_sha256: vec![24; 32],
            document_type: Some("TD3"),
        };
        let race_b = JobInput {
            organization_id: "test-org-a",
            job_id: &race_source,
            content_digest: vec![21; 32],
            legacy_digest: vec![21; 32],
            sod_der_sha256: Some(vec![32; 32]),
            dsc_der_sha256: Some(vec![33; 32]),
            dsc_pem_wire_sha256: vec![34; 32],
            document_type: Some("TD3"),
        };
        let (race_a_result, race_b_result) =
            tokio::join!(upsert_job(&pool, &race_a), upsert_job(&pool, &race_b));
        assert_eq!(race_a_result.unwrap(), race_b_result.unwrap());
        let race_receipt = sqlx::query("SELECT sod_der_sha256, dsc_der_sha256, dsc_pem_wire_sha256 FROM issuance_service.passport_beta_bureau_jobs WHERE organization_id = 'test-org-a' AND source_job_id = $1")
            .bind(&race_source).fetch_one(&pool).await.unwrap();
        let observed = (
            race_receipt.get::<Vec<u8>, _>("sod_der_sha256"),
            race_receipt.get::<Vec<u8>, _>("dsc_der_sha256"),
            race_receipt.get::<Vec<u8>, _>("dsc_pem_wire_sha256"),
        );
        assert!(
            observed == (vec![22; 32], vec![23; 32], vec![24; 32])
                || observed == (vec![32; 32], vec![33; 32], vec![34; 32])
        );
        let conflicting = JobInput {
            organization_id: "test-org-a",
            job_id: &source,
            content_digest: vec![9; 32],
            legacy_digest: vec![9; 32],
            sod_der_sha256: Some(vec![9; 32]),
            dsc_der_sha256: Some(vec![9; 32]),
            dsc_pem_wire_sha256: vec![9; 32],
            document_type: Some("TD3"),
        };
        assert!(matches!(
            upsert_job(&pool, &conflicting).await,
            Err(ApiError::Conflict)
        ));
        let missing_type = JobInput {
            organization_id: first.organization_id,
            job_id: first.job_id,
            content_digest: first.content_digest.clone(),
            legacy_digest: vec![10; 32],
            sod_der_sha256: Some(vec![10; 32]),
            dsc_der_sha256: Some(vec![10; 32]),
            dsc_pem_wire_sha256: vec![10; 32],
            document_type: None,
        };
        assert_eq!(upsert_job(&pool, &missing_type).await.unwrap(), first_id);
        let wrong_type = JobInput {
            organization_id: first.organization_id,
            job_id: first.job_id,
            content_digest: first.content_digest.clone(),
            legacy_digest: first.legacy_digest.clone(),
            sod_der_sha256: first.sod_der_sha256.clone(),
            dsc_der_sha256: first.dsc_der_sha256.clone(),
            dsc_pem_wire_sha256: first.dsc_pem_wire_sha256.clone(),
            document_type: Some("TD1"),
        };
        assert!(matches!(
            upsert_job(&pool, &wrong_type).await,
            Err(ApiError::Conflict)
        ));
        let batch_first_source = format!("{source}-batch-first");
        let batch_first = JobInput {
            organization_id: "test-org-a",
            job_id: &batch_first_source,
            content_digest: vec![11; 32],
            legacy_digest: vec![12; 32],
            sod_der_sha256: Some(vec![11; 32]),
            dsc_der_sha256: Some(vec![12; 32]),
            dsc_pem_wire_sha256: vec![13; 32],
            document_type: None,
        };
        let batch_first_id = upsert_job(&pool, &batch_first).await.unwrap();
        let single_after_batch = JobInput {
            document_type: Some("TD2"),
            sod_der_sha256: Some(vec![14; 32]),
            dsc_der_sha256: Some(vec![15; 32]),
            dsc_pem_wire_sha256: vec![16; 32],
            ..batch_first
        };
        assert_eq!(
            upsert_job(&pool, &single_after_batch).await.unwrap(),
            batch_first_id
        );
        assert!(matches!(
            upsert_job(
                &pool,
                &JobInput {
                    document_type: Some("TD3"),
                    ..single_after_batch
                }
            )
            .await,
            Err(ApiError::Conflict)
        ));
        let legacy_source = format!("{source}-legacy");
        sqlx::query(
            "INSERT INTO issuance_service.passport_beta_bureau_jobs
            (bureau_job_id, organization_id, source_job_id, request_sha256, status)
            VALUES ($1, 'test-org-a', $2, $3, 'QUEUED')",
        )
        .bind(Uuid::new_v4())
        .bind(&legacy_source)
        .bind(vec![13u8; 32])
        .execute(&pool)
        .await
        .unwrap();
        let legacy_replay = JobInput {
            organization_id: "test-org-a",
            job_id: &legacy_source,
            content_digest: vec![13; 32],
            legacy_digest: vec![13; 32],
            sod_der_sha256: Some(vec![13; 32]),
            dsc_der_sha256: Some(vec![13; 32]),
            dsc_pem_wire_sha256: vec![13; 32],
            document_type: Some("TD3"),
        };
        assert!(matches!(
            upsert_job(&pool, &legacy_replay).await,
            Err(ApiError::Conflict)
        ));
        let rows = sqlx::query("SELECT organization_id, source_job_id, request_sha256, content_sha256, sod_der_sha256, dsc_der_sha256, dsc_pem_wire_sha256, document_type, status FROM issuance_service.passport_beta_bureau_jobs WHERE source_job_id = $1 ORDER BY organization_id")
            .bind(&source).fetch_all(&pool).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get::<String, _>("organization_id"), "test-org-a");
        assert_eq!(rows[1].get::<String, _>("organization_id"), "test-org-b");
        assert_eq!(rows[0].get::<String, _>("status"), "QUEUED");
        assert_eq!(rows[0].get::<String, _>("document_type"), "TD3");
        assert_eq!(rows[0].get::<Vec<u8>, _>("sod_der_sha256"), vec![1; 32]);
        assert_eq!(rows[0].get::<Vec<u8>, _>("dsc_der_sha256"), vec![2; 32]);
        assert_eq!(
            rows[0].get::<Vec<u8>, _>("dsc_pem_wire_sha256"),
            vec![3; 32]
        );
        assert_eq!(rows[1].get::<Vec<u8>, _>("sod_der_sha256"), vec![4; 32]);
        let batch_receipt = sqlx::query("SELECT sod_der_sha256, dsc_der_sha256, dsc_pem_wire_sha256 FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id = $1")
            .bind(batch_first_id).fetch_one(&pool).await.unwrap();
        assert_eq!(
            batch_receipt.get::<Vec<u8>, _>("sod_der_sha256"),
            vec![11; 32]
        );
        assert_eq!(
            batch_receipt.get::<Vec<u8>, _>("dsc_der_sha256"),
            vec![12; 32]
        );
        assert_eq!(
            batch_receipt.get::<Vec<u8>, _>("dsc_pem_wire_sha256"),
            vec![13; 32]
        );
        let legacy_receipt: Option<Vec<u8>> = sqlx::query_scalar("SELECT sod_der_sha256 FROM issuance_service.passport_beta_bureau_jobs WHERE source_job_id = $1")
            .bind(&legacy_source).fetch_one(&pool).await.unwrap();
        assert!(legacy_receipt.is_none());
        let columns: Vec<String> = sqlx::query_scalar("SELECT column_name FROM information_schema.columns WHERE table_schema = 'issuance_service' AND table_name = 'passport_beta_bureau_jobs'")
            .fetch_all(&pool).await.unwrap();
        for forbidden in [
            "mrz",
            "data_groups",
            "sod_der_base64",
            "dsc_cert_pem",
            "payload",
        ] {
            assert!(!columns.iter().any(|column| column == forbidden));
        }
        let mock = Router::new()
            .route(
                "/internal/documents/{organization_id}/passport-callbacks/sign",
                post(synthetic_sign),
            )
            .route(
                "/v1/passport/webhooks/personalization",
                post(synthetic_callback),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        let state = AppState {
            config: Config {
                listen: "127.0.0.1:0".parse().unwrap(),
                database_url: database_url.clone(),
                service_token: "synthetic-bureau-auth".into(),
                signing_api_key: "synthetic-signing-auth".into(),
                signing_url: Url::parse(&format!("http://{address}/internal/documents")).unwrap(),
                callback_url: Url::parse(&format!(
                    "http://{address}/v1/passport/webhooks/personalization"
                ))
                .unwrap(),
            },
            pool: pool.clone(),
            http: Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
        };
        // Isolate the selected job and simulate restarts with fresh claim contexts.
        sqlx::query("UPDATE apalis.jobs SET run_at=now()+interval '1 hour' WHERE job_type=$1")
            .bind(QUEUE)
            .execute(&pool)
            .await
            .unwrap();
        async fn run_edge(state: &AppState, id: Uuid, index: usize, reject: bool) {
            use apalis_core::task::metadata::Metadata;
            let name = format!("test-{}", Uuid::new_v4());
            let worker = WorkerContext::new(&name);
            let mut tx = state.pool.begin().await.unwrap();
            sqlx::query("INSERT INTO apalis.workers (id,worker_type,storage_name) VALUES ($1,$2,'postgres')").bind(&name).bind(QUEUE).execute(&mut *tx).await.unwrap();
            sqlx::query("UPDATE apalis.jobs SET run_at=now()-interval '1 second' WHERE id=(SELECT workflow_job_id FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id=$1)").bind(id).execute(&mut *tx).await.unwrap();
            let task = queries::fetch_next(&mut *tx, &queue_config(), &worker)
                .await
                .unwrap()
                .pop()
                .unwrap();
            tx.commit().await.unwrap();
            let ctx = WorkflowContext::extract(task.metadata()).unwrap();
            assert_eq!(ctx.step_index, index);
            let claim = ClaimedTask {
                task_id: task.task_id().unwrap().clone(),
                claim_token: task.ctx().data().get::<ClaimToken>().unwrap().clone(),
            };
            assert_eq!(task.args, b"null");
            advance(state, &name, claim.clone(), task.attempt() + 1, ctx)
                .await
                .unwrap();
            assert!(
                !queries::claim_is_current(&state.pool, QUEUE, &name, &claim)
                    .await
                    .unwrap()
            );
            let row:(String,Option<String>)=sqlx::query_as("SELECT status,workflow_job_id FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id=$1").bind(id).fetch_one(&state.pool).await.unwrap();
            if reject {
                assert_eq!(row.0, STAGES[index]);
                assert_eq!(row.1, Some(claim.task_id.to_string()));
                let retry: (String, i32, bool) = sqlx::query_as(
                    "SELECT status,attempts,run_at>now() FROM apalis.jobs WHERE id=$1",
                )
                .bind(claim.task_id.to_string())
                .fetch_one(&state.pool)
                .await
                .unwrap();
                assert_eq!(retry, ("Failed".into(), 1, true));
                return;
            }
            assert_eq!(row.0, STAGES[index + 1]);
            assert_eq!(row.1.is_none(), index == 3);
        }
        let mut rejected = state.clone();
        rejected.config.callback_url.set_path("/missing");
        run_edge(&rejected, first_id, 0, true).await;
        run_edge(&state, first_id, 0, false).await;
        let first_status: String = sqlx::query_scalar("SELECT status FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id = $1")
            .bind(first_id).fetch_one(&pool).await.unwrap();
        let other_status: String = sqlx::query_scalar("SELECT status FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id = $1")
            .bind(second_id).fetch_one(&pool).await.unwrap();
        assert_eq!(first_status, "PRINTING");
        assert_eq!(other_status, "QUEUED");
        let stored_receipt: Vec<u8> = sqlx::query_scalar(
            "SELECT callback_receipt_sha256 FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id = $1",
        )
        .bind(first_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored_receipt.len(), 32);
        let signed_poll = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/personalization/jobs/{first_id}"))
                    .header("authorization", "Bearer synthetic-bureau-auth")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(signed_poll.status(), StatusCode::OK);
        let signed_poll: Value =
            serde_json::from_slice(&to_bytes(signed_poll.into_body(), 8192).await.unwrap())
                .unwrap();
        assert_eq!(
            signed_poll["callback_receipt_sha256"],
            hex::encode(stored_receipt)
        );
        for index in 1..4 {
            run_edge(&state, first_id, index, false).await;
        }
        assert_eq!(sqlx::query_scalar::<_,String>("SELECT status FROM issuance_service.passport_beta_bureau_jobs WHERE bureau_job_id=$1").bind(second_id).fetch_one(&pool).await.unwrap(),"QUEUED");
        let http_source = format!("{source}-http");
        let payload = json!({
            "job_id": http_source, "application_id": "app-1", "organization_id": "test-org-a",
            "country_code": "USA", "document_type": "TD3", "data_groups": {"DG1": "synthetic"},
            "sod_der_base64": "c29k", "dsc_cert_pem": "public-cert",
            "mrz": {"line_1": "synthetic-1", "line_2": "synthetic-2"}
        });
        let unauthorized = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personalization/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        let accepted = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personalization/jobs")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer synthetic-bureau-auth")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::ACCEPTED);
        let response: Value =
            serde_json::from_slice(&to_bytes(accepted.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(response["status"], "QUEUED");
        let bureau_job_id = response["bureau_job_id"].as_str().unwrap();
        sqlx::query("UPDATE issuance_service.passport_beta_bureau_jobs SET status = 'PRINTING' WHERE organization_id = 'test-org-a' AND source_job_id = $1")
            .bind(&http_source)
            .execute(&pool)
            .await
            .unwrap();
        let mut resigned_payload = payload.clone();
        resigned_payload["sod_der_base64"] = json!("changed-signature");
        resigned_payload["dsc_cert_pem"] = json!("renewed-public-cert");
        let retry = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personalization/jobs")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer synthetic-bureau-auth")
                    .body(Body::from(resigned_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(retry.status(), StatusCode::ACCEPTED);
        let retry: Value =
            serde_json::from_slice(&to_bytes(retry.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(retry["bureau_job_id"], bureau_job_id);
        let stored_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM issuance_service.passport_beta_bureau_jobs WHERE organization_id = 'test-org-a' AND source_job_id = $1",
        )
        .bind(&http_source)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored_count, 1);
        let persisted_status: String = sqlx::query_scalar(
            "SELECT status FROM issuance_service.passport_beta_bureau_jobs WHERE organization_id = 'test-org-a' AND source_job_id = $1",
        )
        .bind(&http_source)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(persisted_status, "PRINTING");
        resigned_payload["data_groups"]["DG1"] = json!("different-document");
        let conflict = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personalization/jobs")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer synthetic-bureau-auth")
                    .body(Body::from(resigned_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        let polled = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/personalization/jobs/{bureau_job_id}"))
                    .header("authorization", "Bearer synthetic-bureau-auth")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(polled.status(), StatusCode::OK);
        let polled: Value =
            serde_json::from_slice(&to_bytes(polled.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(polled["status"], "PRINTING");
        assert!(polled["callback_receipt_sha256"].is_null());
        let batch_job_id = format!("{source}-batch");
        let mut replay_wire = payload.clone();
        replay_wire
            .as_object_mut()
            .unwrap()
            .remove("organization_id");
        replay_wire.as_object_mut().unwrap().remove("document_type");
        let batch_job = json!({
            "job_id": batch_job_id, "application_id": "app-2", "country_code": "USA",
            "data_groups": {"DG1": "synthetic"}, "sod_der_base64": "c29k",
            "dsc_cert_pem": "public-cert", "mrz": {"line_1": "synthetic-1", "line_2": "synthetic-2"}
        });
        let batch = json!({"batch_id": "synthetic-batch", "organization_id": "test-org-a",
            "jobs": [batch_job, replay_wire]});
        let accepted_batch = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personalization/batches")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer synthetic-bureau-auth")
                    .body(Body::from(batch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted_batch.status(), StatusCode::ACCEPTED);
        let batch_response: Value =
            serde_json::from_slice(&to_bytes(accepted_batch.into_body(), 8192).await.unwrap())
                .unwrap();
        assert_eq!(batch_response["jobs"][0]["job_id"], batch_job_id);
        assert_eq!(batch_response["jobs"][1]["job_id"], http_source);
        assert_eq!(batch_response["jobs"][1]["bureau_job_id"], bureau_job_id);
        let mut explicit_after_batch = batch["jobs"][0].clone();
        explicit_after_batch["organization_id"] = json!("test-org-a");
        explicit_after_batch["document_type"] = json!("TD1");
        let single_after_batch = router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personalization/jobs")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer synthetic-bureau-auth")
                    .body(Body::from(explicit_after_batch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(single_after_batch.status(), StatusCode::ACCEPTED);
        let single_response: Value = serde_json::from_slice(
            &to_bytes(single_after_batch.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            single_response["bureau_job_id"],
            batch_response["jobs"][0]["bureau_job_id"]
        );
        server.abort();
        sqlx::query("DELETE FROM issuance_service.passport_beta_bureau_jobs WHERE source_job_id IN ($1, $2, $3, $4, $5, $6) AND organization_id IN ('test-org-a', 'test-org-b')")
            .bind(&source).bind(&http_source).bind(&batch_job_id).bind(&batch_first_source).bind(&legacy_source).bind(&race_source).execute(&pool).await.unwrap();
    }
}
