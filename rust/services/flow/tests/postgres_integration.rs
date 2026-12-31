use std::{
    env,
    error::Error,
    str::FromStr,
    sync::{Arc, Mutex},
};

use axum::{extract::State, http::HeaderMap, routing::post, Json, Router};
use marty_flow::{
    create_definition_record, migrate_flow_schema, parse_request, run_callback_dispatcher,
    validate_flow_schema, ApplicationEventReceipt, ApprovalStrategy, ArtifactStatus,
    CallbackDeliveryConfig, CallbackEvent, CreateFlowDefinitionRequest, DefinitionStatus,
    FlowArtifactRecord, FlowDefinitionRecord, FlowInstanceRecord, FlowType,
    PhysicalStartReservation, PhysicalStartReservationInput, PhysicalStartSnapshot,
    PlannedApplicationFlowRecord, PostgresFlowRepository, RepositoryError,
};
use marty_verification::flow::FlowInstanceStatus;
use mmf_push::WebhookDestinationRegistry;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgConnectOptions, PgPool};
use time::Duration;

#[path = "support/flow_schema.rs"]
mod flow_schema;

#[path = "support/presentation_snapshot.rs"]
mod presentation_snapshot;
#[path = "support/receipt_fixture.rs"]
mod receipt_fixture;

const TEST_DATABASE_NAME: &str = "marty_atomic_test";
const FIRST_INSTANCE_ID: &str = "90000000-0000-0000-0000-000000000001";
const EXPIRED_INSTANCE_ID: &str = "90000000-0000-0000-0000-000000000002";
const DELIVERED_CALLBACK_INSTANCE_ID: &str = "90000000-0000-0000-0000-000000000003";
const REJECTED_CALLBACK_INSTANCE_ID: &str = "90000000-0000-0000-0000-000000000004";

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;
type CallbackReceiver = Arc<Mutex<Option<tokio::sync::oneshot::Sender<(HeaderMap, Value)>>>>;

#[tokio::test]
async fn physical_start_intent_claim_replay_and_atomic_finalization() -> TestResult {
    let Ok(database_url) = env::var("FLOW_POSTGRES_TEST_URL") else {
        eprintln!("FLOW_POSTGRES_TEST_URL is not configured; PostgreSQL contract skipped");
        return Ok(());
    };
    let options = PgConnectOptions::from_str(
        &database_url.replace("postgresql+asyncpg://", "postgresql://"),
    )?;
    assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
    assert_eq!(options.get_database(), Some(TEST_DATABASE_NAME));
    let _schema_lock = flow_schema::lock_shared_test_schemas(&options).await?;
    let pool = PgPool::connect_with(options).await?;
    reset_schema(&pool).await?;
    validate_flow_schema(&pool).await?;
    let repository = PostgresFlowRepository::new(pool.clone());
    let now = marty_service_contracts::utc_timestamp::from_unix_micros(
        marty_service_contracts::utc_timestamp::unix_micros(time::OffsetDateTime::now_utc()),
    )
    .expect("current timestamp");
    let key = hex::encode(Sha256::digest(
        b"marty:physical-flow-start-key:v1:client-owned-1",
    ));
    let digest = "b".repeat(64);
    let definition_request: CreateFlowDefinitionRequest = parse_request(json!({
        "organization_id":"org-1", "name":"Physical issuance",
        "flow_type":"physical_document_issuance",
        "credential_template_id":"template-1",
        "application_template_id":"application-template-1",
        "delivery_destination_profile_id":"delivery-1"
    }))?;
    let mut definition = create_definition_record(definition_request, now)?;
    definition.id = "physical-1".into();
    definition.status = DefinitionStatus::Active;
    let snapshot = PhysicalStartSnapshot {
        definition,
        issuer_did: "did:example:test".into(),
    };
    let snapshot_value = serde_json::to_value(&snapshot)?;
    for extra in ["initial_context", "holder"] {
        let mut unsafe_shape = snapshot_value.clone();
        unsafe_shape[extra] = json!({});
        assert!(serde_json::from_value::<PhysicalStartSnapshot>(unsafe_shape.clone()).is_err());
        let rejected = sqlx::query(
            "INSERT INTO flow_service.physical_start_intents
             (organization_id,key_hash,request_hash,definition_snapshot,initial_actor,
              original_deadline_at,key_source,flow_definition_id,instance_id,created_at,updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)",
        )
        .bind("org-1")
        .bind(if extra == "holder" {
            "a".repeat(64)
        } else {
            "c".repeat(64)
        })
        .bind(&digest)
        .bind(unsafe_shape)
        .bind("actor-1")
        .bind(now + Duration::seconds(3600))
        .bind("client")
        .bind("physical-1")
        .bind("90000000-0000-0000-0000-000000000049")
        .bind(now)
        .execute(&pool)
        .await;
        assert!(rejected.is_err());
    }
    let mut foreign_snapshot = snapshot.clone();
    foreign_snapshot.definition.organization_id = "org-2".into();
    let mut wrong_type_snapshot = snapshot.clone();
    wrong_type_snapshot.definition.flow_type = FlowType::Custom;
    for invalid in [&foreign_snapshot, &wrong_type_snapshot] {
        assert!(matches!(
            repository
                .reserve_physical_start(PhysicalStartReservationInput {
                    organization_id: "org-1",
                    definition_id: "physical-1",
                    operation_key: "invalid-snapshot",
                    key_hash: &"d".repeat(64),
                    request_hash: &digest,
                    definition_snapshot: invalid,
                    initial_actor: "actor-1",
                    original_deadline_at: now + Duration::seconds(3600),
                    generated_key: false,
                    proposed_instance_id: "90000000-0000-0000-0000-000000000048",
                    now,
                })
                .await,
            Err(RepositoryError::InvalidPhysicalStartSnapshot)
        ));
    }
    let instance_id = "90000000-0000-0000-0000-000000000041";
    let (first, concurrent) = tokio::join!(
        repository.reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1",
            definition_id: "physical-1",
            operation_key: "client-owned-1",
            key_hash: &key,
            request_hash: &digest,
            definition_snapshot: &snapshot,
            initial_actor: "actor-1",
            original_deadline_at: now + Duration::seconds(3600),
            generated_key: false,
            proposed_instance_id: instance_id,
            now,
        }),
        repository.reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1",
            definition_id: "physical-1",
            operation_key: "client-owned-1",
            key_hash: &key,
            request_hash: &digest,
            definition_snapshot: &snapshot,
            initial_actor: "actor-1",
            original_deadline_at: now + Duration::seconds(3600),
            generated_key: false,
            proposed_instance_id: "90000000-0000-0000-0000-000000000042",
            now,
        }),
    );
    let results = [first?, concurrent?];
    let token = results
        .iter()
        .find_map(|result| match result {
            PhysicalStartReservation::Acquired { claim_token, .. } => Some(*claim_token),
            _ => None,
        })
        .expect("one claimant");
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, PhysicalStartReservation::Acquired { .. }))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, PhysicalStartReservation::InProgress { .. }))
            .count(),
        1
    );
    let owned_id = results
        .iter()
        .find_map(|result| match result {
            PhysicalStartReservation::Acquired { instance_id, .. } => Some(instance_id.clone()),
            _ => None,
        })
        .expect("owned instance");
    let pending = repository.pending_physical_starts("org-1", 10, 0).await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].key_source, "client");
    assert_eq!(pending[0].instance_id, owned_id);
    assert_eq!(
        pending[0].original_deadline_at,
        now + Duration::seconds(3600)
    );
    let origin = repository
        .physical_start_origin("org-1", &key)
        .await?
        .unwrap();
    assert_eq!(origin.created_at, now);
    assert_eq!(origin.initial_actor, "actor-1");
    assert_eq!(origin.original_deadline_at, now + Duration::seconds(3600));
    assert_eq!(
        repository.physical_start_snapshot("org-1", &key).await?,
        Some(snapshot_value.clone())
    );
    assert_eq!(
        repository
            .physical_start_snapshot_by_instance("org-1", &owned_id)
            .await?,
        Some(snapshot_value.clone())
    );
    assert!(repository
        .physical_start_snapshot("org-2", &key)
        .await?
        .is_none());
    assert!(repository
        .pending_physical_starts("org-2", 10, 0)
        .await?
        .is_empty());
    assert!(repository
        .reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1",
            definition_id: "physical-1",
            operation_key: "client-owned-1",
            key_hash: &key,
            request_hash: &"c".repeat(64),
            definition_snapshot: &snapshot,
            initial_actor: "actor-1",
            original_deadline_at: now + Duration::seconds(3600),
            generated_key: false,
            proposed_instance_id: &owned_id,
            now,
        })
        .await
        .is_err());
    // A readback UUID cannot replace an explicit client key. The old intent
    // remains the sole owned start and no alias intent can dispatch native.
    let wrong_alias_hash = hex::encode(Sha256::digest(
        format!("marty:physical-flow-start-key:v1:{owned_id}").as_bytes(),
    ));
    assert!(repository
        .reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1",
            definition_id: "physical-1",
            operation_key: &owned_id,
            key_hash: &wrong_alias_hash,
            request_hash: &digest,
            definition_snapshot: &snapshot,
            initial_actor: "actor-1",
            original_deadline_at: now + Duration::seconds(3600),
            generated_key: false,
            proposed_instance_id: "90000000-0000-0000-0000-000000000044",
            now,
        })
        .await
        .is_err());
    assert_eq!(
        repository
            .pending_physical_starts("org-1", 10, 0)
            .await?
            .len(),
        1
    );

    let mut wrong = terminal_instance("90000000-0000-0000-0000-000000000043", now, "wrong");
    wrong.flow_definition_id = "physical-1".into();
    assert!(
        !repository
            .save_started_physical_instance(&wrong, &key, token)
            .await?
    );
    assert!(repository.instance(&wrong.id).await?.is_none());

    let retry = repository
        .reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1",
            definition_id: "physical-1",
            operation_key: "client-owned-1",
            key_hash: &key,
            request_hash: &digest,
            definition_snapshot: &snapshot,
            initial_actor: "actor-1",
            original_deadline_at: now + Duration::seconds(3600),
            generated_key: false,
            proposed_instance_id: &owned_id,
            now: now + Duration::seconds(61),
        })
        .await?;
    let retry_token = match retry {
        PhysicalStartReservation::Acquired {
            instance_id,
            claim_token,
        } => {
            assert_eq!(instance_id, owned_id);
            claim_token
        }
        _ => panic!("expired claim must be recoverable with original input"),
    };
    let mut stored = terminal_instance(&owned_id, now, "stored");
    stored.flow_definition_id = "physical-1".into();
    assert!(
        !repository
            .save_started_physical_instance(&stored, &key, token)
            .await?
    );
    assert!(
        repository
            .save_started_physical_instance(&stored, &key, retry_token)
            .await?
    );
    assert!(
        matches!(repository.reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1", definition_id: "physical-1", operation_key: "client-owned-1",
            key_hash: &key, request_hash: &digest, definition_snapshot: &snapshot,
            initial_actor: "actor-1",
            original_deadline_at: now + Duration::seconds(3600),
            generated_key: false, proposed_instance_id: &owned_id, now: now + Duration::seconds(62),
        }).await?,
        PhysicalStartReservation::Completed { instance_id } if instance_id == owned_id)
    );
    assert!(repository
        .pending_physical_starts("org-1", 10, 0)
        .await?
        .is_empty());
    assert_eq!(repository.instance(&owned_id).await?, Some(stored));
    let generated_id = "90000000-0000-0000-0000-000000000045";
    let generated_key_hash = hex::encode(Sha256::digest(
        format!("marty:physical-flow-start-key:v1:{generated_id}").as_bytes(),
    ));
    assert!(matches!(
        repository
            .reserve_physical_start(PhysicalStartReservationInput {
                organization_id: "org-1",
                definition_id: "physical-1",
                operation_key: generated_id,
                key_hash: &generated_key_hash,
                request_hash: &digest,
                definition_snapshot: &snapshot,
                initial_actor: "actor-1",
                original_deadline_at: now + Duration::seconds(3600),
                generated_key: true,
                proposed_instance_id: generated_id,
                now,
            })
            .await?,
        PhysicalStartReservation::Acquired { .. }
    ));
    let pending = repository.pending_physical_starts("org-1", 10, 0).await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].key_source, "generated");
    assert!(
        matches!(repository.reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1", definition_id: "physical-1", operation_key: generated_id,
            key_hash: &generated_key_hash, request_hash: &digest, definition_snapshot: &snapshot,
            initial_actor: "actor-1",
            original_deadline_at: now + Duration::seconds(3600),
            generated_key: false, proposed_instance_id: "90000000-0000-0000-0000-000000000046",
            now: now + Duration::seconds(61),
        }).await?,
        PhysicalStartReservation::Acquired { instance_id, .. } if instance_id == generated_id)
    );
    assert!(
        matches!(repository.reserve_physical_start(PhysicalStartReservationInput {
        organization_id: "org-1", definition_id: "physical-1", operation_key: generated_id,
        key_hash: &generated_key_hash, request_hash: &digest, definition_snapshot: &snapshot,
        initial_actor: "actor-later", original_deadline_at: now + Duration::seconds(7200),
        generated_key: false, proposed_instance_id: "90000000-0000-0000-0000-000000000047",
        now: now + Duration::seconds(3601),
    }).await?, PhysicalStartReservation::Expired { instance_id } if instance_id == generated_id)
    );
    assert_eq!(
        repository
            .pending_physical_starts("org-1", 10, 0)
            .await?
            .len(),
        1
    );
    sqlx::raw_sql(
        "DROP SCHEMA IF EXISTS flow_service CASCADE;
        DROP SCHEMA IF EXISTS deployment_profile_service CASCADE;",
    )
    .execute(&pool)
    .await?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated fenced marty role and explicit FLOW_FENCED_APP_TEST_URL"]
async fn fenced_physical_start_role_can_claim_finalize_but_not_rewrite_identity() -> TestResult {
    let database_url = env::var("FLOW_FENCED_APP_TEST_URL")
        .expect("an explicit disposable fenced app database URL is required");
    let options = PgConnectOptions::from_str(
        &database_url.replace("postgresql+asyncpg://", "postgresql://"),
    )?;
    assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
    assert_eq!(options.get_database(), Some("marty"));
    let pool = PgPool::connect_with(options).await?;
    let identity: (String, bool) = sqlx::query_as(
        "SELECT current_user, EXISTS (
           SELECT 1 FROM pg_namespace WHERE nspname='passport_cutover')",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(identity.0, "marty");
    assert!(identity.1);
    validate_flow_schema(&pool).await?;
    let acl_ready: bool = sqlx::query_scalar("SELECT flow_service.physical_start_acl_ready()")
        .fetch_one(&pool)
        .await?;
    assert!(acl_ready);

    let now = marty_service_contracts::utc_timestamp::from_unix_micros(
        marty_service_contracts::utc_timestamp::unix_micros(time::OffsetDateTime::now_utc()),
    )
    .expect("current timestamp");
    let definition_request: CreateFlowDefinitionRequest = parse_request(json!({
        "organization_id":"org-1", "name":"Scoped physical role test",
        "flow_type":"physical_document_issuance",
        "credential_template_id":"template-1",
        "application_template_id":"application-template-1",
        "delivery_destination_profile_id":"delivery-1"
    }))?;
    let mut definition = create_definition_record(definition_request, now)?;
    definition.id = uuid::Uuid::new_v4().to_string();
    definition.status = DefinitionStatus::Active;
    let snapshot = PhysicalStartSnapshot {
        definition: definition.clone(),
        issuer_did: "did:example:scoped-test".into(),
    };
    let instance_id = uuid::Uuid::new_v4().to_string();
    let operation_key = format!("fenced-test:{instance_id}");
    let key_hash = hex::encode(Sha256::digest(
        format!("marty:physical-flow-start-key:v1:{operation_key}").as_bytes(),
    ));
    let request_hash = "b".repeat(64);
    let deadline = now + Duration::seconds(3600);
    let repository = PostgresFlowRepository::new(pool.clone());
    let input = PhysicalStartReservationInput {
        organization_id: "org-1",
        definition_id: &definition.id,
        operation_key: &operation_key,
        key_hash: &key_hash,
        request_hash: &request_hash,
        definition_snapshot: &snapshot,
        initial_actor: "original-actor",
        original_deadline_at: deadline,
        generated_key: false,
        proposed_instance_id: &instance_id,
        now,
    };
    let first = repository.reserve_physical_start(input).await?;
    assert!(matches!(first, PhysicalStartReservation::Acquired { .. }));
    let retry_proposed_id = uuid::Uuid::new_v4().to_string();
    let retry = repository
        .reserve_physical_start(PhysicalStartReservationInput {
            organization_id: "org-1",
            definition_id: &definition.id,
            operation_key: &operation_key,
            key_hash: &key_hash,
            request_hash: &request_hash,
            definition_snapshot: &snapshot,
            initial_actor: "retry-actor",
            original_deadline_at: deadline + Duration::seconds(3600),
            generated_key: false,
            proposed_instance_id: &retry_proposed_id,
            now: now + Duration::seconds(61),
        })
        .await?;
    let claim_token = match retry {
        PhysicalStartReservation::Acquired {
            instance_id: owned,
            claim_token,
        } => {
            assert_eq!(owned, instance_id);
            claim_token
        }
        other => panic!("expected fenced claim renewal, got {other:?}"),
    };
    let origin = repository
        .physical_start_origin("org-1", &key_hash)
        .await?
        .unwrap();
    assert_eq!(origin.initial_actor, "original-actor");
    assert_eq!(origin.created_at, now);
    assert_eq!(origin.original_deadline_at, deadline);
    let mut started = terminal_instance(&instance_id, now, "fenced");
    started.flow_definition_id = definition.id.clone();
    assert!(
        repository
            .save_started_physical_instance(&started, &key_hash, claim_token)
            .await?
    );
    assert_eq!(repository.instance(&instance_id).await?, Some(started));
    assert!(
        matches!(repository.reserve_physical_start(PhysicalStartReservationInput {
        organization_id: "org-1", definition_id: &definition.id,
        operation_key: &operation_key, key_hash: &key_hash, request_hash: &request_hash,
        definition_snapshot: &snapshot, initial_actor: "another-actor",
        original_deadline_at: deadline, generated_key: false,
        proposed_instance_id: &instance_id, now: now + Duration::seconds(62),
    }).await?, PhysicalStartReservation::Completed { instance_id: owned } if owned == instance_id)
    );

    for statement in [
        "UPDATE flow_service.physical_start_intents SET definition_snapshot=definition_snapshot WHERE organization_id=$1 AND key_hash=$2",
        "UPDATE flow_service.physical_start_intents SET initial_actor=initial_actor WHERE organization_id=$1 AND key_hash=$2",
        "UPDATE flow_service.physical_start_intents SET original_deadline_at=original_deadline_at WHERE organization_id=$1 AND key_hash=$2",
        "UPDATE flow_service.physical_start_intents SET instance_id=instance_id WHERE organization_id=$1 AND key_hash=$2",
        "UPDATE flow_service.physical_start_intents SET organization_id=organization_id WHERE organization_id=$1 AND key_hash=$2",
    ] {
        assert!(
            sqlx::query(statement)
                .bind("org-1")
                .bind(&key_hash)
                .execute(&pool)
                .await
                .is_err()
        );
    }
    assert_eq!(
        repository
            .physical_start_origin("org-1", &key_hash)
            .await?
            .unwrap()
            .initial_actor,
        "original-actor"
    );
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn postgres_finalization_and_native_callback_enqueue_are_atomic() -> TestResult {
    let Ok(database_url) = env::var("FLOW_POSTGRES_TEST_URL") else {
        eprintln!("FLOW_POSTGRES_TEST_URL is not configured; PostgreSQL contract skipped");
        return Ok(());
    };
    let database_url = database_url.replace("postgresql+asyncpg://", "postgresql://");
    let options = PgConnectOptions::from_str(&database_url)?;
    assert!(
        matches!(options.get_host(), "127.0.0.1" | "localhost"),
        "Flow PostgreSQL tests require an isolated loopback database"
    );
    assert_eq!(
        options.get_database(),
        Some(TEST_DATABASE_NAME),
        "Flow PostgreSQL tests require the isolated test database"
    );
    let _schema_lock = flow_schema::lock_shared_test_schemas(&options).await?;
    let pool = PgPool::connect_with(options).await?;

    reset_schema(&pool).await?;
    let contract = run_contract(&pool).await;
    let cleanup = sqlx::raw_sql(
        "DROP SCHEMA IF EXISTS flow_service CASCADE;
         DROP SCHEMA IF EXISTS deployment_profile_service CASCADE;",
    )
    .execute(&pool)
    .await;
    pool.close().await;
    cleanup?;
    contract
}

async fn run_contract(pool: &PgPool) -> TestResult {
    validate_flow_schema(pool).await?;
    sqlx::query(
        "DELETE FROM flow_service.flow_definitions
         WHERE id='71000000-0000-0000-0000-000000000001'",
    )
    .execute(pool)
    .await?;
    assert!(validate_flow_schema(pool).await.is_err());
    migrate_flow_schema(pool).await?;
    validate_flow_schema(pool).await?;
    sqlx::raw_sql(
        "DROP INDEX flow_service.ux_flow_instances_org_application_flow_key;
         CREATE UNIQUE INDEX ux_flow_instances_org_application_flow_key
         ON flow_service.flow_instances (id);",
    )
    .execute(pool)
    .await?;
    assert!(validate_flow_schema(pool).await.is_err());
    sqlx::query("DROP INDEX flow_service.ux_flow_instances_org_application_flow_key")
        .execute(pool)
        .await?;
    migrate_flow_schema(pool).await?;
    sqlx::query(
        "ALTER TABLE flow_service.flow_nonce_consumptions
         DROP CONSTRAINT flow_nonce_consumptions_pkey",
    )
    .execute(pool)
    .await?;
    assert!(validate_flow_schema(pool).await.is_err());
    sqlx::query(
        "ALTER TABLE flow_service.flow_nonce_consumptions
         ADD PRIMARY KEY (nonce_digest)",
    )
    .execute(pool)
    .await?;
    assert_builtin_flow_link_is_idempotent(pool).await?;
    let repository = PostgresFlowRepository::new(pool.clone());
    let now = marty_service_contracts::utc_timestamp::from_unix_micros(
        marty_service_contracts::utc_timestamp::unix_micros(time::OffsetDateTime::now_utc()),
    )
    .expect("current timestamp");
    let now_ms = u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))?;
    run_crud_contract(&repository, now).await?;
    insert_live_instance(pool, FIRST_INSTANCE_ID, now, None).await?;
    let expected = repository.instance(FIRST_INSTANCE_ID).await?.unwrap();

    let candidate_a = terminal_instance(FIRST_INSTANCE_ID, now, "allow-a");
    let candidate_b = terminal_instance(FIRST_INSTANCE_ID, now, "allow-b");
    let callback_a = callback(FIRST_INSTANCE_ID, now_ms, "a")?;
    let callback_b = callback(FIRST_INSTANCE_ID, now_ms, "b")?;
    let digest_a = "a".repeat(64);
    let digest_b = "b".repeat(64);
    let replay_expiry = u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(
        now + Duration::minutes(5),
    ))?;
    let (outcome_a, outcome_b) = tokio::join!(
        repository.finalize_verification(
            &candidate_a,
            &digest_a,
            replay_expiry,
            &expected,
            Some(&callback_a),
        ),
        repository.finalize_verification(
            &candidate_b,
            &digest_b,
            replay_expiry,
            &expected,
            Some(&callback_b),
        )
    );
    let outcomes = [outcome_a?, outcome_b?];
    assert_eq!(outcomes.into_iter().filter(|accepted| *accepted).count(), 1);
    let winning_marker = if outcomes[0] { "a" } else { "b" };
    let expected_subject = if outcomes[0] {
        candidate_a.subject_id.clone()
    } else {
        candidate_b.subject_id.clone()
    };
    let expected_external_reference = if outcomes[0] {
        candidate_a.external_reference.clone()
    } else {
        candidate_b.external_reference.clone()
    };
    let expected_result = if outcomes[0] {
        candidate_a.result
    } else {
        candidate_b.result
    };

    let (status, stored_result, subject_id, external_reference): (
        String,
        Option<Value>,
        Option<String>,
        Option<String>,
    ) =
        sqlx::query_as("SELECT status, result, subject_id, external_reference FROM flow_service.flow_instances WHERE id=$1")
            .bind(FIRST_INSTANCE_ID)
            .fetch_one(pool)
            .await?;
    assert_eq!(status, "completed");
    assert_eq!(stored_result, expected_result);
    assert_eq!(subject_id, expected_subject);
    assert_eq!(external_reference, expected_external_reference);
    let replay: (String, String) = sqlx::query_as(
        "SELECT nonce_digest, flow_instance_id FROM flow_service.flow_nonce_consumptions",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(
        replay,
        (winning_marker.repeat(64), FIRST_INSTANCE_ID.into())
    );
    let (callback_status, callback_payload): (String, Value) =
        sqlx::query_as("SELECT status, payload FROM flow_service.flow_callback_outbox")
            .fetch_one(pool)
            .await?;
    assert_eq!(callback_status, "pending");
    assert_eq!(callback_payload["decision"], winning_marker);

    // Native job publication is part of the same terminal-state transaction.
    // The queue contains no callback address, event identity or payload.
    let native: (String, Vec<u8>, i32) = sqlx::query_as(
        "SELECT j.status,j.job,j.attempts FROM apalis.jobs j
         JOIN flow_service.flow_callback_outbox c ON c.native_job_id=j.id
         WHERE c.event_id=$1 AND j.job_type='flow.callbacks'",
    )
    .bind(FIRST_INSTANCE_ID)
    .fetch_one(pool)
    .await?;
    assert_eq!(native, ("Pending".into(), b"null".to_vec(), 0));
    run_callback_until(
        &repository,
        &WebhookDestinationRegistry::default(),
        FIRST_INSTANCE_ID,
        "dead_letter",
    )
    .await?;

    run_callback_delivery_contract(pool, &repository, now, replay_expiry).await?;

    insert_live_instance(
        pool,
        EXPIRED_INSTANCE_ID,
        now,
        Some(now - Duration::seconds(1)),
    )
    .await?;
    let expired = terminal_instance(EXPIRED_INSTANCE_ID, now, "allow");
    let expected_expired = repository.instance(EXPIRED_INSTANCE_ID).await?.unwrap();
    assert!(
        !repository
            .finalize_verification(
                &expired,
                &"f".repeat(64),
                replay_expiry,
                &expected_expired,
                None,
            )
            .await?
    );
    let expired_status: String =
        sqlx::query_scalar("SELECT status FROM flow_service.flow_instances WHERE id=$1")
            .bind(EXPIRED_INSTANCE_ID)
            .fetch_one(pool)
            .await?;
    assert_eq!(expired_status, "awaiting_wallet");
    let expired_replays: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM flow_service.flow_nonce_consumptions WHERE flow_instance_id=$1",
    )
    .bind(EXPIRED_INSTANCE_ID)
    .fetch_one(pool)
    .await?;
    assert_eq!(expired_replays, 0);
    run_finalization_snapshot_contract(pool, &repository, now, replay_expiry).await?;
    run_verification_receipt_contract(pool, &repository).await?;
    Ok(())
}

async fn run_verification_receipt_contract(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
) -> TestResult {
    use marty_oid4vp_contract::{
        digest_domain_json, FLOW_REQUEST_BINDING_DIGEST_DOMAIN, VERIFICATION_RECEIPT,
    };
    let id = "91000000-0000-0000-0000-000000000101";
    let policy_time: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?;
    let expected = save_receipt_instance(repository, id, policy_time, None).await?;
    let prepared = receipt_fixture::finalization(
        expected.clone(),
        Some(policy_time),
        "header.receipt.signature",
        policy_time,
    )
    .await?;
    assert!(prepared
        .instance
        .result
        .as_ref()
        .unwrap()
        .get(VERIFICATION_RECEIPT)
        .is_none());
    assert!(prepared
        .callback
        .as_ref()
        .unwrap()
        .payload
        .get(VERIFICATION_RECEIPT)
        .is_none());

    let mut blocker = pool.begin().await?;
    sqlx::query("SELECT id FROM flow_service.flow_instances WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *blocker)
        .await?;
    let release = async {
        wait_for_receipt_row_waiters(pool, 1).await?;
        // Force a real gap after Policy observation and a real row-lock wait.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let released_at: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *blocker)
            .await?;
        blocker.commit().await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(released_at)
    };
    let (committed, released_at) =
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(
                repository.finalize_verification_with_receipt(&prepared),
                release
            )
        })
        .await?;
    let released_at = released_at?;
    let committed = committed?.expect("exact request must commit after the lock releases");
    let receipt = committed.receipt();
    assert_eq!(
        receipt.policy_evaluated_at_epoch_micros,
        marty_service_contracts::utc_timestamp::unix_micros(policy_time)
    );
    assert!(
        receipt.nonce_consumed_at_epoch_micros
            >= marty_service_contracts::utc_timestamp::unix_micros(released_at)
    );
    assert!(receipt.nonce_consumed_at_epoch_micros > receipt.policy_evaluated_at_epoch_micros);
    assert_eq!(
        receipt.request_binding_digest,
        digest_domain_json(FLOW_REQUEST_BINDING_DIGEST_DOMAIN, &expected)?
    );
    let (nonce_digest, consumed_at, retention_expires_at): (
        String,
        time::OffsetDateTime,
        time::OffsetDateTime,
    ) = sqlx::query_as(
        "SELECT nonce_digest, consumed_at, expires_at FROM flow_service.flow_nonce_consumptions WHERE flow_instance_id=$1",
    ).bind(id).fetch_one(pool).await?;
    assert_eq!(nonce_digest, receipt.nonce_digest);
    assert_eq!(
        marty_service_contracts::utc_timestamp::unix_micros(consumed_at),
        receipt.nonce_consumed_at_epoch_micros
    );
    assert_eq!(
        marty_service_contracts::utc_timestamp::unix_micros(retention_expires_at),
        receipt.nonce_retention_expires_at_epoch_micros
    );
    let stored = repository.instance(id).await?.unwrap();
    assert_eq!(&stored, committed.instance());
    let receipt_value = serde_json::to_value(receipt)?;
    assert_eq!(
        stored.result.as_ref().unwrap()[VERIFICATION_RECEIPT],
        receipt_value
    );
    let callback_payload: Value = sqlx::query_scalar(
        "SELECT payload FROM flow_service.flow_callback_outbox WHERE flow_instance_id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    assert_eq!(callback_payload[VERIFICATION_RECEIPT], receipt_value);
    receipt.validate_callback(&callback_payload)?;
    let mut stored_basis = stored.result.as_ref().unwrap().clone();
    stored_basis
        .as_object_mut()
        .unwrap()
        .remove(VERIFICATION_RECEIPT);
    receipt.validate_result(&stored_basis)?;

    // Removing the short-lived nonce guard must not remove or regenerate the
    // completed result's durable receipt or its permitted same-response replay.
    let deleted =
        sqlx::query("DELETE FROM flow_service.flow_nonce_consumptions WHERE flow_instance_id=$1")
            .bind(id)
            .execute(pool)
            .await?;
    assert_eq!(deleted.rows_affected(), 1);
    let recovered = repository.instance(id).await?.unwrap();
    assert_eq!(
        recovered.result.as_ref().unwrap()[VERIFICATION_RECEIPT],
        receipt_value
    );
    assert_eq!(receipt_counts(pool, id).await?, (0, 1));
    let recovered_callback: Value = sqlx::query_scalar(
        "SELECT payload FROM flow_service.flow_callback_outbox WHERE flow_instance_id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    assert_eq!(recovered_callback, callback_payload);
    let replay = receipt_fixture::prepare(
        recovered.clone(),
        None,
        "header.receipt.signature",
        time::OffsetDateTime::now_utc(),
    )
    .await?;
    match replay {
        marty_flow::PreparedVerificationSubmission::SameTerminal(response) => {
            assert_eq!(
                serde_json::to_value(response.verification_receipt.unwrap())?,
                receipt_value
            );
        }
        other => panic!("same terminal submission must recover its persisted receipt: {other:?}"),
    }
    assert!(matches!(
        receipt_fixture::prepare(
            recovered.clone(),
            None,
            "header.other.signature",
            time::OffsetDateTime::now_utc(),
        )
        .await?,
        marty_flow::PreparedVerificationSubmission::ReplayConflict
    ));
    assert_eq!(repository.instance(id).await?, Some(recovered));

    run_receipt_race(pool, repository, false).await?;
    run_receipt_snapshot_waits(pool, repository).await?;
    run_receipt_callback_rollback(pool, repository).await?;
    run_receipt_future_policy_rejection(pool, repository).await?;
    run_policy_deadline_waits(pool, repository).await?;
    run_receipt_race(pool, repository, true).await?;
    Ok(())
}

async fn save_receipt_instance(
    repository: &PostgresFlowRepository,
    id: &str,
    now: time::OffsetDateTime,
    expires_at: Option<time::OffsetDateTime>,
) -> Result<FlowInstanceRecord, Box<dyn Error + Send + Sync>> {
    let instance = receipt_fixture::instance(id, now, expires_at);
    assert!(
        repository.save_instance(&instance).await?,
        "receipt fixture {id} must not overwrite a terminal instance"
    );
    // Preparation must use the actual database representation, including its
    // microsecond precision, just as a production request does.
    Ok(repository.instance(id).await?.unwrap())
}

async fn wait_for_receipt_row_waiters(pool: &PgPool, minimum: i64) -> TestResult {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname=current_database() AND pid<>pg_backend_pid() \
                 AND wait_event_type='Lock' \
                 AND query LIKE '%FROM flow_service.flow_instances%FOR UPDATE%'",
            )
            .fetch_one(pool)
            .await?;
            if waiting >= minimum {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    })
    .await??;
    Ok(())
}

async fn receipt_counts(pool: &PgPool, id: &str) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM flow_service.flow_nonce_consumptions WHERE flow_instance_id=$1), \
                (SELECT count(*) FROM flow_service.flow_callback_outbox WHERE flow_instance_id=$1)",
    ).bind(id).fetch_one(pool).await
}

async fn assert_no_receipt_effects(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
    expected: &FlowInstanceRecord,
) -> TestResult {
    let stored = repository.instance(&expected.id).await?.unwrap();
    assert_eq!(&stored, expected);
    assert!(stored.result.is_none());
    assert_eq!(receipt_counts(pool, &expected.id).await?, (0, 0));
    Ok(())
}

async fn run_receipt_race(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
    legacy_contender: bool,
) -> TestResult {
    use marty_oid4vp_contract::VERIFICATION_RECEIPT;
    let id = if legacy_contender {
        "91000000-0000-0000-0000-000000000108"
    } else {
        "91000000-0000-0000-0000-000000000102"
    };
    let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?;
    let expected = save_receipt_instance(repository, id, now, None).await?;
    let first =
        receipt_fixture::finalization(expected.clone(), Some(now), "header.first.signature", now)
            .await?;
    let second = receipt_fixture::finalization(
        expected,
        (!legacy_contender).then_some(now),
        "header.second.signature",
        now,
    )
    .await?;
    let mut blocker = pool.begin().await?;
    sqlx::query("SELECT id FROM flow_service.flow_instances WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *blocker)
        .await?;
    let second_claim = async {
        if legacy_contender {
            repository
                .finalize_verification(
                    &second.instance,
                    &second.nonce_digest,
                    second.replay_expires_at_ms,
                    &second.expected_instance,
                    second.callback.as_ref(),
                )
                .await
        } else {
            repository
                .finalize_verification_with_receipt(&second)
                .await
                .map(|result| result.is_some())
        }
    };
    let release = async {
        wait_for_receipt_row_waiters(pool, 2).await?;
        blocker.commit().await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    };
    let (first_result, second_result, released) =
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(
                repository.finalize_verification_with_receipt(&first),
                second_claim,
                release
            )
        })
        .await?;
    released?;
    let first_result = first_result?;
    let second_result = second_result?;
    assert_eq!(
        usize::from(first_result.is_some()) + usize::from(second_result),
        1
    );
    assert_eq!(receipt_counts(pool, id).await?, (1, 1));
    let stored = repository.instance(id).await?.unwrap();
    let result = stored.result.as_ref().unwrap();
    let winner = if first_result.is_some() {
        &first
    } else {
        &second
    };
    assert_eq!(result["submission_digest"], winner.submission_digest);
    let payload: Value = sqlx::query_scalar(
        "SELECT payload FROM flow_service.flow_callback_outbox WHERE flow_instance_id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    let should_have_receipt = first_result.is_some() || !legacy_contender;
    assert_eq!(
        result.get(VERIFICATION_RECEIPT).is_some(),
        should_have_receipt
    );
    assert_eq!(
        payload.get(VERIFICATION_RECEIPT),
        result.get(VERIFICATION_RECEIPT)
    );
    if let Some(committed) = first_result {
        assert_eq!(committed.instance(), &stored);
        assert_eq!(
            serde_json::to_value(committed.receipt())?,
            result[VERIFICATION_RECEIPT]
        );
    }
    Ok(())
}

async fn run_receipt_snapshot_waits(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
) -> TestResult {
    for (id, change) in [
        ("91000000-0000-0000-0000-000000000103", "context"),
        ("91000000-0000-0000-0000-000000000104", "updated_at"),
        ("91000000-0000-0000-0000-000000000105", "expiry"),
    ] {
        let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await?;
        let expires_at = (change == "expiry").then_some(now + Duration::seconds(5));
        let expected = save_receipt_instance(repository, id, now, expires_at).await?;
        let prepared = receipt_fixture::finalization(
            expected.clone(),
            Some(now),
            "header.wait.signature",
            now,
        )
        .await?;
        let mut replacement = expected.clone();
        if change == "context" {
            replacement.context["changed_request_authority"] = json!(true);
        } else if change == "updated_at" {
            replacement.updated_at += Duration::microseconds(1);
        }
        let mut blocker = pool.begin().await?;
        sqlx::query("SELECT id FROM flow_service.flow_instances WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *blocker)
            .await?;
        let release = async {
            wait_for_receipt_row_waiters(pool, 1).await?;
            if change == "expiry" {
                sqlx::query(
                    "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM ($1::timestamptz - clock_timestamp()))) + 0.05)",
                ).bind(expires_at.unwrap()).execute(&mut *blocker).await?;
            } else {
                sqlx::query(
                    "UPDATE flow_service.flow_instances SET context=$2, updated_at=$3 WHERE id=$1",
                )
                .bind(id)
                .bind(&replacement.context)
                .bind(replacement.updated_at)
                .execute(&mut *blocker)
                .await?;
            }
            blocker.commit().await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        };
        let (outcome, released) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(
                repository.finalize_verification_with_receipt(&prepared),
                release
            )
        })
        .await?;
        released?;
        if change == "expiry" {
            // Receipt retention is bounded by the session deadline. Either the
            // live row gate or its explicit receipt-clock check may reject it;
            // a storage/deadlock error is not an acceptable expiry outcome.
            assert!(matches!(
                outcome,
                Ok(None) | Err(RepositoryError::InvalidVerificationReceipt)
            ));
        } else {
            assert!(
                outcome?.is_none(),
                "changed {change} must not commit the prepared result"
            );
        }
        assert_no_receipt_effects(pool, repository, &replacement).await?;
    }
    Ok(())
}

async fn run_receipt_callback_rollback(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
) -> TestResult {
    let id = "91000000-0000-0000-0000-000000000106";
    let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?;
    let expected = save_receipt_instance(repository, id, now, None).await?;
    let prepared = receipt_fixture::finalization(
        expected.clone(),
        Some(now),
        "header.rollback.signature",
        now,
    )
    .await?;
    sqlx::raw_sql(
        "CREATE FUNCTION flow_service.reject_receipt_callback() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF NEW.flow_instance_id = '91000000-0000-0000-0000-000000000106' THEN
             RAISE EXCEPTION 'receipt callback rollback fixture';
           END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER reject_receipt_callback BEFORE INSERT ON flow_service.flow_callback_outbox
         FOR EACH ROW EXECUTE FUNCTION flow_service.reject_receipt_callback();",
    ).execute(pool).await?;
    let outcome = repository
        .finalize_verification_with_receipt(&prepared)
        .await;
    sqlx::raw_sql(
        "DROP TRIGGER reject_receipt_callback ON flow_service.flow_callback_outbox;
         DROP FUNCTION flow_service.reject_receipt_callback();",
    )
    .execute(pool)
    .await?;
    assert!(matches!(outcome, Err(RepositoryError::Storage(_))));
    assert_no_receipt_effects(pool, repository, &expected).await?;
    assert!(repository
        .finalize_verification_with_receipt(&prepared)
        .await?
        .is_some());
    assert_eq!(receipt_counts(pool, id).await?, (1, 1));
    Ok(())
}

async fn run_receipt_future_policy_rejection(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
) -> TestResult {
    let id = "91000000-0000-0000-0000-000000000107";
    let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?;
    let expected = save_receipt_instance(repository, id, now, None).await?;
    let prepared = receipt_fixture::finalization(
        expected.clone(),
        Some(now + Duration::minutes(10)),
        "header.future.signature",
        now,
    )
    .await?;
    assert!(matches!(
        repository
            .finalize_verification_with_receipt(&prepared)
            .await,
        Err(RepositoryError::InvalidVerificationReceipt)
    ));
    assert_no_receipt_effects(pool, repository, &expected).await?;
    Ok(())
}

async fn run_policy_deadline_waits(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
) -> TestResult {
    for (id, stage) in [
        ("91000000-0000-0000-0000-000000000109", "instance"),
        ("91000000-0000-0000-0000-000000000110", "nonce"),
        ("91000000-0000-0000-0000-000000000111", "callback"),
        ("91000000-0000-0000-0000-000000000112", "legacy_session"),
    ] {
        let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await?;
        let deadline = now + Duration::seconds(3);
        let legacy = stage == "legacy_session";
        let expected =
            save_receipt_instance(repository, id, now, legacy.then_some(deadline)).await?;
        let prepared = if legacy {
            receipt_fixture::finalization(expected.clone(), None, "header.deadline.signature", now)
                .await?
        } else {
            receipt_fixture::finalization_with_validity(
                expected.clone(),
                now,
                deadline,
                "header.deadline.signature",
                now,
            )
            .await?
        };
        let mut blocker = pool.begin().await?;
        let waiting_query = match stage {
            "instance" => {
                sqlx::query("SELECT id FROM flow_service.flow_instances WHERE id=$1 FOR UPDATE")
                    .bind(id)
                    .fetch_one(&mut *blocker)
                    .await?;
                "%FROM flow_service.flow_instances%FOR UPDATE%"
            }
            "nonce" => {
                // Roll this uncommitted competing nonce claim back only after
                // the finalizer has actually blocked on its unique constraint.
                sqlx::query(
                    "INSERT INTO flow_service.flow_nonce_consumptions \
                    (nonce_digest,flow_instance_id,expires_at) VALUES ($1,$2,$3)",
                )
                .bind(&prepared.nonce_digest)
                .bind(id)
                .bind(now + Duration::minutes(15))
                .execute(&mut *blocker)
                .await?;
                "%INSERT INTO flow_service.flow_nonce_consumptions%"
            }
            _ => {
                sqlx::query("LOCK TABLE flow_service.flow_callback_outbox IN SHARE MODE")
                    .execute(&mut *blocker)
                    .await?;
                "%INSERT INTO flow_service.flow_callback_outbox%"
            }
        };
        let release = async {
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    let waiting: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() \
                         AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE $1",
                    )
                    .bind(waiting_query)
                    .fetch_one(pool)
                    .await?;
                    if waiting > 0 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Ok::<_, Box<dyn Error + Send + Sync>>(())
            })
            .await??;
            sqlx::query("SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM ($1::timestamptz - clock_timestamp()))) + 0.05)")
                .bind(deadline).execute(&mut *blocker).await?;
            blocker.rollback().await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        };
        let finalize = async {
            if legacy {
                repository
                    .finalize_verification(
                        &prepared.instance,
                        &prepared.nonce_digest,
                        prepared.replay_expires_at_ms,
                        &prepared.expected_instance,
                        prepared.callback.as_ref(),
                    )
                    .await
            } else {
                repository
                    .finalize_verification_with_receipt(&prepared)
                    .await
                    .map(|value| value.is_some())
            }
        };
        let (outcome, released) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(finalize, release)
        })
        .await?;
        released?;
        assert!(
            !outcome?,
            "expired {stage} wait must roll back, without a storage error"
        );
        assert_no_receipt_effects(pool, repository, &expected).await?;
        if !legacy {
            // Expiry did not burn the nonce: a fresh Policy observation can
            // finalize this still-live, unchanged request exactly once.
            let fresh_now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(pool)
                .await?;
            let fresh_deadline = fresh_now + Duration::seconds(30);
            let fresh = receipt_fixture::finalization_with_validity(
                expected,
                fresh_now,
                fresh_deadline,
                "header.deadline.signature",
                fresh_now,
            )
            .await?;
            let committed = repository
                .finalize_verification_with_receipt(&fresh)
                .await?
                .unwrap();
            assert_eq!(
                committed.receipt().policy_valid_until_epoch_micros,
                Some(marty_service_contracts::utc_timestamp::unix_micros(
                    fresh_deadline
                ))
            );
            assert_eq!(receipt_counts(pool, id).await?, (1, 1));
        }
    }
    Ok(())
}

async fn run_finalization_snapshot_contract(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
    now: time::OffsetDateTime,
    replay_expiry: u64,
) -> TestResult {
    for (id, change_context, digest) in [
        ("90000000-0000-0000-0000-000000000005", true, "5".repeat(64)),
        (
            "90000000-0000-0000-0000-000000000006",
            false,
            "6".repeat(64),
        ),
    ] {
        insert_live_instance(pool, id, now, None).await?;
        let expected = repository.instance(id).await?.unwrap();
        let replacement_context = if change_context {
            json!({"request_digest": "replacement", "nonce": "new-request"})
        } else {
            expected.context.clone()
        };
        let replacement_updated_at = if change_context {
            expected.updated_at
        } else {
            expected.updated_at + Duration::microseconds(1)
        };
        sqlx::query("UPDATE flow_service.flow_instances SET context=$2, updated_at=$3 WHERE id=$1")
            .bind(id)
            .bind(&replacement_context)
            .bind(replacement_updated_at)
            .execute(pool)
            .await?;
        let replacement = repository.instance(id).await?.unwrap();
        let callback = callback(
            id,
            u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))?,
            "snapshot",
        )?;
        assert!(
            !repository
                .finalize_verification(
                    &terminal_instance(id, now, "stale"),
                    &digest,
                    replay_expiry,
                    &expected,
                    Some(&callback),
                )
                .await?
        );
        assert_eq!(repository.instance(id).await?, Some(replacement.clone()));
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM flow_service.flow_nonce_consumptions WHERE flow_instance_id=$1), \
                    (SELECT count(*) FROM flow_service.flow_callback_outbox WHERE flow_instance_id=$1)",
        )
        .bind(id)
        .fetch_one(pool)
        .await?;
        assert_eq!(
            counts,
            (0, 0),
            "stale result must roll back nonce and callback"
        );

        let mut fresh_terminal = replacement.clone();
        fresh_terminal.status = FlowInstanceStatus::Completed;
        fresh_terminal.result = Some(json!({"decision": "fresh"}));
        fresh_terminal.completed_at = Some(now);
        assert!(
            repository
                .finalize_verification(
                    &fresh_terminal,
                    &digest,
                    replay_expiry,
                    &replacement,
                    Some(&callback),
                )
                .await?
        );
    }
    Ok(())
}

async fn run_callback_delivery_contract(
    pool: &PgPool,
    repository: &PostgresFlowRepository,
    now: time::OffsetDateTime,
    replay_expiry: u64,
) -> TestResult {
    let (received_tx, received_rx) = tokio::sync::oneshot::channel();
    let state = Arc::new(Mutex::new(Some(received_tx)));
    let router = Router::new()
        .route("/callback", post(receive_callback))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let destination = format!("http://{address}/callback");
    let registration = format!("org-1|{destination}");
    let destinations = WebhookDestinationRegistry::parse(&registration)?;

    insert_live_instance(pool, DELIVERED_CALLBACK_INSTANCE_ID, now, None).await?;
    let expected_delivery = repository
        .instance(DELIVERED_CALLBACK_INSTANCE_ID)
        .await?
        .unwrap();
    let callback = CallbackEvent::new(
        DELIVERED_CALLBACK_INSTANCE_ID,
        "org-1",
        &destination,
        json!({"flow_instance_id": DELIVERED_CALLBACK_INSTANCE_ID, "decision": "allow"}),
        u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))?,
        &destinations,
    )?
    .into_outbox_message();
    assert!(
        repository
            .finalize_verification(
                &terminal_instance(DELIVERED_CALLBACK_INSTANCE_ID, now, "allow"),
                &"d".repeat(64),
                replay_expiry,
                &expected_delivery,
                Some(&callback),
            )
            .await?
    );
    run_callback_until(
        repository,
        &destinations,
        DELIVERED_CALLBACK_INSTANCE_ID,
        "delivered",
    )
    .await?;
    let (headers, payload) = received_rx.await?;
    assert_eq!(headers["x-mip-audience"], "marty-auth-service");
    assert_eq!(headers["x-mip-event"], "flow.verification_completed");
    assert_eq!(headers["x-mip-delivery-attempt"], "1");
    let signature = headers["x-mip-signature"].to_str()?;
    assert!(signature.starts_with("sha256="));
    assert_eq!(signature.len(), "sha256=".len() + 64);
    assert_eq!(payload["flow_instance_id"], DELIVERED_CALLBACK_INSTANCE_ID);
    let delivered: (String, String, Value) = sqlx::query_as(
        "SELECT status, destination_url, payload FROM flow_service.flow_callback_outbox \
         WHERE event_id=$1",
    )
    .bind(DELIVERED_CALLBACK_INSTANCE_ID)
    .fetch_one(pool)
    .await?;
    assert_eq!(delivered, ("delivered".into(), String::new(), json!({})));

    insert_live_instance(pool, REJECTED_CALLBACK_INSTANCE_ID, now, None).await?;
    let expected_rejection = repository
        .instance(REJECTED_CALLBACK_INSTANCE_ID)
        .await?
        .unwrap();
    let rejected = CallbackEvent::new(
        REJECTED_CALLBACK_INSTANCE_ID,
        "org-1",
        &destination,
        json!({"flow_instance_id": REJECTED_CALLBACK_INSTANCE_ID, "decision": "allow"}),
        u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))?,
        &destinations,
    )?
    .into_outbox_message();
    assert!(
        repository
            .finalize_verification(
                &terminal_instance(REJECTED_CALLBACK_INSTANCE_ID, now, "allow"),
                &"e".repeat(64),
                replay_expiry,
                &expected_rejection,
                Some(&rejected),
            )
            .await?
    );
    run_callback_until(
        repository,
        &WebhookDestinationRegistry::default(),
        REJECTED_CALLBACK_INSTANCE_ID,
        "dead_letter",
    )
    .await?;
    let rejected_status: (String, Option<String>) = sqlx::query_as(
        "SELECT status, last_error_code FROM flow_service.flow_callback_outbox WHERE event_id=$1",
    )
    .bind(REJECTED_CALLBACK_INSTANCE_ID)
    .fetch_one(pool)
    .await?;
    assert_eq!(
        rejected_status,
        ("dead_letter".into(), Some("destination_rejected".into()))
    );
    server.abort();
    Ok(())
}

// Exercise the real Apalis worker, not a parallel test-only delivery loop.
async fn run_callback_until(
    repository: &PostgresFlowRepository,
    destinations: &WebhookDestinationRegistry,
    event_id: &str,
    expected: &str,
) -> TestResult {
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let mut worker = tokio::spawn(run_callback_dispatcher(
        repository.clone(),
        destinations.clone(),
        "0123456789abcdef0123456789abcdef".into(),
        CallbackDeliveryConfig {
            poll_milliseconds: 100,
            ..Default::default()
        },
        shutdown,
    ));
    let observed = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            let status: String = sqlx::query_scalar(
                "SELECT status FROM flow_service.flow_callback_outbox WHERE event_id=$1",
            )
            .bind(event_id)
            .fetch_one(repository.pool())
            .await?;
            if status == expected {
                return Ok::<_, sqlx::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await;
    let _ = stop.send(true);
    match tokio::time::timeout(std::time::Duration::from_secs(5), &mut worker).await {
        Ok(result) => result??,
        Err(_) => {
            worker.abort();
            return Err("callback worker failed to stop".into());
        }
    }
    observed??;
    Ok(())
}

async fn receive_callback(
    State(sender): State<CallbackReceiver>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> axum::http::StatusCode {
    if let Some(sender) = sender.lock().expect("callback receiver lock").take() {
        let _ = sender.send((headers, payload));
    }
    axum::http::StatusCode::NO_CONTENT
}

async fn run_crud_contract(
    repository: &PostgresFlowRepository,
    now: time::OffsetDateTime,
) -> TestResult {
    for id in [
        "71000000-0000-0000-0000-000000000001",
        "72000000-0000-0000-0000-000000000010",
        "72000000-0000-0000-0000-000000000040",
    ] {
        let seeded = repository.definition(id).await?.expect("seeded definition");
        seeded.kernel()?;
        seeded.projection()?;
    }
    let definition = FlowDefinitionRecord {
        id: "90000000-0000-0000-0000-000000000010".into(),
        organization_id: "org-1".into(),
        name: "Contract flow".into(),
        description: Some("lossless".into()),
        status: DefinitionStatus::Active,
        flow_type: marty_flow::FlowType::Oid4vciPreAuthorized,
        steps: vec![
            json!({"id":"step-1","name":"create_offer","config":{"protocol_step":"create_offer"}}),
            json!({"id":"step-2","name":"token_exchange","config":{"protocol_step":"token_exchange"}}),
        ],
        transitions: vec![
            json!({"id":"transition-1","from_step_id":"step-1","to_step_id":"step-2","condition":"success"}),
        ],
        start_step_id: Some("step-1".into()),
        credential_template_id: Some("template-1".into()),
        application_template_id: None,
        presentation_policy_id: None,
        delivery_destination_profile_id: None,
        deployment_profile_id: Some("deployment-1".into()),
        deployment_profile_ids: vec!["deployment-1".into()],
        trust_profile_id: Some("trust-1".into()),
        approval_strategy: ApprovalStrategy::Auto,
        hooks: Default::default(),
        trigger: None,
        extension: None,
        preconditions: vec!["approved".into()],
        default_timeout_seconds: 600,
        max_retries: 3,
        retry_cooldown_minutes: 7,
        enable_resume: true,
        version: 2,
        created_at: now,
        updated_at: now,
    };
    repository.save_definition(&definition).await?;
    let stored = repository
        .definition(&definition.id)
        .await?
        .expect("stored definition");
    assert_eq!(stored, definition);
    let definitions = repository.definitions_for_tenant("org-1").await?;
    assert!(definitions
        .iter()
        .any(|candidate| candidate.id == definition.id));

    let instance = FlowInstanceRecord {
        id: "90000000-0000-0000-0000-000000000011".into(),
        flow_definition_id: definition.id.clone(),
        organization_id: "org-1".into(),
        status: FlowInstanceStatus::InProgress,
        current_step_id: Some("step-1".into()),
        context: json!({"current_step_name":"create_offer"}),
        step_history: vec![json!({"step_id":"step-0"})],
        state_history: vec![
            json!({"prior_state":"pending","new_state":"in_progress","timestamp":marty_service_contracts::utc_timestamp::format_with_offset(now),"actor":"user-1","event":"advance"}),
        ],
        subject_id: Some("subject-1".into()),
        subject_type: "applicant".into(),
        external_reference: Some("external-1".into()),
        application_flow_key_hash: Some("c".repeat(64)),
        started_at: Some(now),
        completed_at: None,
        expires_at: Some(now + Duration::minutes(10)),
        result: None,
        error: None,
        created_at: now,
        updated_at: now,
    };
    assert!(repository.save_instance(&instance).await?);
    assert_eq!(
        repository.instance(&instance.id).await?.expect("instance"),
        instance
    );
    assert_eq!(
        repository
            .instances_for_tenant(
                "org-1",
                Some(&definition.id),
                Some(FlowInstanceStatus::InProgress)
            )
            .await?
            .len(),
        1
    );

    let artifact = FlowArtifactRecord {
        id: "90000000-0000-0000-0000-000000000012".into(),
        flow_instance_id: instance.id.clone(),
        issuance_transaction_id: Some("90000000-0000-0000-0000-000000000013".into()),
        credential_offer_uri: Some("openid-credential-offer://first".into()),
        credential_offer_uris: Default::default(),
        credential_offer_labels: Default::default(),
        pre_authorized_code: Some("code-1".into()),
        issuance_status: Some("offer_created".into()),
        qr_payload: Some("qr".into()),
        expires_at: Some(now + Duration::minutes(10)),
        scanned_at: None,
        status: ArtifactStatus::Active,
        state: Some("state-1".into()),
        wallet_metadata: json!({"wallet":"example"}),
        attempt_number: 1,
        created_at: now,
        updated_at: now,
    };
    let saved = repository
        .save_artifact_record(&artifact)
        .await?
        .expect("artifact insert");
    assert_eq!(saved, artifact);
    let mut replay = artifact.clone();
    replay.id = "90000000-0000-0000-0000-000000000014".into();
    replay.issuance_status = Some("issued".into());
    let replayed = repository
        .save_artifact_record(&replay)
        .await?
        .expect("artifact replay");
    assert_eq!(replayed.id, artifact.id);
    assert_eq!(replayed.issuance_status.as_deref(), Some("issued"));
    assert_eq!(
        repository.artifacts_for_instance(&instance.id).await?.len(),
        1
    );
    assert_eq!(
        repository
            .artifact_by_pre_authorized_code("code-1")
            .await?
            .expect("artifact by code")
            .id,
        artifact.id
    );

    let mut atomic_instance = instance.clone();
    atomic_instance.id = "90000000-0000-0000-0000-000000000021".into();
    atomic_instance.application_flow_key_hash = Some("d".repeat(64));
    let mut atomic_artifact = artifact.clone();
    atomic_artifact.id = "90000000-0000-0000-0000-000000000022".into();
    atomic_artifact
        .flow_instance_id
        .clone_from(&atomic_instance.id);
    atomic_artifact.issuance_transaction_id = Some("90000000-0000-0000-0000-000000000023".into());
    atomic_artifact.pre_authorized_code = Some("code-atomic".into());
    assert!(
        repository
            .save_started_instance(&atomic_instance, Some(&atomic_artifact))
            .await?
    );
    assert!(repository.instance(&atomic_instance.id).await?.is_some());

    let mut application_instance = instance.clone();
    application_instance.id = "90000000-0000-0000-0000-000000000031".into();
    application_instance.application_flow_key_hash = Some("e".repeat(64));
    application_instance.context = json!({
        "_marty_application_offer_semantics_hash_v1": "f".repeat(64)
    });
    let planned = PlannedApplicationFlowRecord {
        instance: application_instance.clone(),
        plan_entry: std::collections::BTreeMap::from([
            ("flow_definition_id".into(), definition.id.clone()),
            ("application_flow_key_hash".into(), "e".repeat(64)),
            ("offer_semantics_hash".into(), "f".repeat(64)),
            (
                "offer_semantics_context_key".into(),
                "_marty_application_offer_semantics_hash_v1".into(),
            ),
        ]),
    };
    let receipt = ApplicationEventReceipt {
        event_id_sha256: "1".repeat(64),
        payload_sha256: "2".repeat(64),
        organization_id: "org-1".into(),
        application_id: "application-1".into(),
        flow_plan: Vec::new(),
        created_at_ms: u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))?,
        updated_at_ms: u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now))?,
    };
    for invalid in [
        String::new(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        format!(" {}", "a".repeat(63)),
        "é".repeat(32),
    ] {
        for payload in [false, true] {
            let mut malformed = receipt.clone();
            if payload {
                malformed.payload_sha256.clone_from(&invalid);
            } else {
                malformed.event_id_sha256.clone_from(&invalid);
            }
            assert!(matches!(
                repository
                    .reserve_application_event_plan(malformed, std::slice::from_ref(&planned),)
                    .await,
                Err(marty_flow::RepositoryError::InvalidReplayDigest)
            ));
        }
    }
    assert!(repository
        .instance(&application_instance.id)
        .await?
        .is_none());
    let (reserved, created) = repository
        .reserve_application_event_plan(receipt.clone(), std::slice::from_ref(&planned))
        .await?;
    assert!(created);
    assert_eq!(
        reserved.flow_plan[0]["instance_id"],
        application_instance.id
    );
    let (replayed, created) = repository
        .reserve_application_event_plan(receipt.clone(), std::slice::from_ref(&planned))
        .await?;
    assert!(!created);
    assert_eq!(replayed.flow_plan, reserved.flow_plan);

    let mut changed_payload = receipt.clone();
    changed_payload.payload_sha256 = "3".repeat(64);
    assert!(repository
        .reserve_application_event_plan(changed_payload, std::slice::from_ref(&planned))
        .await
        .is_err());
    let mut changed_semantics = planned;
    changed_semantics.instance.id = "90000000-0000-0000-0000-000000000032".into();
    changed_semantics.instance.context = json!({
        "_marty_application_offer_semantics_hash_v1": "4".repeat(64)
    });
    changed_semantics
        .plan_entry
        .insert("offer_semantics_hash".into(), "4".repeat(64));
    let mut new_event = receipt;
    new_event.event_id_sha256 = "5".repeat(64);
    new_event.payload_sha256 = "6".repeat(64);
    assert!(repository
        .reserve_application_event_plan(new_event, &[changed_semantics])
        .await
        .is_err());
    assert_eq!(
        repository
            .artifacts_for_instance(&atomic_instance.id)
            .await?
            .len(),
        1
    );

    let mut conflicting_instance = atomic_instance.clone();
    conflicting_instance.id = "90000000-0000-0000-0000-000000000024".into();
    let mut conflicting_artifact = atomic_artifact.clone();
    conflicting_artifact.id = "90000000-0000-0000-0000-000000000025".into();
    conflicting_artifact
        .flow_instance_id
        .clone_from(&conflicting_instance.id);
    assert!(
        !repository
            .save_started_instance(&conflicting_instance, Some(&conflicting_artifact))
            .await?
    );
    assert!(repository
        .instance(&conflicting_instance.id)
        .await?
        .is_none());

    let expected_updated_at = atomic_instance.updated_at;
    atomic_instance.context["advance"] = json!("winner");
    atomic_instance.updated_at = expected_updated_at + Duration::seconds(1);
    assert!(
        repository
            .compare_and_swap_instance(
                &atomic_instance,
                FlowInstanceStatus::InProgress,
                expected_updated_at
            )
            .await?
    );
    let mut stale = atomic_instance.clone();
    stale.context["advance"] = json!("stale");
    stale.updated_at += Duration::seconds(1);
    assert!(
        !repository
            .compare_and_swap_instance(&stale, FlowInstanceStatus::InProgress, expected_updated_at)
            .await?
    );
    assert_eq!(
        repository
            .instance(&atomic_instance.id)
            .await?
            .unwrap()
            .context["advance"],
        "winner"
    );

    let replacement_expected_at = atomic_instance.updated_at;
    atomic_instance.updated_at += Duration::seconds(1);
    atomic_instance.context["oid4vci_artifact_id"] = json!("90000000-0000-0000-0000-000000000026");
    let mut replacement = atomic_artifact.clone();
    replacement.id = "90000000-0000-0000-0000-000000000026".into();
    replacement.issuance_transaction_id = Some("90000000-0000-0000-0000-000000000027".into());
    replacement.pre_authorized_code = Some("code-replacement".into());
    replacement.attempt_number = 2;
    replacement.created_at = atomic_instance.updated_at;
    replacement.updated_at = atomic_instance.updated_at;
    assert!(
        repository
            .replace_active_artifacts(
                &atomic_instance,
                &replacement,
                replacement_expected_at,
                atomic_instance.updated_at
            )
            .await?
    );
    let offers = repository
        .artifacts_for_instance(&atomic_instance.id)
        .await?;
    assert_eq!(offers.len(), 2);
    assert_eq!(offers[0].status, ArtifactStatus::Expired);
    assert_eq!(offers[1].status, ArtifactStatus::Active);

    let cancelled = repository
        .cancel_instance(&instance.id, "user-1", now + Duration::seconds(1))
        .await?
        .expect("cancelled instance");
    assert_eq!(cancelled.status, FlowInstanceStatus::Cancelled);
    assert_eq!(cancelled.state_history.len(), 2);
    assert_eq!(cancelled.state_history[1]["event"], "flow_cancelled");
    cancelled.kernel()?;
    assert!(repository
        .cancel_instance(&instance.id, "user-1", now + Duration::seconds(2))
        .await?
        .is_none());
    Ok(())
}

fn terminal_instance(id: &str, now: time::OffsetDateTime, decision: &str) -> FlowInstanceRecord {
    FlowInstanceRecord {
        id: id.into(),
        flow_definition_id: "__verification__".into(),
        organization_id: "org-1".into(),
        status: FlowInstanceStatus::Completed,
        current_step_id: None,
        context: json!({"request_digest": "c".repeat(64)}),
        step_history: Vec::new(),
        state_history: Vec::new(),
        subject_id: Some(format!("subject-{decision}")),
        subject_type: "holder".into(),
        external_reference: Some(format!("external-{decision}")),
        application_flow_key_hash: None,
        started_at: Some(now - Duration::minutes(1)),
        completed_at: Some(now),
        expires_at: None,
        result: Some(json!({"evaluation_result": "passed", "decision": decision})),
        error: None,
        created_at: now - Duration::minutes(1),
        updated_at: now,
    }
}

fn callback(
    id: &str,
    now_ms: u64,
    decision: &str,
) -> Result<mmf_messaging::Message, mmf_push::PushError> {
    let destinations =
        WebhookDestinationRegistry::parse("org-1|https://callbacks.example/flows/__MARTY_TOKEN__")?;
    Ok(CallbackEvent::new(
        id,
        "org-1",
        format!("https://callbacks.example/flows/{id}"),
        json!({"flow_instance_id": id, "decision": decision}),
        now_ms,
        &destinations,
    )?
    .into_outbox_message())
}

async fn insert_live_instance(
    pool: &PgPool,
    id: &str,
    now: time::OffsetDateTime,
    expires_at: Option<time::OffsetDateTime>,
) -> TestResult {
    sqlx::query(
        "INSERT INTO flow_service.flow_instances \
         (id, flow_definition_id, organization_id, status, context, step_history, \
          subject_type, expires_at, created_at, updated_at) \
         VALUES ($1,'__verification__','org-1','awaiting_wallet',$2,$3, \
                 'applicant',$4,$5,$5)",
    )
    .bind(id)
    .bind(json!({"request_digest": "c".repeat(64)}))
    .bind(json!([]))
    .bind(expires_at)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

async fn reset_schema(pool: &PgPool) -> TestResult {
    sqlx::raw_sql(
        "DROP SCHEMA IF EXISTS flow_service CASCADE;
         DROP SCHEMA IF EXISTS deployment_profile_service CASCADE;
         CREATE SCHEMA deployment_profile_service;
         CREATE TABLE deployment_profile_service.deployment_profiles (
             id text PRIMARY KEY,
             organization_id text NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
             enabled_flow_ids jsonb NOT NULL DEFAULT '[]'::jsonb
         );
         INSERT INTO deployment_profile_service.deployment_profiles(id)
         VALUES ('70000000-0000-0000-0000-000000000001');",
    )
    .execute(pool)
    .await?;
    migrate_flow_schema(pool).await?;
    Ok(())
}

async fn assert_builtin_flow_link_is_idempotent(pool: &PgPool) -> TestResult {
    const BUILTIN_FLOW_ID: &str = "71000000-0000-0000-0000-000000000001";
    const DEPLOYMENT_PROFILE_ID: &str = "70000000-0000-0000-0000-000000000001";

    migrate_flow_schema(pool).await?;
    let enabled: Value = sqlx::query_scalar(
        "SELECT enabled_flow_ids
         FROM deployment_profile_service.deployment_profiles
         WHERE id = $1",
    )
    .bind(DEPLOYMENT_PROFILE_ID)
    .fetch_one(pool)
    .await?;
    assert_eq!(enabled, json!([BUILTIN_FLOW_ID]));
    Ok(())
}
