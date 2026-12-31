#[test]
fn rust_schema_owns_every_flow_storage_surface() {
    let sql = include_str!("../migrations/0001_flow_schema.sql").to_ascii_lowercase();
    for table in [
        "flow_definitions",
        "flow_instances",
        "flow_nonce_consumptions",
        "flow_callback_outbox",
        "flow_application_event_receipts",
        "flow_instance_artifacts",
        "rust_schema_versions",
    ] {
        assert!(
            sql.contains(&format!("flow_service.{table}")),
            "missing {table}"
        );
    }
    assert!(sql.contains("state_history json not null default '[]'"));
    assert!(sql.contains("retry_cooldown_minutes integer not null default 5"));
    assert_eq!(sql.matches("rust_flow_0001").count(), 1);
}

#[test]
fn final_schema_preserves_atomicity_and_idempotency_indexes() {
    let sql = include_str!("../migrations/0001_flow_schema.sql").to_ascii_lowercase();
    for index in [
        "ux_flow_instances_org_application_flow_key",
        "ux_flow_instance_artifacts_issuance_transaction_id",
        "ix_flow_nonce_consumptions_expires_at",
        "ix_flow_callback_outbox_due",
    ] {
        assert!(sql.contains(index), "missing {index}");
    }
    assert!(sql.contains("nonce_digest varchar(64) primary key"));
    assert!(sql.contains("flow_instance_id varchar(36) not null unique"));
    assert!(sql.contains("on delete cascade"));
}

#[test]
fn built_in_seed_contract_preserves_every_intended_flow() {
    let sql = include_str!("../migrations/0002_builtin_flows.sql").to_ascii_lowercase();
    let contract: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../contracts/flow-seed-behavior.json"
    ))
    .expect("seed contract");
    assert_eq!(contract["schema_version"], 1);
    assert_eq!(contract["conflict_behavior"], "preserve_existing");
    for definition in contract["definitions"].as_array().expect("definitions") {
        for field in [
            "id",
            "effective_type",
            "trigger_type",
            "event_type",
            "template_id",
        ] {
            let value = definition[field]
                .as_str()
                .expect("field")
                .to_ascii_lowercase();
            assert!(sql.contains(&value), "seed SQL is missing {field}={value}");
        }
    }
    for field in [
        "organization_id",
        "bootstrap_instance_id",
        "deployment_profile_id",
    ] {
        let value = contract[field]
            .as_str()
            .expect("field")
            .to_ascii_lowercase();
        assert!(sql.contains(&value), "seed SQL is missing {field}");
    }
    assert!(sql.contains("on conflict (id) do nothing"));
    assert!(sql.contains("to_regclass('deployment_profile_service.deployment_profiles')"));
    assert_eq!(sql.matches("rust_flow_seed_0001").count(), 1);
}

#[tokio::test]
async fn fresh_postgres_migration_is_idempotent_when_configured() {
    let Ok(database_url) = std::env::var("FLOW_MIGRATION_AUDIT_URL") else {
        eprintln!("FLOW_MIGRATION_AUDIT_URL is not configured; migration audit skipped");
        return;
    };
    let options: sqlx::postgres::PgConnectOptions = database_url.parse().unwrap();
    assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
    assert_eq!(options.get_database(), Some("marty_kms_flow"));
    let pool = sqlx::PgPool::connect_with(options).await.unwrap();
    sqlx::raw_sql(
        "CREATE SCHEMA deployment_profile_service;
         CREATE TABLE deployment_profile_service.deployment_profiles (
             id text PRIMARY KEY,
             organization_id text NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
             enabled_flow_ids jsonb NOT NULL DEFAULT '[]'::jsonb
         );
         INSERT INTO deployment_profile_service.deployment_profiles(id)
         VALUES ('70000000-0000-0000-0000-000000000001');",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Exercise the actual historical outbox SQL before installing a fresh Flow
    // schema. Roll back the synthetic rows and schema, leaving the existing
    // fresh-install and rerun checks independent.
    apalis_postgres::PostgresStorage::<()>::setup(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql(include_str!("../migrations/0001_flow_schema.sql"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql(
        "INSERT INTO flow_service.flow_instances(id,flow_definition_id,organization_id)
         SELECT 'cutover-'||state,'legacy-definition','legacy-org'
         FROM unnest(ARRAY['pending','retry','delivering','exhausted','expired','delivered']) AS state;
         INSERT INTO flow_service.flow_callback_outbox
            (event_id,flow_instance_id,organization_id,destination_url,audience,event_type,
             payload,status,attempt_count,next_attempt_at,lease_token,lease_expires_at,expires_at)
         SELECT id,id,'legacy-org','https://example.invalid/callback','legacy-audience','flow.completed',
            '{\"legacy\":true}'::json,
            CASE id WHEN 'cutover-exhausted' THEN 'retry' WHEN 'cutover-expired' THEN 'retry'
              ELSE replace(id,'cutover-','') END,
            CASE id WHEN 'cutover-pending' THEN 0 WHEN 'cutover-exhausted' THEN 3 ELSE 2 END,
            now()+interval '30 seconds',
            CASE WHEN id='cutover-delivering' THEN 'legacy-lease' END,
            CASE WHEN id='cutover-delivering' THEN now()+interval '1 hour' END,
            CASE WHEN id='cutover-expired' THEN now()-interval '1 second' ELSE now()+interval '1 day' END
         FROM flow_service.flow_instances WHERE id LIKE 'cutover-%';
         SELECT set_config('marty.flow_callback_max_attempts','3',true);",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let migration = include_str!("../migrations/0015_native_callback_queue.sql");
    for _ in 0..2 {
        sqlx::raw_sql(migration).execute(&mut *tx).await.unwrap();
        let preserved: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM flow_service.flow_callback_outbox c
             JOIN apalis.jobs j ON j.id=c.native_job_id
             WHERE c.event_id IN ('cutover-pending','cutover-retry','cutover-delivering')
             AND j.job_type='flow.callbacks' AND j.job=convert_to('null','UTF8')
             AND j.status='Pending' AND j.attempts=c.attempt_count AND j.max_attempts=3
             AND j.run_at=c.next_attempt_at AND j.expires_at=c.expires_at
             AND c.payload::jsonb='{\"legacy\":true}'::jsonb
             AND c.destination_url='https://example.invalid/callback'
             AND ((c.event_id='cutover-pending' AND c.status='pending' AND c.attempt_count=0)
               OR (c.event_id IN ('cutover-retry','cutover-delivering') AND c.status='retry' AND c.attempt_count=2))",
        )
        .fetch_one(&mut *tx).await.unwrap();
        assert_eq!(preserved, 3);
        let terminal: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM flow_service.flow_callback_outbox
             WHERE native_job_id IS NULL AND (
                (event_id='cutover-exhausted' AND status='dead_letter' AND attempt_count=3 AND last_error_code='attempts_exhausted')
                OR (event_id='cutover-expired' AND status='expired' AND payload::jsonb='{}'::jsonb AND destination_url='')
                OR (event_id='cutover-delivered' AND status='delivered' AND attempt_count=2))",
        ).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(terminal, 3);
        let jobs: i64 =
            sqlx::query_scalar("SELECT count(*) FROM apalis.jobs WHERE job_type='flow.callbacks'")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(jobs, 3);
        let retired: bool = sqlx::query_scalar(
            "SELECT to_regclass('flow_service.ix_flow_callback_outbox_due') IS NULL AND NOT EXISTS (
              SELECT 1 FROM information_schema.columns WHERE table_schema='flow_service'
              AND table_name='flow_callback_outbox' AND column_name IN ('lease_token','lease_expires_at'))",
        ).fetch_one(&mut *tx).await.unwrap();
        assert!(retired);
    }
    tx.rollback().await.unwrap();

    for _ in 0..2 {
        marty_flow::migrate_flow_schema(&pool).await.unwrap();
        marty_flow::validate_flow_schema(&pool).await.unwrap();
    }
    let enabled: serde_json::Value = sqlx::query_scalar(
        "SELECT enabled_flow_ids FROM deployment_profile_service.deployment_profiles
         WHERE id='70000000-0000-0000-0000-000000000001'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        enabled,
        serde_json::json!(["71000000-0000-0000-0000-000000000001"])
    );
    pool.close().await;
}
