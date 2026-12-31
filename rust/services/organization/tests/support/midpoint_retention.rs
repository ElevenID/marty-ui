//! Exercise upgrade from the discontinued local approval pilot.

#[tokio::test]
async fn upgrade_only_retires_empty_staging_tables_when_configured() {
    use marty_organization::migration::{
        migrate_organization_schema, validate_organization_schema,
    };
    use sqlx::postgres::{PgPoolOptions, PgTransactionManager};
    use sqlx_core::transaction::TransactionManager;

    let Ok(url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL") else {
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    PgTransactionManager::begin(&mut pool.acquire().await.unwrap(), None)
        .await
        .unwrap();
    // Keep the schema advisory lock for this rollback-only fixture.
    migrate_organization_schema(&pool).await.unwrap();
    let legacy = concat!(
        include_str!("../../migrations/0013_midpoint_revocation_intent.sql"),
        include_str!("../../migrations/0014_midpoint_revocation_plans.sql"),
        include_str!("../../migrations/0015_midpoint_native_case_binding.sql"),
    );
    for populated in [false, true] {
        sqlx::raw_sql(legacy).execute(&pool).await.unwrap();
        if populated {
            sqlx::raw_sql(r#"
-- A historical revocation must keep protecting exactly one membership.
DO $$
DECLARE
    tenant uuid := gen_random_uuid();
    other uuid := gen_random_uuid();
    instance uuid := gen_random_uuid();
    person uuid := gen_random_uuid();
    principal uuid := gen_random_uuid();
    remote_org uuid := gen_random_uuid();
    member uuid := gen_random_uuid();
    role uuid := gen_random_uuid();
    operation uuid := gen_random_uuid();
BEGIN
    INSERT INTO organization_service.organizations (id,name,status,created_at,updated_at)
        VALUES (tenant,'retained','active',now(),now()), (other,'other','active',now(),now());
    INSERT INTO organization_service.members (id,organization_id,user_id,status,created_at,updated_at)
        VALUES (member,tenant,principal::text,'deactivated',now(),now()),
               (gen_random_uuid(),other,principal::text,'active',now(),now());
    INSERT INTO organization_service.roles (id,organization_id,name,created_at,updated_at)
        VALUES (role,tenant,'reader',now(),now());
    INSERT INTO organization_service.midpoint_object_mappings (instance_id,remote_oid,organization_id,principal_id)
        VALUES (instance,remote_org,tenant,NULL), (instance,person,NULL,principal);
    INSERT INTO organization_service.midpoint_revocation_intents
        (operation_id,instance_id,remote_org,remote_person,organization_id,member_id,principal_key,actor_key,staged_at)
        VALUES (operation,instance,remote_org,person,tenant,member,principal::text,'previous-owner',now());
    INSERT INTO organization_service.midpoint_revocation_plans (operation_id,assignment_id,observed_version)
        VALUES (operation,5,'7');
    INSERT INTO organization_service.midpoint_revocation_readbacks (receipt_id,operation_id,observed_version,result)
        VALUES (gen_random_uuid(),operation,'8','not_reported');
END;
$$;
"#).execute(&pool).await.unwrap();
        }
        for _ in 0..2 {
            migrate_organization_schema(&pool).await.unwrap();
            validate_organization_schema(&pool).await.unwrap();
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='organization_service'
                 AND table_name IN ('midpoint_revocation_intents','midpoint_revocation_plans',
                                    'midpoint_revocation_readbacks','midpoint_native_case_bindings')",
            ).fetch_one(&pool).await.unwrap();
            assert_eq!(count, if populated { 4 } else { 0 });
        }
    }
    sqlx::raw_sql(r#"
DO $$
DECLARE
    old organization_service.midpoint_revocation_intents%ROWTYPE;
    candidate uuid;
BEGIN
    SELECT i.* INTO STRICT old FROM organization_service.midpoint_revocation_intents i
        JOIN organization_service.midpoint_revocation_readbacks r USING (operation_id)
        WHERE i.actor_key='previous-owner' AND r.result='not_reported';
    IF NOT EXISTS (SELECT FROM organization_service.members
                   WHERE user_id=old.principal_key AND organization_id<>old.organization_id AND status='active')
    THEN RAISE EXCEPTION 'unrelated membership changed'; END IF;
    SELECT id INTO STRICT candidate FROM organization_service.roles WHERE organization_id=old.organization_id;
    BEGIN
        UPDATE organization_service.members SET status='active' WHERE id=old.member_id;
        RAISE EXCEPTION 'membership reactivated';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        DELETE FROM organization_service.members WHERE id=old.member_id;
        RAISE EXCEPTION 'fenced member deleted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        UPDATE organization_service.members SET user_id=gen_random_uuid()::text WHERE id=old.member_id;
        RAISE EXCEPTION 'membership retargeted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO organization_service.member_roles (member_id,role_id) VALUES (old.member_id,candidate);
        RAISE EXCEPTION 'fenced member received a role';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'MIDPOINT_MEMBER_FENCED' THEN RAISE; END IF;
    END;
    BEGIN
        DELETE FROM organization_service.midpoint_revocation_intents WHERE operation_id=old.operation_id;
        RAISE EXCEPTION 'fence removed';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'MIDPOINT_MAPPING_IMMUTABLE' THEN RAISE; END IF;
    END;
END;
$$;
"#).execute(&pool).await.unwrap();
    sqlx::query(
        "ALTER TABLE organization_service.member_roles DISABLE TRIGGER midpoint_fenced_member_role",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(validate_organization_schema(&pool).await.is_err());
    PgTransactionManager::rollback(&mut pool.acquire().await.unwrap())
        .await
        .unwrap();
}
