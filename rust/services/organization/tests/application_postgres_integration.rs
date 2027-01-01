use std::sync::Arc;

use marty_organization::postgres::PostgresOrganizationStore;
use marty_organization::{
    ApiKeyScopeType, AuditQueryInput, CedarPolicyDocument, CreateApiKeyCommand,
    CreateOrganizationCommand, CreatePolicySetCommand, OrganizationApplication,
    OrganizationApplicationError, OrganizationCache, OrganizationType, PolicySetStatus,
    PolicySetType, RevokeApiKeyCommand, UpdateConsolePreferencePatch, UpdatePolicySetCommand,
    UpdatePolicySetPatch, ViewMode,
};
use mmf_data::MemoryCache;
use mmf_security::{CedarConfig, CedarPolicyValidator};
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;

#[tokio::test]
async fn mutations_commit_domain_audit_and_outbox_state_together_when_configured() {
    let Ok(database_url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL") else {
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("organization PostgreSQL contract database must connect");
    let cache = OrganizationCache::new(
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
    );
    let policy_validator = CedarPolicyValidator::from_human_schema(
        r#"
            namespace MIP {
                entity User;
                entity Application;
                action "applications:approve" appliesTo {
                    principal: [User], resource: [Application], context: {}
                };
            }
        "#,
        CedarConfig::default(),
    )
    .expect("policy validator must compose");
    let application =
        OrganizationApplication::new(PostgresOrganizationStore::new(pool.clone()), cache)
            .expect("application must compose")
            .with_policy_validator(Arc::new(policy_validator));
    application
        .initialize()
        .await
        .expect("organization and MMF outbox migrations must pass");

    let now = OffsetDateTime::now_utc();
    let created = application
        .create_organization(CreateOrganizationCommand {
            name: "rust-application-contract".into(),
            owner_id: "application-owner".into(),
            org_type: OrganizationType::Education,
            display_name: Some("Rust Application Contract".into()),
            description: Some("transactional behavior".into()),
            contact_email: Some("owner@example.com".into()),
            now,
        })
        .await
        .expect("transactional creation must pass");
    assert!(created.warnings.is_empty());
    let organization_id = created.value.id;

    let owner = application
        .store()
        .member_by_user_and_organization("application-owner", organization_id)
        .await
        .expect("owner lookup must pass")
        .expect("owner membership must be committed");
    assert!(owner.is_owner());
    assert_eq!(
        application
            .store()
            .roles_by_organization(organization_id)
            .await
            .expect("role lookup must pass")
            .len(),
        8
    );
    assert_eq!(
        application
            .store()
            .list_audit_events(
                organization_id,
                &marty_organization::AuditEventQuery {
                    limit: 10,
                    ..marty_organization::AuditEventQuery::default()
                },
            )
            .await
            .expect("audit lookup must pass")
            .len(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM mmf_messaging.outbox_messages
             WHERE source_service='organization' AND tenant_id=$1",
        )
        .bind(organization_id.to_string())
        .fetch_one(&pool)
        .await
        .expect("outbox lookup must pass"),
        1
    );

    let updated = application
        .update_organization_settings(
            organization_id,
            serde_json::Map::from_iter([("environment".into(), serde_json::json!("staging"))]),
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("transactional settings update");
    assert_eq!(updated.settings["environment"], "staging");
    assert_eq!(updated.owner_id, owner.user_id);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM organization_service.audit_events WHERE organization_id=$1",
        )
        .bind(organization_id)
        .fetch_one(&pool)
        .await
        .expect("audit count must pass"),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM mmf_messaging.outbox_messages
             WHERE source_service='organization' AND tenant_id=$1",
        )
        .bind(organization_id.to_string())
        .fetch_one(&pool)
        .await
        .expect("outbox count must pass"),
        2
    );

    // A restricted operator is a service principal, never a directory member.
    use marty_organization::organization_proto::{
        organization_service_server::OrganizationService, GetMemberRequest,
    };
    let permissions = [
        "flow-definition:view",
        "flow-definition:create",
        "flow-definition:edit",
        "flow-definition:activate",
        "flow-instance:view",
        "flow-instance:start",
        "flow-instance:advance",
    ];
    let command = CreateApiKeyCommand {
        organization_id,
        name: "application-contract-key".into(),
        created_by: owner.user_id.clone(),
        scopes: Some(vec![
            "flows:write".into(),
            "templates:write".into(),
            "applications:write".into(),
        ]),
        description: None,
        is_test: true,
        scope_type: ApiKeyScopeType::Organization,
        deployment_profile_id: None,
        rate_limit: Some(120),
        expires_at: Some(now + time::Duration::minutes(5)),
        now,
    };
    for denied in [
        &[][..],
        &["organization:view"],
        &["flow-definition:unknown"],
        &["flow-definition:view", "flow-definition:view"],
    ] {
        assert!(matches!(
            application
                .create_limited_test_key(command.clone(), denied)
                .await,
            Err(OrganizationApplicationError::InvalidApiKeyBinding(_))
        ));
    }
    for denied in [
        CreateApiKeyCommand {
            is_test: false,
            ..command.clone()
        },
        CreateApiKeyCommand {
            expires_at: None,
            ..command.clone()
        },
    ] {
        assert!(application
            .create_limited_test_key(denied, &permissions)
            .await
            .is_err());
    }
    let created_key = application
        .create_limited_test_key(command, &permissions)
        .await
        .unwrap();
    let key_id = created_key.value.api_key.id;
    let principal = format!("api_key:{key_id}");
    assert!(application
        .get_membership(&principal, organization_id)
        .await
        .unwrap()
        .is_none());
    let token = uuid::Uuid::new_v4().to_string();
    let grpc = marty_organization::OrganizationGrpcService::new(
        Arc::new(application.clone()),
        Some(token.clone()),
        true,
    )
    .unwrap();
    let lookup = |org: uuid::Uuid| {
        let mut request = tonic::Request::new(GetMemberRequest {
            organization_id: org.to_string(),
            user_id: principal.clone(),
        });
        request
            .metadata_mut()
            .insert("x-service-token", token.parse().unwrap());
        grpc.get_member(request)
    };
    assert_eq!(
        lookup(uuid::Uuid::new_v4()).await.unwrap_err().code(),
        tonic::Code::NotFound
    );
    let used_at = OffsetDateTime::now_utc();
    assert!(application
        .validate_api_key(&created_key.value.raw_key, used_at)
        .await
        .expect("API-key validation must pass")
        .is_some());
    assert!(application
        .get_api_key(organization_id, created_key.value.api_key.id)
        .await
        .expect("used API key lookup must pass")
        .expect("used API key must exist")
        .last_used_at
        .is_some_and(|value| value >= created_key.value.api_key.created_at));
    let mut resolved = lookup(organization_id).await.unwrap().into_inner();
    assert_eq!(resolved.user_id, principal);
    assert!(resolved.roles.is_empty() && !resolved.has_org_console_access && !resolved.is_owner);
    let mut expected = permissions;
    expected.sort_unstable();
    resolved.permissions.sort_unstable();
    assert_eq!(resolved.permissions, expected);
    let cross_tenant_revoke = application
        .revoke_api_key(RevokeApiKeyCommand {
            organization_id: uuid::Uuid::new_v4(),
            api_key_id: created_key.value.api_key.id,
            revoked_by: "application-owner".into(),
            now: OffsetDateTime::now_utc(),
        })
        .await
        .expect_err("cross-tenant revocation must fail closed");
    assert!(matches!(
        cross_tenant_revoke,
        OrganizationApplicationError::ApiKeyNotFound(_)
    ));
    application
        .revoke_api_key(RevokeApiKeyCommand {
            organization_id,
            api_key_id: created_key.value.api_key.id,
            revoked_by: "application-owner".into(),
            now: OffsetDateTime::now_utc(),
        })
        .await
        .expect("API-key revocation must commit");
    assert!(application
        .validate_api_key(&created_key.value.raw_key, OffsetDateTime::now_utc())
        .await
        .expect("revoked API-key validation must pass")
        .is_none());

    assert_eq!(
        lookup(organization_id).await.unwrap_err().code(),
        tonic::Code::NotFound
    );
    let roles = application.list_roles(organization_id).await.unwrap();
    assert_eq!(roles.len(), 8);
    assert!(roles
        .iter()
        .any(|r| r.name == "applicant" && r.is_default_for_new_members));
    assert!(application
        .get_member(organization_id, owner.id)
        .await
        .unwrap()
        .unwrap()
        .is_owner());

    let subject = format!("preference-{}", uuid::Uuid::new_v4());
    let preferences = || application.get_console_preferences(&subject);
    let default = preferences().await.unwrap();
    assert_eq!(default.last_view_mode, ViewMode::Applicant);
    assert_eq!(default.last_active_org_id, None);
    let patch = |last_view_mode, last_active_organization_id| {
        application.update_console_preferences(
            &subject,
            UpdateConsolePreferencePatch {
                last_view_mode,
                last_active_organization_id,
            },
        )
    };
    tokio::try_join!(
        patch(Some(ViewMode::OrgAdmin), None),
        patch(None, Some(Some(organization_id)))
    )
    .expect("independent first writes must both persist");
    let merged = preferences().await.unwrap();
    assert_eq!(merged.last_view_mode, ViewMode::OrgAdmin);
    assert_eq!(merged.last_active_org_id, Some(organization_id));
    let cleared = patch(None, Some(None)).await.unwrap();
    assert_eq!(cleared.last_view_mode, ViewMode::OrgAdmin);
    assert_eq!(cleared.last_active_org_id, None);

    let policy = CedarPolicyDocument {
        policy_id: "approve".into(),
        effect: "permit".into(),
        cedar_text: "permit(principal, action == MIP::Action::\"applications:approve\", resource);"
            .into(),
        description: Some("application contract".into()),
        enabled: true,
    };
    let first_policy_set = application
        .create_policy_set(CreatePolicySetCommand {
            organization_id,
            name: "First approval policy".into(),
            policies: vec![policy.clone()],
            policy_type: PolicySetType::ApprovalRules,
            description: Some("first".into()),
            created_by: Some("application-owner".into()),
            now: OffsetDateTime::now_utc(),
        })
        .await
        .expect("first policy set must persist");
    application
        .activate_policy_set(
            organization_id,
            first_policy_set.id,
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("first policy set must activate");
    let second_policy_set = application
        .create_policy_set(CreatePolicySetCommand {
            organization_id,
            name: "Second approval policy".into(),
            policies: vec![policy],
            policy_type: PolicySetType::ApprovalRules,
            description: Some("second".into()),
            created_by: Some("application-owner".into()),
            now: OffsetDateTime::now_utc(),
        })
        .await
        .expect("second policy set must persist");
    let second_policy_set = application
        .update_policy_set(UpdatePolicySetCommand {
            organization_id,
            policy_set_id: second_policy_set.id,
            patch: UpdatePolicySetPatch {
                name: Some("Updated approval policy".into()),
                description: Some(None),
                policies: None,
            },
            now: OffsetDateTime::now_utc(),
        })
        .await
        .expect("policy set update must persist");
    assert_eq!(second_policy_set.description, None);
    application
        .activate_policy_set(
            organization_id,
            second_policy_set.id,
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("second policy set must activate");
    assert_eq!(
        application
            .get_policy_set(organization_id, first_policy_set.id)
            .await
            .expect("first policy lookup must pass")
            .expect("first policy set must remain")
            .status,
        PolicySetStatus::Archived
    );
    assert_eq!(
        application
            .list_policy_sets(organization_id, Some(PolicySetStatus::Active))
            .await
            .expect("active policy list must pass")
            .len(),
        1
    );
    application
        .archive_policy_set(
            organization_id,
            second_policy_set.id,
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("policy set archive must persist");
    application
        .delete_policy_set(organization_id, first_policy_set.id)
        .await
        .expect("first policy set deletion must persist");
    application
        .delete_policy_set(organization_id, second_policy_set.id)
        .await
        .expect("second policy set deletion must persist");

    let key_audit = application
        .query_audit_events(
            AuditQueryInput {
                organization_id,
                page: 1,
                per_page: 50,
                action: Some("api_key.revoked".into()),
                actor: Some("owner".into()),
                severity: Some("warning".into()),
                search: Some("revoked".into()),
                ..AuditQueryInput::default()
            },
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("audit query must pass");
    assert_eq!(key_audit.total, 1);
    assert_eq!(key_audit.events.len(), 1);
    assert_eq!(key_audit.events[0].resource_type, "api_key");
    assert!(application
        .get_audit_event(organization_id, key_audit.events[0].id)
        .await
        .expect("audit detail lookup must pass")
        .is_some());
    assert!(application
        .get_audit_event(uuid::Uuid::new_v4(), key_audit.events[0].id)
        .await
        .expect("cross-tenant audit detail lookup must pass")
        .is_none());

    let limit: serde_json::Value = sqlx::query_scalar(
        "SELECT metadata->'event_data'->'service_permission_limit'
         FROM organization_service.audit_events WHERE organization_id=$1 AND action='api_key.created'",
    )
    .bind(organization_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(limit, serde_json::json!(permissions));
    // Two organization events and two API-key events. No directory mutations.
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM organization_service.audit_events WHERE organization_id=$1",
        )
        .bind(organization_id)
        .fetch_one(&pool)
        .await
        .expect("final audit count must pass"),
        4
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM mmf_messaging.outbox_messages
             WHERE source_service='organization' AND tenant_id=$1",
        )
        .bind(organization_id.to_string())
        .fetch_one(&pool)
        .await
        .expect("final outbox count must pass"),
        4
    );

    application
        .store()
        .delete_organization(organization_id)
        .await
        .expect("organization cleanup must pass");
    sqlx::query(
        "DELETE FROM mmf_messaging.outbox_messages
         WHERE source_service='organization' AND tenant_id=$1",
    )
    .bind(organization_id.to_string())
    .execute(&pool)
    .await
    .expect("outbox cleanup must pass");
}
