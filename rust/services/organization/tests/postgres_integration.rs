use marty_organization::{
    catalog::seed_system_roles,
    migration::migrate_organization_schema,
    postgres::{PostgresOrganizationStore, RepositoryError},
    ApiKey, ApiKeySpec, AuditEvent, AuditEventQuery, Member, MemberStatus, Organization,
    OrganizationStatus, OrganizationType, Permission, PolicySet, PolicySetSpec, PolicySetStatus,
    PolicySetType, Role, UpdateConsolePreferencePatch, ViewMode,
};
use serde::Deserialize;
use serde_json::{json, Map};
use sqlx::postgres::PgPoolOptions;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[tokio::test]
async fn complete_repository_round_trip_is_tenant_bound_when_configured() {
    let Ok(database_url) = std::env::var("ORGANIZATION_POSTGRES_TEST_URL") else {
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("organization PostgreSQL contract database must connect");
    migrate_organization_schema(&pool)
        .await
        .expect("Organization migration must pass");
    let store = PostgresOrganizationStore::new(pool);

    let organization_id = Uuid::new_v5(&Uuid::NAMESPACE_URL, b"marty:organization:rust-contract");
    store
        .delete_organization(organization_id)
        .await
        .expect("contract cleanup must pass");
    let now = OffsetDateTime::now_utc();
    let mut settings = Map::new();
    settings.insert("pilot_retention_enabled".to_owned(), json!(true));
    let organization = Organization {
        id: organization_id,
        name: "rust-contract-org".to_owned(),
        display_name: Some("Rust Contract Organization".to_owned()),
        slug: "rust-contract-org-fixed".to_owned(),
        description: Some("Organization repository contract".to_owned()),
        org_type: OrganizationType::Enterprise,
        status: OrganizationStatus::Active,
        owner_id: "owner-subject".to_owned(),
        contact_email: Some("operator@example.com".to_owned()),
        contact_phone: None,
        website: Some("https://example.com".to_owned()),
        plan: "hosted-pilot".to_owned(),
        plan_expires_at: Some(now + Duration::days(30)),
        settings,
        created_at: now,
        updated_at: now,
    };
    store
        .save_organization(&organization)
        .await
        .expect("organization save must pass");
    let mut rejected = organization.clone();
    rejected.settings.insert(
        "nested".to_owned(),
        json!({"public_jwk": {"kty": "EC", "d": "opaque"}}),
    );
    assert!(matches!(
        store.save_organization(&rejected).await,
        Err(RepositoryError::PrivateKeyMaterial)
    ));
    assert_eq!(
        store
            .organization_by_id(organization_id)
            .await
            .unwrap()
            .unwrap()
            .settings,
        organization.settings
    );
    assert_eq!(
        store
            .organization_by_slug(&organization.slug)
            .await
            .expect("organization slug lookup must pass")
            .expect("organization must exist")
            .id,
        organization_id
    );

    let seeded_roles = seed_system_roles(&store, organization_id, now)
        .await
        .expect("permission catalog and system roles must seed");
    assert_eq!(seeded_roles.len(), 8);
    assert!(seeded_roles["applicant"].is_default_for_new_members);

    let permission = Permission {
        id: Uuid::new_v5(&organization_id, b"audit:view"),
        resource: format!("audit-{organization_id}"),
        action: "view".to_owned(),
        description: Some("View contract audit events".to_owned()),
    };
    store
        .save_permission(&permission)
        .await
        .expect("permission save must pass");
    let role = Role {
        id: Uuid::new_v5(&organization_id, b"contract-role"),
        organization_id,
        name: "contract-reviewer".to_owned(),
        display_name: Some("Contract Reviewer".to_owned()),
        description: None,
        is_system: false,
        is_default_for_new_members: false,
        permissions: vec![permission.clone()],
        created_at: now,
        updated_at: now,
    };
    store.save_role(&role).await.expect("role save must pass");

    let member_id = Uuid::new_v5(&organization_id, b"contract-member");
    let member = Member {
        id: member_id,
        organization_id,
        user_id: "contract-subject".to_owned(),
        email: Some("Person@Example.com".to_owned()),
        status: MemberStatus::Active,
        roles: Vec::new(),
        invited_by: None,
        invited_at: None,
        joined_at: Some(now),
        created_at: now,
        updated_at: now,
    };
    store
        .save_member(&member)
        .await
        .expect("member save must pass");
    store
        .set_member_roles(member_id, &[role.id])
        .await
        .expect("member-role assignment must pass");
    let hydrated_member = store
        .member_by_email_and_organization("person@example.com", organization_id)
        .await
        .expect("case-insensitive member lookup must pass")
        .expect("member must exist");
    assert!(hydrated_member.has_permission(&permission.key(), None));

    // Reuse the persisted member and database qualification rather than
    // creating another standalone test harness.
    use marty_organization::oidc_identity_links::{
        OidcIdentityLinkAction, OidcIdentityLinkCommand,
    };
    let issuer = "https://project.supabase.invalid/auth/v1";
    let mut link = OidcIdentityLinkCommand {
        action: OidcIdentityLinkAction::Register,
        organization_id,
        member_id,
        principal_id: member.user_id.clone(),
        issuer: issuer.into(),
        subject: "external-subject".into(),
    };
    assert!(store.apply_oidc_identity_link(&link).await.unwrap());
    assert!(!store.apply_oidc_identity_link(&link).await.unwrap());
    assert_eq!(
        store
            .resolve_oidc_identity_link(organization_id, issuer, "external-subject")
            .await
            .unwrap()
            .as_deref(),
        Some(member.user_id.as_str())
    );
    for (org, provider, subject) in [
        (Uuid::new_v4(), issuer, "external-subject"),
        (
            organization_id,
            "https://other.supabase.invalid/auth/v1",
            "external-subject",
        ),
        (organization_id, issuer, "contract-subject"),
    ] {
        assert!(store
            .resolve_oidc_identity_link(org, provider, subject)
            .await
            .unwrap()
            .is_none());
    }
    let mut changed_member = member.clone();
    changed_member.user_id = "different-canonical-user".into();
    store.save_member(&changed_member).await.unwrap();
    assert!(store
        .resolve_oidc_identity_link(organization_id, issuer, "external-subject")
        .await
        .unwrap()
        .is_none());
    store.save_member(&member).await.unwrap();
    link.action = OidcIdentityLinkAction::Revoke;
    assert!(store.apply_oidc_identity_link(&link).await.unwrap());
    assert!(store
        .resolve_oidc_identity_link(organization_id, issuer, "external-subject")
        .await
        .unwrap()
        .is_none());
    link.action = OidcIdentityLinkAction::Register;
    assert!(!store.apply_oidc_identity_link(&link).await.unwrap());

    let deployment_profile_id = Uuid::new_v5(&organization_id, b"deployment-profile");
    let mut api_key = ApiKey::from_raw(
        ApiKeySpec {
            organization_id,
            name: "contract-key".to_owned(),
            created_by: "owner-subject".to_owned(),
            scopes: Some(vec!["credentials:read".to_owned()]),
            description: None,
            expires_at: Some(now + Duration::days(1)),
            now,
        },
        "mk_test_organization-contract-secret",
    );
    api_key.scope_type = "DEPLOYMENT_PROFILE".to_owned();
    api_key.deployment_profile_id = Some(deployment_profile_id);
    api_key.rate_limit = Some(120);
    store
        .save_api_key(&api_key)
        .await
        .expect("API-key save must pass");
    let stored_key = store
        .api_key_by_hash(&api_key.key_hash)
        .await
        .expect("API-key hash lookup must pass")
        .expect("API key must exist");
    assert_eq!(
        stored_key.deployment_profile_id,
        Some(deployment_profile_id)
    );
    assert_eq!(stored_key.scope_type, "DEPLOYMENT_PROFILE");

    preference_contract(&store).await;

    let policy_set = PolicySet::create(PolicySetSpec {
        organization_id,
        name: "Contract policy".to_owned(),
        cedar_policies: "permit(principal, action, resource);".to_owned(),
        policy_type: PolicySetType::AccessControl,
        description: None,
        created_by: Some("owner-subject".to_owned()),
        cedar_schema_version: None,
        now,
    });
    store
        .save_policy_set(&policy_set)
        .await
        .expect("policy-set save must pass");
    assert_eq!(
        store
            .policy_sets_by_organization(organization_id, Some(PolicySetStatus::Draft))
            .await
            .expect("policy-set list must pass")
            .len(),
        1
    );

    let event = AuditEvent {
        id: Uuid::new_v5(&organization_id, b"audit-event"),
        organization_id,
        event_type: "member.added".to_owned(),
        action: "create".to_owned(),
        category: "team".to_owned(),
        resource_type: "member".to_owned(),
        resource_id: Some(member_id.to_string()),
        resource_name: Some("contract-subject".to_owned()),
        actor_id: Some("owner-subject".to_owned()),
        actor_type: "user".to_owned(),
        severity: "info".to_owned(),
        message: "Contract member added".to_owned(),
        changes: None,
        metadata: json!({"source":"rust-contract"}),
        timestamp: now,
    };
    store
        .save_audit_event(&event)
        .await
        .expect("audit save must pass");
    let mut rejected_event = event.clone();
    rejected_event.id = Uuid::new_v5(&organization_id, b"private-audit-event");
    rejected_event.metadata = json!({"nested": "{\"kty\":\"EC\",\"d\":\"opaque\"}"});
    assert!(matches!(
        store.save_audit_event(&rejected_event).await,
        Err(RepositoryError::PrivateKeyMaterial)
    ));
    rejected_event.metadata = event.metadata.clone();
    rejected_event.changes = Some(json!({"privateKeyJwk": "opaque"}));
    assert!(matches!(
        store.save_audit_event(&rejected_event).await,
        Err(RepositoryError::PrivateKeyMaterial)
    ));
    let events = store
        .list_audit_events(
            organization_id,
            &AuditEventQuery {
                category: Some("team".to_owned()),
                limit: 10,
                ..AuditEventQuery::default()
            },
        )
        .await
        .expect("audit query must pass");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, event.id);

    assert!(store
        .delete_organization(organization_id)
        .await
        .expect("organization delete must pass"));
    assert!(store
        .member_by_id(member_id)
        .await
        .expect("cascade member lookup must pass")
        .is_none());
    assert!(store
        .api_key_by_id(api_key.id)
        .await
        .expect("cascade API-key lookup must pass")
        .is_none());

    // Exercise the first-administrator operation against the same real
    // PostgreSQL harness. Startup owns the placeholder and its role.
    let fresh_org = Uuid::new_v4();
    let slug = format!("oidc-bootstrap-{fresh_org}");
    let admin_email = "first-admin@example.test";
    marty_organization::reconcile_organization_startup(
        &store,
        fresh_org,
        &slug,
        &slug,
        Some(admin_email),
        None,
        now,
    )
    .await
    .unwrap();
    let admin = store
        .member_by_email_and_organization(admin_email, fresh_org)
        .await
        .unwrap()
        .unwrap();
    assert!(admin.user_id.is_empty());
    let mut bootstrap = OidcIdentityLinkCommand {
        action: OidcIdentityLinkAction::BootstrapAdmin,
        organization_id: fresh_org,
        member_id: admin.id,
        principal_id: Uuid::new_v4().to_string(),
        issuer: issuer.into(),
        subject: "first-admin-provider-subject".into(),
    };
    // A regular migration cannot claim the unbound startup placeholder.
    bootstrap.action = OidcIdentityLinkAction::Register;
    assert!(!store.apply_oidc_identity_link(&bootstrap).await.unwrap());
    bootstrap.action = OidcIdentityLinkAction::BootstrapAdmin;
    assert!(store.apply_oidc_identity_link(&bootstrap).await.unwrap());
    assert!(store.apply_oidc_identity_link(&bootstrap).await.unwrap());
    let bound = store.member_by_id(admin.id).await.unwrap().unwrap();
    assert_eq!(bound.user_id, bootstrap.principal_id);
    assert_eq!(bound.roles, admin.roles);
    assert_eq!(
        store
            .resolve_oidc_identity_link(fresh_org, issuer, &bootstrap.subject)
            .await
            .unwrap()
            .as_deref(),
        Some(bootstrap.principal_id.as_str())
    );
    let subject = bootstrap.subject.clone();
    bootstrap.subject = "another-provider-subject".into();
    assert!(!store.apply_oidc_identity_link(&bootstrap).await.unwrap());
    bootstrap.subject = subject;
    bootstrap.action = OidcIdentityLinkAction::Revoke;
    assert!(store.apply_oidc_identity_link(&bootstrap).await.unwrap());
    bootstrap.action = OidcIdentityLinkAction::BootstrapAdmin;
    assert!(!store.apply_oidc_identity_link(&bootstrap).await.unwrap());
    assert!(store.delete_organization(fresh_org).await.unwrap());
}

#[path = "support/midpoint_bootstrap.rs"]
mod midpoint_bootstrap;

#[path = "support/midpoint_retention.rs"]
mod midpoint_retention;

#[path = "support/midpoint_mapping.rs"]
mod midpoint_mapping;

#[derive(Deserialize)]
struct PreferenceCase {
    name: String,
    last_view_mode: Option<ViewMode>,
    last_active_org: ActiveOrgOperation,
    expected_view_mode: ViewMode,
    expected_active_org_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct ActiveOrgOperation {
    operation: String,
    organization_id: Option<Uuid>,
}

async fn preference_contract(store: &PostgresOrganizationStore) {
    #[derive(Deserialize)]
    struct Fixture {
        preference_cases: Vec<PreferenceCase>,
    }
    let cases: Fixture = serde_json::from_str(include_str!(
        "../../../../contracts/organization-api-preference-behavior.json"
    ))
    .unwrap();
    let active_org = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    for case in cases.preference_cases {
        let user = format!("preference-{}", Uuid::new_v4());
        store
            .patch_preference(
                &user,
                UpdateConsolePreferencePatch {
                    last_view_mode: Some(ViewMode::OrgAdmin),
                    last_active_organization_id: Some(Some(active_org)),
                },
            )
            .await
            .unwrap();
        let last_active_organization_id = match case.last_active_org.operation.as_str() {
            "omitted" => None,
            "clear" => Some(None),
            "set" => Some(Some(
                case.last_active_org.organization_id.expect("set value"),
            )),
            operation => panic!("unknown operation {operation}"),
        };
        let updated = store
            .patch_preference(
                &user,
                UpdateConsolePreferencePatch {
                    last_view_mode: case.last_view_mode,
                    last_active_organization_id,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            store.preference_by_user(&user).await.unwrap().unwrap(),
            updated
        );
        assert_eq!(
            updated.last_view_mode, case.expected_view_mode,
            "{}",
            case.name
        );
        assert_eq!(
            updated.last_active_org_id, case.expected_active_org_id,
            "{}",
            case.name
        );
    }
}
