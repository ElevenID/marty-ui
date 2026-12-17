use super::*;
use std::{
    collections::BTreeSet,
    str::FromStr,
    sync::atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;
use axum::{body::Body, http::Request};
use marty_service_contracts::utc_timestamp;
use mmf_security::{SecurityError, TenantMembership, TenantMembershipProvider};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const ORG: &str = "00000000-0000-0000-0000-000000000001";
const APP: &str = "oidc-login";
const CLIENT: &str = "marty-api";
const SUBJECT: &str = "existing-keycloak-user";
const TOKEN: &str = "keycloak-flow-test-token-0123456789";

fn definition_input() -> Value {
    json!({"organization_id": ORG, "name": "Managed sign-in", "flow_type": "custom",
        "extension": {"extension_uri": OIDC_AUTHENTICATION_EXTENSION, "extension_version": "1",
            "extends_flow_type": "custom", "entry_step_id": "authenticate",
            "steps": [{"step_id": "authenticate", "action": "oidc_authenticate"},
                {"step_id": "verify_membership", "action": "verify_existing_membership"}],
            "transitions": [{"from_step_id": "authenticate", "to_step_id": "verify_membership", "outcome": "SUCCESS"}]}})
}

fn fixture() -> (
    FlowDefinitionRecord,
    ApplicationFlowBinding,
    StartOidcAuthentication,
) {
    // The repository compares immutable snapshots after PostgreSQL round trips.
    // PostgreSQL timestamps have microsecond precision.
    let now =
        utc_timestamp::from_unix_micros(utc_timestamp::unix_micros(OffsetDateTime::now_utc()))
            .unwrap();
    let mut definition =
        crate::create_definition_record(crate::parse_request(definition_input()).unwrap(), now)
            .unwrap();
    definition.status = DefinitionStatus::Active;
    let selected = VerificationDefinitionBinding {
        organization_id: ORG.into(),
        definition_id: definition.id.clone(),
        version: definition.version,
    };
    let configuration = OidcApplicationConfiguration {
        client_id: CLIENT.into(),
        identity_provider: None,
        external_issuer: None,
        provider_registration: None,
        assurance: None,
        composition: None,
        credential_method: None,
    };
    let configuration_digest = configuration_digest(&selected, APP, &configuration).unwrap();
    let binding = ApplicationFlowBinding {
        organization_id: ORG.into(),
        application_id: APP.into(),
        definition: selected,
        issuer_did: String::new(),
        oidc: Some(configuration),
        policy_configuration_digest: configuration_digest.clone(),
        dependency_configuration_digest: configuration_digest,
        account_policy: EXISTING_PRINCIPAL_SUBJECT.into(),
        enabled: true,
        revision: 1,
        updated_at: now,
        definition_snapshot: definition.clone(),
        composition_definition_snapshot: None,
    };
    (
        definition,
        binding,
        StartOidcAuthentication {
            organization_id: ORG.into(),
            application_id: APP.into(),
            client_id: CLIENT.into(),
            authentication_session_id: "random-authentication-session-1".into(),
            nonce: "random-oidc-nonce-123456789".into(),
        },
    )
}

#[test]
fn composed_authentication_projects_as_verification_before_and_after_activation() {
    let mut input = definition_input();
    let extension = &mut input["extension"];
    extension["extension_uri"] =
        json!(crate::authentication_composition::AUTHENTICATION_COMPOSITION_EXTENSION);
    extension["steps"].as_array_mut().unwrap().extend([
        json!({"step_id": "verify_credential", "action": "verify_authentication_credential",
            "config": {"application_id": "credential-login", "binding_revision": 1}}),
        json!({"step_id": "approve_authentication", "action": "approve_authentication",
            "config": {"schema_version": 1, "approver_principal_ids": ["reviewer"],
                "expires_after_seconds": 300}}),
    ]);
    extension["transitions"].as_array_mut().unwrap().extend([
        json!({"from_step_id": "verify_membership", "to_step_id": "verify_credential", "outcome": "SUCCESS"}),
        json!({"from_step_id": "verify_credential", "to_step_id": "approve_authentication", "outcome": "SUCCESS"}),
    ]);
    let mut definition = crate::create_definition_record(
        crate::parse_request(input).unwrap(),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    for status in [DefinitionStatus::Draft, DefinitionStatus::Active] {
        definition.status = status;
        let response = definition.projection().unwrap();
        assert_eq!(response.status, status);
        assert_eq!(response.flow_type, FlowType::Custom);
        assert_eq!(response.flow_category, crate::FlowCategory::Verification);
        assert_eq!(response.extension, definition.extension);
        assert_eq!(
            response.resolved_steps,
            [
                "authenticate",
                "verify_membership",
                "verify_credential",
                "approve_authentication"
            ]
        );
    }
    definition.extension.as_mut().unwrap()["steps"][2]["config"]["binding_revision"] = json!(0);
    assert!(definition.projection().is_err());
}

#[test]
fn only_registered_canonical_oidc_graph_is_admitted() {
    let (definition, binding, _) = fixture();
    binding.validate_selection(ORG, APP, &definition).unwrap();
    assert_eq!(
        definition.projection().unwrap().flow_category,
        crate::FlowCategory::Verification
    );
    for mutation in ["unknown", "approval", "condition", "extra-step"] {
        let mut input = definition_input();
        match mutation {
            "unknown" => input["extension"]["extension_uri"] = json!("urn:unregistered"),
            "approval" => input["extension"]["steps"][0]["action"] = json!("skip_approval"),
            "condition" => {
                input["extension"]["transitions"][0]["condition"] = json!({"skip": true})
            }
            _ => input["extension"]["steps"]
                .as_array_mut()
                .unwrap()
                .push(json!({"step_id":"extra", "action":"notify"})),
        }
        assert!(
            crate::parse_request::<crate::CreateFlowDefinitionRequest>(input).is_err(),
            "{mutation}"
        );
    }
    for mutation in [
        "version",
        "tenant",
        "hook",
        "policy",
        "paused",
        "materialized-step",
    ] {
        let mut changed = definition.clone();
        match mutation {
            "version" => changed.version += 1,
            "tenant" => changed.organization_id = "00000000-0000-0000-0000-000000000002".into(),
            "hook" => {
                changed.hooks.insert("before".into(), vec![json!({})]);
            }
            "policy" => changed.presentation_policy_id = Some("ignored-policy".into()),
            "paused" => changed.status = DefinitionStatus::Draft,
            _ => changed.steps[0]["config"]["protocol_step"] = json!("skip_authentication"),
        }
        assert!(
            binding.validate_selection(ORG, APP, &changed).is_err(),
            "{mutation}"
        );
    }
}

#[test]
fn provider_alias_and_admission_are_bound_to_the_organization_and_client() {
    let (definition, binding, mut input) = fixture();
    let mut configuration = binding.oidc.clone().unwrap();
    configuration.identity_provider = Some(format!("org-{ORG}-enterprise"));
    configuration.validate(ORG).unwrap();
    for alias in [
        "enterprise".to_owned(),
        "org-00000000-0000-0000-0000-000000000002-enterprise".into(),
        format!("org-{ORG}-../other"),
    ] {
        configuration.identity_provider = Some(alias);
        assert!(configuration.validate(ORG).is_err());
    }
    input.client_id = "another-client".into();
    assert!(prepare_oidc_start(&binding, &definition, &input, OffsetDateTime::now_utc()).is_err());
    input.client_id = CLIENT.into();
    input.application_id = "another-application".into();
    assert!(prepare_oidc_start(&binding, &definition, &input, OffsetDateTime::now_utc()).is_err());
    assert!(crate::start_instance_record(
        &definition,
        StartFlowRequest {
            organization_id: ORG.into(),
            flow_definition_id: definition.id.clone(),
            subject_id: None,
            subject_type: "principal".into(),
            external_reference: None,
            initial_context: json!({}),
        },
        "public-caller",
        OffsetDateTime::now_utc()
    )
    .is_err());
}

#[test]
fn completion_preserves_real_flow_progress_and_rejects_replay_expiry_and_wrong_session() {
    let (definition, binding, input) = fixture();
    let now = OffsetDateTime::now_utc();
    let instance = prepare_oidc_start(&binding, &definition, &input, now).unwrap();
    assert_eq!(
        instance.context[OIDC_CONTEXT].get("consumed_at"),
        Some(&Value::Null)
    );
    let mut omitted_consumption = instance.clone();
    omitted_consumption.context[OIDC_CONTEXT]
        .as_object_mut()
        .unwrap()
        .remove("consumed_at");
    assert!(OidcAdmission::from_instance(&omitted_consumption)
        .unwrap()
        .consumed_at
        .is_none());
    let mut complete = CompleteOidcAuthentication {
        instance_id: instance.id.clone(),
        authentication_session_id: input.authentication_session_id.clone(),
        subject: SUBJECT.into(),
    };
    let completed = complete_oidc_instance(&definition, &instance, &complete, now).unwrap();
    assert_eq!(completed.status, FlowInstanceStatus::Completed);
    assert_eq!(completed.subject_id.as_deref(), Some(SUBJECT));
    assert_eq!(completed.step_history.len(), 2);
    assert_eq!(
        complete_oidc_instance(&definition, &completed, &complete, now).unwrap(),
        completed
    );
    let mut consumed = completed.clone();
    let mut admission = OidcAdmission::from_instance(&consumed).unwrap();
    admission.consumed_at = Some(now);
    consumed.context[OIDC_CONTEXT] = json!(admission);
    assert!(consumed.context[OIDC_CONTEXT]["consumed_at"]
        .as_str()
        .unwrap()
        .ends_with('Z'));
    assert_eq!(
        OidcAdmission::from_instance(&consumed).unwrap().consumed_at,
        Some(now)
    );
    assert!(complete_oidc_instance(&definition, &consumed, &complete, now).is_err());
    assert!(complete_oidc_instance(
        &definition,
        &instance,
        &complete,
        instance.expires_at.unwrap()
    )
    .is_err());
    assert!(complete_oidc_instance(
        &definition,
        &instance,
        &complete,
        now + Duration::seconds(901)
    )
    .is_err());
    complete.authentication_session_id = "wrong-authentication-session".into();
    assert!(complete_oidc_instance(&definition, &instance, &complete, now).is_err());
    let projected = serde_json::to_string(&instance.projection().unwrap()).unwrap();
    for secret in [
        input.nonce,
        input.authentication_session_id,
        OIDC_CONTEXT.into(),
    ] {
        assert!(!projected.contains(&secret));
    }
}

#[test]
fn revised_disabled_or_retargeted_bindings_revoke_an_admitted_outcome() {
    let (definition, binding, input) = fixture();
    let instance =
        prepare_oidc_start(&binding, &definition, &input, OffsetDateTime::now_utc()).unwrap();
    let admission = OidcAdmission::from_instance(&instance).unwrap();
    for mutation in ["disabled", "revision", "provider", "client", "application"] {
        let mut changed = binding.clone();
        match mutation {
            "disabled" => changed.enabled = false,
            "revision" => changed.revision += 1,
            "provider" => {
                changed.oidc.as_mut().unwrap().identity_provider =
                    Some(format!("org-{ORG}-different"))
            }
            "client" => changed.oidc.as_mut().unwrap().client_id = "different".into(),
            _ => changed.application_id = "different".into(),
        }
        assert!(
            changed
                .validate_selection(ORG, APP, &definition)
                .and_then(|()| admission.validate_binding(&instance, &changed))
                .is_err(),
            "{mutation}"
        );
    }
}

struct Members(AtomicBool);

struct DelayedMember;

#[async_trait]
impl TenantMembershipProvider for DelayedMember {
    async fn membership(
        &self,
        principal: &str,
        tenant: &str,
    ) -> Result<Option<TenantMembership>, SecurityError> {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        Members(AtomicBool::new(true))
            .membership(principal, tenant)
            .await
    }
}

#[async_trait]
impl TenantMembershipProvider for Members {
    async fn membership(
        &self,
        principal: &str,
        tenant: &str,
    ) -> Result<Option<TenantMembership>, SecurityError> {
        Ok(
            (principal == SUBJECT && tenant == ORG).then(|| TenantMembership {
                principal_id: principal.into(),
                tenant_id: tenant.into(),
                status: if self.0.load(Ordering::SeqCst) {
                    "active"
                } else {
                    "inactive"
                }
                .into(),
                role_names: ["member".into()].into_iter().collect(),
                permissions: BTreeSet::new(),
                is_owner: false,
            }),
        )
    }
}

#[tokio::test]
async fn bridge_requires_an_exact_existing_active_member() {
    let members = Arc::new(Members(AtomicBool::new(true)));
    let providers = crate::FlowProviderRegistry {
        tenant_membership: Some(members.clone()),
        ..Default::default()
    };
    require_active_member(&providers, ORG, SUBJECT)
        .await
        .unwrap();
    assert!(require_active_member(&providers, ORG, "unknown-user")
        .await
        .is_err());
    assert!(require_active_member(&providers, "other-org", SUBJECT)
        .await
        .is_err());
    members.0.store(false, Ordering::SeqCst);
    assert!(require_active_member(&providers, ORG, SUBJECT)
        .await
        .is_err());
}

fn http_state() -> FlowHttpState {
    FlowHttpState {
        service_authenticator: Some(Arc::new(
            mmf_security::ServiceTokenAuthenticator::new(
                Some("gateway-token-0123456789abcdef012345".into()),
                true,
            )
            .unwrap(),
        )),
        issuance_prerequisite_authenticator: None,
        repository: crate::PostgresFlowRepository::new(
            PgPoolOptions::new()
                .connect_lazy("postgres://localhost:1/unreachable")
                .unwrap(),
        ),
        providers: Arc::new(crate::FlowProviderRegistry::default()),
        public_base_url: "https://gateway.example".into(),
        verification: crate::FlowHttpVerificationOptions::default(),
        application_approval: crate::FlowHttpApplicationApprovalOptions::default(),
    }
}

#[tokio::test]
async fn bridge_is_absent_from_plaintext_and_requires_its_dedicated_single_token() {
    let payload = json!({"organization_id": ORG, "application_id":APP, "client_id":CLIENT,
        "authentication_session_id":"authentication-session-123", "nonce":"nonce-123456789012345678"}).to_string();
    let request = |tokens: &[&str]| {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/internal/v1/authentication/oidc/start")
            .header("content-type", "application/json");
        for token in tokens {
            builder = builder.header("x-service-token", *token);
        }
        builder.body(Body::from(payload.clone())).unwrap()
    };
    assert_eq!(
        crate::flow_read_router(http_state())
            .oneshot(request(&[TOKEN]))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        flow_oidc_authority_router(http_state(), None)
            .oneshot(request(&[TOKEN]))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let router = flow_oidc_authority_router(http_state(), Some(TOKEN.into()));
    for tokens in [
        vec![],
        vec!["wrong"],
        vec!["gateway-token-0123456789abcdef012345"],
        vec![TOKEN, TOKEN],
    ] {
        assert_eq!(
            router
                .clone()
                .oneshot(request(&tokens))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn postgres_oidc_admission_completion_and_consumption_are_atomic(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Ok(database_url) = std::env::var("FLOW_POSTGRES_TEST_URL") else {
        eprintln!(
            "FLOW_POSTGRES_TEST_URL is not configured; managed OIDC PostgreSQL contract skipped"
        );
        return Ok(());
    };
    let options = PgConnectOptions::from_str(&database_url)?;
    assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
    assert_eq!(options.get_database(), Some("marty_atomic_test"));
    let _lock = crate::test_flow_schema::lock_shared_test_schemas(&options).await?;
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect_with(options)
        .await?;
    sqlx::raw_sql("DROP SCHEMA IF EXISTS flow_service CASCADE; DROP SCHEMA IF EXISTS deployment_profile_service CASCADE; CREATE SCHEMA deployment_profile_service; CREATE TABLE deployment_profile_service.deployment_profiles (id text PRIMARY KEY, organization_id text NOT NULL, enabled_flow_ids jsonb NOT NULL DEFAULT '[]'::jsonb);").execute(&pool).await?;
    crate::migrate_flow_schema(&pool).await?;
    crate::validate_flow_schema(&pool).await?;
    let repository = crate::PostgresFlowRepository::new(pool);
    let (definition, binding, input) = fixture();
    repository.save_definition(&definition).await?;
    assert!(
        repository
            .save_application_flow_binding(&binding, 0)
            .await?
    );
    let instance = prepare_oidc_start(&binding, &definition, &input, OffsetDateTime::now_utc())?;
    let duplicate = prepare_oidc_start(&binding, &definition, &input, OffsetDateTime::now_utc())?;
    // Keep both SQLx futures off the test thread stack while polling them concurrently.
    let (left, right) = tokio::join!(
        Box::pin(repository.save_oidc_start(&binding, &instance)),
        Box::pin(repository.save_oidc_start(&binding, &duplicate))
    );
    let left = left?;
    assert_ne!(left, right?);
    let instance = if left { instance } else { duplicate };
    assert!(repository.save_instance(&instance).await.is_err());
    assert!(repository
        .compare_and_swap_instance(&instance, instance.status, instance.updated_at)
        .await
        .is_err());
    assert!(repository
        .save_started_instance(&instance, None)
        .await
        .is_err());
    let mut forged = instance.clone();
    forged.context.as_object_mut().unwrap().remove(OIDC_CONTEXT);
    forged.status = FlowInstanceStatus::Completed;
    forged.updated_at += Duration::seconds(1);
    assert!(!repository.save_instance(&forged).await?);
    assert!(
        !repository
            .compare_and_swap_instance(&forged, instance.status, instance.updated_at)
            .await?
    );
    let members = Arc::new(Members(AtomicBool::new(true)));
    let providers = crate::FlowProviderRegistry {
        tenant_membership: Some(members.clone()),
        ..Default::default()
    };
    let completion = CompleteOidcAuthentication {
        instance_id: instance.id.clone(),
        authentication_session_id: input.authentication_session_id,
        subject: SUBJECT.into(),
    };
    members.0.store(false, Ordering::SeqCst);
    assert!(repository
        .complete_oidc_authentication(&providers, &completion)
        .await
        .is_err());
    members.0.store(true, Ordering::SeqCst);
    let (left, right) = tokio::join!(
        Box::pin(repository.complete_oidc_authentication(&providers, &completion)),
        Box::pin(repository.complete_oidc_authentication(&providers, &completion))
    );
    left?;
    right?;
    let completed = repository.instance(&instance.id).await?.unwrap();
    assert_eq!(completed.step_history.len(), 2);
    assert!(repository
        .complete_oidc_authentication(&providers, &completion)
        .await
        .is_ok());
    assert_eq!(repository.instance(&instance.id).await?.unwrap(), completed);
    members.0.store(false, Ordering::SeqCst);
    assert!(repository
        .complete_oidc_authentication(&providers, &completion)
        .await
        .is_err());
    members.0.store(true, Ordering::SeqCst);
    let mut consume = crate::flow_proto::ConsumeBoundOidcAuthenticationRequest {
        organization_id: ORG.into(),
        application_id: APP.into(),
        client_id: CLIENT.into(),
        nonce: input.nonce,
        subject: SUBJECT.into(),
        assurance_evidence: None,
    };
    consume.subject = "wrong-user".into();
    assert!(repository
        .consume_oidc_authentication(&consume)
        .await
        .is_err());
    consume.subject = SUBJECT.into();
    consume.organization_id = "other-organization".into();
    assert!(repository
        .consume_oidc_authentication(&consume)
        .await
        .is_err());
    consume.organization_id = ORG.into();
    consume.client_id = "wrong-client".into();
    assert!(repository
        .consume_oidc_authentication(&consume)
        .await
        .is_err());
    consume.client_id = CLIENT.into();
    let (left, right) = tokio::join!(
        Box::pin(repository.consume_oidc_authentication(&consume)),
        Box::pin(repository.consume_oidc_authentication(&consume))
    );
    assert_ne!(left.is_ok(), right.is_ok());
    let result = left.or(right)?;
    assert_eq!(result.instance_id, instance.id);
    assert_eq!(result.flow_definition_version, definition.version);
    let local_check = crate::flow_proto::ValidateBoundOidcAuthenticationRequest {
        authentication: Some(result.clone()),
        client_id: CLIENT.into(),
        external_issuer: String::new(),
    };
    assert!(
        repository
            .validate_bound_oidc_authentication(&local_check)
            .await?
    );
    let mut wrong_client = local_check.clone();
    wrong_client.client_id = "other-client".into();
    assert!(
        !repository
            .validate_bound_oidc_authentication(&wrong_client)
            .await?
    );
    let mut wrong_version = local_check.clone();
    wrong_version
        .authentication
        .as_mut()
        .unwrap()
        .flow_definition_version += 1;
    assert!(
        !repository
            .validate_bound_oidc_authentication(&wrong_version)
            .await?
    );
    assert!(repository
        .consume_oidc_authentication(&consume)
        .await
        .is_err());
    assert!(repository
        .complete_oidc_authentication(&providers, &completion)
        .await
        .is_err());
    let mut expires_during_lookup = fixture().2;
    expires_during_lookup.nonce.push_str("-expiry");
    expires_during_lookup
        .authentication_session_id
        .push_str("-expiry");
    let mut expiring = prepare_oidc_start(
        &binding,
        &definition,
        &expires_during_lookup,
        OffsetDateTime::now_utc(),
    )?;
    expiring.expires_at = Some(OffsetDateTime::now_utc() + Duration::milliseconds(100));
    assert!(repository.save_oidc_start(&binding, &expiring).await?);
    let delayed = crate::FlowProviderRegistry {
        tenant_membership: Some(Arc::new(DelayedMember)),
        ..Default::default()
    };
    let expiring_completion = CompleteOidcAuthentication {
        instance_id: expiring.id.clone(),
        authentication_session_id: expires_during_lookup.authentication_session_id,
        subject: SUBJECT.into(),
    };
    assert!(repository
        .complete_oidc_authentication(&delayed, &expiring_completion)
        .await
        .is_err());
    assert_eq!(
        repository.instance(&expiring.id).await?.unwrap().status,
        FlowInstanceStatus::InProgress
    );
    // Reuse the same persisted binding, membership provider and Flow graph
    // with an external issuer. The Keycloak bridge and old consume RPC
    // must not complete or consume this admission.
    let issuer = "https://project.supabase.invalid/auth/v1";
    let mut binding = repository
        .application_flow_binding(ORG, APP)
        .await?
        .unwrap();
    binding.revision += 1;
    binding.oidc.as_mut().unwrap().external_issuer = Some(issuer.into());
    let digest = configuration_digest(&binding.definition, APP, binding.oidc.as_ref().unwrap())?;
    binding.policy_configuration_digest = digest.clone();
    binding.dependency_configuration_digest = digest;
    assert!(
        repository
            .save_application_flow_binding(&binding, 1)
            .await?
    );
    assert!(
        !repository
            .validate_bound_oidc_authentication(&local_check)
            .await?
    );
    let start = crate::flow_proto::StartBoundExternalOidcAuthenticationRequest {
        organization_id: ORG.into(),
        application_id: APP.into(),
        client_id: CLIENT.into(),
        issuer: issuer.into(),
        authentication_session_id: "external-authentication-session".into(),
        nonce: "external-authentication-nonce".into(),
    };
    let admitted = repository
        .start_external_oidc_authentication(&start)
        .await?;
    assert!(repository
        .start_external_oidc_authentication(&start)
        .await
        .is_err());
    let legacy = CompleteOidcAuthentication {
        instance_id: admitted.instance_id.clone(),
        authentication_session_id: start.authentication_session_id.clone(),
        subject: SUBJECT.into(),
    };
    assert!(repository
        .complete_oidc_authentication(&providers, &legacy)
        .await
        .is_err());
    let mut finish = crate::flow_proto::CompleteBoundExternalOidcAuthenticationRequest {
        instance_id: admitted.instance_id.clone(),
        organization_id: start.organization_id,
        application_id: start.application_id,
        client_id: start.client_id,
        issuer: start.issuer,
        authentication_session_id: start.authentication_session_id,
        nonce: start.nonce,
        external_subject: "different-provider-subject".into(),
        principal_id: SUBJECT.into(),
        assurance_evidence: None,
    };
    finish.nonce.push_str("-wrong");
    assert!(repository
        .complete_external_oidc_authentication(&providers, &finish)
        .await
        .is_err());
    finish.nonce = "external-authentication-nonce".into();
    members.0.store(false, Ordering::SeqCst);
    assert!(repository
        .complete_external_oidc_authentication(&providers, &finish)
        .await
        .is_err());
    members.0.store(true, Ordering::SeqCst);
    let (left, right) = tokio::join!(
        Box::pin(repository.complete_external_oidc_authentication(&providers, &finish)),
        Box::pin(repository.complete_external_oidc_authentication(&providers, &finish))
    );
    assert_ne!(left.is_ok(), right.is_ok());
    let completed = left.or(right)?;
    assert_eq!(completed.instance_id, admitted.instance_id);
    let instance = repository.instance(&admitted.instance_id).await?.unwrap();
    assert_eq!(instance.status, FlowInstanceStatus::Completed);
    assert_eq!(instance.subject_id.as_deref(), Some(SUBJECT));
    let admission = OidcAdmission::from_instance(&instance)?;
    assert!(admission.consumed_at.is_some());
    assert!(admission.external_subject_digest.is_some());
    let check = crate::flow_proto::ValidateBoundOidcAuthenticationRequest {
        authentication: Some(completed),
        client_id: CLIENT.into(),
        external_issuer: issuer.into(),
    };
    assert!(
        repository
            .validate_bound_oidc_authentication(&check)
            .await?
    );
    let mut wrong_issuer = check.clone();
    wrong_issuer.external_issuer = "https://other.invalid".into();
    assert!(
        !repository
            .validate_bound_oidc_authentication(&wrong_issuer)
            .await?
    );
    // Validation is read-only; the consumed admission must remain unchanged.
    assert_eq!(repository.instance(&instance.id).await?.unwrap(), instance);
    let mut disabled = binding.clone();
    disabled.enabled = false;
    disabled.revision += 1;
    disabled.updated_at = OffsetDateTime::now_utc();
    assert!(
        repository
            .save_application_flow_binding(&disabled, binding.revision)
            .await?
    );
    assert!(
        !repository
            .validate_bound_oidc_authentication(&check)
            .await?
    );
    Ok(())
}

#[test]
fn external_provider_selection_is_exact_and_cannot_use_keycloak_admission() {
    let (definition, mut binding, input) = fixture();
    let issuer = "https://project.supabase.invalid/auth/v1";
    let config = binding.oidc.as_mut().unwrap();
    config.external_issuer = Some(issuer.into());
    let digest = configuration_digest(&binding.definition, APP, config).unwrap();
    binding.policy_configuration_digest = digest.clone();
    binding.dependency_configuration_digest = digest;
    assert!(prepare_oidc_start(&binding, &definition, &input, OffsetDateTime::now_utc()).is_err());
    assert!(prepare_oidc_start_for(
        &binding,
        &definition,
        &input,
        Some("https://foreign.invalid"),
        OffsetDateTime::now_utc()
    )
    .is_err());
    let instance = prepare_oidc_start_for(
        &binding,
        &definition,
        &input,
        Some(issuer),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    assert_eq!(
        OidcAdmission::from_instance(&instance)
            .unwrap()
            .external_issuer
            .as_deref(),
        Some(issuer)
    );
    for invalid in [
        "http://project.supabase.invalid/auth/v1",
        "https://user@project.supabase.invalid/auth/v1",
        "https://project.supabase.invalid/auth/v1?client_id=other",
        "https://project.supabase.invalid/auth/v1#fragment",
    ] {
        let mut configuration = binding.oidc.clone().unwrap();
        configuration.external_issuer = Some(invalid.into());
        assert!(configuration.validate(ORG).is_err());
    }
    let mut mixed = binding.oidc.clone().unwrap();
    mixed.identity_provider = Some(format!("org-{ORG}-broker"));
    assert!(mixed.validate(ORG).is_err());
}
