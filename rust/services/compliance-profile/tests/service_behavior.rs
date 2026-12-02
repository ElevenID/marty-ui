use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use marty_compliance_profile::{
    compliance_router, system_profiles, ComplianceError, ComplianceHttpState, ComplianceProfile,
    ComplianceRepository, ComplianceService, CreateComplianceProfileRequest,
    MemoryComplianceRepository, PostgresComplianceRepository, UpdateComplianceProfileRequest,
};
use mmf_security::{SecurityError, TenantMembership, TenantMembershipProvider};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::{collections::BTreeSet, sync::Arc};
use time::OffsetDateTime;
use tower::ServiceExt;

#[tokio::test]
async fn existing_human_membership_authorization_remains_independent_of_gateway_key_assertions() {
    let (service, repository) = harness();
    let profile = ComplianceProfile::new(request(), OffsetDateTime::now_utc()).unwrap();
    let id = profile.id.clone();
    repository.save(profile).await.unwrap();
    let app = compliance_router(
        ComplianceHttpState::new(service)
            .with_service_token(Some("s".repeat(32)))
            .unwrap(),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/compliance-profiles/{id}"))
                .header("x-user-id", "user-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
#[derive(Clone)]
struct Memberships {
    permissions: BTreeSet<String>,
}
#[async_trait]
impl TenantMembershipProvider for Memberships {
    async fn membership(
        &self,
        p: &str,
        t: &str,
    ) -> Result<Option<TenantMembership>, SecurityError> {
        Ok(Some(TenantMembership {
            principal_id: p.into(),
            tenant_id: t.into(),
            status: "active".into(),
            role_names: BTreeSet::new(),
            permissions: self.permissions.clone(),
            is_owner: false,
        }))
    }
}
fn permissions() -> BTreeSet<String> {
    [
        "compliance-profile:create",
        "compliance-profile:view",
        "compliance-profile:edit",
        "compliance-profile:activate",
        "compliance-profile:suspend",
        "compliance-profile:delete",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
fn harness() -> (Arc<ComplianceService>, Arc<dyn ComplianceRepository>) {
    let r: Arc<dyn ComplianceRepository> = Arc::new(MemoryComplianceRepository::new());
    (
        Arc::new(ComplianceService::new(
            r.clone(),
            Arc::new(Memberships {
                permissions: permissions(),
            }),
        )),
        r,
    )
}
fn request() -> CreateComplianceProfileRequest {
    serde_json::from_value(json!({"organization_id":"org-1","name":"Enterprise SD-JWT VC","description":"Enterprise issuance baseline","compliance_code":"ENTERPRISE_VC","credential_format":"sd_jwt_vc","issuance_protocol":"OID4VCI_PRE_AUTH","issuer_artifact_requirements":{"requires_did":true,"requires_jwk":true,"recommended_algorithms":["ES256"]},"verification_policy_set_id":"policy-set-1","trust_profile_constraints":{"compatible_profile_types":["CUSTOM"],"required_source_types":["TRUST_LIST"],"required_formats":["SD_JWT_VC"]},"api_surface":[{"rel":"issuer","path_template":"/.well-known/openid-credential-issuer","auth_required":false}],"frameworks":["GDPR"],"data_retention":{"retention_period":"1_year","retain_metadata_only":true,"anonymize_after_days":30},"consent_requirement":{"consent_type":"explicit","consent_text":"Consent","consent_version":"2.0"},"audit_configuration":{"audit_level":"detailed","retention_days":730},"data_minimization_rules":[{"description":"Protect email","applies_to_claims":["email"],"action":"hash","parameters":{"algorithm":"sha256"}}],"jurisdictional_constraints":[{"name":"EU","allowed_countries":["DE","FR"],"data_residency_required":true,"allowed_data_regions":["eu"]}],"age_verification":{"enabled":true,"minimum_age":21,"verification_method":"derived"}})).unwrap()
}

#[tokio::test]
async fn gateway_api_key_metadata_edits_preserve_hidden_rules_and_require_scoped_service_auth() {
    const ORG: &str = "20000000-0000-4000-8000-000000000001";
    const OTHER: &str = "20000000-0000-4000-8000-000000000002";
    const KEY: &str = "10000000-0000-4000-8000-000000000001";
    let repository: Arc<dyn ComplianceRepository> = Arc::new(MemoryComplianceRepository::new());
    let service = Arc::new(ComplianceService::new(
        repository.clone(),
        Arc::new(Memberships {
            permissions: BTreeSet::new(),
        }),
    ));
    let mut input = request();
    input.organization_id = Some(ORG.into());
    let profile = ComplianceProfile::new(input, OffsetDateTime::now_utc()).unwrap();
    let id = profile.id.clone();
    let mut before = serde_json::to_value(&profile).unwrap();
    repository.save(profile).await.unwrap();
    let token = "s".repeat(32);
    let app = compliance_router(
        ComplianceHttpState::new(service)
            .with_service_token(Some(token.clone()))
            .unwrap(),
    );
    for (method, scopes, organization, supplied_token, expected) in [
        (
            "GET",
            "compliance:read",
            ORG,
            token.as_str(),
            StatusCode::OK,
        ),
        ("GET", "compliance:read", ORG, "", StatusCode::UNAUTHORIZED),
        (
            "GET",
            "compliance:read",
            ORG,
            "wrong-token",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "GET",
            "compliance:read",
            OTHER,
            token.as_str(),
            StatusCode::FORBIDDEN,
        ),
        (
            "GET",
            "flows:read",
            ORG,
            token.as_str(),
            StatusCode::FORBIDDEN,
        ),
        (
            "PATCH",
            "compliance:read",
            ORG,
            token.as_str(),
            StatusCode::FORBIDDEN,
        ),
        (
            "PATCH",
            "compliance:write",
            OTHER,
            token.as_str(),
            StatusCode::FORBIDDEN,
        ),
        (
            "PATCH",
            "compliance:write",
            ORG,
            token.as_str(),
            StatusCode::OK,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(format!("/v1/compliance-profiles/{id}"))
                    .header("content-type", "application/json")
                    .header("x-service-token", supplied_token)
                    .header("x-api-key-id", KEY)
                    .header("x-api-key-scopes", scopes)
                    .header("x-organization-id", organization)
                    .body(Body::from(if method == "PATCH" {
                        r#"{"description":"Scoped key metadata edit"}"#
                    } else {
                        ""
                    }))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            expected,
            "{method} {scopes} {organization}"
        );
    }
    let stored = repository.get(&id).await.unwrap().unwrap();
    assert_eq!(
        stored.description.as_deref(),
        Some("Scoped key metadata edit")
    );
    let mut after = serde_json::to_value(stored).unwrap();
    for value in [&mut before, &mut after] {
        value.as_object_mut().unwrap().remove("description");
        value.as_object_mut().unwrap().remove("updated_at");
    }
    assert_eq!(after, before);
}

#[tokio::test]
async fn compliance_owner_projection_preserves_explicit_system_shape_without_exposing_profile_rules(
) {
    let (service, repository) = harness();
    let preset = system_profiles().remove(0);
    let id = preset.id.clone();
    repository.save(preset).await.unwrap();
    let token = "s".repeat(32);
    let app = compliance_router(
        ComplianceHttpState::new(service)
            .with_service_token(Some(token.clone()))
            .unwrap(),
    );
    for (supplied, expected) in [
        ("", StatusCode::UNAUTHORIZED),
        ("wrong", StatusCode::UNAUTHORIZED),
        (token.as_str(), StatusCode::OK),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/internal/v1/resource-owners/compliance-profiles/{id}"
                    ))
                    .header("x-service-token", supplied)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            let value: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap())
                    .unwrap();
            assert_eq!(
                value,
                json!({"id":id,"organization_id":null,"is_system":true})
            );
        }
    }
    let response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/v1/compliance-profiles/{id}"))
                .header("content-type", "application/json")
                .header("x-service-token", token)
                .header("x-api-key-id", "10000000-0000-4000-8000-000000000001")
                .header("x-organization-id", "20000000-0000-4000-8000-000000000001")
                .header("x-api-key-scopes", "admin:full")
                .body(Body::from(r#"{"description":"Forbidden system edit"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn repositories_reject_private_rule_parameters_before_database_access() {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://localhost:1/compliance_profile_test")
        .unwrap();
    let postgres = PostgresComplianceRepository::new(pool);
    let memory = MemoryComplianceRepository::new();
    let mut profile = ComplianceProfile::new(request(), OffsetDateTime::now_utc()).unwrap();
    profile.data_minimization_rules[0].parameters.insert(
        "issuer".into(),
        json!({"private_jwk":{"kty":"EC","d":"secret"}}),
    );
    for repository in [&postgres as &dyn ComplianceRepository, &memory] {
        assert!(matches!(
            repository.save(profile.clone()).await,
            Err(ComplianceError::BadRequest(_))
        ));
    }
    profile.data_minimization_rules[0]
        .parameters
        .insert("issuer".into(), json!({"key_reference":"transit/issuer/1"}));
    memory.save(profile).await.unwrap();
}

#[tokio::test]
async fn postgres_preserves_profile_timestamp_columns_and_retained_json() {
    let Ok(database_url) = std::env::var("COMPLIANCE_PROFILE_POSTGRES_TEST_URL") else {
        return;
    };
    assert!(url::Url::parse(&database_url)
        .unwrap()
        .path()
        .ends_with("_test"));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .unwrap();
    marty_compliance_profile::run_migrations(&pool)
        .await
        .unwrap();
    let repository = PostgresComplianceRepository::new(pool.clone());
    let timestamp = OffsetDateTime::parse(
        "2026-11-21T17:00:00.123400+02:00",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let profile = ComplianceProfile::new(request(), timestamp).unwrap();
    let id = profile.id.clone();
    repository.save(profile).await.unwrap();
    let retained = repository.get(&id).await.unwrap().unwrap();
    assert_eq!(retained.created_at, timestamp);
    assert_eq!(retained.updated_at, timestamp);
    assert_eq!(
        retained.response().updated_at,
        "2026-11-21T15:00:00.123400+00:00"
    );
    let (stored_at, json_at): (OffsetDateTime, String) = sqlx::query_as(
        "SELECT updated_at, payload->>'updated_at' FROM compliance_profile_service.profiles WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_at, timestamp);
    assert_eq!(json_at, "2026-11-21T15:00:00.123400Z");
    pool.close().await;
}
#[tokio::test]
async fn language_neutral_contract_freezes_all_routes_and_policy_sections() {
    let c: Value = serde_json::from_str(include_str!(
        "../../../../contracts/compliance-profile-service-behavior.json"
    ))
    .unwrap();
    assert_eq!(c["routes"].as_array().unwrap().len(), 8);
    assert_eq!(c["policy_sections"].as_array().unwrap().len(), 7);
    assert_eq!(c["system_profile_codes"].as_array().unwrap().len(), 5);
}
#[tokio::test]
async fn all_intended_policy_fields_round_trip_but_public_projection_stays_protocol_scoped() {
    let (s, r) = harness();
    let response = s.create(request(), "user-1").await.unwrap();
    assert_eq!(response.credential_format, "SD_JWT_VC");
    assert_eq!(
        response.trust_profile_constraints.required_formats,
        ["SD_JWT_VC"]
    );
    let stored = r.get(&response.id).await.unwrap().unwrap();
    assert_eq!(stored.frameworks, ["GDPR"]);
    assert_eq!(stored.data_retention.anonymize_after_days, Some(30));
    assert_eq!(stored.consent_requirement.consent_version, "2.0");
    assert_eq!(stored.audit_configuration.retention_days, 730);
    assert_eq!(
        stored.data_minimization_rules[0].parameters["algorithm"],
        "sha256"
    );
    assert_eq!(
        stored.jurisdictional_constraints[0].allowed_countries,
        ["DE", "FR"]
    );
    assert_eq!(stored.age_verification.minimum_age, 21);
    let public = serde_json::to_value(response).unwrap();
    for private in [
        "frameworks",
        "data_retention",
        "consent_requirement",
        "audit_configuration",
        "data_minimization_rules",
        "jurisdictional_constraints",
        "age_verification",
    ] {
        assert!(public.get(private).is_none());
    }
}
#[tokio::test]
async fn complete_update_and_lifecycle_are_durable() {
    let (s, r) = harness();
    let p = s.create(request(), "user-1").await.unwrap();
    let u:UpdateComplianceProfileRequest=serde_json::from_value(json!({"credential_format":"MDOC","frameworks":["AAMVA"],"data_retention":{"retention_period":"session"},"consent_requirement":{"consent_type":"none"},"audit_configuration":{"audit_level":"forensic","retention_days":2555},"data_minimization_rules":[],"jurisdictional_constraints":[],"age_verification":{"enabled":false,"minimum_age":18}})).unwrap();
    s.update(&p.id, u, "user-1").await.unwrap();
    s.activate(&p.id, "user-1").await.unwrap();
    let stored = r.get(&p.id).await.unwrap().unwrap();
    assert_eq!(stored.credential_format.canonical(), "MDOC");
    assert_eq!(format!("{:?}", stored.status), "Active");
    s.suspend(&p.id, "user-1").await.unwrap();
    s.delete(&p.id, "user-1").await.unwrap();
    assert!(r.get(&p.id).await.unwrap().is_none());
}
#[tokio::test]
async fn canonical_system_catalog_is_public_discoverable_and_immutable() {
    let (s, r) = harness();
    for p in system_profiles() {
        r.save(p).await.unwrap();
    }
    let values = s.discoverable().await.unwrap();
    assert_eq!(
        values
            .iter()
            .filter_map(|p| p.compliance_code.as_deref())
            .collect::<Vec<_>>(),
        [
            "OID4VC",
            "ISO_18013_5",
            "OPEN_BADGES_3",
            "ICAO_VDS_NC",
            "ICAO_EMRTD"
        ]
    );
    let passport = s
        .get("10000000-0000-0000-0000-000000000005", "user-1")
        .await
        .unwrap();
    assert_eq!(passport.compliance_code.as_deref(), Some("ICAO_EMRTD"));
    assert_eq!(passport.credential_format, "ICAO_EMRTD");
    assert_eq!(
        passport.issuance_protocol,
        Some(marty_compliance_profile::IssuanceProtocol::PhysicalDocument)
    );
    let id = &values[0].id;
    assert!(matches!(
        s.update(id, UpdateComplianceProfileRequest::default(), "user-1")
            .await,
        Err(ComplianceError::Forbidden(_))
    ));
    assert!(matches!(
        s.delete(id, "user-1").await,
        Err(ComplianceError::Forbidden(_))
    ));
}
#[tokio::test]
async fn system_profile_creation_and_invalid_policy_values_fail_closed() {
    let (s, _) = harness();
    let mut raw = serde_json::to_value(request()).unwrap();
    raw["is_system"] = json!(true);
    raw["organization_id"] = Value::Null;
    let r: CreateComplianceProfileRequest = serde_json::from_value(raw).unwrap();
    assert!(matches!(
        s.create(r, "user-1").await,
        Err(ComplianceError::BadRequest(_))
    ));
    let mut raw = serde_json::to_value(request()).unwrap();
    raw["age_verification"]["minimum_age"] = json!(151);
    let r: CreateComplianceProfileRequest = serde_json::from_value(raw).unwrap();
    assert!(matches!(
        s.create(r, "user-1").await,
        Err(ComplianceError::BadRequest(_))
    ));
}
#[tokio::test]
async fn exact_tenant_permissions_and_identity_are_required() {
    let r: Arc<dyn ComplianceRepository> = Arc::new(MemoryComplianceRepository::new());
    let s = ComplianceService::new(
        r,
        Arc::new(Memberships {
            permissions: BTreeSet::from(["compliance-profile:view".into()]),
        }),
    );
    assert!(matches!(
        s.create(request(), "user-1").await,
        Err(ComplianceError::Forbidden(_))
    ));
    assert!(matches!(
        s.create(request(), "").await,
        Err(ComplianceError::Unauthorized(_))
    ));
}
#[tokio::test]
async fn http_surface_rejects_removed_fields_and_put_alias() {
    let (s, _) = harness();
    let app = compliance_router(ComplianceHttpState::new(s));
    let response=app.clone().oneshot(Request::builder().method("POST").uri("/v1/compliance-profiles").header("content-type","application/json").header("x-user-id","user-1").body(Body::from(json!({"organization_id":"org-1","name":"Legacy","default_verification_rules":{}}).to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/compliance-profiles/profile-1")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

async fn http_json(
    app: axum::Router,
    method: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .header("x-user-id", "user-1")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn actual_http_public_examples_and_sparse_edits_preserve_all_stored_policy() {
    let example: Value = serde_json::from_str(include_str!(
        "../../../../contracts/compliance-profile-http-examples.json"
    ))
    .unwrap();
    let (service, repository) = harness();
    let app = compliance_router(ComplianceHttpState::new(service));
    let (status, created) = http_json(
        app.clone(),
        "POST",
        "/v1/compliance-profiles",
        example["create"].clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mut expected = example["response"].clone();
    for field in ["id", "created_at", "updated_at"] {
        expected[field] = created[field].clone();
    }
    assert_eq!(
        created, expected,
        "The shared schema example must match actual native HTTP serialization"
    );
    let id = created["id"].as_str().unwrap();
    let path = format!("/v1/compliance-profiles/{id}");
    let original = serde_json::to_value(repository.get(id).await.unwrap().unwrap()).unwrap();
    let (status, edited) =
        http_json(app.clone(), "PATCH", &path, json!({"name":"Renamed only"})).await;
    assert_eq!(status, StatusCode::OK);
    expected["name"] = json!("Renamed only");
    expected["updated_at"] = edited["updated_at"].clone();
    assert_eq!(edited, expected);
    let saved = serde_json::to_value(repository.get(id).await.unwrap().unwrap()).unwrap();
    for (field, value) in original.as_object().unwrap() {
        if !["name", "updated_at"].contains(&field.as_str()) {
            assert_eq!(&saved[field], value, "Sparse edit changed {field}");
        }
    }
    let (status, read) = http_json(app.clone(), "GET", &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read, edited);
    let (status, _) = http_json(
        app.clone(),
        "PATCH",
        &path,
        json!({"name":"Must not persist", "age_verification":{"minimum_age":151}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::to_value(repository.get(id).await.unwrap().unwrap()).unwrap(),
        saved
    );
    let (status, active) =
        http_json(app.clone(), "POST", &format!("{path}/activate"), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(active["status"], "ACTIVE");
    let (status, suspended) =
        http_json(app.clone(), "POST", &format!("{path}/suspend"), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(suspended["status"], "SUSPENDED");
    let (status, removed) = http_json(app, "DELETE", &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(removed, json!({"success":true}));
    assert!(repository.get(id).await.unwrap().is_none());
}

#[tokio::test]
async fn native_readers_cannot_edit_or_transition_the_public_profile() {
    let (owner, repository) = harness();
    let created = owner.create(request(), "user-1").await.unwrap();
    let service = Arc::new(ComplianceService::new(
        repository.clone(),
        Arc::new(Memberships {
            permissions: BTreeSet::from(["compliance-profile:view".into()]),
        }),
    ));
    let app = compliance_router(ComplianceHttpState::new(service));
    let path = format!("/v1/compliance-profiles/{}", created.id);
    for (method, suffix, body) in [
        ("POST", "/activate", json!({})),
        ("POST", "/suspend", json!({})),
        ("PATCH", "", json!({"name":"Forbidden"})),
        ("DELETE", "", Value::Null),
    ] {
        assert_eq!(
            http_json(app.clone(), method, &format!("{path}{suffix}"), body)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        repository.get(&created.id).await.unwrap().unwrap().name,
        created.name
    );
}

fn schema_tracks_native_serialized_fields(value: &Value, schema: &Value) {
    if value.is_null() {
        return;
    }
    let schema = schema
        .get("anyOf")
        .and_then(Value::as_array)
        .and_then(|variants| variants.iter().find(|v| v["type"] != "null"))
        .unwrap_or(schema);
    if let (Some(object), Some(properties)) = (value.as_object(), schema["properties"].as_object())
    {
        assert_eq!(
            object.keys().collect::<BTreeSet<_>>(),
            properties.keys().collect::<BTreeSet<_>>(),
            "Native request/schema field drift"
        );
        for (key, member) in object {
            schema_tracks_native_serialized_fields(member, &properties[key]);
        }
    }
    if let Some(items) = value.as_array() {
        for item in items {
            schema_tracks_native_serialized_fields(item, &schema["items"]);
        }
    }
}
#[test]
fn public_request_schema_inventory_tracks_every_native_dto_and_nested_field() {
    let schemas: Value = serde_json::from_str(include_str!(
        "../../../../contracts/compliance-profile-http-schemas.json"
    ))
    .unwrap();
    schema_tracks_native_serialized_fields(
        &serde_json::to_value(request()).unwrap(),
        &schemas["runtime__compliance_profile_create_request"],
    );
    // Populate every nested update section using a native create serialization;
    // root-only schema checks would miss privacy and requirement DTO drift.
    let mut fields = serde_json::to_value(request()).unwrap();
    fields.as_object_mut().unwrap().remove("organization_id");
    fields.as_object_mut().unwrap().remove("system_profile");
    let update: UpdateComplianceProfileRequest = serde_json::from_value(fields).unwrap();
    schema_tracks_native_serialized_fields(
        &serde_json::to_value(update).unwrap(),
        &schemas["runtime__compliance_profile_update_request"],
    );
}

#[tokio::test]
async fn empty_and_invalid_machine_headers_never_fall_back_to_authorized_humans() {
    use axum::http::HeaderValue;
    let (service, repository) = harness();
    let profile = ComplianceProfile::new(request(), OffsetDateTime::now_utc()).unwrap();
    let id = profile.id.clone();
    repository.save(profile).await.unwrap();
    for configured in [false, true] {
        let app = compliance_router(
            ComplianceHttpState::new(service.clone())
                .with_service_token(configured.then(|| "s".repeat(32)))
                .unwrap(),
        );
        let human = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/compliance-profiles/{id}"))
                    .header("x-user-id", "user-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(human.status(), StatusCode::OK);
        for (name, value) in [
            ("x-api-key-id", HeaderValue::from_static("")),
            ("x-api-key-scopes", HeaderValue::from_static("")),
            ("x-api-key-id", HeaderValue::from_bytes(&[0xff]).unwrap()),
        ] {
            for credential in [None, Some("wrong".to_owned()), Some("s".repeat(32))] {
                let mut request = Request::builder()
                    .uri(format!("/v1/compliance-profiles/{id}"))
                    .header("x-user-id", "user-1")
                    .header(name, value.clone());
                if let Some(token) = credential.as_ref() {
                    request = request.header("x-service-token", token);
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
                let body: Value = serde_json::from_slice(&bytes).unwrap();
                let expected = if configured
                    && credential
                        .as_deref()
                        .is_some_and(|value| value == "s".repeat(32))
                {
                    "Invalid gateway principal"
                } else {
                    "Service authentication required"
                };
                assert_eq!(
                    body["detail"],
                    ComplianceError::Unauthorized(expected.into()).to_string()
                );
            }
        }
    }
}
