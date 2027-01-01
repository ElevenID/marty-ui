use marty_organization::{validate_create_api_key, ApiKeyScopeType, CreateApiKeyCommand};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Deserialize)]
struct Fixture {
    schema_version: u32,
    api_key_cases: Vec<ApiKeyCase>,
}

#[derive(Deserialize)]
struct ApiKeyCase {
    name: String,
    scope_type: ApiKeyScopeType,
    deployment_profile_id: Option<Uuid>,
    scopes: Option<Vec<String>>,
    rate_limit: Option<u32>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    expires_at: Option<OffsetDateTime>,
    valid: bool,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../contracts/organization-api-preference-behavior.json"
    )))
    .expect("organization API/preference fixture must be valid JSON")
}

fn now() -> OffsetDateTime {
    marty_service_contracts::utc_timestamp::parse("2026-08-20T12:00:00Z").expect("fixed timestamp")
}

#[test]
fn api_key_scope_and_binding_validation_matches_shared_behavior() {
    let fixture = fixture();
    assert_eq!(fixture.schema_version, 1);
    for case in fixture.api_key_cases {
        let result = validate_create_api_key(&CreateApiKeyCommand {
            organization_id: Uuid::new_v4(),
            name: "contract-key".into(),
            created_by: "owner".into(),
            scopes: case.scopes,
            description: None,
            is_test: true,
            scope_type: case.scope_type,
            deployment_profile_id: case.deployment_profile_id,
            rate_limit: case.rate_limit,
            expires_at: case.expires_at,
            now: now(),
        });
        assert_eq!(result.is_ok(), case.valid, "{}: {result:?}", case.name);
    }
}
