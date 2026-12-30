use marty_organization::{evaluate_join_code, JoinCode, JoinCodeState};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Deserialize)]
struct Fixture {
    schema_version: u32,
    join_code_cases: Vec<JoinCodeCase>,
}

#[derive(Deserialize)]
struct JoinCodeCase {
    name: String,
    is_active: bool,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    expires_at: Option<OffsetDateTime>,
    max_uses: Option<u32>,
    use_count: u32,
    state: JoinCodeState,
    message: String,
    expired: bool,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../contracts/organization-membership-behavior.json"
    )))
    .expect("organization membership fixture must be valid JSON")
}

fn now() -> OffsetDateTime {
    marty_service_contracts::utc_timestamp::parse("2026-08-20T12:00:00Z").expect("fixed timestamp")
}

#[test]
fn join_code_failure_precedence_and_messages_match_shared_behavior() {
    let fixture = fixture();
    assert_eq!(fixture.schema_version, 1);
    for case in fixture.join_code_cases {
        let join_code = JoinCode {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            code: "MARTY123".into(),
            created_by: "owner".into(),
            expires_at: case.expires_at,
            max_uses: case.max_uses,
            use_count: case.use_count,
            is_active: case.is_active,
            created_at: now(),
            updated_at: now(),
        };
        let evaluation = evaluate_join_code(&join_code, now());
        assert_eq!(evaluation.state, case.state, "{}", case.name);
        assert_eq!(evaluation.message, case.message, "{}", case.name);
        assert_eq!(evaluation.expired, case.expired, "{}", case.name);
    }
}
