use marty_applicant::{store::StoreDocument, Applicant, Application, ClaimState, LifecycleStatus};
use serde_json::Map;
use time::macros::datetime;

fn application(id: &str, applicant_id: &str, organization_id: &str) -> Application {
    let now = datetime!(2026-08-21 12:00 UTC);
    Application {
        id: id.into(),
        applicant_id: applicant_id.into(),
        organization_id: organization_id.into(),
        reference_number: Some("APP-20260821-ABC123".into()),
        application_template_id: "application-template-1".into(),
        credential_template_id: "credential-template-1".into(),
        status: LifecycleStatus::Draft,
        form_data: Map::new(),
        integration_context: Map::new(),
        system_data: Map::new(),
        required_checks: Vec::new(),
        evidence_requirements: Vec::new(),
        claim_state: ClaimState::NotReady,
        claim_blocker: None,
        created_at: now,
        updated_at: now,
        submitted_at: None,
        reviewed_at: None,
        issued_at: None,
    }
}

#[test]
fn released_json_shape_round_trips_and_queries_remain_tenant_bound() {
    let now = datetime!(2026-08-21 12:00 UTC);
    let mut first = Applicant::new("org-1".into(), "ada@example.com".into(), now);
    first.id = "applicant-1".into();
    first.user_id = Some("user-1".into());
    let mut second = Applicant::new("org-2".into(), "ada@example.com".into(), now);
    second.id = "applicant-2".into();
    second.user_id = Some("user-1".into());

    let mut store = StoreDocument::default();
    store.save_applicant(first);
    store.save_applicant(second);
    store.save_application(application("application-1", "applicant-1", "org-1"));

    let encoded = store.encode().unwrap();
    let decoded = StoreDocument::decode(&encoded).unwrap();
    assert_eq!(
        decoded.applicant_for_user("user-1", "org-1").unwrap().id,
        "applicant-1"
    );
    assert_eq!(
        decoded.applicant_for_user("user-1", "org-2").unwrap().id,
        "applicant-2"
    );
    assert_eq!(decoded.applications_for_organization("org-1").len(), 1);
    assert!(decoded.applications_for_organization("org-2").is_empty());
}

#[test]
fn retained_timestamp_strings_keep_fractional_precision_and_nullable_fields() {
    let mut store = StoreDocument::default();
    store.save_application(application("application-1", "applicant-1", "org-1"));
    let mut legacy: serde_json::Value = serde_json::from_slice(&store.encode().unwrap()).unwrap();
    let application = legacy["applications"][0].as_object_mut().unwrap();
    application.insert("created_at".into(), "2026-08-21T12:00:00.123456789Z".into());
    application.remove("submitted_at");
    application.insert("reviewed_at".into(), "2026-08-21T13:00:00.123+01:00".into());

    let decoded = StoreDocument::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
    let retained = &decoded.applications[0];
    assert_eq!(retained.created_at.nanosecond(), 123_456_789);
    assert!(retained.submitted_at.is_none());

    let rewritten: serde_json::Value = serde_json::from_slice(&decoded.encode().unwrap()).unwrap();
    assert_eq!(
        rewritten["applications"][0]["created_at"],
        "2026-08-21T12:00:00.123456789Z"
    );
    assert_eq!(
        rewritten["applications"][0]["reviewed_at"],
        "2026-08-21T12:00:00.123Z"
    );
    assert!(rewritten["applications"][0]["submitted_at"].is_null());
}

#[test]
fn saves_replace_existing_identity_instead_of_duplicating() {
    let now = datetime!(2026-08-21 12:00 UTC);
    let mut applicant = Applicant::new("org-1".into(), "old@example.com".into(), now);
    applicant.id = "applicant-1".into();
    let mut store = StoreDocument::default();
    store.save_applicant(applicant.clone());
    applicant.email = "new@example.com".into();
    store.save_applicant(applicant);
    assert_eq!(store.applicants.len(), 1);
    assert_eq!(
        store.applicant("applicant-1").unwrap().email,
        "new@example.com"
    );
}
