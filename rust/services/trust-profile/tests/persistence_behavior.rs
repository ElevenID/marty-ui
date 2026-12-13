use marty_trust_profile::{
    ComplianceStatus, RevocationCheckMode, RevocationPolicy, TimePolicy, TrustProfile,
    TrustProfileRecord, TrustProfileRecordError, TrustProfileStatus, TrustProfileType,
    TrustPurpose, TrustSource, TrustSourceType, TrustedAssertionFormat, ValidationRules,
    TRUST_PROFILE_MIGRATION,
};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

fn timestamp() -> OffsetDateTime {
    time::macros::datetime!(2026-08-21 12:00:00 UTC)
}

fn complete_profile() -> TrustProfile {
    TrustProfile {
        certificate_policy: Some(marty_trust_profile::CertificatePolicy {
            trust_anchor_validity: marty_trust_profile::TrustAnchorPolicy::Always,
            trust_anchor_constraints: marty_trust_profile::TrustAnchorPolicy::SuppliedOnly,
            direct_pin_self_signature: marty_trust_profile::DirectPinSelfSignature::Require,
        }),
        id: Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
        organization_id: "org-example".into(),
        name: "ICAO document trust".into(),
        description: Some("Complete persisted behavior".into()),
        status: TrustProfileStatus::Active,
        profile_type: TrustProfileType::Icao,
        compliance_status: ComplianceStatus::Compliant,
        trust_purposes: Some(vec![
            TrustPurpose::CredentialIssuer,
            TrustPurpose::MachineIdentityCa,
        ]),
        trust_sources: vec![TrustSource {
            id: Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            name: "ICAO PKD".into(),
            source_type: TrustSourceType::PkdUrl,
            url: Some("https://pkd.example.test/feed".into()),
            certificate_pem: None,
            issuer_did: Some("did:web:issuer.example".into()),
            purposes: Some(vec![TrustPurpose::CredentialIssuer]),
            description: Some("Pinned native registry".into()),
            pinned_certificates: vec!["sha256:abc".into()],
            refresh_interval_hours: 12,
            enabled: true,
            registry_sync: Some(json!({"mode": "delta"})),
            registry_sync_token: Some("opaque-token".into()),
            registry_sequence: 42,
            registry_entries: Map::from_iter([("entry-1".into(), json!({"active": true}))]),
            registry_last_synced_at: Some(timestamp()),
            extensions: Map::from_iter([("registry_namespace".into(), json!("icao_pkd"))]),
        }],
        validation_rules: ValidationRules {
            allowed_algorithms: vec!["ES256".into()],
            min_key_size_rsa: 3_072,
            min_key_size_ec: 384,
            require_key_usage: true,
            max_chain_depth: 4,
            allow_self_signed: false,
            extensions: Map::from_iter([("require_icao_country_header".into(), json!(true))]),
        },
        allowed_issuers: Some(vec!["did:web:issuer.example".into()]),
        denied_issuers: Some(vec!["did:web:denied.example".into()]),
        system_issuer_overrides: Map::from_iter([("marty".into(), json!(true))]),
        compatible_compliance_codes: vec!["ICAO_9303".into()],
        verification_policy_set_id: Some("policy-set-1".into()),
        auto_generated: true,
        revocation_policy: RevocationPolicy {
            check_mode: RevocationCheckMode::SoftFail,
            check_ocsp: true,
            check_crl: false,
            check_status_list: true,
            offline_grace_period_hours: 8,
            cache_ttl_seconds: 2 * 3600,
        },
        revocation_profile_id: Some("revocation-profile-1".into()),
        time_policy: TimePolicy {
            max_clock_skew_seconds: 120,
            max_credential_age_seconds: Some(24 * 3600),
            require_not_before: true,
            require_expiration: true,
        },
        supported_formats: vec!["MDOC".into(), "SD_JWT_VC".into()],
        trusted_assertion_formats: Some(vec![TrustedAssertionFormat::X509Certificate]),
        created_at: timestamp(),
        updated_at: timestamp(),
    }
}

#[test]
fn complete_profile_round_trips_without_feature_loss() {
    let profile = complete_profile();
    let record = TrustProfileRecord::try_from(&profile).unwrap();

    assert_eq!(record.validation_rules["profile_type"], "ICAO");
    assert_eq!(
        record.validation_rules["allowed_issuers"][0],
        "did:web:issuer.example"
    );
    assert_eq!(record.trust_sources[0]["registry_sequence"], 42);
    assert_eq!(
        record.trust_purposes.as_ref().unwrap()[1],
        "MACHINE_IDENTITY_CA"
    );
    assert_eq!(
        record.trusted_assertion_formats.as_ref().unwrap()[0],
        "X509_CERTIFICATE"
    );
    assert_eq!(TrustProfile::try_from(record).unwrap(), profile);
}

#[test]
fn exact_second_controls_migrate_legacy_hours_without_rounding_or_dual_authority() {
    let mut legacy = TrustProfileRecord::try_from(&complete_profile()).unwrap();
    legacy.revocation_policy = json!({"cache_duration_hours":2});
    legacy.time_policy = json!({"max_clock_skew_seconds":120,"credential_freshness_hours":3});
    let mut profile = TrustProfile::try_from(legacy).unwrap();
    assert_eq!(profile.revocation_policy.cache_ttl_seconds, 7200);
    assert_eq!(profile.time_policy.max_credential_age_seconds, Some(10800));
    profile.revocation_policy.cache_ttl_seconds = 300;
    profile.time_policy.max_credential_age_seconds = Some(90);
    let written = TrustProfileRecord::try_from(&profile).unwrap();
    assert_eq!(written.revocation_policy["cache_ttl_seconds"], 300);
    assert!(written
        .revocation_policy
        .get("cache_duration_hours")
        .is_none());
    assert_eq!(written.time_policy["max_credential_age_seconds"], 90);
    assert_eq!(written.time_policy["clock_skew_seconds"], 120);
    assert!(written
        .time_policy
        .get("credential_freshness_hours")
        .is_none());
    assert_eq!(TrustProfile::try_from(written.clone()).unwrap(), profile);
    let mut conflict = written;
    conflict.revocation_policy["cache_duration_hours"] = json!(1);
    assert!(TrustProfile::try_from(conflict).is_err());
}

#[test]
fn legacy_rows_receive_the_same_safe_defaults_as_the_python_adapter() {
    let record = TrustProfileRecord {
        id: "11111111-1111-4111-8111-111111111111".into(),
        organization_id: "org-example".into(),
        name: "Legacy".into(),
        description: None,
        status: "unknown-legacy-status".into(),
        trust_purposes: None,
        trust_sources: json!([{
            "id": "",
            "name": "",
            "source_type": "",
            "issuer_did": "did:web:legacy.example",
            "registry_entries": null
        }, {
            "id": "22222222-2222-4222-8222-222222222222",
            "name": "Historical registry",
            "source_type": "REGISTRY",
            "registry_url": "https://registry.example.test/feed"
        }]),
        validation_rules: json!({}),
        revocation_policy: json!({}),
        revocation_profile_id: None,
        time_policy: json!({}),
        supported_formats: json!(["UNKNOWN"]),
        trusted_assertion_formats: None,
        created_at: timestamp(),
        updated_at: timestamp(),
    };

    let profile = TrustProfile::try_from(record).unwrap();
    assert_eq!(profile.status, TrustProfileStatus::Draft);
    assert_eq!(profile.profile_type, TrustProfileType::Custom);
    assert_eq!(profile.compliance_status, ComplianceStatus::SetupRequired);
    assert_eq!(profile.validation_rules, ValidationRules::default());
    assert!(
        profile.certificate_policy.is_none(),
        "legacy rows require an explicit owner choice"
    );
    assert_eq!(profile.revocation_policy, RevocationPolicy::default());
    assert_eq!(profile.time_policy, TimePolicy::default());
    assert_eq!(profile.supported_formats, ["MDOC"]);
    assert_eq!(profile.trust_sources[0].name, "did:web:legacy.example");
    assert_eq!(
        profile.trust_sources[0].source_type,
        TrustSourceType::TrustList
    );
    assert!(profile.trust_sources[0].registry_entries.is_empty());
    assert_eq!(
        profile.trust_sources[1].source_type,
        TrustSourceType::LegacyRegistry
    );
    assert_eq!(
        profile.trust_sources[1].url.as_deref(),
        Some("https://registry.example.test/feed")
    );
}

#[test]
fn malformed_persisted_identity_and_shapes_fail_closed() {
    let mut record = TrustProfileRecord::try_from(&complete_profile()).unwrap();
    record.id = "not-a-uuid".into();
    assert_eq!(
        TrustProfile::try_from(record).unwrap_err(),
        TrustProfileRecordError::InvalidId("id")
    );

    let mut record = TrustProfileRecord::try_from(&complete_profile()).unwrap();
    record.trust_sources = Value::Object(Map::new());
    assert_eq!(
        TrustProfile::try_from(record).unwrap_err(),
        TrustProfileRecordError::InvalidField("trust_sources")
    );
}

#[test]
fn native_schema_covers_the_shared_table_contract_without_destructive_changes() {
    let contract: Value = serde_json::from_str(include_str!(
        "../../../../contracts/trust-profile-service-behavior.json"
    ))
    .unwrap();
    for table in contract["persistence_tables"].as_array().unwrap() {
        let table = table.as_str().unwrap();
        assert!(
            TRUST_PROFILE_MIGRATION.contains(&format!(
                "CREATE TABLE IF NOT EXISTS trust_profile_service.{table}"
            )),
            "native schema omitted {table}"
        );
    }
    assert!(TRUST_PROFILE_MIGRATION.contains("ADD COLUMN IF NOT EXISTS accreditations"));
    assert!(TRUST_PROFILE_MIGRATION.contains("ADD COLUMN IF NOT EXISTS trust_purposes JSONB"));
    assert!(TRUST_PROFILE_MIGRATION
        .contains("ADD COLUMN IF NOT EXISTS trusted_assertion_formats JSONB"));
    assert!(!TRUST_PROFILE_MIGRATION
        .to_ascii_uppercase()
        .contains("DROP "));
    assert!(!TRUST_PROFILE_MIGRATION.contains("kms_provider TEXT"));
    assert!(!TRUST_PROFILE_MIGRATION.contains("private_jwk JSONB"));
    assert!(!TRUST_PROFILE_MIGRATION
        .contains("CREATE UNIQUE INDEX IF NOT EXISTS ix_trust_profile_issuers_profile_issuer"));
}
