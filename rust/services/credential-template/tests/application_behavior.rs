use marty_service_contracts::utc_timestamp;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use time::OffsetDateTime;

use async_trait::async_trait;
use marty_credential_template::{
    application::{
        ControlPlaneError, CreateTemplateCommand, CredentialTemplateApplication,
        CredentialTemplateControlPlane, CredentialTemplateRepository, IssuerIdentity,
        UpdateTemplateCommand, UpdateTemplatePatch,
    },
    ClaimDefinition, ClaimType, CredentialFormat, CredentialTemplate,
    CredentialTemplateRepositoryError, DisplayStyle, PrivacyPosture, TemplateStatus,
};

#[derive(Default)]
struct MemoryRepository {
    templates: Mutex<BTreeMap<String, CredentialTemplate>>,
    fail_internal: bool,
}

#[async_trait]
impl CredentialTemplateRepository for MemoryRepository {
    async fn save(
        &self,
        template: &CredentialTemplate,
    ) -> Result<(), CredentialTemplateRepositoryError> {
        self.templates
            .lock()
            .unwrap()
            .insert(template.id.clone(), template.clone());
        Ok(())
    }

    async fn by_id(
        &self,
        template_id: &str,
    ) -> Result<Option<CredentialTemplate>, CredentialTemplateRepositoryError> {
        Ok(self.templates.lock().unwrap().get(template_id).cloned())
    }

    async fn by_organization(
        &self,
        organization_id: &str,
        status: Option<TemplateStatus>,
    ) -> Result<Vec<CredentialTemplate>, CredentialTemplateRepositoryError> {
        Ok(self
            .templates
            .lock()
            .unwrap()
            .values()
            .filter(|template| {
                template.organization_id == organization_id
                    && status.is_none_or(|status| template.status == status)
            })
            .cloned()
            .collect())
    }

    async fn all_internal(
        &self,
        status: Option<TemplateStatus>,
    ) -> Result<Vec<CredentialTemplate>, CredentialTemplateRepositoryError> {
        if self.fail_internal {
            return Err(CredentialTemplateRepositoryError::InvalidData {
                field: "forced",
                value: "repository unavailable".to_owned(),
            });
        }
        Ok(self
            .templates
            .lock()
            .unwrap()
            .values()
            .filter(|template| status.is_none_or(|status| template.status == status))
            .cloned()
            .collect())
    }

    async fn delete(&self, template_id: &str) -> Result<bool, CredentialTemplateRepositoryError> {
        Ok(self.templates.lock().unwrap().remove(template_id).is_some())
    }
}

struct ControlPlane {
    deny_membership: bool,
    deny_revocation: bool,
    deny_trust: bool,
}

#[async_trait]
impl CredentialTemplateControlPlane for ControlPlane {
    async fn require_membership(
        &self,
        user_id: &str,
        organization_id: &str,
    ) -> Result<(), ControlPlaneError> {
        if self.deny_membership || user_id != "user-1" || organization_id != "org-1" {
            Err(ControlPlaneError::MembershipRequired)
        } else {
            Ok(())
        }
    }

    async fn require_wallet_admin(
        &self,
        user_id: &str,
        organization_id: &str,
    ) -> Result<(), ControlPlaneError> {
        self.require_membership(user_id, organization_id).await
    }

    async fn require_destination_admin(
        &self,
        user_id: &str,
        organization_id: &str,
    ) -> Result<(), ControlPlaneError> {
        self.require_membership(user_id, organization_id).await
    }

    async fn organization_display_name(
        &self,
        organization_id: &str,
    ) -> Result<Option<String>, ControlPlaneError> {
        Ok((organization_id == "org-1").then(|| "Example Organization".to_owned()))
    }

    async fn resolve_active_issuer(
        &self,
        organization_id: &str,
        requested_issuer_did: Option<&str>,
        credential_format: &str,
    ) -> Result<IssuerIdentity, ControlPlaneError> {
        assert_eq!(organization_id, "org-1");
        assert!(matches!(
            credential_format,
            "sd_jwt_vc" | "icao_emrtd" | "ldp_vc" | "jwt_vc" | "vc_jwt_direct_v1"
        ));
        Ok(IssuerIdentity {
            issuer_did: requested_issuer_did
                .unwrap_or("did:web:issuer.example")
                .to_owned(),
            issuer_algorithm: if credential_format == "ldp_vc" {
                "EdDSA"
            } else {
                "ES256"
            }
            .to_owned(),
        })
    }

    async fn require_active_revocation_profile(
        &self,
        organization_id: &str,
        revocation_profile_id: Option<&str>,
    ) -> Result<(), ControlPlaneError> {
        assert_eq!(organization_id, "org-1");
        if self.deny_revocation || revocation_profile_id != Some("revocation-1") {
            Err(ControlPlaneError::InvalidRevocationProfile(
                "inactive".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    async fn require_trust_profile_accepts_issuer(
        &self,
        trust_profile_id: Option<&str>,
        issuer_did: &str,
    ) -> Result<(), ControlPlaneError> {
        assert_eq!(issuer_did, "did:web:issuer.example");
        if self.deny_trust || trust_profile_id != Some("trust-1") {
            Err(ControlPlaneError::TrustProfileRejected(
                "issuer rejected".to_owned(),
            ))
        } else {
            Ok(())
        }
    }
}

fn claim(name: &str) -> ClaimDefinition {
    ClaimDefinition {
        id: format!("claim-{name}"),
        name: name.to_owned(),
        display_name: name.replace('_', " "),
        description: None,
        claim_type: ClaimType::String,
        required: true,
        selectively_disclosable: true,
        derivable: false,
        derived_from: None,
        pattern: None,
        enum_values: None,
        min_value: None,
        max_value: None,
        mdoc_namespace: None,
        mdoc_element_identifier: None,
        display_icon: None,
    }
}

fn command() -> CreateTemplateCommand {
    CreateTemplateCommand {
        jwt_vc_profile: None,
        verification_prerequisite: None,

        user_id: "user-1".to_owned(),
        organization_id: "org-1".to_owned(),
        name: "Employee Badge".to_owned(),
        description: Some("Employee identity".to_owned()),
        credential_type: "EmployeeBadge".to_owned(),
        vct: Some("https://issuer.example/EmployeeBadge".to_owned()),
        doctype: None,
        claims: vec![claim("family_name")],
        privacy_posture: PrivacyPosture::SelectiveDisclosure,
        selective_disclosure_fields: vec!["family_name".to_owned()],
        zk_predicate_claims: Vec::new(),
        derived_attributes: Vec::new(),
        display_style: None,
        validity_rules: None,
        supported_formats: vec![CredentialFormat::SdJwtVc],
        application_template_id: None,
        trust_profile_id: Some("trust-1".to_owned()),
        revocation_profile_id: Some("revocation-1".to_owned()),
        compliance_profile: None,
        compliance_profile_id: "compliance-1".to_owned(),
        issuer_did: None,
        credential_payload_format: Some("w3c_vcdm_v2_sd_jwt".to_owned()),
        issuance_protocol: Some("oid4vci".to_owned()),
        now: utc_timestamp::parse("2026-08-21T12:00:00Z").unwrap(),
    }
}

fn build_application(
    control_plane: ControlPlane,
) -> (Arc<MemoryRepository>, CredentialTemplateApplication) {
    let repository = Arc::new(MemoryRepository::default());
    let application =
        CredentialTemplateApplication::new(repository.clone(), Arc::new(control_plane));
    (repository, application)
}

#[tokio::test]
async fn empty_claims_fail_before_control_plane_or_persistence() {
    let (repository, application) = build_application(ControlPlane {
        deny_membership: true,
        deny_revocation: true,
        deny_trust: true,
    });
    let mut input = command();
    input.claims.clear();
    let error = application.create_template(input).await.unwrap_err();
    assert!(matches!(
        error,
        marty_credential_template::application::CredentialTemplateApplicationError::Domain(
            marty_credential_template::CredentialTemplateError::MissingClaims
        )
    ));
    assert!(repository.templates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn empty_patch_claims_do_not_replace_persisted_definition() {
    let (repository, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let created = application.create_template(command()).await.unwrap();
    let error = application
        .update_template(UpdateTemplateCommand {
            user_id: "user-1".into(),
            template_id: created.id.clone(),
            patch: UpdateTemplatePatch {
                claims: Some(vec![]),
                ..UpdateTemplatePatch::default()
            },
            now: created.updated_at,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        marty_credential_template::application::CredentialTemplateApplicationError::Domain(
            marty_credential_template::CredentialTemplateError::MissingClaims
        )
    ));
    assert_eq!(
        repository
            .templates
            .lock()
            .unwrap()
            .get(&created.id)
            .unwrap()
            .claims,
        created.claims
    );
}

#[tokio::test]
async fn create_update_and_list_are_tenant_bound_and_lossless() {
    let (repository, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let created = application
        .create_template(command())
        .await
        .expect("valid template creation");
    assert_eq!(created.status, TemplateStatus::Draft);
    assert_eq!(
        created.issuer_did.as_deref(),
        Some("did:web:issuer.example")
    );
    assert_eq!(created.credential_payload_format, "SD_JWT_VC");

    let updated = application
        .update_template(UpdateTemplateCommand {
            user_id: "user-1".to_owned(),
            template_id: created.id.clone(),
            patch: UpdateTemplatePatch {
                claims: Some(vec![claim("given_name"), claim("family_name")]),
                display_style: Some(DisplayStyle {
                    background_color: "#000000".to_owned(),
                    ..DisplayStyle::default()
                }),
                ..UpdateTemplatePatch::default()
            },
            now: utc_timestamp::parse("2026-08-21T13:00:00Z").unwrap(),
        })
        .await
        .expect("draft update");
    assert_eq!(updated.claims.len(), 2);
    assert_eq!(updated.display_style.background_color, "#000000");
    assert_eq!(
        application
            .list_templates("user-1", "org-1", Some(TemplateStatus::Draft), 100, 0)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(repository.templates.lock().unwrap().len(), 1);
    assert!(application
        .get_template("other-user", &created.id)
        .await
        .is_err());
}

#[tokio::test]
async fn activation_requires_live_revocation_trust_and_issuer_checks() {
    let (_, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let created = application.create_template(command()).await.unwrap();
    let activated = application
        .activate_template(
            "user-1",
            &created.id,
            utc_timestamp::parse("2026-08-21T14:00:00Z").unwrap(),
        )
        .await
        .expect("activation dependencies are valid");
    assert_eq!(activated.status, TemplateStatus::Active);
    assert!(application
        .update_template(UpdateTemplateCommand {
            user_id: "user-1".to_owned(),
            template_id: activated.id,
            patch: UpdateTemplatePatch {
                name: Some("Changed".to_owned()),
                ..UpdateTemplatePatch::default()
            },
            now: OffsetDateTime::now_utc(),
        })
        .await
        .is_err());

    let (_, denied) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: true,
        deny_trust: false,
    });
    let draft = denied.create_template(command()).await.unwrap();
    assert!(denied
        .activate_template("user-1", &draft.id, OffsetDateTime::now_utc())
        .await
        .is_err());
}

#[tokio::test]
async fn versioning_and_deletion_preserve_released_state_rules() {
    let (_, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let draft = application.create_template(command()).await.unwrap();
    let version = application
        .new_version("user-1", &draft.id, OffsetDateTime::now_utc())
        .await
        .expect("managed issuer permits versioning");
    assert_ne!(version.id, draft.id);
    assert_eq!(version.version, 2);
    application
        .delete_template("user-1", &draft.id)
        .await
        .expect("draft deletion");

    let active = application.create_template(command()).await.unwrap();
    let active = application
        .activate_template("user-1", &active.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert!(application
        .delete_template("user-1", &active.id)
        .await
        .is_err());
    let deprecated = application
        .deprecate_template("user-1", &active.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(deprecated.status, TemplateStatus::Deprecated);
}

#[tokio::test]
async fn provider_failures_never_persist_a_template() {
    let (repository, application) = build_application(ControlPlane {
        deny_membership: true,
        deny_revocation: false,
        deny_trust: false,
    });
    assert!(application.create_template(command()).await.is_err());
    assert!(repository.templates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn internal_metadata_fails_closed_when_the_repository_is_unavailable() {
    let repository = Arc::new(MemoryRepository {
        templates: Mutex::new(BTreeMap::new()),
        fail_internal: true,
    });
    let application = CredentialTemplateApplication::new(
        repository,
        Arc::new(ControlPlane {
            deny_membership: false,
            deny_revocation: false,
            deny_trust: false,
        }),
    );
    let error = application
        .credential_configurations_internal()
        .await
        .expect_err("repository failure must not become an empty metadata success");
    assert!(matches!(
        error,
        marty_credential_template::application::CredentialTemplateApplicationError::Repository(_)
    ));
}

#[tokio::test]
async fn active_data_integrity_template_is_advertised_for_oid4vci() {
    let (_repository, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let mut data_integrity = command();
    data_integrity.name = "VC-API Data Integrity Badge".into();
    data_integrity.credential_type = "DataIntegrityBadge".into();
    data_integrity.supported_formats = vec![CredentialFormat::JsonLd];
    data_integrity.credential_payload_format = Some("json_ld".into());
    data_integrity.selective_disclosure_fields.clear();
    let draft = application.create_template(data_integrity).await.unwrap();
    assert_eq!(draft.credential_payload_format, "JSON_LD");
    assert_eq!(draft.issuer_algorithm.as_deref(), Some("EdDSA"));
    application
        .activate_template("user-1", &draft.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    let metadata = application
        .credential_configurations_internal()
        .await
        .unwrap();
    let configuration = &metadata.configurations["DataIntegrityBadge"];
    assert_eq!(configuration["format"], "ldp_vc");
    assert_eq!(
        configuration["credential_signing_alg_values_supported"],
        serde_json::json!(["EdDSA"])
    );
    assert_eq!(
        configuration["credential_definition"],
        serde_json::json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "DataIntegrityBadge"]
        })
    );
}

#[tokio::test]
async fn physical_passport_template_uses_the_managed_issuer_and_stays_out_of_oid4vci() {
    let (_repository, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: true,
        deny_trust: false,
    });
    let mut physical = command();
    physical.name = "Physical passport".into();
    physical.credential_type = "PhysicalPassport".into();
    physical.vct = None;
    physical.supported_formats = vec![CredentialFormat::IcaoEmrtd];
    physical.credential_payload_format = Some("ICAO_EMRTD".into());
    physical.issuance_protocol = Some("PHYSICAL_DOCUMENT".into());
    physical.revocation_profile_id = None;
    let draft = application.create_template(physical.clone()).await.unwrap();
    assert_eq!(draft.credential_payload_format, "ICAO_EMRTD");
    assert_eq!(draft.issuance_protocol, "PHYSICAL_DOCUMENT");
    assert_eq!(draft.issuer_did.as_deref(), Some("did:web:issuer.example"));
    let active = application
        .activate_template("user-1", &draft.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(active.status, TemplateStatus::Active);
    assert!(application
        .credential_configurations_internal()
        .await
        .unwrap()
        .configurations
        .is_empty());
    let mut invalid_revocation = physical.clone();
    invalid_revocation.revocation_profile_id = Some("revocation-1".into());
    assert!(application
        .create_template(invalid_revocation)
        .await
        .is_err());
    let mut blank_revocation = physical.clone();
    blank_revocation.revocation_profile_id = Some("  ".into());
    assert!(application.create_template(blank_revocation).await.is_err());
    let digital_draft = application.create_template(command()).await.unwrap();
    let converted = application
        .update_template(UpdateTemplateCommand {
            user_id: "user-1".into(),
            template_id: digital_draft.id,
            patch: UpdateTemplatePatch {
                supported_formats: Some(vec![CredentialFormat::IcaoEmrtd]),
                credential_payload_format: Some("ICAO_EMRTD".into()),
                issuance_protocol: Some("PHYSICAL_DOCUMENT".into()),
                revocation_profile_id: Some(String::new()),
                ..UpdateTemplatePatch::default()
            },
            now: OffsetDateTime::now_utc(),
        })
        .await
        .expect("draft conversion clears the digital revocation profile");
    assert_eq!(converted.revocation_profile_id, None);
    physical.issuance_protocol = Some("OID4VCI_PRE_AUTH".into());
    assert!(application.create_template(physical).await.is_err());
}

fn direct_command() -> CreateTemplateCommand {
    let mut value = command();
    value.jwt_vc_profile = Some(marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(3600).unwrap());
    value.credential_payload_format = Some("vc_jwt_direct_v1".into());
    value.supported_formats = vec![CredentialFormat::VcJwtDirectV1];
    value.selective_disclosure_fields.clear();
    value.privacy_posture = PrivacyPosture::Standard;
    value.issuance_protocol = Some("OID4VCI_PRE_AUTH".into());
    value.validity_rules = Some(marty_credential_template::ValidityRules {
        default_validity_days: 2,
        not_before_offset_seconds: -30,
        renewable: false,
        ..Default::default()
    });
    value
}

fn prerequisite_command() -> CreateTemplateCommand {
    use marty_oid4vp_contract::{issuance_prerequisite::*, FrozenPolicyIdentity};
    let mut value = command();
    value.credential_payload_format = Some("SD_JWT_VC".into());
    value.issuance_protocol = Some("OID4VCI_PRE_AUTH".into());
    value.validity_rules = Some(marty_credential_template::ValidityRules {
        renewable: false,
        ..Default::default()
    });
    value.verification_prerequisite = Some(IssuancePrerequisitePolicyV1 {
        profile: IssuancePrerequisiteProfileV1::ManagedSdJwtDcqlSameHolderV1,
        flow_definition_id: "verification-definition-1".into(),
        flow_definition_version: 3,
        policy: FrozenPolicyIdentity {
            id: "presentation-policy-1".into(),
            version: 5,
            content_digest: format!("sha256:{}", "b".repeat(64)),
        },
        verifier_issuer_did: "did:web:verifier.example".into(),
        ttl_seconds: 300,
    });
    value
}

#[tokio::test]
async fn verification_prerequisite_survives_lifecycle_patch_and_new_version() {
    let (_repository, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let expected = prerequisite_command().verification_prerequisite;
    let draft = application
        .create_template(prerequisite_command())
        .await
        .unwrap();
    assert_eq!(draft.storage_status(), "prerequisite1_draft");
    assert!(TemplateStatus::parse(&draft.storage_status()).is_err());
    let edited = application
        .update_template(UpdateTemplateCommand {
            user_id: "user-1".into(),
            template_id: draft.id.clone(),
            patch: UpdateTemplatePatch {
                name: Some("Updated badge".into()),
                ..Default::default()
            },
            now: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    assert_eq!(edited.verification_prerequisite, expected);
    let active = application
        .activate_template("user-1", &draft.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(active.storage_status(), "prerequisite1_active");
    assert_eq!(active.verification_prerequisite, expected);
    let revision = active.new_version("template-revision-2".into(), OffsetDateTime::now_utc());
    assert_eq!(revision.verification_prerequisite, expected);
    assert_eq!(revision.storage_status(), "prerequisite1_draft");
    assert_eq!(revision.version, active.version + 1);
}

#[tokio::test]
async fn verification_prerequisite_rejects_unsupported_routes_before_persistence() {
    for invalid in 0..7 {
        let (repository, application) = build_application(ControlPlane {
            deny_membership: false,
            deny_revocation: false,
            deny_trust: false,
        });
        let mut input = prerequisite_command();
        match invalid {
            0 => input.validity_rules.as_mut().unwrap().renewable = true,
            1 => input.application_template_id = Some("application-1".into()),
            2 => input.issuance_protocol = Some("OID4VCI_AUTH_CODE".into()),
            3 => input.supported_formats.push(CredentialFormat::Mdoc),
            4 => {
                input
                    .verification_prerequisite
                    .as_mut()
                    .unwrap()
                    .policy
                    .version = 0
            }
            5 => {
                input
                    .verification_prerequisite
                    .as_mut()
                    .unwrap()
                    .ttl_seconds = 901
            }
            _ => {
                input.jwt_vc_profile =
                    Some(marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(300).unwrap())
            }
        }
        assert!(
            application.create_template(input).await.is_err(),
            "case {invalid}"
        );
        assert!(repository.templates.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn explicit_profile_has_distinct_storage_namespace_and_exact_discovery() {
    let (_repository, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let template = application.create_template(direct_command()).await.unwrap();
    assert_eq!(template.storage_status(), "jose1_draft");
    assert_eq!(template.status, TemplateStatus::Draft);
    // This parser is unchanged from the old adapter. Unfiltered old readers
    // fail the whole result; template management must use upgraded services.
    assert!(TemplateStatus::parse(&template.storage_status()).is_err());
    let active = application
        .activate_template("user-1", &template.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(active.storage_status(), "jose1_active");
    assert_eq!(active.status, TemplateStatus::Active);
    let metadata = application
        .credential_configurations_internal()
        .await
        .unwrap();
    assert!(!metadata.configurations.contains_key("EmployeeBadge"));
    let config = &metadata.configurations["EmployeeBadge#vc2-jose-2026-v1"];
    assert_eq!(config["format"], "application/vc+jwt");
    assert_eq!(config["marty_securing_profile"], "w3c_vc2_jose_2026_v1");
    assert_eq!(
        config["credential_definition"]["type"],
        serde_json::json!(["VerifiableCredential", "EmployeeBadge"])
    );
}

#[tokio::test]
async fn explicit_template_rejects_incomplete_or_unsupported_opt_in_before_save() {
    for invalid in 0..6 {
        let (repository, application) = build_application(ControlPlane {
            deny_membership: false,
            deny_revocation: false,
            deny_trust: false,
        });
        let mut value = direct_command();
        match invalid {
            0 => value.jwt_vc_profile = None,
            1 => value.credential_payload_format = Some("w3c_vcdm_v2_jwt_vc".into()),
            2 => value.supported_formats.push(CredentialFormat::VcJwt),
            3 => value.issuance_protocol = Some("OID4VCI_AUTH_CODE".into()),
            4 => value.validity_rules.as_mut().unwrap().renewable = true,
            5 => {
                value
                    .validity_rules
                    .as_mut()
                    .unwrap()
                    .not_before_offset_seconds = 3600
            }
            _ => unreachable!(),
        }
        assert!(
            application.create_template(value).await.is_err(),
            "case {invalid}"
        );
        assert!(
            repository.templates.lock().unwrap().is_empty(),
            "case {invalid}"
        );
    }
}

#[tokio::test]
async fn explicit_profile_requires_fresh_create_and_preserves_policy_across_its_own_versions() {
    let (repository, application) = build_application(ControlPlane {
        deny_membership: false,
        deny_revocation: false,
        deny_trust: false,
    });
    let legacy = application.create_template(command()).await.unwrap();
    let result = application
        .update_template(UpdateTemplateCommand {
            user_id: "user-1".into(),
            template_id: legacy.id.clone(),
            now: OffsetDateTime::now_utc(),
            patch: UpdateTemplatePatch {
                jwt_vc_profile: Some(
                    marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(3600).unwrap(),
                ),
                credential_payload_format: Some("VC_JWT_DIRECT_V1".into()),
                supported_formats: Some(vec![CredentialFormat::VcJwtDirectV1]),
                ..Default::default()
            },
        })
        .await;
    assert!(result.is_err());
    assert_eq!(repository.templates.lock().unwrap()[&legacy.id], legacy);
    let direct = application.create_template(direct_command()).await.unwrap();
    let revised = application
        .update_template(UpdateTemplateCommand {
            user_id: "user-1".into(),
            template_id: direct.id.clone(),
            now: OffsetDateTime::now_utc(),
            patch: UpdateTemplatePatch {
                jwt_vc_profile: Some(
                    marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(7200).unwrap(),
                ),
                ..Default::default()
            },
        })
        .await
        .unwrap();
    assert_eq!(
        revised
            .jwt_vc_profile
            .as_ref()
            .unwrap()
            .signature_lifetime_seconds(),
        7200
    );
    assert_eq!(revised.compliance_profile_id, direct.compliance_profile_id);
    application
        .activate_template("user-1", &direct.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    let version = application
        .new_version("user-1", &direct.id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_ne!(version.id, direct.id);
    assert_eq!(version.jwt_vc_profile, revised.jwt_vc_profile);
    assert_eq!(version.compliance_profile_id, direct.compliance_profile_id);
    assert_eq!(version.storage_status(), "jose1_draft");
}
