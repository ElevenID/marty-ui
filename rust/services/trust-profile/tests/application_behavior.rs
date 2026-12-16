use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use marty_trust_profile::{
    CascadeRevocationPolicy, Change, ComplianceStatus, CreateProfileInput, IssuerEntity,
    IssuerEntityComplianceStatus, IssuerEntityPatch, IssuerEntityType, IssuerKeyResolution,
    IssuerKeyResolutionError, IssuerKeyResolver, MemoryTrustProfileRepository,
    OrganizationProfilePatch, OrganizationTrustProfile, ProfilePatch, RegistryImportSource,
    RegistryImportType, RegistryImportedIssuer, RevocationPolicy, ScopedIssuerKeyResolver,
    TimePolicy, TrustAuthorizationError, TrustFramework, TrustProfile, TrustProfileApplication,
    TrustProfileApplicationError, TrustProfileControlPlane, TrustProfileIssuer,
    TrustProfileRepository, TrustProfileStatus, TrustProfileType, TrustPurpose,
    TrustRelationshipStatus, TrustSource, TrustSourceType, TrustedAssertionFormat, ValidationRules,
};
use serde_json::{json, Map};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

struct AllowAll;

#[tokio::test]
async fn registered_verifier_writes_require_explicit_purpose_and_unique_clients() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let application = TrustProfileApplication::new(repository.clone(), Arc::new(AllowAll));
    let source: TrustSource =
        serde_json::from_str(include_str!("fixtures/registered-verifier-source.json")).unwrap();
    let mut candidate = profile();
    candidate.trust_sources = vec![source.clone()];
    assert!(matches!(
        application
            .create_profile(
                "user",
                CreateProfileInput {
                    profile: candidate.clone(),
                    allowed_issuers_was_provided: false
                }
            )
            .await,
        Err(TrustProfileApplicationError::Invalid(
            "trust_source_purposes"
        ))
    ));
    candidate.trust_purposes = Some(vec![TrustPurpose::PresentationVerifier]);
    candidate.supported_formats.clear();
    let created = application
        .create_profile(
            "user",
            CreateProfileInput {
                profile: candidate.clone(),
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(created.status, TrustProfileStatus::Draft);
    assert!(!created.trust_sources[0].enabled);
    let mut duplicate = source;
    duplicate.id = Uuid::new_v4();
    candidate.id = Uuid::new_v4();
    candidate.trust_sources.push(duplicate);
    assert!(matches!(
        application
            .create_profile(
                "user",
                CreateProfileInput {
                    profile: candidate,
                    allowed_issuers_was_provided: false
                }
            )
            .await,
        Err(TrustProfileApplicationError::Invalid(
            "registered_verifier_duplicate_client"
        ))
    ));
}

#[async_trait]
impl TrustProfileControlPlane for AllowAll {
    async fn require_permission(
        &self,
        _user_id: &str,
        _organization_id: &str,
        _resource: &'static str,
        _action: &'static str,
    ) -> Result<(), TrustAuthorizationError> {
        Ok(())
    }
}

struct FixedIssuerKeyResolver;

#[async_trait]
impl IssuerKeyResolver for FixedIssuerKeyResolver {
    async fn resolve(&self, _did: &str) -> Result<IssuerKeyResolution, IssuerKeyResolutionError> {
        Ok(IssuerKeyResolution {
            verification_keys: vec![json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "public-x",
                "y": "public-y",
                "kid": "issuer-key"
            })],
            source: "configured_internal_resolver".into(),
            retrieved_at: "2026-08-21T00:00:00Z".into(),
            content_sha256: "a".repeat(64),
        })
    }
}

struct UnavailableIssuerKeyResolver;

#[async_trait]
impl IssuerKeyResolver for UnavailableIssuerKeyResolver {
    async fn resolve(&self, _did: &str) -> Result<IssuerKeyResolution, IssuerKeyResolutionError> {
        Err(IssuerKeyResolutionError::Unavailable)
    }
}

struct RecordedScopedResolver {
    calls: Mutex<Vec<(String, String)>>,
    result: Result<Option<IssuerKeyResolution>, IssuerKeyResolutionError>,
}

#[async_trait]
impl ScopedIssuerKeyResolver for RecordedScopedResolver {
    async fn resolve(
        &self,
        organization_id: &str,
        issuer_did: &str,
    ) -> Result<Option<IssuerKeyResolution>, IssuerKeyResolutionError> {
        self.calls
            .lock()
            .unwrap()
            .push((organization_id.into(), issuer_did.into()));
        self.result.clone()
    }
}

struct RecordedPublicResolver {
    calls: Mutex<Vec<String>>,
    result: Result<IssuerKeyResolution, IssuerKeyResolutionError>,
}

#[async_trait]
impl IssuerKeyResolver for RecordedPublicResolver {
    async fn resolve(&self, did: &str) -> Result<IssuerKeyResolution, IssuerKeyResolutionError> {
        self.calls.lock().unwrap().push(did.into());
        self.result.clone()
    }
}

const RETAINED_DID: &str = "did:web:203.0.113.42%3A8443:orgs:retained";

fn scoped_resolution() -> IssuerKeyResolution {
    IssuerKeyResolution {
        verification_keys: vec![json!({
            "kty": "EC", "crv": "P-256", "x": "public-x", "y": "public-y",
            "kid": format!("{RETAINED_DID}#assertion")
        })],
        source: "organization_published_did_document".into(),
        retrieved_at: "2026-08-21T00:00:00Z".into(),
        content_sha256: "b".repeat(64),
    }
}

fn scoped_resolver(
    result: Result<Option<IssuerKeyResolution>, IssuerKeyResolutionError>,
) -> Arc<RecordedScopedResolver> {
    Arc::new(RecordedScopedResolver {
        calls: Mutex::default(),
        result,
    })
}

fn public_resolver(
    result: Result<IssuerKeyResolution, IssuerKeyResolutionError>,
) -> Arc<RecordedPublicResolver> {
    Arc::new(RecordedPublicResolver {
        calls: Mutex::default(),
        result,
    })
}

fn now() -> OffsetDateTime {
    time::macros::datetime!(2026-08-21 00:00:00 UTC)
}

fn profile() -> TrustProfile {
    TrustProfile {
        certificate_policy: None,
        id: Uuid::new_v4(),
        organization_id: "org-a".into(),
        name: "Trust".into(),
        description: None,
        status: TrustProfileStatus::Draft,
        profile_type: TrustProfileType::Custom,
        compliance_status: ComplianceStatus::SetupRequired,
        trust_purposes: None,
        trust_sources: Vec::new(),
        validation_rules: ValidationRules::default(),
        allowed_issuers: None,
        denied_issuers: None,
        system_issuer_overrides: Map::new(),
        compatible_compliance_codes: Vec::new(),
        verification_policy_set_id: None,
        auto_generated: false,
        revocation_policy: RevocationPolicy::default(),
        revocation_profile_id: None,
        time_policy: TimePolicy::default(),
        supported_formats: vec!["SD_JWT_VC".into(), "MDOC".into()],
        trusted_assertion_formats: None,
        created_at: now(),
        updated_at: now(),
    }
}

fn registry_source(last_synced_at: Option<OffsetDateTime>) -> TrustSource {
    TrustSource {
        id: Uuid::new_v4(),
        name: "Registry".into(),
        source_type: TrustSourceType::TrustList,
        url: Some("https://registry.example.test/feed".into()),
        certificate_pem: None,
        issuer_did: None,
        purposes: None,
        description: None,
        pinned_certificates: Vec::new(),
        refresh_interval_hours: 24,
        enabled: true,
        registry_sync: Some(json!({
            "protocol": "MARTY_TRUST_REGISTRY_SYNC_V1",
            "refresh_interval_hours": 24
        })),
        registry_sync_token: Some("token".into()),
        registry_sequence: 1,
        registry_entries: Map::new(),
        registry_last_synced_at: last_synced_at,
        extensions: Map::new(),
    }
}

fn issuer(organization_id: Option<&str>, system: bool) -> IssuerEntity {
    IssuerEntity {
        id: Uuid::new_v4(),
        organization_id: organization_id.map(str::to_owned),
        issuer_id: "did:web:issuer.example".into(),
        issuer_type: IssuerEntityType::Organization,
        display_name: "Issuer".into(),
        description: None,
        is_system_issuer: system,
        compliance_status: IssuerEntityComplianceStatus::Compliant,
        accreditation_body: None,
        accreditations: vec![" ISO27001 ".into()],
        accreditation_date: None,
        valid_from: now(),
        valid_until: None,
        trust_anchor_id: None,
        revoked_at: None,
        revocation_reason: None,
        revoked_by: None,
        metadata: json!({}),
        created_at: now(),
        updated_at: now(),
    }
}

fn harness() -> (Arc<MemoryTrustProfileRepository>, TrustProfileApplication) {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let application = TrustProfileApplication::new(repository.clone(), Arc::new(AllowAll));
    (repository, application)
}

#[tokio::test]
async fn did_issuer_creation_pins_native_assertion_keys_and_resolution_provenance() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let application = TrustProfileApplication::new(repository, Arc::new(AllowAll))
        .with_issuer_key_resolver(Arc::new(FixedIssuerKeyResolver));

    let created = application
        .create_issuer_entity("user-a", issuer(Some("org-a"), false))
        .await
        .unwrap();

    assert_eq!(
        created.metadata["verification_keys"],
        json!([{
            "kty": "EC",
            "crv": "P-256",
            "x": "public-x",
            "y": "public-y",
            "kid": "issuer-key"
        }])
    );
    assert_eq!(
        created.metadata["verification_key_resolution"]["source"],
        "configured_internal_resolver"
    );
    assert_eq!(
        created.metadata["verification_key_resolution"]["content_sha256"],
        "a".repeat(64)
    );
}

#[tokio::test]
async fn internal_decision_reconciles_and_persists_existing_keyless_did_issuer() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let mut existing = issuer(Some("org-a"), false);
    repository.save_issuer_entity(&existing).await.unwrap();
    let application = TrustProfileApplication::new(repository.clone(), Arc::new(AllowAll))
        .with_issuer_key_resolver(Arc::new(FixedIssuerKeyResolver));

    application
        .ensure_decision_issuer_verification_keys(&mut existing)
        .await
        .unwrap();

    assert_eq!(
        existing.metadata["verification_keys"][0]["kid"],
        "issuer-key"
    );
    let persisted = repository
        .issuer_entity_by_id(existing.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        persisted.metadata["verification_key_resolution"]["source"],
        "configured_internal_resolver"
    );
}

#[tokio::test]
async fn scoped_document_hydrates_the_stored_organization_and_retained_did_without_retargeting() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let mut existing = issuer(Some("org-a"), false);
    existing.issuer_id = RETAINED_DID.into();
    repository.save_issuer_entity(&existing).await.unwrap();
    let scoped = scoped_resolver(Ok(Some(scoped_resolution())));
    let public = public_resolver(Err(IssuerKeyResolutionError::Unavailable));
    let application = TrustProfileApplication::new(repository.clone(), Arc::new(AllowAll))
        .with_issuer_key_resolver(public.clone())
        .with_scoped_issuer_key_resolver(scoped.clone());

    application
        .ensure_decision_issuer_verification_keys(&mut existing)
        .await
        .unwrap();

    assert_eq!(
        scoped.calls.lock().unwrap().as_slice(),
        &[("org-a".into(), RETAINED_DID.into())]
    );
    assert!(public.calls.lock().unwrap().is_empty());
    let persisted = repository
        .issuer_entity_by_id(existing.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(persisted.organization_id.as_deref(), Some("org-a"));
    assert_eq!(persisted.issuer_id, RETAINED_DID);
    assert_eq!(
        persisted.metadata["verification_keys"][0]["kid"],
        format!("{RETAINED_DID}#assertion")
    );
    assert_eq!(
        persisted.metadata["verification_key_resolution"]["source"],
        "organization_published_did_document"
    );
}

#[tokio::test]
async fn only_explicit_scoped_absence_uses_the_existing_configured_resolver() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let mut existing = issuer(Some("org-a"), false);
    existing.issuer_id = RETAINED_DID.into();
    let scoped = scoped_resolver(Ok(None));
    let public = public_resolver(Ok(scoped_resolution()));
    let application = TrustProfileApplication::new(repository, Arc::new(AllowAll))
        .with_issuer_key_resolver(public.clone())
        .with_scoped_issuer_key_resolver(scoped.clone());

    application
        .ensure_decision_issuer_verification_keys(&mut existing)
        .await
        .unwrap();

    assert_eq!(
        scoped.calls.lock().unwrap().as_slice(),
        &[("org-a".into(), RETAINED_DID.into())]
    );
    assert_eq!(public.calls.lock().unwrap().as_slice(), &[RETAINED_DID]);
    assert_eq!(existing.issuer_id, RETAINED_DID);
}

#[tokio::test]
async fn scoped_invalid_or_unavailable_never_falls_back_or_saves_trust_material() {
    for error in [
        IssuerKeyResolutionError::Invalid,
        IssuerKeyResolutionError::Unavailable,
    ] {
        let repository = Arc::new(MemoryTrustProfileRepository::default());
        let mut existing = issuer(Some("org-a"), false);
        existing.issuer_id = RETAINED_DID.into();
        repository.save_issuer_entity(&existing).await.unwrap();
        let scoped = scoped_resolver(Err(error.clone()));
        let public = public_resolver(Ok(scoped_resolution()));
        let application = TrustProfileApplication::new(repository.clone(), Arc::new(AllowAll))
            .with_issuer_key_resolver(public.clone())
            .with_scoped_issuer_key_resolver(scoped.clone());

        assert!(matches!(
            application.ensure_decision_issuer_verification_keys(&mut existing).await,
            Err(TrustProfileApplicationError::IssuerKeyResolution(actual)) if actual == error
        ));
        assert!(public.calls.lock().unwrap().is_empty());
        assert_eq!(existing.metadata, json!({}));
        assert_eq!(
            repository
                .issuer_entity_by_id(existing.id)
                .await
                .unwrap()
                .unwrap()
                .metadata,
            json!({})
        );
    }
}

#[tokio::test]
async fn global_issuers_never_borrow_an_organization_scoped_document() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let mut existing = issuer(None, true);
    existing.issuer_id = RETAINED_DID.into();
    let scoped = scoped_resolver(Err(IssuerKeyResolutionError::Invalid));
    let public = public_resolver(Ok(scoped_resolution()));
    let application = TrustProfileApplication::new(repository, Arc::new(AllowAll))
        .with_issuer_key_resolver(public.clone())
        .with_scoped_issuer_key_resolver(scoped.clone());

    application
        .ensure_decision_issuer_verification_keys(&mut existing)
        .await
        .unwrap();

    assert!(scoped.calls.lock().unwrap().is_empty());
    assert_eq!(public.calls.lock().unwrap().as_slice(), &[RETAINED_DID]);
    assert_eq!(existing.organization_id, None);
}

#[tokio::test]
async fn scoped_resolution_preserves_existing_pins_and_never_precedes_authorization() {
    struct Deny;
    #[async_trait]
    impl TrustProfileControlPlane for Deny {
        async fn require_permission(
            &self,
            _: &str,
            _: &str,
            _: &'static str,
            _: &'static str,
        ) -> Result<(), TrustAuthorizationError> {
            Err(TrustAuthorizationError::MembershipRequired)
        }
    }
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let scoped = scoped_resolver(Err(IssuerKeyResolutionError::Invalid));
    let public = public_resolver(Err(IssuerKeyResolutionError::Unavailable));
    let application = TrustProfileApplication::new(repository.clone(), Arc::new(AllowAll))
        .with_issuer_key_resolver(public.clone())
        .with_scoped_issuer_key_resolver(scoped.clone());
    let mut existing = issuer(Some("org-a"), false);
    existing.issuer_id = RETAINED_DID.into();
    existing.metadata["verification_keys"] = json!(scoped_resolution().verification_keys);
    let before = existing.metadata.clone();
    let created = application
        .create_issuer_entity("user-a", existing)
        .await
        .unwrap();
    assert_eq!(created.metadata, before);

    let denied = TrustProfileApplication::new(repository, Arc::new(Deny))
        .with_issuer_key_resolver(public.clone())
        .with_scoped_issuer_key_resolver(scoped.clone());
    assert!(matches!(
        denied
            .create_issuer_entity("outsider", issuer(Some("other-org"), false))
            .await,
        Err(TrustProfileApplicationError::Authorization(
            TrustAuthorizationError::MembershipRequired
        ))
    ));
    assert!(scoped.calls.lock().unwrap().is_empty());
    assert!(public.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn explicitly_pinned_public_keys_are_preserved_without_resolution() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let application = TrustProfileApplication::new(repository, Arc::new(AllowAll))
        .with_issuer_key_resolver(Arc::new(UnavailableIssuerKeyResolver));
    let mut input = issuer(Some("org-a"), false);
    let pinned = json!([{
        "kty": "EC",
        "crv": "P-256",
        "x": "public-x",
        "y": "public-y",
        "kid": "did:web:issuer.example#issuer-key"
    }]);
    input.metadata["verification_keys"] = pinned.clone();

    let created = application
        .create_issuer_entity("user-a", input)
        .await
        .unwrap();

    assert_eq!(created.metadata["verification_keys"], pinned);
    assert!(created
        .metadata
        .get("verification_key_resolution")
        .is_none());
}

#[tokio::test]
async fn resolution_failure_prevents_keyless_did_issuer_creation() {
    let repository = Arc::new(MemoryTrustProfileRepository::default());
    let application = TrustProfileApplication::new(repository.clone(), Arc::new(AllowAll))
        .with_issuer_key_resolver(Arc::new(UnavailableIssuerKeyResolver));

    assert!(matches!(
        application
            .create_issuer_entity("user-a", issuer(Some("org-a"), false))
            .await,
        Err(TrustProfileApplicationError::IssuerKeyResolution(
            IssuerKeyResolutionError::Unavailable
        ))
    ));
    assert!(repository
        .issuer_entity_by_identifier(Some("org-a"), "did:web:issuer.example")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn create_and_source_removal_default_to_deny_all_without_losing_explicit_intent() {
    let (_, application) = harness();
    let created = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: profile(),
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(created.allowed_issuers, Some(Vec::new()));

    let mut with_registry = profile();
    with_registry.trust_sources = vec![registry_source(None)];
    let created = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: with_registry,
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(created.allowed_issuers, None);

    let updated = application
        .update_profile(
            "user-a",
            created.id,
            ProfilePatch {
                trust_sources: Change::Set(Vec::new()),
                ..ProfilePatch::default()
            },
            now() + Duration::minutes(1),
        )
        .await
        .unwrap();
    assert_eq!(updated.allowed_issuers, Some(Vec::new()));
}

#[tokio::test]
async fn machine_identity_purposes_require_assertion_formats_and_scope_sources() {
    let (_, application) = harness();
    let mut machine = profile();
    machine.trust_purposes = Some(vec![
        TrustPurpose::MachineIdentityCa,
        TrustPurpose::AttestationVerifier,
    ]);
    machine.supported_formats.clear();
    machine.trusted_assertion_formats = Some(vec![
        TrustedAssertionFormat::X509Certificate,
        TrustedAssertionFormat::Eat,
    ]);
    let created = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: machine.clone(),
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    assert!(created.supported_formats.is_empty());

    machine.trusted_assertion_formats = None;
    assert_eq!(
        application
            .create_profile(
                "user-a",
                CreateProfileInput {
                    profile: machine.clone(),
                    allowed_issuers_was_provided: false,
                },
            )
            .await
            .unwrap_err(),
        TrustProfileApplicationError::Invalid("trusted_assertion_formats")
    );

    machine.trusted_assertion_formats = Some(vec![TrustedAssertionFormat::X509Certificate]);
    let mut source = registry_source(Some(now()));
    source.purposes = Some(vec![TrustPurpose::EvidenceSigner]);
    machine.trust_sources = vec![source];
    assert_eq!(
        application
            .create_profile(
                "user-a",
                CreateProfileInput {
                    profile: machine,
                    allowed_issuers_was_provided: false,
                },
            )
            .await
            .unwrap_err(),
        TrustProfileApplicationError::Invalid("trust_source_purposes")
    );
}

#[tokio::test]
async fn invalid_crypto_configuration_and_registry_activation_fail_closed() {
    let (_, application) = harness();
    let mut invalid = profile();
    invalid.validation_rules.allowed_algorithms = vec!["none".into()];
    assert_eq!(
        application
            .create_profile(
                "user-a",
                CreateProfileInput {
                    profile: invalid,
                    allowed_issuers_was_provided: false,
                },
            )
            .await
            .unwrap_err(),
        TrustProfileApplicationError::Invalid("allowed_algorithms")
    );

    let mut never_synced = profile();
    never_synced.trust_sources = vec![registry_source(None)];
    let never_synced = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: never_synced,
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        application
            .activate_profile("user-a", never_synced.id, now())
            .await
            .unwrap_err(),
        TrustProfileApplicationError::Conflict("registry_never_synchronized")
    );

    let mut fresh = profile();
    fresh.trust_sources = vec![registry_source(Some(now() - Duration::hours(1)))];
    let fresh = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: fresh,
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        application
            .activate_profile("user-a", fresh.id, now())
            .await
            .unwrap()
            .status,
        TrustProfileStatus::Active
    );
}

#[tokio::test]
async fn issuer_identity_custody_and_terminal_revocation_rules_are_native() {
    let (_, application) = harness();
    let created = application
        .create_issuer_entity("user-a", issuer(Some("org-a"), false))
        .await
        .unwrap();
    assert_eq!(created.accreditations, ["ISO27001"]);

    let duplicate = issuer(Some("org-a"), false);
    assert_eq!(
        application
            .create_issuer_entity("user-a", duplicate)
            .await
            .unwrap_err(),
        TrustProfileApplicationError::Conflict("issuer_identifier_exists")
    );

    let revoked = application
        .update_issuer_entity(
            "user-a",
            "org-a",
            created.id,
            IssuerEntityPatch {
                compliance_status: Change::Set(IssuerEntityComplianceStatus::Revoked),
                revocation_reason: Some("compromised".into()),
                ..IssuerEntityPatch::default()
            },
            now() + Duration::minutes(1),
        )
        .await
        .unwrap();
    assert_eq!(revoked.revoked_by.as_deref(), Some("user-a"));
    assert_eq!(
        application
            .update_issuer_entity(
                "user-a",
                "org-a",
                revoked.id,
                IssuerEntityPatch {
                    compliance_status: Change::Set(IssuerEntityComplianceStatus::Compliant),
                    ..IssuerEntityPatch::default()
                },
                now() + Duration::minutes(2),
            )
            .await
            .unwrap_err(),
        TrustProfileApplicationError::Domain(
            marty_trust_profile::TrustDomainError::RevokedIssuerTerminal
        )
    );

    let mut private = issuer(Some("org-b"), false);
    private.metadata = json!({"jwk": {"kty": "EC", "d": "private"}});
    assert!(matches!(
        application.create_issuer_entity("user-a", private).await,
        Err(TrustProfileApplicationError::Domain(
            marty_trust_profile::TrustDomainError::PrivateCustodyMetadata(_)
        ))
    ));
}

#[tokio::test]
async fn tenant_safe_relationships_block_profile_deletion_until_unlinked() {
    let (repository, application) = harness();
    let created_profile = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: profile(),
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    let created_issuer = application
        .create_issuer_entity("user-a", issuer(Some("org-a"), false))
        .await
        .unwrap();
    let relationship = TrustProfileIssuer {
        id: Uuid::new_v4(),
        trust_profile_id: created_profile.id,
        issuer_id: created_issuer.id,
        trust_level: 100,
        relationship_status: TrustRelationshipStatus::Trusted,
        cascade_revocation_policy: CascadeRevocationPolicy::NotifyOnly,
        metadata: json!({}),
        created_at: now(),
        updated_at: now(),
    };
    let relationship = application
        .add_relationship("user-a", relationship)
        .await
        .unwrap();
    assert_eq!(
        application
            .delete_profile("user-a", created_profile.id)
            .await
            .unwrap_err(),
        TrustProfileApplicationError::Conflict("profile_has_trusted_issuers")
    );
    application
        .delete_relationship("user-a", created_profile.id, relationship.id)
        .await
        .unwrap();
    application
        .delete_profile("user-a", created_profile.id)
        .await
        .unwrap();
    assert!(repository
        .profile_by_id(created_profile.id)
        .await
        .unwrap()
        .is_none());

    let mut other_tenant = issuer(Some("org-b"), false);
    other_tenant.issuer_id = "did:web:other.example".into();
    repository.save_issuer_entity(&other_tenant).await.unwrap();
    let local_profile = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: profile(),
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    let cross_tenant = TrustProfileIssuer {
        id: Uuid::new_v4(),
        trust_profile_id: local_profile.id,
        issuer_id: other_tenant.id,
        trust_level: 100,
        relationship_status: TrustRelationshipStatus::Trusted,
        cascade_revocation_policy: CascadeRevocationPolicy::NotifyOnly,
        metadata: json!({}),
        created_at: now(),
        updated_at: now(),
    };
    assert!(matches!(
        application.add_relationship("user-a", cross_tenant).await,
        Err(TrustProfileApplicationError::NotFound("issuer_entity"))
    ));
}

#[tokio::test]
async fn dormant_registry_imports_preserve_full_features_and_reject_private_keys() {
    let (repository, application) = harness();
    let profile = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: profile(),
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    let source = application
        .save_registry_import_source(
            "user-a",
            RegistryImportSource {
                id: Uuid::new_v4(),
                trust_profile_id: profile.id,
                registry_type: RegistryImportType::IcaoPkd,
                registry_name: "ICAO PKD".into(),
                registry_url: Some("https://registry.example.test/pkd".into()),
                enabled: true,
                sync_enabled: true,
                last_synced_at: None,
                next_sync_at: Some(now()),
                sync_interval_hours: 24,
                credential_format_filter: vec!["MDOC".into()],
                metadata: json!({"mode": "delta"}),
                created_at: now(),
                updated_at: now(),
            },
        )
        .await
        .unwrap();
    let imported = RegistryImportedIssuer {
        id: Uuid::new_v4(),
        registry_source_id: source.id,
        trust_profile_id: profile.id,
        issuer_did: "did:web:imported.example".into(),
        issuer_name: Some("Imported issuer".into()),
        country_code: Some("US".into()),
        issuer_type: Some("MDL_ISSUER".into()),
        verification_keys: vec![json!({"kty": "EC", "crv": "P-256", "x": "x", "y": "y"})],
        credential_templates: vec![json!({"doctype": "org.iso.18013.5.1.mDL"})],
        status: "active".into(),
        imported_at: now(),
        valid_from: Some(now()),
        valid_until: None,
        created_at: now(),
        updated_at: now(),
    };
    application
        .save_registry_imported_issuer("user-a", imported.clone())
        .await
        .unwrap();

    let mut private = imported;
    private.id = Uuid::new_v4();
    private.verification_keys = vec![json!({"kty": "EC", "d": "private"})];
    assert!(matches!(
        application
            .save_registry_imported_issuer("user-a", private)
            .await,
        Err(TrustProfileApplicationError::Domain(
            marty_trust_profile::TrustDomainError::PrivateCustodyMetadata(_)
        ))
    ));

    application
        .delete_registry_import_source("user-a", source.id)
        .await
        .unwrap();
    assert!(repository
        .registry_imported_issuers(profile.id, None)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn organization_profiles_frameworks_and_owner_reads_use_the_same_native_application() {
    let (repository, application) = harness();
    let framework = TrustFramework {
        id: Uuid::new_v4(),
        code: "CUSTOM".into(),
        display_name: "Custom".into(),
        description: None,
        pkd_endpoints: Vec::new(),
        default_algorithms: vec!["ES256".into()],
        default_formats: vec!["MDOC".into()],
        validation_ruleset: json!({}),
        sync_config: json!({}),
        is_system: false,
        created_at: now(),
        updated_at: now(),
    };
    repository.save_framework(&framework).await.unwrap();
    let organization_profile = application
        .create_organization_profile(
            "user-a",
            OrganizationTrustProfile {
                id: Uuid::new_v4(),
                organization_id: "org-a".into(),
                framework_id: framework.id,
                name: "Regional trust".into(),
                display_name: None,
                description: None,
                enabled: true,
                use_case_tags: vec!["travel".into()],
                compliance_status: ComplianceStatus::SetupRequired,
                auto_generated: false,
                revocation_policy: None,
                time_policy: None,
                allowed_algorithms: Some(vec!["ES256".into()]),
                allowed_formats: Some(vec!["MDOC".into()]),
                allowed_issuers: None,
                denied_issuers: None,
                jurisdiction_filter: Some(vec!["us-ca".into()]),
                metadata: json!({"public": true}),
                created_at: now(),
                updated_at: now(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        organization_profile.jurisdiction_filter,
        Some(vec!["US-CA".into()])
    );
    assert_eq!(
        application.framework(framework.id).await.unwrap(),
        framework
    );
    let profiles = application
        .organization_profiles("user-a", "org-a")
        .await
        .unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0], organization_profile);
    assert!(matches!(
        application
            .update_organization_profile(
                "user-a",
                "org-a",
                organization_profile.id,
                OrganizationProfilePatch {
                    metadata: Change::Set(json!({"kms_provider": "vault"})),
                    ..OrganizationProfilePatch::default()
                },
                now() + Duration::minutes(1),
            )
            .await,
        Err(TrustProfileApplicationError::Domain(
            marty_trust_profile::TrustDomainError::PrivateCustodyMetadata(_)
        ))
    ));

    let profile = application
        .create_profile(
            "user-a",
            CreateProfileInput {
                profile: profile(),
                allowed_issuers_was_provided: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        application.profile_owner(profile.id).await.unwrap(),
        "org-a"
    );
}
