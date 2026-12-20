// Issuance creates the offer. The Go wallet consumes its inline URI.
// The token, nonce, proof verification and credential commit belong to Issuance.
use super::*;
use marty_issuance_service::{
    client_auth::RegisteredClientAuthenticator,
    credential::{
        AllocatedCredentialStatus, BuiltCredential, CredentialBuildRequest, CredentialBuilder,
        CredentialIssuanceError, CredentialIssuanceService,
        CredentialLifecycle, CredentialPorts, CredentialRepository, CredentialTransaction,
        CredentialTransactionStatus, ExistingCredential,
        IssuedCredential, IssuerContext, IssuerContextResolver, UuidNotificationIdGenerator,
    },
    credential_issuer::NativeCredentialProofVerifier,
    credential_postgres::PostgresCredentialRepository,
    dpop::MartyDpopProofVerifier,
    ephemeral_postgres::PostgresProofNonceRepository,
    initiation::{
        InitiationDependencyError, InitiationOrganizationValidator, InitiationPorts,
        InitiationRequest, InitiationRevocationProfileValidator, InitiationService,
        InitiationTemplate, InitiationTemplateResolver, OrganizationValidation,
        SecureInitiationSeedGenerator, SystemInitiationClock,
    },
    initiation_dependencies::{
        HttpInitiationRelatedResourceValidator, PostgresInitiationApplicationClaimsResolver,
    },
    initiation_response::{
        InitiationDidcommDelivery, InitiationDidcommDeliveryError,
        InitiationDidcommDeliveryReceipt, InitiationOfferProjector,
    },
    proof_nonce::{ProofNonceRepository, ProofNonceService, SecureProofNonceGenerator},
    http::{router_with_credential_issuance, router_with_proof_nonce_and_rate_limit, router_with_token_exchange},
    token_exchange::{MartyTokenGenerator, TokenExchangeService},
    token_rate_limit::TokenRateLimiter,
    transport::TransportPolicy,
    IssuanceRuntime, IssuanceServiceConfig,
    token_postgres::PostgresTokenExchangeRepository,
};

const BASE: &str = "https://issuer.example";

// Only the fixture tenant and its active mDL template are in scope. There
// is no external revocation profile or DIDComm delivery in this exchange.
struct CatalogFixture {
    org: String,
    pool: PgPool,
}

#[async_trait]
impl InitiationOrganizationValidator for CatalogFixture {
    async fn validate(&self, org: &str) -> OrganizationValidation {
        assert_eq!(org, self.org);
        OrganizationValidation::Found
    }
}

#[async_trait]
impl InitiationTemplateResolver for CatalogFixture {
    async fn resolve(&self, id: &str) -> Result<InitiationTemplate, InitiationDependencyError> {
        let (credential_type, credential_payload_format, issuer_did, issuer_algorithm) =
            sqlx::query_as::<_, (String, String, String, String)>(
                "SELECT credential_type, credential_payload_format, issuer_did, issuer_algorithm
                 FROM credential_template_service.credential_templates
                 WHERE id=$1 AND organization_id=$2 AND status='active'",
            )
            .bind(id)
            .bind(&self.org)
            .fetch_one(&self.pool)
            .await
            .unwrap();
        assert_eq!(credential_type, MDL);
        assert_eq!(credential_payload_format, "MDOC");
        Ok(InitiationTemplate {
            credential_type,
            credential_payload_format,
            issuer_did: Some(issuer_did),
            issuer_algorithm: Some(issuer_algorithm),
            validity_days: 1,
            ..Default::default()
        })
    }
}

#[async_trait]
impl InitiationRevocationProfileValidator for CatalogFixture {
    async fn validate_active(&self, org: &str, profile: Option<&str>) -> Result<(), InitiationDependencyError> {
        assert_eq!(org, self.org);
        assert!(profile.is_none());
        Ok(())
    }
}

#[async_trait]
impl InitiationDidcommDelivery for CatalogFixture {
    async fn deliver(
        &self,
        _: &CredentialTransaction,
        _: &str,
    ) -> Result<InitiationDidcommDeliveryReceipt, InitiationDidcommDeliveryError> {
        unreachable!("inline pre-authorized offer")
    }
}

struct Signer {
    grant: Arc<ManagedGrant>,
    built: AtomicBool,
    socket: std::path::PathBuf,
}

#[async_trait]
impl IssuerContextResolver for Signer {
    async fn resolve(
        &self,
        transaction: &CredentialTransaction,
        format: &str,
        _: bool,
    ) -> Result<IssuerContext, CredentialIssuanceError> {
        let unavailable = || CredentialIssuanceError::IssuerUnavailable("inactive signing grant".into());
        let did = transaction.issuer_did.as_deref().ok_or_else(unavailable)?;
        let context = self.grant.resolve(&transaction.organization_id, did, "mdoc_dsc", format)
            .await.map_err(|_| unavailable())?;
        let profile = context["issuer_profile_id"].as_str().ok_or_else(unavailable)?;
        if transaction.issuer_profile_id.as_deref().is_some_and(|id| id != profile)
            || transaction.issuer_algorithm.as_deref() != Some("ES256")
        {
            return Err(unavailable());
        }
        Ok(IssuerContext {
            issuer_profile_id: profile.into(),
            issuer_did: ISSUER.into(),
            signing_service_id: MANAGED.into(),
            algorithm: "ES256".into(),
            verification_method_id: Some(context["verification_method_id"].as_str().unwrap().into()),
            public_jwk: Some(json!(self.grant.public)),
            certificate_chain: vec![],
            raw_context: context,
        })
    }
}

#[async_trait]
impl CredentialBuilder for Signer {
    async fn build(
        &self,
        input: &CredentialBuildRequest,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        assert!(!self.built.swap(true, Ordering::SeqCst), "duplicate signing attempt");
        let context = self.grant.resolve(&input.organization_id, &input.issuer.issuer_did,
            "mdoc_dsc", &input.remote_credential_format).await
            .map_err(|_| CredentialIssuanceError::IssuerUnavailable("profile changed".into()))?;
        assert_eq!(context["issuer_profile_id"], input.issuer.issuer_profile_id);
        assert_eq!(context["signing_key_reference"].as_str(), input.issuer.signing_key_reference());
        assert_eq!(input.credential_type, MDL);
        assert_eq!(input.remote_credential_format, "mso_mdoc");
        assert_eq!(input.issuer.public_jwk.as_ref(), Some(&json!(self.grant.public)));
        let credential = exchange(
            &self.socket,
            json!({"ref":context["signing_key_reference"],"version":context["key_version"],
                "holder":input.holder_jwk,"claims":input.claims,"doctype":input.credential_type}),
        );
        Ok(BuiltCredential {
            credential_id: input.credential_id.clone(),
            credential,
        })
    }
}

// The disposable mDL uses the issuer's status reference. It has no external
// signed status list, application delivery or renewal.
#[async_trait]
impl CredentialLifecycle for Signer {
    async fn ensure_ready(
        &self,
        transaction: &CredentialTransaction,
        _: &IssuerContext,
    ) -> Result<(), CredentialIssuanceError> {
        assert!(transaction.application_id.is_none());
        Ok(())
    }

    async fn allocate_status(
        &self,
        transaction: &CredentialTransaction,
        _: &str,
        _: &str,
    ) -> Result<AllocatedCredentialStatus, CredentialIssuanceError> {
        assert!(transaction.revocation_profile_id.is_none());
        Ok(AllocatedCredentialStatus {
            revocation_profile_id: None,
            entries: vec![],
        })
    }

    async fn after_issued(
        &self,
        _: &CredentialTransaction,
        _: &IssuedCredential,
        _: &str,
    ) -> Result<(), CredentialIssuanceError> {
        Ok(())
    }
}

pub(super) async fn issue(
    pool: &PgPool,
    org: uuid::Uuid,
    template: &str,
    fixture: &Registration,
    socket: &Path,
    grant: Arc<ManagedGrant>,
) -> ExistingCredential {
    let key = uuid::Uuid::new_v4().simple().to_string();
    let tokens = Arc::new(PostgresTokenExchangeRepository::new(pool.clone(), &key));
    let exchange_service = TokenExchangeService::new(
        tokens.clone(),
        Arc::new(RegisteredClientAuthenticator::new(tokens.clone())),
        Arc::new(MartyDpopProofVerifier),
        Arc::new(MartyTokenGenerator),
        BASE,
    );
    let nonces = Arc::new(PostgresProofNonceRepository::new(pool.clone()));
    let repository = Arc::new(PostgresCredentialRepository::new(pool.clone(), &key));
    let signer = Arc::new(Signer {
        grant,
        built: AtomicBool::new(false),
        socket: socket.into(),
    });
    let config = IssuanceServiceConfig::from_values(std::iter::empty::<(String, String)>()).unwrap();
    let catalog = Arc::new(CatalogFixture { org: org.to_string(), pool: pool.clone() });
    let initiation = InitiationService::new(
        InitiationPorts {
            repository: repository.clone(),
            organizations: catalog.clone(),
            clients: tokens,
            templates: catalog.clone(),
            revocation_profiles: catalog.clone(),
            applications: Arc::new(PostgresInitiationApplicationClaimsResolver::new(pool.clone())),
            related_resources: Arc::new(HttpInitiationRelatedResourceValidator::new(
                config.vcdm_related_resource_urls.clone(),
                config.vcdm_related_resource_max_bytes,
                config.vcdm_related_resource_timeout,
            ).unwrap()),
            issuer_resolver: signer.clone(),
            seeds: Arc::new(SecureInitiationSeedGenerator),
            clock: Arc::new(SystemInitiationClock),
        },
        BASE,
    ).unwrap();
    let request: InitiationRequest = serde_json::from_value(json!({
        "organization_id":org,"credential_template_id":template,"issuer_did":ISSUER,
        "claims":{(CLAIM):fixture.adult,"family_name":"Undisclosed"}
    })).unwrap();
    let idempotency = uuid::Uuid::new_v4().to_string();
    let reserve = || initiation.initiate(&request, Some(&idempotency));
    let created = reserve().await.unwrap();
    assert!(created.created);
    let recovered = reserve().await.unwrap();
    assert!(!recovered.created);
    assert_eq!(created.transaction.id, recovered.transaction.id);
    assert!(created.transaction.pre_authorized_code == recovered.transaction.pre_authorized_code);
    let profile_id = recovered.transaction.issuer_profile_id.clone().unwrap();
    let mut revoked = signer.grant.profile.clone();
    revoked["status"] = json!("revoked");
    signer.grant.store.put(&org.to_string(), &profile_id, revoked).await.unwrap();
    let projected = InitiationOfferProjector::new(BASE, catalog).unwrap()
        .project(recovered, &request).await.unwrap();
    let transaction = projected.id;
    let service = CredentialIssuanceService::new(
        CredentialPorts {
            repository: repository.clone(),
            nonce_repository: nonces.clone(),
            dpop_verifier: Arc::new(MartyDpopProofVerifier),
            proof_verifier: Arc::new(NativeCredentialProofVerifier),
            issuer_resolver: signer.clone(),
            builder: signer.clone(),
            lifecycle: signer.clone(),
            notification_ids: Arc::new(UuidNotificationIdGenerator),
        },
        BASE,
    );
    // Mount only the three production wallet handlers on the disposable listener.
    let runtime = IssuanceRuntime::new(&config).unwrap();
    let discovery = || marty_oid4vci::discovery::StaticDiscoveryDocuments::new(
        BASE, &config.issuer_display_name,
    );
    let transport = || TransportPolicy::new(config.cors_allowed_origins.clone());
    let token = router_with_token_exchange(runtime.state(), discovery(), transport(), exchange_service);
    let nonce = router_with_proof_nonce_and_rate_limit(
        runtime.state(), discovery(), transport(),
        ProofNonceService::new(nonces.clone(), Arc::new(SecureProofNonceGenerator)),
        TokenRateLimiter::legacy_defaults(),
    );
    let credential = router_with_credential_issuance(runtime.state(), discovery(), transport(), service);
    use axum::routing::post_service;
    let app = axum::Router::new()
        .route("/v1/issuance/token", post_service(token))
        .route("/v1/issuance/nonce", post_service(nonce))
        .route("/v1/issuance/credential", post_service(credential));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let offer = json!({"port":port,"uri":projected.credential_offer_uri});
    let path = socket.to_owned();
    let result = tokio::task::spawn_blocking(move || exchange(&path, offer)).await.unwrap();
    assert_eq!(result, "blocked");
    assert!(!signer.built.load(Ordering::SeqCst));
    let pending = repository.transaction_by_id(&transaction).await.unwrap().unwrap();
    assert_eq!(pending.status, CredentialTransactionStatus::Authorized);
    assert!(repository.credential_by_transaction(&transaction).await.unwrap().is_none());
    signer.grant.store.put(&org.to_string(), &profile_id, signer.grant.profile.clone()).await.unwrap();
    let path = socket.to_owned();
    let nonce = tokio::task::spawn_blocking(move || exchange(&path, json!("retry"))).await.unwrap();
    server.abort();
    assert!(!nonces.consume_proof_nonce(&nonce).await.unwrap());
    let row = repository.transaction_by_id(&transaction).await.unwrap().unwrap();
    assert_eq!(row.status, CredentialTransactionStatus::Issued);
    assert_eq!(row.organization_id, org.to_string());
    assert_eq!(row.credential_template_id, template);
    let issued = repository.credential_by_transaction(&transaction).await.unwrap().unwrap();
    let committed = json!({"credential":issued.credential,"notification_id":issued.notification_id});
    assert_eq!(exchange(socket, committed), "received");
    issued
}
