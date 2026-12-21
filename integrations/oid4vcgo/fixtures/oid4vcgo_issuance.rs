// Issuance creates the offer. The Go wallet consumes its inline URI.
// The token, nonce, proof verification and credential commit belong to Issuance.
use super::*;
use marty_issuance_service::{
    client_auth::RegisteredClientAuthenticator,
    credential_management_grpc::IssuanceGrpcPlatform,
    transaction_postgres::PostgresTransactionReadRepository,
    transaction_reads::TransactionReadService,
    credential::{
        BuiltCredential, CredentialBuildRequest, CredentialBuilder,
        CredentialIssuanceError, CredentialIssuanceService,
        CredentialPorts, CredentialRepository, CredentialTransaction,
        CredentialTransactionStatus, ExistingCredential,
        IssuerContext, IssuerContextResolver, UuidNotificationIdGenerator,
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

use marty_revocation_profile::DEFAULT_REVOCATION_PROFILE_ID as PROFILE;

// Only the fixture tenant and its active mDL template are in scope.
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
            revocation_profile_id: Some(PROFILE.into()),
            validity_days: 1,
            ..Default::default()
        })
    }
}

#[async_trait]
impl InitiationRevocationProfileValidator for CatalogFixture {
    async fn validate_active(&self, org: &str, profile: Option<&str>) -> Result<(), InitiationDependencyError> {
        assert_eq!(org, self.org);
        assert_eq!(profile, Some(PROFILE));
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
    pool: PgPool,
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
        let mut context = self.grant.resolve(&transaction.organization_id, did, "mdoc_dsc", format)
            .await.map_err(|_| unavailable())?;
        let profile = context["issuer_profile_id"].as_str().ok_or_else(unavailable)?;
        if transaction.issuer_profile_id.as_deref().is_some_and(|id| id != profile)
            || transaction.issuer_algorithm.as_deref() != Some("ES256")
        {
            return Err(unavailable());
        }
        let profile = profile.to_owned();
        if transaction.issuer_profile_id.is_some() && approval(&self.pool, &transaction.id,
            &transaction.organization_id, &profile).await.map_err(|_| unavailable())? != Some(self.grant.binding())
        {
            return Err(unavailable());
        }
        context["approval_transaction"] = json!(transaction.id);
        Ok(IssuerContext {
            issuer_profile_id: profile,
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
        let unavailable = || CredentialIssuanceError::IssuerUnavailable("inactive signing grant".into());
        let id = input.issuer.raw_context["approval_transaction"].as_str().ok_or_else(unavailable)?;
        if approval(&self.pool, id, &input.organization_id, &input.issuer.issuer_profile_id)
            .await.map_err(|_| unavailable())? != Some(self.grant.binding())
        {
            return Err(unavailable());
        }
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

fn credentials(
    pool: &PgPool,
    repository: &Arc<PostgresCredentialRepository>,
    nonces: &Arc<PostgresProofNonceRepository>,
    signer: &Arc<Signer>,
    status_url: &str,
) -> CredentialIssuanceService {
    CredentialIssuanceService::new(
        CredentialPorts {
            repository: repository.clone(),
            nonce_repository: nonces.clone(),
            dpop_verifier: Arc::new(MartyDpopProofVerifier),
            proof_verifier: Arc::new(NativeCredentialProofVerifier),
            issuer_resolver: signer.clone(),
            builder: signer.clone(),
            lifecycle: super::policy::lifecycle(pool, status_url),
            notification_ids: Arc::new(UuidNotificationIdGenerator),
        },
        BASE,
    )
}

// Reserve before releasing the offer. A retry can only recover the original
// binding, never replace it with the profile currently active in Redis.
impl ManagedGrant {
    fn binding(&self) -> Value {
        json!({"profile":self.profile, "version":self.version, "public":self.public})
    }

    async fn reserve(&self, pool: &PgPool, tx: &CredentialTransaction) -> bool {
        sqlx::query("INSERT INTO public.oid4vcgo_approvals
            (transaction_id, organization_id, profile_id, binding, expires_at)
            SELECT id, organization_id, issuer_profile_id, $4, expires_at
            FROM issuance_service.issuance_transactions
            WHERE id=$1 AND organization_id=$2 AND issuer_profile_id=$3
              AND status='pending' AND expires_at > clock_timestamp()
            ON CONFLICT (transaction_id) DO NOTHING")
            .bind(&tx.id).bind(&tx.organization_id).bind(self.profile["id"].as_str().unwrap())
            .bind(self.binding()).execute(pool).await.unwrap().rows_affected() == 1
    }
}

async fn approval<'a>(
    pool: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    id: &str, org: &str, profile: &str,
) -> Result<Option<Value>, sqlx::Error> {
    sqlx::query_scalar("SELECT a.binding FROM public.oid4vcgo_approvals a
        JOIN issuance_service.issuance_transactions t ON t.id=a.transaction_id
          AND t.organization_id=a.organization_id AND t.issuer_profile_id=a.profile_id
        WHERE t.id=$1 AND t.organization_id=$2 AND t.issuer_profile_id=$3
          AND t.status IN ('pending','authorized','signing')
          AND LEAST(a.expires_at,t.expires_at) > clock_timestamp()")
        .bind(id).bind(org).bind(profile).fetch_optional(pool).await
}

pub(super) async fn issue(
    pool: &PgPool,
    org: uuid::Uuid,
    template: &str,
    fixture: &Registration,
    socket: &Path,
    grant: Arc<ManagedGrant>,
    status_url: &str,
) -> (ExistingCredential, IssuanceGrpcPlatform) {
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
        pool: pool.clone(),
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
    assert!(signer.grant.reserve(pool, &created.transaction).await);
    let recovered = reserve().await.unwrap();
    assert!(!recovered.created);
    assert_eq!(created.transaction.id, recovered.transaction.id);
    assert!(created.transaction.pre_authorized_code == recovered.transaction.pre_authorized_code);
    let profile_id = recovered.transaction.issuer_profile_id.clone().unwrap();
    assert!(!signer.grant.reserve(pool, &recovered.transaction).await);
    let org_id = org.to_string();
    let tx = &recovered.transaction.id;
    assert_eq!(approval(pool, tx, &org_id, &profile_id).await.unwrap(), Some(signer.grant.binding()));
    assert!(approval(pool, tx, &uuid::Uuid::new_v4().to_string(), &profile_id).await.unwrap().is_none());
    assert!(approval(pool, tx, &org_id, "another-profile").await.unwrap().is_none());
    // Backdate only inside a rolled-back fixture transaction.
    let mut expired = pool.begin().await.unwrap();
    sqlx::query("UPDATE public.oid4vcgo_approvals SET expires_at=clock_timestamp() WHERE transaction_id=$1")
        .bind(tx).execute(&mut *expired).await.unwrap();
    assert!(approval(&mut *expired, tx, &org_id, &profile_id).await.unwrap().is_none());
    expired.rollback().await.unwrap();
    let mut revoked = signer.grant.profile.clone();
    revoked["status"] = json!("revoked");
    signer.grant.store.put(&org.to_string(), &profile_id, revoked).await.unwrap();
    let projector = InitiationOfferProjector::new(BASE, catalog).unwrap();
    let projected = projector.project(recovered, &request).await.unwrap();
    let transaction = projected.id;
    let service = credentials(pool, &repository, &nonces, &signer, status_url);
    let platform = IssuanceGrpcPlatform::new(
        initiation, projector, exchange_service.clone(), service.clone(),
        TransactionReadService::new(Arc::new(PostgresTransactionReadRepository::new(pool.clone())), None, BASE),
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
    server.abort();
    let _ = server.await;
    assert_eq!(result, "blocked");
    assert!(!signer.built.load(Ordering::SeqCst));
    let pending = repository.transaction_by_id(&transaction).await.unwrap().unwrap();
    assert_eq!(pending.status, CredentialTransactionStatus::Authorized);
    assert!(repository.credential_by_transaction(&transaction).await.unwrap().is_none());
    // Model an active replacement under the same profile id during downtime.
    let mut changed = signer.grant.profile.clone();
    changed["verification_method_id"] = json!(format!("{ISSUER}#replacement"));
    signer.grant.store.put(&org.to_string(), &profile_id, changed).await.unwrap();
    let input = json!([socket, key, transaction, status_url]);
    resume(input.clone()).await;
    let blocked = repository.transaction_by_id(&transaction).await.unwrap().unwrap();
    assert_eq!(blocked.status, CredentialTransactionStatus::Authorized);
    assert!(repository.credential_by_transaction(&transaction).await.unwrap().is_none());
    // Only the fixture controller restores the approved profile.
    signer.grant.store.put(&org.to_string(), &profile_id, signer.grant.profile.clone()).await.unwrap();
    resume(input).await;
    let row = repository.transaction_by_id(&transaction).await.unwrap().unwrap();
    assert_eq!(row.status, CredentialTransactionStatus::Issued);
    assert!(approval(pool, &transaction, &org_id, &profile_id).await.unwrap().is_none());
    assert_eq!(row.organization_id, org.to_string());
    assert_eq!(row.credential_template_id, template);
    let issued = repository.credential_by_transaction(&transaction).await.unwrap().unwrap();
    let committed = json!({"credential":issued.credential,"notification_id":issued.notification_id});
    assert_eq!(exchange(socket, committed), "received");
    (issued, platform)
}

async fn resume(input: Value) {
    tokio::task::spawn_blocking(move || {
        let mut child = std::process::Command::new(env::current_exe().unwrap())
            .args(["--ignored", "--exact", "public_gateway::oid4vcgo::registered::issuance::resume_credential", "--nocapture"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn().unwrap();
        serde_json::to_writer(child.stdin.take().unwrap(), &input).unwrap();
        assert!(child.wait().unwrap().success());
    }).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "spawned only by the registered wallet harness"]
async fn resume_credential() {
    let (socket, key, transaction, status_url): (std::path::PathBuf, String, String, String) =
        serde_json::from_reader(std::io::stdin().lock()).unwrap();
    let options: PgConnectOptions = env::var("HAIP_FLOW_POSTGRES_TEST_URL").unwrap().parse().unwrap();
    assert_eq!(options.get_host(), "127.0.0.1");
    assert_eq!(options.get_database(), Some("marty_haip_http_test"));
    let pool = PgPool::connect_with(options).await.unwrap();
    let repository = Arc::new(PostgresCredentialRepository::new(pool.clone(), &key));
    let pending = repository.transaction_by_id(&transaction).await.unwrap().unwrap();
    assert_eq!(pending.status, CredentialTransactionStatus::Authorized);
    let id = pending.issuer_profile_id.as_deref().unwrap();
    let approval = approval(&pool, &transaction, &pending.organization_id, id).await.unwrap().unwrap();
    let (store, service) = signing_services().await;
    let grant = Arc::new(ManagedGrant {
        version: approval["version"].as_str().unwrap().into(),
        profile: approval["profile"].clone(),
        public: serde_json::from_value(approval["public"].clone()).unwrap(),
        store, service,
    });
    let signer = Arc::new(Signer {
        pool: pool.clone(),
        grant, built: AtomicBool::new(false), socket: socket.clone(),
    });
    let nonces = Arc::new(PostgresProofNonceRepository::new(pool.clone()));
    let service = credentials(&pool, &repository, &nonces, &signer, &status_url);
    let config = IssuanceServiceConfig::from_values(std::iter::empty::<(String, String)>()).unwrap();
    let runtime = IssuanceRuntime::new(&config).unwrap();
    let credential = router_with_credential_issuance(
        runtime.state(), marty_oid4vci::discovery::StaticDiscoveryDocuments::new(BASE, &config.issuer_display_name),
        TransportPolicy::new(config.cors_allowed_origins.clone()), service,
    );
    let app = axum::Router::new().route("/v1/issuance/credential", axum::routing::post_service(credential));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let nonce = tokio::task::spawn_blocking(move || exchange(&socket, json!({"port":port}))).await.unwrap();
    server.abort();
    if nonce == "blocked" {
        assert!(!signer.built.load(Ordering::SeqCst));
    } else {
        assert!(signer.built.load(Ordering::SeqCst));
        assert!(!nonces.consume_proof_nonce(&nonce).await.unwrap());
    }
}
