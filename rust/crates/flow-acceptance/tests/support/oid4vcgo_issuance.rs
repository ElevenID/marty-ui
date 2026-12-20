// The test starts at a pending offer. Only the disposable signer is in Go.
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
    proof_nonce::{ProofNonceRepository, ProofNonceService, SecureProofNonceGenerator},
    http::{router_with_credential_issuance, router_with_proof_nonce_and_rate_limit, router_with_token_exchange},
    token_exchange::{MartyTokenGenerator, TokenExchangeService},
    token_rate_limit::TokenRateLimiter,
    transport::TransportPolicy,
    IssuanceRuntime, IssuanceServiceConfig,
    token_postgres::PostgresTokenExchangeRepository,
};

const BASE: &str = "https://issuer.example";

struct Signer {
    socket: std::path::PathBuf,
    key: Value,
}

#[async_trait]
impl IssuerContextResolver for Signer {
    async fn resolve(
        &self,
        transaction: &CredentialTransaction,
        format: &str,
        _: bool,
    ) -> Result<IssuerContext, CredentialIssuanceError> {
        assert_eq!(format, "mso_mdoc");
        assert_eq!(transaction.issuer_did.as_deref(), Some(ISSUER));
        Ok(IssuerContext {
            issuer_profile_id: transaction.issuer_profile_id.clone().unwrap(),
            issuer_did: ISSUER.into(),
            signing_service_id: "disposable-mdl".into(),
            algorithm: "ES256".into(),
            verification_method_id: None,
            public_jwk: Some(self.key.clone()),
            certificate_chain: vec![],
            raw_context: json!({}),
        })
    }
}

#[async_trait]
impl CredentialBuilder for Signer {
    async fn build(
        &self,
        input: &CredentialBuildRequest,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        assert_eq!(input.credential_type, MDL);
        assert_eq!(input.remote_credential_format, "mso_mdoc");
        assert_eq!(input.issuer.public_jwk.as_ref(), Some(&self.key));
        let credential = exchange(
            &self.socket,
            json!({"holder":input.holder_jwk,"claims":input.claims,"doctype":input.credential_type}),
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
) -> ExistingCredential {
    let transaction = uuid::Uuid::new_v4().to_string();
    let code = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO issuance_service.issuance_transactions
         (id, organization_id, credential_template_id, status, pre_auth_code, claims,
          credential_type, credential_payload_format, issuer_did_override, issuer_algorithm,
          signing_service_id, issuer_profile_id, created_at, expires_at, validity_days)
         SELECT $1, organization_id, id, 'pending', $2, $3, credential_type,
                credential_payload_format, issuer_did, issuer_algorithm, 'disposable-mdl',
                $4, NOW(), NOW()+interval '5 minutes', 1
         FROM credential_template_service.credential_templates
         WHERE id=$5 AND organization_id=$6 AND status='active'",
    )
    .bind(&transaction)
    .bind(&code)
    .bind(json!({(CLAIM):fixture.adult,"family_name":"Undisclosed"}))
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(template)
    .bind(org.to_string())
    .execute(pool)
    .await
    .unwrap();
    let key = uuid::Uuid::new_v4().simple().to_string();
    let tokens = Arc::new(PostgresTokenExchangeRepository::new(pool.clone(), &key));
    let exchange_service = TokenExchangeService::new(
        tokens.clone(),
        Arc::new(RegisteredClientAuthenticator::new(tokens)),
        Arc::new(MartyDpopProofVerifier),
        Arc::new(MartyTokenGenerator),
        BASE,
    );
    let nonces = Arc::new(PostgresProofNonceRepository::new(pool.clone()));
    let repository = Arc::new(PostgresCredentialRepository::new(pool.clone(), &key));
    let signer = Arc::new(Signer {
        socket: socket.into(),
        key: json!(fixture.issuer),
    });
    let service = CredentialIssuanceService::new(
        CredentialPorts {
            repository: repository.clone(),
            nonce_repository: nonces.clone(),
            dpop_verifier: Arc::new(MartyDpopProofVerifier),
            proof_verifier: Arc::new(NativeCredentialProofVerifier),
            issuer_resolver: signer.clone(),
            builder: signer.clone(),
            lifecycle: signer,
            notification_ids: Arc::new(UuidNotificationIdGenerator),
        },
        BASE,
    );
    // Mount only the three production wallet handlers on the disposable listener.
    let config = IssuanceServiceConfig::from_values(std::iter::empty::<(String, String)>()).unwrap();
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
    let offer = json!({"port":port,"code":code,"aud":format!("{BASE}/org/{org}")});
    let path = socket.to_owned();
    let nonce = tokio::task::spawn_blocking(move || exchange(&path, offer)).await.unwrap();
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
