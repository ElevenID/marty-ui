// The test starts at a pending offer. Only the disposable signer is in Go.
// The token, nonce, proof verification and credential commit belong to Issuance.
use super::*;
use marty_issuance_service::{
    client_auth::RegisteredClientAuthenticator,
    credential::{
        AllocatedCredentialStatus, BuiltCredential, CredentialBuildRequest, CredentialBuilder,
        CredentialIssuanceDisposition, CredentialIssuanceError, CredentialIssuanceService,
        CredentialLifecycle, CredentialPorts, CredentialRequest, CredentialTransaction,
        IssuedCredential, IssuerContext, IssuerContextResolver, UuidNotificationIdGenerator,
    },
    credential_issuer::NativeCredentialProofVerifier,
    credential_postgres::PostgresCredentialRepository,
    dpop::MartyDpopProofVerifier,
    ephemeral_postgres::PostgresProofNonceRepository,
    proof_nonce::{ProofNonceRepository, ProofNonceService, SecureProofNonceGenerator},
    token_exchange::{
        MartyTokenGenerator, TokenExchangeRequest, TokenExchangeService, PRE_AUTHORIZED_GRANT,
    },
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
) -> IssuedCredential {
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
    let grant = TokenExchangeRequest {
        grant_type: PRE_AUTHORIZED_GRANT.into(),
        pre_authorized_code: Some(code),
        ..Default::default()
    };
    let endpoint = format!("{BASE}/token");
    let token = exchange_service.exchange(&grant, None, &endpoint).await.unwrap();
    assert!(exchange_service.exchange(&grant, None, &endpoint).await.is_err());
    let nonces = Arc::new(PostgresProofNonceRepository::new(pool.clone()));
    let nonce = ProofNonceService::new(nonces.clone(), Arc::new(SecureProofNonceGenerator))
        .issue()
        .await
        .unwrap()
        .c_nonce;
    let proof = exchange(socket, json!({"nonce":nonce,"aud":format!("{BASE}/org/{org}")}));
    let signer = Arc::new(Signer {
        socket: socket.into(),
        key: json!(fixture.issuer),
    });
    let service = CredentialIssuanceService::new(
        CredentialPorts {
            repository: Arc::new(PostgresCredentialRepository::new(pool.clone(), &key)),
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
    let request: CredentialRequest = serde_json::from_value(json!({
        "proofs":{"jwt":[proof]},"credential_configuration_id":format!("{MDL}#mdoc")
    }))
    .unwrap();
    let auth = format!("Bearer {}", token.access_token);
    let endpoint = format!("{BASE}/credential");
    let redeem = || service.issue_with_outcome(&request, Some(&auth), None, &endpoint);
    let result = redeem().await.unwrap();
    assert_eq!(result.disposition, CredentialIssuanceDisposition::Committed);
    let issued = result.issued_credential.unwrap();
    assert_eq!(issued.transaction_id, transaction);
    assert_eq!(issued.organization_id, org.to_string());
    assert_eq!(issued.credential_template_id, template);
    assert!(!nonces.consume_proof_nonce(&nonce).await.unwrap());
    let replay = redeem().await.unwrap();
    assert_eq!(replay.disposition, CredentialIssuanceDisposition::Replay);
    assert!(replay.issued_credential.is_none());
    assert!(replay.response.credentials == result.response.credentials);
    assert!(result.response.credentials[0]["credential"] == issued.credential);
    assert_eq!(replay.response.notification_id, result.response.notification_id);
    assert_eq!(exchange(socket, result.response.credentials[0].clone()), "received");
    issued
}
