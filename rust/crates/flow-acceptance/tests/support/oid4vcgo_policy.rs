// For registered flows only. Run the real Policy owner and its
// native verifier with test HTTP sources on loopback. No derived claims,
// issuer trust results or holder authentication flags come from the wallet.
use super::*;
use axum::{
    http::{HeaderMap, StatusCode},
    routing::get,
    Json,
};
use marty_flow::{
    FlowGrpcChannelFactories, FlowWorkloadChannelFactory, GrpcPresentationPolicyProvider,
};
use marty_issuance_service::{
    credential_management::{
        CredentialLifecycleAction, CredentialLifecycleEvent, CredentialLifecycleEventSink,
        CredentialManagementPortError, CredentialManagementService, CredentialStatusPublisher,
        ManagedCredential,
    },
    credential_management_http::CredentialManagementHttpService,
    credential_management_postgres::PostgresCredentialManagementRepository,
    http::router_with_credential_management,
    transport::TransportPolicy,
    IssuanceRuntime, IssuanceServiceConfig,
};
use marty_oid4vci::discovery::StaticDiscoveryDocuments;
use marty_service_runtime::{RemoteTlsIdentityFiles, TlsIdentityNames, WorkloadTlsFiles};
use std::time::Duration;
use tokio::net::TcpListener;

pub(in super::super) struct Remote {
    pub(in super::super) client: GrpcPresentationPolicyProvider,
    pub(super) store: Arc<pp::PostgresPolicyStore>,
    pub(in super::super) binding: Value,
    pub(in super::super) status_reads: Arc<AtomicUsize>,
    pub(super) retired: Arc<AtomicBool>,
    status: CredentialManagementHttpService,
    issued_id: String,
    pub(in super::super) active: std::sync::OnceLock<PresentationEvaluationRequest>,
    servers: [tokio::task::JoinHandle<()>; 2],
}

impl Drop for Remote {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
    }
}

const STATUS_KEY: &str = "disposable-issuance-status-key-00000001";

// Publication and event delivery stay local. Issuance owns the database
// transitions, audit events, management authorization and status response.
struct LocalDelivery;

#[async_trait]
impl CredentialStatusPublisher for LocalDelivery {
    async fn publish(
        &self,
        _: &ManagedCredential,
        _: CredentialLifecycleAction,
        _: Option<&str>,
    ) -> Result<(), CredentialManagementPortError> {
        Ok(())
    }
}

#[async_trait]
impl CredentialLifecycleEventSink for LocalDelivery {
    async fn emit(&self, _: CredentialLifecycleEvent) {}
}

async fn seed_issuance(pool: &PgPool, org: uuid::Uuid, reference: &str, issued: &str) -> String {
    // Registered exchanges share the disposable database and use distinct records.
    let fresh: bool = sqlx::query_scalar("SELECT to_regnamespace('issuance_service') IS NULL")
        .fetch_one(pool)
        .await
        .unwrap();
    if fresh {
        for migration in [
            include_str!("../../../../services/organization/migrations/0001_organization_schema.sql"),
            include_str!("../../../../services/credential-template/migrations/0001_credential_template_schema.sql"),
            include_str!("../../../../services/credential-template/migrations/0002_legacy_data_reconciliation.sql"),
        ] {
            sqlx::raw_sql(migration).execute(pool).await.unwrap();
        }
        marty_issuance_service::migration::migrate_owned_schema(pool, org)
            .await
            .unwrap();
    }
    marty_issuance_service::migration::validate(pool)
        .await
        .unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO issuance_service.issued_credentials
         (id,transaction_id,organization_id,credential_template_id,issuer_did,status,
          mdoc_status_reference,credential_jwt,credential_hash,status_updated_at,revoked,issued_at)
         VALUES ($1,$1,$2,'pilot-mdl',$3,'active',$4,$5,$6,NOW(),false,NOW())",
    )
    .bind(&id)
    .bind(org.to_string())
    .bind(ISSUER)
    .bind(reference)
    .bind(issued)
    .bind(hex::encode(Sha256::digest(issued.as_bytes())))
    .execute(pool)
    .await
    .unwrap();
    id
}

impl Remote {
    // Re-evaluate after the committed Flow decision. Never restore a revoked row.
    pub(super) async fn check_inactive_status(&self) {
        let request = self.active.get().unwrap();
        for action in [
            CredentialLifecycleAction::Suspend,
            CredentialLifecycleAction::Revoke,
        ] {
            let state = self
                .status
                .transition(
                    &self.issued_id,
                    Some(STATUS_KEY),
                    Some(&request.organization_id),
                    action,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(state.status, action.target_status().as_str());
            let before = self.status_reads.load(Ordering::SeqCst);
            let denied = self.client.evaluate(request).await.unwrap();
            assert_eq!(self.status_reads.load(Ordering::SeqCst), before + 1);
            assert_eq!(denied.decision, "deny", "{action:?}");
            assert!(denied.verified_claims.is_empty(), "{action:?}");
        }
    }

    pub(super) async fn start(
        pool: &PgPool,
        policy: &pp::PresentationPolicy,
        fixture: &Registration,
    ) -> Self {
        let org = policy.organization_id;
        let profile_id = policy.trust_profile_id.unwrap();
        // The status database is indexed from the issuer's complete original
        // output before presentation. Never echo a holder-supplied reference.
        let reference = marty_mdoc_status_binding::MdocStatusReference::from_issuer_signed_base64(
            &fixture.issued,
        )
        .unwrap();
        let profile = json!({
            "id":profile_id,"organization_id":org,"status":"ACTIVE",
            "trust_purposes":["CREDENTIAL_ISSUER"], "supported_formats":["MDOC"],
            "allowed_issuers":[reference.issuer_id()],
            "trust_sources":[{"source_type":"ROOT_CA","enabled":true,"certificate_pem":fixture.issuer_ca}],
            "allowed_algorithms":["ES256"],"min_key_size_rsa":2048,"min_key_size_ec":256,
            "require_key_usage":true,"max_chain_depth":5,"allow_self_signed":true,
            "certificate_policy":{"trust_anchor_validity":"SUPPLIED_ONLY","trust_anchor_constraints":"SUPPLIED_ONLY","direct_pin_self_signature":"NOT_REQUIRED"},
            "time_policy":{"max_clock_skew_seconds":0,"credential_freshness_hours":null,"require_not_before":true,"require_expiration":true},
            "revocation_policy":{"check_mode":"HARD_FAIL","check_crl":false,"check_ocsp":false,"check_status_list":true,"cache_duration_hours":1,"offline_grace_period_hours":0},
            "revocation_services":{"enabled_methods":["STATUS_LIST"]}
        });
        let retired = Arc::new(AtomicBool::new(false));
        let inactive = retired.clone();
        let status_reads = Arc::new(AtomicUsize::new(0));
        let reads = status_reads.clone();
        let reference = reference.to_string();
        let trust = get(move |headers: HeaderMap| {
            let mut document = profile.clone();
            if inactive.load(Ordering::SeqCst) {
                document["status"] = json!("INACTIVE");
            }
            async move {
                assert_eq!(headers["x-service-token"], WORKLOAD);
                Json(document)
            }
        });
        let template = get(move |headers: HeaderMap| async move {
            assert_eq!(headers["x-service-token"], WORKLOAD);
            Json(json!({
                "id":"pilot-mdl","organization_id":org,"credential_type":MDL,
                "doctype":MDL,"vct":null,"status":"ACTIVE"
            }))
        });
        let issued_id = seed_issuance(pool, org, &reference, &fixture.issued).await;
        let lifecycle = CredentialManagementService::new(
            Arc::new(PostgresCredentialManagementRepository::new(pool.clone())),
            Arc::new(LocalDelivery),
            Arc::new(LocalDelivery),
        );
        let status = CredentialManagementHttpService::new(lifecycle, Some(STATUS_KEY));
        let tenant = org.to_string();
        assert!(status
            .get_status(&reference, None, Some(&tenant))
            .await
            .is_err());
        let other = uuid::Uuid::new_v4().to_string();
        assert!(status
            .get_status(&reference, Some(STATUS_KEY), Some(&other))
            .await
            .is_err());
        let config =
            IssuanceServiceConfig::from_values(std::iter::empty::<(String, String)>()).unwrap();
        let runtime = IssuanceRuntime::new(&config).unwrap();
        let issuance = router_with_credential_management(
            runtime.state(),
            StaticDiscoveryDocuments::new(&config.issuer_base_url, &config.issuer_display_name),
            TransportPolicy::new(config.cors_allowed_origins),
            status.clone(),
        )
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let unavailable = reads.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if unavailable {
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Ok(next.run(request).await)
                }
            },
        ));
        let template_path = format!(
            "/internal/v1/organizations/{org}/credential-templates/pilot-mdl/verification-type"
        );
        let api = Router::new()
            .route(&format!("/internal/v1/trust-profiles/{profile_id}"), trust)
            .route(&template_path, template)
            .nest("/owner", issuance);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let sources = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let timeout = Duration::from_secs(5);
        let control = Arc::new(
            pp::NativePresentationControlPlane::connect_lazy(
                &base,
                &base,
                &format!("{base}/owner/v1/issuance/credentials/{{credential_id}}/status"),
                Some(WORKLOAD),
                Some(STATUS_KEY),
                timeout,
            )
            .unwrap()
            .with_verification_sources(&base, &base)
            .unwrap(),
        );
        let verifier = Arc::new(
            pp::VerifiedFactsOrchestrator::new(
                Arc::new(pp::RustCredentialKernel),
                control.clone(),
                control.clone(),
            )
            .unwrap(),
        );
        pp::migrate_presentation_policy_schema(pool).await.unwrap();
        let store = Arc::new(pp::PostgresPolicyStore::new(pool.clone()));
        store.save_policy(policy).await.unwrap();
        let app = Arc::new(pp::PolicyApplication::new(store.clone(), control));
        let values = &fixture.workload;
        let tls = |prefix: &str| WorkloadTlsFiles {
            ca_certificate: std::path::PathBuf::from(&values["MARTY_TEST_POLICY_WORKLOAD_CA_CERT"]),
            identity: RemoteTlsIdentityFiles::from_values(
                |key| values.get(key).map(String::as_str),
                TlsIdentityNames::files(prefix),
                timeout,
                16,
            )
            .unwrap()
            .unwrap(),
        };
        let mut config = pp::PresentationPolicyServiceConfig::from_values([
            ("ENVIRONMENT".into(), "test".into()),
            (
                "DATABASE_URL".into(),
                env::var("HAIP_FLOW_POSTGRES_TEST_URL").unwrap(),
            ),
        ])
        .unwrap();
        config.workload_server_tls = Some(tls("MARTY_TEST_POLICY_GRPC_SERVER_TLS"));
        let security = Arc::new(pp::PresentationGrpcSecurity::from_config(&config).unwrap());
        let acceptor = security.server_tls_acceptor().await.unwrap().unwrap();
        let service =
            pp::PresentationPolicyGrpcService::new(app, verifier, Some(WORKLOAD.into()), true)
                .unwrap()
                .with_workload_security(security);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let channel = FlowWorkloadChannelFactory::Keyless {
            target: format!("https://{}", listener.local_addr().unwrap()),
            files: tls("MARTY_TEST_POLICY_FLOW_CLIENT_TLS"),
        };
        let server = tokio::spawn(async move {
            use pp::presentation_policy_proto::presentation_policy_service_server::PresentationPolicyServiceServer;
            tonic::transport::Server::builder()
                .add_service(PresentationPolicyServiceServer::new(service))
                .serve_with_incoming(marty_service_runtime::keyless_incoming(listener, acceptor))
                .await
                .unwrap();
        });
        let channels = FlowGrpcChannelFactories {
            organization: channel.clone(),
            credential_template: channel.clone(),
            issuance: channel.clone(),
            presentation_policy: channel,
        };
        let clients = channels.connect().await.unwrap();
        let id = policy.id.to_string();
        let wrong = clients
            .clone()
            .providers(Some("wrong-service-credential-for-policy-0001"))
            .unwrap();
        assert!(matches!(
            wrong.presentation_policy.get_policy(&id).await,
            Err(FlowProviderError::Rejected { .. })
        ));
        let client = clients
            .providers(Some(WORKLOAD))
            .unwrap()
            .presentation_policy;
        let saved = client.get_policy(&id).await.unwrap();
        assert_eq!(saved.policy_revision, pp::policy_revision(policy).unwrap());
        assert_eq!(saved.certificate_policy_bindings.len(), 1);
        let binding = json!(saved.certificate_policy_bindings[0]);
        assert_eq!(binding["profile"]["id"], json!(profile_id));
        Self {
            client,
            store,
            binding,
            retired,
            status_reads,
            status,
            issued_id,
            active: Default::default(),
            servers: [server, sources],
        }
    }
}
