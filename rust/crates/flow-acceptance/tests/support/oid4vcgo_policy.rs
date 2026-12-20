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
use marty_service_runtime::{RemoteTlsIdentityFiles, TlsIdentityNames, WorkloadTlsFiles};
use std::time::Duration;
use tokio::net::TcpListener;

pub(in super::super) struct Remote {
    pub(in super::super) client: GrpcPresentationPolicyProvider,
    pub(super) store: Arc<pp::PostgresPolicyStore>,
    pub(in super::super) binding: Value,
    pub(in super::super) status_reads: Arc<AtomicUsize>,
    pub(super) retired: Arc<AtomicBool>,
    status: Arc<Mutex<&'static str>>,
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

impl Remote {
    // Counterfactual Policy calls only. Never submit a revoked record to
    // Flow and then revive it to allow the same transaction.
    pub(in super::super) async fn check_inactive_status(
        &self,
        request: &PresentationEvaluationRequest,
    ) {
        for state in ["suspended", "revoked"] {
            let before = self.status_reads.load(Ordering::SeqCst);
            *self.status.lock().unwrap() = state;
            let denied = self.client.evaluate(request).await.unwrap();
            assert_eq!(self.status_reads.load(Ordering::SeqCst), before + 1);
            assert_eq!(denied.decision, "deny", "{state}");
            assert!(denied.verified_claims.is_empty(), "{state}");
        }
        *self.status.lock().unwrap() = "active";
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
        let status = Arc::new(Mutex::new("active"));
        let record = status.clone();
        let status_route = get(
            move |headers: HeaderMap, axum::extract::Path(id): axum::extract::Path<String>| {
                let reference = reference.clone();
                let reads = reads.clone();
                let state = *record.lock().unwrap();
                async move {
                    assert_eq!(headers["x-api-key"], STATUS_KEY);
                    assert_eq!(headers["x-organization-id"], org.to_string());
                    if id != reference {
                        return Err(StatusCode::NOT_FOUND);
                    }
                    if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Ok(Json(json!({
                        "id":"test-licence","mdoc_status_reference":reference,"status":state
                    })))
                }
            },
        );
        let template_path = format!(
            "/internal/v1/organizations/{org}/credential-templates/pilot-mdl/verification-type"
        );
        let api = Router::new()
            .route(&format!("/internal/v1/trust-profiles/{profile_id}"), trust)
            .route(&template_path, template)
            .route("/status/{id}", status_route);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let sources = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let timeout = Duration::from_secs(5);
        let control = Arc::new(
            pp::NativePresentationControlPlane::connect_lazy(
                &base,
                &base,
                &format!("{base}/status/{{credential_id}}"),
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
            servers: [server, sources],
        }
    }
}
