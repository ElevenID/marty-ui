// For registered flows only. Run the real Policy owner and its
// native verifier with test HTTP sources on loopback. No derived claims,
// issuer trust results or holder authentication flags come from the wallet.
use super::*;
use axum::http::StatusCode;
use marty_credential_template as ct;
use marty_flow::{
    FlowGrpcChannelFactories, FlowWorkloadChannelFactory, GrpcPresentationPolicyProvider,
};
use marty_issuance_service::{
    credential_lifecycle::PostgresCredentialLifecycle,
    credential_management::{
        CredentialLifecycleAction, CredentialManagementRepository, CredentialManagementService,
        ManagedCredential,
    },
    credential_management_events::CredentialLifecycleEventBus,
    credential_management_grpc::CredentialManagementGrpcService,
    issuance_proto::{
        issuance_service_client::IssuanceServiceClient, issuance_service_server::IssuanceServiceServer,
        GetCredentialStatusRequest, StreamCredentialEventsRequest,
    },
    credential_management_http::CredentialManagementHttpService,
    credential_management_postgres::PostgresCredentialManagementRepository,
    http::router_with_credential_management,
    transport::TransportPolicy,
    IssuanceRuntime, IssuanceServiceConfig,
};
use marty_revocation_profile::{self as rp, DEFAULT_REVOCATION_PROFILE_ID as PROFILE};
use marty_oid4vci::discovery::StaticDiscoveryDocuments;
use marty_service_runtime::{RemoteTlsIdentityFiles, TlsIdentityNames, WorkloadTlsFiles};
use marty_trust_profile::{self as tp, TrustProfileRepository};
use pp::PresentationTrustResolver;
use std::time::Duration;
use tokio::net::TcpListener;

pub(in super::super) struct Remote {
    pub(in super::super) client: GrpcPresentationPolicyProvider,
    pub(super) store: Arc<pp::PostgresPolicyStore>,
    pub(in super::super) binding: Value,
    pub(in super::super) status_reads: Arc<AtomicUsize>,
    pub(super) profiles: Arc<tp::PostgresTrustProfileRepository>,
    pub(super) templates: Arc<ct::PostgresCredentialTemplateStore>,
    control: Arc<pp::NativePresentationControlPlane>,
    status: CredentialManagementHttpService,
    issued_id: String,
    publication: Publication,
    pub(in super::super) active: std::sync::OnceLock<PresentationEvaluationRequest>,
    servers: [tokio::task::JoinHandle<()>; 4],
}

impl Drop for Remote {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
    }
}

const STATUS_KEY: &str = "disposable-issuance-status-key-00000001";

// Exercise the authenticated status writer and public JSON reader on a
// separate listener. Policy still checks the issuer-bound mDL reference.
struct Publication {
    owner: rp::RevocationProfileService,
    base: String,
    events_url: String,
    socket: std::path::PathBuf,
    row: ManagedCredential,
}

impl Publication {
    async fn check(&self, expected: u8) {
        let org = &self.row.organization_id;
        assert_eq!(self.row.revocation_profile_id.as_deref(), Some(PROFILE));
        let [entry] = self.row.status_list_entries.as_slice() else {
            panic!("expected one reserved mDL status entry")
        };
        assert_eq!(entry["status_list_id"], PROFILE);
        assert_eq!(entry["type"], "TokenStatusListEntry");
        let index = usize::try_from(entry["index"].as_u64().unwrap()).unwrap();
        let record = self.owner.status_list(PROFILE, org, rp::StatusListFormat::TokenStatusList)
            .await.unwrap();
        assert_eq!(record.get(index).unwrap(), expected);
        let path = format!("/v1/organizations/{org}/revocation-profiles/{PROFILE}/status-lists/token-status-list/revocation");
        let canonical = format!("{PUBLIC}{path}");
        assert_eq!(entry["status_list_uri"], canonical);
        let response = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none()).build().unwrap()
            .get(format!("{}{path}", self.base)).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["sub"], canonical);
        assert_eq!(body["status_list"], json!(record.token_claim().unwrap()));
        // The independent consumer receives the published list and reserved
        // reference, never the expected status or a precomputed decision.
        let observed = exchange(&self.socket, json!({
            "reference":{"uri":canonical,"idx":index}, "list":body["status_list"],
        }));
        assert_eq!(observed, expected.to_string());
    }
}

const PUBLIC: &str = "https://status.example";

pub(super) fn lifecycle(pool: &PgPool, base: &str) -> Arc<PostgresCredentialLifecycle> {
    Arc::new(PostgresCredentialLifecycle::new(
        pool.clone(), base.parse().unwrap(), Some(WORKLOAD), Duration::from_secs(5),
    ).unwrap())
}

async fn start_publication(pool: &PgPool, org: &str) -> (
    rp::RevocationProfileService, String, tokio::task::JoinHandle<()>,
) {
    rp::migrate_and_seed(pool, org, PUBLIC).await.unwrap();
    let owner = rp::RevocationProfileService::new(
        Arc::new(rp::PgProfileRepository::from_pool(pool.clone())),
        Arc::new(rp::RedisStatusRepository::connect(&env::var("HAIP_PROFILE_REDIS_URL").unwrap())
            .await.unwrap()),
        PUBLIC,
    ).unwrap();
    let profile = owner.get(PROFILE).await.unwrap();
    assert_eq!(profile.organization_id, org);
    assert_eq!(profile.status, rp::RevocationProfileStatus::Active);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    // Only internal service-token routes and the public list are used.
    let auth = rp::OrganizationAuthorization::connect_lazy(base.clone(), None).unwrap();
    let app = rp::RevocationProfileHttp::new(owner.clone(), Arc::new(auth))
        .with_internal_service_token(Some(WORKLOAD.into())).unwrap().router();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (owner, base, server)
}

async fn migrate(pool: &PgPool, org: uuid::Uuid) {
    // Registered exchanges share the disposable database and use distinct records.
    let fresh: bool = sqlx::query_scalar("SELECT to_regnamespace('issuance_service') IS NULL")
        .fetch_one(pool)
        .await
        .unwrap();
    if fresh {
        sqlx::raw_sql(include_str!(
            "../../../rust/services/organization/migrations/0001_organization_schema.sql"
        ))
        .execute(pool)
        .await
        .unwrap();
        ct::migration::migrate_credential_template_schema(pool)
            .await
            .unwrap();
        tp::run_migrations(pool).await.unwrap();
        marty_issuance_service::migration::migrate_owned_schema(pool, org)
            .await
            .unwrap();
    }
    // Pilot-only storage. Leave the Issuance service's owned schema intact.
    sqlx::query("CREATE TABLE IF NOT EXISTS public.oid4vcgo_approvals (
        transaction_id varchar PRIMARY KEY REFERENCES issuance_service.issuance_transactions(id) ON DELETE CASCADE,
        organization_id varchar NOT NULL, profile_id varchar NOT NULL,
        binding jsonb NOT NULL, expires_at timestamptz NOT NULL
    )").execute(pool).await.unwrap();
    marty_issuance_service::migration::validate(pool)
        .await
        .unwrap();
}

fn internal<T>(message: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request.metadata_mut().insert("x-service-token", WORKLOAD.parse().unwrap());
    request.set_timeout(Duration::from_secs(5));
    request
}

impl Remote {
    // Re-evaluate after the committed Flow decision. Never restore a revoked row.
    pub(super) async fn check_inactive_status(&self) {
        let request = self.active.get().unwrap();
        let row = &self.publication.row;
        let subscribe = || StreamCredentialEventsRequest {
            organization_id: row.organization_id.clone(),
            credential_template_id: row.credential_template_id.clone(),
            event_types: vec![],
        };
        let connect = || IssuanceServiceClient::connect(self.publication.events_url.clone());
        let mut client = connect().await.unwrap();
        let denied = client.stream_credential_events(subscribe()).await.err().unwrap();
        assert_eq!(denied.code(), tonic::Code::Unauthenticated);
        let mut events = client.stream_credential_events(internal(subscribe())).await.unwrap().into_inner();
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
            let event = tokio::time::timeout(Duration::from_secs(2), events.message()).await.unwrap().unwrap().unwrap();
            assert_eq!(event.organization_id, row.organization_id);
            assert_eq!(event.credential_template_id, row.credential_template_id);
            assert_eq!(event.event_type, action.event_type());
            assert_eq!(event.status, state.status);
            assert_eq!(event.credential_id, row.id);
            assert_eq!(event.transaction_id, row.transaction_id);
            drop(events);
            drop(client);
            // Reconnect and subscribe before reconciling current state.
            // The Issuance event bus has no historical replay log.
            client = connect().await.unwrap();
            events = client.stream_credential_events(internal(subscribe())).await.unwrap().into_inner();
            let snapshot = client.get_credential_status(internal(GetCredentialStatusRequest {
                credential_id: row.id.clone(),
            })).await.unwrap().into_inner();
            assert_eq!(snapshot.id, row.id);
            assert_eq!(snapshot.status, state.status);
            self.publication.check(if matches!(action, CredentialLifecycleAction::Suspend) { 2 } else { 1 }).await;
            let before = self.status_reads.load(Ordering::SeqCst);
            let denied = self.client.evaluate(request).await.unwrap();
            assert_eq!(self.status_reads.load(Ordering::SeqCst), before + 1);
            assert_eq!(denied.decision, "deny", "{action:?}");
            assert!(denied.verified_claims.is_empty(), "{action:?}");
        }
    }

    pub(super) async fn check_catalog_changes(&self, policy: &pp::PresentationPolicy) {
        let id = &policy.credential_requirements[0].credential_template_id;
        let org = policy.organization_id;
        let mut template = self.templates.template_by_id(id).await.unwrap().unwrap();
        template.deprecate(time::OffsetDateTime::now_utc());
        self.templates.save_template(&template).await.unwrap();
        let changed = self.control.load_credential_template(id, org).await.unwrap();
        assert_eq!(changed.status, "DEPRECATED");
        assert_eq!(changed.doctype.as_deref(), Some(MDL));

        self.suspend_profile(policy).await;
    }

    pub(super) async fn suspend_profile(&self, policy: &pp::PresentationPolicy) {
        let profile_id = policy.trust_profile_id.unwrap();
        let mut profile = self
            .profiles
            .profile_by_id(profile_id)
            .await
            .unwrap()
            .unwrap();
        let previous = profile.updated_at;
        profile.suspend(time::OffsetDateTime::now_utc());
        assert!(self
            .profiles
            .save_profile(&profile, Some(previous))
            .await
            .unwrap());
        let retired = self.client.get_policy(&policy.id.to_string()).await;
        assert!(matches!(retired, Err(FlowProviderError::Rejected { .. })));
    }

    pub(super) async fn start(
        pool: &PgPool,
        policy: &pp::PresentationPolicy,
        fixture: &Registration,
        socket: &Path,
        document: Arc<ManagedGrant>,
    ) -> Self {
        let org = policy.organization_id;
        let profile_id = policy.trust_profile_id.unwrap();
        let template_id = &policy.credential_requirements[0].credential_template_id;
        migrate(pool, org).await;
        sqlx::query(
            "INSERT INTO credential_template_service.credential_templates
             (id, organization_id, name, status, credential_type, vct, doctype, claims,
              supported_formats, credential_payload_format, issuer_did, issuer_algorithm,
              trust_profile_id, compliance_profile_id, created_at, updated_at)
             VALUES ($1,$2,$1,'active',$3,'',$3,$4,jsonb_build_array('MDOC'::text),'MDOC',$5,'ES256',
                     $6,'10000000-0000-0000-0000-000000000002',NOW(),NOW())",
        )
        .bind(template_id)
        .bind(org.to_string())
        .bind(MDL)
        .bind(json!([{"name":CLAIM,"claim_type":"boolean","mdoc_namespace":NAMESPACE,
            "mdoc_element_identifier":CLAIM}]))
        .bind(ISSUER)
        .bind(profile_id.to_string())
        .execute(pool)
        .await
        .unwrap();
        let (revocation, base, publisher) = start_publication(pool, &org.to_string()).await;
        let delivery = lifecycle(pool, &base);
        let (issued, platform) = issuance::issue(pool, org, template_id, fixture, socket, document, &base).await;
        let reference = marty_mdoc_status_binding::MdocStatusReference::from_issuer_signed_base64(
            &issued.credential,
        )
        .unwrap();
        let issued_id = issued.id;
        let profiles = Arc::new(tp::PostgresTrustProfileRepository::new(pool.clone()));
        let templates = Arc::new(ct::PostgresCredentialTemplateStore::new(pool.clone()));
        let now = time::OffsetDateTime::now_utc();
        let profile: tp::TrustProfile = serde_json::from_value(json!({
            "id":profile_id,"organization_id":org,"name":format!("Pilot {profile_id}"),
            "status":"active","profile_type":"CUSTOM","compliance_status":"COMPLIANT",
            "trust_purposes":["CREDENTIAL_ISSUER"],"supported_formats":["MDOC"],
            "allowed_issuers":[reference.issuer_id()],"auto_generated":false,
            "system_issuer_overrides":{},"compatible_compliance_codes":[],
            "trust_sources":[{"id":uuid::Uuid::new_v4(),"name":"Pilot CA","source_type":"ROOT_CA",
                "enabled":true,"certificate_pem":fixture.issuer_ca,"pinned_certificates":[],
                "refresh_interval_hours":24,"registry_sequence":0,"registry_entries":{}}],
            "validation_rules":{"allowed_algorithms":["ES256"],"allow_self_signed":true},
            "certificate_policy":{"trust_anchor_validity":"SUPPLIED_ONLY","trust_anchor_constraints":"SUPPLIED_ONLY","direct_pin_self_signature":"NOT_REQUIRED"},
            "time_policy":{"clock_skew_seconds":0},
            "revocation_policy":{"check_mode":"HARD_FAIL","check_crl":false,"check_ocsp":false,
                "check_status_list":true,"offline_grace_period_hours":0},
            "created_at":marty_service_contracts::utc_timestamp::format(now).unwrap(),
            "updated_at":marty_service_contracts::utc_timestamp::format(now).unwrap()
        }))
        .unwrap();
        assert!(profiles.save_profile(&profile, None).await.unwrap());
        let status_reads = Arc::new(AtomicUsize::new(0));
        let reads = status_reads.clone();
        let reference = reference.to_string();
        let repository = Arc::new(PostgresCredentialManagementRepository::new(pool.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let events_url = format!("http://{}", listener.local_addr().unwrap());
        let events = CredentialLifecycleEventBus::default();
        let publication = Publication {
            owner: revocation, base, events_url, socket: socket.into(),
            row: repository.get(&issued_id).await.unwrap().unwrap(),
        };
        publication.check(0).await;
        let lifecycle = CredentialManagementService::new(
            repository, Arc::new(delivery.status_publisher()), Arc::new(events.clone()),
        );
        let grpc = CredentialManagementGrpcService::new(lifecycle.clone(), events, platform, Some(WORKLOAD));
        let subscriber = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(IssuanceServiceServer::new(grpc))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await.unwrap();
        });
        let status = CredentialManagementHttpService::new(lifecycle, Some(STATUS_KEY));
        let tenant = org.to_string();
        let active = status
            .get_status(&reference, Some(STATUS_KEY), Some(&tenant))
            .await
            .unwrap();
        assert_eq!(active.id, issued_id);
        assert_eq!(active.status, "active");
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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let timeout = Duration::from_secs(5);
        let token = Some(WORKLOAD);
        let auth = Arc::new(
            mmf_security::ServiceTokenAuthenticator::new(Some(WORKLOAD.into()), true).unwrap(),
        );
        let trust = tp::trust_profile_router(tp::TrustProfileHttpState {
            flow_owner: None,
            application: Arc::new(tp::TrustProfileApplication::new(
                profiles.clone(),
                Arc::new(
                    tp::NativeTrustProfileControlPlane::connect_lazy(&base, token, timeout).unwrap(),
                ),
            )),
            repository: profiles.clone(),
            service_authenticator: auth.clone(),
            internal_api_key: None,
            registry_synchronizer: Arc::new(
                tp::NativeTrustRegistrySynchronizer::new(profiles.clone(), timeout, [], None)
                    .unwrap(),
            ),
        });
        let dependencies = Arc::new(
            ct::control_plane::NativeCredentialTemplateControlPlane::connect_lazy(
                &base, &base, token, base.clone(), None, base.clone(), timeout,
            )
            .unwrap(),
        );
        let template = ct::http_service::credential_template_router(
            ct::http_service::CredentialTemplateHttpState {
                application: Arc::new(ct::application::CredentialTemplateApplication::new(
                    templates.clone(),
                    dependencies.clone(),
                )),
                registry_application: Arc::new(
                    ct::registry_application::CredentialTemplateRegistryApplication::new(
                        templates.clone(),
                        templates.clone(),
                        dependencies,
                    ),
                ),
                service_authenticator: auth,
                environment: ct::RuntimeEnvironment::Test,
            },
        );
        let api = Router::new()
            .nest("/trust", trust)
            .nest("/templates", template)
            .nest("/owner", issuance);
        let sources = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let control = Arc::new(
            pp::NativePresentationControlPlane::connect_lazy(
                &base,
                &format!("{base}/trust"),
                &format!("{base}/owner/v1/issuance/credentials/{{credential_id}}/status"),
                Some(WORKLOAD),
                Some(STATUS_KEY),
                timeout,
            )
            .unwrap()
            .with_verification_sources(&format!("{base}/templates"), &base)
            .unwrap(),
        );
        let current = control
            .load_credential_template(template_id, org)
            .await
            .unwrap();
        assert_eq!(current.status, "ACTIVE");
        assert_eq!(current.doctype.as_deref(), Some(MDL));
        let foreign = uuid::Uuid::new_v4();
        assert!(control.load_profile(profile_id, foreign).await.is_err());
        assert!(control
            .load_credential_template(template_id, foreign)
            .await
            .is_err());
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
        let app = Arc::new(pp::PolicyApplication::new(store.clone(), control.clone()));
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
            profiles,
            templates,
            control,
            status_reads,
            status,
            issued_id,
            active: Default::default(),
            publication,
            servers: [server, sources, publisher, subscriber],
        }
    }
}
