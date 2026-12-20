//! Production Gateway and HTTP upstream around the actual Flow router.
use async_trait::async_trait;
use axum::{
    extract::Request,
    middleware::{self, Next},
    Router,
};
use marty_gateway::{
    authorization::{OrganizationMembership, OrganizationMembershipProvider},
    contract::GatewayContract,
    discovery::ReleaseIdentity,
    middleware::{ApiKeyIdentity, GatewayIdentityProvider, GatewayRateLimiter, SessionIdentity},
    registry::StaticServiceRegistry,
    runtime::{
        gateway_router, EventStreamProvider, EventStreamSubscription, GatewayDomainEventStream,
        GatewayRuntimeState, ReadinessProvider, ReadinessServiceStatus, ResourceOwnerContext,
        ResourceOwnerProvider,
    },
    transport::ReqwestUpstream,
};
use mmf_platform::{GatewayProxy, InMemoryIdempotencyStore, ProxyConfig};
use mmf_security::{InMemoryRateLimiter, SecurityError};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

pub(super) const WORKLOAD: &str = "public-demo-gateway-workload-credential-0001";
struct NoVisitorAuthority;
#[async_trait]
impl GatewayIdentityProvider for NoVisitorAuthority {
    async fn validate_session(&self, _: &str) -> Result<Option<SessionIdentity>, SecurityError> {
        Ok(None)
    }
    async fn validate_api_key(&self, _: &str) -> Result<Option<ApiKeyIdentity>, SecurityError> {
        Ok(None)
    }
}
#[async_trait]
impl OrganizationMembershipProvider for NoVisitorAuthority {
    async fn get_membership(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Option<OrganizationMembership>, SecurityError> {
        panic!("anonymous verification has no visitor membership")
    }
}
#[async_trait]
impl ResourceOwnerProvider for NoVisitorAuthority {
    async fn resolve_organization(
        &self,
        _: &str,
        _: &str,
        _: &ResourceOwnerContext,
    ) -> Result<Option<String>, SecurityError> {
        panic!("public catalog owns the tenant")
    }
}
#[async_trait]
impl EventStreamProvider for NoVisitorAuthority {
    async fn subscribe(
        &self,
        _: EventStreamSubscription,
    ) -> Result<GatewayDomainEventStream, SecurityError> {
        panic!("verification uses no management stream")
    }
}
#[async_trait]
impl ReadinessProvider for NoVisitorAuthority {
    async fn check_services(&self, _: &[String]) -> BTreeMap<String, ReadinessServiceStatus> {
        BTreeMap::new()
    }
    fn all_services(&self) -> Vec<String> {
        vec![]
    }
}

pub struct PublicGateway {
    pub router: Router,
    pub observed: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
    public_server: Option<tokio::task::JoinHandle<()>>,
}
impl Drop for PublicGateway {
    fn drop(&mut self) {
        self.server.abort();
        if let Some(server) = &self.public_server {
            server.abort();
        }
    }
}

pub async fn wrap(
    flow: Router,
    origin: &str,
    public_listener: Option<tokio::net::TcpListener>,
) -> PublicGateway {
    let observed = Arc::new(AtomicUsize::new(0));
    let counter = observed.clone();
    let flow = flow.layer(middleware::from_fn(move |request: Request, next: Next| {
        let counter = counter.clone();
        async move {
            assert_eq!(request.headers()["x-service-token"], WORKLOAD);
            for name in [
                "cookie",
                "authorization",
                "x-api-key",
                "x-user-id",
                "x-organization-id",
                "x-api-key-id",
                "x-api-key-scopes",
                "x-authenticated-user-id",
                "idempotency-key",
                "if-none-match",
            ] {
                assert!(
                    !request.headers().contains_key(name),
                    "visitor {name} reached Flow"
                );
            }
            counter.fetch_add(1, Ordering::SeqCst);
            next.run(request).await
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, flow).await.unwrap() });
    let contract = GatewayContract::load().unwrap();
    let registry =
        StaticServiceRegistry::from_urls(&BTreeMap::from([("flows".into(), url)])).unwrap();
    let upstream = ReqwestUpstream::with_client(
        1024 * 1024,
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    )
    .unwrap();
    let proxy = GatewayProxy::new(
        contract
            .proxy_route_table_with_passport_native(false)
            .unwrap(),
        Arc::new(registry),
        Arc::new(upstream),
        ProxyConfig::default(),
    )
    .unwrap();
    let unused = Arc::new(NoVisitorAuthority);
    let state = GatewayRuntimeState::new(
        contract
            .runtime_route_table_with_passport_native(false)
            .unwrap(),
        proxy,
        unused.clone(),
        unused.clone(),
        unused.clone(),
        unused.clone(),
        unused,
        vec![],
        GatewayRateLimiter::new(Arc::new(InMemoryRateLimiter::default()), 1000).unwrap(),
        Arc::new(InMemoryIdempotencyStore::new(60000, 5000).unwrap()),
        [origin.into()],
        origin,
        origin,
        "demo.example",
        None,
        "unused-signing-key",
        "unused-issuance-key",
        ReleaseIdentity::default(),
    )
    .unwrap()
    .with_service_token(Some(WORKLOAD.into()))
    .unwrap();
    let router = gateway_router(Arc::new(state));
    let public_server = public_listener.map(|listener| {
        let app = router.clone();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() })
    });
    PublicGateway {
        router,
        observed,
        server,
        public_server,
    }
}

// The OID4VCgo pilot owns the wallet, issuer and disposable plugin. Reuse the
// public gateway here so the Go verifier sees the bytes actually opened by
// Flow's scoped signing provider. Exercise rejection and terminal retries
// on synthetic rows. No new presentation can produce an allow decision.
mod oid4vcgo {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request as HttpRequest,
    };
    use marty_flow::{
        flow_read_router, FlowHttpState, FlowKeyEnvelopeProvider, FlowProviderError,
        FlowProviderRegistry, HttpSigningProvider, PostgresFlowRepository,
    };
    use marty_signing_keys::{
        flow_envelope::OpenBaoEnvelopeProvider,
        http::{router_with_runtime_kms, RuntimeKmsProviders},
    };
    use serde::Deserialize;
    use serde_json::{json, Value};
    use sqlx::{postgres::PgConnectOptions, PgPool};
    use std::{env, fs, path::Path, sync::Mutex};
    use tower::ServiceExt;

    const ORIGIN: &str = "https://verifier.example";

    #[derive(Deserialize)]
    struct Fixture {
        tenant: String,
        flow: String,
        version: String,
        jwe: String,
        dc: bool,
    }

    // Observe the first successful response without changing the bytes or
    // supplying a fallback. Failure must propagate through the normal routes.
    struct Observe {
        provider: HttpSigningProvider,
        calls: AtomicUsize,
        opened: Mutex<Option<Vec<u8>>>,
    }

    #[async_trait]
    impl FlowKeyEnvelopeProvider for Observe {
        async fn decrypt_haip_response(
            &self,
            tenant: &str,
            flow: &str,
            version: &str,
            jwe: &str,
        ) -> Result<Vec<u8>, FlowProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let bytes = self
                .provider
                .decrypt_haip_response(tenant, flow, version, jwe)
                .await?;
            self.opened
                .lock()
                .unwrap()
                .get_or_insert_with(|| bytes.clone());
            Ok(bytes)
        }
    }

    async fn submit(gateway: &PublicGateway, input: &Fixture) -> (u16, Value) {
        let route = format!("/v1/flows/instances/{}/submit", input.flow);
        let request = if input.dc {
            HttpRequest::post(format!("{route}/dc-api"))
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"protocol":"openid4vp-v1-signed","origin":ORIGIN,
                    "data":{"response":input.jwe}})
                    .to_string(),
                ))
        } else {
            HttpRequest::post(route)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("response={}", input.jwe)))
        }
        .unwrap();
        let response = gateway.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), 16384).await.unwrap();
        (
            status,
            serde_json::from_slice(&body).expect("gateway response must be JSON"),
        )
    }

    #[tokio::test]
    #[ignore = "requires the OID4VCgo pilot's disposable PostgreSQL and OpenBao"]
    async fn signed_response() {
        let input: Fixture = serde_json::from_reader(std::io::stdin().lock()).unwrap();
        let address = env::var("BAO_ADDR").unwrap();
        assert!(address.starts_with("https://127.0.0.1:"));
        let work = env::var("MARTY_TEST_WORK").unwrap();
        let work = Path::new(&work);
        let kms = OpenBaoEnvelopeProvider::new(address, "unused-transit-credential")
            .unwrap()
            .with_haip_token_file(work.join("grant"))
            .unwrap();
        let api_key = uuid::Uuid::new_v4().to_string();
        let signing = router_with_runtime_kms(
            api_key.clone(),
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            RuntimeKmsProviders {
                flow_envelopes: Some(kms),
                integration_secret_envelopes: None,
            },
            None,
            None,
            Default::default(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/internal/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, signing).await.unwrap() });
        let client = |credential: &str| {
            HttpSigningProvider::new(&url, credential, super::super::ISSUER_SIGN).unwrap()
        };
        let provider = client(&api_key);
        let (org, id, version) = (&input.tenant, &input.flow, &input.version);
        let key = provider.resolve_haip_key(org, id, version).await.unwrap();
        assert!(client("incorrect-test-internal-credential")
            .resolve_haip_key(org, id, version)
            .await
            .is_err());
        assert!(provider
            .decrypt_haip_response("other_org", id, version, &input.jwe)
            .await
            .is_err());
        assert!(provider
            .decrypt_haip_response(org, "other_flow", version, &input.jwe)
            .await
            .is_err());

        let options: PgConnectOptions = env::var("HAIP_FLOW_POSTGRES_TEST_URL")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(options.get_host(), "127.0.0.1");
        assert_eq!(options.get_database(), Some("marty_haip_http_test"));
        let pool = PgPool::connect_with(options).await.unwrap();
        sqlx::raw_sql(include_str!(
            "../../../../services/flow/migrations/0001_flow_schema.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let context = json!({
            "oid4vp_profile":"haip", "haip_response_encryption_key_reference":key.key_reference,
            "haip_response_encryption_public_jwk":key.public_jwk, "dc_api_expected_origins":[ORIGIN]
        });
        // The signed wallet response belongs to a different pending request.
        // DC API binds the browser origin and redirect binds the returned state.
        let mut pending = context.clone();
        pending["nonce"] = json!("fixture-nonce");
        if input.dc {
            pending["dc_api_expected_origins"] = json!(["https://other.example"]);
        } else {
            pending["oid4vp_expected_state"] = json!(id);
        }
        sqlx::query(
            "INSERT INTO flow_service.flow_instances
             (id, flow_definition_id, organization_id, status, context)
             VALUES ($1, '__verification__', $2, 'awaiting_wallet', $3)",
        )
        .bind(id)
        .bind(org)
        .bind(&pending)
        .execute(&pool)
        .await
        .unwrap();

        let observed = Arc::new(Observe {
            provider,
            calls: AtomicUsize::new(0),
            opened: Mutex::new(None),
        });
        let flow = flow_read_router(FlowHttpState {
            issuance_prerequisite_authenticator: None,
            service_authenticator: Some(Arc::new(
                mmf_security::ServiceTokenAuthenticator::new(Some(WORKLOAD.into()), true).unwrap(),
            )),
            repository: PostgresFlowRepository::new(pool.clone()),
            providers: Arc::new(FlowProviderRegistry {
                flow_key_envelope: Some(observed.clone()),
                ..Default::default()
            }),
            public_base_url: ORIGIN.into(),
            verification: Default::default(),
            application_approval: Default::default(),
        });
        let gateway = wrap(flow, ORIGIN, None).await;
        if input.dc {
            let path = format!("/v1/flows/instances/{id}/submit/dc-api");
            let preflight = HttpRequest::builder()
                .method("OPTIONS")
                .uri(&path)
                .header("origin", ORIGIN)
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "content-type")
                .body(Body::empty())
                .unwrap();
            let reply = gateway.router.clone().oneshot(preflight).await.unwrap();
            assert!(reply.status().is_success());
            assert_eq!(reply.headers()["access-control-allow-methods"], "POST");
            assert_eq!(
                reply.headers()["access-control-allow-headers"],
                "Content-Type"
            );
            for origin in [None, Some("https://other.example")] {
                let mut request = HttpRequest::post(&path);
                if let Some(value) = origin {
                    request = request.header("origin", value);
                }
                let reply = gateway
                    .router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(reply.status(), 403);
            }
            assert_eq!(gateway.observed.load(Ordering::SeqCst), 0);
            let mismatch = HttpRequest::post(&path)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"origin":"https://other.example","data":{"response":input.jwe}})
                        .to_string(),
                ))
                .unwrap();
            let reply = gateway.router.clone().oneshot(mismatch).await.unwrap();
            assert_eq!(reply.status(), 400);
            let body = to_bytes(reply.into_body(), 16384).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"],
                "dc_api_origin_mismatch"
            );
            assert!(observed.opened.lock().unwrap().is_none());
        }
        // Compare the full stored row and require empty nonce and callback tables
        // for this transaction. Do not print wallet or grant data on failure.
        let untouched = || {
            sqlx::query_scalar::<_, Value>(
                "SELECT to_jsonb(i) FROM flow_service.flow_instances i WHERE i.id=$1
                 AND NOT EXISTS (SELECT 1 FROM flow_service.flow_nonce_consumptions WHERE flow_instance_id=i.id)
                 AND NOT EXISTS (SELECT 1 FROM flow_service.flow_callback_outbox WHERE flow_instance_id=i.id)"
            ).bind(id).fetch_one(&pool)
        };
        let before = untouched().await.unwrap();
        assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
        let (status, body) = submit(&gateway, &input).await;
        assert_eq!(status, 400);
        // The MMF gateway promotes a nested error code and places the
        // remaining object under details. A string detail becomes the description.
        if input.dc {
            assert_eq!(body["error"], "invalid_request");
            assert_eq!(
                body["details"]["error_description"],
                "Origin does not match expected_origins"
            );
        } else {
            assert_eq!(body["error"], "verification_submission_invalid");
            assert_eq!(
                body["error_description"],
                "FLOW.VERIFICATION_SUBMISSION_STATE_MISMATCH"
            );
        }
        assert_eq!(observed.calls.load(Ordering::SeqCst), 1);
        assert!(observed.opened.lock().unwrap().take().is_some());
        assert!(untouched().await.unwrap() == before);

        sqlx::query(
            "UPDATE flow_service.flow_instances SET status='cancelled', context=$2 WHERE id=$1",
        )
        .bind(id)
        .bind(&context)
        .execute(&pool)
        .await
        .unwrap();
        let before = untouched().await.unwrap();
        let (status, body) = submit(&gateway, &input).await;
        assert_eq!(status, 400);
        assert_eq!(body["error"], "verification_submission_invalid");
        assert_eq!(
            body["error_description"],
            "FLOW.VERIFICATION_SUBMISSION_INVALID_STATE"
        );
        assert_eq!(observed.calls.load(Ordering::SeqCst), 1);
        assert!(untouched().await.unwrap() == before);

        // Seed a separate terminal replay case with the same scoped key.
        sqlx::query("UPDATE flow_service.flow_instances SET status='completed', result=$2, completed_at=now() WHERE id=$1")
            .bind(id).bind(json!({"submission_digest":"0".repeat(64)})).execute(&pool).await.unwrap();
        let (status, body) = submit(&gateway, &input).await;
        assert_eq!(status, 409, "conflicting replay");
        assert_eq!(body["error"], "verification_replay_conflict");
        let bytes = observed
            .opened
            .lock()
            .unwrap()
            .take()
            .expect("Flow did not open the response");
        let response: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(response["vp_token"].is_object());
        let digest = mmf_push::payload_digest(&json!({
            "vp_token":response["vp_token"].to_string(), "presentation_submission":null,
            "state":if input.dc {Value::Null} else {response["state"].clone()}
        }))
        .unwrap();
        sqlx::query("UPDATE flow_service.flow_instances SET result=$2 WHERE id=$1")
            .bind(id)
            .bind(
                json!({"submission_digest":digest,"evaluation_result":"passed","decision":"allow"}),
            )
            .execute(&pool)
            .await
            .unwrap();
        let (status, body) = submit(&gateway, &input).await;
        if input.dc {
            assert_eq!(status, 200);
            assert_eq!(body["status"], "COMPLETED");
            assert_eq!(body["instance_id"], input.flow);
        } else {
            assert_eq!(status, 400);
            assert_eq!(body["error"], "verification_already_processed");
        }
        assert_eq!(
            gateway.observed.load(Ordering::SeqCst),
            if input.dc { 5 } else { 4 }
        );
        assert_eq!(observed.calls.load(Ordering::SeqCst), 3);
        assert!(observed.opened.lock().unwrap().as_deref() == Some(bytes.as_slice()));
        server.abort();
        pool.close().await;
        fs::write(work.join("response"), bytes).unwrap();
    }
}
