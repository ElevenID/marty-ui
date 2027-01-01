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
// Flow's scoped signing provider. Fresh cases use a private Unix socket
// to return an authenticated fact to the native policy evaluator.
#[cfg(unix)]
mod oid4vcgo {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request as HttpRequest,
    };
    use marty_flow::{
        flow_read_router, FlowHttpState, FlowHttpVerificationOptions, FlowKeyEnvelopeProvider,
        FlowProviderError, FlowProviderRegistry, HttpSigningProvider, PostgresFlowRepository,
        PresentationEvaluationRequest, PresentationEvaluationResult, PresentationPolicyProvider,
        PresentationPolicyReference,
    };
    use marty_oid4vp_contract::{digest_query_document, FlowVerificationReceiptV1};
    use marty_presentation_policy as pp;
    use marty_signing_keys::{
        flow_envelope::OpenBaoEnvelopeProvider,
        http::{router_with_runtime_kms, RuntimeKmsProviders},
    };
    use serde::Deserialize;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use sqlx::{postgres::PgConnectOptions, PgPool};
    use std::{env, fs, io::Write, path::Path, sync::Mutex};
    use tower::ServiceExt;

    mod callback {
        include!("../../../../../integrations/oid4vcgo/fixtures/oid4vcgo_callback.rs");
    }
    mod registered {
        include!("../../../../../integrations/oid4vcgo/fixtures/oid4vcgo_registered.rs");
    }

    const ORIGIN: &str = "https://verifier.example";

    #[derive(Deserialize)]
    struct Fixture {
        tenant: String,
        #[serde(default)]
        flow: String,
        #[serde(default)]
        version: String,
        #[serde(default)]
        jwe: String,
        registration: Option<registered::Registration>,
        dc: bool,
        probe: Option<Probe>,
    }

    const MDL: &str = "org.iso.18013.5.1.mDL";
    const NAMESPACE: &str = "org.iso.18013.5.1";
    const CLAIM: &str = "age_over_18";

    #[derive(Clone, Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Probe {
        nonce: String,
        client: String,
        query: Value,
        anchor: String,
    }

    struct Owner {
        remote: Option<registered::policy::Remote>,
        probe: std::sync::OnceLock<Probe>,
        dc_transcripts: std::sync::OnceLock<[String; 2]>,
        anchor: String,
        policy: pp::PresentationPolicy,
        observed: Arc<Observe>,
        socket: std::path::PathBuf,
        dc: bool,
        calls: AtomicUsize,
        disclosed: Mutex<Option<bool>>,
    }

    impl Owner {
        fn new(input: &Fixture, anchor: String, observed: Arc<Observe>, work: &Path) -> Self {
            let mut policy = super::super::canonical_example::build_policy(
                &input.tenant,
                &uuid::Uuid::new_v4().to_string(),
                CLAIM,
            );
            policy.accepted_credential_types = vec![MDL.into()];
            if input.registration.is_some() {
                policy.trust_profile_id = Some(uuid::Uuid::new_v4());
            }
            let requirement = &mut policy.credential_requirements[0];
            requirement.credential_payload_format = "MDOC".into();
            requirement.credential_template_id = if input.registration.is_some() {
                uuid::Uuid::new_v4().to_string()
            } else {
                "pilot-mdl".into()
            };
            // The verifier checks document validity and the signer CRL. This
            // fixture has no credential status list or issuance-time policy.
            requirement.max_age_seconds = None;
            policy.freshness = None;
            policy.validate().unwrap();
            Self {
                remote: None,
                probe: Default::default(),
                dc_transcripts: Default::default(),
                anchor,
                policy,
                observed,
                socket: work.join("verify.sock"),
                dc: input.dc,
                calls: AtomicUsize::new(0),
                disclosed: Mutex::new(None),
            }
        }

        fn binding(&self) -> Value {
            if let Some(remote) = &self.remote {
                return remote.binding.clone();
            }
            let version = hex::encode(Sha256::digest(self.anchor.as_bytes()));
            json!({
                "organization_id":self.policy.organization_id, "purpose":"CREDENTIAL_ISSUER",
                "profile":{"id":self.policy.trust_profile_id, "version":version,
                    "content_digest":format!("sha256:{version}")},
                "material_digest":format!("sha256:{}", self.anchor),
                "policy_digest":format!("sha256:{:x}", Sha256::digest(MDL.as_bytes()))
            })
        }

        fn pending(&self, id: &str, context: &mut Value, destination: &str) {
            let snapshot = self.probe.get().unwrap();
            let query = &snapshot.query;
            assert_eq!(query["credentials"][0]["id"], "mdl");
            assert_eq!(query["credentials"][0]["format"], "mso_mdoc");
            assert_eq!(query["credentials"][0]["meta"]["doctype_value"], MDL);
            assert_eq!(
                query["credentials"][0]["claims"][0]["path"],
                json!([NAMESPACE, CLAIM])
            );
            let uri = format!("{ORIGIN}/v1/flows/instances/{id}/submit");
            let revision = pp::policy_revision(&self.policy).unwrap();
            context.as_object_mut().unwrap().extend(
                json!({
                    "flow_type":"verification", "nonce":snapshot.nonce,
                    "_marty_verification_principal_id":"pilot-operator",
                    "presentation_policy_id":revision.id, "trust_profile_id":self.policy.trust_profile_id,
                    "oid4vp_verifier_context":true, "oid4vp_client_id":snapshot.client,
                    "verification_audience":snapshot.client,
                    "callback_url":destination,
                    "_marty_presentation_request_v1":{
                        "instance_id":id,"organization_id":self.policy.organization_id,
                        "nonce":snapshot.nonce,"policy_revision":revision,
                        "certificate_policy_bindings":[self.binding()],
                        "presentation_definition":{}, "presentation_definition_digest":digest_query_document(&json!({})).unwrap(),
                        "dcql_query":query, "dcql_query_digest":digest_query_document(query).unwrap()
                    },
                    "mip_messages":{"presentation_request":{"correlation_id":id,"payload":{
                        "mip_flow_instance_id":id, "response_type":"vp_token",
                        "response_mode":if self.dc {"dc_api.jwt"} else {"direct_post.jwt"},
                        "client_id":snapshot.client,"nonce":snapshot.nonce,"dcql_query":query
                    }}}
                })
                .as_object()
                .unwrap()
                .clone(),
            );
            context["oid4vp_response_encryption_jwk"] =
                context["haip_response_encryption_public_jwk"].clone();
            if self.dc {
                context["dc_api_protocol"] = json!("openid4vp-v1-signed");
                context["dc_api_response_mode"] = json!("dc_api.jwt");
            } else {
                context["oid4vp_expected_state"] = json!(id);
                context["oid4vp_response_uri"] = json!(uri);
                context["mip_messages"]["presentation_request"]["payload"]["response_uri"] =
                    json!(uri);
            }
        }
    }

    #[async_trait]
    impl PresentationPolicyProvider for Owner {
        async fn get_policy(
            &self,
            _: &str,
        ) -> Result<PresentationPolicyReference, FlowProviderError> {
            panic!("submission must use the frozen request")
        }

        async fn evaluate(
            &self,
            input: &PresentationEvaluationRequest,
        ) -> Result<PresentationEvaluationResult, FlowProviderError> {
            let attempt = self.calls.fetch_add(1, Ordering::SeqCst);
            assert!(attempt < 3, "terminal replay reached policy");
            let transport = input.oid4vp_transport.as_ref().unwrap();
            assert_eq!(
                input.organization_id,
                self.policy.organization_id.to_string()
            );
            assert_eq!(input.principal_id, "pilot-operator");
            assert_eq!(input.policy_id, self.policy.id.to_string());
            assert_eq!(
                input.expected_policy_revision,
                pp::policy_revision(&self.policy).unwrap()
            );
            let probe = self.probe.get().unwrap();
            assert_eq!(input.nonce, probe.nonce);
            assert_eq!(transport.request_nonce, probe.nonce);
            assert_eq!(transport.verifier_client_id, probe.client);
            assert_eq!(transport.query_document, probe.query);
            assert_eq!(
                json!(transport.certificate_policy_bindings),
                json!([self.binding()])
            );
            assert_eq!(
                input.context["trust_profile_id"],
                json!(self.policy.trust_profile_id)
            );
            assert_eq!(input.audience, probe.client);
            assert_eq!(input.context["oid4vp_client_id"], probe.client);
            let opened = self.observed.opened.lock().unwrap().take().unwrap();
            let response: Value = serde_json::from_slice(&opened).unwrap();
            let query_id = probe.query["credentials"][0]["id"].as_str().unwrap();
            assert!(response["vp_token"] == json!({(query_id):[input.presentation]}));
            let expected_vp_token = response["vp_token"].to_string();
            assert!(transport.vp_token_raw == expected_vp_token);

            // Only Flow's authenticated plaintext goes to the test verifier.
            // A failed credential check cannot yield a policy fact.
            let mut stream = std::os::unix::net::UnixStream::connect(&self.socket).unwrap();
            stream.write_all(&opened).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let age: Option<bool> = serde_json::from_reader(stream).unwrap();
            let Some(age) = age else {
                return Err(FlowProviderError::InvalidResponse {
                    provider: "presentation_policy",
                    message: "untrusted document signer".into(),
                });
            };
            *self.disclosed.lock().unwrap() = Some(age);
            // The Go result is an independent test oracle. Only the Policy
            // response is returned to Flow on registered runs.
            if let Some(remote) = &self.remote {
                if self.dc {
                    // The Go handover is an independent byte-for-byte oracle.
                    // Only the negative control changes the request from Flow.
                    let [expected, other] = self.dc_transcripts.get().unwrap();
                    let field = "mdoc_session_transcript_b64url";
                    assert_eq!(input.context[field].as_str(), Some(expected.as_str()));
                    if attempt == 1 {
                        let mut wrong_origin = input.clone();
                        wrong_origin.context.insert(field.into(), json!(other));
                        let denied = remote.client.evaluate(&wrong_origin).await.unwrap();
                        assert_eq!(denied.decision, "deny");
                        assert!(denied.verified_claims.is_empty());
                        assert_eq!(remote.status_reads.load(Ordering::SeqCst), 0);
                    }
                }
                if attempt == 2 {
                    assert!(remote.active.set(input.clone()).is_ok());
                }
                let result = remote.client.evaluate(input).await;
                if attempt == 1 {
                    match &result {
                        Err(FlowProviderError::Unavailable { .. }) => {}
                        Err(error) => panic!("expected status outage, got {error}"),
                        Ok(evaluation) => panic!(
                            "expected status outage, got {} with codes {:?}",
                            evaluation.decision, evaluation.error_codes
                        ),
                    }
                } else {
                    let verified = result
                        .as_ref()
                        .expect("native evaluation after status recovery");
                    assert_eq!(verified.decision, if age { "allow" } else { "deny" });
                }
                return result;
            }
            let facts = json!({
                "evaluation_time_epoch_seconds":time::OffsetDateTime::now_utc().unix_timestamp(),
                "presentation_verified":true, "holder_binding_verified":true,
                "holder_binding_method":"DEVICE_KEY","proof_profile":"OID4VP_VERIFIABLE_PRESENTATION",
                "challenge_verified":true,"audience_verified":true,
                "replay_check_verified":input.context["replay_check_verified"], "presentation_count":1,
                "credentials":[{
                    "credential_id":hex::encode(Sha256::digest(input.presentation.as_bytes())),
                    "credential_template_ids":["pilot-mdl"],"credential_types":[MDL],
                    "credential_format":"mdoc","issuer_id":format!("sha256:{}",self.anchor),
                    "signature_verified":true,"trust_profile_verified":true,
                    "trust_profile_id":self.policy.trust_profile_id,
                    "claims":{(CLAIM):age,"_mdoc":{"documents":[{
                        "doc_type":MDL,"namespaces":{(NAMESPACE):{(CLAIM):age}}
                    }]}},
                    "compliance_statuses":[],"accreditations":[],"warnings":[]
                }]
            });
            let request = pp::EvaluatePresentationRequest {
                vp_token: json!(input.presentation),
                trust_profile_id: self.policy.trust_profile_id.map(|id| id.to_string()),
                nonce: Some(input.nonce.clone()),
                audience: Some(input.audience.clone()),
                context: input.context.clone().into_iter().collect(),
                oid4vp_transport: input.oid4vp_transport.clone(),
                trusted_internal_context: true,
            };
            let mut result =
                pp::evaluate_verified_facts_for_policy(facts, &self.policy, &request).unwrap();
            assert_eq!(
                result["policy_revision"]
                    .as_object_mut()
                    .unwrap()
                    .remove("organization_id"),
                Some(json!(self.policy.organization_id))
            );
            result["certificate_policy_bindings"] = json!([self.binding()]);
            Ok(serde_json::from_value(result).unwrap())
        }
    }

    async fn check_decision(
        gateway: &PublicGateway,
        input: &Fixture,
        pool: &PgPool,
        owner: &Owner,
    ) {
        let id = &input.flow;
        let snapshot = || {
            sqlx::query_scalar::<_, Value>(
                "SELECT jsonb_build_array(to_jsonb(i),to_jsonb(n),to_jsonb(c))
                 FROM flow_service.flow_instances i
                 LEFT JOIN flow_service.flow_nonce_consumptions n ON n.flow_instance_id=i.id
                 LEFT JOIN flow_service.flow_callback_outbox c ON c.flow_instance_id=i.id
                 WHERE i.id=$1",
            )
            .bind(id)
            .fetch_one(pool)
        };
        let before = snapshot().await.unwrap();
        assert_eq!(before[0]["status"], "awaiting_wallet");
        assert!(before[0]["result"].is_null() && before[1].is_null() && before[2].is_null());
        if !input.dc {
            let (status, body) = submit_with_state(gateway, input, "&state=other").await;
            assert_eq!(status, 400);
            assert_eq!(
                body["error_description"],
                "FLOW.VERIFICATION_SUBMISSION_STATE_MISMATCH"
            );
            assert_eq!(owner.calls.load(Ordering::SeqCst), 0);
            assert!(owner.observed.opened.lock().unwrap().take().is_some());
            assert!(snapshot().await.unwrap() == before);
        }
        let (status, body) = submit(gateway, input).await;
        assert_eq!(owner.calls.load(Ordering::SeqCst), 1, "HTTP {status}");
        assert_eq!(status, if input.dc { 200 } else { 400 });
        if input.dc {
            assert_eq!(body["decision"], "deny");
        }
        assert!(owner.disclosed.lock().unwrap().is_none());
        assert!(snapshot().await.unwrap() == before);

        if input.registration.is_some() {
            assert!(before[0]["context"]["callback_url"].is_null());
            let remote = owner.remote.as_ref().unwrap();
            assert_eq!(remote.status_reads.load(Ordering::SeqCst), 0);
            let (status, body) = submit(gateway, input).await;
            assert_eq!(status, if input.dc { 200 } else { 400 });
            if input.dc {
                assert_eq!(body["decision"], "deny");
            }
            assert_eq!(remote.status_reads.load(Ordering::SeqCst), 1);
            assert!(owner.disclosed.lock().unwrap().take().is_some());
            assert!(snapshot().await.unwrap() == before);
        } else {
            // Force a failure at the last write, after nonce insertion and the
            // instance update. Only the fixture-owned outbox row may survive.
            let sentinel = uuid::Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO flow_service.flow_callback_outbox
             (event_id,flow_instance_id,organization_id,destination_url,audience,
              event_type,payload,status,next_attempt_at,created_at,expires_at)
             VALUES ($1,$2,$3,'https://callbacks.example/test','fixture',
                     'fixture','{}','dead_letter',now(),now(),now()+interval '5 minutes')",
            )
            .bind(&sentinel)
            .bind(id)
            .bind(&input.tenant)
            .execute(pool)
            .await
            .unwrap();
            let occupied = snapshot().await.unwrap();
            let (status, _) = submit(gateway, input).await;
            assert_eq!(status, 503);
            assert_eq!(owner.calls.load(Ordering::SeqCst), 2);
            assert!(owner.disclosed.lock().unwrap().take().is_some());
            assert!(snapshot().await.unwrap() == occupied);
            sqlx::query(
            "DELETE FROM flow_service.flow_callback_outbox WHERE event_id=$1 AND flow_instance_id=$2",
        )
        .bind(&sentinel)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
            assert!(snapshot().await.unwrap() == before);
        }
        let (status, body) = submit(gateway, input).await;
        assert_eq!(owner.calls.load(Ordering::SeqCst), 3, "HTTP {status}");
        if let Some(remote) = &owner.remote {
            assert_eq!(remote.status_reads.load(Ordering::SeqCst), 2);
        }
        let allowed = owner.disclosed.lock().unwrap().expect("verified age");
        let decision = if allowed { "allow" } else { "deny" };
        assert_eq!(
            status,
            if input.dc || allowed { 200 } else { 400 },
            "unexpected final submission status"
        );
        if input.dc {
            assert_eq!(body["decision"], decision);
        } else if allowed {
            assert_eq!(
                body["redirect_uri"],
                format!("{ORIGIN}/v1/flows/instances/{id}")
            );
        } else {
            assert_eq!(body["error"], "invalid_presentation");
        }
        let committed = snapshot().await.unwrap();
        let (row, nonce, event) = (&committed[0], &committed[1], &committed[2]);
        assert_eq!(row["status"], if allowed { "completed" } else { "failed" });
        if input.dc {
            assert_eq!(
                row["context"]["verification_audience"],
                format!("origin:{ORIGIN}")
            );
        }
        let mut result = row["result"].clone();
        assert_eq!(result["decision"], decision);
        assert_eq!(result["credential_results"][0]["signature_valid"], true);
        assert_eq!(
            result["credential_results"][0]["authenticated_disclosures"]["documents"][0]
                ["namespaces"],
            json!({(NAMESPACE):[CLAIM]})
        );
        assert_eq!(
            nonce["nonce_digest"],
            hex::encode(Sha256::digest(owner.probe.get().unwrap().nonce.as_bytes()))
        );
        let receipt = result
            .as_object_mut()
            .unwrap()
            .remove("verification_receipt")
            .unwrap();
        let receipt: FlowVerificationReceiptV1 = serde_json::from_value(receipt).unwrap();
        receipt.validate_result(&result).unwrap();
        assert_eq!(nonce["nonce_digest"], receipt.nonce_digest);
        assert_eq!(receipt.organization_id, input.tenant);
        if input.registration.is_some() {
            assert!(event.is_null());
            assert!(row["current_step_id"].is_null());
            assert_eq!(row["step_history"].as_array().unwrap().len(), 4);
            assert_eq!(
                row["step_history"][3]["status"],
                if allowed { "completed" } else { "failed" }
            );
        } else {
            assert_eq!(event["event_id"], id.as_str());
            assert_eq!(event["organization_id"], input.tenant);
            assert_eq!(event["status"], "pending");
            let payload = &event["payload"];
            assert_eq!(payload["decision"], decision);
            assert!(payload.get("credential_results").is_none());
            assert!(!payload.to_string().contains(&input.jwe));
            if allowed {
                assert_eq!(payload["verified_claims"], json!({(CLAIM):true}));
            } else {
                assert_eq!(payload["verified_claims"], json!({}));
            }
            assert_eq!(payload["verification_receipt"], json!(receipt));
            receipt.validate_callback(payload).unwrap();
        }
        let (status, body) = submit(gateway, input).await;
        if input.dc {
            assert_eq!(status, 200);
            assert_eq!(body["decision"], decision);
        } else {
            assert_eq!(status, 400);
            assert_eq!(body["error"], "verification_already_processed");
        }
        assert!(snapshot().await.unwrap() == committed);
        assert_eq!(owner.calls.load(Ordering::SeqCst), 3);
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
        submit_with_state(gateway, input, "").await
    }

    async fn submit_with_state(
        gateway: &PublicGateway,
        input: &Fixture,
        suffix: &str,
    ) -> (u16, Value) {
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
                .body(Body::from(format!("response={}{suffix}", input.jwe)))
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

    // MMF's remote rustls signer needs block_in_place during the handshake.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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
        let options: PgConnectOptions = env::var("HAIP_FLOW_POSTGRES_TEST_URL")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(options.get_host(), "127.0.0.1");
        assert_eq!(options.get_database(), Some("marty_haip_http_test"));
        let pool = PgPool::connect_with(options).await.unwrap();
        // Use the real schema owner, including the native callback queue.
        marty_flow::migrate_flow_schema(&pool).await.unwrap();
        if input.registration.is_some() {
            registered::run(input, &pool, provider, work).await;
            server.abort();
            pool.close().await;
            return;
        }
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

        let context = json!({
            "oid4vp_profile":"haip", "haip_response_encryption_key_reference":key.key_reference,
            "haip_response_encryption_public_jwk":key.public_jwk, "dc_api_expected_origins":[ORIGIN]
        });
        let observed = Arc::new(Observe {
            provider,
            calls: AtomicUsize::new(0),
            opened: Mutex::new(None),
        });
        let owner = input.probe.clone().map(|probe| {
            let owner = Arc::new(Owner::new(
                &input,
                probe.anchor.clone(),
                observed.clone(),
                work,
            ));
            assert!(owner.probe.set(probe).is_ok());
            owner
        });
        let mut pending = context.clone();
        let mut verification = FlowHttpVerificationOptions::default();
        let callback = if let Some(owner) = &owner {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let destination = format!("http://{}/flows/{id}", listener.local_addr().unwrap());
            verification.callback_destinations =
                mmf_push::WebhookDestinationRegistry::parse(&format!("{org}|{destination}"))
                    .unwrap();
            assert!(verification
                .callback_destinations
                .require("other-tenant", &destination)
                .is_err());
            verification.callback_secret = Some(uuid::Uuid::new_v4().to_string());
            owner.pending(id, &mut pending, &destination);
            let login = callback::pending(
                &owner.policy,
                id,
                verification.callback_secret.clone().unwrap(),
            )
            .await;
            Some((listener, login))
        } else {
            pending["nonce"] = json!("fixture-nonce");
            if input.dc {
                pending["dc_api_expected_origins"] = json!(["https://other.example"]);
            } else {
                pending["oid4vp_expected_state"] = json!(id);
            }
            None
        };
        sqlx::query(
            "INSERT INTO flow_service.flow_instances
             (id, flow_definition_id, organization_id, status, context, expires_at)
             VALUES ($1, '__verification__', $2, 'awaiting_wallet', $3, now()+interval '5 minutes')",
        )
        .bind(id)
        .bind(org)
        .bind(&pending)
        .execute(&pool)
        .await
        .unwrap();

        let flow = flow_read_router(FlowHttpState {
            issuance_prerequisite_authenticator: None,
            service_authenticator: Some(Arc::new(
                mmf_security::ServiceTokenAuthenticator::new(Some(WORKLOAD.into()), true).unwrap(),
            )),
            repository: PostgresFlowRepository::new(pool.clone()),
            providers: Arc::new(FlowProviderRegistry {
                presentation_policy: owner
                    .clone()
                    .map(|owner| owner as Arc<dyn PresentationPolicyProvider>),
                flow_key_envelope: Some(observed.clone()),
                ..Default::default()
            }),
            public_base_url: ORIGIN.into(),
            verification: verification.clone(),
            application_approval: Default::default(),
        });
        let gateway = wrap(flow, ORIGIN, None).await;
        if let Some(owner) = owner {
            check_decision(&gateway, &input, &pool, &owner).await;
            let (listener, login) = callback.unwrap();
            callback::deliver(&pool, listener, &verification, id, login).await;
            server.abort();
            pool.close().await;
            return;
        }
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
