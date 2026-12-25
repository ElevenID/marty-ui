use std::{collections::BTreeSet, sync::Arc};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request as HttpRequest, StatusCode},
};
use marty_flow::{
    CredentialClaimReference, CredentialTemplateProvider, CredentialTemplateReference,
    FlowProviderError, PresentationEvaluationRequest, PresentationEvaluationResult,
    PresentationPolicyProvider, PresentationPolicyReference,
};
use marty_verification_service::{
    credentials_compat::{
        CompatibilityError, CompatibilityState, CompatibilityUseCases, CreateSessionRequest,
        GovernanceSnapshot, SessionResponse, SubmitPresentationRequest, VerificationResult,
        VerifyDirectRequest, VerifyVdsNcRequest,
    },
    verification_proto::{
        verification_service_server::VerificationService as VerificationGrpc,
        EvaluatePresentationRequest as GrpcEvaluateRequest,
    },
    EvaluationProvider, EvaluationResult, InspectionProvider, ManagementPrincipal,
    MemorySessionStore, StartVerificationRequest, VerificationError, VerificationGrpcService,
    VerificationProviders, VerificationService,
};
use mmf_core::BuildInfo;
use mmf_runtime::RuntimeState;
use mmf_security::{SecurityError, TenantMembership, TenantMembershipProvider};
use serde_json::{json, Value};
use tonic::Request;
use tower::ServiceExt;

struct MountedCompatibility;

#[async_trait]
impl CompatibilityUseCases for MountedCompatibility {
    async fn create_session(
        &self,
        _: CreateSessionRequest,
        _: GovernanceSnapshot,
    ) -> Result<SessionResponse, CompatibilityError> {
        unreachable!()
    }

    async fn submit_presentation(
        &self,
        _: &str,
        _: SubmitPresentationRequest,
    ) -> Result<VerificationResult, CompatibilityError> {
        unreachable!()
    }

    async fn get_session(&self, _: &str) -> Result<SessionResponse, CompatibilityError> {
        unreachable!()
    }

    async fn verify_direct(
        &self,
        _: VerifyDirectRequest,
        _: GovernanceSnapshot,
    ) -> Result<VerificationResult, CompatibilityError> {
        unreachable!()
    }

    async fn verify_vds_nc(
        &self,
        _: VerifyVdsNcRequest,
        _: GovernanceSnapshot,
    ) -> Result<VerificationResult, CompatibilityError> {
        unreachable!()
    }
}

#[derive(Clone)]
struct Memberships;

#[async_trait]
impl TenantMembershipProvider for Memberships {
    async fn membership(
        &self,
        principal_id: &str,
        tenant_id: &str,
    ) -> Result<Option<TenantMembership>, SecurityError> {
        Ok(Some(TenantMembership {
            principal_id: principal_id.into(),
            tenant_id: tenant_id.into(),
            status: "active".into(),
            role_names: BTreeSet::new(),
            permissions: BTreeSet::from(["verification:execute".into()]),
            is_owner: false,
        }))
    }
}

#[derive(Clone)]
struct Policies;

#[async_trait]
impl PresentationPolicyProvider for Policies {
    async fn get_policy(
        &self,
        policy_id: &str,
    ) -> Result<PresentationPolicyReference, FlowProviderError> {
        Ok(PresentationPolicyReference {
            certificate_policy_bindings: Vec::new(),
            prerequisite_evidence_profile: None,
            credential_authority: None,
            holder_binding_required: false,
            id: policy_id.into(),
            policy_revision: marty_oid4vp_contract::FrozenPolicyIdentity {
                id: policy_id.into(),
                version: 1,
                content_digest: format!("sha256:{}", "1".repeat(64)),
            },
            organization_id: "org-1".into(),
            status: "active".into(),
            alternative_requirements: Vec::new(),
            credential_requirements: vec![json!({
                "id": "member",
                "credential_template_id": "template-1",
                "requested_claims": [{"claim_name":"email","required":true}]
            })],
        })
    }

    async fn evaluate(
        &self,
        _request: &PresentationEvaluationRequest,
    ) -> Result<PresentationEvaluationResult, FlowProviderError> {
        unreachable!("standalone Verification uses its richer evaluation adapter")
    }
}

#[derive(Clone)]
struct Templates;

#[async_trait]
impl CredentialTemplateProvider for Templates {
    async fn get_template(
        &self,
        template_id: &str,
    ) -> Result<CredentialTemplateReference, FlowProviderError> {
        Ok(CredentialTemplateReference {
            id: template_id.into(),
            organization_id: "org-1".into(),
            status: "active".into(),
            credential_type: "MemberCredential".into(),
            vct: "https://issuer.example/member".into(),
            doctype: String::new(),
            supported_formats: vec!["dc+sd-jwt".into()],
            claims: vec![CredentialClaimReference {
                name: "email".into(),
                display_name: "Email".into(),
                description: String::new(),
                required: true,
                mdoc_namespace: String::new(),
                mdoc_element_identifier: String::new(),
            }],
            issuer_did: "did:web:issuer.example".into(),
            credential_format: "dc+sd-jwt".into(),
            issuance_protocol: "OID4VCI_PRE_AUTH".into(),
            wallet_configurations: Vec::new(),
            issuer_algorithm: Some("ES256".into()),
            jwt_vc_profile: None,
        })
    }

    async fn wallet_formats(
        &self,
        _organization_id: &str,
    ) -> Result<Vec<String>, FlowProviderError> {
        Ok(vec!["dc+sd-jwt".into()])
    }
}

#[derive(Clone)]
struct Evaluation;

#[async_trait]
impl EvaluationProvider for Evaluation {
    async fn evaluate(
        &self,
        request: &PresentationEvaluationRequest,
    ) -> Result<EvaluationResult, VerificationError> {
        assert_eq!(request.principal_id, "user-1");
        assert_eq!(request.expected_policy_revision.id, request.policy_id);
        assert_eq!(request.expected_policy_revision.version, 1);
        assert_eq!(
            request.expected_policy_revision.content_digest,
            format!("sha256:{}", "1".repeat(64))
        );
        Ok(EvaluationResult {
            result: "passed".into(),
            decision: "allow".into(),
            decision_reason: "requirements satisfied".into(),
            verified_claims: [("email".into(), json!("alice@example.com"))]
                .into_iter()
                .collect(),
            credential_results: vec![json!({
                "credential_template_id":"template-1",
                "satisfied":true,
                "revocation_checked":true,
                "presented_value":"must-not-persist"
            })],
            holder_binding_evidence: Some(json!({
                "verified":true,
                "holder":"did:example:1"
            })),
            total_requirements: 1,
            satisfied_requirements: 1,
            evaluation_timestamp: "2026-08-21T12:00:00Z".into(),
            nonce: request.nonce.clone(),
        })
    }
}

#[derive(Clone)]
struct Inspection;

#[async_trait]
impl InspectionProvider for Inspection {
    async fn inspect(&self, _item: &str) -> Result<Option<String>, VerificationError> {
        Ok(Some(
            json!({"result":"verified","document_number":"SECRET"}).to_string(),
        ))
    }
}

fn service(managed: bool) -> VerificationService {
    service_with_store(managed, Arc::new(MemorySessionStore::new()))
}

fn service_with_store(managed: bool, store: Arc<MemorySessionStore>) -> VerificationService {
    VerificationService::new(
        store,
        VerificationProviders::from_parts(
            Arc::new(Memberships),
            Arc::new(Templates),
            Arc::new(Policies),
            Arc::new(Evaluation),
            Arc::new(Inspection),
        ),
        "https://verifier.example",
        managed,
    )
}

fn principal() -> ManagementPrincipal {
    ManagementPrincipal {
        user_id: "user-1".into(),
        organization_id: "org-1".into(),
        ..ManagementPrincipal::default()
    }
}

fn start_request() -> StartVerificationRequest {
    StartVerificationRequest {
        organization_id: "org-1".into(),
        presentation_policy_id: Some("policy-1".into()),
        response_type: "vp_token".into(),
        trust_profile_id: None,
        deployment_profile_id: None,
        external_reference: Some("case-1".into()),
        callback_url: None,
        expiry_minutes: 15,
        purpose: "Membership".into(),
    }
}

async fn existing_session(request: &StartVerificationRequest) -> (VerificationService, String) {
    use marty_verification_service::{SessionStore, VerificationSession};
    let store = Arc::new(MemorySessionStore::new());
    let mut session = VerificationSession::new(request, time::OffsetDateTime::now_utc()).unwrap();
    session.evaluation_principal_id = principal().user_id;
    let id = session.session_id.clone();
    store.save(session).await.unwrap();
    (service_with_store(true, store), id)
}

#[tokio::test]
async fn existing_oid4vp_session_uses_canonical_policy_and_minimizes_terminal_data() {
    let (service, id) = existing_session(&start_request()).await;
    let session_id = id.as_str();
    let request = service.request_object(session_id).await.unwrap();
    assert_eq!(request["response_type"], "vp_token");
    assert_eq!(request["dcql_query"]["credentials"][0]["id"], "member");

    let completed = service
        .submit(session_id, "raw-vp-token", true)
        .await
        .unwrap();
    assert_eq!(completed["status"], "PASSED");
    assert_eq!(completed["result"]["passed"], true);
    assert_eq!(completed["result"]["claims_satisfied"], json!(["email"]));
    let stored = service.session_record(session_id).await.unwrap();
    let encoded = serde_json::to_string(&stored).unwrap();
    assert!(stored.evaluation_principal_id.is_empty());
    assert_eq!(stored.verified_claims["email"], true);
    assert_eq!(stored.inspection_result, "verified");
    for secret in [
        "raw-vp-token",
        "alice@example.com",
        "must-not-persist",
        "SECRET",
    ] {
        assert!(!encoded.contains(secret), "{secret}");
    }

    let duplicate = service
        .submit(session_id, "raw-vp-token", true)
        .await
        .unwrap();
    assert_eq!(duplicate, completed);
    assert!(matches!(
        service.submit(session_id, "different-token", true).await,
        Err(VerificationError::Conflict(_))
    ));
}

#[tokio::test]
async fn existing_siopv2_sessions_keep_their_request_object() {
    let mut request = start_request();
    request.response_type = "id_token".into();
    request.presentation_policy_id = None;
    let (service, id) = existing_session(&request).await;
    let oidc = service.request_object(&id).await.unwrap();
    assert_eq!(oidc["scope"], "openid");
    assert!(oidc.get("dcql_query").is_none());
}

#[tokio::test]
async fn grpc_adapter_evaluates_presentations_without_starting_a_session() {
    let service = Arc::new(service(false));
    let grpc = VerificationGrpcService::new(service.clone());
    let mut evaluation = Request::new(GrpcEvaluateRequest {
        vp_token: "header.payload.signature".into(),
        presentation_policy_id: "policy-1".into(),
        nonce: "nonce-1".into(),
        audience: "https://verifier.example".into(),
        ..GrpcEvaluateRequest::default()
    });
    evaluation
        .metadata_mut()
        .insert("x-user-id", "user-1".parse().unwrap());
    let evaluated = grpc
        .evaluate_presentation(evaluation)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(evaluated.decision, "allow");
}

#[tokio::test]
async fn http_adapter_preserves_management_and_public_wallet_boundaries() {
    let (service, session_id) = existing_session(&start_request()).await;
    let app =
        marty_verification_service::http::router(marty_verification_service::http::HttpState {
            service: Arc::new(service),
            runtime: RuntimeState::new(BuildInfo {
                service: "verification".into(),
                version: "test".into(),
                build_revision: "test".into(),
                enabled_features: vec!["native_oid4vp".into()],
            }),
            release_version: "test".into(),
            build_revision: "test".into(),
            credentials_compat: None,
        });
    let unauthorized = app
        .clone()
        .oneshot(
            HttpRequest::post("/v1/verify")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "organization_id":"org-1",
                        "presentation_policy_id":"policy-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::NOT_FOUND);

    let started = app
        .clone()
        .oneshot(
            HttpRequest::post("/v1/verify")
                .header("content-type", "application/json")
                .header("x-user-id", "user-1")
                .header("x-organization-id", "org-1")
                .body(Body::from(
                    json!({
                        "organization_id":"org-1",
                        "presentation_policy_id":"policy-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(started.status(), StatusCode::NOT_FOUND);
    let wallet_request = app
        .oneshot(
            HttpRequest::get(format!("/v1/verify/{session_id}/request"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wallet_request.status(), StatusCode::OK);
}

#[tokio::test]
async fn compatibility_routes_and_root_projection_mount_only_with_operational_state() {
    let state = |credentials_compat| marty_verification_service::http::HttpState {
        service: Arc::new(service(true)),
        runtime: RuntimeState::new(BuildInfo {
            service: "verification".into(),
            version: "test".into(),
            build_revision: "test".into(),
            enabled_features: vec!["native_oid4vp".into()],
        }),
        release_version: "test".into(),
        build_revision: "test".into(),
        credentials_compat,
    };
    let inactive = marty_verification_service::http::router(state(None));
    assert_eq!(
        inactive
            .oneshot(
                HttpRequest::get("/v1/verification/health")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    let active = marty_verification_service::http::router(state(Some(CompatibilityState {
        use_cases: Arc::new(MountedCompatibility),
        governance: None,
    })));
    let compatibility_health = active
        .clone()
        .oneshot(
            HttpRequest::get("/v1/verification/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(compatibility_health.status(), StatusCode::OK);
    let root = active
        .oneshot(HttpRequest::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let root: Value =
        serde_json::from_slice(&to_bytes(root.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(root["service"], "verification");
    assert_eq!(root["native_backend"]["available"], true);
}

#[test]
fn behavioral_contract_declares_siop_and_transport_parity() {
    let contract: Value = serde_json::from_str(include_str!(
        "../../../../contracts/verification-service-behavior.json"
    ))
    .unwrap();
    let invariants = contract["invariants"].as_array().unwrap();
    assert!(invariants
        .iter()
        .any(|item| item.as_str().unwrap().contains("SIOPv2")));
    assert!(invariants.iter().any(|item| item
        .as_str()
        .unwrap()
        .contains("authenticated initiating principal")));
    assert_eq!(contract["transports"], json!(["http", "grpc"]));
}
