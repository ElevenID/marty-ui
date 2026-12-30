// Native proof fixtures live inside the crate so their owner provenance constructor
// is compiled only for unit tests, never exposed through the production API.

use std::sync::{Arc, Mutex};

use crate::{
    ClaimConstraint, ConstraintType, CredentialRequirement, CredentialStatusEvidence,
    CredentialStatusResolver, CredentialVerificationContext, CredentialVerificationEvidence,
    CredentialVerificationKernel, DisplayMetadata, FreshnessPolicy, HolderBinding,
    IssuerTrustEvidence, PolicyStatus, PresentationPolicy, PresentationTrustResolver,
    PresentationVerificationError, PresentationVerificationOrchestrator, RequestPurpose,
    RequestedClaim, ResolvedCredentialTemplate, ResolvedTrustProfile, ResolvedVerificationPolicy,
    RustCredentialKernel, VerifiedFactsOrchestrator,
};
use async_trait::async_trait;
use marty_verification::credential_format::DetectedCredentialFormat;
use serde_json::{json, Value};
use uuid::Uuid;

const ORGANIZATION_ID: Uuid = Uuid::from_u128(1);
const POLICY_PROFILE_ID: Uuid = Uuid::from_u128(2);
const REQUEST_PROFILE_ID: Uuid = Uuid::from_u128(3);

#[derive(Default)]
struct Kernel {
    evidence: Mutex<CredentialVerificationEvidence>,
    calls: Mutex<Vec<CredentialVerificationContext>>,
}

#[async_trait]
impl CredentialVerificationKernel for Kernel {
    async fn verify(
        &self,
        context: &CredentialVerificationContext,
    ) -> Result<CredentialVerificationEvidence, PresentationVerificationError> {
        self.calls.lock().unwrap().push(context.clone());
        Ok(self.evidence.lock().unwrap().clone())
    }
}

struct Trust {
    template_vct: Option<&'static str>,
    evidence: IssuerTrustEvidence,
    fail_load: bool,
    profile_organization_id: Option<Uuid>,
    profile_document: Option<Value>,
    loads: Mutex<Vec<(Uuid, Uuid)>>,
}

#[async_trait]
impl PresentationTrustResolver for Trust {
    async fn load_credential_template(
        &self,
        template_id: &str,
        organization_id: Uuid,
    ) -> Result<ResolvedCredentialTemplate, PresentationVerificationError> {
        assert_eq!(template_id, "template-email");
        Ok(ResolvedCredentialTemplate {
            id: template_id.into(),
            organization_id,
            credential_type: "EmailCredential".into(),
            vct: Some(self.template_vct.unwrap_or("EmailCredential").into()),
            doctype: Some("EmailCredential".into()),
            status: "ACTIVE".into(),
        })
    }

    async fn load_verification_policy(
        &self,
        id: Uuid,
        organization_id: Uuid,
    ) -> Result<ResolvedVerificationPolicy, PresentationVerificationError> {
        Ok(ResolvedVerificationPolicy { id, organization_id, revision: "explicit-test-policy".into(), cedar_policies: (r#"
            permit(principal, action == MIP::Action::"credentials:verify", resource);
            forbid(principal, action == MIP::Action::"credentials:verify", resource) when { context.algorithm == "RS256" };
        "#.to_owned() + if self.profile_document.as_ref().and_then(|v| v.get("deny_revoked_for_test")) == Some(&json!(true)) { r#"
forbid(principal, action == MIP::Action::"credentials:verify", resource) when { context.is_revoked };
"# } else { "" }) })
    }

    async fn load_profile(
        &self,
        profile_id: Uuid,
        organization_id: Uuid,
    ) -> Result<ResolvedTrustProfile, PresentationVerificationError> {
        self.loads
            .lock()
            .unwrap()
            .push((profile_id, organization_id));
        if self.fail_load {
            return Err(PresentationVerificationError::Unavailable);
        }
        Ok(ResolvedTrustProfile {
            id: profile_id,
            organization_id: self.profile_organization_id.unwrap_or(organization_id),
            document: self
                .profile_document
                .clone()
                .unwrap_or_else(|| json!({"public_verification_material": true, "allowed_algorithms":["ES256","EdDSA"]})),
        })
    }

    async fn evaluate_issuer(
        &self,
        _profile: &ResolvedTrustProfile,
        _issuer_id: &str,
        _format: DetectedCredentialFormat,
    ) -> Result<IssuerTrustEvidence, PresentationVerificationError> {
        Ok(self.evidence.clone())
    }
}

struct Status {
    evidence: CredentialStatusEvidence,
    calls: Mutex<Vec<(Uuid, String, Vec<String>)>>,
}

#[async_trait]
impl CredentialStatusResolver for Status {
    async fn resolve(
        &self,
        organization_id: Uuid,
        issuer_id: &str,
        credential_ids: &[String],
    ) -> Result<CredentialStatusEvidence, PresentationVerificationError> {
        self.calls.lock().unwrap().push((
            organization_id,
            issuer_id.to_owned(),
            credential_ids.to_vec(),
        ));
        Ok(self.evidence.clone())
    }
}

pub(crate) fn policy() -> PresentationPolicy {
    let now = marty_service_contracts::utc_timestamp::from_unix_parts(1_787_240_000, 0).unwrap();
    PresentationPolicy {
        prerequisite_evidence_profile: None,
        id: Uuid::from_u128(4),
        organization_id: ORGANIZATION_ID,
        name: "Email login".into(),
        description: None,
        status: PolicyStatus::Active,
        display_metadata: DisplayMetadata {
            title: "Email login".into(),
            description: String::new(),
            purpose: RequestPurpose::IdentityVerification,
            purpose_description: None,
            verifier_name: "Marty".into(),
            verifier_logo_url: None,
            privacy_policy_url: None,
            terms_of_service_url: None,
        },
        required_claims: Vec::new(),
        accepted_credential_types: Vec::new(),
        credential_requirements: vec![CredentialRequirement {
            expected_securing_profile: None,
            id: Uuid::from_u128(5),
            credential_template_id: "template-email".into(),
            display_name: "Email".into(),
            description: None,
            required: true,
            credential_payload_format: "W3C_VCDM_V2_DI".into(),
            requested_claims: vec![RequestedClaim {
                id: Uuid::from_u128(6),
                claim_name: "email".into(),
                display_name: "Email".into(),
                description: None,
                required: true,
                selective_disclosure: true,
                accept_derived: false,
                predicate_spec: None,
                constraints: vec![ClaimConstraint {
                    id: Uuid::from_u128(7),
                    claim_name: "email".into(),
                    constraint_type: ConstraintType::Presence,
                    value: None,
                    description: None,
                }],
            }],
            trust_profile_id: None,
            max_age_seconds: None,
            require_fresh_issuance: false,
        }],
        alternative_requirements: Vec::new(),
        presentation_proof_required: true,
        trust_profile_id: Some(POLICY_PROFILE_ID),
        holder_binding: HolderBinding {
            required: true,
            binding_methods: vec!["DEVICE_KEY".into()],
            proof_profiles: vec!["OID4VP_VERIFIABLE_PRESENTATION".into()],
            proof_freshness: [
                ("challenge_required".into(), true),
                ("audience_binding_required".into(), true),
                ("replay_detection_required".into(), true),
            ]
            .into_iter()
            .collect(),
        },
        freshness: None,
        issuer_constraints: None,
        credential_ranking_strategy: "FIRST_VALID".into(),
        credential_ranking_weights: None,
        purpose: None,
        compliance_profile_id: None,
        prefer_predicates: false,
        fallback_policy: None,
        supported_circuits: Vec::new(),
        version: 1,
        created_at: now,
        updated_at: now,
    }
}

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../contracts/presentation-verification-facts.json"
    ))
    .unwrap()
}

#[tokio::test]
async fn retired_ob2_never_produces_verified_policy_material() {
    let fixture: Value =
        serde_json::from_str(include_str!("../tests/fixtures/governed_ob2.json")).unwrap();
    let mut assertion = fixture["assertion"].clone();
    assertion.as_object_mut().unwrap().remove("signature");
    assertion.as_object_mut().unwrap().remove("verification");
    let trust = Arc::new(Trust {
        template_vct: None,
        evidence: IssuerTrustEvidence {
            verified: true,
            trust_level: Some(90),
            ..Default::default()
        },
        fail_load: false,
        profile_organization_id: None,
        profile_document: Some(json!({
            "resolved_verification_methods": [fixture["governed_method"]]
        })),
        loads: Mutex::new(Vec::new()),
    });
    let status = Arc::new(Status {
        evidence: CredentialStatusEvidence::default(),
        calls: Mutex::new(Vec::new()),
    });
    let orchestrator = VerifiedFactsOrchestrator::with_clock(
        Arc::new(RustCredentialKernel),
        trust,
        status.clone(),
        Arc::new(|| 1_787_240_300),
    )
    .unwrap();
    let mut request = crate::EvaluatePresentationRequest {
        vp_token: json!({"credential": assertion, "document_store": fixture["document_store"]}),
        trust_profile_id: None,
        nonce: None,
        audience: None,
        context: serde_json::Map::new(),
        oid4vp_transport: None,
        trusted_internal_context: false,
    };
    request
        .context
        .insert("authenticated_outer_jti".into(), json!("urn:uuid:forged"));
    let material = orchestrator
        .verify_material(&policy(), &request)
        .await
        .unwrap();
    assert!(material.authenticated_outer_jti().is_none());
    let facts = material.policy_facts();
    assert_eq!(facts["credentials"][0]["signature_verified"], false);
    assert_eq!(facts["credentials"][0]["trust_profile_verified"], false);
    assert_eq!(facts["credentials"][0]["claims"], json!({}));
    assert!(status.calls.lock().unwrap().is_empty());

    let mut referenced = fixture["assertion"].clone();
    referenced.as_object_mut().unwrap().remove("issuer");
    referenced["signature"] = json!("eyJhbGciOiJFZERTQSJ9.eyJAY29udGV4dCI6Imh0dHBzOi8vdzNpZC5vcmcvb3BlbmJhZGdlcy92MiIsInR5cGUiOiJBc3NlcnRpb24iLCJpZCI6InVybjp1dWlkOmFzc2VydGlvbi0xIiwiYmFkZ2UiOiJ1cm46dXVpZDpiYWRnZS0xIiwidmVyaWZpY2F0aW9uIjp7InR5cGUiOiJzaWduZWQiLCJjcmVhdG9yIjoiZGlkOmV4YW1wbGU6aXNzdWVyI2tleS0xIn19.4V1FG094iFdrKZhCbOV8-XbSD_y944YcqFR6urKJL3QqrYMbcNX4HqfWAlIXtxqHaCUjReNGPJXmrnHC7vzEBQ");
    request.vp_token =
        json!({"credential": referenced, "document_store": fixture["document_store"]});
    let standard = orchestrator.verify(&policy(), &request).await.unwrap();
    assert_eq!(standard["credentials"][0]["signature_verified"], false);
    assert_eq!(standard["credentials"][0]["trust_profile_verified"], false);
    assert_eq!(standard["credentials"][0]["issuer_id"], "unknown");
    assert_eq!(standard["credentials"][0]["claims"], json!({}));
    assert_eq!(
        standard["credentials"][0]["signature_failure_reason"],
        "Open Badges 2.0 is retired; request a newly issued Open Badges 3.0 credential"
    );
    assert!(status.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn native_evidence_projects_to_the_language_neutral_verified_facts_contract() {
    let fixture = fixture();
    let vector = &fixture["valid_data_integrity"];
    let kernel = Arc::new(Kernel {
        evidence: Mutex::new(serde_json::from_value(vector["kernel_evidence"].clone()).unwrap()),
        calls: Mutex::new(Vec::new()),
    });
    let trust = Arc::new(Trust {
        template_vct: None,
        evidence: serde_json::from_value(vector["trust_evidence"].clone()).unwrap(),
        fail_load: false,
        profile_organization_id: None,
        profile_document: None,
        loads: Mutex::new(Vec::new()),
    });
    let status = Arc::new(Status {
        evidence: serde_json::from_value(vector["status_evidence"].clone()).unwrap(),
        calls: Mutex::new(Vec::new()),
    });
    let orchestrator = VerifiedFactsOrchestrator::with_clock(
        kernel.clone(),
        trust.clone(),
        status.clone(),
        Arc::new(|| 1_787_240_300),
    )
    .unwrap();
    let request = crate::EvaluatePresentationRequest {
        vp_token: vector["vp_token"].clone(),
        trust_profile_id: Some(POLICY_PROFILE_ID.to_string()),
        nonce: Some("nonce-1".into()),
        audience: Some("verifier-1".into()),
        context: serde_json::Map::new(),
        oid4vp_transport: None,
        trusted_internal_context: false,
    };

    let material = orchestrator
        .verify_material(&policy(), &request)
        .await
        .unwrap();
    assert_eq!(material.policy_facts(), &vector["expected"]);
    assert!(material.authenticated_outer_jti().is_none());

    {
        let calls = kernel.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].nonce.as_deref(), Some("nonce-1"));
        assert_eq!(calls[0].audience.as_deref(), Some("verifier-1"));
        assert_eq!(
            calls[0].trust_profile.as_ref().unwrap().id,
            POLICY_PROFILE_ID
        );
    }
    assert_eq!(
        trust.loads.lock().unwrap().as_slice(),
        &[(POLICY_PROFILE_ID, ORGANIZATION_ID)]
    );
    assert_eq!(status.calls.lock().unwrap().len(), 1);
    kernel.evidence.lock().unwrap().credential_id = None;
    let without_id = orchestrator
        .verify_material(&policy(), &request)
        .await
        .unwrap();
    assert_eq!(
        without_id.policy_facts()["credentials"][0]["credential_id"],
        "presented-credential"
    );
    assert!(without_id.authenticated_outer_jti().is_none());
}

#[tokio::test]
async fn malformed_presentations_are_denied_without_invoking_any_format_kernel() {
    let kernel = Arc::new(Kernel::default());
    let trust = Arc::new(Trust {
        template_vct: None,
        evidence: IssuerTrustEvidence::default(),
        fail_load: false,
        profile_organization_id: None,
        profile_document: None,
        loads: Mutex::new(Vec::new()),
    });
    let status = Arc::new(Status {
        evidence: CredentialStatusEvidence::default(),
        calls: Mutex::new(Vec::new()),
    });
    let orchestrator = VerifiedFactsOrchestrator::with_clock(
        kernel.clone(),
        trust,
        status,
        Arc::new(|| 1_787_240_300),
    )
    .unwrap();
    let request = crate::EvaluatePresentationRequest {
        vp_token: Value::String("not-a-credential".into()),
        trust_profile_id: None,
        nonce: None,
        audience: None,
        context: serde_json::Map::new(),
        oid4vp_transport: None,
        trusted_internal_context: false,
    };

    let material = orchestrator
        .verify_material(&policy(), &request)
        .await
        .unwrap();
    assert!(material.authenticated_outer_jti().is_none());
    let result = material.policy_facts();
    assert_eq!(result["credentials"][0]["signature_verified"], false);
    assert_eq!(result["credentials"][0]["claims"], json!({}));
    assert!(kernel.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unavailable_trust_backend_fails_closed_before_cryptographic_verification() {
    let fixture = fixture();
    let kernel = Arc::new(Kernel::default());
    let trust = Arc::new(Trust {
        template_vct: None,
        evidence: IssuerTrustEvidence::default(),
        fail_load: true,
        profile_organization_id: None,
        profile_document: None,
        loads: Mutex::new(Vec::new()),
    });
    let status = Arc::new(Status {
        evidence: CredentialStatusEvidence::default(),
        calls: Mutex::new(Vec::new()),
    });
    let orchestrator = VerifiedFactsOrchestrator::new(kernel.clone(), trust, status).unwrap();
    let request = crate::EvaluatePresentationRequest {
        vp_token: fixture["valid_data_integrity"]["vp_token"].clone(),
        trust_profile_id: None,
        nonce: None,
        audience: None,
        context: serde_json::Map::new(),
        oid4vp_transport: None,
        trusted_internal_context: false,
    };

    let error = orchestrator.verify(&policy(), &request).await.unwrap_err();
    assert!(matches!(error, PresentationVerificationError::Unavailable));
    assert!(kernel.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cross_tenant_trust_profile_evidence_is_rejected_before_kernel_use() {
    let fixture = fixture();
    let kernel = Arc::new(Kernel::default());
    let trust = Arc::new(Trust {
        template_vct: None,
        evidence: IssuerTrustEvidence::default(),
        fail_load: false,
        profile_organization_id: Some(Uuid::from_u128(999)),
        profile_document: None,
        loads: Mutex::new(Vec::new()),
    });
    let status = Arc::new(Status {
        evidence: CredentialStatusEvidence::default(),
        calls: Mutex::new(Vec::new()),
    });
    let orchestrator = VerifiedFactsOrchestrator::new(kernel.clone(), trust, status).unwrap();
    let request = crate::EvaluatePresentationRequest {
        vp_token: fixture["valid_data_integrity"]["vp_token"].clone(),
        trust_profile_id: None,
        nonce: None,
        audience: None,
        context: serde_json::Map::new(),
        oid4vp_transport: None,
        trusted_internal_context: false,
    };

    let error = orchestrator.verify(&policy(), &request).await.unwrap_err();
    assert!(matches!(error, PresentationVerificationError::Failed(_)));
    assert!(kernel.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn only_authenticated_internal_oid4vp_context_can_project_replay_evidence() {
    let fixture = fixture();
    let vector = &fixture["valid_data_integrity"];
    let context_vector = &fixture["trusted_oid4vp_context"];
    let mut evidence: CredentialVerificationEvidence =
        serde_json::from_value(vector["kernel_evidence"].clone()).unwrap();
    evidence.holder_binding_method = context_vector["kernel_binding_method"]
        .as_str()
        .map(str::to_owned);
    evidence.proof_profile = context_vector["kernel_proof_profile"]
        .as_str()
        .map(str::to_owned);
    evidence.replay_check_verified = false;

    let verify = |trusted_internal_context: bool| {
        let kernel = Arc::new(Kernel {
            evidence: Mutex::new(evidence.clone()),
            calls: Mutex::new(Vec::new()),
        });
        let orchestrator = VerifiedFactsOrchestrator::with_clock(
            kernel,
            Arc::new(Trust {
                template_vct: None,
                evidence: serde_json::from_value(vector["trust_evidence"].clone()).unwrap(),
                fail_load: false,
                profile_organization_id: None,
                profile_document: None,
                loads: Mutex::new(Vec::new()),
            }),
            Arc::new(Status {
                evidence: CredentialStatusEvidence::default(),
                calls: Mutex::new(Vec::new()),
            }),
            Arc::new(|| 1_787_240_300),
        )
        .unwrap();
        let request = crate::EvaluatePresentationRequest {
            vp_token: vector["vp_token"].clone(),
            trust_profile_id: None,
            nonce: Some("nonce-1".into()),
            audience: Some("verifier-1".into()),
            context: context_vector["context"].as_object().unwrap().clone(),
            oid4vp_transport: trusted_internal_context.then(|| {
                let query = json!({"credentials":[{"id":"email","format":"ldp_vc","meta":{"type_values":[["VerifiableCredential","EmailCredential"]]},"claims":[{"id":"email","path":["credentialSubject","email"]}]}]});
                marty_oid4vp_contract::Oid4vpEvaluationTransportV1 {
                    certificate_policy_bindings: Vec::new(),
                    credential_authority: None,
                    query_kind: marty_oid4vp_contract::QueryKind::Dcql,
                    query_digest: marty_oid4vp_contract::digest_query_document(&query).unwrap(), query_document: query,
                    presentation_submission: None,
                    vp_token_raw: serde_json::to_string(&vector["vp_token"].to_string()).unwrap(),
                    verifier_client_id: "verifier-1".into(), request_nonce: "nonce-1".into(),
                }
            }),
            trusted_internal_context,
        };
        (orchestrator, request)
    };

    let (orchestrator, request) = verify(true);
    let trusted = orchestrator.verify(&policy(), &request).await.unwrap();
    assert_eq!(
        trusted["holder_binding_method"],
        context_vector["expected_binding_method"]
    );
    assert_eq!(
        trusted["proof_profile"],
        context_vector["expected_proof_profile"]
    );
    assert_eq!(
        trusted["replay_check_verified"],
        context_vector["expected_replay_check_verified"]
    );

    // A different or incomplete query cannot be ignored in favor of selected-token facts.
    let (orchestrator, mut request) = verify(true);
    let query = serde_json::json!({"credentials": [{"id": "member"}]});
    request.oid4vp_transport = Some(marty_oid4vp_contract::Oid4vpEvaluationTransportV1 {
        certificate_policy_bindings: Vec::new(),
        credential_authority: None,
        query_kind: marty_oid4vp_contract::QueryKind::Dcql,
        query_digest: marty_oid4vp_contract::digest_query_document(&query).unwrap(),
        query_document: query,
        presentation_submission: Some(serde_json::json!({"id": "untrusted"})),
        vp_token_raw: "header.payload.signature".into(),
        verifier_client_id: "did:web:verifier.example".into(),
        request_nonce: "nonce-with-at-least-32-bytes-1234567890".into(),
    });
    assert!(orchestrator.verify(&policy(), &request).await.is_err());
    let (orchestrator, mut request) = verify(true);
    request.oid4vp_transport = None;
    assert!(orchestrator.verify(&policy(), &request).await.is_err());

    let (orchestrator, request) = verify(false);
    let untrusted = orchestrator.verify(&policy(), &request).await.unwrap();
    assert_eq!(
        untrusted["replay_check_verified"],
        context_vector["untrusted_http_replay_check_verified"]
    );
    assert_eq!(
        untrusted["holder_binding_method"],
        context_vector["kernel_binding_method"]
    );
}

#[tokio::test]
async fn linked_cedar_policy_uses_complete_evidence_and_its_configured_algorithm_rule() {
    let fixture = fixture();
    let vector = &fixture["valid_data_integrity"];
    for (algorithm, expected_evaluated, expected_allowed) in [
        (None, false, false),
        (
            fixture["cedar_evidence"]["weak_algorithm"].as_str(),
            true,
            fixture["cedar_evidence"]["weak_algorithm_allowed"]
                .as_bool()
                .unwrap(),
        ),
    ] {
        let mut evidence: CredentialVerificationEvidence =
            serde_json::from_value(vector["kernel_evidence"].clone()).unwrap();
        evidence.algorithm = algorithm.map(str::to_owned);
        let orchestrator = VerifiedFactsOrchestrator::with_clock(
            Arc::new(Kernel {
                evidence: Mutex::new(evidence),
                calls: Mutex::new(Vec::new()),
            }),
            Arc::new(Trust {
                template_vct: None,
                evidence: serde_json::from_value(vector["trust_evidence"].clone()).unwrap(),
                fail_load: false,
                profile_organization_id: None,
                profile_document: Some(json!({"verification_policy_set_id": Uuid::from_u128(41)})),
                loads: Mutex::new(Vec::new()),
            }),
            Arc::new(Status {
                evidence: serde_json::from_value(vector["status_evidence"].clone()).unwrap(),
                calls: Mutex::new(Vec::new()),
            }),
            Arc::new(|| 1_787_240_300),
        )
        .unwrap();
        let request = crate::EvaluatePresentationRequest {
            vp_token: vector["vp_token"].clone(),
            trust_profile_id: None,
            nonce: None,
            audience: None,
            context: serde_json::Map::new(),
            oid4vp_transport: None,
            trusted_internal_context: false,
        };

        let facts = orchestrator.verify(&policy(), &request).await.unwrap();
        assert_eq!(
            facts["credentials"][0]["external_authorization"]["evaluated"],
            expected_evaluated
        );
        assert_eq!(
            facts["credentials"][0]["external_authorization"]["allowed"],
            expected_allowed
        );
        if algorithm.is_none() {
            assert_eq!(
                facts["credentials"][0]["external_authorization"]["errors"][0],
                fixture["cedar_evidence"]["missing_algorithm_error"]
            );
        } else {
            assert!(facts["credentials"][0]["external_authorization"]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason == "policy1"));
        }
    }
}

#[tokio::test]
async fn presentation_only_verification_bypasses_credential_trust_status_and_cedar() {
    let fixture = fixture();
    let vector = &fixture["valid_data_integrity"];
    let kernel = Arc::new(Kernel {
        evidence: Mutex::new(serde_json::from_value(vector["kernel_evidence"].clone()).unwrap()),
        calls: Mutex::new(Vec::new()),
    });
    let trust = Arc::new(Trust {
        template_vct: None,
        evidence: IssuerTrustEvidence::default(),
        fail_load: true,
        profile_organization_id: None,
        profile_document: None,
        loads: Mutex::new(Vec::new()),
    });
    let status = Arc::new(Status {
        evidence: serde_json::from_value(vector["status_evidence"].clone()).unwrap(),
        calls: Mutex::new(Vec::new()),
    });
    let orchestrator = VerifiedFactsOrchestrator::with_clock(
        kernel,
        trust.clone(),
        status.clone(),
        Arc::new(|| 1_787_240_300),
    )
    .unwrap();
    let mut presentation_policy = policy();
    presentation_policy.credential_requirements.clear();
    let request = crate::EvaluatePresentationRequest {
        vp_token: vector["vp_token"].clone(),
        trust_profile_id: None,
        nonce: Some("nonce-1".into()),
        audience: Some("verifier-1".into()),
        context: serde_json::Map::new(),
        oid4vp_transport: None,
        trusted_internal_context: false,
    };

    let facts = orchestrator
        .verify(&presentation_policy, &request)
        .await
        .unwrap();
    assert_eq!(facts["credentials"], json!([]));
    assert_eq!(facts["external_authorization"], Value::Null);
    assert!(trust.loads.lock().unwrap().is_empty());
    assert!(status.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mdoc_issuer_relationship_does_not_prove_credential_non_revocation() {
    let contract: Value = serde_json::from_str(include_str!(
        "../../../../contracts/presentation-mdoc-lifecycle-behavior.json"
    ))
    .unwrap();
    let fingerprint = contract["issuer_certificate_sha256"].as_str().unwrap();
    let issuer_id = format!("x509-sha256:{fingerprint}");
    let mut relationship = contract["relationship"].clone();
    relationship["issuer_id"] = Value::String(issuer_id.clone());
    let profile = crate::certificate_policy::public_fixture_profile(
        json!({
            "status": "active",
            "verification_policy_set_id": Uuid::from_u128(41),
            "trust_sources": [{
                "source_type": "PINNED_ISSUER",
                "enabled": true,
                "certificate_pem": contract["certificate_pem"]
            }],
            "issuer_relationships": [relationship]
        }),
        POLICY_PROFILE_ID,
        ORGANIZATION_ID,
    )
    .document;
    let kernel = Arc::new(Kernel {
        evidence: Mutex::new(CredentialVerificationEvidence {
            verified: true,
            credential_types: vec!["EmailCredential".into()],
            claims: serde_json::from_value(json!({"email": "holder@example.com"})).unwrap(),
            issuer_id: Some(issuer_id),
            issued_at_epoch_seconds: Some(1_787_240_270),
            algorithm: Some("ES256".into()),
            validity_checked: true,
            is_expired: Some(false),
            presentation_verified: true,
            presentation_count: Some(1),
            holder_binding_verified: true,
            holder_binding_method: Some("DEVICE_KEY".into()),
            proof_profile: Some("OID4VP_VERIFIABLE_PRESENTATION".into()),
            challenge_verified: true,
            audience_verified: true,
            ..Default::default()
        }),
        calls: Mutex::new(Vec::new()),
    });
    let status = Arc::new(Status {
        evidence: CredentialStatusEvidence::default(),
        calls: Mutex::new(Vec::new()),
    });
    let orchestrator = VerifiedFactsOrchestrator::with_clock(
        kernel,
        Arc::new(Trust {
            template_vct: None,
            evidence: IssuerTrustEvidence {
                verified: true,
                trust_level: Some(87),
                compliance_statuses: vec!["ACCREDITED".into()],
                accreditations: vec!["ISO27001".into()],
                ..Default::default()
            },
            fail_load: false,
            profile_organization_id: None,
            profile_document: Some(profile),
            loads: Mutex::new(Vec::new()),
        }),
        status.clone(),
        Arc::new(|| 1_787_240_300),
    )
    .unwrap();
    let mut mdoc_policy = policy();
    mdoc_policy.credential_requirements[0].credential_payload_format = "MDOC".into();
    mdoc_policy.freshness = Some(FreshnessPolicy {
        max_age_seconds: None,
        require_not_revoked: true,
        revocation_grace_seconds: None,
    });
    let request = crate::EvaluatePresentationRequest {
        vp_token: Value::String("\\x010203".into()),
        trust_profile_id: None,
        nonce: Some("nonce-1".into()),
        audience: Some("verifier-1".into()),
        context: serde_json::Map::new(),
        oid4vp_transport: None,
        trusted_internal_context: false,
    };

    let facts = orchestrator.verify(&mdoc_policy, &request).await.unwrap();
    assert_eq!(
        !facts["credentials"][0]["not_revoked"].is_null(),
        contract["expected"]["credential_status_evidence_present"]
            .as_bool()
            .unwrap()
    );
    assert!(facts["credentials"][0]["revocation_checked_at_epoch_seconds"].is_null());
    assert_eq!(
        facts["credentials"][0]["external_authorization"]["allowed"],
        false
    );
    assert!(
        facts["credentials"][0]["external_authorization"]["errors"][0]
            .as_str()
            .unwrap()
            .contains("non-revocation")
    );
    assert!(status.calls.lock().unwrap().is_empty());
}

struct ForeignPublicKeyResolver {
    keys: Vec<Value>,
}
#[async_trait]
impl marty_issuer_key_resolution::IssuerKeyResolver for ForeignPublicKeyResolver {
    async fn resolve(
        &self,
        _: &str,
    ) -> Result<
        marty_issuer_key_resolution::IssuerKeyResolution,
        marty_issuer_key_resolution::IssuerKeyResolutionError,
    > {
        Ok(marty_issuer_key_resolution::IssuerKeyResolution {
            verification_keys: self.keys.clone(),
            source: "test-resolver".into(),
            retrieved_at: "2026-01-01T00:00:00Z".into(),
            content_sha256: "a".repeat(64),
        })
    }
}

struct NativeForeignTrust {
    issuer: String,
}
#[async_trait]
impl PresentationTrustResolver for NativeForeignTrust {
    async fn load_credential_template(
        &self,
        template_id: &str,
        organization_id: Uuid,
    ) -> Result<ResolvedCredentialTemplate, PresentationVerificationError> {
        Ok(ResolvedCredentialTemplate {
            id: template_id.into(),
            organization_id,
            credential_type: "OpenBadgeCredential".into(),
            vct: None,
            doctype: None,
            status: "ACTIVE".into(),
        })
    }
    async fn load_profile(
        &self,
        profile_id: Uuid,
        organization_id: Uuid,
    ) -> Result<ResolvedTrustProfile, PresentationVerificationError> {
        Ok(ResolvedTrustProfile {
            id: profile_id,
            organization_id,
            document: json!({"status":"ACTIVE","allowed_issuers":[self.issuer],"issuer_relationships":[]}),
        })
    }
    async fn evaluate_issuer(
        &self,
        profile: &ResolvedTrustProfile,
        issuer: &str,
        format: DetectedCredentialFormat,
    ) -> Result<IssuerTrustEvidence, PresentationVerificationError> {
        let control = crate::NativePresentationControlPlane::connect_lazy(
            "http://127.0.0.1:9",
            "http://127.0.0.1:9",
            "http://127.0.0.1:9/{credential_id}",
            None,
            None,
            std::time::Duration::from_secs(1),
        )?;
        control.evaluate_issuer(profile, issuer, format).await
    }
}

#[tokio::test]
async fn resolved_foreign_signature_does_not_establish_policy_trust() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/foreign_ob3_with_criteria_jwt.json"
    ))
    .unwrap();
    let raw = marty_verification::vcdm::verify_open_badge_v3_jwt_json_async(
        &json!({"token":fixture["token"],"issuer_public_jwk":fixture["public_jwk"]}).to_string(),
    )
    .await;
    let result: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(result["valid"], true, "{}", result["errors"]);
    for trusted in [false, true] {
        let trust = Arc::new(NativeForeignTrust {
            issuer: if trusted {
                fixture["issuer"].as_str().unwrap().into()
            } else {
                "did:web:trusted.example".into()
            },
        });
        let status = Arc::new(Status {
            evidence: CredentialStatusEvidence::default(),
            calls: Mutex::new(Vec::new()),
        });
        let kernel = crate::ResolvingCredentialKernel::new(Arc::new(ForeignPublicKeyResolver {
            keys: vec![fixture["public_jwk"].clone()],
        }));
        let orchestrator = VerifiedFactsOrchestrator::with_clock(
            Arc::new(kernel),
            trust,
            status,
            Arc::new(|| 1_787_240_300),
        )
        .unwrap();
        let mut policy = policy();
        policy.credential_requirements[0].credential_payload_format = "openbadge-v3".into();
        let mut request = crate::EvaluatePresentationRequest {
            vp_token: fixture["token"].clone(),
            trust_profile_id: None,
            nonce: None,
            audience: None,
            context: serde_json::Map::new(),
            oid4vp_transport: None,
            trusted_internal_context: false,
        };
        request.context.insert(
            "authenticated_outer_jti".into(),
            json!("urn:uuid:forged-by-caller"),
        );
        let material = orchestrator
            .verify_material(&policy, &request)
            .await
            .unwrap();
        assert_eq!(
            material.authenticated_outer_jti(),
            Some("urn:uuid:ob3-credential-1")
        );
        let facts = material.policy_facts();
        assert!(facts.get("authenticated_outer_jti").is_none());
        assert!(facts["credentials"][0]
            .get("authenticated_outer_jti")
            .is_none());
        assert_eq!(
            facts["credentials"][0]["signature_verified"], true,
            "{facts}"
        );
        assert_eq!(
            facts["credentials"][0]["trust_profile_verified"], trusted,
            "{facts}"
        );
        assert_eq!(facts["credentials"][0]["issuer_id"], fixture["issuer"]);
        if !trusted {
            assert_eq!(
                facts["credentials"][0]["trust_failure_reason"],
                "Issuer is not in Trust Profile allowed_issuers"
            );
        }
    }
}

#[tokio::test]
async fn historical_foreign_ob3_signature_remains_authentic_but_missing_criteria_is_denied() {
    let fixture: Value =
        serde_json::from_str(include_str!("../tests/fixtures/foreign_ob3_jwt.json")).unwrap();
    let request =
        json!({"token":fixture["token"],"issuer_public_jwk":fixture["public_jwk"]}).to_string();
    let generic = marty_verification::vcdm::verify_vcdm_jwt_json_async(&request).await;
    let generic: Value = serde_json::from_str(&generic).unwrap();
    assert_eq!(generic["valid"], true, "{}", generic["errors"]);

    let profile = marty_verification::vcdm::verify_open_badge_v3_jwt_json_async(&request).await;
    let profile: Value = serde_json::from_str(&profile).unwrap();
    assert_eq!(profile["valid"], false);
    assert!(profile["errors"].as_array().unwrap().iter().any(|error| {
        error
            .as_str()
            .is_some_and(|error| error.contains("achievement criteria"))
    }));
}

#[tokio::test]
async fn foreign_key_resolution_rejects_tampering_private_and_ambiguous_keys() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/foreign_ob3_with_criteria_jwt.json"
    ))
    .unwrap();
    let mut private = fixture["public_jwk"].clone();
    private["d"] = json!("prohibited");
    let mut wrong_kid = fixture["public_jwk"].clone();
    wrong_kid["kid"] = json!("did:web:other.example#key");
    let key = fixture["public_jwk"].clone();
    for keys in [
        vec![private],
        vec![wrong_kid],
        vec![key.clone(), key.clone()],
    ] {
        let kernel =
            crate::ResolvingCredentialKernel::new(Arc::new(ForeignPublicKeyResolver { keys }));
        let context = CredentialVerificationContext {
            verification_time: time::OffsetDateTime::now_utc(),
            profiled_jwt_vc: None,
            presentation_only: false,
            sd_jwt_dcql: None,
            external_status_fixture_transport: None,
            resolved_issuer_key: Some(crate::ResolvedIssuerKey {
                issuer_id: fixture["issuer"].as_str().unwrap().into(),
                public_jwk: key.clone(),
                provenance: crate::IssuerKeyProvenance {
                    mechanism: crate::IssuerKeyMechanism::TrustProfileKey,
                    trust_profile_id: None,
                    organization_id: None,
                    issuer_organization_id: None,
                    source: "caller-supplied-must-be-cleared".into(),
                    retrieved_at: None,
                    content_sha256: None,
                },
            }),
            format: DetectedCredentialFormat::OpenbadgeV3,
            token: fixture["token"].clone(),
            nonce: None,
            audience: None,
            verifier_context: serde_json::Map::new(),
            trust_profile: None,
        };
        assert!(!kernel.verify(&context).await.unwrap().verified);
    }
    let kernel = crate::ResolvingCredentialKernel::new(Arc::new(ForeignPublicKeyResolver {
        keys: vec![key],
    }));
    let mut token = fixture["token"].as_str().unwrap().to_owned();
    let start = token.rfind('.').unwrap() + 1;
    token.replace_range(
        start..start + 1,
        if &token[start..start + 1] == "A" {
            "B"
        } else {
            "A"
        },
    );
    let context = CredentialVerificationContext {
        verification_time: time::OffsetDateTime::now_utc(),
        profiled_jwt_vc: None,
        presentation_only: false,
        sd_jwt_dcql: None,
        resolved_issuer_key: None,
        external_status_fixture_transport: None,
        format: DetectedCredentialFormat::OpenbadgeV3,
        token: json!(token),
        nonce: None,
        audience: None,
        verifier_context: serde_json::Map::new(),
        trust_profile: None,
    };
    assert!(!kernel.verify(&context).await.unwrap().verified);
}

struct MustNotResolve;
#[async_trait]
impl marty_issuer_key_resolution::IssuerKeyResolver for MustNotResolve {
    async fn resolve(
        &self,
        _: &str,
    ) -> Result<
        marty_issuer_key_resolution::IssuerKeyResolution,
        marty_issuer_key_resolution::IssuerKeyResolutionError,
    > {
        panic!("governed issuer must not trigger network key discovery")
    }
}

#[tokio::test]
async fn existing_governed_key_remains_authoritative_without_resolution() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/foreign_ob3_with_criteria_jwt.json"
    ))
    .unwrap();
    let context = CredentialVerificationContext {
        verification_time: time::OffsetDateTime::now_utc(),
        profiled_jwt_vc: None,
        presentation_only: false,
        sd_jwt_dcql: None,
        resolved_issuer_key: None,
        external_status_fixture_transport: None,
        format: DetectedCredentialFormat::OpenbadgeV3,
        token: fixture["token"].clone(),
        nonce: None,
        audience: None,
        verifier_context: serde_json::Map::new(),
        trust_profile: Some(ResolvedTrustProfile {
            id: POLICY_PROFILE_ID,
            organization_id: ORGANIZATION_ID,
            document: json!({"status":"ACTIVE","issuer_relationships":[{
                "issuer_id":fixture["issuer"],"relationship_status":"TRUSTED","compliance_status":"COMPLIANT",
                "verification_keys":[fixture["public_jwk"]]}]}),
        }),
    };
    let kernel = crate::ResolvingCredentialKernel::new(Arc::new(MustNotResolve));
    assert!(kernel.verify(&context).await.unwrap().verified);
}

#[tokio::test]
async fn explicit_profile_key_authority_cannot_downgrade_to_public_discovery() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/foreign_ob3_with_criteria_jwt.json"
    ))
    .unwrap();
    let issuer = fixture["issuer"].as_str().unwrap();
    let mut mismatched_key = fixture["public_jwk"].clone();
    mismatched_key["kid"] = json!(format!("{issuer}#different-pinned-key"));
    let relationship = json!({
        "issuer_id":issuer, "relationship_status":"TRUSTED", "compliance_status":"COMPLIANT",
        "verification_keys":[mismatched_key]
    });
    for profile in [
        json!({"status":"ACTIVE", "issuer_relationships":[relationship]}),
        json!({"status":"ACTIVE", "system_issuer_overrides":{issuer:{"public_jwk":mismatched_key}}}),
        json!({"status":"ACTIVE", "system_issuer_overrides":{issuer:{"public_jwk":mismatched_key}},
            "issuer_relationships":[{"issuer_id":issuer,"relationship_status":"TRUSTED",
                "compliance_status":"COMPLIANT","verification_keys":[fixture["public_jwk"]]}]}),
        json!({"status":"ACTIVE", "issuer_relationships":[relationship.clone(), relationship]}),
    ] {
        let context = CredentialVerificationContext {
            verification_time: time::OffsetDateTime::now_utc(),
            profiled_jwt_vc: None,
            presentation_only: false,
            sd_jwt_dcql: None,
            resolved_issuer_key: None,
            external_status_fixture_transport: None,
            format: DetectedCredentialFormat::OpenbadgeV3,
            token: fixture["token"].clone(),
            nonce: None,
            audience: None,
            verifier_context: serde_json::Map::new(),
            trust_profile: Some(ResolvedTrustProfile {
                id: POLICY_PROFILE_ID,
                organization_id: ORGANIZATION_ID,
                document: profile,
            }),
        };
        let kernel = crate::ResolvingCredentialKernel::new(Arc::new(MustNotResolve));
        let rejected = kernel.verify(&context).await.unwrap();
        assert!(!rejected.verified);
        assert!(rejected.claims.is_empty() && rejected.authenticated_issuer.is_none());
        assert_eq!(
            rejected.failure_reason.as_deref(),
            Some("Trust Profile does not authorize this issuer signing key")
        );
    }
}

mod bounded_sd_jwt_query_evidence {
    use super::*;
    use crate::{
        evaluate_verified_facts_for_policy, evaluate_verified_material_for_policy, policy_revision,
        EvaluatePresentationRequest, VerifiedPolicyMaterial,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};
    use marty_oid4vp_contract::{
        digest_audience, digest_domain_json, digest_nonce, digest_query_document,
        digest_response_item, Oid4vpEvaluationTransportV1, QueryKind,
    };
    use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, Ordering};

    const ISSUER: &str = "did:web:prerequisite-issuer.example";
    const ISSUER_KEY_ID: &str = "did:web:prerequisite-issuer.example#assertion";
    const SUBJECT: &str = "issuer-local-prerequisite-subject-001";
    const EMAIL: &str = "private-selected-email@example.test";
    const VCT: &str = "urn:example:prerequisite-email";
    const AUDIENCE: &str = "did:web:prerequisite-verifier.example";

    fn issuer_key() -> SigningKey {
        SigningKey::from_bytes(&[31; 32])
    }

    fn holder_key() -> SigningKey {
        SigningKey::from_bytes(&[79; 32])
    }

    fn public_key(key: &SigningKey) -> Value {
        json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        })
    }

    fn sign_jwt(key: &SigningKey, header: Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).to_bytes()),
        )
    }

    fn issuer_jwt(claims: &Value) -> String {
        sign_jwt(
            &issuer_key(),
            json!({"alg": "EdDSA", "typ": "dc+sd-jwt", "kid": ISSUER_KEY_ID}),
            claims,
        )
    }

    fn bind_issuer_jwt(issuer_jwt: &str, nonce: &str, audience: &str, now: u64) -> String {
        let disclosed = format!("{issuer_jwt}~");
        bind_disclosed_sd_jwt(&disclosed, nonce, audience, now)
    }

    fn bind_disclosed_sd_jwt(disclosed: &str, nonce: &str, audience: &str, now: u64) -> String {
        bind_disclosed_sd_jwt_with_claims(
            disclosed,
            json!({"aud": audience, "nonce": nonce, "iat": now}),
        )
    }

    fn bind_disclosed_sd_jwt_with_claims(disclosed: &str, mut claims: Value) -> String {
        claims["sd_hash"] = json!(URL_SAFE_NO_PAD.encode(Sha256::digest(disclosed.as_bytes())));
        let holder_jwt = sign_jwt(
            &holder_key(),
            json!({"alg": "EdDSA", "typ": "kb+jwt"}),
            &claims,
        );
        format!("{disclosed}{holder_jwt}")
    }

    fn presentation(claims: &Value, nonce: &str, audience: &str, now: u64) -> String {
        bind_disclosed_sd_jwt(&disclosed_sd_jwt(claims, &["email"]), nonce, audience, now)
    }

    fn disclosed_sd_jwt(claims: &Value, selected: &[&str]) -> String {
        let mut issued_claims = claims.clone();
        // Exercise actual SD-JWT reconstruction: the requested email value is
        // carried only in a disclosure authenticated by the issuer's digest.
        let disclosures = selected
            .iter()
            .filter_map(|name| {
                issued_claims
                    .as_object_mut()
                    .unwrap()
                    .remove(*name)
                    .map(|value| {
                        URL_SAFE_NO_PAD.encode(
                            json!(["synthetic-fixed-disclosure-salt", name, value]).to_string(),
                        )
                    })
            })
            .collect::<Vec<_>>();
        issued_claims["_sd"] = json!(disclosures
            .iter()
            .map(|value| URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes())))
            .collect::<Vec<_>>());
        let issuer = issuer_jwt(&issued_claims);
        if disclosures.is_empty() {
            format!("{issuer}~")
        } else {
            format!("{issuer}~{}~", disclosures.join("~"))
        }
    }

    fn tamper_signature(jwt: &str) -> String {
        let mut changed = jwt.to_owned();
        let start = changed.rfind('.').unwrap() + 1;
        changed.replace_range(
            start..start + 1,
            if &jwt[start..start + 1] == "A" {
                "B"
            } else {
                "A"
            },
        );
        changed
    }

    struct Fixture {
        policy: PresentationPolicy,
        request: EvaluatePresentationRequest,
        orchestrator: VerifiedFactsOrchestrator,
        claims: Value,
        nonce: String,
        now: u64,
        query_id: String,
    }

    impl Fixture {
        fn new() -> Self {
            Self::with_kernel(Arc::new(RustCredentialKernel))
        }

        fn with_kernel(kernel: Arc<dyn CredentialVerificationKernel>) -> Self {
            Self::with_kernel_and_clock_advance(kernel, 0)
        }

        fn with_kernel_and_clock_advance(
            kernel: Arc<dyn CredentialVerificationKernel>,
            final_clock_advance: u64,
        ) -> Self {
            Self::with_issuer(
                kernel,
                final_clock_advance,
                public_key(&issuer_key()),
                json!(["EdDSA", "ES256"]),
            )
        }

        fn with_issuer(
            kernel: Arc<dyn CredentialVerificationKernel>,
            final_clock_advance: u64,
            mut issuer_jwk: Value,
            algorithms: Value,
        ) -> Self {
            let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
            let nonce = Uuid::new_v4().to_string();
            let mut policy = policy();
            policy.credential_requirements[0].credential_payload_format = "SD_JWT_VC".into();
            let query_id = policy.credential_requirements[0].id.to_string();
            let claims = json!({
                "iss": ISSUER,
                "sub": SUBJECT,
                "jti": "urn:example:prerequisite-credential-001",
                "vct": VCT,
                "iat": now - 60,
                "exp": now + 600,
                "cnf": {"jwk": public_key(&holder_key())},
                "_sd_alg": "sha-256",
                "_sd": [],
                "email": EMAIL,
            });
            let token = presentation(&claims, &nonce, AUDIENCE, now);
            let query = json!({"credentials": [{
                "id": query_id,
                "format": "dc+sd-jwt",
                "meta": {"vct_values": [VCT]},
                "claims": [{"id": "email", "path": ["email"]}],
            }]});
            let transport = Oid4vpEvaluationTransportV1 {
                certificate_policy_bindings: Vec::new(),
                credential_authority: None,
                query_kind: QueryKind::Dcql,
                query_digest: digest_query_document(&query).unwrap(),
                query_document: query,
                presentation_submission: None,
                vp_token_raw: json!({(query_id.clone()): [token.clone()]}).to_string(),
                verifier_client_id: AUDIENCE.into(),
                request_nonce: nonce.clone(),
            };
            transport.validate_transport().unwrap();
            let request = EvaluatePresentationRequest {
                vp_token: json!(token),
                trust_profile_id: None,
                nonce: Some(nonce.clone()),
                audience: Some(AUDIENCE.into()),
                context: serde_json::Map::new(),
                oid4vp_transport: Some(transport),
                trusted_internal_context: true,
            };
            issuer_jwk["kid"] = json!(ISSUER_KEY_ID);
            let first_clock_read = AtomicBool::new(true);
            let orchestrator = VerifiedFactsOrchestrator::with_clock(
                kernel,
                Arc::new(Trust {
                    template_vct: Some(VCT),
                    evidence: IssuerTrustEvidence {
                        verified: true,
                        trust_level: Some(90),
                        ..Default::default()
                    },
                    fail_load: false,
                    profile_organization_id: None,
                    profile_document: Some(json!({
                        "status": "ACTIVE",
                        "allowed_algorithms": algorithms,
                        "issuer_relationships": [{
                            "issuer_id": ISSUER,
                            "relationship_status": "TRUSTED",
                            "compliance_status": "COMPLIANT",
                            "valid_from": "2020-01-01T00:00:00Z",
                            "trust_level": 90,
                            "accreditations": [],
                            "verification_keys": [issuer_jwk],
                        }],
                    })),
                    loads: Mutex::new(Vec::new()),
                }),
                Arc::new(Status {
                    evidence: CredentialStatusEvidence {
                        checked_at_epoch_seconds: Some(now),
                        not_revoked: Some(true),
                        credential_status: Some("active".into()),
                        warnings: Vec::new(),
                    },
                    calls: Mutex::new(Vec::new()),
                }),
                Arc::new(move || {
                    if first_clock_read.swap(false, Ordering::SeqCst) {
                        now
                    } else {
                        now + final_clock_advance
                    }
                }),
            )
            .unwrap();
            Self {
                policy,
                request,
                orchestrator,
                claims,
                nonce,
                now,
                query_id,
            }
        }

        fn different_nonce(&self) -> String {
            loop {
                let nonce = Uuid::new_v4().to_string();
                if nonce != self.nonce {
                    return nonce;
                }
            }
        }

        fn request_for_token(&self, token: String) -> EvaluatePresentationRequest {
            let mut request = self.request.clone();
            request.vp_token = json!(token);
            request.oid4vp_transport.as_mut().unwrap().vp_token_raw =
                json!({(self.query_id.clone()): [request.vp_token.clone()]}).to_string();
            request
        }

        async fn verify(&self, request: &EvaluatePresentationRequest) -> VerifiedPolicyMaterial {
            self.orchestrator
                .verify_material(&self.policy, request)
                .await
                .expect("synthetic trust/status ports remain available")
        }

        async fn assert_no_evidence(&self, label: &str, request: &EvaluatePresentationRequest) {
            match self
                .orchestrator
                .verify_material(&self.policy, request)
                .await
            {
                Ok(material) => assert!(
                    material.authenticated_sd_jwt_query().is_none(),
                    "{label} must not produce authenticated query evidence",
                ),
                Err(PresentationVerificationError::Failed(_))
                | Err(PresentationVerificationError::CredentialAuthorityChanged) => {}
                Err(PresentationVerificationError::Unavailable) => {
                    panic!("{label} must reject input, not lose its synthetic backend")
                }
            }
        }
    }

    fn refresh_query_digest(request: &mut EvaluatePresentationRequest) {
        let transport = request.oid4vp_transport.as_mut().unwrap();
        transport.query_digest = digest_query_document(&transport.query_document).unwrap();
    }

    #[tokio::test]
    async fn real_sd_jwt_produces_query_subject_and_holder_bound_evidence() {
        let fixture = Fixture::new();
        let material = fixture.verify(&fixture.request).await;
        let evidence = material
            .authenticated_sd_jwt_query()
            .expect("real governed issuer and holder proofs satisfy the frozen query");
        let actual = serde_json::to_value(evidence).unwrap();
        let holder_x = URL_SAFE_NO_PAD.encode(holder_key().verifying_key().to_bytes());
        // RFC 7638 requires this exact lexicographic member order, without kid.
        let holder_canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{holder_x}"}}"#);
        assert_eq!(actual["contract"], "marty.sd-jwt-dcql-query-evidence/v1");
        assert_eq!(actual["query_id"], fixture.query_id);
        assert_eq!(
            actual["query_digest"],
            fixture
                .request
                .oid4vp_transport
                .as_ref()
                .unwrap()
                .query_digest,
        );
        assert_eq!(
            actual["response_token_digest"],
            digest_response_item(
                fixture.request.vp_token.as_str().unwrap(),
                &fixture.query_id,
                "0",
            )
            .unwrap(),
        );
        assert_eq!(actual["organization_id"], ORGANIZATION_ID.to_string());
        assert_eq!(
            actual["policy"],
            serde_json::to_value(policy_revision(&fixture.policy).unwrap()).unwrap(),
        );
        assert_eq!(actual["credential_template_id"], "template-email");
        assert_eq!(actual["issuer_id"], ISSUER);
        assert_eq!(
            actual["issuer_scoped_subject_digest"],
            digest_domain_json(
                "marty.oid4vp/issuer-scoped-subject/v1",
                &json!({"issuer_id": ISSUER, "subject_id": SUBJECT}),
            )
            .unwrap(),
        );
        assert_eq!(
            actual["holder_key_thumbprint"],
            URL_SAFE_NO_PAD.encode(Sha256::digest(holder_canonical.as_bytes())),
        );
        assert_eq!(actual["vct"], VCT);
        assert_eq!(actual["issuer_algorithm"], "EdDSA");
        assert_eq!(actual["matched_claims"], json!(["email"]));
        assert_eq!(
            actual["nonce_digest"],
            digest_nonce(&fixture.nonce).unwrap()
        );
        assert_eq!(
            actual["audience_digest"],
            digest_audience(AUDIENCE).unwrap()
        );
        assert_eq!(actual["checked_at_epoch_seconds"], fixture.now);
        let serialized = actual.to_string();
        for private_input in [
            SUBJECT,
            EMAIL,
            fixture.request.vp_token.as_str().unwrap(),
            holder_x.as_str(),
            &fixture.nonce,
            AUDIENCE,
        ] {
            assert!(
                !serialized.contains(private_input),
                "typed prerequisite evidence must not retain raw presentation inputs",
            );
        }
        assert_eq!(material.policy_facts()["holder_binding_verified"], true);
        assert_eq!(material.policy_facts()["challenge_verified"], true);
        assert_eq!(material.policy_facts()["audience_verified"], true);
        assert_eq!(
            material.policy_facts()["replay_check_verified"],
            false,
            "query authentication alone does not prove durable replay consumption",
        );

        let disclosed_identity = bind_disclosed_sd_jwt(
            &disclosed_sd_jwt(&fixture.claims, &["email", "sub", "iat"]),
            &fixture.nonce,
            AUDIENCE,
            fixture.now,
        );
        let material = fixture
            .verify(&fixture.request_for_token(disclosed_identity))
            .await;
        let disclosed_evidence =
            serde_json::to_value(material.authenticated_sd_jwt_query().unwrap()).unwrap();
        assert_eq!(
            disclosed_evidence["issuer_scoped_subject_digest"],
            actual["issuer_scoped_subject_digest"],
            "issuer-authenticated disclosed sub and iat remain valid in this profile",
        );
        assert_eq!(
            disclosed_evidence["holder_key_thumbprint"],
            actual["holder_key_thumbprint"],
        );
    }

    #[tokio::test]
    async fn eddsa_issuer_and_es256_holder_use_independent_algorithms_and_public_thumbprint() {
        let fixture = Fixture::new();
        let holder = P256SigningKey::from_bytes(&[82u8; 32].into()).unwrap();
        let holder_point = holder.verifying_key().to_sec1_point(false);
        let x = URL_SAFE_NO_PAD.encode(holder_point.x().unwrap());
        let y = URL_SAFE_NO_PAD.encode(holder_point.y().unwrap());
        let mut claims = fixture.claims.clone();
        claims["cnf"]["jwk"] = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y,
            "kid": "synthetic-holder-key-id-excluded-from-thumbprint",
        });
        let disclosed = disclosed_sd_jwt(&claims, &["email"]);
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "typ": "kb+jwt"}).to_string()),
            URL_SAFE_NO_PAD.encode(
                json!({
                    "aud": AUDIENCE,
                    "nonce": &fixture.nonce,
                    "iat": fixture.now,
                    "sd_hash": URL_SAFE_NO_PAD.encode(Sha256::digest(disclosed.as_bytes())),
                })
                .to_string()
            ),
        );
        let signature: P256Signature = holder.sign(input.as_bytes());
        let request = fixture.request_for_token(format!(
            "{disclosed}{input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        ));
        let material = fixture.verify(&request).await;
        let actual = serde_json::to_value(material.authenticated_sd_jwt_query().unwrap()).unwrap();
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        assert_eq!(actual["issuer_algorithm"], "EdDSA");
        assert_eq!(
            actual["holder_key_thumbprint"],
            URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())),
        );
        assert_eq!(material.policy_facts()["holder_binding_verified"], true);
        let projected =
            evaluate_verified_material_for_policy(material, &fixture.policy, &request).unwrap();
        assert_eq!(
            projected["credential_results"][0]["authenticated_sd_jwt_query"],
            actual,
        );
    }

    #[tokio::test]
    async fn ordinary_oid4vp_accepts_an_issuer_signed_long_did_jwk_subject() {
        let fixture = Fixture::new();
        let mut claims = fixture.claims.clone();
        let mut public_key = claims["cnf"]["jwk"].clone();
        public_key["kid"] = json!(format!("urn:example:{}", "a".repeat(140)));
        let subject = format!("did:jwk:{}", URL_SAFE_NO_PAD.encode(public_key.to_string()));
        assert!(subject.len() > 255 && subject.len() <= 2048);
        claims["sub"] = json!(subject);
        let token = presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now);
        let material = fixture.verify(&fixture.request_for_token(token)).await;
        assert!(material.authenticated_sd_jwt_query().is_some());
        assert_eq!(
            material.policy_facts()["credentials"][0]["signature_verified"],
            true
        );
    }

    #[tokio::test]
    async fn governed_rs256_issuer_proof_requires_explicit_profile_and_ed25519_holder() {
        use rsa::{signature::SignatureEncoding, traits::PublicKeyParts};

        let private = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap();
        let public = private.to_public_key();
        let issuer_jwk = json!({
            "kty": "RSA",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
        });
        let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(private);
        let make_token = |fixture: &Fixture| {
            let disclosed = disclosed_sd_jwt(&fixture.claims, &["email"]);
            let (issuer, disclosures) = disclosed.split_once('~').unwrap();
            let payload = issuer.split('.').nth(1).unwrap();
            let header = json!({"alg": "RS256", "typ": "dc+sd-jwt", "kid": ISSUER_KEY_ID});
            let input = format!("{}.{payload}", URL_SAFE_NO_PAD.encode(header.to_string()));
            let signature = rsa::signature::Signer::sign(&signer, input.as_bytes());
            let signed = format!(
                "{input}.{}~{disclosures}",
                URL_SAFE_NO_PAD.encode(signature.to_bytes())
            );
            bind_disclosed_sd_jwt(&signed, &fixture.nonce, AUDIENCE, fixture.now)
        };
        let allowed = Fixture::with_issuer(
            Arc::new(RustCredentialKernel),
            0,
            issuer_jwk.clone(),
            json!(["RS256", "EdDSA"]),
        );
        let request = allowed.request_for_token(make_token(&allowed));
        let material = allowed.verify(&request).await;
        assert!(material.authenticated_sd_jwt_query().is_some());

        let forbidden = Fixture::with_issuer(
            Arc::new(RustCredentialKernel),
            0,
            issuer_jwk,
            json!(["EdDSA"]),
        );
        let request = forbidden.request_for_token(make_token(&forbidden));
        forbidden
            .assert_no_evidence("RS256 not allowed", &request)
            .await;
    }

    #[tokio::test]
    async fn frozen_haip_sd_jwt_requires_the_full_verifier_before_policy_evidence() {
        use base64::engine::general_purpose::STANDARD;

        let fixture = Fixture::new();
        // Public-only test certificate, issued by a separate synthetic CA.
        // The private signing and CA keys are intentionally not retained.
        let leaf = include_str!("../tests/fixtures/frozen_haip_verifier_leaf.b64").trim();
        let certificate = STANDARD.decode(leaf).unwrap();
        let audience = format!(
            "x509_hash:{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(certificate))
        );
        let token = presentation(&fixture.claims, &fixture.nonce, &audience, fixture.now);
        let mut request = fixture.request_for_token(token);
        request.audience = Some(audience.clone());
        request
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .verifier_client_id = audience.clone();
        let key = P256SigningKey::from_bytes(&[83u8; 32].into()).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        request
            .context
            .insert("oid4vp_client_certificate_b64".into(), json!(leaf));
        request.context.insert(
            "oid4vp_frozen_haip_binding".into(),
            json!({
                "client_certificate_b64": leaf,
                "client_id": audience,
                "response_mode": "direct_post.jwt",
                "response_uri": "https://verifier.example/submit",
                "state": "frozen-state",
                "response_state": "frozen-state",
                "response_encryption_public_jwk": {
                    "kty":"EC", "crv":"P-256", "alg":"ECDH-ES", "use":"enc",
                    "kid":"oid4vp-haip-0123456789abcdef0123456789abcdef",
                    "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                    "y":URL_SAFE_NO_PAD.encode(point.y().unwrap()),
                },
            }),
        );
        let material = fixture.verify(&request).await;
        let evidence = material
            .authenticated_sd_jwt_query()
            .expect("frozen HAIP must produce governed SD-JWT proof evidence");
        assert!(evidence.matches_request(&fixture.policy, &request));
        assert_eq!(
            material.policy_facts()["credentials"][0]["signature_verified"],
            true
        );

        // The old primitive would accept these same issuer and holder
        // signatures; only full frozen verification knows the state or URI.
        for (field, value) in [
            ("response_state", json!("wrong")),
            ("response_uri", json!("http://verifier.example/submit")),
            ("client_certificate_b64", json!("wrong-certificate")),
        ] {
            let mut changed = request.clone();
            changed
                .context
                .get_mut("oid4vp_frozen_haip_binding")
                .unwrap()[field] = value;
            assert!(!evidence.matches_request(&fixture.policy, &changed));
            fixture.assert_no_evidence(field, &changed).await;
        }
        let mut malformed = request.clone();
        malformed
            .context
            .insert("oid4vp_frozen_haip_binding".into(), Value::Null);
        fixture
            .assert_no_evidence("malformed binding", &malformed)
            .await;
    }

    #[tokio::test]
    async fn complete_frozen_sd_jwt_aggregate_never_mints_single_subject_evidence() {
        use base64::engine::general_purpose::STANDARD;

        let fixture = Fixture::new();
        let leaf = include_str!("../tests/fixtures/frozen_haip_verifier_leaf.b64").trim();
        let client_id = format!(
            "x509_hash:{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(STANDARD.decode(leaf).unwrap()))
        );
        let mut policy = fixture.policy.clone();
        let mut second = policy.credential_requirements[0].clone();
        second.id = Uuid::new_v4();
        let second_id = second.id.to_string();
        policy.credential_requirements.push(second);
        let key = P256SigningKey::from_bytes(&[83u8; 32].into()).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let mut second_claims = fixture.claims.clone();
        second_claims["jti"] = json!("different-synthetic-credential");
        let first_token = presentation(&fixture.claims, &fixture.nonce, &client_id, fixture.now);
        let second_token = presentation(&second_claims, &fixture.nonce, &client_id, fixture.now);
        let mut request = fixture.request_for_token(first_token.clone());
        request.audience = Some(client_id.clone());
        request
            .context
            .insert("replay_check_verified".into(), json!(true));
        request
            .context
            .insert("oid4vp_verifier_context".into(), json!(true));
        request
            .context
            .insert("oid4vp_client_certificate_b64".into(), json!(leaf));
        request.context.insert(
            "oid4vp_frozen_haip_binding".into(),
            json!({
                "client_certificate_b64": leaf,
                "client_id": client_id,
                "response_mode": "direct_post.jwt",
                "response_uri": "https://verifier.example/submit",
                "state": "frozen-state",
                "response_state": "frozen-state",
                "response_encryption_public_jwk": {
                    "kty":"EC", "crv":"P-256", "alg":"ECDH-ES", "use":"enc",
                    "kid":"oid4vp-haip-0123456789abcdef0123456789abcdef",
                    "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                    "y":URL_SAFE_NO_PAD.encode(point.y().unwrap()),
                },
            }),
        );
        let transport = request.oid4vp_transport.as_mut().unwrap();
        transport.verifier_client_id = client_id.clone();
        let mut second_query = transport.query_document["credentials"][0].clone();
        second_query["id"] = json!(second_id);
        transport.query_document["credentials"]
            .as_array_mut()
            .unwrap()
            .push(second_query);
        transport.query_digest = digest_query_document(&transport.query_document).unwrap();
        transport.vp_token_raw = json!({
            (fixture.query_id.clone()): [first_token.clone()],
            (second_id.clone()): [second_token.clone()],
        })
        .to_string();
        request.vp_token = json!(transport.vp_token_raw);
        let material = fixture
            .orchestrator
            .verify_material(&policy, &request)
            .await
            .expect("complete frozen aggregate authenticates both tokens");
        assert_eq!(material.policy_facts()["presentation_count"], 2);
        assert_eq!(material.policy_facts()["holder_binding_verified"], true);
        assert_eq!(
            material.policy_facts()["credentials"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(material.authenticated_sd_jwt_query().is_none());
        assert!(material.authenticated_frozen_aggregate.is_some());
        let facts_only = crate::evaluate_verified_facts_for_policy(
            material.policy_facts().clone(),
            &policy,
            &request,
        )
        .unwrap();
        assert_eq!(facts_only["decision"], "deny");

        // The real service projection, not just proof facts, can authorize
        // both independently bound requirements.
        let result =
            crate::evaluate_verified_material_for_policy(material, &policy, &request).unwrap();
        assert_eq!(result["decision"], "allow", "{result}");
        let results = result["credential_results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|item| {
            item["credential_template_id"] == "template-email" && item["signature_valid"] == true
        }));

        // Native aggregate authority may not be replayed against a new policy
        // or even a changed response context.
        let material = fixture
            .orchestrator
            .verify_material(&policy, &request)
            .await
            .unwrap();
        let mut changed = request.clone();
        changed
            .context
            .insert("replay_check_verified".into(), json!(false));
        assert!(crate::evaluate_verified_material_for_policy(material, &policy, &changed).is_err());

        // A valid credential answering the first query cannot compensate
        // for a different credential that fails the second query's policy.
        let mut stricter = policy.clone();
        let constraint =
            &mut stricter.credential_requirements[1].requested_claims[0].constraints[0];
        constraint.constraint_type = ConstraintType::Equals;
        constraint.value = Some(json!(EMAIL));
        let mut wrong_claims = second_claims;
        wrong_claims["email"] = json!("other@example.invalid");
        let wrong_token = presentation(&wrong_claims, &fixture.nonce, &client_id, fixture.now);
        let mut wrong_answer = request.clone();
        let transport = wrong_answer.oid4vp_transport.as_mut().unwrap();
        transport.vp_token_raw = json!({
            (fixture.query_id.clone()): [first_token.clone()],
            (second_id.clone()): [wrong_token],
        })
        .to_string();
        wrong_answer.vp_token = json!(transport.vp_token_raw);
        let material = fixture
            .orchestrator
            .verify_material(&stricter, &wrong_answer)
            .await
            .unwrap();
        let result =
            crate::evaluate_verified_material_for_policy(material, &stricter, &wrong_answer)
                .unwrap();
        assert_ne!(result["decision"], "allow");
        assert_eq!(result["credential_results"][1]["satisfied"], false);

        // A saved independent optional requirement may be omitted, but the
        // selected singleton still requires the full frozen worker. Core must
        // retain both requirement results and may not mint single-subject evidence.
        let mut optional_policy = policy.clone();
        optional_policy.credential_requirements[1].required = false;
        let mut optional_request = request.clone();
        let transport = optional_request.oid4vp_transport.as_mut().unwrap();
        transport.query_document["credential_sets"] =
            marty_oid4vp_contract::independent_dcql_credential_sets(&[
                (fixture.query_id.as_str(), true),
                (second_id.as_str(), false),
            ])
            .unwrap();
        transport.query_digest = digest_query_document(&transport.query_document).unwrap();
        for include_optional in [false, true] {
            let transport = optional_request.oid4vp_transport.as_mut().unwrap();
            transport.vp_token_raw = if include_optional {
                json!({
                    (fixture.query_id.clone()): [first_token.clone()],
                    (second_id.clone()): [second_token.clone()],
                })
                .to_string()
            } else {
                json!({(fixture.query_id.clone()): [first_token.clone()]}).to_string()
            };
            optional_request.vp_token = if include_optional {
                json!(transport.vp_token_raw)
            } else {
                json!(first_token)
            };
            let material = fixture
                .orchestrator
                .verify_material(&optional_policy, &optional_request)
                .await
                .expect("optional selection uses full frozen verification");
            assert_eq!(
                material.policy_facts()["presentation_count"],
                if include_optional { 2 } else { 1 }
            );
            assert!(material.authenticated_frozen_aggregate.is_some());
            assert!(material.authenticated_sd_jwt_query().is_none());
            assert!(crate::evaluate_verified_facts_for_policy(
                material.policy_facts().clone(),
                &optional_policy,
                &optional_request,
            )
            .is_err());
            let result = crate::evaluate_verified_material_for_policy(
                material,
                &optional_policy,
                &optional_request,
            )
            .unwrap();
            assert_eq!(result["decision"], "allow", "{result}");
            let results = result["credential_results"].as_array().unwrap();
            assert_eq!(results.len(), 2);
            assert_eq!(results[0]["satisfied"], true);
            assert_eq!(results[1]["satisfied"], include_optional);
            assert!(results
                .iter()
                .all(|item| { item["credential_template_id"] == "template-email" }));
        }
        let mut missing_required = optional_request.clone();
        missing_required
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .vp_token_raw = json!({(second_id.clone()): [second_token.clone()]}).to_string();
        missing_required.vp_token = json!(second_token);
        assert!(fixture
            .orchestrator
            .verify_material(&optional_policy, &missing_required)
            .await
            .is_err());
        let mut missing_binding = optional_request.clone();
        missing_binding.context.remove("oid4vp_frozen_haip_binding");
        assert!(fixture
            .orchestrator
            .verify_material(&optional_policy, &missing_binding)
            .await
            .is_err());
        assert!(fixture
            .orchestrator
            .verify_material(&policy, &optional_request)
            .await
            .is_err());

        // One direct slot and two alternatives share a template. Only the
        // answered member may contribute to the group's satisfied count.
        let mut grouped = policy.clone();
        let member = grouped.credential_requirements.pop().unwrap();
        let mut other = member.clone();
        other.id = Uuid::new_v4();
        let other_id = other.id.to_string();
        let alternative = crate::AlternativeRequirement {
            id: Uuid::new_v4(),
            name: "Membership".into(),
            description: None,
            credential_requirements: vec![member, other],
            min_satisfied: 1,
        };
        grouped.alternative_requirements.push(alternative);
        let mut grouped_request = request.clone();
        let transport = grouped_request.oid4vp_transport.as_mut().unwrap();
        let mut other_query = transport.query_document["credentials"][1].clone();
        other_query["id"] = json!(other_id);
        transport.query_document["credentials"]
            .as_array_mut()
            .unwrap()
            .push(other_query);
        transport.query_document["credential_sets"] =
            marty_oid4vp_contract::one_of_dcql_credential_sets(
                &[(fixture.query_id.as_str(), true)],
                &[&[second_id.as_str(), other_id.as_str()]],
            )
            .unwrap();
        transport.query_digest = digest_query_document(&transport.query_document).unwrap();
        let material = fixture
            .orchestrator
            .verify_material(&grouped, &grouped_request)
            .await
            .unwrap();
        assert!(crate::evaluate_verified_facts_for_policy(
            material.policy_facts().clone(),
            &grouped,
            &grouped_request,
        )
        .is_err());
        let result =
            crate::evaluate_verified_material_for_policy(material, &grouped, &grouped_request)
                .unwrap();
        assert_eq!(result["decision"], "allow", "{result}");
        let group = &result["alternative_results"][0];
        assert_eq!(group["satisfied_count"], 1);
        assert_eq!(group["credential_results"][0]["satisfied"], true);
        assert_eq!(group["credential_results"][1]["satisfied"], false);
        for slot in group["credential_results"].as_array().unwrap() {
            assert_eq!(slot["credential_template_id"], "template-email");
        }
        grouped.alternative_requirements[0].min_satisfied = 2;
        assert!(fixture
            .orchestrator
            .verify_material(&grouped, &grouped_request)
            .await
            .is_err());

        // Move the original direct slot into the group. The same two signed
        // presentations now satisfy exactly one of the three two-of-three options.
        let first = grouped.credential_requirements.pop().unwrap();
        grouped.alternative_requirements[0]
            .credential_requirements
            .push(first);
        let ids = vec![
            fixture.query_id.as_str(),
            second_id.as_str(),
            other_id.as_str(),
        ];
        let threshold = marty_oid4vp_contract::DcqlThresholdGroup { minimum: 2, ids };
        let transport = grouped_request.oid4vp_transport.as_mut().unwrap();
        transport.query_document["credential_sets"] =
            marty_oid4vp_contract::threshold_dcql_credential_sets(&[], &[threshold]).unwrap();
        transport.query_digest = digest_query_document(&transport.query_document).unwrap();
        let material = fixture
            .orchestrator
            .verify_material(&grouped, &grouped_request)
            .await
            .unwrap();
        let result =
            crate::evaluate_verified_material_for_policy(material, &grouped, &grouped_request)
                .unwrap();
        assert_eq!(result["decision"], "allow", "{result}");
        let group = &result["alternative_results"][0];
        assert_eq!(group["min_satisfied"], 2);
        assert_eq!(group["satisfied_count"], 2);
        assert_eq!(group["credential_results"][1]["satisfied"], false);
        assert_eq!(group["credential_results"][2]["satisfied"], true);
        let wire = crate::grpc_service::set_message(result).unwrap();
        let slots: Vec<Value> = serde_json::from_str(&wire.credential_results_json).unwrap();
        assert_eq!(slots.len(), 2);
        assert!(slots.iter().all(|slot| slot["signature_valid"] == true));
        assert_eq!(slots[0]["requirement_id"], second_id);
        assert_eq!(slots[1]["requirement_id"], fixture.query_id);

        // A subsequent evaluation with the same query must associate its own
        // response. The previous second selection cannot satisfy this group.
        let mut incomplete = grouped_request.clone();
        let transport = incomplete.oid4vp_transport.as_mut().unwrap();
        transport.vp_token_raw = json!({(fixture.query_id.clone()): [first_token]}).to_string();
        incomplete.vp_token = json!(first_token);
        assert!(fixture
            .orchestrator
            .verify_material(&grouped, &incomplete)
            .await
            .is_err());

        // Transport coverage cannot compensate for a failed member policy.
        let mut constrained = grouped.clone();
        let members = &mut constrained.alternative_requirements[0].credential_requirements;
        let constraint = &mut members[0].requested_claims[0].constraints[0];
        constraint.constraint_type = ConstraintType::Equals;
        constraint.value = Some(json!("unmatched@example.invalid"));
        let material = fixture
            .orchestrator
            .verify_material(&constrained, &grouped_request)
            .await
            .unwrap();
        let result =
            crate::evaluate_verified_material_for_policy(material, &constrained, &grouped_request)
                .unwrap();
        assert_ne!(result["decision"], "allow");
        assert_eq!(result["alternative_results"][0]["satisfied_count"], 1);

        // Selecting a token instead of the complete raw response is never
        // sufficient at the orchestrator boundary.
        let mut selected_only = request.clone();
        selected_only.vp_token = json!(first_token);
        assert!(fixture
            .orchestrator
            .verify_material(&policy, &selected_only)
            .await
            .is_err());

        // Individually valid signatures cannot clear a wrong redirect state.
        let mut wrong_state = request.clone();
        wrong_state
            .context
            .get_mut("oid4vp_frozen_haip_binding")
            .unwrap()["response_state"] = json!("wrong");
        assert!(fixture
            .orchestrator
            .verify_material(&policy, &wrong_state)
            .await
            .is_err());

        // Missing aggregate binding must not silently use the primitive path.
        let mut missing_binding = request.clone();
        missing_binding.context.remove("oid4vp_frozen_haip_binding");
        assert!(fixture
            .orchestrator
            .verify_material(&policy, &missing_binding)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn frozen_dc_api_sd_jwt_proof_binds_origin_without_changing_policy_client() {
        use base64::engine::general_purpose::STANDARD;

        let fixture = Fixture::new();
        let leaf = include_str!("../tests/fixtures/frozen_haip_verifier_leaf.b64").trim();
        let client_id = format!(
            "x509_hash:{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(STANDARD.decode(leaf).unwrap()))
        );
        let origin = "https://verifier.example";
        let audience = format!("origin:{origin}");
        let token = presentation(&fixture.claims, &fixture.nonce, &audience, fixture.now);
        let mut request = fixture.request_for_token(token);
        request.audience = Some(client_id.clone());
        request
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .verifier_client_id = client_id.clone();
        let key = P256SigningKey::from_bytes(&[83u8; 32].into()).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        request
            .context
            .insert("oid4vp_client_certificate_b64".into(), json!(leaf));
        request.context.insert(
            "oid4vp_frozen_haip_binding".into(),
            json!({
                "client_certificate_b64": leaf,
                "client_id": client_id,
                "response_mode": "dc_api.jwt",
                "origin": origin,
                "expected_origins": [origin],
                "response_encryption_public_jwk": {
                    "kty":"EC", "crv":"P-256", "alg":"ECDH-ES", "use":"enc",
                    "kid":"oid4vp-haip-0123456789abcdef0123456789abcdef",
                    "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                    "y":URL_SAFE_NO_PAD.encode(point.y().unwrap()),
                },
            }),
        );
        let material = fixture.verify(&request).await;
        let evidence = material
            .authenticated_sd_jwt_query()
            .expect("origin-bound frozen HAIP proof is authenticated");
        assert!(evidence.matches_request(&fixture.policy, &request));

        for (field, value) in [
            ("origin", json!("https://other.example")),
            ("expected_origins", json!(["https://other.example"])),
            ("response_state", json!("redirect-state")),
            ("response_uri", json!("https://verifier.example/submit")),
        ] {
            let mut changed = request.clone();
            changed
                .context
                .get_mut("oid4vp_frozen_haip_binding")
                .unwrap()[field] = value;
            assert!(!evidence.matches_request(&fixture.policy, &changed));
            fixture.assert_no_evidence(field, &changed).await;
        }
        // The same verifier client ID cannot substitute for the browser
        // origin in the holder's KB-JWT.
        let mut wrong = request.clone();
        let wrong_token = presentation(&fixture.claims, &fixture.nonce, &client_id, fixture.now);
        wrong.vp_token = json!(wrong_token);
        wrong.oid4vp_transport.as_mut().unwrap().vp_token_raw =
            json!({(fixture.query_id.clone()): [wrong.vp_token.clone()]}).to_string();
        fixture
            .assert_no_evidence("signed client ID is not browser audience", &wrong)
            .await;
    }

    #[tokio::test]
    async fn ordinary_oid4vp_dcql_accepts_holder_bound_sd_jwt_without_subject() {
        let fixture = Fixture::new();
        assert!(fixture.policy.prerequisite_evidence_profile.is_none());

        // The unmodified OIDF release-v5.3.3 producer at
        // 7d420f716e49d44f8a6b04f0a3e240ad6d68ab55 supplies iss, iat, exp,
        // vct, cnf and selected disclosures, but no sub or jti. Isolate that
        // shape difference with genuine issuer and holder signatures.
        let claims = subjectless_claims(&fixture);
        let token = presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now);

        let mut request = fixture.request_for_token(token);
        request
            .context
            .insert("oid4vp_verifier_context".into(), json!(true));
        request
            .context
            .insert("replay_check_verified".into(), json!(true));
        let material = fixture.verify(&request).await;
        assert_eq!(
            material.policy_facts()["credentials"][0]["signature_verified"],
            true,
            "ordinary authentication must not require managed prerequisite subject identity: {}",
            material.policy_facts()["credentials"][0]["signature_failure_reason"],
        );
        let claims = &material.policy_facts()["credentials"][0]["claims"];
        assert!(claims.get("sub").is_none());
        assert_eq!(claims["email"], EMAIL);
        for binding in [
            "holder_binding_verified",
            "challenge_verified",
            "audience_verified",
        ] {
            assert_eq!(material.policy_facts()[binding], true, "{binding}");
        }
        assert!(material.authenticated_sd_jwt_presentation.is_some());
        assert!(material.authenticated_sd_jwt_query().is_none());
        assert!(material.managed_credential_authority().is_none());
        let output =
            evaluate_verified_material_for_policy(material, &fixture.policy, &request).unwrap();
        assert_eq!(output["decision"], "allow", "{output}");
        for field in [
            "authenticated_sd_jwt_query",
            "authenticated_sd_jwt_presentation",
            "managed_sd_jwt_authority",
            marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2,
        ] {
            assert!(output.get(field).is_none(), "{field}");
            assert!(
                output["credential_results"][0].get(field).is_none(),
                "{field}"
            );
        }
    }

    fn subjectless_claims(fixture: &Fixture) -> Value {
        let mut claims = fixture.claims.clone();
        claims.as_object_mut().unwrap().remove("sub");
        claims.as_object_mut().unwrap().remove("jti");
        claims
    }

    async fn assert_subjectless_rejected(fixture: &Fixture, label: &str, token: String) {
        let request = fixture.request_for_token(token);
        match fixture
            .orchestrator
            .verify_material(&fixture.policy, &request)
            .await
        {
            Ok(material) => {
                assert_ne!(
                    material.policy_facts()["credentials"][0]["signature_verified"],
                    true,
                    "{label} must not authenticate an ordinary presentation"
                );
                assert!(
                    material.authenticated_sd_jwt_presentation.is_none(),
                    "{label}"
                );
                assert!(material.authenticated_sd_jwt_query().is_none(), "{label}");
            }
            Err(PresentationVerificationError::Failed(_)) => {}
            Err(other) => panic!("{label} must reject input, not lose its backend: {other}"),
        }
    }

    #[tokio::test]
    async fn ordinary_subjectless_dcql_preserves_credential_and_holder_guards() {
        let fixture = Fixture::new();
        let claims = subjectless_claims(&fixture);
        for (label, token) in [
            (
                "wrong holder nonce",
                presentation(&claims, &fixture.different_nonce(), AUDIENCE, fixture.now),
            ),
            (
                "wrong holder audience",
                presentation(
                    &claims,
                    &fixture.nonce,
                    "did:web:other.example",
                    fixture.now,
                ),
            ),
            (
                "tampered issuer signature",
                bind_issuer_jwt(
                    &tamper_signature(&issuer_jwt(&claims)),
                    &fixture.nonce,
                    AUDIENCE,
                    fixture.now,
                ),
            ),
            (
                "tampered holder signature",
                tamper_signature(&presentation(
                    &claims,
                    &fixture.nonce,
                    AUDIENCE,
                    fixture.now,
                )),
            ),
            (
                "missing holder proof",
                disclosed_sd_jwt(&claims, &["email"]),
            ),
            (
                "stale holder proof",
                presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now - 301),
            ),
            (
                "future holder proof",
                presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now + 61),
            ),
        ] {
            assert_subjectless_rejected(&fixture, label, token).await;
        }
        for (label, field, value) in [
            ("wrong issuer", "iss", json!("did:web:foreign.example")),
            ("wrong VCT", "vct", json!("urn:example:other")),
            ("expired credential", "exp", json!(fixture.now - 1)),
            ("future credential", "iat", json!(fixture.now + 1)),
            ("future not-before", "nbf", json!(fixture.now + 1)),
            ("missing holder key", "cnf", json!({})),
            ("null subject", "sub", Value::Null),
            ("non-string subject", "sub", json!(7)),
            ("empty subject", "sub", json!("")),
            ("oversized subject", "sub", json!("s".repeat(2_049))),
        ] {
            let mut invalid = claims.clone();
            invalid[field] = value;
            assert_subjectless_rejected(
                &fixture,
                label,
                presentation(&invalid, &fixture.nonce, AUDIENCE, fixture.now),
            )
            .await;
        }
        let issuer = sign_jwt(
            &issuer_key(),
            json!({"alg":"EdDSA", "typ":"JWT", "kid":ISSUER_KEY_ID}),
            &claims,
        );
        assert_subjectless_rejected(
            &fixture,
            "wrong protected type",
            bind_issuer_jwt(&issuer, &fixture.nonce, AUDIENCE, fixture.now),
        )
        .await;
        let disclosed_expiry = bind_disclosed_sd_jwt(
            &disclosed_sd_jwt(&claims, &["email", "exp"]),
            &fixture.nonce,
            AUDIENCE,
            fixture.now,
        );
        assert_subjectless_rejected(&fixture, "disclosed security metadata", disclosed_expiry)
            .await;
    }

    #[tokio::test]
    async fn ordinary_subjectless_dcql_still_requires_explicitly_requested_subject() {
        let mut fixture = Fixture::new();
        let claim = &mut fixture.policy.credential_requirements[0].requested_claims[0];
        claim.claim_name = "sub".into();
        claim.constraints[0].claim_name = "sub".into();
        fixture
            .request
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .query_document["credentials"][0]["claims"] = json!([{"id":"subject", "path":["sub"]}]);
        refresh_query_digest(&mut fixture.request);
        assert_subjectless_rejected(
            &fixture,
            "requested subject is absent",
            presentation(
                &subjectless_claims(&fixture),
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn ordinary_subjectless_dcql_rechecks_validity_after_awaited_work() {
        for (advance, expected) in [
            (
                1_000,
                "PRESENTATION_POLICY.SD_JWT_EXPIRED_DURING_EVALUATION",
            ),
            (
                301,
                "PRESENTATION_POLICY.SD_JWT_HOLDER_PROOF_EXPIRED_DURING_EVALUATION",
            ),
        ] {
            let fixture =
                Fixture::with_kernel_and_clock_advance(Arc::new(RustCredentialKernel), advance);
            let claims = subjectless_claims(&fixture);
            let request = fixture.request_for_token(presentation(
                &claims,
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            ));
            assert!(
                matches!(fixture.orchestrator.verify_material(&fixture.policy, &request).await,
                Err(PresentationVerificationError::Failed(reason)) if reason == expected)
            );
        }
    }

    #[tokio::test]
    async fn ordinary_subjectless_dcql_evidence_cannot_be_rebound_or_replace_claims() {
        let fixture = Fixture::with_kernel(Arc::new(CachedNativeKernel::default()));
        let mut claims = subjectless_claims(&fixture);
        let request =
            fixture.request_for_token(presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now));
        let original = fixture.verify(&request).await;
        assert!(original.authenticated_sd_jwt_presentation.is_some());
        claims["email"] = json!("different-authenticated@example.test");
        let different =
            fixture.request_for_token(presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now));
        assert!(
            matches!(fixture.orchestrator.verify_material(&fixture.policy, &different).await,
            Err(PresentationVerificationError::Failed(reason)) if reason == "PRESENTATION_POLICY.AUTHENTICATED_QUERY_EVIDENCE_MISMATCH")
        );
        assert!(
            evaluate_verified_material_for_policy(original, &fixture.policy, &different).is_err()
        );

        let mut altered = fixture.verify(&request).await;
        altered.policy_facts["credentials"][0]["claims"]["email"] =
            json!("substituted@example.test");
        assert!(evaluate_verified_material_for_policy(altered, &fixture.policy, &request).is_err());
        let mut other_policy = fixture.policy.clone();
        other_policy.version += 1;
        assert!(evaluate_verified_material_for_policy(
            fixture.verify(&request).await,
            &other_policy,
            &request
        )
        .is_err());

        let replacing = Fixture::with_kernel(Arc::new(ClaimsReplacingNativeKernel));
        let request = replacing.request_for_token(presentation(
            &subjectless_claims(&replacing),
            &replacing.nonce,
            AUDIENCE,
            replacing.now,
        ));
        assert!(
            matches!(replacing.orchestrator.verify_material(&replacing.policy, &request).await,
            Err(PresentationVerificationError::Failed(reason)) if reason == "PRESENTATION_POLICY.AUTHENTICATED_QUERY_EVIDENCE_MISMATCH")
        );
    }

    struct SubjectlessProofMutatingKernel {
        strip_presentation: bool,
        extra_subject_proof: Option<crate::AuthenticatedSdJwtQueryEvidence>,
    }

    #[async_trait]
    impl CredentialVerificationKernel for SubjectlessProofMutatingKernel {
        async fn verify(
            &self,
            context: &CredentialVerificationContext,
        ) -> Result<CredentialVerificationEvidence, PresentationVerificationError> {
            let mut verified = RustCredentialKernel.verify(context).await?;
            assert!(verified.verified && verified.authenticated_sd_jwt_presentation.is_some());
            let serialized = serde_json::to_value(&verified).unwrap();
            assert!(serialized
                .get("authenticated_sd_jwt_presentation")
                .is_none());
            if self.strip_presentation {
                verified = serde_json::from_value(serialized).unwrap();
                assert!(verified.authenticated_sd_jwt_presentation.is_none());
            }
            verified.authenticated_sd_jwt_query = self.extra_subject_proof.clone();
            Ok(verified)
        }
    }

    #[tokio::test]
    async fn ordinary_subjectless_dcql_rejects_stripped_or_ambiguous_native_proofs() {
        let strict = Fixture::new();
        let strict_material = strict.verify(&strict.request).await;
        let subject_proof = strict_material
            .authenticated_sd_jwt_query()
            .unwrap()
            .clone();
        for mutation in [
            SubjectlessProofMutatingKernel {
                strip_presentation: true,
                extra_subject_proof: None,
            },
            SubjectlessProofMutatingKernel {
                strip_presentation: false,
                extra_subject_proof: Some(subject_proof),
            },
        ] {
            let fixture = Fixture::with_kernel(Arc::new(mutation));
            let request = fixture.request_for_token(presentation(
                &subjectless_claims(&fixture),
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            ));
            assert!(matches!(
                fixture.orchestrator.verify_material(&fixture.policy, &request).await,
                Err(PresentationVerificationError::Failed(reason))
                    if reason == "PRESENTATION_POLICY.AUTHENTICATED_QUERY_EVIDENCE_MISMATCH"
            ));
        }
    }

    #[tokio::test]
    async fn invalid_signed_identity_or_holder_proof_cannot_produce_query_evidence() {
        let fixture = Fixture::new();
        let mut variants = vec![
            (
                "wrong holder nonce",
                presentation(
                    &fixture.claims,
                    &fixture.different_nonce(),
                    AUDIENCE,
                    fixture.now,
                ),
            ),
            (
                "wrong holder audience",
                presentation(
                    &fixture.claims,
                    &fixture.nonce,
                    "did:web:other-verifier.example",
                    fixture.now,
                ),
            ),
            (
                "tampered issuer signature with a valid holder hash",
                bind_issuer_jwt(
                    &tamper_signature(&issuer_jwt(&fixture.claims)),
                    &fixture.nonce,
                    AUDIENCE,
                    fixture.now,
                ),
            ),
            (
                "tampered holder signature",
                tamper_signature(fixture.request.vp_token.as_str().unwrap()),
            ),
        ];
        for (label, protected_type) in [
            ("missing issuer protected type", None),
            ("generic JWT protected type", Some("JWT")),
            ("legacy SD-JWT protected type", Some("vc+sd-jwt")),
        ] {
            let mut header = json!({"alg": "EdDSA", "kid": ISSUER_KEY_ID});
            if let Some(protected_type) = protected_type {
                header["typ"] = json!(protected_type);
            }
            let issuer = sign_jwt(&issuer_key(), header, &fixture.claims);
            let token = bind_issuer_jwt(&issuer, &fixture.nonce, AUDIENCE, fixture.now);
            // These fixtures have genuine issuer and holder signatures.
            // The selected DCQL VC profile must reject their protected type.
            variants.push((label, token));
        }
        for (label, field) in [
            ("selectively disclosed VCT", "vct"),
            ("selectively disclosed expiry", "exp"),
            ("selectively disclosed not-before time", "nbf"),
        ] {
            let mut claims = fixture.claims.clone();
            if field == "nbf" {
                claims[field] = json!(fixture.now - 30);
            }
            let token = bind_disclosed_sd_jwt(
                &disclosed_sd_jwt(&claims, &["email", field]),
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            );
            // The signed disclosure is deliberately invalid for this profile.
            variants.push((label, token));
        }
        for (label, field, replacement) in [
            (
                "wrong signed issuer",
                "iss",
                Some(json!("did:web:foreign-issuer.example")),
            ),
            ("missing subject", "sub", None),
            ("empty subject", "sub", Some(json!(""))),
            (
                "expired issuer credential",
                "exp",
                Some(json!(fixture.now - 1)),
            ),
            ("missing issuer expiry", "exp", None),
            (
                "future issuer issuance",
                "iat",
                Some(json!(fixture.now + 1)),
            ),
            ("missing issuer issuance time", "iat", None),
            (
                "future issuer not-before time",
                "nbf",
                Some(json!(fixture.now + 1)),
            ),
            ("missing holder confirmation", "cnf", None),
            (
                "different confirmed holder key",
                "cnf",
                Some(json!({"jwk": public_key(&SigningKey::from_bytes(&[80; 32]))})),
            ),
            (
                "wrong signed VCT",
                "vct",
                Some(json!("urn:example:other-type")),
            ),
            ("missing requested claim", "email", None),
            (
                "nonscalar requested claim",
                "email",
                Some(json!({"address": EMAIL})),
            ),
        ] {
            let mut claims = fixture.claims.clone();
            if let Some(value) = replacement {
                claims[field] = value;
            } else {
                claims.as_object_mut().unwrap().remove(field);
            }
            variants.push((
                label,
                presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now),
            ));
        }
        for (label, token) in variants {
            fixture
                .assert_no_evidence(label, &fixture.request_for_token(token))
                .await;
        }
    }

    #[tokio::test]
    async fn production_projection_retains_partial_evidence_only_from_native_material() {
        let fixture = Fixture::new();
        let material = fixture.verify(&fixture.request).await;
        let expected =
            serde_json::to_value(material.authenticated_sd_jwt_query().unwrap()).unwrap();
        let facts = material.policy_facts().clone();
        let projected =
            evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                .unwrap();
        let credentials = projected["credential_results"].as_array().unwrap();
        assert_eq!(credentials.len(), 1, "{projected}");
        assert_eq!(credentials[0]["signature_valid"], true, "{projected}");
        assert_eq!(credentials[0]["credential_template_id"], "template-email");
        assert_eq!(credentials[0]["issuer_did"], ISSUER);
        assert_eq!(credentials[0]["authenticated_sd_jwt_query"], expected);
        assert!(projected.get("authenticated_sd_jwt_query").is_none());
        assert_eq!(
            projected["decision"], "deny",
            "partial query authentication must not satisfy required replay consumption",
        );

        let mut caller = fixture.request.clone();
        caller
            .context
            .insert("authenticated_sd_jwt_query".into(), expected.clone());
        let facts_only =
            evaluate_verified_facts_for_policy(facts.clone(), &fixture.policy, &caller).unwrap();
        assert_eq!(facts_only["credential_results"][0]["signature_valid"], true);
        assert!(facts_only["credential_results"][0]
            .get("authenticated_sd_jwt_query")
            .is_none());
        assert!(facts_only.get("authenticated_sd_jwt_query").is_none());

        for inject_on_credential in [false, true] {
            let mut forged_facts = facts.clone();
            if inject_on_credential {
                forged_facts["credentials"][0]["authenticated_sd_jwt_query"] = expected.clone();
            } else {
                forged_facts["authenticated_sd_jwt_query"] = expected.clone();
            }
            assert!(
                evaluate_verified_facts_for_policy(forged_facts, &fixture.policy, &caller).is_err(),
                "generic facts cannot manufacture native query evidence",
            );
        }
    }

    #[tokio::test]
    async fn public_sd_jwt_format_aliases_preserve_native_query_authentication() {
        for alias in [
            "SD_JWT_VC",
            "w3c_vcdm_v2_sd_jwt",
            "ietf_sd_jwt",
            "dc+sd-jwt",
            "vc+sd-jwt",
            "spruce-vc+sd-jwt",
            "sd_jwt",
            "sd_jwt_vc",
        ] {
            let mut fixture = Fixture::new();
            fixture.policy.credential_requirements[0].credential_payload_format = alias.into();
            let material = fixture
                .orchestrator
                .verify_material(&fixture.policy, &fixture.request)
                .await
                .unwrap_or_else(|error| panic!("public format alias {alias} refused: {error}"));
            assert!(material.authenticated_sd_jwt_query().is_some(), "{alias}");
            let projected =
                evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                    .unwrap();
            let credentials = projected["credential_results"].as_array().unwrap();
            assert_eq!(credentials.len(), 1, "{alias}");
            assert_eq!(credentials[0]["signature_valid"], true, "{alias}");
            assert_eq!(credentials[0]["issuer_did"], ISSUER, "{alias}");
            assert!(
                credentials[0].get("authenticated_sd_jwt_query").is_some(),
                "{alias}"
            );
        }
    }

    #[tokio::test]
    async fn different_credential_formats_cannot_enter_the_sd_jwt_query_profile() {
        for format in ["MDOC", "VC_JWT", "ldp_vc", "not-a-format", ""] {
            let mut fixture = Fixture::new();
            fixture.policy.credential_requirements[0].credential_payload_format = format.into();
            assert!(
                fixture
                    .orchestrator
                    .verify_material(&fixture.policy, &fixture.request)
                    .await
                    .is_err(),
                "{format} must not authenticate the SD-JWT/DCQL profile",
            );
        }
    }

    #[tokio::test]
    async fn production_projection_rejects_material_from_another_policy_or_request() {
        let fixture = Fixture::new();
        let mut foreign_policy = fixture.policy.clone();
        foreign_policy.id = Uuid::from_u128(90);
        let mut foreign_organization = fixture.policy.clone();
        foreign_organization.organization_id = Uuid::from_u128(91);
        let mut newer_revision = fixture.policy.clone();
        newer_revision.version += 1;
        let mut duplicate_requirement = fixture.policy.clone();
        let mut extra_requirement = duplicate_requirement.credential_requirements[0].clone();
        extra_requirement.id = Uuid::from_u128(92);
        duplicate_requirement
            .credential_requirements
            .push(extra_requirement);

        for (label, policy) in [
            (
                "another policy with the same template and issuer",
                foreign_policy,
            ),
            ("another organization", foreign_organization),
            ("a newer saved policy revision", newer_revision),
            (
                "multiple results for the same template",
                duplicate_requirement,
            ),
        ] {
            let material = fixture.verify(&fixture.request).await;
            assert!(
                evaluate_verified_material_for_policy(material, &policy, &fixture.request).is_err(),
                "authentic query evidence cannot be projected under {label}",
            );
        }

        let mut other_claims = fixture.claims.clone();
        other_claims["sub"] = json!("another-authenticated-subject");
        let another_token = fixture.request_for_token(presentation(
            &other_claims,
            &fixture.nonce,
            AUDIENCE,
            fixture.now,
        ));
        let mut another_nonce = fixture.request.clone();
        let changed_nonce = fixture.different_nonce();
        another_nonce.nonce = Some(changed_nonce.clone());
        another_nonce
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .request_nonce = changed_nonce;
        let mut another_audience = fixture.request.clone();
        let changed_audience = "did:web:another-verifier.example";
        another_audience.audience = Some(changed_audience.into());
        another_audience
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .verifier_client_id = changed_audience.into();
        let mut another_query = fixture.request.clone();
        another_query
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .query_document["credentials"][0]["claims"][0]["id"] = json!("new-email-alias");
        refresh_query_digest(&mut another_query);
        let mut another_trust_profile = fixture.request.clone();
        another_trust_profile.trust_profile_id = Some(REQUEST_PROFILE_ID.to_string());
        for (label, request) in [
            ("another selected token", another_token),
            ("another request nonce", another_nonce),
            ("another verifier audience", another_audience),
            ("another frozen query document", another_query),
            ("another selected Trust Profile", another_trust_profile),
        ] {
            let material = fixture.verify(&fixture.request).await;
            assert!(
                evaluate_verified_material_for_policy(material, &fixture.policy, &request).is_err(),
                "authentic query evidence cannot be projected with {label}",
            );
        }
    }

    #[derive(Default)]
    struct CachedNativeKernel {
        first_result: Mutex<Option<CredentialVerificationEvidence>>,
    }

    #[async_trait]
    impl CredentialVerificationKernel for CachedNativeKernel {
        async fn verify(
            &self,
            context: &CredentialVerificationContext,
        ) -> Result<CredentialVerificationEvidence, PresentationVerificationError> {
            let cached = self.first_result.lock().unwrap().clone();
            if let Some(cached) = cached {
                return Ok(cached);
            }
            let verified = RustCredentialKernel.verify(context).await?;
            *self.first_result.lock().unwrap() = Some(verified.clone());
            Ok(verified)
        }
    }

    #[tokio::test]
    async fn cached_native_evidence_cannot_authenticate_a_different_response() {
        let fixture = Fixture::with_kernel(Arc::new(CachedNativeKernel::default()));
        let original = fixture.verify(&fixture.request).await;
        assert!(original.authenticated_sd_jwt_query().is_some());
        evaluate_verified_material_for_policy(original, &fixture.policy, &fixture.request).unwrap();
        let mut explicit_original_profile = fixture.request.clone();
        explicit_original_profile.trust_profile_id = Some(POLICY_PROFILE_ID.to_string());
        let original_again = fixture.verify(&explicit_original_profile).await;
        evaluate_verified_material_for_policy(
            original_again,
            &fixture.policy,
            &explicit_original_profile,
        )
        .expect("the same selected Trust Profile must retain genuine native evidence");
        let mut other_claims = fixture.claims.clone();
        other_claims["sub"] = json!("different-authenticated-subject");
        let other_request = fixture.request_for_token(presentation(
            &other_claims,
            &fixture.nonce,
            AUDIENCE,
            fixture.now,
        ));
        let result = fixture
            .orchestrator
            .verify_material(&fixture.policy, &other_request)
            .await;
        assert!(matches!(
            result,
            Err(PresentationVerificationError::Failed(ref reason))
                if reason == "PRESENTATION_POLICY.AUTHENTICATED_QUERY_EVIDENCE_MISMATCH"
        ));

        let mut other_profile = fixture.request.clone();
        other_profile.trust_profile_id = Some(REQUEST_PROFILE_ID.to_string());
        let result = fixture
            .orchestrator
            .verify_material(&fixture.policy, &other_profile)
            .await;
        assert!(matches!(
            result,
            Err(PresentationVerificationError::Failed(ref reason))
                if reason.contains("cannot replace")
        ));
    }

    struct ClaimsReplacingNativeKernel;

    #[async_trait]
    impl CredentialVerificationKernel for ClaimsReplacingNativeKernel {
        async fn verify(
            &self,
            context: &CredentialVerificationContext,
        ) -> Result<CredentialVerificationEvidence, PresentationVerificationError> {
            let mut verified = RustCredentialKernel.verify(context).await?;
            verified.claims.insert(
                "email".into(),
                json!("substituted-policy-claim@example.test"),
            );
            Ok(verified)
        }
    }

    #[tokio::test]
    async fn authentic_query_evidence_cannot_be_combined_with_substituted_policy_claims() {
        let fixture = Fixture::with_kernel(Arc::new(ClaimsReplacingNativeKernel));
        let result = fixture
            .orchestrator
            .verify_material(&fixture.policy, &fixture.request)
            .await;
        assert!(matches!(
            result,
            Err(PresentationVerificationError::Failed(ref reason))
                if reason == "PRESENTATION_POLICY.AUTHENTICATED_QUERY_EVIDENCE_MISMATCH"
        ));
    }

    #[tokio::test]
    async fn final_observation_rechecks_credential_lifetime_after_awaited_work() {
        let expired = Fixture::with_kernel_and_clock_advance(Arc::new(RustCredentialKernel), 1_000);
        let result = expired
            .orchestrator
            .verify_material(&expired.policy, &expired.request)
            .await;
        assert!(matches!(
            result,
            Err(PresentationVerificationError::Failed(ref reason))
                if reason == "PRESENTATION_POLICY.SD_JWT_EXPIRED_DURING_EVALUATION"
        ));

        let stale_holder =
            Fixture::with_kernel_and_clock_advance(Arc::new(RustCredentialKernel), 301);
        let mut long_lived_claims = stale_holder.claims.clone();
        long_lived_claims["exp"] = json!(stale_holder.now + 3_600);
        let request = stale_holder.request_for_token(presentation(
            &long_lived_claims,
            &stale_holder.nonce,
            AUDIENCE,
            stale_holder.now,
        ));
        // The issuer credential remains live. Only the authenticated KB-JWT's
        // 300-second freshness window expires while the awaited work runs.
        let result = stale_holder
            .orchestrator
            .verify_material(&stale_holder.policy, &request)
            .await;
        assert!(matches!(
            result,
            Err(PresentationVerificationError::Failed(ref reason))
                if reason == "PRESENTATION_POLICY.SD_JWT_HOLDER_PROOF_EXPIRED_DURING_EVALUATION"
        ));

        let expired_holder =
            Fixture::with_kernel_and_clock_advance(Arc::new(RustCredentialKernel), 120);
        let mut long_lived_claims = expired_holder.claims.clone();
        long_lived_claims["exp"] = json!(expired_holder.now + 3_600);
        let request = expired_holder.request_for_token(bind_disclosed_sd_jwt_with_claims(
            &disclosed_sd_jwt(&long_lived_claims, &["email"]),
            json!({
                "aud": AUDIENCE,
                "nonce": &expired_holder.nonce,
                "iat": expired_holder.now,
                // Leave time for the real worker to authenticate the proof
                // before the simulated final observation advances by 120s.
                "exp": expired_holder.now + 30,
                "nbf": expired_holder.now - 1,
            }),
        ));
        // The proof remains within Core's 300-second iat window, but its
        // shorter authenticated exp must still invalidate the final result.
        let result = expired_holder
            .orchestrator
            .verify_material(&expired_holder.policy, &request)
            .await;
        assert!(matches!(
            result,
            Err(PresentationVerificationError::Failed(ref reason))
                if reason == "PRESENTATION_POLICY.SD_JWT_HOLDER_PROOF_EXPIRED_DURING_EVALUATION"
        ));

        let fresh = Fixture::with_kernel_and_clock_advance(Arc::new(RustCredentialKernel), 5);
        let request = fresh.request_for_token(bind_disclosed_sd_jwt_with_claims(
            &disclosed_sd_jwt(&fresh.claims, &["email"]),
            json!({
                "aud": AUDIENCE,
                "nonce": &fresh.nonce,
                "iat": fresh.now,
                "exp": fresh.now + 60,
                "nbf": fresh.now - 1,
            }),
        ));
        let material = fresh.verify(&request).await;
        let evidence =
            serde_json::to_value(material.authenticated_sd_jwt_query().unwrap()).unwrap();
        assert_eq!(evidence["checked_at_epoch_seconds"], fresh.now + 5);
        assert_eq!(
            material.policy_facts()["evaluation_time_epoch_seconds"],
            fresh.now + 5,
        );
        let projected =
            evaluate_verified_material_for_policy(material, &fresh.policy, &request).unwrap();
        assert_eq!(
            projected["credential_results"][0]["authenticated_sd_jwt_query"]
                ["checked_at_epoch_seconds"],
            fresh.now + 5,
            "projection must preserve the final live observation",
        );
    }

    #[tokio::test]
    async fn exact_query_and_selected_response_are_required_for_authenticated_evidence() {
        let fixture = Fixture::new();
        let mut scalar_response = fixture.request.clone();
        let scalar_token = scalar_response.vp_token.as_str().unwrap().to_owned();
        scalar_response
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .vp_token_raw = scalar_token;
        let scalar_material = fixture.verify(&scalar_response).await;
        assert!(
            scalar_material.authenticated_sd_jwt_query().is_some(),
            "one-query scalar direct_post must retain authenticated evidence",
        );

        let mut changed_vct = fixture.request.clone();
        changed_vct
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .query_document["credentials"][0]["meta"]["vct_values"] =
            json!(["urn:example:changed-query-type"]);
        refresh_query_digest(&mut changed_vct);

        let mut changed_token = fixture.request.clone();
        let mut other_claims = fixture.claims.clone();
        other_claims["sub"] = json!("another-authenticated-subject");
        let other_token = presentation(&other_claims, &fixture.nonce, AUDIENCE, fixture.now);
        changed_token
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .vp_token_raw = json!({(fixture.query_id.clone()): [other_token]}).to_string();

        let mut wrong_response_id = fixture.request.clone();
        wrong_response_id
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .vp_token_raw =
            json!({"different-query": [fixture.request.vp_token.clone()]}).to_string();

        let mut extra_response_id = fixture.request.clone();
        extra_response_id
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .vp_token_raw = json!({
            (fixture.query_id.clone()): [fixture.request.vp_token.clone()],
            "additional-query": [fixture.request.vp_token.clone()],
        })
        .to_string();

        let mut multiple_tokens = fixture.request.clone();
        multiple_tokens
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .vp_token_raw = json!({
            (fixture.query_id.clone()): [fixture.request.vp_token.clone(), other_token],
        })
        .to_string();

        let mut wrong_query_id = fixture.request.clone();
        wrong_query_id
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .query_document["credentials"][0]["id"] = json!(Uuid::from_u128(90).to_string());
        wrong_query_id
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .vp_token_raw =
            json!({(Uuid::from_u128(90).to_string()): [fixture.request.vp_token.clone()]})
                .to_string();
        refresh_query_digest(&mut wrong_query_id);

        let mut extra_query_id = fixture.request.clone();
        let transport = extra_query_id.oid4vp_transport.as_mut().unwrap();
        let mut extra_requirement = transport.query_document["credentials"][0].clone();
        extra_requirement["id"] = json!(Uuid::from_u128(91).to_string());
        transport.query_document["credentials"]
            .as_array_mut()
            .unwrap()
            .push(extra_requirement);
        refresh_query_digest(&mut extra_query_id);

        let mut wrong_digest = fixture.request.clone();
        wrong_digest.oid4vp_transport.as_mut().unwrap().query_digest = "0".repeat(64);

        for (label, request) in [
            ("changed query VCT with a recomputed digest", changed_vct),
            ("different selected response token", changed_token),
            ("wrong response query ID", wrong_response_id),
            ("extra response query ID", extra_response_id),
            ("multiple tokens for one query", multiple_tokens),
            (
                "query ID differs from the saved policy requirement",
                wrong_query_id,
            ),
            ("additional query requirement", extra_query_id),
            ("query document digest mismatch", wrong_digest),
        ] {
            fixture.assert_no_evidence(label, &request).await;
        }

        // Association validates exact response coverage, not the bounded
        // query profile's field types. Reject malformed or unsupported query
        // members even if the caller recomputes the digest.
        for (object_path, field, wrong_value) in [
            ("", "credential_sets", json!([])),
            ("/credentials/0", "multiple", json!(false)),
            ("/credentials/0/meta", "extra", json!(true)),
            ("/credentials/0/meta", "vct_values", json!([42])),
            ("/credentials/0", "claims", Value::Null),
            ("/credentials/0", "claims", json!([])),
            ("/credentials/0/claims/0", "values", json!(["other"])),
            ("/credentials/0/claims/0", "id", json!(42)),
            ("/credentials/0/claims/0", "path", json!([42])),
            (
                "/credentials/0/claims/0",
                "path",
                json!(["email", "nested"]),
            ),
        ] {
            let mut changed = fixture.request.clone();
            let query = &mut changed.oid4vp_transport.as_mut().unwrap().query_document;
            query.pointer_mut(object_path).unwrap()[field] = wrong_value;
            refresh_query_digest(&mut changed);
            fixture.assert_no_evidence(field, &changed).await;
        }
    }

    #[tokio::test]
    async fn workload_transport_and_both_standard_verifier_bindings_are_required() {
        let fixture = Fixture::new();
        let mut untrusted = fixture.request.clone();
        untrusted.trusted_internal_context = false;
        let mut missing_transport = fixture.request.clone();
        missing_transport.oid4vp_transport = None;
        let mut no_audience = fixture.request.clone();
        no_audience.audience = None;
        let mut no_nonce = fixture.request.clone();
        no_nonce.nonce = None;
        let mut changed_audience = fixture.request.clone();
        changed_audience
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .verifier_client_id = "did:web:substituted-verifier.example".into();
        let mut changed_nonce = fixture.request.clone();
        changed_nonce
            .oid4vp_transport
            .as_mut()
            .unwrap()
            .request_nonce = fixture.different_nonce();
        for (label, request) in [
            ("untrusted transport context", untrusted),
            ("missing query transport", missing_transport),
            ("absent standard audience, including DC API", no_audience),
            ("missing nonce", no_nonce),
            ("transport client ID mismatch", changed_audience),
            ("transport nonce mismatch", changed_nonce),
        ] {
            fixture.assert_no_evidence(label, &request).await;
        }
    }

    #[tokio::test]
    async fn caller_json_cannot_create_or_replace_authenticated_query_identity() {
        let fixture = Fixture::new();
        let mut forged = fixture.request.clone();
        let false_identity = json!({
            "issuer_id": "did:web:caller-selected.example",
            "issuer_scoped_subject_digest": "f".repeat(64),
            "holder_key_thumbprint": "caller-selected-holder",
            "matched_claims": ["administrator"],
            "verified": true,
        });
        forged
            .context
            .insert("authenticated_sd_jwt_query".into(), false_identity);
        forged.context.insert(
            "verified_claims".into(),
            json!({
                "iss": "did:web:caller-selected.example",
                "sub": "caller-selected-subject",
                "cnf": {"jwk": public_key(&SigningKey::from_bytes(&[81; 32]))},
            }),
        );
        let authentic = fixture.verify(&fixture.request).await;
        let material = fixture.verify(&forged).await;
        assert!(material.authenticated_sd_jwt_query().is_some());
        assert_eq!(
            serde_json::to_value(material.authenticated_sd_jwt_query().unwrap()).unwrap(),
            serde_json::to_value(authentic.authenticated_sd_jwt_query().unwrap()).unwrap(),
            "caller JSON cannot replace native authenticated identity",
        );
        let mut unproved = fixture.request_for_token("unverified-presentation".into());
        unproved.context = forged.context;
        fixture
            .assert_no_evidence("forged identity without a valid presentation", &unproved)
            .await;
    }

    mod managed_authority {
        use super::*;
        use crate::owner_channel::{test_owner_response, Owner};
        use crate::{AuthenticatedOwnerResponse, PrerequisiteEvidenceProfile};
        use marty_oid4vp_contract::{
            managed_status::*, trust_authority::*, EvidenceCheckOutcome, EvidenceProfileReference,
        };
        use std::sync::atomic::AtomicU64;

        mod issuance_prerequisite_handoff {
            use super::*;
            include!("verification_issuance_prerequisite_tests.rs");
        }

        mod evaluation_precision {
            use super::*;
            include!("verification_precision_tests.rs");
        }

        #[derive(Clone, Copy)]
        enum Mode {
            Valid,
            WrongTrustScope,
            WrongStatusArtifact,
            WrongTrustRole,
            WrongStatusRole,
            Denied,
            Revoked,
            Changed,
            WrongTemplate,
            StaleAfterTemplate,
            ShortTrustDeadline,
            ShortStatusDeadline,
        }

        struct Owners {
            snapshot: CredentialAuthoritySnapshotV1,
            now: i64,
            mode: Mode,
            clock: Arc<AtomicU64>,
            trust_calls: Mutex<Vec<CredentialTrustEvaluationRequestV1>>,
            status_calls: Mutex<Vec<ManagedCredentialStatusRequestV1>>,
            external_status_token: Mutex<Option<String>>,
        }

        #[async_trait]
        impl PresentationTrustResolver for Owners {
            async fn load_credential_template(
                &self,
                template_id: &str,
                organization_id: Uuid,
            ) -> Result<ResolvedCredentialTemplate, PresentationVerificationError> {
                assert_eq!(template_id, "template-email");
                assert_eq!(organization_id, ORGANIZATION_ID);
                if matches!(self.mode, Mode::StaleAfterTemplate) {
                    self.clock.store(self.now as u64 + 60, Ordering::SeqCst);
                }
                Ok(ResolvedCredentialTemplate {
                    id: template_id.into(),
                    organization_id,
                    credential_type: "EmailCredential".into(),
                    vct: Some(
                        if matches!(self.mode, Mode::WrongTemplate) {
                            "urn:example:another-email-template"
                        } else {
                            VCT
                        }
                        .into(),
                    ),
                    doctype: None,
                    status: "ACTIVE".into(),
                })
            }

            async fn freeze_credential_authority(
                &self,
                organization_id: Uuid,
                profile_id: Uuid,
            ) -> Result<
                AuthenticatedOwnerResponse<CredentialAuthoritySnapshotV1>,
                PresentationVerificationError,
            > {
                assert_eq!(organization_id.to_string(), self.snapshot.organization_id);
                assert_eq!(profile_id.to_string(), self.snapshot.profile.id);
                Ok(test_owner_response(
                    Owner::TrustProfile,
                    self.snapshot.clone(),
                ))
            }

            async fn evaluate_credential_authority(
                &self,
                request: &CredentialTrustEvaluationRequestV1,
            ) -> Result<
                AuthenticatedOwnerResponse<CredentialTrustEvaluationResponseV1>,
                PresentationVerificationError,
            > {
                self.trust_calls.lock().unwrap().push(request.clone());
                assert_eq!(request.expected_profile, self.snapshot.profile);
                assert_eq!(request.issuer_id, ISSUER);
                assert_eq!(request.vct, VCT);
                assert_eq!(request.format, "SD_JWT_VC");
                assert_eq!(request.issuer_algorithm, "EdDSA");
                assert_eq!(
                    request.issuer_key_thumbprint,
                    issuer_public_key_thumbprint(&public_key(&issuer_key())).unwrap()
                );
                if matches!(self.mode, Mode::Changed) {
                    return Err(PresentationVerificationError::CredentialAuthorityChanged);
                }
                let denied = matches!(self.mode, Mode::Denied);
                let mut response = CredentialTrustEvaluationResponseV1 {
                    contract: CREDENTIAL_TRUST_EVALUATION_CONTRACT.into(),
                    organization_id: request.organization_id.clone(),
                    profile: request.expected_profile.clone(),
                    issuer_id: request.issuer_id.clone(),
                    format: request.format.clone(),
                    vct: request.vct.clone(),
                    issuer_algorithm: request.issuer_algorithm.clone(),
                    issuer_key_thumbprint: request.issuer_key_thumbprint.clone(),
                    request_binding_digest: request.request_binding_digest.clone(),
                    outcome: if denied {
                        EvidenceCheckOutcome::Failed
                    } else {
                        EvidenceCheckOutcome::Passed
                    },
                    reason_code: if denied {
                        "TRUST_PROFILE.CREDENTIAL_NOT_AUTHORIZED"
                    } else {
                        "TRUST_PROFILE.CREDENTIAL_AUTHORIZED"
                    }
                    .into(),
                    trust_level: (!denied).then_some(90),
                    compliance_statuses: if denied {
                        vec![]
                    } else {
                        vec!["COMPLIANT".into()]
                    },
                    accreditations: vec![],
                    checked_at_epoch_seconds: self.now,
                    valid_until_epoch_seconds: self.now
                        + match self.mode {
                            Mode::ShortTrustDeadline => 5,
                            _ => 60,
                        },
                    evidence_digest: String::new(),
                };
                if matches!(self.mode, Mode::WrongTrustScope) {
                    response.request_binding_digest = format!("sha256:{}", "b".repeat(64));
                }
                response.evidence_digest = credential_trust_evaluation_digest(&response).unwrap();
                Ok(test_owner_response(
                    if matches!(self.mode, Mode::WrongTrustRole) {
                        Owner::Issuance
                    } else {
                        Owner::TrustProfile
                    },
                    response,
                ))
            }

            async fn load_profile(
                &self,
                _: Uuid,
                _: Uuid,
            ) -> Result<ResolvedTrustProfile, PresentationVerificationError> {
                panic!("managed prerequisite keys must come from the frozen owner basis")
            }

            async fn evaluate_issuer(
                &self,
                _: &ResolvedTrustProfile,
                _: &str,
                _: DetectedCredentialFormat,
            ) -> Result<IssuerTrustEvidence, PresentationVerificationError> {
                panic!("generic issuer acceptance cannot replace exact VCT authorization")
            }
        }

        #[async_trait]
        impl CredentialStatusResolver for Owners {
            async fn observe_managed_status(
                &self,
                request: &ManagedCredentialStatusRequestV1,
            ) -> Result<
                AuthenticatedOwnerResponse<ManagedCredentialStatusObservationV1>,
                PresentationVerificationError,
            > {
                self.status_calls.lock().unwrap().push(request.clone());
                let mut response = ManagedCredentialStatusObservationV1 {
                    contract: MANAGED_STATUS_CONTRACT.into(),
                    authority: MANAGED_STATUS_AUTHORITY.into(),
                    request: request.clone(),
                    state: if matches!(self.mode, Mode::Revoked) {
                        ManagedCredentialStatusState::Revoked
                    } else {
                        ManagedCredentialStatusState::Active
                    },
                    status_updated_at_epoch_seconds: self.now - 1,
                    checked_at_epoch_seconds: self.now,
                    valid_until_epoch_seconds: self.now
                        + if matches!(self.mode, Mode::ShortStatusDeadline) {
                            6
                        } else {
                            60
                        },
                    credential_expires_at_epoch_seconds: self.now + 600,
                    evidence_digest: String::new(),
                };
                if matches!(self.mode, Mode::WrongStatusArtifact) {
                    response.request.issuer_jwt_digest = format!("sha256:{}", "c".repeat(64));
                }
                response.evidence_digest = digest_managed_status_observation(&response).unwrap();
                Ok(test_owner_response(
                    if matches!(self.mode, Mode::WrongStatusRole) {
                        Owner::TrustProfile
                    } else {
                        Owner::Issuance
                    },
                    response,
                ))
            }

            async fn resolve(
                &self,
                _: Uuid,
                _: &str,
                _: &[String],
            ) -> Result<CredentialStatusEvidence, PresentationVerificationError> {
                panic!("mutable public status IDs cannot replace exact native artifact binding")
            }
        }

        fn fixture(mode: Mode, advance: u64) -> (Fixture, Arc<Owners>) {
            let mut fixture = Fixture::new();
            fixture.policy.prerequisite_evidence_profile =
                Some(PrerequisiteEvidenceProfile::ManagedSdJwtDcqlV1);
            fixture.policy.freshness = Some(FreshnessPolicy {
                max_age_seconds: None,
                require_not_revoked: true,
                revocation_grace_seconds: None,
            });
            fixture.policy.validate().unwrap();
            fixture.claims["nbf"] = json!(fixture.now - 60);
            fixture.request = fixture.request_for_token(presentation(
                &fixture.claims,
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            ));
            let timestamp = marty_service_contracts::utc_timestamp::format_with_offset(
                marty_service_contracts::utc_timestamp::from_unix_parts(
                    fixture.now as i64 - 3600,
                    0,
                )
                .unwrap(),
            );
            let mut key = public_key(&issuer_key());
            key["kid"] = json!(ISSUER_KEY_ID);
            key["use"] = json!("sig");
            let basis: CredentialAuthorityBasisV1 = serde_json::from_value(json!({
                "id": POLICY_PROFILE_ID, "organization_id": ORGANIZATION_ID,
                "status": "active", "compliance_status": "COMPLIANT",
                "trust_purposes": ["CREDENTIAL_ISSUER"], "supported_formats": ["SD_JWT_VC"],
                "allowed_algorithms": ["EdDSA"], "allowed_issuers": null, "denied_issuers": [],
                "policy_controls": {
                    "validation_rules": {"min_key_size_rsa":2048,"min_key_size_ec":256,"require_key_usage":true,"max_chain_depth":5,"allow_self_signed":false},
                    "time_policy": {"max_clock_skew_seconds":0,"credential_freshness_hours":null,"require_not_before":true,"require_expiration":true},
                    "revocation_policy": {"check_mode":"HARD_FAIL","check_ocsp":false,"check_crl":false,"check_status_list":false,"offline_grace_period_hours":0,"cache_duration_hours":0},
                    "trusted_assertion_formats":null,"unsupported_configuration_fields":[],
                    "unsupported_configuration_digest": format!("sha256:{}", "0".repeat(64)),
                },
                "created_at": timestamp, "updated_at": timestamp,
                "issuer_relationships": [{
                    "relationship_id": Uuid::from_u128(100), "issuer_entity_id": Uuid::from_u128(101),
                    "issuer_id": ISSUER, "issuer_organization_id": ORGANIZATION_ID, "is_system_issuer": false,
                    "relationship_status": "TRUSTED", "trust_level": 90, "compliance_status": "COMPLIANT",
                    "accreditations": [], "valid_from": timestamp, "valid_until": null, "revoked_at": null,
                    "verification_keys": [key], "credential_authorizations": [{"format": "SD_JWT_VC", "vct": VCT}],
                    "issuer_created_at": timestamp, "issuer_updated_at": timestamp,
                    "relationship_created_at": timestamp, "relationship_updated_at": timestamp,
                }],
            })).unwrap();
            let mut snapshot = CredentialAuthoritySnapshotV1 {
                contract: CREDENTIAL_AUTHORITY_SNAPSHOT_CONTRACT.into(),
                organization_id: ORGANIZATION_ID.to_string(),
                profile: EvidenceProfileReference {
                    id: POLICY_PROFILE_ID.to_string(),
                    version: 7,
                    content_digest: credential_authority_basis_digest(&basis).unwrap(),
                },
                basis,
                response_digest: String::new(),
            };
            snapshot.response_digest = credential_authority_snapshot_digest(&snapshot).unwrap();
            snapshot.validate().unwrap();
            fixture
                .request
                .oid4vp_transport
                .as_mut()
                .unwrap()
                .credential_authority = Some(snapshot.clone());
            fixture
                .request
                .context
                .insert("oid4vp_verifier_context".into(), json!(true));
            fixture
                .request
                .context
                .insert("replay_check_verified".into(), json!(true));
            let clock = Arc::new(AtomicU64::new(fixture.now));
            let owners = Arc::new(Owners {
                snapshot,
                now: fixture.now as i64,
                mode,
                clock: clock.clone(),
                trust_calls: Mutex::new(Vec::new()),
                status_calls: Mutex::new(Vec::new()),
                external_status_token: Mutex::new(None),
            });
            let now = fixture.now;
            let first = AtomicBool::new(true);
            fixture.orchestrator = VerifiedFactsOrchestrator::with_clock(
                Arc::new(RustCredentialKernel),
                owners.clone(),
                owners.clone(),
                Arc::new(move || {
                    if first.swap(false, Ordering::SeqCst) {
                        now
                    } else {
                        clock.load(Ordering::SeqCst) + advance
                    }
                }),
            )
            .unwrap();
            (fixture, owners)
        }

        // External observations are injected only at the native-kernel test
        // seam; the signed credential and both owner responses remain real.
        struct ExternalStatusKernel {
            value: Option<bool>,
            expires: bool,
        }

        #[async_trait]
        impl CredentialVerificationKernel for ExternalStatusKernel {
            async fn verify(
                &self,
                context: &CredentialVerificationContext,
            ) -> Result<CredentialVerificationEvidence, PresentationVerificationError> {
                let mut evidence = RustCredentialKernel.verify(context).await?;
                assert!(evidence.verified);
                let now = evidence.issued_at_epoch_seconds.unwrap() + 60;
                let observation = CredentialStatusEvidence {
                    checked_at_epoch_seconds: Some(now),
                    not_revoked: self.value,
                    credential_status: Some("test-external-observation".into()),
                    warnings: Vec::new(),
                };
                evidence.status = observation.clone();
                evidence.native_external_status = Some(observation);
                evidence.external_status_valid_until_epoch_seconds =
                    Some(if self.expires { now } else { now + 300 });
                Ok(evidence)
            }
        }

        #[tokio::test]
        async fn managed_prerequisite_cannot_erase_declared_external_status() {
            for (value, expires) in [(Some(false), false), (None, false), (Some(true), true)] {
                let (mut fixture, owners) = fixture(Mode::Valid, 0);
                let now = fixture.now;
                fixture.orchestrator = VerifiedFactsOrchestrator::with_clock(
                    Arc::new(ExternalStatusKernel { value, expires }),
                    owners.clone(),
                    owners.clone(),
                    Arc::new(move || now),
                )
                .unwrap();
                assert!(
                    matches!(fixture.orchestrator.verify_material(&fixture.policy, &fixture.request).await,
                    Err(PresentationVerificationError::Failed(reason))
                    if reason == "PRESENTATION_POLICY.EXTERNAL_STATUS_NOT_VALID")
                );
                assert_eq!(owners.status_calls.lock().unwrap().len(), 1);
            }
            let (mut fixture, owners) = fixture(Mode::Revoked, 0);
            let now = fixture.now;
            fixture.orchestrator = VerifiedFactsOrchestrator::with_clock(
                Arc::new(ExternalStatusKernel {
                    value: Some(true),
                    expires: false,
                }),
                owners.clone(),
                owners.clone(),
                Arc::new(move || now),
            )
            .unwrap();
            let material = fixture
                .orchestrator
                .verify_material(&fixture.policy, &fixture.request)
                .await
                .unwrap();
            assert_eq!(
                material.policy_facts()["credentials"][0]["not_revoked"],
                false
            );
            assert_eq!(owners.status_calls.lock().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn managed_prerequisites_still_reject_absent_subject_identity() {
            let (fixture, owners) = fixture(Mode::Valid, 0);
            let mut claims = fixture.claims.clone();
            claims.as_object_mut().unwrap().remove("sub");
            let token = presentation(&claims, &fixture.nonce, AUDIENCE, fixture.now);
            let request = fixture.request_for_token(token);
            let material = fixture.verify(&request).await;
            assert_eq!(
                material.policy_facts()["credentials"][0]["signature_verified"],
                false
            );
            assert!(material.authenticated_sd_jwt_query().is_none());
            assert!(material.authenticated_sd_jwt_presentation.is_none());
            assert!(material.managed_credential_authority().is_none());
            assert!(owners.trust_calls.lock().unwrap().is_empty());
            assert!(owners.status_calls.lock().unwrap().is_empty());
            let output =
                evaluate_verified_material_for_policy(material, &fixture.policy, &request).unwrap();
            assert_eq!(output["decision"], "deny");
            assert!(output
                .get(marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2)
                .is_none());
        }

        #[tokio::test]
        async fn native_managed_evaluation_binds_both_owners_and_minimizes_projection() {
            let (fixture, owners) = fixture(Mode::Valid, 0);
            let frozen = fixture
                .orchestrator
                .freeze_credential_authority(&fixture.policy)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frozen, owners.snapshot);
            let material = fixture.verify(&fixture.request).await;
            let authority =
                serde_json::to_value(material.managed_credential_authority().unwrap()).unwrap();
            assert_eq!(authority["contract"], "marty.managed-sd-jwt-authority/v1");
            assert_eq!(
                authority["trust"]["profile"],
                serde_json::to_value(&owners.snapshot.profile).unwrap()
            );
            assert_eq!(authority["status"]["state"], "active");
            assert!(authority["status"].get("request").is_none());
            let serialized = authority.to_string();
            for private in [SUBJECT, EMAIL, "urn:example:prerequisite-credential-001"] {
                assert!(!serialized.contains(private));
            }
            let facts = material.policy_facts().clone();
            assert!(
                evaluate_verified_facts_for_policy(facts, &fixture.policy, &fixture.request)
                    .is_err(),
                "managed profile cannot accept cached or forged verification booleans"
            );
            let output =
                evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                    .unwrap();
            assert_eq!(output["decision"], "allow", "{output}");
            assert_eq!(
                output["credential_results"][0]["managed_sd_jwt_authority"],
                authority
            );
            assert!(output.get("authenticated_oid4vp_evidence").is_none());
            assert!(output.get("issuance_continuation").is_none());
            let validity = marty_oid4vp_contract::PolicyEvaluationValidityV1::from_json(
                &output[marty_oid4vp_contract::POLICY_EVALUATION_VALIDITY].to_string(),
            )
            .unwrap();
            assert_eq!(
                validity.evaluated_at_epoch_micros,
                fixture.now as i64 * 1_000_000
            );
            assert_eq!(
                validity.valid_until_epoch_micros,
                (fixture.now as i64 + 60) * 1_000_000
            );
            let canonical = marty_oid4vp_contract::ManagedPolicyEvidenceProjectionV2::from_json(
                &output[marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2].to_string(),
            )
            .unwrap();
            assert_eq!(canonical.validity, validity);
            assert_eq!(canonical.policy, policy_revision(&fixture.policy).unwrap());
            assert_eq!(canonical.query_id, fixture.query_id);
            assert_eq!(
                canonical.selected_claims,
                std::collections::BTreeMap::from([("email".into(), json!(EMAIL))])
            );
            assert_eq!(canonical.issued_at_epoch_seconds, fixture.now as i64 - 60);
            assert_eq!(canonical.valid_from_epoch_seconds, fixture.now as i64 - 60);
            assert_eq!(canonical.expires_at_epoch_seconds, fixture.now as i64 + 600);
            assert_eq!(
                canonical.issuer_scoped_subject_digest,
                digest_domain_json(
                    "marty.oid4vp/issuer-scoped-subject/v1",
                    &json!({"issuer_id": ISSUER, "subject_id": SUBJECT}),
                )
                .unwrap(),
            );
            assert_eq!(
                canonical.holder_key_thumbprint,
                issuer_public_key_thumbprint(&public_key(&holder_key())).unwrap(),
            );
            assert_eq!(canonical.policy_result["total_requirements"], 2);
            assert_eq!(canonical.policy_result["satisfied_requirements"], 2);
            assert_eq!(canonical.policy_result["required_total"], 2);
            assert_eq!(canonical.policy_result["required_satisfied"], 2);
            assert_eq!(
                canonical.policy_result["credential_results"][0]["requirement_id"],
                fixture.query_id
            );
            assert_eq!(
                canonical.policy_result["credential_results"][0]["credential_id"],
                "urn:example:prerequisite-credential-001"
            );
            let encoded = serde_json::to_string(&canonical).unwrap();
            for private in [
                SUBJECT,
                fixture.request.vp_token.as_str().unwrap(),
                &fixture.nonce,
            ] {
                assert!(
                    !encoded.contains(private),
                    "raw private verification input must not be retained"
                );
            }
            let trust = owners.trust_calls.lock().unwrap();
            let status = owners.status_calls.lock().unwrap();
            assert_eq!(trust.len(), 1);
            assert_eq!(status.len(), 1);
            assert_eq!(
                status[0].credential_id,
                "urn:example:prerequisite-credential-001"
            );
            assert_eq!(status[0].credential_template_id, "template-email");
            assert_eq!(
                status[0].issuer_jwt_digest,
                digest_sd_jwt_issuer_jws(fixture.request.vp_token.as_str().unwrap()).unwrap()
            );
            assert_eq!(
                trust[0].request_binding_digest,
                status[0].request_binding_digest
            );
        }

        #[tokio::test]
        async fn managed_policy_evidence_preserves_native_optional_claim_outcomes_and_counts() {
            let (mut fixture, _) = fixture(Mode::Valid, 0);
            fixture.policy.presentation_proof_required = false;
            let requirement = &mut fixture.policy.credential_requirements[0];
            requirement.requested_claims[0].constraints[0].constraint_type = ConstraintType::Equals;
            requirement.requested_claims[0].constraints[0].value = Some(json!(EMAIL));
            let mut optional = requirement.requested_claims[0].clone();
            optional.id = Uuid::from_u128(401);
            optional.claim_name = "nickname".into();
            optional.required = false;
            optional.constraints.clear();
            requirement.requested_claims.push(optional);
            fixture.policy.validate().unwrap();
            let material = fixture.verify(&fixture.request).await;
            let output =
                evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                    .unwrap();
            assert_eq!(output["decision"], "allow", "{output}");
            let evidence = &output[marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2];
            let native = &evidence["policy_result"];
            assert_eq!(native["total_requirements"], 1);
            assert_eq!(native["satisfied_requirements"], 1);
            assert_eq!(native["required_total"], 1);
            assert_eq!(native["required_satisfied"], 1);
            let claims = native["credential_results"][0]["claim_results"]
                .as_array()
                .unwrap();
            let email = claims
                .iter()
                .find(|claim| claim["claim_name"] == "email")
                .unwrap();
            assert_eq!(email["satisfied"], true);
            assert_eq!(email["presented_value"], EMAIL);
            assert_eq!(email["constraint_results"][0]["constraint_type"], "equals");
            assert_eq!(email["constraint_results"][0]["passed"], true);
            let nickname = claims
                .iter()
                .find(|claim| claim["claim_name"] == "nickname")
                .unwrap();
            assert_eq!(nickname["satisfied"], true);
            assert!(nickname["presented_value"].is_null());
            assert_eq!(evidence["selected_claims"], json!({"email": EMAIL}));

            fixture.policy.credential_requirements[0].requested_claims[0].constraints[0].value =
                Some(json!("different-required-value@example.test"));
            let material = fixture.verify(&fixture.request).await;
            let denied =
                evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                    .unwrap();
            assert_eq!(denied["decision"], "deny", "{denied}");
            assert!(denied
                .get(marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2)
                .is_none());
            assert!(denied
                .get(marty_oid4vp_contract::POLICY_EVALUATION_VALIDITY)
                .is_none());
        }

        #[tokio::test]
        async fn managed_policy_evidence_cannot_be_recreated_from_cached_facts_or_caller_json() {
            let (fixture, _) = fixture(Mode::Valid, 0);
            let material = fixture.verify(&fixture.request).await;
            let facts = material.policy_facts().clone();
            let output =
                evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                    .unwrap();
            let original = output[marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2].clone();
            let mut request = fixture.request.clone();
            let mut supplied = original.clone();
            supplied["issuer_scoped_subject_digest"] = json!(format!("sha256:{}", "a".repeat(64)));
            supplied["holder_key_thumbprint"] = json!(URL_SAFE_NO_PAD.encode([0; 32]));
            request.context.insert(
                marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2.into(),
                supplied,
            );
            assert!(
                evaluate_verified_facts_for_policy(facts.clone(), &fixture.policy, &request)
                    .is_err()
            );
            let material = fixture.verify(&request).await;
            let native =
                evaluate_verified_material_for_policy(material, &fixture.policy, &request).unwrap();
            let actual = &native[marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2];
            assert_eq!(
                actual["issuer_scoped_subject_digest"],
                original["issuer_scoped_subject_digest"]
            );
            assert_eq!(
                actual["holder_key_thumbprint"],
                original["holder_key_thumbprint"]
            );
            assert_ne!(
                actual["validity"]["request_binding_digest"],
                original["validity"]["request_binding_digest"]
            );

            let mut stripped = fixture.verify(&fixture.request).await;
            stripped.managed_credential_authority = None;
            assert!(evaluate_verified_material_for_policy(
                stripped,
                &fixture.policy,
                &fixture.request
            )
            .is_err());
            let mut stripped = fixture.verify(&fixture.request).await;
            stripped.authenticated_sd_jwt_query = None;
            assert!(evaluate_verified_material_for_policy(
                stripped,
                &fixture.policy,
                &fixture.request
            )
            .is_err());
            let mut facts_with_candidate = facts;
            facts_with_candidate[marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2] = original;
            assert!(evaluate_verified_facts_for_policy(
                facts_with_candidate,
                &fixture.policy,
                &fixture.request
            )
            .is_err());
        }

        struct NetworkOwners {
            channels: crate::owner_channel::ManagedOwnerChannels,
            catalog: Arc<Owners>,
        }

        const LIVE_OWNER_TOKEN: &str = "synthetic-managed-evidence-service-token";
        const LIVE_OWNER_API_KEY: &str = "synthetic-managed-evidence-status-key";

        #[async_trait]
        impl PresentationTrustResolver for NetworkOwners {
            async fn freeze_credential_authority(
                &self,
                organization_id: Uuid,
                profile_id: Uuid,
            ) -> Result<
                AuthenticatedOwnerResponse<CredentialAuthoritySnapshotV1>,
                PresentationVerificationError,
            > {
                self.channels
                    .freeze(organization_id, profile_id, LIVE_OWNER_TOKEN)
                    .await
            }

            async fn evaluate_credential_authority(
                &self,
                request: &CredentialTrustEvaluationRequestV1,
            ) -> Result<
                AuthenticatedOwnerResponse<CredentialTrustEvaluationResponseV1>,
                PresentationVerificationError,
            > {
                self.channels.evaluate(request, LIVE_OWNER_TOKEN).await
            }

            async fn load_profile(
                &self,
                _: Uuid,
                _: Uuid,
            ) -> Result<ResolvedTrustProfile, PresentationVerificationError> {
                panic!("managed native keys must come from the frozen owner snapshot")
            }

            async fn evaluate_issuer(
                &self,
                _: &ResolvedTrustProfile,
                _: &str,
                _: DetectedCredentialFormat,
            ) -> Result<IssuerTrustEvidence, PresentationVerificationError> {
                panic!("managed issuer authority must come from authenticated owner acquisition")
            }

            async fn load_credential_template(
                &self,
                template_id: &str,
                organization_id: Uuid,
            ) -> Result<ResolvedCredentialTemplate, PresentationVerificationError> {
                self.catalog
                    .load_credential_template(template_id, organization_id)
                    .await
            }
        }

        #[async_trait]
        impl CredentialStatusResolver for NetworkOwners {
            async fn observe_managed_status(
                &self,
                request: &ManagedCredentialStatusRequestV1,
            ) -> Result<
                AuthenticatedOwnerResponse<ManagedCredentialStatusObservationV1>,
                PresentationVerificationError,
            > {
                self.channels.observe(request, LIVE_OWNER_API_KEY).await
            }

            async fn resolve(
                &self,
                _: Uuid,
                _: &str,
                _: &[String],
            ) -> Result<CredentialStatusEvidence, PresentationVerificationError> {
                panic!("managed status must come from authenticated owner acquisition")
            }
        }

        struct LivePolicyRepository(PresentationPolicy);

        #[async_trait]
        impl crate::PolicyRepository for LivePolicyRepository {
            async fn save(&self, _: &PresentationPolicy) -> Result<(), String> {
                Err("the live fixture policy is immutable".into())
            }

            async fn get(&self, id: Uuid) -> Result<Option<PresentationPolicy>, String> {
                Ok((id == self.0.id).then(|| self.0.clone()))
            }

            async fn list(&self, organization_id: Uuid) -> Result<Vec<PresentationPolicy>, String> {
                Ok((organization_id == self.0.organization_id)
                    .then(|| self.0.clone())
                    .into_iter()
                    .collect())
            }

            async fn delete(&self, _: Uuid) -> Result<(), String> {
                Err("the live fixture policy is immutable".into())
            }
        }

        const LIVE_FLOW_PRINCIPAL: &str = "synthetic-managed-flow-principal";

        struct LivePolicyAuthorization;

        #[async_trait]
        impl crate::PolicyAuthorization for LivePolicyAuthorization {
            async fn require(
                &self,
                principal: &str,
                organization_id: Uuid,
                action: &'static str,
            ) -> Result<(), String> {
                if principal == LIVE_FLOW_PRINCIPAL
                    && organization_id == ORGANIZATION_ID
                    && action == "evaluate"
                {
                    Ok(())
                } else {
                    Err("the fixture principal cannot perform this action".into())
                }
            }
        }

        /// The catalog supplies public metadata only. The real Flow start
        /// generates the query and nonce; the unsigned URL-query route never
        /// calls a signing implementation or acquires signing authority.
        struct LiveFlowCatalog;

        #[async_trait]
        impl marty_flow::CredentialTemplateProvider for LiveFlowCatalog {
            async fn get_template(
                &self,
                id: &str,
            ) -> Result<marty_flow::CredentialTemplateReference, marty_flow::FlowProviderError>
            {
                assert_eq!(id, "template-email");
                Ok(marty_flow::CredentialTemplateReference {
                    id: id.into(),
                    organization_id: ORGANIZATION_ID.to_string(),
                    status: "active".into(),
                    credential_type: "EmailCredential".into(),
                    vct: VCT.into(),
                    doctype: String::new(),
                    supported_formats: vec!["dc+sd-jwt".into()],
                    claims: vec![marty_flow::CredentialClaimReference {
                        name: "email".into(),
                        display_name: "Email".into(),
                        description: String::new(),
                        required: true,
                        mdoc_namespace: String::new(),
                        mdoc_element_identifier: String::new(),
                    }],
                    issuer_did: ISSUER.into(),
                    credential_format: "dc+sd-jwt".into(),
                    jwt_vc_profile: None,
                    issuance_protocol: "OID4VCI_PRE_AUTH".into(),
                    wallet_configurations: Vec::new(),
                    issuer_algorithm: Some("EdDSA".into()),
                })
            }

            async fn wallet_formats(
                &self,
                organization_id: &str,
            ) -> Result<Vec<String>, marty_flow::FlowProviderError> {
                assert_eq!(organization_id, ORGANIZATION_ID.to_string());
                Ok(vec!["dc+sd-jwt".into()])
            }
        }

        #[async_trait]
        impl marty_flow::SigningIdentityProvider for LiveFlowCatalog {
            async fn resolve(
                &self,
                organization_id: &str,
                issuer_did: &str,
                key_purpose: &str,
                credential_format: &str,
                algorithm: Option<&str>,
            ) -> Result<marty_flow::SigningIdentity, marty_flow::FlowProviderError> {
                assert_eq!(organization_id, ORGANIZATION_ID.to_string());
                assert_eq!(issuer_did, AUDIENCE);
                assert_eq!(algorithm, Some("ES256"));
                let key = p256::ecdsa::SigningKey::from_slice(&[72; 32]).unwrap();
                let point = key.verifying_key().to_sec1_point(false);
                Ok(marty_flow::SigningIdentity {
                    organization_id: organization_id.into(),
                    issuer_did: issuer_did.into(),
                    verification_method_id: format!("{issuer_did}#request"),
                    signing_key_reference: "synthetic-public-request-identity".into(),
                    public_jwk: serde_json::from_value(json!({
                        "kty": "EC", "crv": "P-256",
                        "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                        "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
                    }))
                    .unwrap(),
                    key_purpose: key_purpose.into(),
                    credential_format: credential_format.into(),
                    algorithm: "ES256".into(),
                })
            }

            async fn sign(
                &self,
                _: &marty_flow::SigningRequest,
            ) -> Result<marty_flow::SigningResult, marty_flow::FlowProviderError> {
                panic!("the unsigned request transport must not sign")
            }
        }

        struct MutatedLivePolicy(Arc<dyn marty_flow::PresentationPolicyProvider>);

        #[async_trait]
        impl marty_flow::PresentationPolicyProvider for MutatedLivePolicy {
            async fn get_policy(
                &self,
                id: &str,
            ) -> Result<marty_flow::PresentationPolicyReference, marty_flow::FlowProviderError>
            {
                self.0.get_policy(id).await
            }

            async fn evaluate(
                &self,
                request: &marty_flow::PresentationEvaluationRequest,
            ) -> Result<marty_flow::PresentationEvaluationResult, marty_flow::FlowProviderError>
            {
                let mut result = self.0.evaluate(request).await?;
                result
                    .verified_claims
                    .insert("email".into(), json!("substituted@example.test"));
                Ok(result)
            }
        }

        async fn qualify_live_managed_flow(
            fixture: &Fixture,
            network: Arc<NetworkOwners>,
            kernel: Arc<dyn CredentialVerificationKernel>,
            external_deadline_epoch_micros: i64,
            values: &std::collections::BTreeMap<String, String>,
        ) {
            use std::{
                path::{Path, PathBuf},
                str::FromStr,
                time::Duration,
            };

            use marty_flow::{
                prepare_verification_start, prepare_verification_submission,
                FlowGrpcChannelFactories, FlowGrpcClients, FlowProviderRegistry,
                FlowWorkloadChannelFactory, PostgresFlowRepository, PreparedVerificationSubmission,
                PresentationPolicyProvider as _, VerificationSubmissionInput,
                VerificationSubmissionOptions,
            };
            use marty_service_runtime::{
                RemoteTlsIdentityFiles, TlsIdentityNames, WorkloadTlsFiles,
            };
            use sqlx::{postgres::PgConnectOptions, Connection, PgConnection, PgPool};

            fn factories(
                target: &str,
                identity: &RemoteTlsIdentityFiles,
                ca: &Path,
            ) -> FlowGrpcChannelFactories {
                let channel = FlowWorkloadChannelFactory::Keyless {
                    target: target.into(),
                    files: WorkloadTlsFiles {
                        ca_certificate: ca.into(),
                        identity: identity.clone(),
                    },
                };
                FlowGrpcChannelFactories {
                    organization: channel.clone(),
                    credential_template: channel.clone(),
                    presentation_policy: channel.clone(),
                    issuance: channel,
                }
            }

            let database_url = std::env::var("FLOW_POSTGRES_TEST_URL")
                .expect("the live managed Flow contract requires disposable PostgreSQL");
            let database_options = PgConnectOptions::from_str(&database_url).unwrap();
            assert!(matches!(
                database_options.get_host(),
                "localhost" | "127.0.0.1"
            ));
            assert_eq!(database_options.get_database(), Some("marty_atomic_test"));
            let mut schema_lock = PgConnection::connect_with(&database_options).await.unwrap();
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(718_431_212i64)
                .execute(&mut schema_lock)
                .await
                .unwrap();
            let pool = PgPool::connect_with(database_options).await.unwrap();
            marty_flow::migrate_flow_schema(&pool).await.unwrap();
            marty_flow::validate_flow_schema(&pool).await.unwrap();
            let repository = PostgresFlowRepository::new(pool.clone());

            let ca = PathBuf::from(values.get("MARTY_TEST_POLICY_WORKLOAD_CA_CERT").unwrap());
            let identity = |prefix: &str, certificate_override: Option<&str>| {
                let certificate_name = format!("{prefix}_CERT_FILE");
                RemoteTlsIdentityFiles::from_values(
                    |name| {
                        values
                            .get(if name == certificate_name {
                                certificate_override.unwrap_or(name)
                            } else {
                                name
                            })
                            .map(String::as_str)
                    },
                    TlsIdentityNames::files(prefix),
                    Duration::from_secs(5),
                    16,
                )
                .unwrap()
                .expect("the fixture must supply each separate remote workload identity")
            };
            let server_identity = identity("MARTY_TEST_POLICY_GRPC_SERVER_TLS", None);
            let client_identity = identity("MARTY_TEST_POLICY_FLOW_CLIENT_TLS", None);
            let mut config = crate::PresentationPolicyServiceConfig::from_values([
                ("ENVIRONMENT".into(), "test".into()),
                ("DATABASE_URL".into(), database_url),
            ])
            .unwrap();
            config.workload_server_tls = Some(WorkloadTlsFiles {
                ca_certificate: ca.clone(),
                identity: server_identity,
            });
            let security = Arc::new(
                crate::grpc_security::PresentationGrpcSecurity::from_config(&config).unwrap(),
            );
            let acceptor = security.server_tls_acceptor().await.unwrap().unwrap();
            let orchestrator =
                Arc::new(VerifiedFactsOrchestrator::new(kernel, network.clone(), network).unwrap());
            let application = Arc::new(crate::PolicyApplication::new(
                Arc::new(LivePolicyRepository(fixture.policy.clone())),
                Arc::new(LivePolicyAuthorization),
            ));
            let service = crate::PresentationPolicyGrpcService::new(
                application,
                orchestrator,
                Some(LIVE_OWNER_TOKEN.into()),
                true,
            )
            .unwrap()
            .with_workload_security(security);
            let wrong_name_service = service.clone();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = format!("https://{}", listener.local_addr().unwrap());
            let (shutdown, receiver) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(crate::presentation_policy_proto::presentation_policy_service_server::PresentationPolicyServiceServer::new(service))
                    .serve_with_incoming_shutdown(
                        marty_service_runtime::keyless_incoming(listener, acceptor),
                        async { receiver.await.unwrap(); },
                    )
                    .await
                    .unwrap();
            });
            let clients = factories(&target, &client_identity, &ca)
                .connect()
                .await
                .unwrap()
                .providers(Some(LIVE_OWNER_TOKEN))
                .unwrap();
            let policy_provider: Arc<dyn marty_flow::PresentationPolicyProvider> =
                Arc::new(clients.presentation_policy);
            drop(clients.tenant_membership);
            drop(clients.credential_template);
            drop(clients.issuance);
            let providers = FlowProviderRegistry {
                presentation_policy: Some(policy_provider.clone()),
                credential_template: Some(Arc::new(LiveFlowCatalog)),
                signing_identity: Some(Arc::new(LiveFlowCatalog)),
                ..Default::default()
            };
            let now = || {
                marty_service_contracts::utc_timestamp::from_unix_micros(
                    marty_service_contracts::utc_timestamp::unix_micros(
                        time::OffsetDateTime::now_utc(),
                    ),
                )
                .unwrap()
            };
            let callbacks = mmf_push::WebhookDestinationRegistry::parse(&format!(
                "{ORGANIZATION_ID}|https://callbacks.example/flows/__MARTY_TOKEN__",
            ))
            .unwrap();
            let started = prepare_verification_start(
                &providers,
                &callbacks,
                serde_json::from_value(json!({
                    "organization_id": ORGANIZATION_ID,
                    "presentation_policy_id": fixture.policy.id,
                    "issuer_did": AUDIENCE,
                    "trust_profile_id": POLICY_PROFILE_ID,
                    "request_transport": "url_query",
                    "expiry_minutes": 15,
                    "callback_url": format!("https://callbacks.example/flows/{}", Uuid::new_v4()),
                }))
                .unwrap(),
                "https://managed-flow.example.test",
                false,
                16_384,
                16_384,
                None,
                LIVE_FLOW_PRINCIPAL,
                now(),
            )
            .await
            .unwrap();
            assert!(repository
                .save_started_instance(&started.instance, None)
                .await
                .unwrap());
            assert!(repository
                .managed_evidence(&started.instance.organization_id, &started.instance.id)
                .await
                .unwrap()
                .is_none());
            let emitted =
                &started.instance.context["mip_messages"]["presentation_request"]["payload"];
            let query_id = emitted["dcql_query"]["credentials"][0]["id"]
                .as_str()
                .unwrap();
            assert_eq!(query_id, fixture.query_id);
            let nonce = started.instance.context["nonce"].as_str().unwrap();
            let audience = started.instance.context["oid4vp_client_id"]
                .as_str()
                .unwrap();
            let token = presentation(&fixture.claims, nonce, audience, fixture.now);
            let input = VerificationSubmissionInput {
                vp_token: json!({(query_id): [token.clone()]}).to_string(),
                presentation_submission: None,
                state: Some(started.instance.id.clone()),
                audience_override: None,
            };
            let options = VerificationSubmissionOptions {
                callback_destinations: callbacks,
                callback_secret: Some("synthetic-32-byte-callback-secret-for-managed-flow".into()),
                verifier_sender_id: AUDIENCE.into(),
                nonce_ttl_seconds: 900,
                callback_retention_seconds: marty_flow::CALLBACK_RETENTION_SECONDS,
                callback_max_attempts: marty_flow::CALLBACK_MAX_ATTEMPTS,
            };

            // Even a working raw mTLS channel does not carry the capability of
            // the inspected Flow factory. It cannot manufacture acquisition.
            let raw_channel = client_identity
                .grpc_channel_connected(
                    &target,
                    &ca,
                    mmf_platform::KeylessGrpcTransportOptions::default(),
                )
                .await
                .unwrap();
            let raw = FlowGrpcClients::new(
                raw_channel.clone(),
                raw_channel.clone(),
                raw_channel.clone(),
                raw_channel,
            )
            .providers(Some(LIVE_OWNER_TOKEN))
            .unwrap();
            let uninspected = FlowProviderRegistry {
                presentation_policy: Some(Arc::new(raw.presentation_policy)),
                ..Default::default()
            };
            drop(raw.tenant_membership);
            drop(raw.credential_template);
            drop(raw.issuance);
            assert!(matches!(
                prepare_verification_submission(
                    &uninspected,
                    started.instance.clone(),
                    input.clone(),
                    &options,
                    now(),
                )
                .await
                .unwrap(),
                PreparedVerificationSubmission::Retryable(_)
            ));
            let mutated = FlowProviderRegistry {
                presentation_policy: Some(Arc::new(MutatedLivePolicy(policy_provider))),
                ..Default::default()
            };
            assert!(
                prepare_verification_submission(
                    &mutated,
                    started.instance.clone(),
                    input.clone(),
                    &options,
                    now(),
                )
                .await
                .is_err(),
                "mutation after genuine acquisition cannot retain authority"
            );
            let prepared = prepare_verification_submission(
                &providers,
                started.instance.clone(),
                input.clone(),
                &options,
                now(),
            )
            .await
            .unwrap();
            let PreparedVerificationSubmission::Final(finalization) = prepared else {
                panic!("genuine managed presentation must prepare a final result");
            };
            assert!(finalization.callback.is_some());
            let memory = marty_flow::InMemoryFlowRepository::default();
            memory
                .save_instance(started.instance.kernel().unwrap())
                .unwrap();
            let model = memory
                .finalize_verification_with_receipt(
                    &finalization,
                    u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now()))
                        .unwrap()
                        + 1,
                )
                .unwrap()
                .unwrap();
            assert!(
                model.managed_evidence().is_none(),
                "an in-memory commit is not durable owner evidence"
            );

            // Force the real outbox insert to fail after receipt preparation.
            // All instance, replay, callback and evidence writes must roll back.
            sqlx::raw_sql(
                "CREATE OR REPLACE FUNCTION flow_service.reject_managed_fixture_callback() RETURNS trigger AS $$ \
                 BEGIN RAISE EXCEPTION 'synthetic callback insert failure'; END; $$ LANGUAGE plpgsql; \
                 CREATE TRIGGER reject_managed_fixture_callback BEFORE INSERT ON flow_service.flow_callback_outbox \
                 FOR EACH ROW EXECUTE FUNCTION flow_service.reject_managed_fixture_callback()"
            ).execute(&pool).await.unwrap();
            let failed_commit = repository
                .finalize_verification_with_receipt(&finalization)
                .await;
            sqlx::raw_sql(
                "DROP TRIGGER reject_managed_fixture_callback ON flow_service.flow_callback_outbox; \
                 DROP FUNCTION flow_service.reject_managed_fixture_callback()"
            ).execute(&pool).await.unwrap();
            assert!(failed_commit.is_err());
            assert_eq!(
                repository.instance(&started.instance.id).await.unwrap(),
                Some(started.instance.clone())
            );
            let empty_counts: (i64, i64) = sqlx::query_as(
                "SELECT (SELECT count(*) FROM flow_service.flow_nonce_consumptions WHERE flow_instance_id=$1), \
                        (SELECT count(*) FROM flow_service.flow_callback_outbox WHERE flow_instance_id=$1)"
            ).bind(&started.instance.id).fetch_one(&pool).await.unwrap();
            assert_eq!(empty_counts, (0, 0));
            assert!(repository
                .managed_evidence(&started.instance.organization_id, &started.instance.id)
                .await
                .unwrap()
                .is_none());
            let committed = repository
                .finalize_verification_with_receipt(&finalization)
                .await
                .unwrap()
                .unwrap();
            let evidence = committed
                .managed_evidence()
                .expect("only the committed transaction exposes authenticated evidence");
            let projection = evidence.projection();
            projection.validate_historical().unwrap();
            assert_eq!(projection.policy_evidence.selected_claims["email"], EMAIL);
            assert_eq!(
                projection.request.initiating_principal_id,
                LIVE_FLOW_PRINCIPAL
            );
            assert_eq!(
                projection.policy_evidence.policy_result["total_requirements"],
                2
            );
            assert!(
                projection.receipt.nonce_consumed_at_epoch_micros
                    >= projection
                        .policy_evidence
                        .validity
                        .evaluated_at_epoch_micros
            );
            let callback_payload: Value = sqlx::query_scalar(
                "SELECT payload FROM flow_service.flow_callback_outbox WHERE flow_instance_id=$1",
            )
            .bind(&started.instance.id)
            .fetch_one(&pool)
            .await
            .unwrap();
            committed
                .receipt()
                .validate_callback(&callback_payload)
                .unwrap();

            let fresh = PostgresFlowRepository::new(pool.clone());
            let recovered = fresh
                .managed_evidence(&started.instance.organization_id, &started.instance.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::to_value(recovered.projection()).unwrap(),
                serde_json::to_value(projection).unwrap()
            );
            assert!(fresh
                .managed_evidence("different-organization", &started.instance.id)
                .await
                .unwrap()
                .is_none());
            assert!(committed
                .instance()
                .verification_projection()
                .unwrap()
                .canonical_evidence_digest
                .is_none());
            let immediate = committed.verification_projection().unwrap();
            let restored = fresh
                .verification_result(&started.instance.organization_id, &started.instance.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                immediate.canonical_evidence_digest.as_deref(),
                Some(projection.evidence_digest.as_str())
            );
            assert_eq!(
                restored.canonical_evidence_digest,
                immediate.canonical_evidence_digest
            );
            for public in [
                serde_json::to_string(&immediate).unwrap(),
                serde_json::to_string(&restored).unwrap(),
                serde_json::to_string(&callback_payload).unwrap(),
            ] {
                for private in [
                    token.as_str(),
                    &URL_SAFE_NO_PAD.encode(token.as_bytes()),
                    SUBJECT,
                    "urn:example:prerequisite-credential-001",
                    LIVE_FLOW_PRINCIPAL,
                    "issuer_scoped_subject_digest",
                    "\"managed_policy_evidence\":",
                ] {
                    assert!(
                        !public.contains(private),
                        "public projection retained private evidence"
                    );
                }
            }
            let debug = format!("{committed:?} {evidence:?} {recovered:?}");
            for private in [
                token.as_str(),
                SUBJECT,
                EMAIL,
                LIVE_FLOW_PRINCIPAL,
                "urn:example:prerequisite-credential-001",
            ] {
                assert!(!debug.contains(private), "Debug retained private evidence");
            }
            let mut erased = committed.instance().clone();
            erased.result = None;
            assert!(!matches!(fresh.save_instance(&erased).await, Ok(true)));
            let after_erasure = fresh
                .managed_evidence(&started.instance.organization_id, &started.instance.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                after_erasure.projection().evidence_digest,
                projection.evidence_digest
            );
            assert!(repository
                .finalize_verification_with_receipt(&finalization)
                .await
                .unwrap()
                .is_none());

            // A sanitized generic writer must still be fenced by the stored
            // committed row, rather than merely by reserved input fields.
            let stored = fresh.instance(&started.instance.id).await.unwrap().unwrap();
            let mut replacement = stored.clone();
            replacement.context = json!({});
            replacement.result = None;
            replacement.updated_at += time::Duration::microseconds(1);
            let artifact = marty_flow::FlowArtifactRecord {
                id: Uuid::new_v4().to_string(),
                flow_instance_id: stored.id.clone(),
                issuance_transaction_id: Some(Uuid::new_v4().to_string()),
                credential_offer_uri: Some(
                    "openid-credential-offer://synthetic-replacement".into(),
                ),
                credential_offer_uris: Default::default(),
                credential_offer_labels: Default::default(),
                pre_authorized_code: None,
                issuance_status: Some("offer_created".into()),
                qr_payload: None,
                expires_at: stored.expires_at,
                scanned_at: None,
                status: marty_flow::ArtifactStatus::Active,
                state: None,
                wallet_metadata: json!({}),
                attempt_number: 1,
                created_at: replacement.updated_at,
                updated_at: replacement.updated_at,
            };
            assert!(!fresh
                .replace_active_artifacts(
                    &replacement,
                    &artifact,
                    stored.updated_at,
                    replacement.updated_at,
                )
                .await
                .unwrap());
            assert_eq!(
                fresh.instance(&stored.id).await.unwrap(),
                Some(stored.clone())
            );
            assert!(fresh.artifact_record(&artifact.id).await.unwrap().is_none());

            // Simulate corruption through the disposable database owner, then
            // restore the exact authentic blobs. Recovery may never mint an
            // authority from a mismatched envelope, result, or missing digest.
            for corrupt in ["envelope", "result", "candidate_digest"] {
                let mut context = stored.context.clone();
                let mut result = stored.result.clone().unwrap();
                match corrupt {
                    "envelope" => {
                        context["_marty_managed_oid4vp_evidence_v2"]["policy_evidence"]
                            ["selected_claims"]["email"] = json!("corrupt@example.test")
                    }
                    "result" => result["verified_claims"]["email"] = json!("corrupt@example.test"),
                    "candidate_digest" => {
                        result
                            .as_object_mut()
                            .unwrap()
                            .remove(marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_DIGEST_V2);
                    }
                    _ => unreachable!(),
                }
                sqlx::query(
                    "UPDATE flow_service.flow_instances SET context=$2, result=$3 WHERE id=$1",
                )
                .bind(&stored.id)
                .bind(context)
                .bind(result)
                .execute(&pool)
                .await
                .unwrap();
                let rejected = fresh
                    .managed_evidence(&stored.organization_id, &stored.id)
                    .await
                    .is_err();
                sqlx::query(
                    "UPDATE flow_service.flow_instances SET context=$2, result=$3 WHERE id=$1",
                )
                .bind(&stored.id)
                .bind(&stored.context)
                .bind(&stored.result)
                .execute(&pool)
                .await
                .unwrap();
                assert!(rejected, "{corrupt} corruption must fail owner recovery");
            }

            issuance_prerequisite_handoff::qualify(
                fixture,
                &providers,
                &pool,
                external_deadline_epoch_micros,
                values,
            )
            .await;

            // Historical recovery observes the actual passage of the short
            // signed external status deadline. No persisted timestamps or
            // evidence are forged, and the list is never renewed.
            let deadline = projection.policy_evidence.validity.valid_until_epoch_micros;
            assert_eq!(deadline, external_deadline_epoch_micros);
            assert!(
                deadline < projection.policy_evidence.trust.valid_until_epoch_seconds * 1_000_000
            );
            assert!(
                deadline < projection.policy_evidence.status.valid_until_epoch_seconds * 1_000_000
            );
            let remaining = deadline
                - marty_service_contracts::utc_timestamp::unix_micros(
                    time::OffsetDateTime::now_utc(),
                );
            if remaining > 0 {
                let wait = Duration::from_micros(u64::try_from(remaining).unwrap())
                    + Duration::from_millis(2);
                assert!(wait <= Duration::from_secs(21));
                tokio::time::sleep(wait).await;
            }
            assert!(
                marty_service_contracts::utc_timestamp::unix_micros(time::OffsetDateTime::now_utc())
                    >= deadline
            );
            let historical = PostgresFlowRepository::new(pool.clone())
                .managed_evidence(&stored.organization_id, &stored.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                historical.projection().evidence_digest,
                projection.evidence_digest
            );

            // The Flow client pins the configured server CA and target name;
            // the Policy server separately enforces the client SPIFFE method ACL.
            let wrong_ca = PathBuf::from(
                values
                    .get("MARTY_TEST_POLICY_OWNER_TLS_KMS_CA_CERT_FILE")
                    .unwrap(),
            );
            assert!(tokio::time::timeout(
                Duration::from_secs(5),
                factories(&target, &client_identity, &wrong_ca).connect()
            )
            .await
            .expect("wrong CA must reject promptly")
            .is_err());
            let wrong_client = identity(
                "MARTY_TEST_POLICY_FLOW_CLIENT_TLS",
                Some("MARTY_TEST_POLICY_FLOW_CLIENT_WRONG_URI_CERT_FILE"),
            );
            let wrong_uri = factories(&target, &wrong_client, &ca)
                .connect()
                .await
                .unwrap()
                .providers(Some(LIVE_OWNER_TOKEN))
                .unwrap();
            assert!(matches!(
                wrong_uri
                    .presentation_policy
                    .get_policy(&fixture.policy.id.to_string())
                    .await,
                Err(marty_flow::FlowProviderError::Rejected {
                    provider: "presentation_policy",
                    ..
                })
            ));
            drop(wrong_uri);

            let wrong_server_identity = identity(
                "MARTY_TEST_POLICY_OWNER_TLS",
                Some("MARTY_TEST_POLICY_OWNER_TLS_ALT_CERT_FILE"),
            );
            let wrong_server_files = WorkloadTlsFiles {
                ca_certificate: ca.clone(),
                identity: wrong_server_identity,
            };
            let wrong_acceptor = marty_service_runtime::workload_server_acceptor(
                Some(&wrong_server_files),
                64,
                Duration::from_secs(15),
            )
            .await
            .unwrap()
            .unwrap();
            let wrong_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let wrong_target = format!("https://{}", wrong_listener.local_addr().unwrap());
            let (wrong_shutdown, wrong_receiver) = tokio::sync::oneshot::channel();
            let wrong_server = tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(crate::presentation_policy_proto::presentation_policy_service_server::PresentationPolicyServiceServer::new(wrong_name_service))
                    .serve_with_incoming_shutdown(
                        marty_service_runtime::keyless_incoming(wrong_listener, wrong_acceptor),
                        async { wrong_receiver.await.unwrap(); },
                    ).await.unwrap();
            });
            assert!(tokio::time::timeout(
                Duration::from_secs(5),
                factories(&wrong_target, &client_identity, &ca).connect()
            )
            .await
            .expect("wrong server DNS must reject promptly")
            .is_err());
            wrong_shutdown.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(20), wrong_server)
                .await
                .unwrap()
                .unwrap();

            drop(providers);
            drop(uninspected);
            drop(mutated);
            shutdown.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(20), server)
                .await
                .unwrap()
                .unwrap();
            pool.close().await;
        }

        /// Runs with the same disposable OpenBao fixture as the owner-channel
        /// contract. Credential signatures are real synthetic issuer/holder
        /// signatures. The external status list is signed by that issuer and
        /// served over the same keyless HTTPS fixture as the managed owner.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        #[ignore = "requires isolated owner OpenBao fixture and disposable PostgreSQL"]
        async fn live_keyless_managed_policy_evidence() {
            use std::{collections::BTreeMap, path::PathBuf, time::Duration};

            use axum::{
                extract::{Path, State},
                http::{header::CONTENT_TYPE, HeaderMap},
                routing::{get, post},
                Json, Router,
            };
            use marty_service_runtime::{
                https::{BoundKeylessHttpsServer, ManagedAuthorityHttpsConfig},
                RemoteTlsIdentityFiles, TlsIdentityNames,
            };
            use tokio::sync::watch;

            async fn freeze(
                State(owner): State<Arc<Owners>>,
                Path(profile_id): Path<Uuid>,
                headers: HeaderMap,
                Json(request): Json<CredentialAuthoritySnapshotRequestV1>,
            ) -> Json<CredentialAuthoritySnapshotV1> {
                assert_eq!(headers.get("x-service-token").unwrap(), LIVE_OWNER_TOKEN);
                Json(
                    owner
                        .freeze_credential_authority(
                            request.organization_id.parse().unwrap(),
                            profile_id,
                        )
                        .await
                        .unwrap()
                        .into_response(),
                )
            }

            async fn trust(
                State(owner): State<Arc<Owners>>,
                Path(profile_id): Path<String>,
                headers: HeaderMap,
                Json(request): Json<CredentialTrustEvaluationRequestV1>,
            ) -> Json<CredentialTrustEvaluationResponseV1> {
                assert_eq!(headers.get("x-service-token").unwrap(), LIVE_OWNER_TOKEN);
                assert_eq!(profile_id, request.expected_profile.id);
                Json(
                    owner
                        .evaluate_credential_authority(&request)
                        .await
                        .unwrap()
                        .into_response(),
                )
            }

            async fn status(
                State(owner): State<Arc<Owners>>,
                headers: HeaderMap,
                Json(request): Json<ManagedCredentialStatusRequestV1>,
            ) -> Json<ManagedCredentialStatusObservationV1> {
                assert_eq!(headers.get("x-api-key").unwrap(), LIVE_OWNER_API_KEY);
                assert_eq!(
                    headers.get("x-organization-id").unwrap().to_str().unwrap(),
                    request.organization_id
                );
                Json(
                    owner
                        .observe_managed_status(&request)
                        .await
                        .unwrap()
                        .into_response(),
                )
            }

            async fn external_status(
                State(owner): State<Arc<Owners>>,
                headers: HeaderMap,
            ) -> ([(axum::http::HeaderName, &'static str); 1], String) {
                assert!(headers.get("x-service-token").is_none());
                assert!(headers.get("x-api-key").is_none());
                // The list is issued once before any verification. Refetching
                // the resource cannot renew its signed expiration.
                let token = owner.external_status_token.lock().unwrap().clone().unwrap();
                ([(CONTENT_TYPE, "application/statuslist+jwt")], token)
            }

            let values: BTreeMap<String, String> = std::env::vars().collect();
            let identity = RemoteTlsIdentityFiles::from_values(
                |name| values.get(name).map(String::as_str),
                TlsIdentityNames::files("MARTY_TEST_POLICY_OWNER_TLS"),
                Duration::from_secs(5),
                16,
            )
            .unwrap()
            .expect("run with the isolated OpenBao owner fixture");
            let ca = PathBuf::from(
                values
                    .get("MARTY_TEST_POLICY_OWNER_CA_CERT")
                    .expect("fixture must supply the owner CA"),
            );
            let (mut fixture, owners) = fixture(Mode::Valid, 0);
            let trust_router = Router::new()
                .route(
                    "/internal/v1/trust-profiles/{profile_id}/credential-authority-snapshot",
                    post(freeze),
                )
                .route(
                    "/internal/v1/trust-profiles/{profile_id}/credential-trust-evaluations",
                    post(trust),
                );
            let status_router = Router::new()
                .route(MANAGED_STATUS_OBSERVATION_PATH, post(status))
                .route("/fixture-status-list", get(external_status));
            let mut origins = Vec::new();
            let mut servers = Vec::new();
            for router in [trust_router, status_router] {
                let server = BoundKeylessHttpsServer::bind(
                    &ManagedAuthorityHttpsConfig {
                        address: "127.0.0.1:0".parse().unwrap(),
                        identity: identity.clone(),
                    },
                    router.with_state(owners.clone()),
                )
                .await
                .expect("owner must bind through remote TLS signing");
                origins.push(format!("https://{}", server.local_addr().unwrap()));
                let (shutdown, receiver) = watch::channel(false);
                let task = tokio::spawn(async move { server.serve(receiver).await.unwrap() });
                servers.push((shutdown, task));
            }
            assert_ne!(origins[0], origins[1]);
            let external_uri = format!("{}/fixture-status-list", origins[1]);
            let external_issued_at =
                u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
            let external_expiry = external_issued_at + 20;
            let external_deadline_epoch_micros =
                i64::try_from(external_expiry).unwrap() * 1_000_000;
            let compressed = {
                use std::io::Write;
                let mut encoder =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(&[0_u8; 4]).unwrap();
                encoder.finish().unwrap()
            };
            let status_claims = json!({
                "sub": external_uri,
                "iat": external_issued_at,
                "exp": external_expiry,
                "status_list": {"bits": 1, "lst": URL_SAFE_NO_PAD.encode(compressed)},
            });
            *owners.external_status_token.lock().unwrap() = Some(sign_jwt(
                &issuer_key(),
                json!({"typ": "statuslist+jwt", "alg": "EdDSA"}),
                &status_claims,
            ));
            fixture.claims["status"] = json!({"status_list": {"idx": 3, "uri": external_uri}});
            fixture.request = fixture.request_for_token(presentation(
                &fixture.claims,
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            ));
            let kernel: Arc<dyn CredentialVerificationKernel> = Arc::new(
                crate::ResolvingCredentialKernel::new(Arc::new(MustNotResolve))
                    .with_external_status_fixture_transport(
                        crate::ExternalStatusFixtureTransport::new(
                            &origins[1],
                            std::fs::read(&ca).unwrap(),
                        )
                        .unwrap(),
                    ),
            );
            let network = Arc::new(NetworkOwners {
                channels: crate::owner_channel::ManagedOwnerChannels::new(
                    &crate::ManagedOwnerChannelConfig {
                        trust_profile_url: origins[0].clone(),
                        issuance_url: origins[1].clone(),
                        ca_certificate: ca,
                    },
                    Duration::from_secs(5),
                )
                .unwrap(),
                catalog: owners.clone(),
            });
            fixture.orchestrator =
                VerifiedFactsOrchestrator::new(kernel.clone(), network.clone(), network.clone())
                    .unwrap();
            let frozen = fixture
                .orchestrator
                .freeze_credential_authority(&fixture.policy)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frozen, owners.snapshot);
            fixture
                .request
                .oid4vp_transport
                .as_mut()
                .unwrap()
                .credential_authority = Some(frozen);
            let material = fixture.verify(&fixture.request).await;
            assert_eq!(
                material.external_status_valid_until_epoch_micros,
                Some(external_deadline_epoch_micros),
                "the private lifetime must come from the actual signed list",
            );
            let facts = material.policy_facts().clone();
            let result =
                evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                    .unwrap();
            let evidence = marty_oid4vp_contract::ManagedPolicyEvidenceProjectionV2::from_json(
                &result[marty_oid4vp_contract::MANAGED_POLICY_EVIDENCE_V2].to_string(),
            )
            .unwrap();
            assert_eq!(evidence.selected_claims["email"], EMAIL);
            assert_eq!(evidence.trust.profile, owners.snapshot.profile);
            assert_eq!(evidence.status.state, ManagedCredentialStatusState::Active);
            assert_eq!(
                evidence.validity.valid_until_epoch_micros,
                external_deadline_epoch_micros
            );
            assert!(evidence.trust.valid_until_epoch_seconds > external_expiry as i64);
            assert!(evidence.status.valid_until_epoch_seconds > external_expiry as i64);
            assert_eq!(owners.trust_calls.lock().unwrap().len(), 1);
            assert_eq!(owners.status_calls.lock().unwrap().len(), 1);
            assert!(
                evaluate_verified_facts_for_policy(facts, &fixture.policy, &fixture.request)
                    .is_err()
            );

            qualify_live_managed_flow(
                &fixture,
                network,
                kernel,
                external_deadline_epoch_micros,
                &values,
            )
            .await;

            for (shutdown, _) in &servers {
                shutdown.send(true).unwrap();
            }
            for (_, server) in servers {
                tokio::time::timeout(Duration::from_secs(20), server)
                    .await
                    .unwrap()
                    .unwrap();
            }
            // The joined path has already observed the real signed list deadline.
            // This is an expired-input rejection, not a fresh outage/fallback
            // qualification; the owner-channel contract covers fresh outages.
            assert!(
                fixture
                    .orchestrator
                    .verify_material(&fixture.policy, &fixture.request)
                    .await
                    .is_err(),
                "expired input remains inadmissible after authenticated owner shutdown"
            );
        }

        #[tokio::test]
        async fn managed_finalization_validity_uses_every_earliest_authenticated_bound() {
            use marty_oid4vp_contract::{
                PolicyEvaluationValidityRequest, PolicyEvaluationValidityV1,
                POLICY_EVALUATION_VALIDITY,
            };

            for case in [
                "trust",
                "status",
                "credential",
                "holder_expiry",
                "holder_age",
                "requirement_age",
                "policy_age",
                "status_grace",
            ] {
                let mode = match case {
                    "trust" => Mode::ShortTrustDeadline,
                    "status" => Mode::ShortStatusDeadline,
                    _ => Mode::Valid,
                };
                let (mut fixture, _) = fixture(mode, 0);
                let mut holder = json!({
                    "aud": AUDIENCE, "nonce": fixture.nonce, "iat": fixture.now,
                });
                let expected_delta = match case {
                    "trust" => 5_000_000,
                    "status" => 6_000_000,
                    "credential" => {
                        fixture.claims["exp"] = json!(fixture.now + 7);
                        7_000_000
                    }
                    "holder_expiry" => {
                        holder["exp"] = json!(fixture.now as f64 + 3.25);
                        3_250_000
                    }
                    "holder_age" => {
                        holder["iat"] = json!(fixture.now as f64 - 296.5);
                        3_500_000
                    }
                    "requirement_age" => {
                        fixture.policy.credential_requirements[0].max_age_seconds = Some(62);
                        // nbf is later than iat; it must not extend credential age.
                        fixture.claims["nbf"] = json!(fixture.now - 1);
                        2_000_000
                    }
                    "policy_age" => {
                        fixture.policy.freshness.as_mut().unwrap().max_age_seconds = Some(63);
                        3_000_000
                    }
                    "status_grace" => {
                        fixture
                            .policy
                            .freshness
                            .as_mut()
                            .unwrap()
                            .revocation_grace_seconds = Some(4);
                        4_000_000
                    }
                    _ => unreachable!(),
                };
                fixture.request = fixture.request_for_token(bind_disclosed_sd_jwt_with_claims(
                    &disclosed_sd_jwt(&fixture.claims, &["email"]),
                    holder,
                ));
                let material = fixture.verify(&fixture.request).await;
                let output = evaluate_verified_material_for_policy(
                    material,
                    &fixture.policy,
                    &fixture.request,
                )
                .unwrap();
                assert_eq!(output["decision"], "allow", "{case}: {output}");
                let validity = PolicyEvaluationValidityV1::from_json(
                    &output[POLICY_EVALUATION_VALIDITY].to_string(),
                )
                .unwrap();
                assert_eq!(
                    validity.valid_until_epoch_micros,
                    fixture.now as i64 * 1_000_000 + expected_delta,
                    "{case}"
                );
                let context = Value::Object(fixture.request.context.clone());
                let organization_id = fixture.policy.organization_id.to_string();
                let revision = policy_revision(&fixture.policy).unwrap();
                let binding = PolicyEvaluationValidityRequest {
                    organization_id: &organization_id,
                    policy: &revision,
                    nonce: fixture.request.nonce.as_deref().unwrap(),
                    audience: fixture.request.audience.as_deref().unwrap(),
                    vp_token: fixture.request.vp_token.as_str().unwrap(),
                    trust_profile_id: fixture.request.trust_profile_id.as_deref(),
                    context: &context,
                    oid4vp_transport: fixture.request.oid4vp_transport.as_ref().unwrap(),
                };
                validity.validate_for_request(&binding, &output).unwrap();
                validity
                    .validate_at(validity.valid_until_epoch_micros - 1)
                    .unwrap();
                assert!(validity
                    .validate_at(validity.valid_until_epoch_micros)
                    .is_err());
                let mut replaced = output.clone();
                replaced["credential_results"][0]["managed_sd_jwt_authority"]["status"]["state"] =
                    json!("revoked");
                assert!(validity.validate_for_request(&binding, &replaced).is_err());
            }
        }

        #[tokio::test]
        async fn managed_authority_does_not_confer_catalog_template_membership() {
            let (fixture, owners) = fixture(Mode::WrongTemplate, 0);
            let material = fixture.verify(&fixture.request).await;
            assert!(material.managed_credential_authority().is_some());
            assert_eq!(
                material.policy_facts()["credentials"][0]["credential_template_ids"],
                json!([])
            );
            let output =
                evaluate_verified_material_for_policy(material, &fixture.policy, &fixture.request)
                    .unwrap();
            assert_eq!(output["decision"], "deny", "{output}");
            assert!(output
                .get(marty_oid4vp_contract::POLICY_EVALUATION_VALIDITY)
                .is_none());
            assert!(output["credential_results"][0]
                .get("managed_sd_jwt_authority")
                .is_none());
            assert_eq!(owners.trust_calls.lock().unwrap().len(), 1);
            assert_eq!(owners.status_calls.lock().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn managed_observations_must_remain_live_after_catalog_resolution() {
            let (fixture, owners) = fixture(Mode::StaleAfterTemplate, 0);
            assert!(fixture
                .orchestrator
                .verify_material(&fixture.policy, &fixture.request)
                .await
                .is_err());
            assert_eq!(owners.trust_calls.lock().unwrap().len(), 1);
            assert_eq!(owners.status_calls.lock().unwrap().len(), 1);
            assert_eq!(owners.clock.load(Ordering::SeqCst), fixture.now + 60);
        }

        #[tokio::test]
        async fn wrong_owner_scope_expired_observation_and_revision_changes_fail_closed() {
            for (mode, advance) in [
                (Mode::WrongTrustScope, 0),
                (Mode::WrongStatusArtifact, 0),
                (Mode::WrongTrustRole, 0),
                (Mode::WrongStatusRole, 0),
                (Mode::Valid, 60),
                (Mode::Changed, 0),
            ] {
                let (fixture, _) = fixture(mode, advance);
                assert!(fixture
                    .orchestrator
                    .verify_material(&fixture.policy, &fixture.request)
                    .await
                    .is_err());
            }
            for mode in [Mode::Denied, Mode::Revoked] {
                let (fixture, _) = fixture(mode, 0);
                let material = fixture.verify(&fixture.request).await;
                assert!(material.managed_credential_authority().is_some());
                let output = evaluate_verified_material_for_policy(
                    material,
                    &fixture.policy,
                    &fixture.request,
                )
                .unwrap();
                assert_eq!(output["decision"], "deny", "{output}");
                assert!(output
                    .get(marty_oid4vp_contract::POLICY_EVALUATION_VALIDITY)
                    .is_none());
            }
        }

        #[tokio::test]
        async fn managed_profile_has_no_missing_snapshot_override_or_credential_id_fallback() {
            let (fixture, owners) = fixture(Mode::Valid, 0);
            let mut missing = fixture.request.clone();
            missing
                .oid4vp_transport
                .as_mut()
                .unwrap()
                .credential_authority = None;
            assert!(fixture
                .orchestrator
                .verify_material(&fixture.policy, &missing)
                .await
                .is_err());
            let mut foreign = fixture.request.clone();
            foreign.trust_profile_id = Some(REQUEST_PROFILE_ID.to_string());
            assert!(fixture
                .orchestrator
                .verify_material(&fixture.policy, &foreign)
                .await
                .is_err());
            let mut claims = fixture.claims.clone();
            claims.as_object_mut().unwrap().remove("nbf");
            let missing_not_before = fixture.request_for_token(presentation(
                &claims,
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            ));
            fixture
                .assert_no_evidence("configured not-before requirement", &missing_not_before)
                .await;
            claims = fixture.claims.clone();
            claims.as_object_mut().unwrap().remove("jti");
            let missing_id = fixture.request_for_token(presentation(
                &claims,
                &fixture.nonce,
                AUDIENCE,
                fixture.now,
            ));
            assert!(fixture
                .orchestrator
                .verify_material(&fixture.policy, &missing_id)
                .await
                .is_err());
            assert!(owners.trust_calls.lock().unwrap().is_empty());
            assert!(owners.status_calls.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn mutable_public_status_ids_cannot_change_the_owner_request() {
            struct SubstitutedIds;
            #[async_trait]
            impl CredentialVerificationKernel for SubstitutedIds {
                async fn verify(
                    &self,
                    context: &CredentialVerificationContext,
                ) -> Result<CredentialVerificationEvidence, PresentationVerificationError>
                {
                    let mut evidence = RustCredentialKernel.verify(context).await?;
                    evidence.credential_status_ids = vec!["attacker-selected-record".into()];
                    evidence.status = CredentialStatusEvidence {
                        checked_at_epoch_seconds: Some(u64::MAX),
                        not_revoked: Some(true),
                        credential_status: Some("active".into()),
                        warnings: vec![],
                    };
                    Ok(evidence)
                }
            }
            let (mut fixture, owners) = fixture(Mode::Revoked, 0);
            let now = fixture.now;
            fixture.orchestrator = VerifiedFactsOrchestrator::with_clock(
                Arc::new(SubstitutedIds),
                owners.clone(),
                owners.clone(),
                Arc::new(move || now),
            )
            .unwrap();
            let material = fixture.verify(&fixture.request).await;
            assert_eq!(
                material.policy_facts()["credentials"][0]["not_revoked"],
                false
            );
            assert_eq!(
                owners.status_calls.lock().unwrap()[0].credential_id,
                "urn:example:prerequisite-credential-001"
            );
        }

        #[test]
        fn managed_policy_admission_requires_every_opt_in_obligation() {
            let (fixture, _) = fixture(Mode::Valid, 0);
            for mutation in 0..7 {
                let mut policy = fixture.policy.clone();
                match mutation {
                    0 => policy.trust_profile_id = None,
                    1 => policy.freshness = None,
                    2 => policy.holder_binding.required = false,
                    3 => {
                        policy
                            .holder_binding
                            .proof_freshness
                            .insert("replay_detection_required".into(), false);
                    }
                    4 => policy.credential_requirements[0].required = false,
                    5 => {
                        policy.credential_requirements[0].credential_payload_format =
                            "W3C_VCDM_V2_DI".into()
                    }
                    6 => {
                        policy.credential_requirements[0].trust_profile_id =
                            Some(REQUEST_PROFILE_ID)
                    }
                    _ => unreachable!(),
                }
                assert!(policy.validate().is_err(), "mutation {mutation}");
            }
        }
    }
}

#[cfg(test)]
mod real_mdoc_dcql_projection {
    // Real crypto/query/Core projection; catalog, trust and status ports are
    // synthetic. The pre-signed fixture supplies its verifier-owned transcript.
    // This does not qualify the HTTP/gRPC deployment or an Official module.
    use super::*;
    use crate::EvaluatePresentationRequest;
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use marty_oid4vp_contract::{digest_query_document, Oid4vpEvaluationTransportV1, QueryKind};

    const DOCTYPE: &str = "org.iso.18013.5.1.mDL";
    const NAMESPACE: &str = "org.iso.18013.5.1";
    const TEMPLATE: &str = "mdoc-template";

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct MdocTrust {
        certificate: String,
        issuer: String,
    }

    impl MdocTrust {
        fn profile(&self, id: Uuid, organization_id: Uuid) -> ResolvedTrustProfile {
            crate::certificate_policy::public_fixture_profile(
                json!({
                    "status": "ACTIVE",
                    "allowed_algorithms": ["ES256"],
                    "trust_sources": [{"source_type":"PINNED_ISSUER", "certificate_pem":self.certificate}],
                }),
                id,
                organization_id,
            )
        }
    }

    #[async_trait]
    impl PresentationTrustResolver for MdocTrust {
        async fn load_profile(
            &self,
            id: Uuid,
            organization_id: Uuid,
        ) -> Result<ResolvedTrustProfile, PresentationVerificationError> {
            assert_eq!((id, organization_id), (POLICY_PROFILE_ID, ORGANIZATION_ID));
            Ok(self.profile(id, organization_id))
        }
        async fn evaluate_issuer(
            &self,
            _: &ResolvedTrustProfile,
            issuer: &str,
            format: DetectedCredentialFormat,
        ) -> Result<IssuerTrustEvidence, PresentationVerificationError> {
            Ok(IssuerTrustEvidence {
                verified: issuer == self.issuer && format == DetectedCredentialFormat::Mdoc,
                trust_level: Some(90),
                ..Default::default()
            })
        }
        async fn load_credential_template(
            &self,
            id: &str,
            organization_id: Uuid,
        ) -> Result<ResolvedCredentialTemplate, PresentationVerificationError> {
            assert_eq!((id, organization_id), (TEMPLATE, ORGANIZATION_ID));
            Ok(ResolvedCredentialTemplate {
                id: id.into(),
                organization_id,
                credential_type: DOCTYPE.into(),
                vct: None,
                doctype: Some(DOCTYPE.into()),
                status: "ACTIVE".into(),
            })
        }
    }

    fn native_fixture() -> (
        PresentationPolicy,
        EvaluatePresentationRequest,
        VerifiedFactsOrchestrator,
    ) {
        native_fixture_with_anchor(None)
    }

    fn native_fixture_with_anchor(
        anchor: Option<String>,
    ) -> (
        PresentationPolicy,
        EvaluatePresentationRequest,
        VerifiedFactsOrchestrator,
    ) {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        let response = STANDARD
            .decode(fixture["response_b64"].as_str().unwrap())
            .unwrap();
        let transcript = STANDARD
            .decode(fixture["transcript_b64"].as_str().unwrap())
            .unwrap();
        let certificate = fixture["certificate_pem"].as_str().unwrap().to_owned();
        // Pin the SHA-256 of the public fixture certificate independently of
        // the response under test, including when a foreign anchor is supplied.
        let issuer =
            "x509-sha256:2ecfe9bce0e09fbf4e28845856193fc67bb4e21188d5321912570dabab00a0bf".into();
        let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        let trust = Arc::new(MdocTrust {
            certificate: anchor.unwrap_or(certificate),
            issuer,
        });
        let certificate_policy =
            crate::certificate_policy::resolve(&trust.profile(POLICY_PROFILE_ID, ORGANIZATION_ID))
                .unwrap();
        let certificate_binding = crate::certificate_policy::binding(&certificate_policy).unwrap();
        let orchestrator = VerifiedFactsOrchestrator::with_clock(
            Arc::new(RustCredentialKernel),
            trust,
            Arc::new(Status {
                evidence: CredentialStatusEvidence {
                    checked_at_epoch_seconds: Some(now),
                    not_revoked: Some(true),
                    credential_status: Some("active".into()),
                    warnings: vec![],
                },
                calls: Mutex::new(vec![]),
            }),
            Arc::new(move || now),
        )
        .unwrap();
        let mut policy = policy();
        let requirement = &mut policy.credential_requirements[0];
        requirement.credential_template_id = TEMPLATE.into();
        requirement.credential_payload_format = "MDOC".into();
        requirement.requested_claims[0].claim_name = "given_name".into();
        requirement.requested_claims[0].constraints.clear();
        let id = requirement.id.to_string();
        let query = json!({"credentials":[{"id":id,"format":"mso_mdoc","meta":{"doctype_value":DOCTYPE},"claims":[{"path":[NAMESPACE,"given_name"],"intent_to_retain":false}]}]});
        let token = URL_SAFE_NO_PAD.encode(response);
        let request = EvaluatePresentationRequest {
            vp_token: json!(token),
            trust_profile_id: None,
            nonce: Some("fixture-nonce".into()),
            audience: Some("https://fixture-verifier.invalid".into()),
            context: serde_json::Map::from_iter([
                ("oid4vp_verifier_context".into(), json!(true)),
                ("replay_check_verified".into(), json!(true)),
                (
                    "oid4vp_client_id".into(),
                    json!("https://fixture-verifier.invalid"),
                ),
                (
                    "mdoc_session_transcript_b64url".into(),
                    json!(URL_SAFE_NO_PAD.encode(transcript)),
                ),
            ]),
            oid4vp_transport: Some(Oid4vpEvaluationTransportV1 {
                certificate_policy_bindings: vec![certificate_binding],
                credential_authority: None,
                query_kind: QueryKind::Dcql,
                query_digest: digest_query_document(&query).unwrap(),
                query_document: query,
                presentation_submission: None,
                vp_token_raw: json!({(id):[token]}).to_string(),
                verifier_client_id: "https://fixture-verifier.invalid".into(),
                request_nonce: "fixture-nonce".into(),
            }),
            trusted_internal_context: true,
        };
        (policy, request, orchestrator)
    }

    #[tokio::test]
    async fn signed_mdoc_dcql_reaches_flow_credential_authentication_projection() {
        // Tracing callsite interest is process-wide. Run this capture in a
        // fresh test process so parallel no-subscriber tests cannot race it.
        const CHILD: &str = "MARTY_MDOC_AUDIT_CAPTURE_CHILD";
        let child = std::env::var_os(CHILD);
        if child.is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "verification_tests::real_mdoc_dcql_projection::signed_mdoc_dcql_reaches_flow_credential_authentication_projection",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            assert!(stdout.contains("PINNED_MDOC_AUDIT_EVENT="), "{stdout}");
            print!("{stdout}");
            return;
        }
        assert_eq!(child.unwrap(), "1", "unexpected audit capture child marker");
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Capture(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        let (policy, request, verifier) = native_fixture();
        let material = verifier.verify_material(&policy, &request).await.unwrap();
        assert_eq!(
            material.policy_facts()["credentials"][0]["signature_verified"],
            true
        );
        let projected =
            crate::evaluate_verified_material_for_policy(material, &policy, &request).unwrap();
        assert_eq!(projected["result"], "passed", "{projected}");
        assert_eq!(projected["decision"], "allow", "{projected}");
        let credentials = projected["credential_results"].as_array().unwrap();
        assert!(!credentials.is_empty());
        assert!(
            credentials
                .iter()
                .all(|result| result["signature_valid"] == true),
            "{projected}"
        );
        assert_eq!(projected["verified_claims"]["given_name"], "Ada");
        let captured = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = captured
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| {
                event["fields"]["message"]
                    .as_str()
                    .is_some_and(|message| message.starts_with("mDoc verification binding "))
            })
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1);
        let message = events[0]["fields"]["message"].as_str().unwrap();
        assert!(message.contains(
            "issuer_signature_valid=True issuer_trusted=True device_authentication_valid=True"
        ));
        for private in [
            request.vp_token.as_str().unwrap(),
            "Ada",
            NAMESPACE,
            "fixture-nonce",
        ] {
            assert!(!message.contains(private));
        }
        // Consumed by the cross-language compatibility check against the
        // existing, unchanged Official harness audit parser.
        println!("PINNED_MDOC_AUDIT_EVENT={}", events[0]);
    }

    #[tokio::test]
    async fn mdoc_query_crypto_and_trust_mutations_cannot_project_authentication() {
        for mutation in [
            "doctype",
            "namespace",
            "undisclosed",
            "transcript",
            "signature",
            "anchor",
        ] {
            let foreign: Value = serde_json::from_str(include_str!(
                "../../../../contracts/presentation-mdoc-lifecycle-behavior.json"
            ))
            .unwrap();
            let anchor = (mutation == "anchor")
                .then(|| foreign["certificate_pem"].as_str().unwrap().to_owned());
            let (policy, mut request, verifier) = native_fixture_with_anchor(anchor);
            match mutation {
                "doctype" => {
                    request.oid4vp_transport.as_mut().unwrap().query_document["credentials"][0]
                        ["meta"]["doctype_value"] = json!("other.document")
                }
                "namespace" => {
                    request.oid4vp_transport.as_mut().unwrap().query_document["credentials"][0]
                        ["claims"][0]["path"][0] = json!("other.namespace")
                }
                "undisclosed" => {
                    request.oid4vp_transport.as_mut().unwrap().query_document["credentials"][0]
                        ["claims"][0]["path"][1] = json!("undisclosed")
                }
                "transcript" => {
                    let mut bytes = URL_SAFE_NO_PAD
                        .decode(
                            request.context["mdoc_session_transcript_b64url"]
                                .as_str()
                                .unwrap(),
                        )
                        .unwrap();
                    *bytes.last_mut().unwrap() ^= 1;
                    request.context["mdoc_session_transcript_b64url"] =
                        json!(URL_SAFE_NO_PAD.encode(bytes));
                }
                "signature" => {
                    let bytes = URL_SAFE_NO_PAD
                        .decode(request.vp_token.as_str().unwrap())
                        .unwrap();
                    let mut response: isomdl::definitions::device_response::DeviceResponse =
                        isomdl::cbor::from_slice(&bytes).unwrap();
                    let mut documents = response.documents.take().unwrap().into_inner();
                    documents[0].issuer_signed.issuer_auth.signature[0] ^= 1;
                    response.documents = Some(documents.try_into().unwrap());
                    let token = URL_SAFE_NO_PAD.encode(isomdl::cbor::to_vec(&response).unwrap());
                    request.vp_token = json!(token);
                    request.oid4vp_transport.as_mut().unwrap().vp_token_raw =
                        json!({(policy.credential_requirements[0].id.to_string()):[token]})
                            .to_string();
                }
                "anchor" => {}
                _ => unreachable!(),
            }
            let transport = request.oid4vp_transport.as_mut().unwrap();
            transport.query_digest = digest_query_document(&transport.query_document).unwrap();
            let material = verifier.verify_material(&policy, &request).await.unwrap();
            assert_ne!(
                material.policy_facts()["credentials"][0]["signature_verified"],
                true,
                "{mutation}"
            );
            let projected =
                crate::evaluate_verified_material_for_policy(material, &policy, &request).unwrap();
            assert_ne!(projected["decision"], "allow", "{mutation}");
            let credentials = projected["credential_results"].as_array().unwrap();
            assert!(
                !credentials
                    .iter()
                    .any(|result| result["signature_valid"] == true),
                "{mutation}"
            );
        }
    }
}

#[tokio::test]
async fn external_status_does_not_bypass_managed_revocation_or_hide_uncertainty() {
    let fixture = fixture();
    let vector = &fixture["valid_data_integrity"];
    let observation = |value, name: &str| CredentialStatusEvidence {
        checked_at_epoch_seconds: Some(1_787_240_300),
        not_revoked: value,
        credential_status: Some(name.into()),
        warnings: Vec::new(),
    };
    let cases = [
        (
            observation(None, "UNKNOWN"),
            observation(Some(true), "active"),
            false,
            false,
        ),
        (
            observation(Some(true), "VALID"),
            observation(Some(false), "revoked"),
            false,
            false,
        ),
        (
            observation(Some(true), "VALID"),
            observation(Some(false), "suspended"),
            false,
            false,
        ),
        (
            observation(Some(false), "REVOKED"),
            observation(Some(true), "active"),
            false,
            false,
        ),
        (
            observation(None, "UNKNOWN"),
            observation(Some(true), "active"),
            false,
            true,
        ),
        (
            observation(Some(true), "VALID"),
            CredentialStatusEvidence::default(),
            true,
            false,
        ),
        (
            observation(Some(true), "VALID"),
            observation(Some(false), "revoked"),
            false,
            true,
        ),
    ];
    for (external, managed, expected_valid, expires) in cases {
        let mut evidence: CredentialVerificationEvidence =
            serde_json::from_value(vector["kernel_evidence"].clone()).unwrap();
        evidence.status = external.clone();
        evidence.native_external_status = Some(external);
        evidence.external_status_valid_until_epoch_seconds = Some(if expires {
            1_787_240_300
        } else {
            1_787_240_600
        });
        let status = Arc::new(Status {
            evidence: managed,
            calls: Mutex::new(Vec::new()),
        });
        let orchestrator = VerifiedFactsOrchestrator::with_clock(
            Arc::new(Kernel {
                evidence: Mutex::new(evidence),
                calls: Mutex::new(Vec::new()),
            }),
            Arc::new(Trust {
                template_vct: None,
                evidence: serde_json::from_value(vector["trust_evidence"].clone()).unwrap(),
                fail_load: false,
                profile_organization_id: None,
                profile_document: Some(json!({"verification_policy_set_id": Uuid::from_u128(90), "deny_revoked_for_test": true})),
                loads: Mutex::new(Vec::new()),
            }),
            status.clone(),
            Arc::new(|| 1_787_240_300),
        )
        .unwrap();
        let request = crate::EvaluatePresentationRequest {
            vp_token: vector["vp_token"].clone(),
            trust_profile_id: Some(POLICY_PROFILE_ID.to_string()),
            nonce: Some("nonce-1".into()),
            audience: Some("verifier-1".into()),
            context: serde_json::Map::new(),
            oid4vp_transport: None,
            trusted_internal_context: false,
        };
        let mut selected_policy = policy();
        selected_policy.freshness = None;
        let facts = orchestrator
            .verify(&selected_policy, &request)
            .await
            .unwrap();
        assert_eq!(
            status.calls.lock().unwrap().len(),
            1,
            "managed lookup must run"
        );
        assert_eq!(
            facts["credentials"][0]["not_revoked"] == json!(true),
            expected_valid
        );
        if facts["credentials"][0]["not_revoked"] == json!(false) {
            assert_eq!(
                facts["credentials"][0]["external_authorization"]["allowed"], false,
                "linked Cedar must observe the same combined revocation"
            );
        }
        if status.evidence.not_revoked == Some(false) {
            assert_eq!(facts["credentials"][0]["not_revoked"], false);
        }
    }
}
