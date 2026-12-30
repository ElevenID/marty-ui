use super::*;
use std::{
    collections::BTreeMap,
    str::FromStr,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use axum::{body::Body, http::Request, response::IntoResponse};
use mmf_security::{SecurityError, TenantMembership, TenantMembershipProvider};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use time::Duration;
use tower::ServiceExt;

use crate::{
    create_definition_record, parse_request, CredentialClaimReference, CredentialTemplateProvider,
    CredentialTemplateReference, DefinitionStatus, FlowReference, FlowReferenceKind,
    FlowReferenceProvider, PostgresFlowRepository, PresentationEvaluationRequest,
    PresentationEvaluationResult, PresentationPolicyProvider, PresentationPolicyReference,
    SigningIdentityProvider, SigningRequest, SigningResult,
};

use crate::test_flow_schema as flow_schema;

const ORG: &str = "org-1";
const APP: &str = "credential-login";
const ISSUER: &str = "did:web:verifier.example";
const CALLBACK: &str = "https://auth.example/callback?nonce=login-pending-1234";
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct Ports {
    policy: Mutex<PresentationPolicyReference>,
    template: Mutex<CredentialTemplateReference>,
    wallet_formats: Mutex<Vec<String>>,
    identity: Mutex<SigningIdentity>,
}

impl Ports {
    fn new() -> Self {
        Self {
            policy: Mutex::new(PresentationPolicyReference {
                certificate_policy_bindings: Vec::new(),
                id: "policy-1".into(),
                organization_id: ORG.into(),
                status: "active".into(),
                policy_revision: marty_oid4vp_contract::FrozenPolicyIdentity {
                    id: "policy-1".into(),
                    version: 1,
                    content_digest: format!("sha256:{}", "a".repeat(64)),
                },
                holder_binding_required: true,
                prerequisite_evidence_profile: None,
                credential_authority: None,
                alternative_requirements: Vec::new(),
                credential_requirements: vec![json!({
                    "id":"member", "credential_template_id":"template-1", "required":true,
                    "requested_claims":[{"claim_name":"sub","required":true,"accept_derived":false,"predicate_spec":null}]
                })],
            }),
            template: Mutex::new(CredentialTemplateReference {
                id: "template-1".into(),
                organization_id: ORG.into(),
                status: "active".into(),
                credential_type: "MemberCredential".into(),
                vct: "https://credentials.example/member".into(),
                doctype: String::new(),
                supported_formats: vec!["dc+sd-jwt".into()],
                claims: vec![CredentialClaimReference {
                    name: "sub".into(),
                    display_name: "Organization principal".into(),
                    description: String::new(),
                    required: true,
                    mdoc_namespace: String::new(),
                    mdoc_element_identifier: String::new(),
                }],
                issuer_did: "did:web:issuer.example".into(),
                credential_format: "dc+sd-jwt".into(),
                jwt_vc_profile: None,
                issuance_protocol: "OID4VCI_PRE_AUTH".into(),
                wallet_configurations: vec![],
                issuer_algorithm: Some("ES256".into()),
            }),
            wallet_formats: Mutex::new(vec!["dc+sd-jwt".into()]),
            identity: Mutex::new(SigningIdentity {
                organization_id: ORG.into(),
                issuer_did: ISSUER.into(),
                verification_method_id: format!("{ISSUER}#request"),
                signing_key_reference: "managed-request-key".into(),
                // Public P-256 generator coordinates; start resolves identity
                // without creating or using a test private key.
                public_jwk: BTreeMap::from([
                    ("kty".into(), json!("EC")),
                    ("crv".into(), json!("P-256")),
                    (
                        "x".into(),
                        json!("axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY"),
                    ),
                    (
                        "y".into(),
                        json!("T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"),
                    ),
                ]),
                key_purpose: REQUEST_PURPOSE.into(),
                credential_format: REQUEST_FORMAT.into(),
                algorithm: REQUEST_ALGORITHM.into(),
            }),
        }
    }
}

#[async_trait]
impl PresentationPolicyProvider for Ports {
    async fn get_policy(&self, id: &str) -> Result<PresentationPolicyReference, FlowProviderError> {
        assert_eq!(id, "policy-1");
        Ok(self.policy.lock().unwrap().clone())
    }
    async fn evaluate(
        &self,
        _: &PresentationEvaluationRequest,
    ) -> Result<PresentationEvaluationResult, FlowProviderError> {
        unreachable!("application admission never substitutes policy evaluation")
    }
}

#[async_trait]
impl CredentialTemplateProvider for Ports {
    async fn get_template(
        &self,
        id: &str,
    ) -> Result<CredentialTemplateReference, FlowProviderError> {
        assert_eq!(id, "template-1");
        Ok(self.template.lock().unwrap().clone())
    }
    async fn wallet_formats(
        &self,
        organization_id: &str,
    ) -> Result<Vec<String>, FlowProviderError> {
        assert_eq!(organization_id, ORG);
        Ok(self.wallet_formats.lock().unwrap().clone())
    }
}

#[async_trait]
impl SigningIdentityProvider for Ports {
    async fn resolve(
        &self,
        _: &str,
        issuer_did: &str,
        purpose: &str,
        format: &str,
        _: Option<&str>,
    ) -> Result<SigningIdentity, FlowProviderError> {
        let mut identity = self.identity.lock().unwrap().clone();
        if issuer_did == "did:web:issuer.example" {
            identity.issuer_did = issuer_did.into();
            identity.verification_method_id = format!("{issuer_did}#issuer");
            identity.key_purpose = purpose.into();
            identity.credential_format = format.into();
        }
        Ok(identity)
    }
    async fn sign(&self, _: &SigningRequest) -> Result<SigningResult, FlowProviderError> {
        unreachable!("request-uri admission does not sign the wallet request")
    }
}

#[async_trait]
impl FlowReferenceProvider for Ports {
    async fn resolve(
        &self,
        kind: FlowReferenceKind,
        id: &str,
        principal: &str,
        organization: &str,
    ) -> Result<FlowReference, FlowProviderError> {
        assert_eq!(principal, "operator");
        assert_eq!(organization, ORG);
        Ok(FlowReference {
            kind,
            id: id.into(),
            organization_id: Some(ORG.into()),
            status: "active".into(),
            system_owned: false,
        })
    }
}

#[async_trait]
impl TenantMembershipProvider for Ports {
    async fn membership(
        &self,
        principal_id: &str,
        tenant_id: &str,
    ) -> Result<Option<TenantMembership>, SecurityError> {
        Ok(
            (principal_id == "operator" && tenant_id == ORG).then(|| TenantMembership {
                principal_id: principal_id.into(),
                tenant_id: tenant_id.into(),
                status: "active".into(),
                role_names: ["member".into()].into(),
                permissions: [
                    "flow-definition:view".into(),
                    "flow-definition:activate".into(),
                ]
                .into(),
                is_owner: false,
            }),
        )
    }
}

struct Fixture {
    providers: FlowProviderRegistry,
    ports: Arc<Ports>,
    definition: FlowDefinitionRecord,
    binding: ApplicationFlowBinding,
}

impl Fixture {
    async fn new() -> Self {
        // PostgreSQL timestamps use microsecond precision.
        let now = marty_service_contracts::utc_timestamp::from_unix_micros(
            marty_service_contracts::utc_timestamp::unix_micros(time::OffsetDateTime::now_utc()),
        )
        .unwrap();
        let mut definition = create_definition_record(parse_request(json!({
            "organization_id":ORG, "name":"Managed member login", "flow_type":"oid4vp_presentation", "presentation_policy_id":"policy-1"
        })).unwrap(), now).unwrap();
        definition.status = DefinitionStatus::Active;
        let ports = Arc::new(Ports::new());
        let providers = FlowProviderRegistry {
            presentation_policy: Some(ports.clone()),
            credential_template: Some(ports.clone()),
            signing_identity: Some(ports.clone()),
            reference_catalog: Some(ports.clone()),
            tenant_membership: Some(ports.clone()),
            ..Default::default()
        };
        let dependencies = resolve_dependencies(&providers, ORG, "policy-1", ISSUER)
            .await
            .unwrap();
        let binding = ApplicationFlowBinding {
            organization_id: ORG.into(),
            application_id: APP.into(),
            definition: VerificationDefinitionBinding {
                organization_id: ORG.into(),
                definition_id: definition.id.clone(),
                version: definition.version,
            },
            issuer_did: ISSUER.into(),
            oidc: None,
            policy_configuration_digest: dependencies
                .resolved
                .policy
                .policy_revision
                .content_digest,
            account_policy: EXISTING_PRINCIPAL_SUBJECT.into(),
            enabled: true,
            revision: 1,
            updated_at: now,
            definition_snapshot: definition.clone(),
            dependency_configuration_digest: dependencies.digest,
            composition_definition_snapshot: None,
        };
        Self {
            providers,
            ports,
            definition,
            binding,
        }
    }

    async fn prepare(&self) -> Result<PreparedBoundVerification, ApplicationFlowBindingError> {
        self.prepare_for(&self.binding, APP, "login-pending-1234")
            .await
    }

    async fn prepare_for(
        &self,
        binding: &ApplicationFlowBinding,
        application_id: &str,
        pending: &str,
    ) -> Result<PreparedBoundVerification, ApplicationFlowBindingError> {
        prepare_bound_verification(
            &self.providers,
            &callbacks(),
            binding.clone(),
            &self.definition,
            ORG,
            application_id,
            CALLBACK,
            pending,
            &VerificationStartOptions::default(),
            VerificationStartContext {
                public_base_url: "https://gateway.example",
                allow_http_loopback: false,
                principal_id: crate::AUTH_WORKLOAD_IDENTITY,
                now: time::OffsetDateTime::now_utc(),
            },
        )
        .await
    }
}

fn callbacks() -> WebhookDestinationRegistry {
    WebhookDestinationRegistry::parse("org-1|https://auth.example/callback?nonce=__MARTY_TOKEN__")
        .unwrap()
}

fn update(binding: &ApplicationFlowBinding, enabled: bool) -> UpdateApplicationFlowBinding {
    UpdateApplicationFlowBinding {
        organization_id: binding.organization_id.clone(),
        flow_definition_id: binding.definition.definition_id.clone(),
        flow_definition_version: binding.definition.version,
        issuer_did: binding.issuer_did.clone(),
        oidc: binding.oidc.clone(),
        account_policy: binding.account_policy.clone(),
        enabled,
        expected_revision: binding.revision,
    }
}

#[test]
fn application_key_and_management_contract_are_unambiguous() {
    for key in ["credential-login", "application_1", "9.app"] {
        assert!(valid_application_id(key));
    }
    for key in ["", "Credential-login", "../app", "a/b", "a b", "-app", "Ã¥"] {
        assert!(!valid_application_id(key));
    }
    assert!(!valid_application_id(&"a".repeat(65)));
    let mut input = json!({"organization_id":ORG,"flow_definition_id":"flow-1","flow_definition_version":1,
        "issuer_did":ISSUER,"account_policy":EXISTING_PRINCIPAL_SUBJECT,"enabled":true,"expected_revision":0});
    assert!(serde_json::from_value::<UpdateApplicationFlowBinding>(input.clone()).is_ok());
    input["presentation_policy_id"] = json!("caller-override");
    assert!(serde_json::from_value::<UpdateApplicationFlowBinding>(input).is_err());
}

#[tokio::test]
async fn managed_start_reuses_canonical_policy_and_request_snapshot() {
    let fixture = Fixture::new().await;
    let prepared = fixture.prepare().await.unwrap();
    let instance = &prepared.verification.instance;
    assert_eq!(instance.flow_definition_id, fixture.definition.id);
    assert_eq!(instance.context["presentation_policy_id"], "policy-1");
    assert_eq!(instance.context["callback_url"], CALLBACK);
    assert_eq!(
        instance.external_reference.as_deref(),
        Some("login-pending-1234")
    );
    assert_eq!(
        instance.context[APPLICATION_BINDING_CONTEXT]["definition"]["version"],
        1
    );
    assert_eq!(
        instance.context["_marty_verification_definition"]["binding"]["definition_id"],
        fixture.definition.id
    );
    assert_eq!(
        instance.context["_marty_verification_principal_id"],
        crate::AUTH_WORKLOAD_IDENTITY
    );
    let wallet_uri = url::Url::parse(&prepared.verification.response.request_uri).unwrap();
    assert_eq!(wallet_uri.scheme(), "openid4vp");
    let request_uris: Vec<_> = wallet_uri
        .query_pairs()
        .filter(|(name, _)| name == "request_uri")
        .map(|(_, value)| value.into_owned())
        .collect();
    assert_eq!(
        request_uris,
        [format!(
            "https://gateway.example/v1/flows/instances/{}/request",
            instance.id
        )]
    );
    let request_uri = url::Url::parse(&request_uris[0]).unwrap();
    assert_eq!(
        request_uri.origin().ascii_serialization(),
        "https://gateway.example"
    );
    assert!(prepared
        .verification
        .response
        .qr_code_data
        .starts_with("openid4vp://authorize?"));
    assert_eq!(instance.step_history.len(), 2);
    assert!(crate::public_context(&instance.context)
        .get(APPLICATION_BINDING_CONTEXT)
        .is_none());
    let public = serde_json::to_value(&fixture.binding).unwrap();
    assert!(public.get("definition_snapshot").is_none());
    assert!(public.get("dependency_configuration_digest").is_none());
    crate::defined_verification::validate_defined_configuration(&fixture.providers, instance)
        .await
        .unwrap();
    // Standard policy support does not require an unrelated SD-JWT prerequisite profile.
    assert!(fixture
        .ports
        .policy
        .lock()
        .unwrap()
        .prerequisite_evidence_profile
        .is_none());
}

#[tokio::test]
async fn managed_login_requires_holder_binding_at_configuration_and_admission() {
    let fixture = Fixture::new().await;
    fixture.ports.policy.lock().unwrap().holder_binding_required = false;
    assert!(matches!(
        resolve_dependencies(&fixture.providers, ORG, "policy-1", ISSUER).await,
        Err(ApplicationFlowBindingError::HolderProofRequired)
    ));
    assert!(matches!(
        fixture.prepare().await,
        Err(ApplicationFlowBindingError::HolderProofRequired)
    ));
    assert_eq!(
        binding_http_error(ApplicationFlowBindingError::HolderProofRequired)
            .into_response()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn type_only_jwt_profiles_require_an_owner_qualified_subject_projection() {
    use marty_oid4vp_contract::jwt_vc_profile::{policy_credential_format, JwtVcSecuringProfile};
    for profile in [
        JwtVcSecuringProfile::MartyNestedVc2JwtV1,
        JwtVcSecuringProfile::W3cVc2Jose2026V1,
    ] {
        let fixture = Fixture::new().await;
        fixture.ports.policy.lock().unwrap().credential_requirements = vec![json!({
            "id":"00000000-0000-0000-0000-000000000005", "credential_template_id":"template-1", "required":true,
            "credential_payload_format":policy_credential_format(profile), "expected_securing_profile":profile, "requested_claims":[]
        })];
        {
            let mut template = fixture.ports.template.lock().unwrap();
            template.credential_type = "OpenBadgeCredential".into();
            template.vct.clear();
            template.claims.clear();
            template.supported_formats = vec![policy_credential_format(profile).into()];
            let direct = profile == JwtVcSecuringProfile::W3cVc2Jose2026V1;
            template.credential_format = if direct { "vc_jwt_direct_v1" } else { "jwt_vc" }.into();
            template.jwt_vc_profile =
                direct.then(|| marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(300).unwrap());
        }
        assert!(matches!(
            resolve_dependencies(&fixture.providers, ORG, "policy-1", ISSUER).await,
            Err(ApplicationFlowBindingError::SubjectRequired)
        ));
        assert!(matches!(
            fixture.prepare().await,
            Err(ApplicationFlowBindingError::SubjectRequired)
        ));
    }
}

#[tokio::test]
async fn standard_holder_bound_open_badge_with_required_local_subject_can_start() {
    let mut fixture = Fixture::new().await;
    {
        let mut policy = fixture.ports.policy.lock().unwrap();
        policy.credential_requirements =
            vec![serde_json::to_value(qualified_open_badge_requirement()).unwrap()];
        let mut template = fixture.ports.template.lock().unwrap();
        // Match the deployed owner's OpenBadge projection: the template
        // adapter exposes VC_JWT while the wallet registry exposes jwt_vc.
        template.credential_type = "open_badge".into();
        template.credential_format = "jwt_vc".into();
        template.supported_formats = vec!["VC_JWT".into()];
        template.vct.clear();
        *fixture.ports.wallet_formats.lock().unwrap() = vec!["jwt_vc".into()];
    }
    let dependencies = resolve_dependencies(&fixture.providers, ORG, "policy-1", ISSUER)
        .await
        .unwrap();
    fixture.binding.dependency_configuration_digest = dependencies.digest;
    let prepared = fixture.prepare().await.unwrap();
    let frozen = crate::presentation_request::load_frozen_flow_presentation_request(
        &prepared.verification.instance,
    )
    .unwrap();
    assert!(frozen
        .presentation_definition
        .to_string()
        .contains("OpenBadgeCredential"));
    assert!(frozen.presentation_definition.to_string().contains("sub"));
    assert_eq!(frozen.dcql_query["credentials"][0]["format"], "jwt_vc_json");
    assert_eq!(
        frozen.dcql_query["credentials"][0]["claims"][0]["path"],
        json!(["sub"])
    );
    assert!(
        frozen.credential_authority.is_none(),
        "standard OpenBadge uses the Policy owner's live trust evaluation"
    );
    assert_eq!(
        prepared.verification.instance.context["trust_profile_id"],
        serde_json::Value::Null
    );
    crate::defined_verification::validate_defined_configuration(
        &fixture.providers,
        &prepared.verification.instance,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_jwt_alias_translation_never_admits_direct_or_unknown_capabilities() {
    for formats in [
        vec!["VC_JWT_DIRECT_V1"],
        vec!["application/vc+jwt"],
        vec!["unknown"],
        vec!["VC_JWT", "VC_JWT_DIRECT_V1"],
    ] {
        let fixture = Fixture::new().await;
        {
            let mut template = fixture.ports.template.lock().unwrap();
            template.credential_format = "jwt_vc".into();
            template.supported_formats = formats.iter().map(|format| (*format).into()).collect();
            *fixture.ports.wallet_formats.lock().unwrap() = vec!["jwt_vc".into()];
        }
        assert!(
            resolve_dependencies(&fixture.providers, ORG, "policy-1", ISSUER)
                .await
                .is_err(),
            "{formats:?} must not become a legacy JWT capability"
        );
    }
}

fn qualified_open_badge_requirement() -> marty_presentation_policy::CredentialRequirement {
    let mut policy = marty_presentation_policy::built_in_presentation_policies(uuid::Uuid::nil())
        .into_iter()
        .find(|policy| policy.name == "OpenBadgeLogin")
        .unwrap();
    let mut requirement = policy.credential_requirements.remove(0);
    requirement.credential_template_id = "template-1".into();
    // This is an operator-qualified replacement, not an automatic migration
    // of the existing email-based seed.
    let subject = &mut requirement.requested_claims[0];
    subject.claim_name = "sub".into();
    subject.display_name = "Organization principal".into();
    subject.description = Some("Issuer-signed existing organization principal".into());
    subject.required = true;
    requirement
}

#[tokio::test]
async fn managed_subject_projection_matches_actual_policy_owner_serialization() {
    use marty_presentation_policy::CredentialRequirement;

    let requirement = serde_json::to_value(qualified_open_badge_requirement()).unwrap();
    assert!(requirement.get("expected_securing_profile").is_none());
    assert_eq!(requirement["requested_claims"][0]["accept_derived"], false);
    assert_eq!(
        requirement["requested_claims"][0]["predicate_spec"],
        serde_json::Value::Null
    );
    assert!(serde_json::from_value::<CredentialRequirement>(requirement.clone()).is_ok());

    let fixture = Fixture::new().await;
    let mut resolved = crate::presentation_request::resolve_flow_presentation_policy(
        &fixture.providers,
        "policy-1",
        ORG,
    )
    .await
    .unwrap();
    resolved.requirements[0].0 = requirement.clone();
    require_principal_projection(&resolved).unwrap();

    for (pointer, field) in [
        ("", "expected_securing_profile"),
        ("", "required"),
        ("/requested_claims/0", "required"),
        ("/requested_claims/0", "accept_derived"),
    ] {
        for absent in [false, true] {
            if absent && field == "expected_securing_profile" {
                continue; // The owner deliberately serializes None as omission.
            }
            let mut malformed = requirement.clone();
            let object = malformed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap();
            if absent {
                object.remove(field);
            } else {
                object.insert(field.into(), serde_json::Value::Null);
            }
            assert!(
                serde_json::from_value::<CredentialRequirement>(malformed.clone()).is_err(),
                "owner must reject {pointer}/{field}, absent={absent}"
            );
            resolved.requirements[0].0 = malformed;
            assert!(
                matches!(
                    require_principal_projection(&resolved),
                    Err(ApplicationFlowBindingError::SubjectRequired)
                ),
                "managed admission must reject {pointer}/{field}, absent={absent}"
            );
        }
    }
}

#[tokio::test]
async fn absent_optional_or_ambiguous_principal_projection_cannot_activate() {
    for mutation in [
        "missing",
        "optional-claim",
        "optional-credential",
        "derived-sub",
        "predicate-sub",
        "duplicate-claim",
        "multiple-credentials",
    ] {
        let fixture = Fixture::new().await;
        {
            let mut policy = fixture.ports.policy.lock().unwrap();
            match mutation {
                "missing" => {
                    policy.credential_requirements[0]["requested_claims"][0]["claim_name"] =
                        json!("email")
                }
                "optional-claim" => {
                    policy.credential_requirements[0]["requested_claims"][0]["required"] =
                        json!(false)
                }
                "optional-credential" => {
                    policy.credential_requirements[0]["required"] = json!(false)
                }
                "derived-sub" => {
                    policy.credential_requirements[0]["requested_claims"][0]["accept_derived"] =
                        json!(true)
                }
                "predicate-sub" => {
                    policy.credential_requirements[0]["requested_claims"][0]["predicate_spec"] =
                        json!({"operator":"eq","value":"redacted"})
                }
                "duplicate-claim" => {
                    policy.credential_requirements[0]["requested_claims"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"claim_name":"sub","required":true}));
                }
                _ => {
                    let second = policy.credential_requirements[0].clone();
                    policy.credential_requirements.push(second);
                }
            }
        }
        assert!(
            matches!(
                resolve_dependencies(&fixture.providers, ORG, "policy-1", ISSUER).await,
                Err(ApplicationFlowBindingError::SubjectRequired)
            ),
            "{mutation}"
        );
        assert!(fixture.prepare().await.is_err(), "{mutation}");
    }
}

#[tokio::test]
async fn selection_rejects_disabled_cross_tenant_stale_and_same_version_edits() {
    let fixture = Fixture::new().await;
    assert!(fixture
        .binding
        .validate_selection("other-org", APP, &fixture.definition)
        .is_err());
    assert!(fixture
        .binding
        .validate_selection(ORG, "other-app", &fixture.definition)
        .is_err());
    let mut disabled = fixture.binding.clone();
    disabled.enabled = false;
    assert!(disabled
        .validate_selection(ORG, APP, &fixture.definition)
        .is_err());
    for change in ["tenant", "version", "paused", "same-version"] {
        let mut definition = fixture.definition.clone();
        match change {
            "tenant" => definition.organization_id = "other-org".into(),
            "version" => definition.version += 1,
            "paused" => definition.status = DefinitionStatus::Paused,
            _ => definition.name = "Edited without incrementing version".into(),
        }
        assert!(
            fixture
                .binding
                .validate_selection(ORG, APP, &definition)
                .is_err(),
            "{change}"
        );
    }
    let mut policy = fixture.binding.clone();
    policy.account_policy = "email_jit".into();
    assert!(policy
        .validate_selection(ORG, APP, &fixture.definition)
        .is_err());
}

#[tokio::test]
async fn admission_and_existing_session_reject_changed_policy_template_or_signer() {
    for change in ["policy", "template", "signer"] {
        let fixture = Fixture::new().await;
        let prepared = fixture.prepare().await.unwrap();
        match change {
            "policy" => {
                fixture
                    .ports
                    .policy
                    .lock()
                    .unwrap()
                    .policy_revision
                    .content_digest = format!("sha256:{}", "b".repeat(64))
            }
            "template" => {
                fixture.ports.template.lock().unwrap().claims[0].description =
                    "Changed after binding".into()
            }
            _ => {
                fixture.ports.identity.lock().unwrap().signing_key_reference = "rotated-key".into()
            }
        }
        assert!(fixture.prepare().await.is_err(), "{change} at admission");
        assert!(
            crate::defined_verification::validate_defined_configuration(
                &fixture.providers,
                &prepared.verification.instance
            )
            .await
            .is_err(),
            "{change} after admission"
        );
    }
}

#[tokio::test]
async fn admission_rejects_paused_or_cross_tenant_owner_dependencies() {
    for change in [
        "paused-policy",
        "cross-policy",
        "paused-template",
        "cross-template",
        "cross-signer",
    ] {
        let fixture = Fixture::new().await;
        match change {
            "paused-policy" => fixture.ports.policy.lock().unwrap().status = "suspended".into(),
            "cross-policy" => {
                fixture.ports.policy.lock().unwrap().organization_id = "other-org".into()
            }
            "paused-template" => fixture.ports.template.lock().unwrap().status = "archived".into(),
            "cross-template" => {
                fixture.ports.template.lock().unwrap().organization_id = "other-org".into()
            }
            _ => fixture.ports.identity.lock().unwrap().organization_id = "other-org".into(),
        }
        assert!(fixture.prepare().await.is_err(), "{change}");
    }
}

#[tokio::test]
async fn unsupported_actions_and_definition_dependencies_cannot_be_silently_skipped() {
    for change in ["custom", "hook", "precondition", "deployment", "trust"] {
        let mut fixture = Fixture::new().await;
        match change {
            "custom" => {
                fixture.definition.extension = Some(json!({"action":"custom_login_complete"}))
            }
            "hook" => {
                fixture.definition.hooks.insert(
                    "completed".into(),
                    vec![json!({"url":"https://custom.example"})],
                );
            }
            "precondition" => fixture
                .definition
                .preconditions
                .push("organization_membership_active".into()),
            "deployment" => fixture.definition.deployment_profile_id = Some("deployment-1".into()),
            _ => fixture.definition.trust_profile_id = Some("unrepresented-trust".into()),
        }
        fixture.binding.definition_snapshot = fixture.definition.clone();
        assert!(fixture.prepare().await.is_err(), "{change}");
    }
    let response =
        binding_http_error(ApplicationFlowBindingError::UnsupportedDependencies).into_response();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn callback_destination_and_pending_reference_are_required() {
    let fixture = Fixture::new().await;
    for (callback, external_reference) in [
        ("https://attacker.example/collect", "pending-1"),
        (
            "https://auth.example/other?nonce=login-pending-1234",
            "pending-1",
        ),
        (CALLBACK, ""),
    ] {
        assert!(prepare_bound_verification(
            &fixture.providers,
            &callbacks(),
            fixture.binding.clone(),
            &fixture.definition,
            ORG,
            APP,
            callback,
            external_reference,
            &VerificationStartOptions::default(),
            VerificationStartContext {
                public_base_url: "https://gateway.example",
                allow_http_loopback: false,
                principal_id: crate::AUTH_WORKLOAD_IDENTITY,
                now: time::OffsetDateTime::now_utc()
            }
        )
        .await
        .is_err());
    }
}

#[tokio::test]
async fn disabling_stale_configuration_retains_its_exact_pin_and_uses_revision() {
    let fixture = Fixture::new().await;
    let input = update(&fixture.binding, false);
    let disabled = fixture
        .binding
        .clone()
        .disabled_revision(&input, time::OffsetDateTime::now_utc())
        .unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.revision, fixture.binding.revision + 1);
    assert_eq!(
        disabled.definition_snapshot,
        fixture.binding.definition_snapshot
    );
    assert_eq!(
        disabled.dependency_configuration_digest,
        fixture.binding.dependency_configuration_digest
    );
    let mut stale = input.clone();
    stale.expected_revision = 0;
    assert!(fixture
        .binding
        .clone()
        .disabled_revision(&stale, time::OffsetDateTime::now_utc())
        .is_err());
    let mut changed = input;
    changed.flow_definition_id = "replacement".into();
    assert!(fixture
        .binding
        .disabled_revision(&changed, time::OffsetDateTime::now_utc())
        .is_err());
}

fn state(repository: PostgresFlowRepository, providers: FlowProviderRegistry) -> FlowHttpState {
    FlowHttpState {
        service_authenticator: Some(Arc::new(
            mmf_security::ServiceTokenAuthenticator::new(Some(TOKEN.into()), true).unwrap(),
        )),
        issuance_prerequisite_authenticator: None,
        repository,
        providers: Arc::new(providers),
        public_base_url: "https://gateway.example".into(),
        verification: Default::default(),
        application_approval: Default::default(),
    }
}

#[tokio::test]
async fn management_requires_gateway_service_and_exact_single_tenant_before_database_access() {
    let repository = PostgresFlowRepository::new(
        PgPoolOptions::new()
            .connect_lazy("postgres://localhost:1/unreachable")
            .unwrap(),
    );
    let router =
        application_binding_routes().with_state(state(repository, FlowProviderRegistry::default()));
    for (service, tenant, duplicate, expected) in [
        (None, Some(ORG), false, StatusCode::UNAUTHORIZED),
        (Some("wrong"), Some(ORG), false, StatusCode::UNAUTHORIZED),
        (Some(TOKEN), None, false, StatusCode::FORBIDDEN),
        (Some(TOKEN), Some("other-org"), false, StatusCode::FORBIDDEN),
        (Some(TOKEN), Some(ORG), true, StatusCode::FORBIDDEN),
    ] {
        let mut request = Request::builder().uri(format!(
            "/v1/flows/application-bindings/{APP}?organization_id={ORG}"
        ));
        if let Some(service) = service {
            request = request.header("x-service-token", service);
        }
        if let Some(tenant) = tenant {
            request = request.header("x-organization-id", tenant);
        }
        if duplicate {
            request = request.header("x-organization-id", ORG);
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

async fn reset_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql("DROP SCHEMA IF EXISTS flow_service CASCADE; DROP SCHEMA IF EXISTS deployment_profile_service CASCADE;
        CREATE SCHEMA deployment_profile_service;
        CREATE TABLE deployment_profile_service.deployment_profiles (
          id text PRIMARY KEY, organization_id text NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', enabled_flow_ids jsonb NOT NULL DEFAULT '[]'::jsonb
        );").execute(pool).await?;
    Ok(())
}

#[tokio::test]
async fn postgres_binding_compare_and_swap_and_guarded_start_are_atomic() -> TestResult {
    let Ok(database_url) = std::env::var("FLOW_POSTGRES_TEST_URL") else {
        eprintln!("FLOW_POSTGRES_TEST_URL is not configured; application-binding PostgreSQL contract skipped");
        return Ok(());
    };
    let options = PgConnectOptions::from_str(&database_url)?;
    assert!(matches!(options.get_host(), "127.0.0.1" | "localhost"));
    assert_eq!(options.get_database(), Some("marty_atomic_test"));
    let _schema_lock = flow_schema::lock_shared_test_schemas(&options).await?;
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect_with(options)
        .await?;
    reset_schema(&pool).await?;
    crate::migrate_flow_schema(&pool).await?;
    crate::validate_flow_schema(&pool).await?;
    let repository = PostgresFlowRepository::new(pool.clone());
    let mut fixture = Fixture::new().await;
    repository.save_definition(&fixture.definition).await?;
    assert!(repository
        .application_flow_binding(ORG, APP)
        .await?
        .is_none());
    let (left, right) = tokio::join!(
        repository.save_application_flow_binding(&fixture.binding, 0),
        repository.save_application_flow_binding(&fixture.binding, 0)
    );
    assert_ne!(
        left?, right?,
        "exactly one creator wins the organization/application slot"
    );
    fixture.binding = repository
        .application_flow_binding(ORG, APP)
        .await?
        .unwrap();
    assert!(repository
        .application_flow_binding("other-org", APP)
        .await?
        .is_none());
    let prepared = fixture.prepare().await?;
    assert!(repository
        .save_started_instance(&prepared.verification.instance, None)
        .await
        .is_err());
    assert!(
        !repository
            .save_instance(&prepared.verification.instance)
            .await?,
        "generic persistence cannot manufacture an admitted application session"
    );
    assert!(repository.save_bound_verification_start(&prepared).await?);
    let stored = repository
        .instance(&prepared.verification.instance.id)
        .await?
        .unwrap();
    let mut stripped = stored.clone();
    stripped
        .context
        .as_object_mut()
        .unwrap()
        .remove(APPLICATION_BINDING_CONTEXT);
    assert!(
        !repository.save_instance(&stripped).await?,
        "generic persistence cannot erase admission"
    );

    // Revocation racing a prepared start wins before publication. Holding the
    // binding lock makes the waiting start observe the committed new revision.
    let mut second = fixture.binding.clone();
    second.application_id = "second-login".into();
    assert!(repository.save_application_flow_binding(&second, 0).await?);
    let second = repository
        .application_flow_binding(ORG, &second.application_id)
        .await?
        .expect("second application binding must exist");
    assert!(fixture
        .prepare_for(&second, APP, "login-pending-mismatch")
        .await
        .is_err());
    let pending = fixture.prepare().await?;
    let pending_id = pending.verification.instance.id.clone();
    let mut change = pool.begin().await?;
    sqlx::query("UPDATE flow_service.application_flow_bindings SET enabled=false, revision=revision+1 WHERE organization_id=$1 AND application_id=$2")
        .bind(ORG).bind(APP).execute(&mut *change).await?;
    let starter = repository.clone();
    let mut waiting =
        tokio::spawn(async move { starter.save_bound_verification_start(&pending).await });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(40), &mut waiting)
            .await
            .is_err()
    );
    change.commit().await?;
    assert!(waiting.await?.is_err());
    assert!(repository.instance(&pending_id).await?.is_none());
    assert!(
        !repository
            .save_application_flow_binding(&fixture.binding, 0)
            .await?
    );

    // Disabling the first application must preserve its admitted snapshot and
    // let another application using the same definition start independently.
    let remaining = fixture
        .prepare_for(&second, &second.application_id, "login-pending-second")
        .await?;
    assert!(repository.save_bound_verification_start(&remaining).await?);
    let second_instance = repository
        .instance(&remaining.verification.instance.id)
        .await?
        .unwrap();
    let first_instance = repository.instance(&stored.id).await?.unwrap();
    assert_ne!(first_instance.id, second_instance.id);
    assert_eq!(
        first_instance.flow_definition_id,
        second_instance.flow_definition_id
    );
    assert_eq!(
        first_instance.context[APPLICATION_BINDING_CONTEXT],
        stored.context[APPLICATION_BINDING_CONTEXT]
    );
    assert_eq!(
        first_instance.context[APPLICATION_BINDING_CONTEXT]["application_id"],
        APP
    );
    assert_eq!(
        second_instance.context[APPLICATION_BINDING_CONTEXT]["application_id"],
        second.application_id
    );
    assert_eq!(
        second_instance.external_reference.as_deref(),
        Some("login-pending-second")
    );

    // A paused/deleted definition never prevents an operator disabling an
    // existing binding. Disable retains the stored pin instead of retargeting.
    let previous = repository
        .application_flow_binding(ORG, APP)
        .await?
        .unwrap();
    fixture.definition.status = DefinitionStatus::Paused;
    repository.save_definition(&fixture.definition).await?;
    let disabled = previous.clone().disabled_revision(
        &update(&previous, false),
        previous.updated_at + Duration::microseconds(1),
    )?;
    assert!(
        repository
            .save_application_flow_binding(&disabled, previous.revision)
            .await?
    );
    assert!(
        !repository
            .save_application_flow_binding(&disabled, previous.revision)
            .await?
    );

    // The schema has one key, and validation fails if its readiness marker is absent.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2")
        .bind(ORG).bind(APP).fetch_one(&pool).await?;
    assert_eq!(count, 1);
    sqlx::query("DELETE FROM flow_service.rust_schema_versions WHERE version='rust_flow_application_bindings_0008'").execute(&pool).await?;
    assert!(crate::validate_flow_schema(&pool).await.is_err());
    Ok(())
}
