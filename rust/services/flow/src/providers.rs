use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use mmf_security::{
    authorize_tenant_membership, SecurityError, TenantAuthorizationFailure,
    TenantMembershipProvider,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const REQUIRED_FLOW_PROVIDERS: &[&str] = &[
    "tenant_membership",
    "credential_template",
    "presentation_policy",
    "issuance",
    "signing_identity",
    "flow_key_envelope",
    "physical_document",
    "reference_catalog",
];

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum FlowProviderError {
    #[error("FLOW.PROVIDER_NOT_FOUND: {provider}: {resource}")]
    NotFound {
        provider: &'static str,
        resource: String,
    },
    #[error("FLOW.PROVIDER_CONFLICT: {provider}: {message}")]
    Conflict {
        provider: &'static str,
        message: String,
    },
    #[error("FLOW.PROVIDER_REJECTED: {provider}: {message}")]
    Rejected {
        provider: &'static str,
        message: String,
    },
    #[error("FLOW.PROVIDER_INVALID_RESPONSE: {provider}: {message}")]
    InvalidResponse {
        provider: &'static str,
        message: String,
    },
    #[error("FLOW.PROVIDER_UNAVAILABLE: {provider}")]
    Unavailable { provider: &'static str },
    #[error("FLOW.POLICY_REVISION_MISMATCH")]
    PolicyRevisionMismatch,
    #[error("FLOW.CREDENTIAL_AUTHORITY_CHANGED")]
    CredentialAuthorityChanged,
    #[error("FLOW.PROVIDERS_MISSING: {0}")]
    Missing(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CredentialTemplateReference {
    pub id: String,
    pub organization_id: String,
    pub status: String,
    pub credential_type: String,
    #[serde(default)]
    pub vct: String,
    #[serde(default)]
    pub doctype: String,
    #[serde(default)]
    pub supported_formats: Vec<String>,
    #[serde(default)]
    pub claims: Vec<CredentialClaimReference>,
    pub issuer_did: String,
    pub credential_format: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "marty_jwt_vc_issuance::optional_policy"
    )]
    pub jwt_vc_profile: Option<marty_jwt_vc_issuance::JwtVcTemplatePolicy>,
    #[serde(default)]
    pub issuance_protocol: String,
    #[serde(default)]
    pub wallet_configurations: Vec<WalletConfiguration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_algorithm: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CredentialClaimReference {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub mdoc_namespace: String,
    #[serde(default)]
    pub mdoc_element_identifier: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WalletConfiguration {
    pub wallet_id: String,
    #[serde(default = "default_wallet_scheme")]
    pub deep_link_scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

fn default_wallet_scheme() -> String {
    "openid-credential-offer://".into()
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PresentationPolicyReference {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_policy_bindings: Vec<marty_oid4vp_contract::CertificatePolicyBindingV1>,
    pub id: String,
    pub organization_id: String,
    pub status: String,
    pub policy_revision: marty_oid4vp_contract::FrozenPolicyIdentity,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub holder_binding_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisite_evidence_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_authority:
        Option<marty_oid4vp_contract::trust_authority::CredentialAuthoritySnapshotV1>,
    #[serde(default)]
    pub credential_requirements: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternative_requirements: Vec<Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PresentationEvaluationRequest {
    pub policy_id: String,
    pub organization_id: String,
    pub expected_policy_revision: marty_oid4vp_contract::FrozenPolicyIdentity,
    pub principal_id: String,
    pub presentation: String,
    pub nonce: String,
    pub audience: String,
    /// Unverified OID4VP transport metadata, never policy evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid4vp_transport: Option<marty_oid4vp_contract::Oid4vpEvaluationTransportV1>,
    #[serde(default)]
    pub context: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PresentationEvaluationResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_policy_bindings: Vec<marty_oid4vp_contract::CertificatePolicyBindingV1>,
    /// Opaque acquisition from the inspected Policy client. Wire JSON and
    /// ordinary provider implementations cannot manufacture this capability.
    #[serde(skip)]
    pub managed_evidence: Option<crate::AcquiredManagedPolicyEvidence>,
    pub policy_revision: marty_oid4vp_contract::FrozenPolicyIdentity,
    /// Actual Policy-owned observation time, never a Flow completion clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_timestamp: Option<String>,
    /// Policy's request-bound validity projection. This is not issuance authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_validity: Option<marty_oid4vp_contract::PolicyEvaluationValidityV1>,
    pub result: String,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
    #[serde(default)]
    pub verified_claims: BTreeMap<String, Value>,
    #[serde(default)]
    pub credential_results: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_diagnostic: Option<marty_oid4vp_contract::BoundAuthenticationDiagnosticV1>,
    #[serde(default)]
    pub error_codes: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl PresentationEvaluationResult {
    pub(crate) fn validate_validity_for(
        &self,
        request: &PresentationEvaluationRequest,
    ) -> Result<(), FlowProviderError> {
        let invalid = || FlowProviderError::InvalidResponse {
            provider: "presentation_policy",
            message: "evaluation validity binding mismatch".into(),
        };
        let Some(validity) = &self.evaluation_validity else {
            if self.result == "passed"
                && self.decision == "allow"
                && request
                    .oid4vp_transport
                    .as_ref()
                    .is_some_and(|transport| transport.credential_authority.is_some())
            {
                return Err(invalid());
            }
            return Ok(());
        };
        let transport = request.oid4vp_transport.as_ref().ok_or_else(invalid)?;
        let result = serde_json::to_value(self).map_err(|_| invalid())?;
        let context = serde_json::to_value(&request.context).map_err(|_| invalid())?;
        validity
            .validate_for_request(
                &marty_oid4vp_contract::PolicyEvaluationValidityRequest {
                    organization_id: &request.organization_id,
                    policy: &request.expected_policy_revision,
                    nonce: &request.nonce,
                    audience: &request.audience,
                    vp_token: &request.presentation,
                    oid4vp_transport: transport,
                    trust_profile_id: request
                        .context
                        .get("trust_profile_id")
                        .and_then(Value::as_str),
                    context: &context,
                },
                &result,
            )
            .map_err(|_| invalid())?;
        let evaluated_at = self
            .evaluation_timestamp
            .as_deref()
            .and_then(marty_service_contracts::utc_timestamp::parse)
            .map(marty_service_contracts::utc_timestamp::unix_micros);
        if evaluated_at != Some(validity.evaluated_at_epoch_micros) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IssuanceInitiationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer_ttl_seconds: Option<u64>,
    pub organization_id: String,
    pub flow_instance_id: String,
    pub credential_template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applicant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    pub issuer_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub claims: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IssuanceInitiationResult {
    pub transaction_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_offer_uri: Option<String>,
    #[serde(default)]
    pub credential_offer_uris: BTreeMap<String, String>,
    #[serde(default)]
    pub credential_offer_labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_authorized_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SigningIdentity {
    pub organization_id: String,
    pub issuer_did: String,
    pub verification_method_id: String,
    pub signing_key_reference: String,
    pub public_jwk: BTreeMap<String, Value>,
    pub key_purpose: String,
    #[serde(default)]
    pub credential_format: String,
    pub algorithm: String,
}

impl SigningIdentity {
    pub fn validate_binding(
        &self,
        organization_id: &str,
        issuer_did: &str,
        key_purpose: &str,
        credential_format: &str,
        algorithm: Option<&str>,
    ) -> Result<(), FlowProviderError> {
        let secret = ["d", "p", "q", "k"]
            .iter()
            .any(|name| self.public_jwk.contains_key(*name));
        let valid = self.organization_id == organization_id
            && self.issuer_did == issuer_did
            && self
                .verification_method_id
                .starts_with(&format!("{issuer_did}#"))
            && !self.signing_key_reference.trim().is_empty()
            && self.key_purpose == key_purpose
            && self.credential_format == credential_format
            && algorithm.is_none_or(|algorithm| self.algorithm == algorithm)
            && !self.algorithm.trim().is_empty()
            && public_key_matches_algorithm(&self.public_jwk, &self.algorithm)
            && !secret;
        if valid {
            Ok(())
        } else {
            Err(FlowProviderError::InvalidResponse {
                provider: "signing_identity",
                message: "identity is not bound to the requested tenant, DID, purpose, format, and algorithm".into(),
            })
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SigningRequest {
    /// The validated Flow instance authorizing this request-object sign.
    pub operation_id: String,
    pub organization_id: String,
    pub issuer_did: String,
    pub verification_method_id: String,
    pub signing_key_reference: String,
    pub key_purpose: String,
    pub credential_format: String,
    pub algorithm: String,
    pub payload_b64url: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SigningResult {
    pub issuer_did: String,
    pub verification_method_id: String,
    pub algorithm: String,
    pub signature_raw_b64url: String,
}

impl SigningResult {
    pub fn validate_binding(&self, request: &SigningRequest) -> Result<(), FlowProviderError> {
        if self.issuer_did == request.issuer_did
            && self.verification_method_id == request.verification_method_id
            && self.algorithm == request.algorithm
            && !self.signature_raw_b64url.trim().is_empty()
        {
            Ok(())
        } else {
            Err(FlowProviderError::InvalidResponse {
                provider: "signing_identity",
                message: "signature response identity does not match the request".into(),
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HaipRemoteKey {
    pub organization_id: String,
    pub flow_instance_id: String,
    pub key_reference: String,
    pub public_jwk: Value,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalDocumentOperation {
    Initialize,
    GenerateDataGroups,
    SignSod,
    SubmitToPersonalization,
    TrackProduction,
    QualityVerify,
    ActivateCredential,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PhysicalDocumentRequest {
    pub organization_id: String,
    pub flow_instance_id: String,
    pub operation: PhysicalDocumentOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_idempotency_key: Option<String>,
    #[serde(default)]
    pub data: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PhysicalDocumentRoute {
    pub method: String,
    pub path: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PhysicalDocumentResult {
    pub operation: PhysicalDocumentOperation,
    pub status: String,
    #[serde(default)]
    pub data: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<PhysicalDocumentRoute>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowReferenceKind {
    ApplicationTemplate,
    DeliveryDestination,
    TrustProfile,
    DeploymentProfile,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FlowReference {
    pub kind: FlowReferenceKind,
    pub id: String,
    pub organization_id: Option<String>,
    pub status: String,
    pub system_owned: bool,
}

impl FlowReference {
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(
            self.status.to_ascii_lowercase().as_str(),
            "active" | "enabled"
        )
    }
}

#[async_trait]
pub trait CredentialTemplateProvider: Send + Sync {
    async fn get_template(
        &self,
        template_id: &str,
    ) -> Result<CredentialTemplateReference, FlowProviderError>;

    async fn wallet_formats(
        &self,
        _organization_id: &str,
    ) -> Result<Vec<String>, FlowProviderError> {
        Err(FlowProviderError::Unavailable {
            provider: "credential_template",
        })
    }
}

#[async_trait]
pub trait PresentationPolicyProvider: Send + Sync {
    /// Public consent binds the same owner-produced typed revision as the
    /// canonical request and evaluator. No separate wire digest is authoritative.
    async fn configuration_digest(&self, policy_id: &str) -> Result<String, FlowProviderError> {
        let policy = self.get_policy(policy_id).await?;
        policy
            .policy_revision
            .validate()
            .map_err(|_| FlowProviderError::InvalidResponse {
                provider: "presentation_policy",
                message: "invalid policy revision".into(),
            })?;
        if policy.id != policy_id || policy.policy_revision.id != policy_id {
            return Err(FlowProviderError::InvalidResponse {
                provider: "presentation_policy",
                message: "policy revision identity mismatch".into(),
            });
        }
        Ok(policy.policy_revision.content_digest)
    }

    async fn get_policy(
        &self,
        policy_id: &str,
    ) -> Result<PresentationPolicyReference, FlowProviderError>;

    async fn evaluate(
        &self,
        request: &PresentationEvaluationRequest,
    ) -> Result<PresentationEvaluationResult, FlowProviderError>;
}

#[async_trait]
pub trait IssuanceProvider: Send + Sync {
    async fn initiate(
        &self,
        request: &IssuanceInitiationRequest,
    ) -> Result<IssuanceInitiationResult, FlowProviderError>;
}

#[async_trait]
pub trait SigningIdentityProvider: Send + Sync {
    async fn resolve(
        &self,
        organization_id: &str,
        issuer_did: &str,
        key_purpose: &str,
        credential_format: &str,
        algorithm: Option<&str>,
    ) -> Result<SigningIdentity, FlowProviderError>;

    async fn sign(&self, request: &SigningRequest) -> Result<SigningResult, FlowProviderError>;
}

#[async_trait]
pub trait FlowKeyEnvelopeProvider: Send + Sync {
    async fn resolve_haip_key(
        &self,
        _organization_id: &str,
        _flow_instance_id: &str,
        _version: &str,
    ) -> Result<HaipRemoteKey, FlowProviderError> {
        Err(FlowProviderError::Unavailable {
            provider: "flow_key_envelope",
        })
    }

    async fn create_haip_key(
        &self,
        _organization_id: &str,
        _flow_instance_id: &str,
    ) -> Result<HaipRemoteKey, FlowProviderError> {
        Err(FlowProviderError::Unavailable {
            provider: "flow_key_envelope",
        })
    }

    /// Open a response for the frozen recipient. OID4VCgo validates the
    /// envelope and authenticated JSON before the caller receives any data.
    /// The provider retains exclusive custody of the decryption operation.
    async fn open_haip_response(
        &self,
        organization_id: &str,
        flow_instance_id: &str,
        version: &str,
        jwe: &str,
    ) -> Result<Value, crate::FlowVerificationSubmissionError> {
        crate::oid4vcgo_response::open(self, organization_id, flow_instance_id, version, jwe).await
    }

    async fn decrypt_haip_response(
        &self,
        _organization_id: &str,
        _flow_instance_id: &str,
        _version: &str,
        _jwe: &str,
    ) -> Result<Vec<u8>, FlowProviderError> {
        Err(FlowProviderError::Unavailable {
            provider: "flow_key_envelope",
        })
    }
}

#[async_trait]
pub trait PhysicalDocumentProvider: Send + Sync {
    async fn execute(
        &self,
        request: &PhysicalDocumentRequest,
    ) -> Result<PhysicalDocumentResult, FlowProviderError>;
}

#[async_trait]
pub trait FlowReferenceProvider: Send + Sync {
    async fn resolve_for_actor(
        &self,
        kind: FlowReferenceKind,
        reference_id: &str,
        principal_id: &str,
        organization_id: &str,
        actor: Option<&marty_api_key_policy::GatewayApiKeyActor>,
    ) -> Result<FlowReference, FlowProviderError> {
        if actor.is_some() {
            return Err(FlowProviderError::Unavailable {
                provider: "gateway_reference_delegation",
            });
        }
        self.resolve(kind, reference_id, principal_id, organization_id)
            .await
    }

    async fn resolve(
        &self,
        kind: FlowReferenceKind,
        reference_id: &str,
        principal_id: &str,
        organization_id: &str,
    ) -> Result<FlowReference, FlowProviderError>;
}

#[derive(Clone, Default)]
pub struct FlowProviderRegistry {
    /// Set only on a request-local clone after gateway service authentication.
    pub gateway_api_key_actor: Option<marty_api_key_policy::GatewayApiKeyActor>,
    pub tenant_membership: Option<Arc<dyn TenantMembershipProvider>>,
    pub credential_template: Option<Arc<dyn CredentialTemplateProvider>>,
    pub presentation_policy: Option<Arc<dyn PresentationPolicyProvider>>,
    pub issuance: Option<Arc<dyn IssuanceProvider>>,
    pub signing_identity: Option<Arc<dyn SigningIdentityProvider>>,
    pub flow_key_envelope: Option<Arc<dyn FlowKeyEnvelopeProvider>>,
    pub physical_document: Option<Arc<dyn PhysicalDocumentProvider>>,
    pub reference_catalog: Option<Arc<dyn FlowReferenceProvider>>,
}

impl FlowProviderRegistry {
    #[must_use]
    pub fn missing(&self) -> Vec<&'static str> {
        [
            ("tenant_membership", self.tenant_membership.is_none()),
            ("credential_template", self.credential_template.is_none()),
            ("presentation_policy", self.presentation_policy.is_none()),
            ("issuance", self.issuance.is_none()),
            ("signing_identity", self.signing_identity.is_none()),
            ("flow_key_envelope", self.flow_key_envelope.is_none()),
            ("physical_document", self.physical_document.is_none()),
            ("reference_catalog", self.reference_catalog.is_none()),
        ]
        .into_iter()
        .filter_map(|(name, missing)| missing.then_some(name))
        .collect()
    }

    pub fn require_complete(&self) -> Result<(), FlowProviderError> {
        let missing = self.missing();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(FlowProviderError::Missing(missing.join(",")))
        }
    }

    pub async fn authorize(
        &self,
        principal_id: &str,
        organization_id: &str,
        permission: &str,
        owner_only: bool,
    ) -> Result<(), FlowProviderError> {
        if let Some(actor) = &self.gateway_api_key_actor {
            return if !owner_only && actor.authorizes(principal_id, organization_id, permission) {
                Ok(())
            } else {
                Err(authorization_error(
                    TenantAuthorizationFailure::ActionNotAuthorized,
                ))
            };
        }
        let provider = self
            .tenant_membership
            .as_ref()
            .ok_or(FlowProviderError::Unavailable {
                provider: "tenant_membership",
            })?;
        let membership = provider
            .membership(principal_id, organization_id)
            .await
            .map_err(|_| FlowProviderError::Unavailable {
                provider: "tenant_membership",
            })?;
        authorize_tenant_membership(
            permission,
            principal_id,
            organization_id,
            membership.as_ref(),
            owner_only,
        )
        .map_err(authorization_error)
    }
}

fn authorization_error(error: TenantAuthorizationFailure) -> FlowProviderError {
    let message = match error {
        TenantAuthorizationFailure::AuthenticationRequired => "authentication required",
        TenantAuthorizationFailure::MembershipMissing => "membership missing",
        TenantAuthorizationFailure::MembershipInactive => "membership inactive",
        TenantAuthorizationFailure::ActionNotAuthorized => "action not authorized",
    };
    FlowProviderError::Rejected {
        provider: "tenant_membership",
        message: message.into(),
    }
}

fn public_key_matches_algorithm(jwk: &BTreeMap<String, Value>, algorithm: &str) -> bool {
    let value = |name: &str| jwk.get(name).and_then(Value::as_str);
    match algorithm {
        "ES256" => {
            value("kty") == Some("EC")
                && value("crv") == Some("P-256")
                && value("x").is_some()
                && value("y").is_some()
        }
        "ES384" => {
            value("kty") == Some("EC")
                && value("crv") == Some("P-384")
                && value("x").is_some()
                && value("y").is_some()
        }
        "EdDSA" => {
            value("kty") == Some("OKP") && value("crv") == Some("Ed25519") && value("x").is_some()
        }
        "RS256" | "PS256" => {
            value("kty") == Some("RSA") && value("n").is_some() && value("e").is_some()
        }
        _ => false,
    }
}

impl From<SecurityError> for FlowProviderError {
    fn from(_: SecurityError) -> Self {
        Self::Unavailable {
            provider: "tenant_membership",
        }
    }
}
