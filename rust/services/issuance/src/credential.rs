use std::{collections::BTreeSet, sync::Arc};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_verification::open_badges::is_retired_ob2;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    dpop::{verify_bound_dpop, BoundDpopError},
    proof_nonce::{ProofNonceError, ProofNonceRepository},
    token_exchange::DpopProofVerifier,
};

const INTERNAL_CLAIM_FIELDS: &[&str] = &[
    "credential_offer_uri",
    "credential_offer_uris",
    "offer_expires_at",
    "issuance_transaction_id",
    "issuance_fallback",
    "credential_type",
    "credential_display_name",
    "rejection_reason",
    "review_notes",
    "info_requests",
    "applicant_id",
    "_vct",
    "_credential_subject",
    "_credential_document",
];

const SD_JWT_PAYLOAD_FORMATS: &[&str] = &[
    "w3c_vcdm_v2_sd_jwt",
    "ietf_sd_jwt",
    "sd_jwt_vc",
    "vc+sd_jwt",
    "dc+sd_jwt",
];
const JWT_VC_PAYLOAD_FORMATS: &[&str] = &[
    "jwt_vc",
    "jwt_vc_json",
    "w3c_vcdm_v2_jwt",
    "w3c_vcdm_v2_jwt_vc",
];
const MDOC_PAYLOAD_FORMATS: &[&str] = &["mso_mdoc", "mdoc"];
const DATA_INTEGRITY_PAYLOAD_FORMATS: &[&str] = &["json_ld", "ldp_vc", "w3c_vcdm_v2_di"];
const REDACTED_CREDENTIAL_DIAGNOSTIC: &str = "[REDACTED]";

#[derive(Clone, Default, Eq, PartialEq)]
pub struct CredentialRequest {
    pub proofs: Option<Map<String, Value>>,
    pub credential_configuration_id: Option<String>,
    pub credential_identifier: Option<String>,
    pub(crate) legacy_format: Option<String>,
}

impl std::fmt::Debug for CredentialRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialRequest")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Deserialize)]
struct CanonicalCredentialRequest {
    proofs: Option<Map<String, Value>>,
    credential_configuration_id: Option<String>,
    credential_identifier: Option<String>,
}

impl<'de> Deserialize<'de> for CredentialRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        if value
            .as_object()
            .is_some_and(|object| object.contains_key("proof"))
        {
            return Err(serde::de::Error::custom(
                "use the OID4VCI 'proofs' object instead of removed 'proof'",
            ));
        }
        if value
            .as_object()
            .is_some_and(|object| object.contains_key("format"))
        {
            return Err(serde::de::Error::custom(
                "select credential_configuration_id or credential_identifier; the removed 'format' member is not supported",
            ));
        }
        let canonical =
            CanonicalCredentialRequest::deserialize(value).map_err(serde::de::Error::custom)?;
        Ok(Self {
            proofs: canonical.proofs,
            credential_configuration_id: canonical.credential_configuration_id,
            credential_identifier: canonical.credential_identifier,
            legacy_format: None,
        })
    }
}

#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct CredentialResponse {
    pub credentials: Vec<Value>,
    pub notification_id: String,
}

impl std::fmt::Debug for CredentialResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialResponse")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

/// Transport-neutral result metadata for callers that must project a newly
/// committed issuance into another boundary, such as the legacy gRPC event
/// stream. Replayed or concurrently recovered credentials intentionally have
/// no `issued_credential`, matching the legacy adapter's one-event-per-commit
/// behavior.
#[derive(Clone, PartialEq)]
pub struct CredentialIssuanceOutcome {
    pub response: CredentialResponse,
    pub issued_credential: Option<IssuedCredential>,
    pub disposition: CredentialIssuanceDisposition,
}

impl std::fmt::Debug for CredentialIssuanceOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialIssuanceOutcome")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialIssuanceDisposition {
    Committed,
    Replay,
    ConcurrentRecovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialTransactionStatus {
    Pending,
    Authorized,
    Signing,
    Issued,
    Failed,
    Expired,
    Revoked,
}

impl CredentialTransactionStatus {
    /// Canonical wire and persistence name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Authorized => "authorized",
            Self::Signing => "signing",
            Self::Issued => "issued",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

impl TryFrom<&str> for CredentialTransactionStatus {
    type Error = CredentialIssuanceError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "pending" => Ok(Self::Pending),
            "authorized" => Ok(Self::Authorized),
            "signing" => Ok(Self::Signing),
            "issued" => Ok(Self::Issued),
            "failed" => Ok(Self::Failed),
            "expired" => Ok(Self::Expired),
            "revoked" => Ok(Self::Revoked),
            _ => Err(CredentialIssuanceError::RepositoryUnavailable),
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct CredentialTransaction {
    pub id: String,
    pub organization_id: String,
    pub credential_template_id: String,
    pub revocation_profile_id: Option<String>,
    pub renewal_of_credential_id: Option<String>,
    pub applicant_id: Option<String>,
    pub application_id: Option<String>,
    pub subject_did: Option<String>,
    pub idempotency_key_hash: Option<String>,
    pub idempotency_request_hash: Option<String>,
    pub status: CredentialTransactionStatus,
    pub pre_authorized_code: String,
    pub nonce: Option<String>,
    pub claims: Map<String, Value>,
    pub credential_type: Option<String>,
    pub selective_disclosure_claims: Vec<String>,
    pub zk_predicate_claims: Vec<String>,
    pub credential_payload_format: String,
    pub jwt_vc_profile: Option<marty_jwt_vc_issuance::JwtVcIssuanceSelection>,
    pub jwt_vc_signing_timing: Option<marty_oid4vci::JwtVcProfileTiming>,
    pub issuance_intent:
        Option<marty_oid4vp_contract::issuance_prerequisite::IssuanceIntentBindingV1>,
    pub wallet_configs: Vec<Value>,
    pub validity_days: i64,
    pub renewable: bool,
    pub renewal_window_days: i64,
    pub delivery_mode: String,
    pub issuer_profile_id: Option<String>,
    pub issuer_mode: String,
    pub issuer_did: Option<String>,
    pub issuer_algorithm: Option<String>,
    pub signing_service_id: Option<String>,
    pub issuer_key_binding: Option<IssuerKeyBinding>,
    pub reserved_credential_id: Option<String>,
    pub oid4vci_client_id: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl CredentialTransaction {
    pub(crate) fn validate_jwt_vc_profile(&self) -> Result<(), CredentialIssuanceError> {
        crate::verification_prerequisite::validate_transaction(self)?;
        if let Some(binding) = &self.issuer_key_binding {
            binding.validate(self)?;
        }
        marty_jwt_vc_issuance::validate_selection(
            &self.credential_payload_format,
            &self.credential_template_id,
            self.credential_type.as_deref(),
            self.jwt_vc_profile.as_ref(),
            self.jwt_vc_signing_timing,
        )
        .map_err(|_| CredentialIssuanceError::InvalidTransactionState)?;
        if self.jwt_vc_profile.is_some()
            && (self.delivery_mode != "wallet_only"
                || !self.wallet_configs.is_empty()
                || self.renewable
                || self.application_id.is_some()
                || self.renewal_of_credential_id.is_some()
                || (matches!(
                    self.status,
                    CredentialTransactionStatus::Pending | CredentialTransactionStatus::Authorized
                ) && self.jwt_vc_signing_timing.is_some())
                || (matches!(
                    self.status,
                    CredentialTransactionStatus::Signing | CredentialTransactionStatus::Issued
                ) && self.jwt_vc_signing_timing.is_none()))
        {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        Ok(())
    }
}

impl std::fmt::Debug for CredentialTransaction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialTransaction")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct CredentialAuthorizationSession {
    pub id: String,
    pub client_id: String,
    pub organization_id: String,
    pub issuer_state: Option<String>,
    pub credential_configuration_ids: Vec<String>,
    pub dpop_jkt: Option<String>,
    pub access_token_expires_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq)]
pub enum CredentialAccessTokenGrant {
    Transaction(Box<CredentialTransaction>),
    LinkedTransaction {
        transaction: Box<CredentialTransaction>,
        authorization_session: CredentialAuthorizationSession,
    },
    Authorization(CredentialAuthorizationSession),
    Missing,
}

/// The unchanged authority observed before selector resolution and proof verification.
/// Repositories must revalidate it atomically with the transition to `signing`.
pub struct CredentialSigningAuthorization<'a> {
    pub transaction: &'a CredentialTransaction,
    pub authorization_session: Option<&'a CredentialAuthorizationSession>,
    pub access_token: &'a str,
    pub prerequisite: Option<&'a crate::verification_prerequisite::AcquiredPrerequisiteEvidence>,
    pub holder_key_thumbprint: Option<&'a str>,
}

impl std::fmt::Debug for CredentialSigningAuthorization<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialSigningAuthorization")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

/// A concurrent claim may change only issuance bookkeeping. Comparing the selected
/// target also prevents recovery from returning a credential for a changed dataset.
pub(crate) fn same_signing_target(
    expected: &CredentialTransaction,
    current: &CredentialTransaction,
) -> bool {
    if expected.validate_jwt_vc_profile().is_err() || current.validate_jwt_vc_profile().is_err() {
        return false;
    }
    let mut current = current.clone();
    if expected.jwt_vc_profile.is_some()
        && expected.jwt_vc_signing_timing.is_none()
        && matches!(
            current.status,
            CredentialTransactionStatus::Signing | CredentialTransactionStatus::Issued
        )
    {
        current.jwt_vc_signing_timing = None;
    }
    current.status = expected.status;
    current.nonce = expected.nonce.clone();
    current.reserved_credential_id = expected.reserved_credential_id.clone();
    current == *expected
}

impl std::fmt::Debug for CredentialAuthorizationSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialAuthorizationSession")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct ExistingCredential {
    pub id: String,
    pub credential: String,
    pub notification_id: String,
}

impl std::fmt::Debug for ExistingCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExistingCredential")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct IssuedCredential {
    pub id: String,
    pub transaction_id: String,
    pub organization_id: String,
    pub credential_template_id: String,
    pub applicant_id: Option<String>,
    pub subject_did: Option<String>,
    pub issuer_did: String,
    pub revocation_profile_id: Option<String>,
    pub renewed_from_credential_id: Option<String>,
    pub status_list_entries: Vec<Value>,
    pub credential: String,
    pub credential_hash: String,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for IssuedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IssuedCredential")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct IssuerContext {
    pub issuer_profile_id: String,
    pub issuer_did: String,
    pub signing_service_id: String,
    pub algorithm: String,
    pub verification_method_id: Option<String>,
    pub public_jwk: Option<Value>,
    pub certificate_chain: Vec<String>,
    pub raw_context: Value,
}

/// Public, immutable recipient of the issuance signing authority. This is
/// transaction data, not a credential claim or a second grant.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerKeyBinding {
    pub key_reference: String,
    pub verification_method_id: String,
    pub version: u64,
    pub public_jwk: Value,
}

pub(super) fn issuer_key_material(key: &Value) -> Value {
    if key["kty"] == "RSA" {
        return serde_json::json!({"kty": "RSA", "n": key["n"], "e": key["e"]});
    }
    let mut public = serde_json::json!({
        "kty": key["kty"], "crv": key["crv"], "x": key["x"]
    });
    if let Some(y) = key.get("y") {
        public["y"] = y.clone();
    }
    public
}

/// Issuer keys accepted for each normalized worker format.
pub(crate) enum WorkerKeyProfile {
    Ec(&'static str, usize),
    Ed25519,
    Rsa,
}

pub(crate) fn worker_key_profile(algorithm: &str, format: &str) -> Option<WorkerKeyProfile> {
    use WorkerKeyProfile::*;
    match (algorithm, format) {
        ("ES256", "dc+sd-jwt" | "mso_mdoc") => Some(Ec("P-256", 32)),
        ("ES384", "dc+sd-jwt" | "mso_mdoc") => Some(Ec("P-384", 48)),
        ("EdDSA", "dc+sd-jwt") => Some(Ed25519),
        ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512", "dc+sd-jwt") => Some(Rsa),
        _ => None,
    }
}

impl WorkerKeyProfile {
    /// Validate the stored public material and derive the wire signature size.
    pub(super) fn signature_size(&self, key: &Value) -> Option<usize> {
        let fields = key.as_object()?.len();
        let decode = |name: &str| URL_SAFE_NO_PAD.decode(key[name].as_str()?).ok();
        match *self {
            Self::Ec(curve, width) if fields == 4 && key["kty"] == "EC" && key["crv"] == curve => {
                (decode("x")?.len() == width && decode("y")?.len() == width).then_some(2 * width)
            }
            Self::Ed25519 if fields == 3 && key["kty"] == "OKP" && key["crv"] == "Ed25519" => {
                (decode("x")?.len() == 32).then_some(64)
            }
            Self::Rsa if fields == 3 && key["kty"] == "RSA" => {
                let n = decode("n")?;
                let e = decode("e")?;
                let bits = 8 * n.len() - n.first()?.leading_zeros() as usize;
                (bits >= 2048 && n[0] != 0 && e.first()? != &0 && e.last()? & 1 == 1 && e != [1])
                    .then_some(n.len())
            }
            _ => None,
        }
    }
}

impl IssuerKeyBinding {
    pub(super) fn capture(
        issuer: &IssuerContext,
        format: &str,
    ) -> Result<Option<Self>, CredentialIssuanceError> {
        if !issuer.requires_issuance_binding(format) {
            return Ok(None);
        }
        let invalid =
            || CredentialIssuanceError::IssuerUnavailable("No approved issuer key version".into());
        let key_reference = issuer
            .signing_key_reference()
            .ok_or_else(invalid)?
            .to_owned();
        let verification_method_id = issuer.verification_method_id.clone().ok_or_else(invalid)?;
        let version = issuer.managed_key_version().ok_or_else(invalid)?;
        let key = issuer.public_jwk.as_ref().ok_or_else(invalid)?;
        if marty_key_material_policy::contains_private_key(key) {
            return Err(invalid());
        }
        let public_jwk = issuer_key_material(key);
        let binding = Self {
            key_reference,
            verification_method_id,
            version,
            public_jwk,
        };
        if !binding.valid_public_key(&issuer.algorithm, format) {
            return Err(invalid());
        }
        Ok(Some(binding))
    }

    fn valid_public_key(&self, algorithm: &str, format: &str) -> bool {
        !self.key_reference.trim().is_empty()
            && !self.verification_method_id.trim().is_empty()
            && self.version > 0
            && worker_key_profile(algorithm, format)
                .and_then(|profile| profile.signature_size(&self.public_jwk))
                .is_some()
            && marty_crypto::jwk::PublicJwk::from_json(&self.public_jwk.to_string()).is_ok()
    }

    fn validate(&self, transaction: &CredentialTransaction) -> Result<(), CredentialIssuanceError> {
        let algorithm = transaction.issuer_algorithm.as_deref().unwrap_or_default();
        let format = remote_credential_format(&transaction.credential_payload_format)
            .map_err(|_| CredentialIssuanceError::InvalidTransactionState)?;
        if !self.valid_public_key(algorithm, &format)
            || transaction
                .issuer_profile_id
                .as_deref()
                .is_none_or(str::is_empty)
            || transaction.issuer_did.as_deref().is_none_or(str::is_empty)
            || transaction.issuer_mode != "org_managed"
            || transaction.signing_service_id.as_deref() != Some("managed-openbao-transit")
        {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        Ok(())
    }
}

/// Bind a newly prepared offer before its atomic reservation. Existing
/// unbound managed worker offers require replacement before signing.
pub(crate) fn bind_issuer_context(
    transaction: &mut CredentialTransaction,
    issuer: &IssuerContext,
) -> Result<(), CredentialIssuanceError> {
    let format = remote_credential_format(&transaction.credential_payload_format)?;
    let binding = IssuerKeyBinding::capture(issuer, &format)?;
    if transaction.issuer_key_binding.is_some() {
        validate_bound_issuer(transaction, issuer)?;
    }
    transaction.issuer_key_binding = binding;
    apply_issuer_context(transaction, issuer);
    Ok(())
}

pub(crate) fn validate_bound_issuer(
    transaction: &CredentialTransaction,
    issuer: &IssuerContext,
) -> Result<(), CredentialIssuanceError> {
    let format = remote_credential_format(&transaction.credential_payload_format)?;
    if transaction.issuer_key_binding.is_none() && issuer.requires_issuance_binding(&format) {
        return Err(CredentialIssuanceError::InvalidTransactionState);
    }
    if let Some(expected) = &transaction.issuer_key_binding {
        if IssuerKeyBinding::capture(issuer, &format)?.as_ref() != Some(expected)
            || transaction.issuer_profile_id.as_deref() != Some(issuer.issuer_profile_id.as_str())
            || transaction.issuer_did.as_deref() != Some(issuer.issuer_did.as_str())
            || transaction.issuer_algorithm.as_deref() != Some(issuer.algorithm.as_str())
            || transaction.signing_service_id.as_deref() != Some(issuer.signing_service_id.as_str())
        {
            return Err(CredentialIssuanceError::IssuerUnavailable(
                "Approved issuer binding changed".into(),
            ));
        }
    }
    Ok(())
}

impl IssuerContext {
    pub(crate) fn requires_issuance_binding(&self, format: &str) -> bool {
        self.signing_service_id == "managed-openbao-transit"
            && worker_key_profile(&self.algorithm, format).is_some()
    }

    pub(crate) fn managed_key_version(&self) -> Option<u64> {
        if self.signing_service_id != "managed-openbao-transit"
            || worker_key_profile(&self.algorithm, "dc+sd-jwt").is_none()
        {
            return None;
        }
        self.raw_context
            .get("key_version")
            .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
            .filter(|version| *version > 0)
    }

    /// Return the remote key selected by the resolved issuer profile only
    /// when the response's flattened and nested views agree.
    pub fn signing_key_reference(&self) -> Option<&str> {
        resolved_signing_key_reference(&self.raw_context)
    }
}

pub(crate) fn resolved_signing_key_reference(context: &Value) -> Option<&str> {
    let flattened = context
        .get("signing_key_reference")
        .and_then(Value::as_str)
        .filter(|reference| !reference.trim().is_empty());
    let profile = context
        .pointer("/issuer_profile/signing_key_reference")
        .and_then(Value::as_str)
        .filter(|reference| !reference.trim().is_empty());
    match (flattened, profile) {
        (Some(left), Some(right)) if left != right => None,
        (Some(reference), _) | (_, Some(reference)) => Some(reference),
        (None, None) => None,
    }
}

impl std::fmt::Debug for IssuerContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IssuerContext")
            .field("issuer_profile_id", &self.issuer_profile_id)
            .field("issuer_did", &self.issuer_did)
            .field("signing_service_id", &self.signing_service_id)
            .field("algorithm", &self.algorithm)
            .field("verification_method_id", &self.verification_method_id)
            .field("has_public_jwk", &self.public_jwk.is_some())
            .field("certificate_chain_len", &self.certificate_chain.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct VerifiedCredentialProof {
    pub holder_did: String,
    pub holder_jwk: Option<Value>,
}

impl std::fmt::Debug for VerifiedCredentialProof {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifiedCredentialProof")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialBuilderKind {
    SdJwt,
    JwtVcJson,
    DataIntegrity,
    Mdoc,
}

#[derive(Clone, PartialEq)]
pub struct CredentialBuildRequest {
    pub issuer_key_binding: Option<IssuerKeyBinding>,
    pub organization_id: String,
    pub kind: CredentialBuilderKind,
    pub response_format: String,
    pub remote_credential_format: String,
    pub credential_id: String,
    pub credential_type: String,
    pub achievement_id: Option<String>,
    pub subject_did: Option<String>,
    pub holder_jwk: Option<Value>,
    pub claims: Map<String, Value>,
    pub credential_subject: Option<Value>,
    pub credential_document: Option<Value>,
    pub selective_disclosure_claims: Vec<String>,
    pub validity_seconds: i64,
    pub jwt_vc_signing_timing: Option<marty_oid4vci::JwtVcProfileTiming>,
    pub issuer: IssuerContext,
    pub status_list_entries: Vec<Value>,
}

impl std::fmt::Debug for CredentialBuildRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialBuildRequest")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BuiltCredential {
    pub credential_id: String,
    pub credential: String,
}

impl std::fmt::Debug for BuiltCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BuiltCredential")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct AllocatedCredentialStatus {
    pub revocation_profile_id: Option<String>,
    pub entries: Vec<Value>,
}

impl std::fmt::Debug for AllocatedCredentialStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AllocatedCredentialStatus")
            .field("contents", &REDACTED_CREDENTIAL_DIAGNOSTIC)
            .finish()
    }
}

#[async_trait]
pub trait CredentialRepository: Send + Sync {
    async fn resolve_access_token_grant(
        &self,
        access_token: &str,
    ) -> Result<CredentialAccessTokenGrant, CredentialIssuanceError>;

    async fn transaction_by_access_token(
        &self,
        access_token: &str,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>;

    async fn authorization_by_access_token(
        &self,
        access_token: &str,
    ) -> Result<Option<CredentialAuthorizationSession>, CredentialIssuanceError>;

    async fn ensure_authorization_transaction(
        &self,
        session: &CredentialAuthorizationSession,
        access_token: &str,
    ) -> Result<CredentialTransaction, CredentialIssuanceError>;

    async fn credential_by_transaction(
        &self,
        transaction_id: &str,
    ) -> Result<Option<ExistingCredential>, CredentialIssuanceError>;

    async fn transaction_by_id(
        &self,
        transaction_id: &str,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>;

    async fn claim_for_signing(
        &self,
        transaction: &CredentialTransaction,
        credential_id: &str,
        authorization: &CredentialSigningAuthorization<'_>,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>;

    async fn finalize(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
        notification_id: &str,
    ) -> Result<(), CredentialIssuanceError>;

    async fn mark_failed_if_signing(
        &self,
        transaction_id: &str,
        reason: &str,
    ) -> Result<(), CredentialIssuanceError>;
}

#[async_trait]
pub trait CredentialProofVerifier: Send + Sync {
    async fn verify(
        &self,
        proof_jwt: &str,
        expected_nonce: &str,
        organization_id: &str,
        issuer: &IssuerContext,
    ) -> Result<VerifiedCredentialProof, CredentialIssuanceError>;
}

#[async_trait]
pub trait IssuerContextResolver: Send + Sync {
    async fn resolve(
        &self,
        transaction: &CredentialTransaction,
        credential_format: &str,
        force: bool,
    ) -> Result<IssuerContext, CredentialIssuanceError>;
}

#[async_trait]
pub trait CredentialBuilder: Send + Sync {
    async fn build(
        &self,
        request: &CredentialBuildRequest,
    ) -> Result<BuiltCredential, CredentialIssuanceError>;
}

#[async_trait]
pub trait CredentialLifecycle: Send + Sync {
    async fn ensure_ready(
        &self,
        transaction: &CredentialTransaction,
        issuer: &IssuerContext,
    ) -> Result<(), CredentialIssuanceError>;

    async fn allocate_status(
        &self,
        transaction: &CredentialTransaction,
        credential_id: &str,
        credential_format: &str,
    ) -> Result<AllocatedCredentialStatus, CredentialIssuanceError>;

    async fn after_issued(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
        response_format: &str,
    ) -> Result<(), CredentialIssuanceError>;

    async fn after_didcomm_issued(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
        service_endpoint: &str,
        message_id: &str,
    ) -> Result<(), CredentialIssuanceError> {
        let _ = (service_endpoint, message_id);
        self.after_issued(transaction, credential, "vc+sd-jwt")
            .await
    }
}

pub trait NotificationIdGenerator: Send + Sync {
    fn generate(&self) -> String;
}

#[derive(Clone, Debug, Default)]
pub struct UuidNotificationIdGenerator;

impl NotificationIdGenerator for UuidNotificationIdGenerator {
    fn generate(&self) -> String {
        Uuid::new_v4().to_string()
    }
}

#[derive(Clone)]
pub struct CredentialPorts {
    pub repository: Arc<dyn CredentialRepository>,
    pub nonce_repository: Arc<dyn ProofNonceRepository>,
    pub dpop_verifier: Arc<dyn DpopProofVerifier>,
    pub proof_verifier: Arc<dyn CredentialProofVerifier>,
    pub issuer_resolver: Arc<dyn IssuerContextResolver>,
    pub builder: Arc<dyn CredentialBuilder>,
    pub lifecycle: Arc<dyn CredentialLifecycle>,
    pub notification_ids: Arc<dyn NotificationIdGenerator>,
}

impl std::fmt::Debug for CredentialPorts {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialPorts")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct CredentialIssuanceService {
    ports: CredentialPorts,
    issuer_base_url: Arc<str>,
    prerequisites: Option<Arc<crate::verification_prerequisite_client::FlowPrerequisiteClient>>,
}

impl CredentialIssuanceService {
    #[must_use]
    pub fn new(ports: CredentialPorts, issuer_base_url: &str) -> Self {
        Self {
            ports,
            issuer_base_url: Arc::from(issuer_base_url.trim_end_matches('/')),
            prerequisites: None,
        }
    }

    #[must_use]
    pub fn with_prerequisites(
        mut self,
        client: Option<Arc<crate::verification_prerequisite_client::FlowPrerequisiteClient>>,
    ) -> Self {
        self.prerequisites = client;
        self
    }

    pub async fn issue(
        &self,
        request: &CredentialRequest,
        authorization: Option<&str>,
        dpop_proof: Option<&str>,
        endpoint_url: &str,
    ) -> Result<CredentialResponse, CredentialIssuanceError> {
        self.issue_with_outcome(request, authorization, dpop_proof, endpoint_url)
            .await
            .map(|outcome| outcome.response)
    }

    pub async fn issue_with_outcome(
        &self,
        request: &CredentialRequest,
        authorization: Option<&str>,
        dpop_proof: Option<&str>,
        endpoint_url: &str,
    ) -> Result<CredentialIssuanceOutcome, CredentialIssuanceError> {
        let access_token = bearer_token(authorization)?;
        let (mut transaction, authorization_session) = self.transaction(access_token).await?;
        self.verify_dpop(
            &transaction,
            authorization_session.as_ref(),
            dpop_proof,
            endpoint_url,
        )?;
        validate_selector(request)?;
        transaction.validate_jwt_vc_profile()?;
        validate_profile_selection(request, &transaction)?;
        if transaction.status == CredentialTransactionStatus::Issued {
            return self.existing_response(request, &transaction).await;
        }
        if transaction.status == CredentialTransactionStatus::Signing {
            return Err(CredentialIssuanceError::IssuanceInProgress);
        }
        if transaction.status != CredentialTransactionStatus::Authorized
            || transaction.expires_at <= OffsetDateTime::now_utc()
        {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        let admitted_transaction = transaction.clone();
        validate_selection(request, &mut transaction, authorization_session.as_ref())?;
        let policy = format_policy(request, &transaction)?;
        let issuer = self
            .ports
            .issuer_resolver
            .resolve(&transaction, &policy.remote_format, false)
            .await?;
        validate_profile_issuer(&transaction, &issuer)?;
        apply_issuer_context(&mut transaction, &issuer);
        let proof_jwt = proof_jwt(request).ok_or(CredentialIssuanceError::ProofRequired)?;
        let proof_claims = unverified_proof_claims(proof_jwt)?;
        validate_audience(
            &proof_claims,
            &transaction.organization_id,
            &self.issuer_base_url,
        )?;
        let nonce = proof_claims
            .get("nonce")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(CredentialIssuanceError::InvalidNonce)?;
        let verified = self
            .ports
            .proof_verifier
            .verify(proof_jwt, nonce, &transaction.organization_id, &issuer)
            .await?;
        let prerequisite = if let Some(intent) = transaction.issuance_intent.as_ref() {
            let client = self.prerequisites.as_ref().ok_or_else(|| {
                CredentialIssuanceError::LifecycleUnavailable(
                    "prerequisite owner is not configured".into(),
                )
            })?;
            let acquired = client
                .evidence(intent)
                .await
                .map_err(|_| CredentialIssuanceError::ApplicationEligibilityDenied)?;
            acquired.validate_for_signing(
                &transaction,
                &verified,
                crate::verification_prerequisite::now_micros(),
            )?;
            Some(acquired)
        } else {
            None
        };
        let holder_key_thumbprint = prerequisite
            .as_ref()
            .map(|_| crate::verification_prerequisite::verified_holder_thumbprint(&verified))
            .transpose()?;
        match self.ports.nonce_repository.consume_proof_nonce(nonce).await {
            Ok(true) => {}
            Ok(false) => return Err(CredentialIssuanceError::InvalidNonce),
            Err(ProofNonceError::RepositoryUnavailable) => {
                return Err(CredentialIssuanceError::NonceRepositoryUnavailable);
            }
        }
        let issuer = self
            .ports
            .issuer_resolver
            .resolve(&transaction, &policy.remote_format, true)
            .await?;
        validate_profile_issuer(&transaction, &issuer)?;
        apply_issuer_context(&mut transaction, &issuer);
        self.ports
            .lifecycle
            .ensure_ready(&transaction, &issuer)
            .await?;
        self.sign_and_finalize(
            transaction,
            policy,
            issuer,
            verified,
            CredentialSigningAuthorization {
                transaction: &admitted_transaction,
                authorization_session: authorization_session.as_ref(),
                access_token,
                prerequisite: prerequisite.as_ref(),
                holder_key_thumbprint: holder_key_thumbprint.as_deref(),
            },
        )
        .await
    }

    async fn transaction(
        &self,
        access_token: &str,
    ) -> Result<
        (
            CredentialTransaction,
            Option<CredentialAuthorizationSession>,
        ),
        CredentialIssuanceError,
    > {
        match self
            .ports
            .repository
            .resolve_access_token_grant(access_token)
            .await?
        {
            CredentialAccessTokenGrant::Transaction(transaction) => Ok((*transaction, None)),
            CredentialAccessTokenGrant::LinkedTransaction {
                transaction,
                authorization_session,
            } => Ok((*transaction, Some(authorization_session))),
            CredentialAccessTokenGrant::Authorization(session) => {
                let transaction = self
                    .ports
                    .repository
                    .ensure_authorization_transaction(&session, access_token)
                    .await?;
                Ok((transaction, Some(session)))
            }
            CredentialAccessTokenGrant::Missing => Err(CredentialIssuanceError::InvalidAccessToken),
        }
    }

    fn verify_dpop(
        &self,
        transaction: &CredentialTransaction,
        session: Option<&CredentialAuthorizationSession>,
        dpop_proof: Option<&str>,
        endpoint_url: &str,
    ) -> Result<(), CredentialIssuanceError> {
        let transaction_jkt = transaction
            .claims
            .get("_dpop_jkt")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());
        let session_jkt = session.and_then(|session| session.dpop_jkt.as_deref());
        if transaction_jkt.is_some() && transaction_jkt != session_jkt && session.is_some() {
            return Err(CredentialIssuanceError::DpopMismatch);
        }
        let expected = session_jkt.or(transaction_jkt);
        match verify_bound_dpop(
            self.ports.dpop_verifier.as_ref(),
            expected,
            dpop_proof,
            "POST",
            endpoint_url,
        ) {
            Ok(()) => Ok(()),
            Err(BoundDpopError::Required) => Err(CredentialIssuanceError::DpopRequired),
            Err(BoundDpopError::Invalid) => Err(CredentialIssuanceError::InvalidDpopProof),
            Err(BoundDpopError::Mismatch) => Err(CredentialIssuanceError::DpopMismatch),
        }
    }

    async fn existing_response(
        &self,
        request: &CredentialRequest,
        transaction: &CredentialTransaction,
    ) -> Result<CredentialIssuanceOutcome, CredentialIssuanceError> {
        let existing = self
            .ports
            .repository
            .credential_by_transaction(&transaction.id)
            .await?
            .ok_or(CredentialIssuanceError::CredentialAlreadyIssued)?;
        reject_retired_open_badge(transaction, Some(&existing.credential))?;
        let policy = format_policy(request, transaction)?;
        let response = response(
            &existing.credential,
            policy.kind,
            &policy.response_format,
            existing.notification_id,
        )?;
        Ok(CredentialIssuanceOutcome {
            response,
            issued_credential: None,
            disposition: CredentialIssuanceDisposition::Replay,
        })
    }

    async fn sign_and_finalize(
        &self,
        transaction: CredentialTransaction,
        policy: FormatPolicy,
        issuer: IssuerContext,
        proof: VerifiedCredentialProof,
        authorization: CredentialSigningAuthorization<'_>,
    ) -> Result<CredentialIssuanceOutcome, CredentialIssuanceError> {
        if policy.kind == CredentialBuilderKind::Mdoc && proof.holder_jwk.is_none() {
            return Err(CredentialIssuanceError::MdocHolderKeyRequired);
        }
        let credential_id = reserved_credential_id(&transaction);
        let Some(transaction) = self
            .ports
            .repository
            .claim_for_signing(&transaction, &credential_id, &authorization)
            .await?
        else {
            return self.concurrent_response(&transaction, &policy).await;
        };
        let result = self
            .build_finalize_and_notify(&transaction, &credential_id, policy, issuer, proof)
            .await;
        if let Err(error) = &result {
            let _ = self
                .ports
                .repository
                .mark_failed_if_signing(&transaction.id, &error.repository_failure_reason())
                .await;
        }
        result
    }

    async fn concurrent_response(
        &self,
        expected: &CredentialTransaction,
        policy: &FormatPolicy,
    ) -> Result<CredentialIssuanceOutcome, CredentialIssuanceError> {
        let transaction_id = &expected.id;
        let current = self
            .ports
            .repository
            .transaction_by_id(transaction_id)
            .await?;
        if !current
            .as_ref()
            .is_some_and(|current| same_signing_target(expected, current))
        {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        let existing = self
            .ports
            .repository
            .credential_by_transaction(transaction_id)
            .await?;
        if let Some(current) = current
            .as_ref()
            .filter(|transaction| transaction.status == CredentialTransactionStatus::Issued)
        {
            if let Some(existing) = existing {
                reject_retired_open_badge(current, Some(&existing.credential))?;
                let response = response(
                    &existing.credential,
                    policy.kind,
                    &policy.response_format,
                    existing.notification_id,
                )?;
                return Ok(CredentialIssuanceOutcome {
                    response,
                    issued_credential: None,
                    disposition: CredentialIssuanceDisposition::ConcurrentRecovery,
                });
            }
        }
        Err(CredentialIssuanceError::IssuanceInProgress)
    }

    async fn build_finalize_and_notify(
        &self,
        transaction: &CredentialTransaction,
        credential_id: &str,
        policy: FormatPolicy,
        issuer: IssuerContext,
        proof: VerifiedCredentialProof,
    ) -> Result<CredentialIssuanceOutcome, CredentialIssuanceError> {
        let issued = materialize_credential(
            CredentialMaterializationContext {
                builder: self.ports.builder.as_ref(),
                lifecycle: self.ports.lifecycle.as_ref(),
                issuer_base_url: &self.issuer_base_url,
            },
            transaction,
            credential_id,
            &policy,
            issuer,
            proof,
        )
        .await?;
        let notification_id = self.ports.notification_ids.generate();
        self.ports
            .repository
            .finalize(transaction, &issued, &notification_id)
            .await?;
        self.ports
            .lifecycle
            .after_issued(transaction, &issued, &policy.response_format)
            .await?;
        let response = response(
            &issued.credential,
            policy.kind,
            &policy.response_format,
            notification_id,
        )?;
        Ok(CredentialIssuanceOutcome {
            response,
            issued_credential: Some(issued),
            disposition: CredentialIssuanceDisposition::Committed,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CredentialMaterializationContext<'a> {
    pub(crate) builder: &'a dyn CredentialBuilder,
    pub(crate) lifecycle: &'a dyn CredentialLifecycle,
    pub(crate) issuer_base_url: &'a str,
}

/// Reject retired profiles without changing stored credentials or authenticating claims.
pub(crate) fn reject_retired_open_badge(
    transaction: &CredentialTransaction,
    credential: Option<&str>,
) -> Result<(), CredentialIssuanceError> {
    let retired_stored = credential.is_some_and(|credential| {
        let document = serde_json::from_str(credential)
            .unwrap_or_else(|_| Value::String(credential.to_owned()));
        is_retired_ob2(&document)
    });
    if retired_stored
        || is_retired_ob2(&serde_json::json!({"type": transaction.credential_type}))
        || transaction
            .claims
            .get("_credential_document")
            .is_some_and(is_retired_ob2)
    {
        return Err(CredentialIssuanceError::RetiredOpenBadge);
    }
    Ok(())
}

pub(crate) async fn materialize_credential(
    context: CredentialMaterializationContext<'_>,
    transaction: &CredentialTransaction,
    credential_id: &str,
    policy: &FormatPolicy,
    issuer: IssuerContext,
    proof: VerifiedCredentialProof,
) -> Result<IssuedCredential, CredentialIssuanceError> {
    reject_retired_open_badge(transaction, None)?;
    transaction.validate_jwt_vc_profile()?;
    if transaction.jwt_vc_profile.is_some()
        && (transaction.claims.contains_key("_credential_document")
            || [
                "iat",
                "exp",
                "nbf",
                "validFrom",
                "validUntil",
                "issuanceDate",
                "expirationDate",
            ]
            .iter()
            .any(|key| transaction.claims.contains_key(*key)))
    {
        return Err(CredentialIssuanceError::InvalidTransactionState);
    }
    let status = context
        .lifecycle
        .allocate_status(transaction, credential_id, &policy.remote_format)
        .await?;
    let clean_claims = clean_claims(&transaction.claims);
    let disclosures = if policy.kind == CredentialBuilderKind::SdJwt
        && transaction.selective_disclosure_claims.is_empty()
    {
        clean_claims
            .keys()
            .filter(|name| !name.starts_with('_'))
            .cloned()
            .collect()
    } else {
        transaction.selective_disclosure_claims.clone()
    };
    let build_request = CredentialBuildRequest {
        issuer_key_binding: transaction.issuer_key_binding.clone(),
        organization_id: transaction.organization_id.clone(),
        kind: policy.kind,
        response_format: policy.response_format.clone(),
        remote_credential_format: policy.remote_format.clone(),
        credential_id: credential_id.to_owned(),
        credential_type: signing_credential_type(transaction, policy.kind, context.issuer_base_url),
        achievement_id: is_open_badge_type(transaction.credential_type.as_deref())
            .then(|| signing_vct(transaction, context.issuer_base_url)),
        subject_did: if policy.kind == CredentialBuilderKind::Mdoc {
            None
        } else {
            (!proof.holder_did.is_empty())
                .then_some(proof.holder_did.clone())
                .or_else(|| transaction.subject_did.clone())
        },
        holder_jwk: proof.holder_jwk,
        claims: clean_claims,
        credential_subject: transaction.claims.get("_credential_subject").cloned(),
        credential_document: transaction.claims.get("_credential_document").cloned(),
        selective_disclosure_claims: disclosures,
        validity_seconds: transaction.validity_days.saturating_mul(86_400),
        jwt_vc_signing_timing: transaction.jwt_vc_signing_timing,
        issuer: issuer.clone(),
        status_list_entries: status.entries.clone(),
    };
    let built = context.builder.build(&build_request).await?;
    if built.credential_id != credential_id {
        return Err(CredentialIssuanceError::BuilderChangedCredentialId);
    }
    reject_retired_open_badge(transaction, Some(&built.credential))?;
    let (issued_at, expires_at) = if let Some(timing) = transaction.jwt_vc_signing_timing {
        (
            marty_service_contracts::utc_timestamp::from_unix_parts(
                timing.signature_issued_at(),
                0,
            )
            .ok_or(CredentialIssuanceError::InvalidTransactionState)?,
            timing
                .credential_valid_until()
                .and_then(|value| {
                    marty_service_contracts::utc_timestamp::from_unix_parts(
                        value.timestamp(),
                        value.timestamp_subsec_nanos(),
                    )
                })
                .ok_or(CredentialIssuanceError::InvalidTransactionState)?,
        )
    } else {
        let issued_at = OffsetDateTime::now_utc();
        (
            issued_at,
            issued_at + Duration::days(transaction.validity_days),
        )
    };
    Ok(IssuedCredential {
        id: credential_id.to_owned(),
        transaction_id: transaction.id.clone(),
        organization_id: transaction.organization_id.clone(),
        credential_template_id: transaction.credential_template_id.clone(),
        applicant_id: transaction.applicant_id.clone(),
        subject_did: build_request.subject_did,
        issuer_did: issuer.issuer_did,
        revocation_profile_id: status.revocation_profile_id,
        renewed_from_credential_id: transaction.renewal_of_credential_id.clone(),
        status_list_entries: status.entries,
        credential_hash: format!("{:x}", Sha256::digest(built.credential.as_bytes())),
        credential: built.credential,
        issued_at,
        expires_at,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FormatPolicy {
    pub(crate) kind: CredentialBuilderKind,
    pub(crate) response_format: String,
    pub(crate) remote_format: String,
}

fn bearer_token(authorization: Option<&str>) -> Result<&str, CredentialIssuanceError> {
    authorization
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty())
        .ok_or(CredentialIssuanceError::MissingAuthorization)
}

fn validate_selector(request: &CredentialRequest) -> Result<(), CredentialIssuanceError> {
    if request.credential_configuration_id.is_some() && request.credential_identifier.is_some() {
        return Err(CredentialIssuanceError::SelectorRequired);
    }
    if request.credential_configuration_id.is_none()
        && request.credential_identifier.is_none()
        && request.legacy_format.is_none()
    {
        return Err(CredentialIssuanceError::SelectorRequired);
    }
    Ok(())
}

fn validate_selection(
    request: &CredentialRequest,
    transaction: &mut CredentialTransaction,
    session: Option<&CredentialAuthorizationSession>,
) -> Result<(), CredentialIssuanceError> {
    validate_profile_selection(request, transaction)?;
    if transaction.jwt_vc_profile.is_some() {
        if session.is_some() {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        return Ok(());
    }
    if let Some(configuration_id) = &request.credential_configuration_id {
        let valid = if let Some(session) = session {
            session
                .credential_configuration_ids
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
        } else {
            let credential_type = transaction.credential_type.as_deref().unwrap_or("default");
            let mut valid = BTreeSet::from([credential_configuration_id_for_format(
                credential_type,
                &transaction.credential_payload_format,
            )]);
            for variant in transaction
                .wallet_configs
                .iter()
                .filter_map(|config| config.get("format_variant").and_then(Value::as_str))
            {
                valid.insert(credential_configuration_id_for_format(
                    credential_type,
                    variant,
                ));
            }
            valid
        };
        if !valid.contains(configuration_id) {
            return Err(CredentialIssuanceError::UnknownConfiguration(
                configuration_id.clone(),
            ));
        }
        if session.is_some() {
            transaction.credential_type = Some(
                configuration_id
                    .split_once('#')
                    .map_or(configuration_id.as_str(), |(base, _)| base)
                    .to_owned(),
            );
        }
    }
    if let Some(identifier) = &request.credential_identifier {
        let valid = session.is_some_and(|session| {
            session
                .credential_configuration_ids
                .iter()
                .any(|value| value == identifier)
        });
        if !valid {
            return Err(CredentialIssuanceError::UnknownIdentifier(
                identifier.clone(),
            ));
        }
    }
    Ok(())
}

fn validate_profile_selection(
    request: &CredentialRequest,
    transaction: &CredentialTransaction,
) -> Result<(), CredentialIssuanceError> {
    if let Some(selection) = &transaction.jwt_vc_profile {
        if request.credential_configuration_id.as_deref() != Some(selection.configuration_id())
            || request.credential_identifier.is_some()
            || request.legacy_format.is_some()
        {
            return Err(CredentialIssuanceError::UnknownIdentifier(
                request
                    .credential_configuration_id
                    .clone()
                    .unwrap_or_default(),
            ));
        }
    } else if request
        .credential_configuration_id
        .as_deref()
        .is_some_and(|id| id.ends_with(marty_jwt_vc_issuance::DIRECT_CONFIGURATION_SUFFIX))
    {
        return Err(CredentialIssuanceError::UnknownIdentifier(
            request
                .credential_configuration_id
                .clone()
                .unwrap_or_default(),
        ));
    }
    Ok(())
}

fn format_policy(
    request: &CredentialRequest,
    transaction: &CredentialTransaction,
) -> Result<FormatPolicy, CredentialIssuanceError> {
    transaction.validate_jwt_vc_profile()?;
    validate_profile_selection(request, transaction)?;
    if transaction.jwt_vc_profile.is_some() {
        return Ok(FormatPolicy {
            kind: CredentialBuilderKind::JwtVcJson,
            response_format: marty_jwt_vc_issuance::DIRECT_WIRE_FORMAT.into(),
            remote_format: marty_jwt_vc_issuance::DIRECT_WIRE_FORMAT.into(),
        });
    }
    let response_format = request.legacy_format.clone().unwrap_or_else(|| {
        request
            .credential_configuration_id
            .as_deref()
            .or(request.credential_identifier.as_deref())
            .and_then(format_from_configuration_id)
            .map(str::to_owned)
            .unwrap_or_else(|| default_request_format(&transaction.credential_payload_format))
    });
    let normalized = normalize_format(&transaction.credential_payload_format);
    let kind = if MDOC_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        CredentialBuilderKind::Mdoc
    } else if DATA_INTEGRITY_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        CredentialBuilderKind::DataIntegrity
    } else if SD_JWT_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        CredentialBuilderKind::SdJwt
    } else if JWT_VC_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        CredentialBuilderKind::JwtVcJson
    } else {
        return Err(CredentialIssuanceError::UnsupportedFormat(normalized));
    };
    let remote_format = remote_credential_format(&transaction.credential_payload_format)?;
    Ok(FormatPolicy {
        kind,
        response_format,
        remote_format,
    })
}

pub(crate) fn didcomm_format_policy(
    transaction: &CredentialTransaction,
) -> Result<FormatPolicy, CredentialIssuanceError> {
    let normalized = normalize_format(&transaction.credential_payload_format);
    if !SD_JWT_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        return Err(CredentialIssuanceError::UnsupportedFormat(normalized));
    }
    Ok(FormatPolicy {
        kind: CredentialBuilderKind::SdJwt,
        response_format: "vc+sd-jwt".to_owned(),
        remote_format: remote_credential_format(&transaction.credential_payload_format)?,
    })
}

pub(crate) fn remote_credential_format(
    payload_format: &str,
) -> Result<String, CredentialIssuanceError> {
    let normalized = normalize_format(payload_format);
    if payload_format == marty_jwt_vc_issuance::DIRECT_PAYLOAD_FORMAT {
        return Ok(marty_jwt_vc_issuance::DIRECT_WIRE_FORMAT.into());
    }
    if MDOC_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        Ok("mso_mdoc".to_owned())
    } else if DATA_INTEGRITY_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        Ok("ldp_vc".to_owned())
    } else if SD_JWT_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        Ok("dc+sd-jwt".to_owned())
    } else if JWT_VC_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        Ok("jwt_vc_json".to_owned())
    } else {
        Err(CredentialIssuanceError::UnsupportedFormat(normalized))
    }
}

fn normalize_format(value: &str) -> String {
    value.trim().to_ascii_lowercase().replace('-', "_")
}

fn format_from_configuration_id(value: &str) -> Option<&'static str> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.ends_with("#credential-manager") || normalized.ends_with("#sd-jwt") {
        Some("dc+sd-jwt")
    } else if normalized.ends_with("#mdoc") || normalized.ends_with("#apple-wallet") {
        Some("mso_mdoc")
    } else if normalized.ends_with("#ldp-vc") {
        Some("ldp_vc")
    } else {
        None
    }
}

fn default_request_format(payload_format: &str) -> String {
    let normalized = normalize_format(payload_format);
    if MDOC_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        "mso_mdoc"
    } else if DATA_INTEGRITY_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        "ldp_vc"
    } else if SD_JWT_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        "vc+sd-jwt"
    } else {
        "jwt_vc_json"
    }
    .to_owned()
}

pub(crate) fn credential_configuration_id_for_format(base: &str, variant: &str) -> String {
    let normalized = normalize_format(variant);
    if MDOC_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        format!("{base}#mdoc")
    } else if DATA_INTEGRITY_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        format!("{base}#ldp-vc")
    } else if JWT_VC_PAYLOAD_FORMATS.contains(&normalized.as_str()) {
        base.to_owned()
    } else if normalized == "credential_manager" {
        format!("{base}#credential-manager")
    } else if normalized == "apple_wallet" {
        format!("{base}#apple-wallet")
    } else {
        format!("{base}#sd-jwt")
    }
}

fn proof_jwt(request: &CredentialRequest) -> Option<&str> {
    request
        .proofs
        .as_ref()?
        .get("jwt")?
        .as_array()?
        .first()?
        .as_str()
}

fn unverified_proof_claims(proof: &str) -> Result<Map<String, Value>, CredentialIssuanceError> {
    let mut parts = proof.split('.');
    let _header = parts.next();
    let payload = parts
        .next()
        .ok_or(CredentialIssuanceError::MalformedProof)?;
    if parts.next().is_none() || parts.next().is_some() {
        return Err(CredentialIssuanceError::MalformedProof);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| CredentialIssuanceError::MalformedProof)?;
    serde_json::from_slice::<Value>(&decoded)
        .map_err(|_| CredentialIssuanceError::MalformedProof)?
        .as_object()
        .cloned()
        .ok_or(CredentialIssuanceError::MalformedProof)
}

fn allowed_audience_paths(organization_id: &str) -> [String; 4] {
    [
        format!("/org/{organization_id}"),
        format!("/org/{organization_id}/credential-manager"),
        format!("/org/{organization_id}/apple-wallet"),
        format!("/org/{organization_id}/waltid"),
    ]
}

fn validate_audience(
    claims: &Map<String, Value>,
    organization_id: &str,
    issuer_base_url: &str,
) -> Result<(), CredentialIssuanceError> {
    let audience = claims.get("aud").and_then(Value::as_str).unwrap_or("");
    let allowed = allowed_audience_paths(organization_id);
    if !allowed
        .iter()
        .any(|path| audience == format!("{issuer_base_url}{path}"))
    {
        return Err(CredentialIssuanceError::AudienceMismatch {
            allowed,
            actual: audience.to_owned(),
        });
    }
    Ok(())
}

fn clean_claims(claims: &Map<String, Value>) -> Map<String, Value> {
    claims
        .iter()
        .filter(|(name, _)| !INTERNAL_CLAIM_FIELDS.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

pub(crate) fn reserved_credential_id(transaction: &CredentialTransaction) -> String {
    transaction
        .reserved_credential_id
        .clone()
        .or_else(|| {
            transaction
                .claims
                .get("_credential_document")
                .and_then(Value::as_object)
                .and_then(|document| document.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| {
            format!(
                "urn:uuid:{}",
                Uuid::new_v5(
                    &Uuid::NAMESPACE_URL,
                    format!("marty:issuance:{}", transaction.id).as_bytes()
                )
            )
        })
}

fn signing_credential_type(
    transaction: &CredentialTransaction,
    kind: CredentialBuilderKind,
    issuer_base_url: &str,
) -> String {
    let credential_type = transaction
        .credential_type
        .as_deref()
        .unwrap_or("org.iso.18013.5.1.mDL");
    if matches!(
        kind,
        CredentialBuilderKind::Mdoc | CredentialBuilderKind::JwtVcJson
    ) {
        return credential_type.to_owned();
    }
    transaction
        .claims
        .get("_vct")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if credential_type.starts_with("http") {
                credential_type.to_owned()
            } else {
                format!("{issuer_base_url}/credentials/{credential_type}")
            }
        })
}

fn signing_vct(transaction: &CredentialTransaction, issuer_base_url: &str) -> String {
    let credential_type = transaction
        .credential_type
        .as_deref()
        .unwrap_or("VerifiableCredential");
    transaction
        .claims
        .get("_vct")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if credential_type.starts_with("http") {
                credential_type.to_owned()
            } else {
                format!("{issuer_base_url}/credentials/{credential_type}")
            }
        })
}

fn is_open_badge_type(value: Option<&str>) -> bool {
    matches!(
        value
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "open_badge" | "open_badge_v3" | "openbadgecredential"
    )
}

fn validate_profile_issuer(
    transaction: &CredentialTransaction,
    issuer: &IssuerContext,
) -> Result<(), CredentialIssuanceError> {
    validate_bound_issuer(transaction, issuer)?;
    if (transaction.jwt_vc_profile.is_some() || transaction.issuance_intent.is_some())
        && (transaction.issuer_profile_id.as_deref() != Some(issuer.issuer_profile_id.as_str())
            || transaction.issuer_did.as_deref() != Some(issuer.issuer_did.as_str())
            || transaction.issuer_algorithm.as_deref() != Some(issuer.algorithm.as_str())
            || transaction.signing_service_id.as_deref()
                != Some(issuer.signing_service_id.as_str()))
    {
        return Err(CredentialIssuanceError::InvalidTransactionState);
    }
    Ok(())
}

pub(crate) fn apply_issuer_context(
    transaction: &mut CredentialTransaction,
    issuer: &IssuerContext,
) {
    transaction.issuer_profile_id = Some(issuer.issuer_profile_id.clone());
    transaction.issuer_did = Some(issuer.issuer_did.clone());
    transaction.issuer_algorithm = Some(issuer.algorithm.clone());
    transaction.signing_service_id = Some(issuer.signing_service_id.clone());
}

fn response(
    credential: &str,
    kind: CredentialBuilderKind,
    response_format: &str,
    notification_id: String,
) -> Result<CredentialResponse, CredentialIssuanceError> {
    let credential = if kind == CredentialBuilderKind::DataIntegrity {
        let document: Value = serde_json::from_str(credential)
            .map_err(|_| CredentialIssuanceError::InvalidStoredDataIntegrityCredential)?;
        if !document.is_object() || !document["proof"].is_object() {
            return Err(CredentialIssuanceError::InvalidStoredDataIntegrityCredential);
        }
        document
    } else {
        Value::String(credential.to_owned())
    };
    Ok(CredentialResponse {
        credentials: vec![serde_json::json!({
            "format": response_format,
            "credential": credential,
        })],
        notification_id,
    })
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum CredentialIssuanceError {
    #[error("missing or invalid authorization")]
    MissingAuthorization,
    #[error("invalid access token")]
    InvalidAccessToken,
    #[error("DPoP proof is required")]
    DpopRequired,
    #[error("invalid DPoP proof")]
    InvalidDpopProof,
    #[error("DPoP proof does not match access token")]
    DpopMismatch,
    #[error("exactly one credential selector is required")]
    SelectorRequired,
    #[error("credential already issued")]
    CredentialAlreadyIssued,
    #[error("invalid transaction state")]
    InvalidTransactionState,
    #[error("unknown credential configuration: {0}")]
    UnknownConfiguration(String),
    #[error("unknown credential identifier: {0}")]
    UnknownIdentifier(String),
    #[error("proof is required")]
    ProofRequired,
    #[error("proof JWT could not be decoded")]
    MalformedProof,
    #[error("proof audience mismatch")]
    AudienceMismatch {
        allowed: [String; 4],
        actual: String,
    },
    #[error("invalid proof nonce")]
    InvalidNonce,
    #[error("invalid proof: {0}")]
    InvalidProof(String),
    #[error("invalid credential request: {0}")]
    InvalidCredentialRequest(String),
    #[error("proof nonce repository is unavailable")]
    NonceRepositoryUnavailable,
    #[error("mso_mdoc requires a verified holder public JWK")]
    MdocHolderKeyRequired,
    #[error("unsupported credential format: {0}")]
    UnsupportedFormat(String),
    #[error("Open Badges 2.0 is retired; request a newly issued Open Badges 3.0 credential")]
    RetiredOpenBadge,
    #[error("credential issuance is in progress")]
    IssuanceInProgress,
    #[error("credential builder changed the reserved credential ID")]
    BuilderChangedCredentialId,
    #[error("stored ldp_vc credential is invalid")]
    InvalidStoredDataIntegrityCredential,
    #[error("issuer identity is unavailable: {0}")]
    IssuerUnavailable(String),
    #[error("credential signing is unavailable: {0}")]
    SigningUnavailable(String),
    #[error("{0}")]
    SigningResponse(crate::SigningResponseFailure),
    #[error("credential lifecycle dependency is unavailable: {0}")]
    LifecycleUnavailable(String),
    #[error("the credential template has no revocation profile")]
    RevocationProfileRequired,
    #[error("credential eligibility requirements are not satisfied")]
    ApplicationEligibilityDenied,
    #[error("credential repository is unavailable")]
    RepositoryUnavailable,
}

impl CredentialIssuanceError {
    pub(crate) fn repository_failure_reason(&self) -> String {
        match self {
            Self::SigningResponse(cause) => cause
                .credential_detail()
                .filter(|detail| !detail.contains('\0'))
                .unwrap_or_else(|| {
                    // Text-oriented reason consumers cannot represent unpaired Python
                    // surrogates or PostgreSQL NUL. The current PostgreSQL adapter
                    // ignores this reason and updates status only; this projection
                    // preserves the port argument, not persisted diagnostic parity.
                    // Keep the typed cause for the HTTP renderer, without replacing
                    // characters or introducing a new persisted encoding. This marker
                    // is a native text-storage boundary, not Python persistence parity.
                    "Remote signing response diagnostic is not representable as database text"
                        .into()
                }),
            _ => self.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn transaction_names_round_trip_the_persisted_contract() {
        use super::CredentialTransactionStatus;
        for (status, expected) in [
            (CredentialTransactionStatus::Pending, "pending"),
            (CredentialTransactionStatus::Authorized, "authorized"),
            (CredentialTransactionStatus::Signing, "signing"),
            (CredentialTransactionStatus::Issued, "issued"),
            (CredentialTransactionStatus::Failed, "failed"),
            (CredentialTransactionStatus::Expired, "expired"),
            (CredentialTransactionStatus::Revoked, "revoked"),
        ] {
            assert_eq!(status.as_str(), expected);
            assert_eq!(
                CredentialTransactionStatus::try_from(expected).unwrap(),
                status
            );
        }
        for invalid in ["", "Pending", " pending", "unknown"] {
            assert!(CredentialTransactionStatus::try_from(invalid).is_err());
        }
    }

    use serde_json::{json, Map, Value};

    use super::{
        clean_claims, credential_configuration_id_for_format, format_policy,
        reserved_credential_id, same_signing_target, validate_audience, validate_selector,
        AllocatedCredentialStatus, BuiltCredential, CredentialAuthorizationSession,
        CredentialBuildRequest, CredentialBuilderKind, CredentialIssuanceDisposition,
        CredentialIssuanceOutcome, CredentialRequest, CredentialResponse, CredentialTransaction,
        CredentialTransactionStatus, ExistingCredential, IssuedCredential, IssuerContext,
        VerifiedCredentialProof,
    };

    fn transaction() -> CredentialTransaction {
        CredentialTransaction {
            issuer_key_binding: None,
            jwt_vc_profile: None,
            jwt_vc_signing_timing: None,
            issuance_intent: None,

            id: "tx-signing-contract".to_owned(),
            organization_id: "org-a".to_owned(),
            credential_template_id: "template-a".to_owned(),
            revocation_profile_id: None,
            renewal_of_credential_id: None,
            applicant_id: None,
            application_id: None,
            subject_did: None,
            idempotency_key_hash: None,
            idempotency_request_hash: None,
            status: CredentialTransactionStatus::Authorized,
            pre_authorized_code: "pre-auth".to_owned(),
            nonce: Some("proof-nonce".to_owned()),
            claims: serde_json::from_value(json!({
                "achievement": "Portable Canvas",
                "applicant_id": "internal",
            }))
            .expect("claims"),
            credential_type: Some("OpenBadgeCredential".to_owned()),
            selective_disclosure_claims: vec![],
            zk_predicate_claims: vec![],
            credential_payload_format: "w3c_vcdm_v2_sd_jwt".to_owned(),
            wallet_configs: vec![],
            validity_days: 365,
            renewable: false,
            renewal_window_days: 30,
            delivery_mode: "wallet_only".to_owned(),
            issuer_profile_id: None,
            issuer_mode: "org_managed".to_owned(),
            issuer_did: None,
            issuer_algorithm: None,
            signing_service_id: None,
            reserved_credential_id: None,
            oid4vci_client_id: None,
            created_at: time::OffsetDateTime::now_utc(),
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(7),
        }
    }

    #[test]
    fn unbound_managed_offers_require_reissue_before_proof_consumption() {
        let mut offer = transaction();
        let mut issuer = IssuerContext {
            issuer_profile_id: "profile".into(),
            issuer_did: "did:web:issuer.example".into(),
            signing_service_id: "managed-openbao-transit".into(),
            algorithm: "ES256".into(),
            verification_method_id: None,
            public_jwk: None,
            certificate_chain: vec![],
            raw_context: json!({}),
        };
        for (algorithm, format) in [
            ("ES256", "w3c_vcdm_v2_sd_jwt"),
            ("ES384", "w3c_vcdm_v2_sd_jwt"),
            ("EdDSA", "w3c_vcdm_v2_sd_jwt"),
            ("RS256", "w3c_vcdm_v2_sd_jwt"),
            ("PS512", "w3c_vcdm_v2_sd_jwt"),
            ("ES256", "mso_mdoc"),
            ("ES384", "mso_mdoc"),
        ] {
            issuer.algorithm = algorithm.into();
            offer.credential_payload_format = format.into();
            assert_eq!(
                super::validate_profile_issuer(&offer, &issuer),
                Err(super::CredentialIssuanceError::InvalidTransactionState)
            );
        }
        assert!(super::worker_key_profile("ES512", "dc+sd-jwt").is_none());
        assert!(super::worker_key_profile("EdDSA", "mso_mdoc").is_none());
        offer.credential_payload_format = "jwt_vc_json".into();
        assert!(super::validate_profile_issuer(&offer, &issuer).is_ok());
    }

    #[test]
    fn credential_pipeline_debug_output_is_stable_and_fully_redacted() {
        fn canary_object(key: &str, value: &str) -> Value {
            Value::Object(Map::from_iter([(
                key.to_owned(),
                Value::String(value.to_owned()),
            )]))
        }

        fn assert_redacted<T: std::fmt::Debug>(value: &T, canaries: &[&str]) -> String {
            let compact = format!("{value:?}");
            let pretty = format!("{value:#?}");
            assert!(pretty.contains("[REDACTED]"));
            for canary in canaries {
                assert!(
                    !compact.contains(canary),
                    "compact credential diagnostic exposed canary: {canary}"
                );
                assert!(
                    !pretty.contains(canary),
                    "pretty credential diagnostic exposed canary: {canary}"
                );
            }
            compact
        }

        const PROOF_CANARIES: &[&str] = &[
            "proof-holder-did-canary",
            "proof-jwk-kty-canary",
            "proof-jwk-crv-canary",
            "proof-jwk-x-canary",
            "proof-jwk-y-canary",
            "proof-jwk-d-canary",
            "proof-jwk-p-canary",
            "proof-jwk-q-canary",
            "proof-jwk-dp-canary",
            "proof-jwk-dq-canary",
            "proof-jwk-qi-canary",
            "proof-jwk-oth-canary",
            "proof-jwk-k-canary",
        ];
        let proof = VerifiedCredentialProof {
            holder_did: PROOF_CANARIES[0].to_owned(),
            holder_jwk: Some(json!({
                "kty": PROOF_CANARIES[1],
                "crv": PROOF_CANARIES[2],
                "x": PROOF_CANARIES[3],
                "y": PROOF_CANARIES[4],
                "d": PROOF_CANARIES[5],
                "p": PROOF_CANARIES[6],
                "q": PROOF_CANARIES[7],
                "dp": PROOF_CANARIES[8],
                "dq": PROOF_CANARIES[9],
                "qi": PROOF_CANARIES[10],
                "oth": [{"r": PROOF_CANARIES[11]}],
                "k": PROOF_CANARIES[12],
            })),
        };

        const REQUEST_CANARIES: &[&str] = &[
            "request-organization-canary",
            "request-response-format-canary",
            "request-remote-format-canary",
            "request-credential-id-canary",
            "request-credential-type-canary",
            "request-achievement-id-canary",
            "request-subject-did-canary",
            "request-holder-jwk-kty-canary",
            "request-holder-jwk-crv-canary",
            "request-holder-jwk-x-canary",
            "request-holder-jwk-y-canary",
            "request-holder-jwk-d-canary",
            "request-holder-jwk-p-canary",
            "request-holder-jwk-q-canary",
            "request-holder-jwk-dp-canary",
            "request-holder-jwk-dq-canary",
            "request-holder-jwk-qi-canary",
            "request-holder-jwk-oth-canary",
            "request-holder-jwk-k-canary",
            "request-claim-name-canary",
            "request-claim-value-canary",
            "request-subject-name-canary",
            "request-subject-value-canary",
            "request-document-name-canary",
            "request-document-value-canary",
            "request-disclosure-name-canary",
            "request-status-scalar-canary",
            "request-issuer-profile-canary",
            "request-issuer-did-canary",
            "request-signing-service-canary",
            "request-algorithm-canary",
            "request-verification-method-canary",
            "request-issuer-jwk-kty-canary",
            "request-issuer-jwk-d-canary",
            "request-certificate-leaf-canary",
            "request-certificate-intermediate-canary",
            "request-raw-context-name-canary",
            "request-raw-context-value-canary",
            "request-status-name-canary",
            "request-status-value-canary",
            "request-issuer-jwk-crv-canary",
            "request-issuer-jwk-x-canary",
            "request-issuer-jwk-y-canary",
            "request-issuer-jwk-p-canary",
            "request-issuer-jwk-q-canary",
            "request-issuer-jwk-dp-canary",
            "request-issuer-jwk-dq-canary",
            "request-issuer-jwk-qi-canary",
            "request-issuer-jwk-oth-canary",
            "request-issuer-jwk-k-canary",
        ];
        let request = CredentialBuildRequest {
            issuer_key_binding: None,
            jwt_vc_signing_timing: None,

            organization_id: REQUEST_CANARIES[0].to_owned(),
            kind: CredentialBuilderKind::SdJwt,
            response_format: REQUEST_CANARIES[1].to_owned(),
            remote_credential_format: REQUEST_CANARIES[2].to_owned(),
            credential_id: REQUEST_CANARIES[3].to_owned(),
            credential_type: REQUEST_CANARIES[4].to_owned(),
            achievement_id: Some(REQUEST_CANARIES[5].to_owned()),
            subject_did: Some(REQUEST_CANARIES[6].to_owned()),
            holder_jwk: Some(json!({
                "kty": REQUEST_CANARIES[7],
                "crv": REQUEST_CANARIES[8],
                "x": REQUEST_CANARIES[9],
                "y": REQUEST_CANARIES[10],
                "d": REQUEST_CANARIES[11],
                "p": REQUEST_CANARIES[12],
                "q": REQUEST_CANARIES[13],
                "dp": REQUEST_CANARIES[14],
                "dq": REQUEST_CANARIES[15],
                "qi": REQUEST_CANARIES[16],
                "oth": [{"r": REQUEST_CANARIES[17]}],
                "k": REQUEST_CANARIES[18],
            })),
            claims: Map::from_iter([(
                REQUEST_CANARIES[19].to_owned(),
                Value::String(REQUEST_CANARIES[20].to_owned()),
            )]),
            credential_subject: Some(canary_object(REQUEST_CANARIES[21], REQUEST_CANARIES[22])),
            credential_document: Some(canary_object(REQUEST_CANARIES[23], REQUEST_CANARIES[24])),
            selective_disclosure_claims: vec![REQUEST_CANARIES[25].to_owned()],
            validity_seconds: 9_876_543_210,
            issuer: IssuerContext {
                issuer_profile_id: REQUEST_CANARIES[27].to_owned(),
                issuer_did: REQUEST_CANARIES[28].to_owned(),
                signing_service_id: REQUEST_CANARIES[29].to_owned(),
                algorithm: REQUEST_CANARIES[30].to_owned(),
                verification_method_id: Some(REQUEST_CANARIES[31].to_owned()),
                public_jwk: Some(json!({
                    "kty": REQUEST_CANARIES[32],
                    "d": REQUEST_CANARIES[33],
                    "crv": REQUEST_CANARIES[40],
                    "x": REQUEST_CANARIES[41],
                    "y": REQUEST_CANARIES[42],
                    "p": REQUEST_CANARIES[43],
                    "q": REQUEST_CANARIES[44],
                    "dp": REQUEST_CANARIES[45],
                    "dq": REQUEST_CANARIES[46],
                    "qi": REQUEST_CANARIES[47],
                    "oth": [{"r": REQUEST_CANARIES[48]}],
                    "k": REQUEST_CANARIES[49],
                })),
                certificate_chain: vec![
                    REQUEST_CANARIES[34].to_owned(),
                    REQUEST_CANARIES[35].to_owned(),
                ],
                raw_context: canary_object(REQUEST_CANARIES[36], REQUEST_CANARIES[37]),
            },
            status_list_entries: vec![
                canary_object(REQUEST_CANARIES[38], REQUEST_CANARIES[39]),
                json!(REQUEST_CANARIES[26]),
            ],
        };

        const BUILT_CANARIES: &[&str] = &[
            "built-credential-id-canary",
            "built-signed-header-canary",
            "built-signed-payload-canary",
            "built-signature-canary",
            "built-disclosure-one-canary",
            "built-disclosure-two-canary",
        ];
        let built = BuiltCredential {
            credential_id: BUILT_CANARIES[0].to_owned(),
            credential: format!(
                "{}.{}.{}~{}~{}~",
                BUILT_CANARIES[1],
                BUILT_CANARIES[2],
                BUILT_CANARIES[3],
                BUILT_CANARIES[4],
                BUILT_CANARIES[5]
            ),
        };

        const TRANSPORT_CANARIES: &[&str] = &[
            "request-proof-name-canary",
            "request-proof-jwt-canary",
            "request-configuration-id-canary",
            "request-credential-identifier-canary",
            "request-legacy-format-canary",
            "response-credential-name-canary",
            "response-signed-credential-canary",
            "response-notification-id-canary",
        ];
        let credential_request = CredentialRequest {
            proofs: Some(Map::from_iter([(
                TRANSPORT_CANARIES[0].to_owned(),
                json!([TRANSPORT_CANARIES[1]]),
            )])),
            credential_configuration_id: Some(TRANSPORT_CANARIES[2].to_owned()),
            credential_identifier: Some(TRANSPORT_CANARIES[3].to_owned()),
            legacy_format: Some(TRANSPORT_CANARIES[4].to_owned()),
        };
        let response = CredentialResponse {
            credentials: vec![canary_object(TRANSPORT_CANARIES[5], TRANSPORT_CANARIES[6])],
            notification_id: TRANSPORT_CANARIES[7].to_owned(),
        };

        const TRANSACTION_CANARIES: &[&str] = &[
            "transaction-id-canary",
            "transaction-organization-canary",
            "transaction-template-canary",
            "transaction-revocation-profile-canary",
            "transaction-renewal-source-canary",
            "transaction-applicant-canary",
            "transaction-application-canary",
            "transaction-subject-did-canary",
            "transaction-idempotency-key-canary",
            "transaction-idempotency-request-canary",
            "transaction-pre-authorized-code-canary",
            "transaction-nonce-canary",
            "transaction-claim-name-canary",
            "transaction-claim-value-canary",
            "transaction-disclosure-canary",
            "transaction-predicate-canary",
            "transaction-wallet-config-canary",
            "transaction-issuer-profile-canary",
            "transaction-issuer-did-canary",
            "transaction-signing-service-canary",
            "transaction-reserved-credential-canary",
            "transaction-client-canary",
            "transaction-credential-type-canary",
            "transaction-payload-format-canary",
            "transaction-delivery-mode-canary",
            "transaction-issuer-mode-canary",
            "transaction-issuer-algorithm-canary",
            "2031-02-03T04:05:06Z",
            "2032-03-04T05:06:07Z",
        ];
        let mut diagnostic_transaction = transaction();
        diagnostic_transaction.id = TRANSACTION_CANARIES[0].to_owned();
        diagnostic_transaction.organization_id = TRANSACTION_CANARIES[1].to_owned();
        diagnostic_transaction.credential_template_id = TRANSACTION_CANARIES[2].to_owned();
        diagnostic_transaction.revocation_profile_id = Some(TRANSACTION_CANARIES[3].to_owned());
        diagnostic_transaction.renewal_of_credential_id = Some(TRANSACTION_CANARIES[4].to_owned());
        diagnostic_transaction.applicant_id = Some(TRANSACTION_CANARIES[5].to_owned());
        diagnostic_transaction.application_id = Some(TRANSACTION_CANARIES[6].to_owned());
        diagnostic_transaction.subject_did = Some(TRANSACTION_CANARIES[7].to_owned());
        diagnostic_transaction.idempotency_key_hash = Some(TRANSACTION_CANARIES[8].to_owned());
        diagnostic_transaction.idempotency_request_hash = Some(TRANSACTION_CANARIES[9].to_owned());
        diagnostic_transaction.pre_authorized_code = TRANSACTION_CANARIES[10].to_owned();
        diagnostic_transaction.nonce = Some(TRANSACTION_CANARIES[11].to_owned());
        diagnostic_transaction.claims = Map::from_iter([(
            TRANSACTION_CANARIES[12].to_owned(),
            Value::String(TRANSACTION_CANARIES[13].to_owned()),
        )]);
        diagnostic_transaction.selective_disclosure_claims =
            vec![TRANSACTION_CANARIES[14].to_owned()];
        diagnostic_transaction.zk_predicate_claims = vec![TRANSACTION_CANARIES[15].to_owned()];
        diagnostic_transaction.wallet_configs = vec![json!(TRANSACTION_CANARIES[16])];
        diagnostic_transaction.issuer_profile_id = Some(TRANSACTION_CANARIES[17].to_owned());
        diagnostic_transaction.issuer_did = Some(TRANSACTION_CANARIES[18].to_owned());
        diagnostic_transaction.issuer_algorithm = Some(TRANSACTION_CANARIES[26].to_owned());
        diagnostic_transaction.signing_service_id = Some(TRANSACTION_CANARIES[19].to_owned());
        diagnostic_transaction.reserved_credential_id = Some(TRANSACTION_CANARIES[20].to_owned());
        diagnostic_transaction.oid4vci_client_id = Some(TRANSACTION_CANARIES[21].to_owned());
        diagnostic_transaction.credential_type = Some(TRANSACTION_CANARIES[22].to_owned());
        diagnostic_transaction.credential_payload_format = TRANSACTION_CANARIES[23].to_owned();
        diagnostic_transaction.delivery_mode = TRANSACTION_CANARIES[24].to_owned();
        diagnostic_transaction.issuer_mode = TRANSACTION_CANARIES[25].to_owned();
        diagnostic_transaction.created_at =
            marty_service_contracts::utc_timestamp::parse(TRANSACTION_CANARIES[27])
                .expect("transaction created-at canary");
        diagnostic_transaction.expires_at =
            marty_service_contracts::utc_timestamp::parse(TRANSACTION_CANARIES[28])
                .expect("transaction expiry canary");

        const PERSISTENCE_CANARIES: &[&str] = &[
            "authorization-id-canary",
            "authorization-organization-canary",
            "authorization-issuer-state-canary",
            "authorization-configuration-canary",
            "authorization-dpop-canary",
            "existing-credential-id-canary",
            "existing-signed-credential-canary",
            "issued-credential-id-canary",
            "issued-transaction-id-canary",
            "issued-organization-canary",
            "issued-template-canary",
            "issued-applicant-canary",
            "issued-subject-did-canary",
            "issued-issuer-did-canary",
            "issued-revocation-profile-canary",
            "issued-renewal-source-canary",
            "issued-status-entry-canary",
            "issued-signed-credential-canary",
            "issued-credential-hash-canary",
            "allocated-revocation-profile-canary",
            "allocated-entry-canary",
            "2033-04-05T06:07:08Z",
            "2034-05-06T07:08:09Z",
        ];
        let authorization = CredentialAuthorizationSession {
            id: PERSISTENCE_CANARIES[0].to_owned(),
            client_id: "client-diagnostic".to_owned(),
            organization_id: PERSISTENCE_CANARIES[1].to_owned(),
            issuer_state: Some(PERSISTENCE_CANARIES[2].to_owned()),
            credential_configuration_ids: vec![PERSISTENCE_CANARIES[3].to_owned()],
            dpop_jkt: Some(PERSISTENCE_CANARIES[4].to_owned()),
            access_token_expires_at: time::OffsetDateTime::now_utc(),
        };
        let existing = ExistingCredential {
            id: PERSISTENCE_CANARIES[5].to_owned(),
            credential: PERSISTENCE_CANARIES[6].to_owned(),
            notification_id: TRANSPORT_CANARIES[7].to_owned(),
        };
        let issued_at = marty_service_contracts::utc_timestamp::parse(PERSISTENCE_CANARIES[21])
            .expect("issued-at canary");
        let expires_at = marty_service_contracts::utc_timestamp::parse(PERSISTENCE_CANARIES[22])
            .expect("issued expiry canary");
        let issued = IssuedCredential {
            id: PERSISTENCE_CANARIES[7].to_owned(),
            transaction_id: PERSISTENCE_CANARIES[8].to_owned(),
            organization_id: PERSISTENCE_CANARIES[9].to_owned(),
            credential_template_id: PERSISTENCE_CANARIES[10].to_owned(),
            applicant_id: Some(PERSISTENCE_CANARIES[11].to_owned()),
            subject_did: Some(PERSISTENCE_CANARIES[12].to_owned()),
            issuer_did: PERSISTENCE_CANARIES[13].to_owned(),
            revocation_profile_id: Some(PERSISTENCE_CANARIES[14].to_owned()),
            renewed_from_credential_id: Some(PERSISTENCE_CANARIES[15].to_owned()),
            status_list_entries: vec![json!(PERSISTENCE_CANARIES[16])],
            credential: PERSISTENCE_CANARIES[17].to_owned(),
            credential_hash: PERSISTENCE_CANARIES[18].to_owned(),
            issued_at,
            expires_at,
        };
        let allocated = AllocatedCredentialStatus {
            revocation_profile_id: Some(PERSISTENCE_CANARIES[19].to_owned()),
            entries: vec![json!(PERSISTENCE_CANARIES[20])],
        };
        const OUTCOME_CANARIES: &[&str] = &[
            "outcome-response-credential-name-canary",
            "outcome-response-credential-value-canary",
            "outcome-response-notification-canary",
            "outcome-issued-id-canary",
            "outcome-issued-transaction-canary",
            "outcome-issued-organization-canary",
            "outcome-issued-template-canary",
            "outcome-issued-applicant-canary",
            "outcome-issued-subject-canary",
            "outcome-issued-issuer-canary",
            "outcome-issued-revocation-profile-canary",
            "outcome-issued-renewal-source-canary",
            "outcome-issued-status-name-canary",
            "outcome-issued-status-value-canary",
            "outcome-issued-credential-canary",
            "outcome-issued-hash-canary",
            "2035-06-07T08:09:10Z",
            "2036-07-08T09:10:11Z",
        ];
        let outcome = CredentialIssuanceOutcome {
            response: CredentialResponse {
                credentials: vec![canary_object(OUTCOME_CANARIES[0], OUTCOME_CANARIES[1])],
                notification_id: OUTCOME_CANARIES[2].to_owned(),
            },
            issued_credential: Some(IssuedCredential {
                id: OUTCOME_CANARIES[3].to_owned(),
                transaction_id: OUTCOME_CANARIES[4].to_owned(),
                organization_id: OUTCOME_CANARIES[5].to_owned(),
                credential_template_id: OUTCOME_CANARIES[6].to_owned(),
                applicant_id: Some(OUTCOME_CANARIES[7].to_owned()),
                subject_did: Some(OUTCOME_CANARIES[8].to_owned()),
                issuer_did: OUTCOME_CANARIES[9].to_owned(),
                revocation_profile_id: Some(OUTCOME_CANARIES[10].to_owned()),
                renewed_from_credential_id: Some(OUTCOME_CANARIES[11].to_owned()),
                status_list_entries: vec![canary_object(
                    OUTCOME_CANARIES[12],
                    OUTCOME_CANARIES[13],
                )],
                credential: OUTCOME_CANARIES[14].to_owned(),
                credential_hash: OUTCOME_CANARIES[15].to_owned(),
                issued_at: marty_service_contracts::utc_timestamp::parse(OUTCOME_CANARIES[16])
                    .expect("outcome issued-at canary"),
                expires_at: marty_service_contracts::utc_timestamp::parse(OUTCOME_CANARIES[17])
                    .expect("outcome expiry canary"),
            }),
            disposition: CredentialIssuanceDisposition::ConcurrentRecovery,
        };

        assert_eq!(
            assert_redacted(&proof, PROOF_CANARIES),
            "VerifiedCredentialProof { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&request, REQUEST_CANARIES),
            "CredentialBuildRequest { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&built, BUILT_CANARIES),
            "BuiltCredential { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&credential_request, &TRANSPORT_CANARIES[..5]),
            "CredentialRequest { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&response, &TRANSPORT_CANARIES[5..]),
            "CredentialResponse { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&diagnostic_transaction, TRANSACTION_CANARIES),
            "CredentialTransaction { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&authorization, &PERSISTENCE_CANARIES[..5]),
            "CredentialAuthorizationSession { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&existing, &PERSISTENCE_CANARIES[5..7]),
            "ExistingCredential { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(
                &issued,
                &[&PERSISTENCE_CANARIES[7..19], &PERSISTENCE_CANARIES[21..23],].concat(),
            ),
            "IssuedCredential { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&allocated, &PERSISTENCE_CANARIES[19..21]),
            "AllocatedCredentialStatus { contents: \"[REDACTED]\" }"
        );
        assert_eq!(
            assert_redacted(&outcome, OUTCOME_CANARIES),
            "CredentialIssuanceOutcome { contents: \"[REDACTED]\" }"
        );
    }

    #[test]
    fn credential_policy_preserves_stable_identity_and_filters_internal_claims() {
        let transaction = transaction();
        assert_eq!(
            reserved_credential_id(&transaction),
            "urn:uuid:bfdc1781-37a5-5f2d-929d-76487fbe2241"
        );
        assert_eq!(
            clean_claims(&transaction.claims),
            json!({"achievement": "Portable Canvas"})
                .as_object()
                .expect("object")
                .clone()
        );
        assert_eq!(
            credential_configuration_id_for_format("OpenBadgeCredential", "w3c_vcdm_v2_sd_jwt"),
            "OpenBadgeCredential#sd-jwt"
        );
    }

    #[test]
    fn mdoc_aliases_select_the_native_builder_and_wire_format() {
        let request = CredentialRequest::default();
        for alias in ["mso_mdoc", "MDOC", "mdoc"] {
            let mut transaction = transaction();
            transaction.credential_payload_format = alias.to_owned();
            let policy = format_policy(&request, &transaction).expect("supported mdoc alias");
            assert_eq!(policy.kind, CredentialBuilderKind::Mdoc, "{alias}");
            assert_eq!(policy.response_format, "mso_mdoc", "{alias}");
            assert_eq!(policy.remote_format, "mso_mdoc", "{alias}");
            assert_eq!(
                credential_configuration_id_for_format("DriverLicense", alias),
                "DriverLicense#mdoc",
                "{alias}"
            );
        }
    }

    #[test]
    fn other_payload_formats_do_not_select_the_mdoc_builder() {
        let request = CredentialRequest::default();
        for format in ["vc+sd-jwt", "jwt_vc_json", "ldp_vc"] {
            let mut transaction = transaction();
            transaction.credential_payload_format = format.to_owned();
            let policy = format_policy(&request, &transaction).expect("supported non-mdoc format");
            assert_ne!(policy.kind, CredentialBuilderKind::Mdoc, "{format}");
            assert_ne!(policy.remote_format, "mso_mdoc", "{format}");
            assert_ne!(policy.response_format, "mso_mdoc", "{format}");
        }
        let mut transaction = transaction();
        transaction.credential_payload_format.clear();
        assert!(matches!(
            format_policy(&request, &transaction),
            Err(super::CredentialIssuanceError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn grpc_legacy_format_remains_transport_scoped_and_preserves_response_shape() {
        let request = CredentialRequest {
            legacy_format: Some("dc+sd-jwt".to_owned()),
            ..CredentialRequest::default()
        };
        assert!(validate_selector(&request).is_ok());
        let policy = format_policy(&request, &transaction()).expect("format policy");
        assert_eq!(policy.response_format, "dc+sd-jwt");
        assert_eq!(policy.remote_format, "dc+sd-jwt");

        let http_request = CredentialRequest::default();
        assert!(validate_selector(&http_request).is_err());
    }

    #[test]
    fn tenant_audience_requires_the_exact_configured_url() {
        let valid = json!({"aud": "https://issuer.example/org/org-a"});
        assert!(validate_audience(
            valid.as_object().expect("object"),
            "org-a",
            "https://issuer.example"
        )
        .is_ok());
        let prefixed = json!({"aud": "https://issuer.example/evil/org/org-a"});
        assert!(validate_audience(
            prefixed.as_object().expect("object"),
            "org-a",
            "https://issuer.example"
        )
        .is_err());
    }

    #[test]
    fn final_request_shape_rejects_removed_members_but_ignores_extensions() {
        let request: CredentialRequest = serde_json::from_value(json!({
            "credential_configuration_id": "OpenBadgeCredential#sd-jwt",
            "proofs": {"jwt": ["header.payload.signature"]},
            "official_conformance_extension": "ignored"
        }))
        .expect("canonical request with an extension");
        assert_eq!(
            request.credential_configuration_id.as_deref(),
            Some("OpenBadgeCredential#sd-jwt")
        );

        let proof_error = serde_json::from_value::<CredentialRequest>(json!({
            "credential_configuration_id": "OpenBadgeCredential#sd-jwt",
            "proof": {"proof_type": "jwt", "jwt": "header.payload.signature"}
        }))
        .unwrap_err();
        assert!(proof_error.to_string().contains("removed 'proof'"));

        let format_error = serde_json::from_value::<CredentialRequest>(json!({
            "format": "vc+sd-jwt"
        }))
        .unwrap_err();
        assert!(format_error.to_string().contains("removed 'format'"));
    }
    #[test]
    fn explicit_profile_concurrent_recovery_normalizes_only_a_new_valid_winning_time() {
        let mut expected = transaction();
        expected.credential_payload_format = "VC_JWT_DIRECT_V1".into();
        expected.jwt_vc_profile = Some(
            marty_jwt_vc_issuance::JwtVcIssuanceSelection::new(
                marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(3600).unwrap(),
                "OpenBadgeCredential",
                "template-a",
                1,
                86400,
                -30,
            )
            .unwrap(),
        );
        let mut winner = expected.clone();
        winner.status = CredentialTransactionStatus::Signing;
        winner.jwt_vc_signing_timing = Some(
            winner
                .jwt_vc_profile
                .as_ref()
                .unwrap()
                .timing_at(1800000000)
                .unwrap(),
        );
        assert!(same_signing_target(&expected, &winner));
        assert!(!same_signing_target(&winner, &expected));
        let mut another_time = winner.clone();
        another_time.jwt_vc_signing_timing = Some(
            another_time
                .jwt_vc_profile
                .as_ref()
                .unwrap()
                .timing_at(1800000001)
                .unwrap(),
        );
        assert!(!same_signing_target(&winner, &another_time));
        let mut changed_policy = winner.clone();
        changed_policy.jwt_vc_profile = Some(
            marty_jwt_vc_issuance::JwtVcIssuanceSelection::new(
                marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(3601).unwrap(),
                "OpenBadgeCredential",
                "template-a",
                1,
                86400,
                -30,
            )
            .unwrap(),
        );
        changed_policy.jwt_vc_signing_timing = Some(
            changed_policy
                .jwt_vc_profile
                .as_ref()
                .unwrap()
                .timing_at(1800000000)
                .unwrap(),
        );
        assert!(!same_signing_target(&expected, &changed_policy));
        let mut premature = expected.clone();
        premature.jwt_vc_signing_timing = winner.jwt_vc_signing_timing;
        assert!(premature.validate_jwt_vc_profile().is_err());
    }
}
