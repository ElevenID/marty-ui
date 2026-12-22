use std::{collections::HashMap, fmt, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_key_material_policy::private_jwk_members;
use marty_oid4vci::{
    formats::{
        jwt_vc::{assemble_jwt_vc, validate_open_badge_v3_criteria},
        mdoc::assemble_mdoc,
        sd_jwt::assemble_sd_jwt,
    },
    jose::normalize_ecdsa_signature,
    remote_credential::{
        prepare_remote_jwt_vc, prepare_remote_mdoc, prepare_remote_sd_jwt, RemoteJwtVcRequest,
        RemoteMdocRequest, RemoteSdJwtRequest,
    },
    types::{CredentialClaims, CredentialPayloadFormat, SignedCredential},
    Oid4vciError,
};
use marty_signing_grant::{minter::GrantMinting, GrantBinding, SigningOrigin, HEADER_NAME};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use crate::credential::{
    BuiltCredential, CredentialBuildRequest, CredentialBuilder, CredentialBuilderKind,
    CredentialIssuanceError,
};

#[path = "oid4vcgo_issuer.rs"]
mod oid4vcgo_issuer;

const VCDM_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
const VCDM_PROTECTED_TERMS: &[&str] = &[
    "@context",
    "credentialSchema",
    "credentialStatus",
    "credentialSubject",
    "description",
    "digestMultibase",
    "digestSRI",
    "evidence",
    "id",
    "issuer",
    "name",
    "proof",
    "refreshService",
    "relatedResource",
    "termsOfUse",
    "type",
    "validFrom",
    "validUntil",
];

#[derive(Clone)]
pub struct HttpCredentialBuilder {
    signer: Arc<dyn DidSigner>,
    machine_nested_vc2: bool,
}

impl std::fmt::Debug for HttpCredentialBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpCredentialBuilder")
            .finish_non_exhaustive()
    }
}

impl HttpCredentialBuilder {
    pub fn new(
        base_url: Url,
        api_key: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, CredentialIssuanceError> {
        Ok(Self {
            signer: Arc::new(HttpDidSigner::new(base_url, api_key, timeout)?),
            machine_nested_vc2: false,
        })
    }

    pub fn new_with_grant<M: GrantMinting + 'static>(
        base_url: Url,
        api_key: Option<&str>,
        timeout: Duration,
        minter: M,
    ) -> Result<Self, CredentialIssuanceError> {
        Ok(Self {
            signer: Arc::new(
                HttpDidSigner::new(base_url, api_key, timeout)?
                    .with_grant_minter(SigningOrigin::IssuanceCredential, minter),
            ),
            machine_nested_vc2: false,
        })
    }

    /// Connect directly to the Signing Keys owner. The existing constructor
    /// retains its gateway compatibility transport and query shape.
    pub fn new_for_native_owner_with_grant<M: GrantMinting + 'static>(
        origin: Url,
        api_key: Option<&str>,
        timeout: Duration,
        minter: M,
    ) -> Result<Self, CredentialIssuanceError> {
        Ok(Self {
            signer: Arc::new(
                HttpDidSigner::new_for_native_owner(origin, api_key, timeout)?
                    .with_grant_minter(SigningOrigin::IssuanceCredential, minter),
            ),
            machine_nested_vc2: false,
        })
    }

    /// Trusted composition explicitly selects the strict machine credential
    /// profile. Transport selection alone never changes credential semantics.
    /// This route binds the reserved UUID in both `jti` and signed `vc.id` and
    /// accepts only the no-status MachineCredential subset used by the machine
    /// authority source. Existing nested and direct issuance remain unchanged.
    #[must_use]
    pub fn with_machine_nested_vc2_jwt_profile(mut self) -> Self {
        self.machine_nested_vc2 = true;
        self
    }

    #[cfg(test)]
    fn with_signer(signer: Arc<dyn DidSigner>) -> Self {
        Self {
            signer,
            machine_nested_vc2: false,
        }
    }

    async fn sign(
        &self,
        request: &CredentialBuildRequest,
        payload: &[u8],
        algorithm: &str,
    ) -> Result<Vec<u8>, CredentialIssuanceError> {
        let response = self
            .signer
            .sign(SignRequest {
                expected_key_version: request.issuer.managed_key_version(),
                organization_id: request.organization_id.clone(),
                operation_id: request.credential_id.clone(),
                issuer_did: request.issuer.issuer_did.clone(),
                credential_format: request.remote_credential_format.clone(),
                key_purpose: key_purpose(&request.remote_credential_format).to_owned(),
                payload: payload.to_vec(),
                algorithm: algorithm.to_owned(),
                verification_method_id: verification_method(request)?.to_owned(),
                expected_public_jwk: Some(public_issuer_jwk(
                    request.issuer.public_jwk.clone(),
                    verification_method(request)?,
                )?),
                signing_key_reference: request
                    .issuer
                    .signing_key_reference()
                    .ok_or_else(|| signing_error("Resolved issuer has no remote signing key"))?
                    .to_owned(),
            })
            .await?;
        URL_SAFE_NO_PAD
            .decode(response.signature_b64)
            .map_err(|error| {
                signing_error(format!(
                    "DID-mediated signer returned invalid signature encoding: {error}"
                ))
            })
    }

    async fn build_sd_jwt(
        &self,
        request: &CredentialBuildRequest,
        claims: HashMap<String, Value>,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        if requires_issuer_worker(request)? {
            if !matches!(request.response_format.as_str(), "dc+sd-jwt" | "vc+sd-jwt")
                || request.remote_credential_format != "dc+sd-jwt"
            {
                return Err(CredentialIssuanceError::UnsupportedFormat(
                    request.response_format.clone(),
                ));
            }
            return self.build_oid4vcgo_credential(request, claims, None).await;
        }
        let prepared = prepare_remote_sd_jwt(RemoteSdJwtRequest {
            issuer_id: request.issuer.issuer_did.clone(),
            verification_method_id: verification_method(request)?.to_owned(),
            algorithm: request.issuer.algorithm.clone(),
            issuer_public_jwk: issuer_public_jwk_json(request)?,
            subject_id: request.subject_did.clone(),
            credential_type: request.credential_type.clone(),
            claims,
            expiration_seconds: Some(request.validity_seconds),
            selective_disclosure_claims: request.selective_disclosure_claims.clone(),
            credential_format: Some(request.response_format.clone()),
            credential_id: Some(request.credential_id.clone()),
            holder_jwk: request.holder_jwk.clone(),
            issuer_certificate_chain: request.issuer.certificate_chain.clone(),
        })
        .map_err(native_error)?;
        let signature = self
            .sign(
                request,
                prepared.signing_input().as_bytes(),
                &request.issuer.algorithm,
            )
            .await?;
        match assemble_sd_jwt(prepared, &signature).map_err(native_error)? {
            SignedCredential::SdJwt {
                compact,
                credential_id,
            } => Ok(BuiltCredential {
                credential_id,
                credential: compact,
            }),
            _ => Err(signing_error(
                "Native SD-JWT assembly returned a different format",
            )),
        }
    }

    async fn build_jwt_vc(
        &self,
        request: &CredentialBuildRequest,
        claims: HashMap<String, Value>,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        if self.machine_nested_vc2 {
            return self.build_machine_nested_vc2(request, claims).await;
        }
        let open_badge = is_open_badge_type(&request.credential_type);
        if open_badge {
            validate_open_badge_request_criteria(request, &claims)?;
        }
        let remote_request = RemoteJwtVcRequest {
            issuer_id: request.issuer.issuer_did.clone(),
            verification_method_id: verification_method(request)?.to_owned(),
            algorithm: request.issuer.algorithm.clone(),
            issuer_public_jwk: issuer_public_jwk_json(request)?,
            subject_id: request.subject_did.clone(),
            credential_type: request.credential_type.clone(),
            claims,
            expiration_seconds: request
                .jwt_vc_signing_timing
                .is_none()
                .then_some(request.validity_seconds),
            credential_id: Some(request.credential_id.clone()),
            credential_subject: request.credential_subject.clone(),
            credential_profile: open_badge.then(|| "open_badge_v3".to_owned()),
            achievement_id: if open_badge {
                request.achievement_id.clone()
            } else {
                None
            },
        };
        if let Some(timing) = request.jwt_vc_signing_timing {
            if request.remote_credential_format != marty_jwt_vc_issuance::DIRECT_WIRE_FORMAT
                || request.response_format != marty_jwt_vc_issuance::DIRECT_WIRE_FORMAT
                || request.credential_document.is_some()
            {
                return Err(signing_error("explicit JWT-VC signing binding is invalid"));
            }
            let prepared = marty_oid4vci::remote_credential::prepare_remote_jwt_vc_with_profile(
                remote_request,
                marty_oid4vci::JwtVcPreparationProfile::DirectVc2Jose(timing),
            )
            .map_err(native_error)?;
            let signature = self
                .sign(
                    request,
                    prepared.signing_input().as_bytes(),
                    &request.issuer.algorithm,
                )
                .await?;
            let signed = prepared.complete(&signature).map_err(native_error)?;
            return Ok(BuiltCredential {
                credential_id: signed.credential_id().into(),
                credential: signed.credential().into(),
            });
        }
        if request.remote_credential_format == marty_jwt_vc_issuance::DIRECT_WIRE_FORMAT {
            return Err(signing_error("explicit JWT-VC signing timing is missing"));
        }
        let prepared = prepare_remote_jwt_vc(remote_request).map_err(native_error)?;
        let signature = self
            .sign(
                request,
                prepared.signing_input().as_bytes(),
                &request.issuer.algorithm,
            )
            .await?;
        match assemble_jwt_vc(prepared, &signature).map_err(native_error)? {
            SignedCredential::JwtVcJson { jwt, credential_id } => Ok(BuiltCredential {
                credential_id,
                credential: jwt,
            }),
            _ => Err(signing_error(
                "Native JWT-VC assembly returned a different format",
            )),
        }
    }

    async fn build_machine_nested_vc2(
        &self,
        request: &CredentialBuildRequest,
        claims: HashMap<String, Value>,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        let signer = marty_oid4vci::remote_credential::RemoteSignerMetadata::new(
            &request.issuer.issuer_did,
            verification_method(request)?,
            &request.issuer.algorithm,
            issuer_public_jwk_json(request)?,
        )
        .map_err(native_error)?;
        let content = CredentialClaims {
            subject_id: request.subject_did.clone(),
            credential_type: request.credential_type.clone(),
            claims,
            expiration_seconds: Some(request.validity_seconds),
            selective_disclosure_claims: vec![],
            mdoc_namespace: None,
            mdoc_doctype: None,
            zk_predicate_claims: vec![],
            credential_payload_format: CredentialPayloadFormat::W3cVcdmV2JwtVc,
            w3c_context: vec![],
            w3c_types: vec![],
        };
        let prepared = marty_oid4vci::formats::jwt_vc::prepare_jwt_vc_with_profile(
            &signer,
            &content,
            marty_oid4vci::formats::jwt_vc::JwtVcPreparationOptions {
                credential_id: Some(request.credential_id.clone()),
                credential_subject: request.credential_subject.clone(),
                include_subject_claim: true,
                include_vc_id: true,
                include_nbf: true,
                ..Default::default()
            },
            marty_oid4vci::JwtVcPreparationProfile::HistoricalNested,
        )
        .map_err(native_error)?;
        let signature = self
            .sign(
                request,
                prepared.signing_input().as_bytes(),
                &request.issuer.algorithm,
            )
            .await?;
        let signed = prepared.complete(&signature).map_err(native_error)?;
        Ok(BuiltCredential {
            credential_id: signed.credential_id().into(),
            credential: signed.credential().into(),
        })
    }

    async fn build_mdoc(
        &self,
        request: &CredentialBuildRequest,
        mut claims: HashMap<String, Value>,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        claims.remove("_mdoc_x5c");
        if request.issuer.certificate_chain.is_empty() || claims.is_empty() {
            return Err(CredentialIssuanceError::InvalidCredentialRequest(
                "mdoc requires an issuer certificate and namespace elements".into(),
            ));
        }
        let holder = request
            .holder_jwk
            .as_ref()
            .ok_or(CredentialIssuanceError::MdocHolderKeyRequired)?;
        let namespace = marty_oid4vci::discovery::mdoc_namespace(&request.credential_type)
            .ok_or_else(|| signing_error("Unsupported mdoc credential namespace"))?;
        if requires_issuer_worker(request)? {
            if request.response_format != "mso_mdoc"
                || request.remote_credential_format != "mso_mdoc"
                || holder["kty"] != "EC"
                || holder["crv"] != "P-256"
            {
                return Err(CredentialIssuanceError::InvalidCredentialRequest(
                    "mdoc requires mso_mdoc and a P-256 device key".into(),
                ));
            }
            return self
                .build_oid4vcgo_credential(request, claims, Some(namespace))
                .await;
        }
        claims.insert(
            "_mdoc_x5c".to_owned(),
            json!(request.issuer.certificate_chain),
        );
        let prepared = prepare_remote_mdoc(RemoteMdocRequest {
            issuer_id: request.issuer.issuer_did.clone(),
            verification_method_id: verification_method(request)?.to_owned(),
            algorithm: request.issuer.algorithm.clone(),
            issuer_public_jwk: issuer_public_jwk_json(request)?,
            credential_type: request.credential_type.clone(),
            namespace: namespace.to_owned(),
            claims,
            expiration_seconds: Some(request.validity_seconds),
            credential_id: Some(request.credential_id.clone()),
            holder_jwk: request.holder_jwk.clone(),
        })
        .map_err(native_error)?;
        let signature = self
            .sign(
                request,
                prepared.signing_payload(),
                &request.issuer.algorithm,
            )
            .await?;
        let signature = normalize_ecdsa_signature(&signature, &request.issuer.algorithm)
            .map_err(native_error)?;
        match assemble_mdoc(prepared, &signature).map_err(native_error)? {
            SignedCredential::MsoMdoc {
                issuer_signed_b64,
                credential_id,
            } => Ok(BuiltCredential {
                credential_id,
                credential: issuer_signed_b64,
            }),
            _ => Err(signing_error(
                "Native mdoc assembly returned a different format",
            )),
        }
    }

    async fn build_data_integrity(
        &self,
        request: &CredentialBuildRequest,
        mut claims: Map<String, Value>,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        if request.issuer.algorithm != "EdDSA" {
            return Err(signing_error(
                "ldp_vc with eddsa-rdfc-2022 requires an EdDSA issuer profile",
            ));
        }
        let verification_method_id = verification_method(request)?;
        let public_jwk =
            public_ed25519_jwk(request.issuer.public_jwk.clone(), verification_method_id)?;
        let status = claims.remove("credentialStatus");
        let credential = data_integrity_document(request, claims, status)?;
        let prepared_json =
            marty_verification::vcdm::prepare_vcdm_data_integrity_credential_json_async(
                &json!({
                    "credential": credential,
                    "issuer_did": request.issuer.issuer_did,
                    "verification_method_id": verification_method_id,
                    "public_jwk": public_jwk,
                })
                .to_string(),
            )
            .await
            .map_err(native_error)?;
        let prepared: Value = serde_json::from_str(&prepared_json).map_err(|error| {
            signing_error(format!(
                "Native Data Integrity preparation returned invalid JSON: {error}"
            ))
        })?;
        if prepared.get("algorithm").and_then(Value::as_str) != Some("EdDSA") {
            return Err(signing_error(
                "Native Data Integrity preparation returned an invalid algorithm",
            ));
        }
        let signing_input = prepared
            .get("signing_input_b64")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                signing_error("Native Data Integrity preparation returned no signing input")
            })?;
        let signing_input = URL_SAFE_NO_PAD.decode(signing_input).map_err(|error| {
            signing_error(format!(
                "Native Data Integrity signing input is invalid: {error}"
            ))
        })?;
        let signature = self.sign(request, &signing_input, "EdDSA").await?;
        let completed_json =
            marty_verification::vcdm::complete_vcdm_data_integrity_credential_json_async(
                &json!({
                    "prepared": prepared,
                    "signature_b64": URL_SAFE_NO_PAD.encode(signature),
                })
                .to_string(),
            )
            .await
            .map_err(native_error)?;
        let completed: Value = serde_json::from_str(&completed_json).map_err(|error| {
            signing_error(format!(
                "Native Data Integrity completion returned invalid JSON: {error}"
            ))
        })?;
        validate_completed_data_integrity(request, &completed)?;
        Ok(BuiltCredential {
            credential_id: request.credential_id.clone(),
            credential: completed.to_string(),
        })
    }
}

#[async_trait]
impl CredentialBuilder for HttpCredentialBuilder {
    async fn build(
        &self,
        request: &CredentialBuildRequest,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        if request.organization_id.trim().is_empty() {
            return Err(signing_error(
                "organization_id is required for DID-mediated signing",
            ));
        }
        if self.machine_nested_vc2 {
            validate_machine_nested_selection(request)?;
        }
        let claims = claims_for_credential_format(request);
        match request.kind {
            CredentialBuilderKind::SdJwt => {
                self.build_sd_jwt(request, claims.into_iter().collect())
                    .await
            }
            CredentialBuilderKind::JwtVcJson => {
                self.build_jwt_vc(request, claims.into_iter().collect())
                    .await
            }
            CredentialBuilderKind::DataIntegrity => {
                self.build_data_integrity(request, claims).await
            }
            CredentialBuilderKind::Mdoc => {
                self.build_mdoc(request, claims.into_iter().collect()).await
            }
        }
    }
}

// Never recover a missing offer-time binding from the current active key.
fn requires_issuer_worker(
    request: &CredentialBuildRequest,
) -> Result<bool, CredentialIssuanceError> {
    let managed = request.issuer.signing_service_id == "managed-openbao-transit"
        && request.issuer.algorithm == "ES256";
    if managed != request.issuer_key_binding.is_some() {
        return Err(CredentialIssuanceError::InvalidTransactionState);
    }
    Ok(managed)
}

fn validate_machine_nested_selection(
    request: &CredentialBuildRequest,
) -> Result<(), CredentialIssuanceError> {
    let canonical_id = request
        .credential_id
        .strip_prefix("urn:uuid:")
        .and_then(|value| {
            uuid::Uuid::parse_str(value)
                .ok()
                .map(|id| !id.is_nil() && id.to_string() == value)
        })
        == Some(true);
    let subject = request
        .subject_did
        .as_deref()
        .filter(|value| !value.is_empty() && value.trim() == *value);
    if request.kind != CredentialBuilderKind::JwtVcJson
        || request.credential_type != "MachineCredential"
        || request.remote_credential_format != "jwt_vc_json"
        || request.response_format != "jwt_vc_json"
        || !matches!(request.issuer.algorithm.as_str(), "ES256" | "EdDSA")
        || request.jwt_vc_signing_timing.is_some()
        || request.credential_document.is_some()
        || !request.status_list_entries.is_empty()
        || request.claims.contains_key("credentialStatus")
        || request.achievement_id.is_some()
        || !request.selective_disclosure_claims.is_empty()
        || request.validity_seconds <= 0
        || !canonical_id
        || subject.is_none()
        || request.credential_subject.as_ref().is_some_and(|value| {
            !value.is_object()
                || value.get("id").and_then(Value::as_str) != subject
                || !request.claims.is_empty()
        })
    {
        return Err(signing_error(
            "incompatible selected machine nested JWT-VC profile",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "machine_nested_profile_tests.rs"]
mod machine_nested_profile_tests;

fn claims_for_credential_format(request: &CredentialBuildRequest) -> Map<String, Value> {
    let mut claims = request.claims.clone();
    // credentialStatus is a W3C VC/SD-JWT field, not an ISO mDL data element.
    // Putting it in the mDL namespace makes the issued document differ from the
    // governed template and can be rejected by independent wallets.
    if request.kind != CredentialBuilderKind::Mdoc {
        if let Some(status) = credential_status_claim(&request.status_list_entries) {
            claims.insert("credentialStatus".to_owned(), status);
        }
    }
    claims
}

const REDACTED_SIGNING_VALUE: &str = "[REDACTED]";

#[derive(Clone)]
pub(crate) struct SignRequest {
    pub(crate) organization_id: String,
    pub(crate) operation_id: String,
    pub(crate) issuer_did: String,
    pub(crate) credential_format: String,
    pub(crate) key_purpose: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) algorithm: String,
    pub(crate) verification_method_id: String,
    pub(crate) expected_public_jwk: Option<Value>,
    pub(crate) expected_key_version: Option<u64>,
    pub(crate) signing_key_reference: String,
}

impl fmt::Debug for SignRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignRequest")
            .field("organization_id", &self.organization_id)
            .field("operation_id", &self.operation_id)
            .field("issuer_did", &self.issuer_did)
            .field("credential_format", &self.credential_format)
            .field("key_purpose", &self.key_purpose)
            .field("payload", &REDACTED_SIGNING_VALUE)
            .field("algorithm", &self.algorithm)
            .field("verification_method_id", &self.verification_method_id)
            .field(
                "signing_key_reference_configured",
                &!self.signing_key_reference.is_empty(),
            )
            .finish()
    }
}

pub(crate) struct SignResponse {
    pub(crate) signature_b64: String,
    /// Provider-native signature (DER for ECDSA), retained for CMS callers.
    pub(crate) signature_native_b64: Option<String>,
}

impl fmt::Debug for SignResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignResponse")
            .field("signature_b64", &REDACTED_SIGNING_VALUE)
            .field("signature_native_b64", &REDACTED_SIGNING_VALUE)
            .finish()
    }
}

#[async_trait]
trait DidSigner: Send + Sync {
    async fn sign(&self, request: SignRequest) -> Result<SignResponse, CredentialIssuanceError>;
}

#[derive(Clone)]
pub(crate) struct HttpDidSigner {
    client: Client,
    base_url: Url,
    api_key: Option<String>,
    grant: Option<(SigningOrigin, Arc<dyn GrantMinting>)>,
    native_owner: bool,
}

impl HttpDidSigner {
    pub(crate) fn new(
        base_url: Url,
        api_key: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, CredentialIssuanceError> {
        Self::with_transport(base_url, api_key, timeout, false)
    }

    pub(crate) fn new_for_native_owner(
        origin: Url,
        api_key: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, CredentialIssuanceError> {
        let base_url = crate::credential_issuer::native_signing_owner_base_url(origin)?;
        Self::with_transport(base_url, api_key, timeout, true)
    }

    fn with_transport(
        base_url: Url,
        api_key: Option<&str>,
        timeout: Duration,
        native_owner: bool,
    ) -> Result<Self, CredentialIssuanceError> {
        let client = Client::builder()
            .https_only(native_owner)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| signing_error(format!("Unable to configure DID signer: {error}")))?;
        Ok(Self {
            client,
            base_url,
            api_key: api_key.map(str::to_owned),
            grant: None,
            native_owner,
        })
    }

    pub(crate) fn with_grant_minter<M: GrantMinting + 'static>(
        mut self,
        origin: SigningOrigin,
        minter: M,
    ) -> Self {
        self.grant = Some((origin, Arc::new(minter)));
        self
    }

    fn endpoint(&self) -> Url {
        let mut endpoint = self.base_url.clone();
        endpoint.set_path(&format!(
            "{}/issuer-dids/sign",
            self.base_url.path().trim_end_matches('/')
        ));
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        endpoint
    }

    pub(crate) async fn sign_did(
        &self,
        request: SignRequest,
    ) -> Result<SignResponse, CredentialIssuanceError> {
        self.sign(request).await
    }
}

#[derive(Serialize)]
struct SignBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    issuer_did: &'a str,
    credential_format: &'a str,
    key_purpose: &'a str,
    key_reference: &'a str,
    payload_b64: String,
    algorithm: &'a str,
    verification_method_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_public_jwk: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_key_version: Option<u64>,
}

#[derive(Deserialize)]
struct SignResponseBody {
    ok: Option<bool>,
    issuer_did: Option<String>,
    algorithm: Option<String>,
    verification_method_id: Option<String>,
    signature_raw_b64: Option<String>,
    signature_b64: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

#[async_trait]
impl DidSigner for HttpDidSigner {
    async fn sign(&self, request: SignRequest) -> Result<SignResponse, CredentialIssuanceError> {
        let expected_public_jwk = request
            .expected_public_jwk
            .clone()
            .map(|jwk| public_issuer_jwk(Some(jwk), &request.verification_method_id))
            .transpose()?;
        if request.operation_id.trim().is_empty() || request.operation_id.len() > 128 {
            return Err(signing_error("DID signer requires a bounded operation ID"));
        }
        if request.signing_key_reference.trim().is_empty() {
            return Err(signing_error("DID signer requires a resolved remote key"));
        }
        let (origin, minter) = self
            .grant
            .as_ref()
            .ok_or_else(|| signing_error("DID signer requires a scoped KMS grant minter"))?;
        let grant = minter
            .mint(&GrantBinding {
                origin: *origin,
                operation_id: &request.operation_id,
                organization_id: &request.organization_id,
                route: "/internal/compat/issuer-dids/sign",
                service_id: None,
                issuer_did: Some(&request.issuer_did),
                key_reference: Some(&request.signing_key_reference),
                key_purpose: &request.key_purpose,
                algorithm: &request.algorithm,
                payload: &request.payload,
            })
            .await
            .and_then(|grant| grant.to_header_value())
            .map_err(|_| signing_error("DID signer KMS grant is unavailable"))?;
        let http_request = self.client.post(self.endpoint());
        let http_request = if self.native_owner {
            http_request
        } else {
            http_request.query(&[("organization_id", request.organization_id.as_str())])
        };
        let mut http_request = http_request.header(HEADER_NAME, grant).json(&SignBody {
            organization_id: self
                .native_owner
                .then_some(request.organization_id.as_str()),
            verification_method_id: &request.verification_method_id,
            expected_public_jwk: expected_public_jwk.as_ref(),
            expected_key_version: request.expected_key_version,
            issuer_did: &request.issuer_did,
            credential_format: &request.credential_format,
            key_purpose: &request.key_purpose,
            key_reference: &request.signing_key_reference,
            payload_b64: URL_SAFE_NO_PAD.encode(&request.payload),
            algorithm: &request.algorithm,
        });
        if let Some(api_key) = self.api_key.as_deref() {
            http_request = http_request.header("X-API-Key", api_key);
        }
        let response = http_request
            .send()
            .await
            .map_err(|error| signing_error(format!("DID-mediated signing failed: {error}")))?;
        let operation = crate::signing_error_detail::SigningOperation::Sign;
        let response = match crate::signing_http_response::classify(response, operation)
            .await
            .map_err(CredentialIssuanceError::SigningResponse)?
        {
            crate::signing_http_response::SigningHttpResponse::Continue(response) => response,
            crate::signing_http_response::SigningHttpResponse::NotFound => {
                unreachable!("signing 404 is an error")
            }
        };
        let body: SignResponseBody =
            crate::signing_http_response::success_json(response, operation)
                .await
                .map_err(CredentialIssuanceError::SigningResponse)?;
        if request.expected_key_version.is_some_and(|expected| {
            body.extra.get("key_version").and_then(Value::as_u64) != Some(expected)
        }) {
            return Err(signing_error(
                "DID-mediated signer returned a different key version",
            ));
        }
        if body.ok != Some(true) {
            return Err(signing_error(
                "DID-mediated signer returned an invalid response",
            ));
        }
        if body.issuer_did.as_deref() != Some(request.issuer_did.as_str()) {
            return Err(signing_error(
                "DID-mediated signer returned a different issuer DID",
            ));
        }
        if body.algorithm.as_deref() != Some(request.algorithm.as_str()) {
            return Err(signing_error(
                "DID-mediated signer returned a different algorithm",
            ));
        }
        if body.verification_method_id.as_deref() != Some(request.verification_method_id.as_str()) {
            return Err(signing_error(
                "DID-mediated signer returned a different DID verification method",
            ));
        }
        if body.extra.contains_key("issuer_profile_id") || body.extra.contains_key("service_id") {
            return Err(signing_error(
                "DID-mediated signer exposed private signing routing",
            ));
        }
        let signature_native_b64 = body.signature_b64.clone().filter(|value| !value.is_empty());
        let signature_b64 = body
            .signature_raw_b64
            .or(body.signature_b64)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| signing_error("DID-mediated signer did not return a signature"))?;
        Ok(SignResponse {
            signature_b64,
            signature_native_b64,
        })
    }
}

#[cfg(test)]
#[path = "native_signing_owner_tests.rs"]
mod native_signing_owner_tests;

fn credential_status_claim(entries: &[Value]) -> Option<Value> {
    let mut claims = Vec::new();
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        let index = entry.get("index").and_then(json_integer).unwrap_or(0);
        let uri = entry
            .get("status_list_uri")
            .or_else(|| entry.get("status_list_credential"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        claims.push(json!({
            "id": if uri.is_empty() {
                format!("urn:marty:status-list-entry:{index}")
            } else {
                format!("{uri}#{index}")
            },
            "type": entry.get("type").and_then(Value::as_str).unwrap_or("BitstringStatusListEntry"),
            "statusPurpose": entry.get("status_purpose").and_then(Value::as_str).unwrap_or("revocation"),
            "statusListIndex": index.to_string(),
            "statusListCredential": uri,
        }));
    }
    match claims.len() {
        0 => None,
        1 => claims.pop(),
        _ => Some(Value::Array(claims)),
    }
}

fn json_integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|value| i64::try_from(value).ok()))
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
}

fn data_integrity_document(
    request: &CredentialBuildRequest,
    claims: Map<String, Value>,
    credential_status: Option<Value>,
) -> Result<Value, CredentialIssuanceError> {
    if let Some(document) = request.credential_document.clone() {
        if request.credential_subject.is_some() || !claims.is_empty() {
            return Err(signing_error(
                "credential_document cannot be combined with subject claims",
            ));
        }
        marty_verification::vcdm::validate_vcdm_issuance_document_json(
            &json!({"credential": document, "issuer_did": request.issuer.issuer_did}).to_string(),
        )
        .map_err(|code| signing_error(&code))?;
        let mut document = document
            .as_object()
            .filter(|document| !document.is_empty())
            .cloned()
            .ok_or_else(|| signing_error("credential_document must be a non-empty object"))?;
        match document.get("issuer").and_then(identifier) {
            None => {
                document.insert("issuer".to_owned(), json!(request.issuer.issuer_did));
            }
            Some(issuer) if issuer != request.issuer.issuer_did => {
                return Err(signing_error(
                    "credential_document issuer does not match the resolved issuer DID",
                ));
            }
            Some(_) => {}
        }
        match document.get("id").and_then(Value::as_str) {
            None => {
                document.insert("id".to_owned(), json!(request.credential_id));
            }
            Some(id) if id != request.credential_id => {
                return Err(signing_error(
                    "credential_document id does not match the reserved credential ID",
                ));
            }
            Some(_) => {}
        }
        let now = OffsetDateTime::now_utc();
        document
            .entry("validFrom")
            .or_insert_with(|| json!(date_time(now)));
        document.entry("validUntil").or_insert_with(|| {
            json!(date_time(
                now + time::Duration::seconds(request.validity_seconds)
            ))
        });
        if let Some(status) = credential_status {
            validate_status(&status)?;
            document.insert("credentialStatus".to_owned(), status);
        }
        return Ok(Value::Object(document));
    }

    let subject = if let Some(subject) = request.credential_subject.clone() {
        if !claims.is_empty() {
            return Err(signing_error(
                "explicit credential_subject cannot be combined with subject claims",
            ));
        }
        validate_subject(Some(&subject))?;
        subject
    } else {
        let mut subject = claims;
        if let Some(subject_id) = request.subject_did.as_deref() {
            subject.entry("id").or_insert_with(|| json!(subject_id));
        }
        Value::Object(subject)
    };
    let now = OffsetDateTime::now_utc();
    let mut types = vec![json!("VerifiableCredential")];
    if !request.credential_type.is_empty() && request.credential_type != "VerifiableCredential" {
        types.push(json!(request.credential_type));
    }
    let mut document = Map::from_iter([
        (
            "@context".to_owned(),
            data_integrity_context(&subject, &request.credential_type),
        ),
        ("id".to_owned(), json!(request.credential_id)),
        ("type".to_owned(), Value::Array(types)),
        ("issuer".to_owned(), json!(request.issuer.issuer_did)),
        ("validFrom".to_owned(), json!(date_time(now))),
        (
            "validUntil".to_owned(),
            json!(date_time(
                now + time::Duration::seconds(request.validity_seconds)
            )),
        ),
        ("credentialSubject".to_owned(), subject),
    ]);
    if let Some(status) = credential_status {
        validate_status(&status)?;
        document.insert("credentialStatus".to_owned(), status);
    }
    Ok(Value::Object(document))
}

fn data_integrity_context(subject: &Value, credential_type: &str) -> Value {
    let mut terms = std::collections::BTreeSet::new();
    collect_json_ld_terms(subject, &mut terms);
    if !credential_type.contains(':') && credential_type != "VerifiableCredential" {
        terms.insert(credential_type.to_owned());
    }
    let mut context = vec![json!(VCDM_CONTEXT)];
    if !terms.is_empty() {
        context.push(Value::Object(
            terms
                .into_iter()
                .map(|term| {
                    let iri = format!(
                        "https://credentials.marty.dev/claims/{}",
                        URL_SAFE_NO_PAD.encode(term.as_bytes())
                    );
                    (term, json!(iri))
                })
                .collect(),
        ));
    }
    Value::Array(context)
}

fn collect_json_ld_terms(value: &Value, terms: &mut std::collections::BTreeSet<String>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                if !key.is_empty()
                    && !key.starts_with('@')
                    && !VCDM_PROTECTED_TERMS.contains(&key.as_str())
                {
                    terms.insert(key.clone());
                }
                collect_json_ld_terms(child, terms);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_ld_terms(item, terms);
            }
        }
        _ => {}
    }
}

fn issuer_public_jwk_json(
    request: &CredentialBuildRequest,
) -> Result<String, CredentialIssuanceError> {
    Ok(public_issuer_jwk(
        request.issuer.public_jwk.clone(),
        verification_method(request)?,
    )?
    .to_string())
}

fn public_issuer_jwk(
    public_jwk: Option<Value>,
    verification_method_id: &str,
) -> Result<Value, CredentialIssuanceError> {
    let jwk = public_jwk
        .and_then(|value| value.as_object().cloned())
        .ok_or_else(|| signing_error("issuer DID resolution returned no public JWK"))?;
    let mut private = private_jwk_members(&jwk).collect::<Vec<_>>();
    private.sort_unstable();
    if !private.is_empty() {
        return Err(signing_error(format!(
            "issuer DID resolution exposed prohibited private JWK members: {}",
            private.join(", ")
        )));
    }
    if jwk
        .get("kid")
        .and_then(Value::as_str)
        .is_some_and(|kid| kid != verification_method_id)
    {
        return Err(signing_error(
            "issuer public JWK kid does not match the DID verification method",
        ));
    }
    Ok(Value::Object(jwk))
}

fn public_ed25519_jwk(
    public_jwk: Option<Value>,
    verification_method_id: &str,
) -> Result<Value, CredentialIssuanceError> {
    let jwk = public_issuer_jwk(public_jwk, verification_method_id)?;
    if jwk.get("kty").and_then(Value::as_str) != Some("OKP")
        || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
        || jwk
            .get("x")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(signing_error(
            "eddsa-rdfc-2022 requires an Ed25519 public JWK from the issuer profile",
        ));
    }
    Ok(jwk)
}

fn validate_completed_data_integrity(
    request: &CredentialBuildRequest,
    completed: &Value,
) -> Result<(), CredentialIssuanceError> {
    let proof = completed.get("proof").and_then(Value::as_object);
    if completed.get("id").and_then(Value::as_str) != Some(request.credential_id.as_str())
        || completed.get("issuer").and_then(identifier) != Some(request.issuer.issuer_did.as_str())
        || proof
            .and_then(|proof| proof.get("cryptosuite"))
            .and_then(Value::as_str)
            != Some("eddsa-rdfc-2022")
        || proof
            .and_then(|proof| proof.get("verificationMethod"))
            .and_then(Value::as_str)
            != request.issuer.verification_method_id.as_deref()
    {
        return Err(signing_error(
            "completed Data Integrity credential changed its signed identity",
        ));
    }
    Ok(())
}

fn identifier(value: &Value) -> Option<&str> {
    value
        .as_str()
        .or_else(|| value.as_object()?.get("id")?.as_str())
}

fn validate_subject(subject: Option<&Value>) -> Result<(), CredentialIssuanceError> {
    let valid = match subject {
        Some(Value::Object(subject)) => !subject.is_empty(),
        Some(Value::Array(subjects)) => {
            !subjects.is_empty()
                && subjects.iter().all(|subject| {
                    subject
                        .as_object()
                        .is_some_and(|subject| !subject.is_empty())
                })
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(signing_error(
            "credential_subject must be a non-empty object or list of non-empty objects",
        ))
    }
}

fn validate_status(status: &Value) -> Result<(), CredentialIssuanceError> {
    if status.is_object() || status.is_array() {
        Ok(())
    } else {
        Err(signing_error("credentialStatus must be an object or list"))
    }
}

fn verification_method(request: &CredentialBuildRequest) -> Result<&str, CredentialIssuanceError> {
    request
        .issuer
        .verification_method_id
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| signing_error("issuer DID resolution returned no verification method"))
}

fn key_purpose(format: &str) -> &'static str {
    if format == "mso_mdoc" {
        "mdoc_dsc"
    } else {
        "vc_jwt_issuer"
    }
}

fn is_open_badge_type(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "open_badge" | "open_badge_v3" | "openbadgecredential"
    )
}

/// Classify only the shared, request-owned Criteria constraint as a caller error.
/// Other native preparation errors also cover issuer and template configuration,
/// so they must keep their existing availability classification.
fn validate_open_badge_request_criteria(
    request: &CredentialBuildRequest,
    claims: &HashMap<String, Value>,
) -> Result<(), CredentialIssuanceError> {
    if request
        .credential_subject
        .as_ref()
        .is_some_and(|subject| !subject.is_object())
    {
        // Core owns malformed explicit subjects. Never fall back to flat claims.
        return Ok(());
    }
    let field = |name: &str| match request.credential_subject.as_ref() {
        Some(subject) => subject.get(name),
        None => claims.get(name),
    };
    let achievement = field("achievement");
    if achievement.is_some_and(|value| !value.is_object()) {
        return Ok(());
    }
    let canonical = achievement.and_then(|value| value.get("criteria"));
    let legacy = field("achievement_criteria");
    if canonical.is_some() && legacy.is_some() {
        // Core rejects duplicate aliases; neither value takes precedence.
        return Ok(());
    }
    validate_open_badge_v3_criteria(canonical.or(legacy)).map_err(|error| match error {
        Oid4vciError::InvalidRequest(reason) => {
            CredentialIssuanceError::InvalidCredentialRequest(reason)
        }
        error => native_error(error),
    })
}

fn date_time(value: OffsetDateTime) -> String {
    marty_service_contracts::utc_timestamp::format_micros(value, true)
}

fn native_error(error: impl std::fmt::Display) -> CredentialIssuanceError {
    signing_error(format!("Native credential operation failed: {error}"))
}

fn signing_error(message: impl Into<String>) -> CredentialIssuanceError {
    CredentialIssuanceError::SigningUnavailable(message.into())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::{
        extract::{Query, State},
        http::HeaderMap,
        routing::post,
        Json, Router,
    };
    use base64::engine::general_purpose::STANDARD;
    use marty_crypto::jwk::public_key_pem_to_jwk;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::credential::IssuerContext;

    #[derive(Debug)]
    struct RecordingSigner {
        requests: Mutex<Vec<SignRequest>>,
    }

    impl RecordingSigner {
        fn fixed() -> Arc<Self> {
            Arc::new(Self {
                requests: Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl DidSigner for RecordingSigner {
        async fn sign(
            &self,
            request: SignRequest,
        ) -> Result<SignResponse, CredentialIssuanceError> {
            let signature = vec![0x11; 64];
            self.requests.lock().expect("request lock").push(request);
            Ok(SignResponse {
                signature_b64: URL_SAFE_NO_PAD.encode(signature),
                signature_native_b64: None,
            })
        }
    }

    struct DisposableTransitSigner {
        client: reqwest::Client,
        base_url: reqwest::Url,
        token: String,
        key_name: String,
        requests: Mutex<Vec<(String, String, Vec<u8>)>>,
    }

    #[async_trait]
    impl DidSigner for DisposableTransitSigner {
        async fn sign(
            &self,
            request: SignRequest,
        ) -> Result<SignResponse, CredentialIssuanceError> {
            self.requests
                .lock()
                .expect("remote signer request lock")
                .push((
                    request.organization_id.clone(),
                    request.key_purpose.clone(),
                    request.payload.clone(),
                ));
            let mut body = if request.algorithm == "EdDSA" {
                json!({"input": STANDARD.encode(&request.payload), "prehashed": false})
            } else {
                let digest = Sha256::digest(&request.payload);
                json!({
                    "input": STANDARD.encode(digest),
                    "prehashed": true,
                    "hash_algorithm": "sha2-256",
                })
            };
            if let Some(version) = request.expected_key_version {
                body["key_version"] = json!(version);
            }
            let response = self
                .client
                .post(
                    self.base_url
                        .join(&format!("/v1/transit/sign/{}", self.key_name))
                        .map_err(|error| signing_error(error.to_string()))?,
                )
                .header("X-Vault-Token", &self.token)
                .json(&body)
                .send()
                .await
                .map_err(|error| signing_error(error.to_string()))?
                .error_for_status()
                .map_err(|error| signing_error(error.to_string()))?
                .json::<Value>()
                .await
                .map_err(|error| signing_error(error.to_string()))?;
            let tagged = response["data"]["signature"]
                .as_str()
                .ok_or_else(|| signing_error("OpenBao returned no signature"))?;
            if let Some(version) = request.expected_key_version {
                assert!(tagged.starts_with(&format!("vault:v{version}:")));
            }
            let encoded = tagged
                .split(':')
                .nth(2)
                .ok_or_else(|| signing_error("OpenBao returned no signature"))?;
            let signature = STANDARD
                .decode(encoded)
                .map_err(|error| signing_error(error.to_string()))?;
            let signature = if request.algorithm == "EdDSA" {
                signature
            } else {
                normalize_ecdsa_signature(&signature, "ES256").map_err(native_error)?
            };
            Ok(SignResponse {
                signature_b64: URL_SAFE_NO_PAD.encode(signature),
                signature_native_b64: None,
            })
        }
    }

    async fn disposable_transit_signer(
        key_purpose: &str,
        algorithm: &str,
    ) -> (Arc<DisposableTransitSigner>, Value) {
        assert_eq!(
            std::env::var("MARTY_KMS_DISPOSABLE_PROBE").as_deref(),
            Ok("1"),
            "run only inside the disposable KMS probe"
        );
        let endpoint = std::env::var("MARTY_TEST_OPENBAO_URL").expect("disposable OpenBao URL");
        let base_url = reqwest::Url::parse(&endpoint).expect("valid disposable OpenBao URL");
        assert_eq!(base_url.scheme(), "https");
        assert!(matches!(
            base_url.host_str(),
            Some("127.0.0.1" | "localhost")
        ));
        let token = std::env::var("MARTY_TEST_OPENBAO_TOKEN").expect("scoped OpenBao token");
        let key_prefix = match key_purpose {
            "mdoc_dsc" => "cred-dsc",
            "vc_jwt_issuer" => "cred-issuer",
            _ => panic!("unsupported disposable key purpose"),
        };
        let key_name = format!("{key_prefix}-test-{}", uuid::Uuid::new_v4().simple());
        let key_type = match algorithm {
            "ES256" => "ecdsa-p256",
            "EdDSA" => "ed25519",
            _ => panic!("unsupported disposable key algorithm"),
        };
        let ca_file = std::env::var("BAO_CACERT").expect("disposable public OpenBao CA");
        let client = marty_openbao_http::OpenBaoHttp::connect(
            &endpoint,
            Some(std::path::Path::new(&ca_file)),
            std::time::Duration::from_secs(10),
        )
        .expect("CA-verified OpenBao HTTPS client")
        .client()
        .clone();
        let key_url = base_url
            .join(&format!("/v1/transit/keys/{key_name}"))
            .expect("key URL");
        client
            .post(key_url.clone())
            .header("X-Vault-Token", &token)
            .json(&json!({"type": key_type}))
            .send()
            .await
            .expect("create remote issuer key")
            .error_for_status()
            .expect("scoped remote issuer key creation");
        let metadata = client
            .get(key_url)
            .header("X-Vault-Token", &token)
            .send()
            .await
            .expect("read remote key metadata")
            .error_for_status()
            .expect("scoped key metadata read")
            .json::<Value>()
            .await
            .expect("remote key metadata JSON");
        assert_eq!(metadata["data"]["exportable"], false);
        assert_eq!(metadata["data"]["imported_key"], false);
        let pem = metadata["data"]["keys"]["1"]["public_key"]
            .as_str()
            .expect("provider-generated public key");
        let mut public_jwk = if algorithm == "EdDSA" {
            let raw = STANDARD
                .decode(pem)
                .expect("OpenBao Ed25519 public key base64");
            assert_eq!(raw.len(), 32, "OpenBao Ed25519 public key length");
            json!({"kty":"OKP", "crv":"Ed25519", "x":URL_SAFE_NO_PAD.encode(raw)})
        } else {
            serde_json::to_value(
                public_key_pem_to_jwk(pem).expect("valid remote issuer public key"),
            )
            .expect("public JWK JSON")
        };
        public_jwk["kid"] = json!("did:web:issuer.example#key-1");
        let signer = Arc::new(DisposableTransitSigner {
            client,
            base_url,
            token,
            key_name,
            requests: Mutex::new(Vec::new()),
        });
        (signer, public_jwk)
    }

    fn bind_disposable_issuer(
        request: &mut CredentialBuildRequest,
        signer: &DisposableTransitSigner,
        public_jwk: Value,
    ) {
        request.issuer.public_jwk = Some(public_jwk.clone());
        request.issuer.signing_service_id = "managed-openbao-transit".into();
        let key_reference = format!("transit/keys/{}", signer.key_name);
        request.issuer.raw_context = json!({
            "key_version": 1,
            "signing_key_reference": key_reference
        });
        request.issuer_key_binding = Some(crate::credential::IssuerKeyBinding {
            key_reference,
            version: 1,
            verification_method_id: "did:web:issuer.example#key-1".into(),
            public_jwk,
        });
    }

    #[test]
    fn signer_debug_output_redacts_payloads_and_signatures() {
        let payload_secret = "private-signing-payload";
        let signature_secret = "private-signature";
        let request = SignRequest {
            expected_key_version: None,
            organization_id: "org-safe-id".to_owned(),
            operation_id: "synthetic-operation".to_owned(),
            issuer_did: "did:web:issuer.example".to_owned(),
            credential_format: "lti_tool_jwt".to_owned(),
            key_purpose: "lti_tool_signing".to_owned(),
            payload: payload_secret.as_bytes().to_vec(),
            algorithm: "RS256".to_owned(),
            verification_method_id: "did:web:issuer.example#safe-key".to_owned(),
            expected_public_jwk: None,
            signing_key_reference: "transit/keys/safe-key".to_owned(),
        };
        let response = SignResponse {
            signature_b64: signature_secret.to_owned(),
            signature_native_b64: Some(signature_secret.to_owned()),
        };

        let request_debug = format!("{request:?}");
        assert!(request_debug.contains("org-safe-id"));
        assert!(request_debug.contains("[REDACTED]"));
        assert!(!request_debug.contains(payload_secret));
        let response_debug = format!("{response:?}");
        assert!(response_debug.contains("[REDACTED]"));
        assert!(!response_debug.contains(signature_secret));
    }

    fn request(kind: CredentialBuilderKind) -> CredentialBuildRequest {
        CredentialBuildRequest {
            issuer_key_binding: None,
            jwt_vc_signing_timing: None,

            organization_id: "org-a".to_owned(),
            kind,
            response_format: match kind {
                CredentialBuilderKind::SdJwt => "dc+sd-jwt",
                CredentialBuilderKind::JwtVcJson => "jwt_vc_json",
                CredentialBuilderKind::DataIntegrity => "ldp_vc",
                CredentialBuilderKind::Mdoc => "mso_mdoc",
            }
            .to_owned(),
            remote_credential_format: match kind {
                CredentialBuilderKind::SdJwt => "dc+sd-jwt",
                CredentialBuilderKind::JwtVcJson => "jwt_vc_json",
                CredentialBuilderKind::DataIntegrity => "ldp_vc",
                CredentialBuilderKind::Mdoc => "mso_mdoc",
            }
            .to_owned(),
            credential_id: "urn:uuid:00000000-0000-0000-0000-000000000123".to_owned(),
            credential_type: if kind == CredentialBuilderKind::Mdoc {
                "org.iso.18013.5.1.mDL"
            } else {
                "AccessBadge"
            }
            .to_owned(),
            achievement_id: None,
            subject_did: (kind != CredentialBuilderKind::Mdoc).then(|| "did:key:holder".to_owned()),
            holder_jwk: None,
            claims: Map::from_iter([("name".to_owned(), json!("Alice"))]),
            credential_subject: None,
            credential_document: None,
            selective_disclosure_claims: vec!["name".to_owned()],
            validity_seconds: 3600,
            issuer: IssuerContext {
                issuer_profile_id: "private-profile".to_owned(),
                issuer_did: "did:web:issuer.example".to_owned(),
                signing_service_id: "private-service".to_owned(),
                algorithm: "ES256".to_owned(),
                verification_method_id: Some("did:web:issuer.example#key-1".to_owned()),
                public_jwk: None,
                certificate_chain: Vec::new(),
                raw_context: json!({"signing_key_reference": "transit/keys/issuer-1"}),
            },
            status_list_entries: vec![json!({
                "index": 7,
                "status_list_uri": "https://issuer.example/status/1",
            })],
        }
    }

    #[test]
    fn unsigned_document_builder_preserves_shared_vcdm_rejections() {
        let fixtures: Value =
            serde_json::from_str(marty_verification::vcdm::issuance_behavior_fixture_json())
                .unwrap();
        for case in fixtures["document_cases"].as_array().unwrap() {
            let mut request = request(CredentialBuilderKind::DataIntegrity);
            request.issuer.issuer_did = case["issuer_did"]
                .as_str()
                .unwrap_or("did:web:issuer.example.test")
                .to_owned();
            request.credential_document = Some(case["credential"].clone());
            if let Some(id) = case["credential"].get("id").and_then(Value::as_str) {
                request.credential_id = id.to_owned();
            }
            let result = data_integrity_document(&request, Map::new(), None);
            assert_eq!(
                result.is_ok(),
                case["expected_error"].is_null(),
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn mdoc_keeps_w3c_status_out_of_iso_namespace() {
        let mdoc = request(CredentialBuilderKind::Mdoc);
        let mdoc_claims = claims_for_credential_format(&mdoc);
        assert_eq!(mdoc_claims.get("name"), Some(&json!("Alice")));
        assert!(!mdoc_claims.contains_key("credentialStatus"));

        for kind in [
            CredentialBuilderKind::SdJwt,
            CredentialBuilderKind::JwtVcJson,
            CredentialBuilderKind::DataIntegrity,
        ] {
            let claims = claims_for_credential_format(&request(kind));
            assert_eq!(claims["credentialStatus"]["statusListIndex"], "7");
        }
    }

    #[tokio::test]
    #[ignore = "requires disposable loopback OpenBao with scoped managed-signing token"]
    async fn sd_jwt_worker_signs_exact_input_with_live_openbao_key() {
        let (signer, public_jwk) = disposable_transit_signer("vc_jwt_issuer", "ES256").await;
        let builder = HttpCredentialBuilder::with_signer(signer.clone());
        let mut request = request(CredentialBuilderKind::SdJwt);
        bind_disposable_issuer(&mut request, &signer, public_jwk);
        request.holder_jwk = Some(json!({
            "kty":"EC", "crv":"P-256",
            "x":"UadYCDOJjqGxg8vXNQpAmQeMbvHB4Y6XDNdoMDXyXn0",
            "y":"ARBSJxKwtafP8IFoVIaYSpTmgx7axG5zYPqdg0p6gaE"
        }));

        let built = builder
            .build(&request)
            .await
            .expect("SD-JWT worker with live OpenBao key");

        assert_eq!(built.credential_id, request.credential_id);
        let signed_input = built
            .credential
            .split('~')
            .next()
            .expect("issuer JWT")
            .rsplit_once('.')
            .expect("signature segment")
            .0;
        let recorded = signer.requests.lock().expect("remote signer request lock");
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].2, signed_input.as_bytes());
        assert_eq!(recorded[0].0, "org-a");
        assert_eq!(recorded[0].1, "vc_jwt_issuer");
        let payload_segment = signed_input.split('.').nth(1).expect("payload segment");
        let payload: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(payload_segment)
                .expect("base64 payload"),
        )
        .expect("JWT payload");
        assert!(payload["cnf"]["jwk"].get("d").is_none());
        assert_eq!(payload["credentialStatus"]["statusListIndex"], "7");
    }

    #[tokio::test]
    #[ignore = "requires the installed OID4VCgo worker binary"]
    async fn oid4vcgo_worker_preserves_native_builder_and_signing_authority() {
        // Exercise the installed worker and the real native HTTP signing
        // envelope. Only the loopback owner and grant signature are fixtures.
        use marty_signing_grant::{payload_digest, GrantEnvelope};

        struct TestOwner {
            key: Arc<dyn rustls::sign::SigningKey>,
            requests: Mutex<Vec<(GrantEnvelope, Value)>>,
        }

        async fn sign(
            State(owner): State<Arc<TestOwner>>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> Json<Value> {
            let grant =
                GrantEnvelope::from_header_value(headers[HEADER_NAME].to_str().unwrap()).unwrap();
            let payload = URL_SAFE_NO_PAD
                .decode(body["payload_b64"].as_str().unwrap())
                .unwrap();
            assert_eq!(grant.claims.origin, SigningOrigin::IssuanceCredential);
            assert_eq!(grant.claims.route, "/internal/compat/issuer-dids/sign");
            assert_eq!(body["organization_id"], grant.claims.organization_id);
            assert_eq!(body["key_purpose"], grant.claims.key_purpose);
            assert_eq!(body["algorithm"], grant.claims.algorithm);
            assert_eq!(
                grant.claims.key_reference.as_deref(),
                body["key_reference"].as_str()
            );
            assert_eq!(
                grant.claims.issuer_did.as_deref(),
                body["issuer_did"].as_str()
            );
            assert_eq!(grant.claims.payload_sha256_b64, payload_digest(&payload));
            assert_eq!(body["expected_key_version"], 3);
            assert!(body.get("issuer_profile_id").is_none());
            let signature = owner
                .key
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .unwrap()
                .sign(&payload)
                .unwrap();
            let response = json!({
                "ok": true,
                "issuer_did": body["issuer_did"],
                "algorithm": body["algorithm"],
                "verification_method_id": body["verification_method_id"],
                "key_version": 3,
                "signature_b64": URL_SAFE_NO_PAD.encode(signature)
            });
            owner.requests.lock().unwrap().push((grant, body));
            Json(response)
        }

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let point = key.public_key_raw();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 4);
        let public_jwk = json!({
            "kty":"EC", "crv":"P-256",
            "x":URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y":URL_SAFE_NO_PAD.encode(&point[33..65])
        });
        let certificate = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
        );
        let owner = Arc::new(TestOwner {
            key: rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key).unwrap(),
            requests: Mutex::new(Vec::new()),
        });
        let router = Router::new()
            .route("/internal/compat/issuer-dids/sign", post(sign))
            .with_state(owner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        // The public native-owner constructor still requires HTTPS; only this
        // test selects its native request shape over a private loopback port.
        let mut signer = HttpDidSigner::new(
            format!("http://{address}/internal/compat").parse().unwrap(),
            None,
            Duration::from_secs(2),
        )
        .unwrap()
        .with_grant_minter(
            SigningOrigin::IssuanceCredential,
            crate::signing_grant_config::ContractGrantMinter(SigningOrigin::IssuanceCredential),
        );
        signer.native_owner = true;
        let builder = HttpCredentialBuilder::with_signer(Arc::new(signer));
        let mut mdoc_request = request(CredentialBuilderKind::Mdoc);
        let mut request = request(CredentialBuilderKind::SdJwt);
        request.issuer.public_jwk = Some(public_jwk.clone());
        request.issuer.signing_service_id = "managed-openbao-transit".into();
        request.issuer.raw_context["key_version"] = json!(3);
        request.issuer_key_binding = Some(crate::credential::IssuerKeyBinding {
            key_reference: "transit/keys/issuer-1".into(),
            version: 3,
            verification_method_id: "did:web:issuer.example#key-1".into(),
            public_jwk: public_jwk.clone(),
        });
        request.holder_jwk = Some(json!({
            "kty":"EC", "crv":"P-256",
            "x":"UadYCDOJjqGxg8vXNQpAmQeMbvHB4Y6XDNdoMDXyXn0",
            "y":"ARBSJxKwtafP8IFoVIaYSpTmgx7axG5zYPqdg0p6gaE"
        }));

        let built = builder
            .build(&request)
            .await
            .expect("real worker credential");
        assert_eq!(built.credential_id, request.credential_id);
        let mut parts = built.credential.split('~');
        let jwt = parts.next().unwrap();
        let signed_input = jwt.rsplit_once('.').unwrap().0;
        let payload: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(payload["jti"], request.credential_id);
        assert_eq!(payload["sub"], request.subject_did.as_deref().unwrap());
        assert_eq!(payload["cnf"]["jwk"], json!(request.holder_jwk));
        assert_eq!(payload["credentialStatus"]["statusListIndex"], "7");
        assert!(payload.get("name").is_none());
        let disclosure: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap())
                .unwrap();
        assert_eq!(disclosure[1], "name");
        assert_eq!(disclosure[2], "Alice");
        assert_eq!(parts.next(), Some(""));
        assert_eq!(parts.next(), None);

        {
            let recorded = owner.requests.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            let (grant, body) = &recorded[0];
            assert_eq!(body["payload_b64"], URL_SAFE_NO_PAD.encode(signed_input));
            assert_eq!(body["expected_key_version"], 3);
            assert_eq!(body["expected_public_jwk"], public_jwk);
            assert_eq!(grant.claims.operation_id, request.credential_id);
            assert_eq!(grant.claims.organization_id, "org-a");
            assert_eq!(grant.claims.key_purpose, "vc_jwt_issuer");
        }
        mdoc_request.issuer = request.issuer.clone();
        mdoc_request.issuer.certificate_chain =
            vec![base64::engine::general_purpose::STANDARD.encode(certificate.der().as_ref())];
        mdoc_request.issuer_key_binding = request.issuer_key_binding.clone();
        mdoc_request.holder_jwk = request.holder_jwk.clone();
        mdoc_request
            .claims
            .insert("birth_date".into(), json!("2001-02-03"));
        let mdoc = builder
            .build(&mdoc_request)
            .await
            .expect("real mdoc worker");
        assert_eq!(mdoc.credential_id, mdoc_request.credential_id);
        assert!(
            marty_mdoc_status_binding::MdocStatusReference::from_issuer_signed_base64(
                &mdoc.credential
            )
            .is_ok()
        );
        {
            let recorded = owner.requests.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            let (grant, body) = &recorded[1];
            assert_eq!(body["expected_key_version"], 3);
            assert_eq!(grant.claims.operation_id, mdoc_request.credential_id);
            assert_eq!(grant.claims.key_purpose, "mdoc_dsc");
            assert_eq!(body["credential_format"], "mso_mdoc");
        }
        // Retargeting the transaction's frozen key cannot trigger another sign.
        request.issuer_key_binding.as_mut().unwrap().version = 4;
        assert!(builder.build(&request).await.is_err());
        assert_eq!(owner.requests.lock().unwrap().len(), 2);
        server.abort();
    }

    #[tokio::test]
    async fn retired_issuance_profiles_never_sign() {
        let signer = RecordingSigner::fixed();
        let builder = HttpCredentialBuilder::with_signer(signer.clone());
        let mut sd = request(CredentialBuilderKind::SdJwt);
        sd.issuer.signing_service_id = "managed-openbao-transit".into();
        assert!(matches!(
            builder.build(&sd).await,
            Err(CredentialIssuanceError::InvalidTransactionState)
        ));
        let mut mdoc = request(CredentialBuilderKind::Mdoc);
        assert!(matches!(
            builder.build(&mdoc).await,
            Err(CredentialIssuanceError::InvalidCredentialRequest(_))
        ));
        mdoc.issuer.certificate_chain.push("synthetic".into());
        assert!(matches!(
            builder.build(&mdoc).await,
            Err(CredentialIssuanceError::MdocHolderKeyRequired)
        ));
        assert!(signer.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sd_jwt_rejects_private_holder_jwk_before_signing() {
        let signer = RecordingSigner::fixed();
        let builder = HttpCredentialBuilder::with_signer(signer.clone());
        let mut request = request(CredentialBuilderKind::SdJwt);
        let public_jwk = json!({
            "kty":"EC", "crv":"P-256", "alg":"ES256",
            "x":"UadYCDOJjqGxg8vXNQpAmQeMbvHB4Y6XDNdoMDXyXn0",
            "y":"ARBSJxKwtafP8IFoVIaYSpTmgx7axG5zYPqdg0p6gaE",
            "kid":"did:web:issuer.example#key-1",
        });
        request.issuer.public_jwk = Some(public_jwk.clone());
        request.holder_jwk = Some(json!({
            "kty":public_jwk["kty"], "crv":public_jwk["crv"],
            "x":public_jwk["x"], "y":public_jwk["y"],
            "d":"synthetic-private-field-must-be-rejected",
        }));

        let error = builder
            .build(&request)
            .await
            .expect_err("private holder JWK");
        assert!(error
            .to_string()
            .contains("holder JWK must not contain private"));
        assert!(signer.requests.lock().expect("request lock").is_empty());
    }

    #[tokio::test]
    #[ignore = "requires disposable loopback OpenBao with scoped managed-signing token"]
    async fn jwt_vc_preserves_open_badge_profile_and_reserved_id() {
        let (signer, public_jwk) = disposable_transit_signer("vc_jwt_issuer", "ES256").await;
        let builder = HttpCredentialBuilder::with_signer(signer.clone());
        let mut request = request(CredentialBuilderKind::JwtVcJson);
        request.issuer.public_jwk = Some(public_jwk);
        request.credential_type = "open_badge".to_owned();
        request.achievement_id = Some("https://issuer.example/credentials/open_badge".to_owned());
        request
            .claims
            .insert("achievement_name".to_owned(), json!("Verified Member"));
        request.claims.insert(
            "achievement_description".to_owned(),
            json!("Membership verified by Marty"),
        );
        request.claims.insert(
            "achievement_criteria".to_owned(),
            json!({"narrative":"Synthetic membership selected by the test issuer."}),
        );

        let built = builder.build(&request).await.expect("JWT-VC build");

        assert_eq!(built.credential_id, request.credential_id);
        let payload: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(built.credential.split('.').nth(1).expect("payload"))
                .expect("base64 payload"),
        )
        .expect("JWT payload");
        assert_eq!(payload["jti"], request.credential_id);
        assert_eq!(
            payload["vc"]["credentialSubject"]["achievement"]["criteria"],
            request.claims["achievement_criteria"]
        );
        assert_eq!(
            payload["vc"]["credentialSubject"]["achievement"]["id"],
            request.achievement_id.as_deref().expect("achievement")
        );
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let selection = marty_jwt_vc_issuance::JwtVcIssuanceSelection::new(
            marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(3600).unwrap(),
            "open_badge",
            "public-synthetic-template",
            1,
            2 * 86400,
            -30,
        )
        .unwrap();
        let timing = selection.timing_at(now).unwrap();
        request.response_format = "application/vc+jwt".into();
        request.remote_credential_format = "application/vc+jwt".into();
        request.jwt_vc_signing_timing = Some(timing);
        let direct = builder
            .build(&request)
            .await
            .expect("genuine direct-profile remote JWT-VC");
        let proof_input = json!({
            "token":direct.credential, "expected_issuer":request.issuer.issuer_did,
            "expected_verification_method":request.issuer.verification_method_id,
            "expected_algorithm":request.issuer.algorithm,
            "issuer_public_jwk":request.issuer.public_jwk,
            "expected_securing_profile":"w3c_vc2_jose_2026_v1", "evaluated_at":now,
        });
        let verify = |input: &Value| -> Value {
            serde_json::from_str(
                &marty_verification::vcdm::verify_open_badge_v3_jwt_with_profile_json(
                    &input.to_string(),
                ),
            )
            .unwrap()
        };
        let authenticated = verify(&proof_input);
        assert_eq!(authenticated["valid"], true, "{authenticated}");
        assert_eq!(authenticated["issuer_trust"], "not_checked");
        assert_eq!(authenticated["credential_status"], "not_checked");
        assert_eq!(authenticated["holder_binding"], "not_checked");
        assert_eq!(authenticated["claims"]["iat"], now);
        assert_eq!(authenticated["claims"]["exp"], now + 3600);
        assert!(authenticated["claims"].get("nbf").is_none());
        assert!(authenticated["claims"].get("vc").is_none());
        assert_eq!(authenticated["credential"]["id"], request.credential_id);
        assert_eq!(
            authenticated["credential"]["type"],
            json!(["VerifiableCredential", "OpenBadgeCredential"])
        );
        assert_eq!(
            authenticated["credential_valid_from"],
            serde_json::to_value(timing.credential_valid_from()).unwrap()
        );
        assert_eq!(
            authenticated["credential_valid_until"],
            serde_json::to_value(timing.credential_valid_until()).unwrap()
        );
        let requests = signer.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[1].2,
            direct.credential.rsplit_once('.').unwrap().0.as_bytes()
        );
        drop(requests);
        for failure in ["signature", "profile", "signature_expiry"] {
            let mut invalid = proof_input.clone();
            match failure {
                "signature" => {
                    let mut parts: Vec<String> =
                        direct.credential.split('.').map(str::to_owned).collect();
                    parts[2] = URL_SAFE_NO_PAD.encode([0_u8; 64]);
                    invalid["token"] = json!(parts.join("."));
                }
                "profile" => {
                    invalid["expected_securing_profile"] = json!("marty_nested_vc2_jwt_v1")
                }
                _ => invalid["evaluated_at"] = json!(now + 3600),
            }
            assert_eq!(verify(&invalid)["valid"], false, "{failure}");
        }
    }

    fn open_badge_request() -> CredentialBuildRequest {
        let mut request = request(CredentialBuilderKind::JwtVcJson);
        request.issuer.public_jwk = Some(json!({
            "kty":"EC", "crv":"P-256", "alg":"ES256",
            "x":"UadYCDOJjqGxg8vXNQpAmQeMbvHB4Y6XDNdoMDXyXn0",
            "y":"ARBSJxKwtafP8IFoVIaYSpTmgx7axG5zYPqdg0p6gaE",
            "kid":"did:web:issuer.example#key-1",
        }));
        request.credential_type = "OpenBadgeCredential".to_owned();
        request.achievement_id = Some("https://issuer.example/achievements/course".to_owned());
        request.claims.clear();
        request.credential_subject = Some(json!({
            "id":"did:key:holder", "type":["AchievementSubject"],
            "achievement": {
                "id":"https://issuer.example/achievements/course", "type":["Achievement"],
                "name":"Completed course", "description":"Completed the required assessment",
                "criteria":{}
            }
        }));
        request
    }

    #[tokio::test]
    async fn invalid_open_badge_criteria_is_a_caller_error_before_any_signing() {
        for criteria in [
            None,
            Some(Value::Null),
            Some(json!("read the course")),
            Some(json!(42)),
            Some(json!(false)),
            Some(json!([])),
        ] {
            for shape in ["explicit", "flat", "legacy"] {
                let signer = RecordingSigner::fixed();
                let builder = HttpCredentialBuilder::with_signer(signer.clone());
                let mut request = open_badge_request();
                let subject = request.credential_subject.as_mut().unwrap();
                subject["achievement"]
                    .as_object_mut()
                    .unwrap()
                    .remove("criteria");
                if let Some(criteria) = criteria.as_ref() {
                    if shape == "legacy" {
                        subject["achievement_criteria"] = criteria.clone();
                    } else {
                        subject["achievement"]["criteria"] = criteria.clone();
                    }
                }
                if shape != "explicit" {
                    request.claims = request
                        .credential_subject
                        .take()
                        .unwrap()
                        .as_object()
                        .unwrap()
                        .clone();
                }

                let error = builder.build(&request).await.expect_err("invalid criteria");

                assert!(
                    matches!(error, CredentialIssuanceError::InvalidCredentialRequest(ref reason)
                    if reason == "Open Badges achievement criteria is required and must be an object"),
                    "{shape}: {error}"
                );
                assert!(signer.requests.lock().unwrap().is_empty(), "{shape}");
            }
        }
    }

    #[test]
    fn shared_criteria_preflight_accepts_empty_extended_and_legacy_objects() {
        for criteria in [
            json!({}),
            json!({"narrative":"Pass the assessment", "client:extension":true}),
        ] {
            for shape in ["explicit", "flat", "legacy"] {
                let mut request = open_badge_request();
                let subject = request.credential_subject.as_mut().unwrap();
                if shape == "legacy" {
                    subject["achievement"]
                        .as_object_mut()
                        .unwrap()
                        .remove("criteria");
                    subject["achievement_criteria"] = criteria.clone();
                } else {
                    subject["achievement"]["criteria"] = criteria.clone();
                }
                if shape != "explicit" {
                    request.claims = request
                        .credential_subject
                        .take()
                        .unwrap()
                        .as_object()
                        .unwrap()
                        .clone();
                }
                let claims = claims_for_credential_format(&request).into_iter().collect();
                validate_open_badge_request_criteria(&request, &claims).expect(shape);
            }
        }
    }

    #[tokio::test]
    async fn other_jwt_preparation_failures_keep_their_existing_availability_mapping() {
        type Mutation = fn(&mut CredentialBuildRequest);
        let cases: &[(&str, Mutation)] = &[
            ("issuer", |request| {
                request.issuer.issuer_did = "https://issuer.example".into()
            }),
            ("verification method", |request| {
                request.issuer.verification_method_id = Some("did:web:another.example#key-1".into())
            }),
            ("algorithm", |request| {
                request.issuer.algorithm = "unknown".into()
            }),
            ("empty reserved ID", |request| request.credential_id.clear()),
            ("relative reserved ID", |request| {
                request.credential_id = "relative-id".into()
            }),
            ("missing achievement ID", |request| {
                request.achievement_id = None
            }),
            ("relative achievement ID", |request| {
                request.achievement_id = Some("relative-achievement".into())
            }),
            ("duplicate criteria", |request| {
                request.credential_subject.as_mut().unwrap()["achievement_criteria"] = json!({})
            }),
            ("duplicate null criteria", |request| {
                request.credential_subject.as_mut().unwrap()["achievement_criteria"] = Value::Null
            }),
            ("malformed achievement", |request| {
                request.credential_subject.as_mut().unwrap()["achievement"] = json!([])
            }),
            ("malformed explicit subject", |request| {
                request.claims = request
                    .credential_subject
                    .take()
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .clone();
                request.credential_subject = Some(Value::Null);
            }),
        ];
        for (label, mutate) in cases {
            let signer = RecordingSigner::fixed();
            let builder = HttpCredentialBuilder::with_signer(signer.clone());
            let mut request = open_badge_request();
            mutate(&mut request);
            let error = builder.build(&request).await.expect_err(label);
            assert!(
                matches!(error, CredentialIssuanceError::SigningUnavailable(_)),
                "{label}: {error}"
            );
            assert!(signer.requests.lock().unwrap().is_empty(), "{label}");
        }
    }

    #[tokio::test]
    #[ignore = "requires disposable loopback OpenBao with scoped managed-signing token"]
    async fn mdoc_worker_ignores_request_controlled_certificate_chain() {
        let (signer, public_jwk) = disposable_transit_signer("mdoc_dsc", "ES256").await;
        let builder = HttpCredentialBuilder::with_signer(signer.clone());
        let mut request = request(CredentialBuilderKind::Mdoc);
        // The DSC contains only the disposable Transit key's public point.
        // Its private key remains non-exportable in OpenBao.
        struct RemotePublicPoint(Vec<u8>);
        impl rcgen::PublicKeyData for RemotePublicPoint {
            fn der_bytes(&self) -> &[u8] {
                &self.0
            }

            fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
                &rcgen::PKCS_ECDSA_P256_SHA256
            }
        }
        let mut point = vec![4];
        for coordinate in ["x", "y"] {
            let bytes = URL_SAFE_NO_PAD
                .decode(public_jwk[coordinate].as_str().unwrap())
                .unwrap();
            assert_eq!(bytes.len(), 32);
            point.extend(bytes);
        }
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(
            ca_params,
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
        )
        .unwrap();
        let certificate = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .signed_by(&RemotePublicPoint(point), &ca)
            .unwrap();
        request.issuer.certificate_chain = vec![STANDARD.encode(certificate.der().as_ref())];
        bind_disposable_issuer(&mut request, &signer, public_jwk);
        request.claims.insert(
            "_mdoc_x5c".to_owned(),
            json!(["attacker-selected-certificate"]),
        );
        request.holder_jwk = Some(json!({
            "kty":"EC", "crv":"P-256", "alg":"ES256",
            "x": "UadYCDOJjqGxg8vXNQpAmQeMbvHB4Y6XDNdoMDXyXn0",
            "y": "ARBSJxKwtafP8IFoVIaYSpTmgx7axG5zYPqdg0p6gaE",
        }));

        let built = builder.build(&request).await.expect("mdoc build");

        assert_eq!(built.credential_id, request.credential_id);
        assert!(
            marty_mdoc_status_binding::MdocStatusReference::from_issuer_signed_base64(
                &built.credential
            )
            .is_ok()
        );
        assert_eq!(
            signer.requests.lock().expect("remote signer request lock")[0].1,
            "mdoc_dsc"
        );
        assert!(request.holder_jwk.as_ref().unwrap().get("d").is_none());
    }

    #[tokio::test]
    #[ignore = "requires disposable loopback OpenBao with scoped managed-signing token"]
    async fn data_integrity_uses_native_canonicalization_and_verifies_completion() {
        let (signer, public_jwk) = disposable_transit_signer("vc_jwt_issuer", "EdDSA").await;
        let builder = HttpCredentialBuilder::with_signer(signer.clone());
        let mut request = request(CredentialBuilderKind::DataIntegrity);
        request.issuer.algorithm = "EdDSA".to_owned();
        request.issuer.public_jwk = Some(public_jwk);

        let built = builder.build(&request).await.expect("Data Integrity build");

        assert_eq!(built.credential_id, request.credential_id);
        let document: Value = serde_json::from_str(&built.credential).expect("credential JSON");
        assert_eq!(document["id"], request.credential_id);
        assert_eq!(document["proof"]["cryptosuite"], "eddsa-rdfc-2022");
        assert_eq!(
            signer.requests.lock().expect("remote signer request lock")[0].1,
            "vc_jwt_issuer"
        );
    }

    #[tokio::test]
    async fn data_integrity_rejects_a_non_eddsa_issuer_before_signing() {
        let signer = RecordingSigner::fixed();
        let builder = HttpCredentialBuilder::with_signer(signer.clone());
        let request = request(CredentialBuilderKind::DataIntegrity);

        let error = builder
            .build(&request)
            .await
            .expect_err("ES256 Data Integrity must fail closed");

        assert!(error
            .to_string()
            .contains("requires an EdDSA issuer profile"));
        assert!(signer.requests.lock().expect("request lock").is_empty());
    }

    type CapturedHttpRequest = (HashMap<String, String>, HeaderMap, Value);

    #[derive(Clone, Debug, Default)]
    struct HttpCapture(Arc<Mutex<Option<CapturedHttpRequest>>>);

    async fn sign_handler(
        State(capture): State<HttpCapture>,
        Query(query): Query<HashMap<String, String>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        *capture.0.lock().expect("capture lock") = Some((query, headers, body.clone()));
        Json(json!({
            "ok": true,
            "issuer_did": body["issuer_did"],
            "algorithm": body["algorithm"],
            "verification_method_id": "did:web:issuer.example#key-1",
            "signature_raw_b64": URL_SAFE_NO_PAD.encode([0x11; 64]),
        }))
    }

    async fn private_routing_handler(Json(body): Json<Value>) -> Json<Value> {
        Json(json!({
            "ok": true,
            "issuer_did": body["issuer_did"],
            "algorithm": body["algorithm"],
            "verification_method_id": "did:web:issuer.example#key-1",
            "signature_raw_b64": URL_SAFE_NO_PAD.encode([0x11; 64]),
            "issuer_profile_id": null,
        }))
    }

    #[tokio::test]
    async fn http_signer_sends_the_language_neutral_contract() {
        let capture = HttpCapture::default();
        let app = Router::new()
            .route(
                "/internal/signing-keys/issuer-dids/sign",
                post(sign_handler),
            )
            .with_state(capture.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let signer = HttpDidSigner::new(
            Url::parse(&format!("http://{address}/internal/signing-keys")).expect("URL"),
            Some("service-secret"),
            Duration::from_secs(2),
        )
        .expect("HTTP signer");

        let public_jwk = json!({
            "kty": "EC", "crv": "P-256",
            "x": "UadYCDOJjqGxg8vXNQpAmQeMbvHB4Y6XDNdoMDXyXn0",
            "y": "ARBSJxKwtafP8IFoVIaYSpTmgx7axG5zYPqdg0p6gaE",
            "kid": "did:web:issuer.example#key-1"
        });
        let request = SignRequest {
            expected_key_version: None,
            organization_id: "org-a".to_owned(),
            operation_id: "synthetic-operation".to_owned(),
            issuer_did: "did:web:issuer.example".to_owned(),
            credential_format: "dc+sd-jwt".to_owned(),
            key_purpose: "vc_jwt_issuer".to_owned(),
            payload: b"exact-signing-input".to_vec(),
            algorithm: "ES256".to_owned(),
            verification_method_id: "did:web:issuer.example#key-1".to_owned(),
            expected_public_jwk: Some(public_jwk.clone()),
            signing_key_reference: "transit/keys/issuer-1".to_owned(),
        };
        let error = signer
            .sign(request.clone())
            .await
            .expect_err("unconfigured signer must deny before HTTP");
        assert!(error.to_string().contains("scoped KMS grant minter"));
        assert!(capture.0.lock().expect("capture lock").is_none());
        let signer = signer.with_grant_minter(
            SigningOrigin::IssuanceCredential,
            crate::signing_grant_config::ContractGrantMinter(SigningOrigin::IssuanceCredential),
        );

        let mut private_request = request.clone();
        private_request.expected_public_jwk.as_mut().unwrap()["d"] =
            json!("prohibited-private-key");
        let error = signer
            .sign(private_request)
            .await
            .expect_err("private material must deny before HTTP");
        assert!(error.to_string().contains("prohibited private JWK members"));
        assert!(capture.0.lock().expect("capture lock").is_none());

        let response = signer.sign(request).await.expect("sign response");

        assert!(!response.signature_b64.is_empty());
        let (query, headers, body) = capture
            .0
            .lock()
            .expect("capture lock")
            .take()
            .expect("captured request");
        assert_eq!(
            query.get("organization_id").map(String::as_str),
            Some("org-a")
        );
        assert_eq!(headers.get("X-API-Key").expect("API key"), "service-secret");
        let grant = marty_signing_grant::GrantEnvelope::from_header_value(
            headers.get(HEADER_NAME).expect("grant").to_str().unwrap(),
        )
        .expect("bound grant");
        assert_eq!(grant.claims.origin, SigningOrigin::IssuanceCredential);
        assert_eq!(grant.claims.operation_id, "synthetic-operation");
        assert_eq!(
            grant.claims.key_reference.as_deref(),
            Some("transit/keys/issuer-1")
        );
        assert_eq!(
            grant.claims.payload_sha256_b64,
            marty_signing_grant::payload_digest(b"exact-signing-input")
        );
        assert_eq!(
            body["payload_b64"],
            URL_SAFE_NO_PAD.encode(b"exact-signing-input")
        );
        assert_eq!(body["key_reference"], "transit/keys/issuer-1");
        assert_eq!(
            body["verification_method_id"],
            "did:web:issuer.example#key-1"
        );
        assert_eq!(body["expected_public_jwk"], public_jwk);
        assert!(body.get("issuer_profile_id").is_none());
        assert!(body.get("service_id").is_none());
        let missing_key = signer
            .sign(SignRequest {
                expected_key_version: None,
                organization_id: "org-a".to_owned(),
                operation_id: "synthetic-operation".to_owned(),
                issuer_did: "did:web:issuer.example".to_owned(),
                credential_format: "dc+sd-jwt".to_owned(),
                key_purpose: "vc_jwt_issuer".to_owned(),
                payload: b"exact-signing-input".to_vec(),
                algorithm: "ES256".to_owned(),
                verification_method_id: "did:web:issuer.example#key-1".to_owned(),
                expected_public_jwk: None,
                signing_key_reference: String::new(),
            })
            .await
            .expect_err("missing remote key must be denied before HTTP");
        assert!(missing_key.to_string().contains("resolved remote key"));
        assert!(capture.0.lock().expect("capture lock").is_none());
        server.abort();
    }

    #[tokio::test]
    async fn http_signer_rejects_even_null_private_routing_fields() {
        let app = Router::new().route("/issuer-dids/sign", post(private_routing_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let signer = HttpDidSigner::new(
            Url::parse(&format!("http://{address}")).expect("URL"),
            None,
            Duration::from_secs(2),
        )
        .expect("HTTP signer")
        .with_grant_minter(
            SigningOrigin::IssuanceCredential,
            crate::signing_grant_config::ContractGrantMinter(SigningOrigin::IssuanceCredential),
        );

        let error = signer
            .sign(SignRequest {
                expected_key_version: None,
                organization_id: "org-a".to_owned(),
                operation_id: "synthetic-operation".to_owned(),
                issuer_did: "did:web:issuer.example".to_owned(),
                credential_format: "dc+sd-jwt".to_owned(),
                key_purpose: "vc_jwt_issuer".to_owned(),
                payload: b"exact-signing-input".to_vec(),
                algorithm: "ES256".to_owned(),
                verification_method_id: "did:web:issuer.example#key-1".to_owned(),
                expected_public_jwk: None,
                signing_key_reference: "transit/keys/issuer-1".to_owned(),
            })
            .await
            .expect_err("private routing must be rejected");

        assert!(error.to_string().contains("private signing routing"));
        server.abort();
    }
}
