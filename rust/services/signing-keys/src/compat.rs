//! High-level compatibility use cases formerly composed in the Python gateway.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use marty_signing_grant::{
    payload_digest,
    replay::{ApprovedIssuerCsrSign, ConsumedGrant, FinalSignBinding},
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::{
    documents::{
        self, DocumentStore, InspectCertificateRequest, LoadDidRequest, PublishDidRequest,
    },
    kms::{self, ProviderRequest},
    profiles::{
        self, CustodyFormatRequest, FindProfilesRequest, ProfileStore, ValidateBindingRequest,
    },
    registry::{self, RegistryStore, ResolveRequest},
};

#[derive(Clone)]
pub struct SigningCompatibilityService {
    registry: RegistryStore,
    documents: DocumentStore,
    profiles: ProfileStore,
    public_domain: Option<String>,
}

/// A one-use grant, or an exact certificate ceremony approved by its HTTP
/// handler. Both forms are consumed when the resolved remote key is signed.
pub(crate) enum SignAuthorization {
    Grant {
        consumed: ConsumedGrant,
        route: String,
        issuer_did: Option<String>,
    },
    IssuerCsr {
        approved: ApprovedIssuerCsrSign,
        issuer_did: String,
    },
    Certificate {
        organization_id: String,
        issuer_did: String,
        service_id: String,
        key_reference: String,
        key_purpose: String,
        algorithm: String,
        payload_sha256_b64: String,
    },
    Crl {
        organization_id: String,
        issuer_did: String,
        service_id: String,
        key_reference: String,
        payload_sha256_b64: String,
    },
}

impl SignAuthorization {
    fn authorizes_issuer_request(&self, request: &IssuerDidSignRequest) -> bool {
        if request.key_purpose == "mdoc_iaca" && matches!(self, Self::Grant { .. }) {
            return false;
        }
        match self {
            Self::Grant {
                issuer_did: Some(issuer_did),
                ..
            }
            | Self::IssuerCsr { issuer_did, .. } => issuer_did == &request.issuer_did,
            Self::Certificate {
                organization_id,
                issuer_did,
                ..
            } => organization_id == &request.organization_id && issuer_did == &request.issuer_did,
            Self::Crl {
                organization_id,
                issuer_did,
                ..
            } => {
                organization_id == &request.organization_id
                    && issuer_did == &request.issuer_did
                    && request.credential_format == "MDOC"
                    && request.key_purpose == "mdoc_iaca"
                    && request.algorithm == "ES256"
            }
            Self::Grant {
                issuer_did: None, ..
            } => false,
        }
    }

    pub(crate) fn grant(
        consumed: ConsumedGrant,
        route: impl Into<String>,
        issuer_did: Option<String>,
    ) -> Self {
        Self::Grant {
            consumed,
            route: route.into(),
            issuer_did,
        }
    }

    pub(crate) fn issuer_csr(approved: ApprovedIssuerCsrSign, issuer_did: String) -> Self {
        Self::IssuerCsr {
            approved,
            issuer_did,
        }
    }

    pub(crate) fn certificate(
        request: &IssuerDidSignRequest,
        profile: &Value,
    ) -> Result<Self, CompatibilityError> {
        let payload = signing_payload(
            request.payload_b64.as_deref(),
            request.payload_hex.as_deref(),
        )?;
        let service_id = required(profile, "signing_service_id")?;
        let key_reference = required(profile, "signing_key_reference")?;
        Ok(Self::Certificate {
            organization_id: request.organization_id.clone(),
            issuer_did: request.issuer_did.clone(),
            service_id: service_id.to_owned(),
            key_reference: key_reference.to_owned(),
            key_purpose: request.key_purpose.clone(),
            algorithm: request.algorithm.clone(),
            payload_sha256_b64: payload_digest(&payload),
        })
    }

    pub(crate) fn crl(
        request: &IssuerDidSignRequest,
        profile: &Value,
    ) -> Result<Self, CompatibilityError> {
        if request.credential_format != "MDOC"
            || request.key_purpose != "mdoc_iaca"
            || request.algorithm != "ES256"
        {
            return Err(CompatibilityError::BadRequest(
                "MDOC CRL signing tuple is invalid".into(),
            ));
        }
        let payload = signing_payload(
            request.payload_b64.as_deref(),
            request.payload_hex.as_deref(),
        )?;
        Ok(Self::Crl {
            organization_id: request.organization_id.clone(),
            issuer_did: request.issuer_did.clone(),
            service_id: required(profile, "signing_service_id")?.to_owned(),
            key_reference: required(profile, "signing_key_reference")?.to_owned(),
            payload_sha256_b64: payload_digest(&payload),
        })
    }

    fn authorizes(self, actual: FinalSignBinding<'_>) -> bool {
        if actual.key_purpose == "mdoc_iaca" && matches!(&self, Self::Grant { .. }) {
            return false;
        }
        match self {
            Self::Grant {
                consumed,
                route,
                issuer_did,
            } => consumed.authorizes_final(&FinalSignBinding {
                route: &route,
                service_id: if issuer_did.is_some() {
                    None
                } else {
                    actual.service_id
                },
                issuer_did: issuer_did.as_deref(),
                ..actual
            }),
            Self::IssuerCsr {
                approved,
                issuer_did,
            } => approved.authorizes(&FinalSignBinding {
                route: "/v1/signing-keys/issuer-identities/certificate-csr",
                issuer_did: Some(&issuer_did),
                ..actual
            }),
            Self::Certificate {
                organization_id,
                issuer_did,
                service_id,
                key_reference,
                key_purpose,
                algorithm,
                payload_sha256_b64,
            } => {
                organization_id == actual.organization_id
                    && actual.issuer_did.is_none()
                    && !issuer_did.is_empty()
                    && Some(service_id.as_str()) == actual.service_id
                    && Some(key_reference.as_str()) == actual.key_reference
                    && key_purpose == actual.key_purpose
                    && algorithm == actual.algorithm
                    && payload_sha256_b64 == payload_digest(actual.payload)
            }
            Self::Crl {
                organization_id,
                issuer_did,
                service_id,
                key_reference,
                payload_sha256_b64,
            } => {
                organization_id == actual.organization_id
                    && actual.issuer_did.is_none()
                    && !issuer_did.is_empty()
                    && Some(service_id.as_str()) == actual.service_id
                    && Some(key_reference.as_str()) == actual.key_reference
                    && actual.key_purpose == "mdoc_iaca"
                    && actual.algorithm == "ES256"
                    && payload_sha256_b64 == payload_digest(actual.payload)
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct IssuerContextRequest {
    pub organization_id: String,
    #[serde(default)]
    pub issuer_did: Option<String>,
    #[serde(default = "default_issuer_mode")]
    pub issuer_mode: String,
    #[serde(default)]
    pub credential_format: Option<String>,
    #[serde(default)]
    pub key_purpose: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ResolveIssuerDidRequest {
    #[serde(default)]
    pub key_version: Option<u64>,
    pub organization_id: String,
    pub issuer_did: String,
    #[serde(default)]
    pub verification_method_id: Option<String>,
    #[serde(default)]
    pub credential_format: Option<String>,
    #[serde(default)]
    pub key_purpose: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProfileIdentityRequest {
    pub organization_id: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ServiceSignRequest {
    pub organization_id: String,
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub payload_hex: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub key_reference: Option<String>,
    #[serde(default)]
    pub key_purpose: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerDidSignRequest {
    pub organization_id: String,
    pub issuer_did: String,
    pub credential_format: String,
    pub key_purpose: String,
    pub algorithm: String,
    #[serde(default)]
    pub key_reference: Option<String>,
    #[serde(default)]
    pub verification_method_id: Option<String>,
    #[serde(default)]
    pub expected_public_jwk: Option<Value>,
    #[serde(default)]
    pub expected_key_version: Option<u64>,
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub payload_hex: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProfileWriteRequest {
    pub organization_id: String,
    pub body: Value,
    pub expected_registry_revision: Option<String>,
}

#[derive(Debug, Error)]
pub enum CompatibilityError {
    #[error("Invalid internal signing API key.")]
    Unauthorized,
    #[error(
        "No active issuer profile is configured for this organization. Create a DID identity backed by a registered remote signing service first."
    )]
    ProfileNotFound,
    #[error(
        "Issuer DID resolution is ambiguous; configure exactly one active issuer profile for this organization, DID, purpose, and format."
    )]
    AmbiguousProfile,
    #[error("Issuer profile references an unavailable signing service.")]
    ServiceNotFound,
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("Native issuer-profile backend is unavailable.")]
    Unavailable,
    #[error("The configured KMS cannot encrypt this service credential.")]
    SecretCapabilityUnavailable,
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error("Signing registry changed since the supplied revision.")]
    PreconditionFailed,
}

impl IntoResponse for CompatibilityError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::ProfileNotFound | Self::ServiceNotFound | Self::NotFound(_) => {
                StatusCode::NOT_FOUND
            }
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::AmbiguousProfile | Self::Conflict(_) => StatusCode::CONFLICT,
            Self::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
            Self::Invalid(_) | Self::SecretCapabilityUnavailable => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        };
        let mut body = json!({"detail": self.to_string()});
        if matches!(self, Self::SecretCapabilityUnavailable) {
            body["code"] = json!("capability_unavailable");
            body["capability"] = json!("integration_secret_encryption");
        }
        (status, Json(body)).into_response()
    }
}

impl SigningCompatibilityService {
    #[must_use]
    pub fn new(
        registry: RegistryStore,
        documents: DocumentStore,
        profiles: ProfileStore,
        public_domain: Option<String>,
    ) -> Self {
        Self {
            registry,
            documents,
            profiles,
            public_domain,
        }
    }

    pub async fn issuer_context(
        &self,
        request: &IssuerContextRequest,
    ) -> Result<Value, CompatibilityError> {
        if request.organization_id.trim().is_empty() {
            return Err(CompatibilityError::Invalid(
                "organization_id is required.".into(),
            ));
        }
        let profile_document = self
            .profiles
            .list(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let registry = self
            .registry
            .load(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let certificates = self
            .documents
            .certificate_overrides(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        resolve_issuer_context(&profile_document, &registry, &certificates, request)
    }

    pub async fn resolve_issuer_did(
        &self,
        request: &ResolveIssuerDidRequest,
    ) -> Result<Value, CompatibilityError> {
        validate_resolve_request(request)?;
        let profile_document = self
            .profiles
            .list(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let registry = self
            .registry
            .load(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let certificates = self
            .documents
            .certificate_overrides(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let did_document = self
            .load_identity_document(&request.organization_id, &request.issuer_did)
            .await?;
        let mut identity = resolve_issuer_identity(
            &profile_document,
            &registry,
            &certificates,
            &did_document,
            request,
        )
        .await?;
        let profile = &identity["issuer_profile"];
        if profile["signing_service_id"] == "managed-openbao-transit"
            && matches!(
                (
                    identity["algorithm"].as_str(),
                    request.credential_format.as_deref(),
                    request.key_purpose.as_deref()
                ),
                (Some("ES256" | "ES384"), Some("mso_mdoc"), Some("mdoc_dsc"))
                    | (
                        Some(
                            "ES256"
                                | "ES384"
                                | "EdDSA"
                                | "RS256"
                                | "RS384"
                                | "RS512"
                                | "PS256"
                                | "PS384"
                                | "PS512"
                        ),
                        Some("dc+sd-jwt"),
                        Some("vc_jwt_issuer")
                    )
            )
        {
            if request.key_version.is_some()
                && (request.key_version == Some(0)
                    || request.verification_method_id.as_deref()
                        != identity["verification_method_id"].as_str()
                    || profile["verification_method_id"]
                        .as_str()
                        .and_then(|method| normalize_method_id(&request.issuer_did, method))
                        .as_deref()
                        != identity["verification_method_id"].as_str())
            {
                return Err(CompatibilityError::Conflict(
                    "Approved issuer verification method is no longer active".into(),
                ));
            }
            let reference = required(profile, "signing_key_reference")?;
            if !crate::registry::managed_profile_key_belongs_to_tenant(
                &request.organization_id,
                profile,
                reference,
            ) {
                return Err(CompatibilityError::Conflict(
                    "Managed issuer key is outside its profile".into(),
                ));
            }
            let mut service = service_for(&registry, "managed-openbao-transit")
                .ok_or(CompatibilityError::ServiceNotFound)?;
            service.insert("key_reference".into(), Value::String(reference.to_owned()));
            if let Some(version) = request.key_version {
                service.insert("key_version".into(), json!(version));
            }
            let metadata = kms::read_managed_openbao(ProviderRequest {
                service_config: Value::Object(service),
            })
            .await
            .map_err(map_kms_error)?;
            let version = metadata["selected_version"]
                .as_str()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value > 0)
                .ok_or(CompatibilityError::Unavailable)?;
            if request
                .key_version
                .is_some_and(|expected| expected != version)
                || metadata["status"] != "active"
                || !documents::same_public_jwk(&identity["public_jwk"], &metadata["public_jwk"])
            {
                return Err(CompatibilityError::Conflict(
                    "DID verification method does not match the approved managed key".into(),
                ));
            }
            identity["key_version"] = json!(version);
        } else if request.key_version.is_some() {
            return Err(CompatibilityError::Conflict(
                "Issuer key version is not supported by this profile".into(),
            ));
        }
        Ok(identity)
    }

    /// Read the current public key from the configured KMS service for this
    /// managed issuer profile. A DID document may be stale during rotation.
    pub async fn provider_public_key_for_profile(
        &self,
        organization_id: &str,
        profile: &Value,
    ) -> Result<Value, CompatibilityError> {
        let service_id = required(profile, "signing_service_id")?;
        let key_reference = required(profile, "signing_key_reference")?;
        if service_id == "managed-openbao-transit"
            && !crate::registry::managed_profile_key_belongs_to_tenant(
                organization_id,
                profile,
                key_reference,
            )
        {
            return Err(CompatibilityError::Conflict(
                "Managed signing key does not belong to this tenant and profile.".into(),
            ));
        }
        let registry = self
            .registry
            .load(organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let mut service =
            service_for(&registry, service_id).ok_or(CompatibilityError::ServiceNotFound)?;
        service.insert(
            "key_reference".into(),
            Value::String(key_reference.to_owned()),
        );
        let response = kms::public_key(ProviderRequest {
            service_config: Value::Object(service),
        })
        .await
        .map_err(map_kms_error)?;
        let jwk = extract_provider_jwk(&response).ok_or(CompatibilityError::Unavailable)?;
        validate_public_key_algorithm(
            &jwk,
            Some(required(profile, "algorithm")?),
            "Managed issuer key",
        )?;
        Ok(Value::Object(jwk))
    }

    pub async fn profile_identity(
        &self,
        organization_id: &str,
        profile_id: &str,
        public_projection: bool,
    ) -> Result<Value, CompatibilityError> {
        let profile = self
            .profiles
            .get(organization_id, profile_id)
            .await
            .map_err(|error| match error {
                profiles::ProfileError::NotFound(_) => {
                    CompatibilityError::NotFound("Active issuer profile not found.".into())
                }
                _ => CompatibilityError::Unavailable,
            })?;
        if profile.get("status").and_then(Value::as_str) != Some("active") {
            return Err(CompatibilityError::NotFound(
                "Active issuer profile not found.".into(),
            ));
        }
        let complete_binding = [
            "issuer_did",
            "signing_service_id",
            "signing_key_reference",
            "key_purpose",
        ]
        .iter()
        .all(|field| {
            profile
                .get(*field)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty())
        });
        if !complete_binding {
            return Err(CompatibilityError::Conflict(
                "Issuer profile has an incomplete signing identity binding.".into(),
            ));
        }
        let issuer_did = required(&profile, "issuer_did")?;
        let key_purpose = required(&profile, "key_purpose")?;
        let resolved = self
            .resolve_issuer_did(&ResolveIssuerDidRequest {
                key_version: None,
                organization_id: organization_id.into(),
                issuer_did: issuer_did.into(),
                verification_method_id: clean(
                    profile
                        .get("verification_method_id")
                        .and_then(Value::as_str),
                ),
                credential_format: None,
                key_purpose: Some(key_purpose.into()),
                algorithm: clean(profile.get("algorithm").and_then(Value::as_str))
                    .or_else(|| Some("ES256".into())),
            })
            .await?;
        if resolved
            .pointer("/issuer_profile/id")
            .and_then(Value::as_str)
            != Some(profile_id)
        {
            return Err(CompatibilityError::Conflict(
                "Issuer profile DID binding resolved to a different identity.".into(),
            ));
        }
        if public_projection {
            let service_id = required(&profile, "signing_service_id")?;
            let registry = self
                .registry
                .load(organization_id)
                .await
                .map_err(|_| CompatibilityError::Unavailable)?;
            let certificates = self
                .documents
                .certificate_overrides(organization_id)
                .await
                .map_err(|_| CompatibilityError::Unavailable)?;
            let mut service =
                service_for(&registry, service_id).ok_or(CompatibilityError::ServiceNotFound)?;
            merge_profile_certificate(&mut service, &certificates, &profile, service_id);
            let certificate_expires_at = resolved["issuer_x5c"]
                .as_array()
                .filter(|chain| !chain.is_empty())
                .and_then(|_| service.get("cert_expires_at"))
                .cloned()
                .unwrap_or(Value::Null);
            Ok(json!({
                "issuer_profile_id": profile_id,
                "issuer_did": resolved["issuer_did"],
                "verification_method_id": resolved["verification_method_id"],
                "public_jwk": resolved["public_jwk"],
                "algorithm": profile.get("algorithm").cloned().unwrap_or_else(|| json!("ES256")),
                "x5c": resolved["issuer_x5c"],
                "certificate_expires_at": certificate_expires_at
            }))
        } else {
            Ok(json!({
                "issuer_profile_id": profile_id,
                "issuer_did": resolved["issuer_did"],
                "verification_method_id": resolved["verification_method_id"],
                "public_jwk": resolved["public_jwk"],
                "did_document": resolved["did_document"],
                "key_purpose": profile["key_purpose"],
                "algorithm": profile.get("algorithm").cloned().unwrap_or_else(|| json!("ES256"))
            }))
        }
    }

    pub(crate) async fn sign_with_service(
        &self,
        service_id: &str,
        request: &ServiceSignRequest,
        authorization: SignAuthorization,
    ) -> Result<Value, CompatibilityError> {
        self.sign_with_service_bound(service_id, request, authorization, None)
            .await
    }

    async fn sign_with_service_bound(
        &self,
        service_id: &str,
        request: &ServiceSignRequest,
        authorization: SignAuthorization,
        managed_binding: Option<(u64, &Value)>,
    ) -> Result<Value, CompatibilityError> {
        if request.organization_id.trim().is_empty() {
            return Err(CompatibilityError::Invalid(
                "organization_id is required.".into(),
            ));
        }
        let registry = self
            .registry
            .load(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let mut service = service_for(&registry, service_id).ok_or_else(|| {
            CompatibilityError::NotFound(format!("Service '{service_id}' not found."))
        })?;
        let payload = signing_payload(
            request.payload_b64.as_deref(),
            request.payload_hex.as_deref(),
        )?;
        let key_reference = clean(request.key_reference.as_deref())
            .or_else(|| clean(service.get("key_reference").and_then(Value::as_str)));
        if service_id == "managed-openbao-transit"
            && !key_reference.as_deref().is_some_and(|reference| {
                service
                    .get("key_aliases")
                    .and_then(Value::as_array)
                    .is_some_and(|aliases| {
                        aliases
                            .iter()
                            .any(|alias| alias.as_str() == Some(reference))
                    })
                    && service
                        .get("key_algorithms")
                        .and_then(|algorithms| algorithms.get(reference))
                        .and_then(Value::as_str)
                        .is_some_and(|algorithm| {
                            request
                                .algorithm
                                .as_deref()
                                .is_none_or(|requested| requested == algorithm)
                        })
            })
        {
            return Err(CompatibilityError::Conflict(
                "Managed signing key is not available for this tenant and algorithm.".into(),
            ));
        }
        if let Some(reference) = &key_reference {
            service.insert("key_reference".into(), Value::String(reference.clone()));
        }
        authorize_signing_binding(
            &registry,
            &service,
            service_id,
            key_reference.as_deref(),
            request.key_purpose.as_deref(),
            request.algorithm.as_deref(),
        )?;
        if request.key_purpose.as_deref() == Some("lti_tool_signing") {
            let profiles = self
                .profiles
                .list(&request.organization_id)
                .await
                .map_err(|_| CompatibilityError::Unavailable)?;
            reject_credential_profile_key_reuse(
                &profiles,
                service_id,
                key_reference.as_deref().unwrap_or_default(),
            )?;
        }
        let algorithm = selected_algorithm(&service, request.algorithm.as_deref())?;
        service.insert("algorithm".into(), Value::String(algorithm.clone()));
        if !authorization.authorizes(FinalSignBinding {
            organization_id: &request.organization_id,
            route: &format!("/v1/signing-keys/services/{service_id}/sign"),
            service_id: Some(service_id),
            issuer_did: None,
            key_reference: key_reference.as_deref(),
            key_purpose: request.key_purpose.as_deref().unwrap_or_default(),
            algorithm: &algorithm,
            payload: &payload,
        }) {
            return Err(CompatibilityError::Unauthorized);
        }
        if let Some((version, public)) = managed_binding {
            if service_id != "managed-openbao-transit" || version == 0 {
                return Err(CompatibilityError::Unavailable);
            }
            // The key version and public key come from the authorized DID
            // resolution, not an untrusted request or a fresh latest-key read.
            service.insert("key_version".into(), json!(version));
            service.insert("expected_public_jwk".into(), public.clone());
        }
        let signed = kms::sign(kms::SignRequest {
            service_config: Value::Object(service),
            payload_b64: URL_SAFE_NO_PAD.encode(&payload),
        })
        .await
        .map_err(map_kms_error)?;
        let signature = decode_base64(&signed.signature_b64, "provider signature")?;
        let mut response = json!({
            "ok": true,
            "service_id": service_id,
            "algorithm": algorithm,
            "payload_length": payload.len(),
            "signature_encoding": signed.signature_encoding,
            "signature_b64": signed.signature_b64,
            "signature_hex": encode_hex(&signature),
            "signed_at": marty_service_contracts::utc_timestamp::format_with_offset(time::OffsetDateTime::now_utc())
        });
        if let Some((version, _)) = managed_binding {
            response["key_version"] = json!(version);
        }
        if let Some(raw_b64) = signed.transcoded_signature_b64 {
            let raw = decode_base64(&raw_b64, "transcoded provider signature")?;
            response["signature_raw_b64"] = Value::String(raw_b64);
            response["signature_raw_hex"] = Value::String(encode_hex(&raw));
        }
        Ok(response)
    }

    pub(crate) async fn sign_with_issuer_did(
        &self,
        request: &IssuerDidSignRequest,
        authorization: SignAuthorization,
    ) -> Result<Value, CompatibilityError> {
        if !authorization.authorizes_issuer_request(request) {
            return Err(CompatibilityError::Unauthorized);
        }
        if request.credential_format.trim().is_empty() {
            return Err(CompatibilityError::Invalid(
                "credential_format is required for DID-mediated signing.".into(),
            ));
        }
        if request.key_purpose.trim().is_empty() {
            return Err(CompatibilityError::Invalid(
                "key_purpose is required for DID-mediated signing.".into(),
            ));
        }
        if request.algorithm.trim().is_empty() {
            return Err(CompatibilityError::Invalid(
                "algorithm is required for DID-mediated signing.".into(),
            ));
        }
        let identity = self
            .resolve_issuer_did(&ResolveIssuerDidRequest {
                key_version: request.expected_key_version,
                organization_id: request.organization_id.clone(),
                issuer_did: request.issuer_did.clone(),
                verification_method_id: request.verification_method_id.clone(),
                credential_format: Some(request.credential_format.clone()),
                key_purpose: Some(request.key_purpose.clone()),
                algorithm: Some(request.algorithm.clone()),
            })
            .await?;
        let profile = identity
            .get("issuer_profile")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                CompatibilityError::Conflict(
                    "Issuer DID resolved without an active profile.".into(),
                )
            })?;
        let service_id =
            required(&Value::Object(profile.clone()), "signing_service_id")?.to_owned();
        let key_reference =
            required(&Value::Object(profile.clone()), "signing_key_reference")?.to_owned();
        if request
            .key_reference
            .as_deref()
            .is_some_and(|requested| requested != key_reference)
        {
            return Err(CompatibilityError::Conflict(
                "Issuer signing key changed after identity resolution.".into(),
            ));
        }
        validate_prepared_issuer_binding(request, &identity)?;
        let profile_purpose = required(&Value::Object(profile.clone()), "key_purpose")?.to_owned();
        let profile_algorithm = profile
            .get("algorithm")
            .and_then(Value::as_str)
            .unwrap_or("ES256")
            .to_owned();
        if request.algorithm != profile_algorithm {
            return Err(CompatibilityError::Conflict(
                "Signing algorithm must match the DID-resolved issuer profile binding.".into(),
            ));
        }
        // Receipt keys use explicitly registered custody services. Re-read
        // their provider key too; a stale DID must not authorize a rotated key.
        let managed_binding = identity["key_version"]
            .as_u64()
            .map(|version| (version, &identity["public_jwk"]));
        if (service_id == "managed-openbao-transit" && managed_binding.is_none())
            || profile_purpose == marty_signing_grant::delegated_decision::KEY_PURPOSE
        {
            let current = self
                .provider_public_key_for_profile(
                    &request.organization_id,
                    &Value::Object(profile.clone()),
                )
                .await?;
            if !documents::same_public_jwk(&identity["public_jwk"], &current) {
                return Err(CompatibilityError::Conflict(
                    "DID verification method does not match the current managed signing key."
                        .into(),
                ));
            }
        }
        let mut signed = self
            .sign_with_service_bound(
                &service_id,
                &ServiceSignRequest {
                    organization_id: request.organization_id.clone(),
                    payload_b64: request.payload_b64.clone(),
                    payload_hex: request.payload_hex.clone(),
                    algorithm: Some(profile_algorithm),
                    key_reference: Some(key_reference),
                    key_purpose: Some(profile_purpose),
                },
                authorization,
                managed_binding,
            )
            .await?;
        let body = signed
            .as_object_mut()
            .expect("signing response is an object");
        body.remove("service_id");
        for field in ["issuer_did", "verification_method_id", "public_jwk"] {
            body.insert(field.into(), identity[field].clone());
        }
        Ok(signed)
    }

    pub async fn create_profile(
        &self,
        request: &ProfileWriteRequest,
    ) -> Result<Value, CompatibilityError> {
        let mut profile = profiles::normalize_profile(
            &request.organization_id,
            profiles::NormalizeProfileRequest {
                body: request.body.clone(),
                existing: None,
                now: None,
                profile_id: None,
            },
        )
        .map_err(map_profile_error)?;
        let (registry, revision) = self
            .registry
            .load_with_revision(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        if request
            .expected_registry_revision
            .as_deref()
            .is_some_and(|expected| expected != revision.as_str())
        {
            return Err(CompatibilityError::PreconditionFailed);
        }
        let service_id = required(&profile, "signing_service_id")?.to_owned();
        let mut service =
            service_for(&registry, &service_id).ok_or(CompatibilityError::ServiceNotFound)?;
        complete_profile_binding(&mut profile, &mut service).await?;
        profiles::validate_binding(&ValidateBindingRequest {
            profile: profile.clone(),
            service: Value::Object(service.clone()),
            registry: registry.clone(),
        })
        .map_err(map_profile_error)?;

        let duplicate = self
            .profiles
            .find_duplicate(
                &request.organization_id,
                profiles::DuplicateProfileRequest {
                    profile: profile.clone(),
                    service_key_reference: clean(
                        service.get("key_reference").and_then(Value::as_str),
                    ),
                },
            )
            .await
            .map_err(map_profile_error)?;
        let (mut profile, created) = match duplicate.profile {
            Some(profile) if duplicate.found => (profile, false),
            _ => (profile, true),
        };
        // Reserve a managed reference before publishing its DID method. If
        // publication or profile storage later fails, the durable binding
        // prevents a lost key from being recreated under that published name.
        let managed = service_id == "managed-openbao-transit";
        let reserved_revision = if managed {
            let (_, revision) = self
                .registry
                .bind_profile_if_revision(
                    &request.organization_id,
                    &profile,
                    request.expected_registry_revision.as_deref(),
                )
                .await
                .map_err(map_registry_binding_error)?;
            Some(revision)
        } else {
            None
        };
        let before_publication = profile.clone();
        self.ensure_did_web_verification_method(
            &request.organization_id,
            &service_id,
            &service,
            &mut profile,
        )
        .await?;
        if !created && profile != before_publication {
            profile["updated_at"] =
                Value::String(marty_service_contracts::utc_timestamp::format_with_offset(
                    time::OffsetDateTime::now_utc(),
                ));
        }
        let config_revision = if let Some(revision) = reserved_revision {
            revision
        } else {
            let (_, revision) = self
                .registry
                .bind_profile_if_revision(
                    &request.organization_id,
                    &profile,
                    request.expected_registry_revision.as_deref(),
                )
                .await
                .map_err(map_registry_binding_error)?;
            revision
        };
        let profile_id = required(&profile, "id")?.to_owned();
        let profile = self
            .profiles
            .put(&request.organization_id, &profile_id, profile)
            .await
            .map_err(map_profile_error)?;
        Ok(json!({"ok": true, "profile": profile, "created": created,
            "config_revision": config_revision}))
    }

    pub async fn create_provider_neutral_profile(
        &self,
        request: &ProfileWriteRequest,
        managed_key_reference: &str,
    ) -> Result<Value, CompatibilityError> {
        let mut body = request.body.clone();
        let (service_id, key_reference) = self
            .resolve_identity_custody(
                &request.organization_id,
                required(&body, "credential_format")?,
                required(&body, "key_purpose")?,
                required(&body, "algorithm")?,
                managed_key_reference,
            )
            .await?;
        body["signing_service_id"] = Value::String(service_id);
        body["signing_key_reference"] = Value::String(key_reference);
        // Validate the public tuple before a provider side effect. The managed
        // reference is derived by the issuer route, never supplied by the caller.
        profiles::normalize_profile(
            &request.organization_id,
            profiles::NormalizeProfileRequest {
                body: body.clone(),
                existing: None,
                now: None,
                profile_id: None,
            },
        )
        .map_err(map_profile_error)?;
        if body["signing_service_id"] == "managed-openbao-transit" {
            let purpose = required(&body, "key_purpose")?;
            let algorithm = required(&body, "algorithm")?;
            let reference = required(&body, "signing_key_reference")?;
            let allowed = crate::domain::key_purposes()
                .into_iter()
                .any(|entry| entry.id == purpose && entry.allowed_algorithms.contains(&algorithm));
            if !allowed || !managed_key_purposes(reference).contains(&purpose) {
                return Err(CompatibilityError::Invalid(
                    "Managed issuer purpose and algorithm are incompatible.".into(),
                ));
            }
            let (registry, revision) = self
                .registry
                .load_with_revision(&request.organization_id)
                .await
                .map_err(|_| CompatibilityError::Unavailable)?;
            if request
                .expected_registry_revision
                .as_deref()
                .is_some_and(|expected| expected != revision.as_str())
            {
                return Err(CompatibilityError::PreconditionFailed);
            }
            let mut service = service_for(&registry, "managed-openbao-transit")
                .ok_or(CompatibilityError::ServiceNotFound)?;
            service.insert("key_reference".into(), Value::String(reference.into()));
            service.insert("algorithm".into(), Value::String(algorithm.into()));
            let configuration = Value::Object(service);
            let created = match kms::read_managed_openbao(ProviderRequest {
                service_config: configuration.clone(),
            })
            .await
            {
                Ok(existing) => existing,
                Err(error) => {
                    if !kms::missing_managed_openbao_key(&configuration, &error)
                        .await
                        .map_err(map_kms_error)?
                    {
                        return Err(map_kms_error(error));
                    }
                    let profile_document = self
                        .profiles
                        .list(&request.organization_id)
                        .await
                        .map_err(map_profile_error)?;
                    if profiles::managed_reference_has_history(
                        &registry,
                        &profile_document,
                        reference,
                    ) {
                        return Err(CompatibilityError::Conflict(
                            "Previously bound managed KMS key is unavailable; restore its original material or enroll a distinct identity."
                                .into(),
                        ));
                    }
                    kms::create_managed_openbao(ProviderRequest {
                        service_config: configuration,
                    })
                    .await
                    .map_err(map_kms_error)?
                }
            };
            if created.get("status").and_then(Value::as_str) != Some("active") {
                return Err(CompatibilityError::Conflict(
                    "Managed KMS key does not support signing.".into(),
                ));
            }
            let jwk = created
                .get("public_jwk")
                .and_then(Value::as_object)
                .ok_or(CompatibilityError::Unavailable)?;
            validate_public_key_algorithm(jwk, Some(algorithm), "Managed KMS key")?;
        }
        self.create_profile(&ProfileWriteRequest {
            organization_id: request.organization_id.clone(),
            body,
            expected_registry_revision: request.expected_registry_revision.clone(),
        })
        .await
    }

    pub async fn rebind_profile_to_default(
        &self,
        organization_id: &str,
        profile_id: &str,
        managed_key_reference: &str,
        expected_registry_revision: Option<&str>,
    ) -> Result<Value, CompatibilityError> {
        let existing = self
            .profiles
            .get(organization_id, profile_id)
            .await
            .map_err(map_profile_error)?;
        let (service_id, key_reference) = self
            .resolve_identity_custody(
                organization_id,
                required(&existing, "credential_format")?,
                required(&existing, "key_purpose")?,
                required(&existing, "algorithm")?,
                managed_key_reference,
            )
            .await?;
        let unchanged = existing.get("signing_service_id").and_then(Value::as_str)
            == Some(service_id.as_str())
            && existing
                .get("signing_key_reference")
                .and_then(Value::as_str)
                == Some(key_reference.as_str());
        if unchanged {
            return Ok(json!({"ok": true, "profile": existing, "changed": false}));
        }

        let mut profile = profiles::normalize_profile(
            organization_id,
            profiles::NormalizeProfileRequest {
                body: json!({
                    "signing_service_id": service_id,
                    "signing_key_reference": key_reference,
                    "verification_method_id": ""
                }),
                existing: Some(existing),
                now: None,
                profile_id: Some(profile_id.into()),
            },
        )
        .map_err(map_profile_error)?;
        let (registry, revision) = self
            .registry
            .load_with_revision(organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        if expected_registry_revision.is_some_and(|expected| expected != revision.as_str()) {
            return Err(CompatibilityError::PreconditionFailed);
        }
        let service_id = required(&profile, "signing_service_id")?.to_owned();
        let mut service =
            service_for(&registry, &service_id).ok_or(CompatibilityError::ServiceNotFound)?;
        complete_profile_binding(&mut profile, &mut service).await?;
        profiles::validate_binding(&ValidateBindingRequest {
            profile: profile.clone(),
            service: Value::Object(service.clone()),
            registry,
        })
        .map_err(map_profile_error)?;

        // Publish and validate the replacement public key before changing the
        // active profile. A provider outage or unpublished key therefore leaves
        // the old issuer binding usable and never creates a fail-open window.
        self.ensure_did_web_verification_method(
            organization_id,
            &service_id,
            &service,
            &mut profile,
        )
        .await?;
        let (_, config_revision) = self
            .registry
            .bind_profile_if_revision(organization_id, &profile, expected_registry_revision)
            .await
            .map_err(map_registry_binding_error)?;
        let profile = self
            .profiles
            .put(organization_id, profile_id, profile)
            .await
            .map_err(map_profile_error)?;
        Ok(json!({"ok": true, "profile": profile, "changed": true,
            "config_revision": config_revision}))
    }

    async fn resolve_identity_custody(
        &self,
        organization_id: &str,
        credential_format: &str,
        key_purpose: &str,
        algorithm: &str,
        managed_key_reference: &str,
    ) -> Result<(String, String), CompatibilityError> {
        let registry = self
            .registry
            .load(organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        select_identity_custody(
            &registry,
            credential_format,
            key_purpose,
            algorithm,
            managed_key_reference,
        )
    }

    pub async fn update_profile(
        &self,
        profile_id: &str,
        request: &ProfileWriteRequest,
    ) -> Result<Value, CompatibilityError> {
        let existing = self
            .profiles
            .get(&request.organization_id, profile_id)
            .await
            .map_err(map_profile_error)?;
        let mut profile = profiles::normalize_profile(
            &request.organization_id,
            profiles::NormalizeProfileRequest {
                body: request.body.clone(),
                existing: Some(existing),
                now: None,
                profile_id: Some(profile_id.into()),
            },
        )
        .map_err(map_profile_error)?;
        let registry = self
            .registry
            .load(&request.organization_id)
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        let service_id = required(&profile, "signing_service_id")?.to_owned();
        let mut service =
            service_for(&registry, &service_id).ok_or(CompatibilityError::ServiceNotFound)?;
        complete_profile_binding(&mut profile, &mut service).await?;
        profiles::validate_binding(&ValidateBindingRequest {
            profile: profile.clone(),
            service: Value::Object(service),
            registry,
        })
        .map_err(map_profile_error)?;
        let profile = self
            .profiles
            .put(&request.organization_id, profile_id, profile)
            .await
            .map_err(map_profile_error)?;
        Ok(json!({"ok": true, "profile": profile}))
    }

    pub async fn attach_profile_certificate(
        &self,
        profile_id: &str,
        request: &ProfileWriteRequest,
    ) -> Result<Value, CompatibilityError> {
        let identity = self
            .profile_identity(&request.organization_id, profile_id, false)
            .await?;
        let profile = self
            .profiles
            .get(&request.organization_id, profile_id)
            .await
            .map_err(map_profile_error)?;
        let current_jwk = self
            .provider_public_key_for_profile(&request.organization_id, &profile)
            .await?;
        if !documents::same_public_jwk(&identity["public_jwk"], &current_jwk) {
            return Err(CompatibilityError::Conflict(
                "Published issuer identity does not match its current managed KMS key.".into(),
            ));
        }
        let key_reference = required(&profile, "signing_key_reference")?;
        let cert_pem = request
            .body
            .get("cert_pem")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| CompatibilityError::BadRequest("cert_pem is required.".into()))?;
        let certificate_request = InspectCertificateRequest {
            cert_pem: cert_pem.into(),
            cert_chain_pem: clean(request.body.get("cert_chain_pem").and_then(Value::as_str)),
            expected_public_jwk: Some(current_jwk),
        };
        let certificates = self
            .documents
            .certificate_overrides(&request.organization_id)
            .await
            .map_err(map_document_error)?;
        let governed = governed_mdoc_profile(&certificates, &profile)?;
        let policy = governed
            .map(crate::mdoc_certificate::MdocAttachmentPolicy::GovernedV1)
            .or_else(|| {
                is_mdoc_document_signer(&profile)
                    .then_some(crate::mdoc_certificate::MdocAttachmentPolicy::SignedPublicImport)
            });
        let stored = if let Some(policy) = policy {
            self.documents
                .store_mdoc_profile_certificate(
                    &request.organization_id,
                    profile_id,
                    key_reference,
                    certificate_request,
                    policy,
                )
                .await
        } else {
            self.documents
                .store_profile_certificate(
                    &request.organization_id,
                    profile_id,
                    key_reference,
                    certificate_request,
                )
                .await
        }
        .map_err(map_document_error)?;
        if stored.x5c.is_empty() {
            return Err(CompatibilityError::Unavailable);
        }
        Ok(json!({
            "ok": true,
            "issuer_profile_id": profile_id,
            "issuer_did": identity["issuer_did"],
            "verification_method_id": identity["verification_method_id"],
            "certificate_chain_length": stored.x5c.len(),
            "certificate_expires_at": stored.cert_expires_at
        }))
    }

    async fn ensure_did_web_verification_method(
        &self,
        organization_id: &str,
        service_id: &str,
        service: &Map<String, Value>,
        profile: &mut Value,
    ) -> Result<(), CompatibilityError> {
        let issuer_did = profile
            .get("issuer_did")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !issuer_did.starts_with("did:web:")
            || profile
                .get("verification_method_id")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
        {
            return Ok(());
        }
        let public_domain = self.public_domain.as_deref().ok_or_else(|| {
            CompatibilityError::Invalid(
                "An automatically published did:web issuer requires PUBLIC_DOMAIN.".into(),
            )
        })?;
        let org_slug = documents::did_web_org_slug(issuer_did, Some(public_domain)).ok_or_else(|| {
            CompatibilityError::Invalid(
                "An automatically published did:web issuer must use did:web:<PUBLIC_DOMAIN>:orgs:<slug>.".into(),
            )
        })?;
        let provider_key = kms::public_key(ProviderRequest {
            service_config: Value::Object(service.clone()),
        })
        .await
        .map_err(map_kms_error)?;
        let jwk = extract_provider_jwk(&provider_key).ok_or(CompatibilityError::Unavailable)?;
        validate_public_key_algorithm(
            &jwk,
            Some(required(profile, "algorithm")?),
            "The replacement signing key",
        )?;
        let key_reference = clean(profile.get("signing_key_reference").and_then(Value::as_str));
        let published = self
            .documents
            .publish_did(
                organization_id,
                service_id,
                PublishDidRequest {
                    jwk: Value::Object(jwk),
                    public_domain: public_domain.into(),
                    did_id: Some(issuer_did.into()),
                    org_slug: Some(org_slug),
                    // The document owner generates the same opaque identifier
                    // used by direct service publication and strips custody IDs.
                    fragment: None,
                    key_reference,
                    cert_pem: None,
                    cert_chain_pem: None,
                    relationship: documents::DidVerificationRelationship::AssertionMethod,
                },
            )
            .await
            .map_err(map_document_error)?;
        let verification_method_id = published
            .verification_method
            .get("id")
            .and_then(Value::as_str)
            .ok_or(CompatibilityError::Unavailable)?;
        profile["verification_method_id"] = Value::String(verification_method_id.into());
        Ok(())
    }

    async fn load_identity_document(
        &self,
        organization_id: &str,
        issuer_did: &str,
    ) -> Result<Value, CompatibilityError> {
        self.load_identity_document_with_source(organization_id, issuer_did)
            .await
            .map(|(document, _)| document)
    }

    pub(crate) async fn load_identity_document_with_source(
        &self,
        organization_id: &str,
        issuer_did: &str,
    ) -> Result<(Value, &'static str), CompatibilityError> {
        let scoped = self
            .documents
            .load_did(
                organization_id,
                LoadDidRequest {
                    did_id: Some(issuer_did.into()),
                    fallback_did: Some(issuer_did.into()),
                },
            )
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        if scoped.found {
            if scoped.document.get("id").and_then(Value::as_str) != Some(issuer_did) {
                return Err(CompatibilityError::Unavailable);
            }
            return Ok((scoped.document, "scoped_document"));
        }
        let legacy = self
            .documents
            .load_did(
                organization_id,
                LoadDidRequest {
                    did_id: None,
                    fallback_did: Some(issuer_did.into()),
                },
            )
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
        Ok(if legacy.found {
            (
                retarget_document(&legacy.document, issuer_did),
                "legacy_projection",
            )
        } else {
            (empty_did_document(issuer_did), "empty_fallback")
        })
    }
}

fn requested_credential_wire_format(
    credential_format: Option<&str>,
    key_purpose: Option<&str>,
) -> Result<Option<String>, CompatibilityError> {
    clean(credential_format)
        .map(|credential_format| {
            profiles::custody_format(&CustodyFormatRequest {
                credential_format,
                key_purpose: clean(key_purpose).unwrap_or_else(|| "vc_jwt_issuer".to_owned()),
            })
            .map(|response| response.wire_format)
            .map_err(map_profile_error)
        })
        .transpose()
}

pub fn resolve_issuer_context(
    profile_document: &Value,
    registry: &Value,
    certificates: &Value,
    request: &IssuerContextRequest,
) -> Result<Value, CompatibilityError> {
    let profiles = profile_document
        .get("profiles")
        .and_then(Value::as_array)
        .ok_or(CompatibilityError::Unavailable)?;
    let issuer_did = request
        .issuer_did
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let wire_credential_format = requested_credential_wire_format(
        request.credential_format.as_deref(),
        request.key_purpose.as_deref(),
    )?;
    let selected = profiles::find_profiles(
        profiles,
        &request.organization_id,
        &FindProfilesRequest {
            active_only: true,
            issuer_did: issuer_did.clone(),
            issuer_mode: issuer_did
                .is_none()
                .then(|| normalized_or(&request.issuer_mode, "org_managed")),
            key_purpose: clean(request.key_purpose.as_deref()),
            wire_credential_format: wire_credential_format.clone(),
            require_signing_service: true,
            ..FindProfilesRequest::default()
        },
    );
    let profile = match selected.as_slice() {
        [] => return Err(CompatibilityError::ProfileNotFound),
        [profile] => profile,
        _ => return Err(CompatibilityError::AmbiguousProfile),
    };
    let service_id = required(profile, "signing_service_id")?;
    let mut service = registry
        .get("services")
        .and_then(Value::as_array)
        .and_then(|services| {
            services
                .iter()
                .find(|service| service.get("id").and_then(Value::as_str) == Some(service_id))
        })
        .and_then(Value::as_object)
        .cloned()
        .ok_or(CompatibilityError::ServiceNotFound)?;
    merge_profile_certificate(&mut service, certificates, profile, service_id);
    let key_reference = profile
        .get("signing_key_reference")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .or_else(|| service.get("key_reference").and_then(Value::as_str))
        .map(str::to_owned);
    if let Some(key_reference) = &key_reference {
        service.insert("key_reference".into(), Value::String(key_reference.clone()));
    }
    let requested_purpose = clean(request.key_purpose.as_deref())
        .or_else(|| clean(profile.get("key_purpose").and_then(Value::as_str)))
        .unwrap_or_else(|| "vc_jwt_issuer".into());
    let mut effective_profile = profile.clone();
    if let Some(key_reference) = &key_reference {
        effective_profile["signing_key_reference"] = Value::String(key_reference.clone());
    }
    effective_profile["key_purpose"] = Value::String(requested_purpose.clone());
    profiles::validate_binding(&ValidateBindingRequest {
        profile: effective_profile,
        service: Value::Object(service.clone()),
        registry: registry.clone(),
    })
    .map_err(map_profile_error)?;

    if let Some(format) = wire_credential_format.as_deref() {
        if !supports(&service, "credential_formats", format) {
            return Err(CompatibilityError::Invalid(format!(
                "Signing service '{service_id}' is not configured for credential_format '{format}'."
            )));
        }
    }

    let issuer_did = profile.get("issuer_did").cloned().unwrap_or(Value::Null);
    let issuer_did_text = issuer_did.as_str().unwrap_or_default();
    let verification_method_id = profile
        .get("verification_method_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            key_reference.as_deref().map(|reference| {
                format!(
                    "{issuer_did_text}#{}",
                    documents::did_fragment(service_id, Some(reference))
                )
            })
        })
        .unwrap_or_else(|| {
            format!(
                "{issuer_did_text}#{}",
                documents::did_fragment(service_id, None)
            )
        });
    let issuer_x5c = service
        .get("x5c")
        .filter(|value| value.is_array())
        .cloned()
        .unwrap_or_else(|| json!([]));
    Ok(json!({
        "ok": true,
        "organization_id": request.organization_id,
        "issuer_profile_id": profile.get("id").cloned().unwrap_or(Value::Null),
        "issuer_mode": profile.get("issuer_mode").cloned().unwrap_or_else(|| json!("org_managed")),
        "issuer_did": issuer_did,
        "signing_service_id": service_id,
        "signing_key_reference": key_reference,
        "verification_method_id": verification_method_id,
        "key_purpose": profile.get("key_purpose").cloned().unwrap_or_else(|| Value::String(requested_purpose)),
        "issuer_x5c": issuer_x5c,
        "issuer_profile": profile,
        "service": service
    }))
}

pub async fn resolve_issuer_identity(
    profile_document: &Value,
    registry: &Value,
    certificates: &Value,
    did_document: &Value,
    request: &ResolveIssuerDidRequest,
) -> Result<Value, CompatibilityError> {
    validate_resolve_request(request)?;
    let profiles = profile_document
        .get("profiles")
        .and_then(Value::as_array)
        .ok_or(CompatibilityError::Unavailable)?;
    let key_purpose = clean(request.key_purpose.as_deref());
    let wire_credential_format = requested_credential_wire_format(
        request.credential_format.as_deref(),
        key_purpose.as_deref(),
    )?;
    let active_profiles = profiles::find_profiles(
        profiles,
        &request.organization_id,
        &FindProfilesRequest {
            active_only: true,
            issuer_did: Some(request.issuer_did.clone()),
            key_purpose,
            wire_credential_format: wire_credential_format.clone(),
            algorithm: clean(request.algorithm.as_deref()),
            allow_missing_algorithm: request.algorithm.is_some(),
            require_signing_service: true,
            ..FindProfilesRequest::default()
        },
    );
    if active_profiles.is_empty() {
        return Err(CompatibilityError::NotFound(
            "Issuer DID is not an active issuer identity for this organization.".into(),
        ));
    }
    let mut resolved = Vec::new();
    let mut mismatch =
        "No matching DID verification method was found for the issuer profile.".to_owned();
    for profile in active_profiles {
        let service_id = required(&profile, "signing_service_id")?;
        let Some(mut service) = service_for(registry, service_id) else {
            continue;
        };
        merge_profile_certificate(&mut service, certificates, &profile, service_id);
        let key_reference = clean(profile.get("signing_key_reference").and_then(Value::as_str))
            .or_else(|| clean(service.get("key_reference").and_then(Value::as_str)));
        if let Some(reference) = &key_reference {
            service.insert("key_reference".into(), Value::String(reference.clone()));
        }
        let mut effective_profile = profile.clone();
        if let Some(reference) = &key_reference {
            effective_profile["signing_key_reference"] = Value::String(reference.clone());
        }
        effective_profile["key_purpose"] = Value::String(
            clean(request.key_purpose.as_deref())
                .or_else(|| clean(profile.get("key_purpose").and_then(Value::as_str)))
                .unwrap_or_else(|| "vc_jwt_issuer".into()),
        );
        profiles::validate_binding(&ValidateBindingRequest {
            profile: effective_profile.clone(),
            service: Value::Object(service.clone()),
            registry: registry.clone(),
        })
        .map_err(map_profile_error)?;

        if let Some(format) = wire_credential_format.as_deref() {
            if !supports(&service, "credential_formats", format) {
                mismatch = format!(
                    "Signing service '{service_id}' is not configured for credential_format '{format}'."
                );
                continue;
            }
        }
        if let Some(purpose) = clean(request.key_purpose.as_deref()) {
            if !supports(&service, "key_purposes", &purpose) {
                mismatch = format!(
                    "Signing service '{service_id}' is not configured for key_purpose '{purpose}'."
                );
                continue;
            }
        }
        if let Some(algorithm) = clean(request.algorithm.as_deref()) {
            if !supports(&service, "algorithms", &algorithm) {
                mismatch = format!(
                    "Signing service '{service_id}' does not support algorithm '{algorithm}'."
                );
                continue;
            }
        }
        let candidates = verification_method_candidates(
            &request.issuer_did,
            request.verification_method_id.as_deref(),
            &profile,
            service_id,
            key_reference.as_deref(),
        );
        let Some(method) = find_verification_method(did_document, &request.issuer_did, &candidates)
        else {
            continue;
        };
        let method_id = required(&method, "id")?.to_owned();
        let mut public_jwk = public_jwk_from_method(&method);
        if public_jwk.is_none() {
            let response = kms::public_key(ProviderRequest {
                service_config: Value::Object(service.clone()),
            })
            .await
            .map_err(|_| CompatibilityError::Unavailable)?;
            public_jwk = extract_provider_jwk(&response);
        }
        let Some(mut public_jwk) = public_jwk else {
            return Err(CompatibilityError::Unavailable);
        };
        if let Some(attachment) = profile_certificate(certificates, &profile) {
            if attachment.get("signing_key_reference") == profile.get("signing_key_reference")
                && attachment.get("public_jwk").is_some_and(|certificate_key| {
                    !documents::same_public_jwk(certificate_key, &Value::Object(public_jwk.clone()))
                })
            {
                // Keep the identity resolvable so a rotated KMS key can receive
                // its replacement certificate, but never expose the stale chain.
                clear_certificate(&mut service);
            }
        }
        validate_mdoc_identity_certificate(
            &mut service,
            certificates,
            &profile,
            &Value::Object(public_jwk.clone()),
        )?;
        public_jwk.insert("kid".into(), Value::String(method_id.clone()));
        if effective_profile
            .get("verification_method_id")
            .and_then(Value::as_str)
            .is_none()
        {
            effective_profile["verification_method_id"] = Value::String(method_id.clone());
        }
        if effective_profile
            .get("algorithm")
            .and_then(Value::as_str)
            .is_none()
        {
            if let Some(algorithm) = clean(request.algorithm.as_deref())
                .or_else(|| single_string(&service, "algorithms"))
            {
                effective_profile["algorithm"] = Value::String(algorithm);
            }
        }
        let issuer_x5c = service
            .get("x5c")
            .filter(|value| value.is_array())
            .cloned()
            .unwrap_or_else(|| json!([]));
        resolved.push(json!({
            "ok": true,
            "organization_id": request.organization_id,
            "issuer_did": request.issuer_did,
            "verification_method_id": method_id,
            "signing_key_reference": key_reference,
            "public_jwk": public_jwk,
            "verification_method": method,
            "did_document": did_document,
            "key_purpose": effective_profile.get("key_purpose").cloned().unwrap_or(Value::Null),
            "algorithm": effective_profile.get("algorithm").cloned().unwrap_or(Value::Null),
            "issuer_profile": effective_profile,
            "issuer_x5c": issuer_x5c,
            "signing_service": safe_service(&service),
            "resolver": {
                "type": "organization_issuer_profile",
                "source": "gateway_signing_key_registry",
                "public_fallback_used": false,
                "resolved_at": marty_service_contracts::utc_timestamp::format_with_offset(time::OffsetDateTime::now_utc())
            }
        }));
    }
    match resolved.len() {
        0 => Err(CompatibilityError::NotFound(mismatch)),
        1 => Ok(resolved.pop().expect("one resolved identity")),
        _ => Err(CompatibilityError::Conflict(
            "Issuer DID resolves to multiple active issuer profiles for the requested organization, purpose, format, and algorithm. Repair the issuer registry before signing."
                .into(),
        )),
    }
}

fn validate_resolve_request(request: &ResolveIssuerDidRequest) -> Result<(), CompatibilityError> {
    if request.organization_id.trim().is_empty() {
        return Err(CompatibilityError::Invalid(
            "organization_id is required.".into(),
        ));
    }
    if !request.issuer_did.starts_with("did:") {
        return Err(CompatibilityError::Invalid(
            "issuer_did must be a DID string.".into(),
        ));
    }
    Ok(())
}

pub(crate) fn signing_payload(
    payload_b64: Option<&str>,
    payload_hex: Option<&str>,
) -> Result<Vec<u8>, CompatibilityError> {
    let payload = if let Some(encoded) = clean(payload_b64) {
        decode_base64(&encoded, "payload_b64")?
    } else if let Some(encoded) = clean(payload_hex) {
        decode_hex(&encoded).map_err(|detail| {
            CompatibilityError::BadRequest(format!("Invalid payload_hex: {detail}"))
        })?
    } else {
        return Err(CompatibilityError::BadRequest(
            "Either payload_b64 or payload_hex is required".into(),
        ));
    };
    if payload.is_empty() {
        return Err(CompatibilityError::BadRequest(
            "Either payload_b64 or payload_hex is required".into(),
        ));
    }
    Ok(payload)
}

fn decode_base64(value: &str, field: &str) -> Result<Vec<u8>, CompatibilityError> {
    let unpadded = value.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(unpadded)
        .or_else(|_| STANDARD_NO_PAD.decode(unpadded))
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| STANDARD.decode(value))
        .map_err(|error| CompatibilityError::BadRequest(format!("Invalid {field}: {error}")))
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("hex input must contain an even number of characters".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .map_err(|_| "hex input is not UTF-8".to_owned())
                .and_then(|pair| {
                    u8::from_str_radix(pair, 16)
                        .map_err(|_| "hex input contains a non-hex character".to_owned())
                })
        })
        .collect()
}

fn encode_hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn selected_algorithm(
    service: &Map<String, Value>,
    requested: Option<&str>,
) -> Result<String, CompatibilityError> {
    let algorithms = service
        .get("algorithms")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    if let Some(requested) = clean(requested) {
        if !algorithms.is_empty() && !algorithms.contains(&requested.as_str()) {
            return Err(CompatibilityError::BadRequest(format!(
                "Algorithm '{requested}' not supported by this service. Supported: {algorithms:?}"
            )));
        }
        return Ok(requested);
    }
    Ok(algorithms.first().copied().unwrap_or("ES256").to_owned())
}

// Validate the selected VC issuer reference using the same service and
// ceremony authority as an actual sign. Explicit bindings must be well formed;
// other supported purposes on this key do not remove VC authority.
pub(crate) fn authorize_current_issuer_binding(
    registry: &Value,
    service: &Map<String, Value>,
    profile: &Value,
    organization_id: &str,
    service_id: &str,
    key_reference: &str,
) -> Result<(), CompatibilityError> {
    for (field, expected) in [
        ("organization_id", organization_id),
        ("signing_service_id", service_id),
        ("signing_key_reference", key_reference),
        ("key_purpose", "vc_jwt_issuer"),
        ("algorithm", "ES256"),
    ] {
        if profile.get(field).and_then(Value::as_str) != Some(expected) {
            return Err(CompatibilityError::Conflict(
                "Active issuer binding changed before validation.".into(),
            ));
        }
    }
    let binding = registry.pointer(&format!(
        "/key_reference_purposes/{}/{}",
        escape_pointer(service_id),
        escape_pointer(key_reference)
    ));
    if let Some(binding) = binding {
        let purposes = binding
            .as_array()
            .filter(|values| !values.is_empty())
            .ok_or_else(|| {
                CompatibilityError::Conflict(
                    "Selected issuer key purpose binding is malformed.".into(),
                )
            })?;
        let mut seen = std::collections::HashSet::new();
        for purpose in purposes {
            let Some(purpose) = purpose.as_str() else {
                return Err(CompatibilityError::Conflict(
                    "Selected issuer key purpose binding is malformed.".into(),
                ));
            };
            if !crate::domain::key_purposes()
                .iter()
                .any(|definition| definition.id == purpose)
                || !seen.insert(purpose)
            {
                return Err(CompatibilityError::Conflict(
                    "Selected issuer key purpose binding is malformed.".into(),
                ));
            }
        }
        if !seen.contains("vc_jwt_issuer") {
            return Err(CompatibilityError::Conflict(
                "Selected issuer key is not registered for VC signing.".into(),
            ));
        }
    }
    authorize_signing_binding(
        registry,
        service,
        service_id,
        Some(key_reference),
        Some("vc_jwt_issuer"),
        Some("ES256"),
    )?;
    profiles::validate_binding(&ValidateBindingRequest {
        profile: profile.clone(),
        service: Value::Object(service.clone()),
        registry: registry.clone(),
    })
    .map_err(map_profile_error)
}

fn authorize_signing_binding(
    registry: &Value,
    service: &Map<String, Value>,
    service_id: &str,
    key_reference: Option<&str>,
    key_purpose: Option<&str>,
    algorithm: Option<&str>,
) -> Result<(), CompatibilityError> {
    let reference_purposes = key_reference
        .and_then(|reference| {
            registry
                .pointer(&format!(
                    "/key_reference_purposes/{}/{}",
                    escape_pointer(service_id),
                    escape_pointer(reference)
                ))
                .and_then(Value::as_array)
        })
        .map(|values| values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    let receipt_purpose = marty_signing_grant::delegated_decision::KEY_PURPOSE;
    if (reference_purposes.contains(&receipt_purpose)
        && (reference_purposes != [receipt_purpose] || key_purpose != Some(receipt_purpose)))
        || (key_purpose == Some(receipt_purpose)
            && (reference_purposes != [receipt_purpose]
                || key_reference.is_none_or(str::is_empty)
                || !matches!(algorithm, Some("ES256" | "EdDSA"))
                || !crate::domain::explicit_format_allowed(
                    service.get("credential_formats"),
                    marty_signing_grant::delegated_decision::WIRE_FORMAT,
                )))
    {
        return Err(CompatibilityError::Conflict(
            "Delegated receipt signing requires an exclusive key, exact algorithm and explicit service format.".into(),
        ));
    }
    if reference_purposes.contains(&"mdoc_iaca")
        && (reference_purposes != ["mdoc_iaca"] || key_purpose != Some("mdoc_iaca"))
    {
        return Err(CompatibilityError::Conflict(
            "Managed mdoc IACA keys are reserved exclusively for typed certificate ceremonies."
                .into(),
        ));
    }
    if reference_purposes.contains(&"lti_tool_signing") && key_purpose != Some("lti_tool_signing") {
        return Err(CompatibilityError::Conflict(format!(
            "Key reference '{}' is reserved exclusively for lti_tool_signing.",
            key_reference.unwrap_or_default()
        )));
    }
    if let Some(purpose) = clean(key_purpose) {
        if purpose != receipt_purpose
            && !crate::domain::key_purposes()
                .iter()
                .any(|definition| definition.id == purpose)
        {
            return Err(CompatibilityError::Invalid(format!(
                "Unsupported key_purpose '{purpose}'."
            )));
        }
        let configured = service
            .get("key_purposes")
            .and_then(Value::as_array)
            .is_some_and(|values| values.iter().any(|value| value.as_str() == Some(&purpose)));
        if !configured {
            return Err(CompatibilityError::Conflict(format!(
                "Signing service '{service_id}' is not configured for key_purpose '{purpose}'."
            )));
        }
    }
    if key_purpose == Some("lti_tool_signing") {
        if key_reference.is_none_or(str::is_empty) {
            return Err(CompatibilityError::Conflict(
                "LTI tool signing requires an explicit key_reference; the signing service default may be a credential issuer key.".into(),
            ));
        }
        if algorithm != Some("RS256") {
            return Err(CompatibilityError::Conflict(
                "LTI tool signing requires the dedicated RSA/RS256 key.".into(),
            ));
        }
        if reference_purposes != ["lti_tool_signing"] {
            return Err(CompatibilityError::Conflict(format!(
                "Key reference '{}' is not registered exclusively for lti_tool_signing.",
                key_reference.unwrap_or_default()
            )));
        }
    }
    Ok(())
}

fn reject_credential_profile_key_reuse(
    profile_document: &Value,
    service_id: &str,
    key_reference: &str,
) -> Result<(), CompatibilityError> {
    let reused = profile_document
        .get("profiles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .filter(|profile| profile.get("status").and_then(Value::as_str) != Some("archived"))
        .filter(|profile| {
            profile.get("key_purpose").and_then(Value::as_str) != Some("lti_tool_signing")
        })
        .any(|profile| {
            profile
                .get("signing_key_reference")
                .and_then(Value::as_str)
                .map_or_else(
                    || {
                        profile.get("signing_service_id").and_then(Value::as_str)
                            == Some(service_id)
                    },
                    |reference| reference.trim() == key_reference,
                )
        });
    if reused {
        return Err(CompatibilityError::Conflict(format!(
            "Key reference '{key_reference}' is assigned to a credential issuer profile and cannot sign LTI assertions."
        )));
    }
    Ok(())
}

fn map_kms_error(error: kms::KmsError) -> CompatibilityError {
    match error {
        kms::KmsError::InvalidConfig(detail) | kms::KmsError::UnsupportedProvider(detail) => {
            CompatibilityError::BadRequest(detail)
        }
        _ => CompatibilityError::Unavailable,
    }
}

async fn complete_profile_binding(
    profile: &mut Value,
    service: &mut Map<String, Value>,
) -> Result<(), CompatibilityError> {
    let key_reference = clean(profile.get("signing_key_reference").and_then(Value::as_str))
        .or_else(|| clean(service.get("key_reference").and_then(Value::as_str)));
    if let Some(reference) = &key_reference {
        profile["signing_key_reference"] = Value::String(reference.clone());
        service.insert("key_reference".into(), Value::String(reference.clone()));
    }
    let requested = clean(profile.get("algorithm").and_then(Value::as_str));
    let managed = service.get("id").and_then(Value::as_str) == Some("managed-openbao-transit");
    if managed {
        let reference = key_reference.as_deref().ok_or_else(|| {
            CompatibilityError::Invalid(
                "Issuer profiles require an explicit signing key reference.".into(),
            )
        })?;
        let organization_id = required(profile, "organization_id")?;
        if !crate::registry::managed_profile_key_belongs_to_tenant(
            organization_id,
            profile,
            reference,
        ) {
            return Err(CompatibilityError::Conflict(
                "Managed signing key does not belong to this tenant and profile.".into(),
            ));
        }
        let purpose = required(profile, "key_purpose")?;
        if !managed_key_purposes(reference).contains(&purpose) {
            return Err(CompatibilityError::Invalid(format!(
                "Managed KMS key '{reference}' is not provisioned for key_purpose '{purpose}'."
            )));
        }
        let provider_key = kms::public_key(ProviderRequest {
            service_config: Value::Object(service.clone()),
        })
        .await
        .map_err(map_kms_error)?;
        let jwk = extract_provider_jwk(&provider_key).ok_or(CompatibilityError::Unavailable)?;
        let discovered = validate_public_key_algorithm(
            &jwk,
            requested.as_deref(),
            &format!("Managed KMS key '{reference}'"),
        )?;
        profile["algorithm"] = Value::String(discovered.into());
        return Ok(());
    }
    if requested.is_some() {
        return Ok(());
    }
    let algorithms = service
        .get("algorithms")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    if algorithms.len() == 1 {
        profile["algorithm"] = Value::String(algorithms[0].into());
        Ok(())
    } else {
        Err(CompatibilityError::Invalid(
            "Issuer profile algorithm could not be determined from the selected KMS key. Specify an algorithm that matches the key binding.".into(),
        ))
    }
}

fn managed_key_purposes(reference: &str) -> &'static [&'static str] {
    crate::domain::managed_key_purposes(reference)
}

fn algorithm_for_jwk(jwk: &Map<String, Value>) -> Option<&'static str> {
    kms::public_key_algorithm(
        jwk.get("kty").and_then(Value::as_str),
        jwk.get("crv").and_then(Value::as_str),
    )
}

fn validate_public_key_algorithm(
    jwk: &Map<String, Value>,
    requested: Option<&str>,
    key_label: &str,
) -> Result<&'static str, CompatibilityError> {
    let discovered = algorithm_for_jwk(jwk).ok_or_else(|| {
        CompatibilityError::Invalid(format!("{key_label} uses an unsupported public key type."))
    })?;
    if requested.is_some_and(|algorithm| algorithm != discovered) {
        return Err(CompatibilityError::Conflict(format!(
            "{key_label} uses algorithm '{discovered}', not '{}'.",
            requested.unwrap_or_default()
        )));
    }
    Ok(discovered)
}

fn map_document_error(error: documents::DocumentError) -> CompatibilityError {
    match error {
        documents::DocumentError::Invalid(detail) => CompatibilityError::BadRequest(detail),
        documents::DocumentError::Conflict(detail) => CompatibilityError::Conflict(detail),
        documents::DocumentError::NotFound(detail) => CompatibilityError::NotFound(detail),
        documents::DocumentError::Storage(_) | documents::DocumentError::Corrupt(_) => {
            CompatibilityError::Unavailable
        }
    }
}

fn service_for(registry: &Value, service_id: &str) -> Option<Map<String, Value>> {
    registry
        .get("services")
        .and_then(Value::as_array)?
        .iter()
        .find(|service| service.get("id").and_then(Value::as_str) == Some(service_id))?
        .as_object()
        .cloned()
}

fn supports(service: &Map<String, Value>, field: &str, requested: &str) -> bool {
    if field == "credential_formats"
        && !crate::domain::explicit_format_allowed(service.get(field), requested)
    {
        return false;
    }
    service
        .get(field)
        .and_then(Value::as_array)
        .is_none_or(|values| {
            values.is_empty()
                || values.iter().any(|value| {
                    value.as_str().is_some_and(|configured| {
                        configured == requested
                            || (field == "algorithms" && configured.eq_ignore_ascii_case(requested))
                    })
                })
        })
}

pub(crate) fn select_identity_custody(
    registry_document: &Value,
    credential_format: &str,
    key_purpose: &str,
    algorithm: &str,
    managed_key_reference: &str,
) -> Result<(String, String), CompatibilityError> {
    let wire_format = profiles::custody_format(&CustodyFormatRequest {
        credential_format: credential_format.into(),
        key_purpose: key_purpose.into(),
    })
    .map_err(map_profile_error)?
    .wire_format;
    let resolved = registry::resolve(ResolveRequest {
        registry: registry_document.clone(),
        service: None,
        keys: Vec::new(),
        credential_format: Some(wire_format.clone()),
        key_purpose: Some(key_purpose.into()),
        algorithm: Some(algorithm.into()),
    })
    .map_err(|error| CompatibilityError::Invalid(error.to_string()))?;
    let service = resolved
        .service
        .and_then(|value| value.as_object().cloned())
        .ok_or(CompatibilityError::ServiceNotFound)?;
    let service_id = required(&Value::Object(service.clone()), "id")?.to_owned();
    if !supports(&service, "credential_formats", &wire_format)
        || !supports(&service, "key_purposes", key_purpose)
        || !supports(&service, "algorithms", algorithm)
    {
        return Err(CompatibilityError::Conflict(
            "Resolved signing service is incompatible with the issuer identity tuple.".into(),
        ));
    }
    let key_reference = if service_id == "managed-openbao-transit" {
        clean(Some(managed_key_reference))
    } else {
        resolved
            .key_reference
            .or_else(|| clean(service.get("key_reference").and_then(Value::as_str)))
    }
    .ok_or_else(|| {
        CompatibilityError::NotFound(
            "Resolved signing service has no compatible published key for the issuer identity tuple."
                .into(),
        )
    })?;
    if service_id != "managed-openbao-transit" {
        // Apply existing purpose-reservation rules before provisioning or
        // advertising this tuple. The fallback key reference is not authority
        // to repurpose a key reserved for another protocol.
        profiles::validate_binding(&ValidateBindingRequest {
            profile: json!({"key_purpose":key_purpose, "algorithm":algorithm, "signing_key_reference":key_reference}),
            service: Value::Object(service),
            registry: registry_document.clone(),
        }).map_err(|_| CompatibilityError::Conflict(
            "Configured signing identity is not authorized for the requested purpose.".into(),
        ))?;
    }
    Ok((service_id, key_reference))
}

fn single_string(service: &Map<String, Value>, field: &str) -> Option<String> {
    let values = service.get(field)?.as_array()?;
    (values.len() == 1)
        .then(|| values[0].as_str().map(str::to_owned))
        .flatten()
}

fn verification_method_candidates(
    issuer_did: &str,
    requested: Option<&str>,
    profile: &Value,
    service_id: &str,
    key_reference: Option<&str>,
) -> Vec<String> {
    let raw = [
        requested,
        profile
            .get("verification_method_id")
            .and_then(Value::as_str),
        profile.get("kid").and_then(Value::as_str),
        profile.get("signing_key_reference").and_then(Value::as_str),
        key_reference,
    ];
    let generated_fragment = documents::did_fragment(service_id, key_reference);
    let mut candidates = Vec::new();
    for value in raw
        .into_iter()
        .flatten()
        .chain(std::iter::once(generated_fragment.as_str()))
    {
        if let Some(normalized) = normalize_method_id(issuer_did, value) {
            if !candidates.contains(&normalized) {
                candidates.push(normalized);
            }
        }
    }
    candidates
}

fn normalize_method_id(issuer_did: &str, value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        None
    } else if value.starts_with('#') {
        Some(format!("{issuer_did}{value}"))
    } else if value.starts_with("did:") || value.contains('#') {
        Some(value.into())
    } else {
        Some(format!("{issuer_did}#{value}"))
    }
}

fn find_verification_method(
    document: &Value,
    issuer_did: &str,
    candidates: &[String],
) -> Option<Value> {
    let assertion_ids = document
        .get("assertionMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            entry
                .as_str()
                .or_else(|| entry.get("id").and_then(Value::as_str))
        })
        .filter_map(|value| normalize_method_id(issuer_did, value))
        .collect::<Vec<_>>();
    document
        .get("verificationMethod")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_object)
        .find_map(|method| {
            let method_id = normalize_method_id(issuer_did, method.get("id")?.as_str()?)?;
            if !candidates.is_empty() && !candidates.contains(&method_id) {
                return None;
            }
            if !assertion_ids.is_empty() && !assertion_ids.contains(&method_id) {
                return None;
            }
            let mut method = method.clone();
            method.insert("id".into(), Value::String(method_id));
            Some(Value::Object(method))
        })
}

fn public_jwk_from_method(method: &Value) -> Option<Map<String, Value>> {
    let mut jwk = method.get("publicKeyJwk")?.as_object()?.clone();
    jwk.get("kty").and_then(Value::as_str)?;
    for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        jwk.remove(private);
    }
    if !jwk.contains_key("kid") {
        if let Some(id) = method.get("id") {
            jwk.insert("kid".into(), id.clone());
        }
    }
    Some(jwk)
}

fn extract_provider_jwk(response: &Value) -> Option<Map<String, Value>> {
    response
        .get("public_jwk")
        .unwrap_or(response)
        .as_object()
        .filter(|jwk| jwk.get("kty").and_then(Value::as_str).is_some())
        .cloned()
}

fn safe_service(service: &Map<String, Value>) -> Value {
    const ALLOWED: &[&str] = &[
        "id",
        "name",
        "service_type",
        "provider",
        "provider_label",
        "protocol",
        "category",
        "region",
        "key_reference",
        "key_aliases",
        "algorithms",
        "status",
        "managed",
        "read_only",
        "key_purposes",
        "credential_formats",
        "signature_encoding",
        "created_at",
        "updated_at",
    ];
    Value::Object(
        service
            .iter()
            .filter(|(name, _)| ALLOWED.contains(&name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
    )
}

fn empty_did_document(issuer_did: &str) -> Value {
    json!({
        "id": issuer_did,
        "controller": issuer_did,
        "verificationMethod": [],
        "assertionMethod": []
    })
}

fn retarget_document(document: &Value, issuer_did: &str) -> Value {
    let Some(source) = document.as_object() else {
        return empty_did_document(issuer_did);
    };
    let source_did = source
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(issuer_did);
    if source_did == issuer_did {
        return document.clone();
    }
    let rewrite = |value: &str| {
        value
            .strip_prefix(source_did)
            .filter(|suffix| suffix.starts_with('#'))
            .map_or_else(|| value.into(), |suffix| format!("{issuer_did}{suffix}"))
    };
    let mut output = source.clone();
    output.insert("id".into(), Value::String(issuer_did.into()));
    output.insert("controller".into(), Value::String(issuer_did.into()));
    let methods = source
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .map(|method| {
            let mut method = method.clone();
            if let Some(id) = method.get("id").and_then(Value::as_str) {
                method.insert("id".into(), Value::String(rewrite(id)));
            }
            if method.get("controller").and_then(Value::as_str) == Some(source_did) {
                method.insert("controller".into(), Value::String(issuer_did.into()));
            }
            Value::Object(method)
        })
        .collect();
    output.insert("verificationMethod".into(), Value::Array(methods));
    for relationship in [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        let Some(entries) = source.get(relationship).and_then(Value::as_array) else {
            continue;
        };
        output.insert(
            relationship.into(),
            Value::Array(
                entries
                    .iter()
                    .map(|entry| {
                        if let Some(value) = entry.as_str() {
                            Value::String(rewrite(value))
                        } else if let Some(method) = entry.as_object() {
                            let mut method = method.clone();
                            if let Some(id) = method.get("id").and_then(Value::as_str) {
                                method.insert("id".into(), Value::String(rewrite(id)));
                            }
                            if method.get("controller").and_then(Value::as_str) == Some(source_did)
                            {
                                method
                                    .insert("controller".into(), Value::String(issuer_did.into()));
                            }
                            Value::Object(method)
                        } else {
                            entry.clone()
                        }
                    })
                    .collect(),
            ),
        );
    }
    Value::Object(output)
}

fn merge_certificate(service: &mut Map<String, Value>, certificates: &Value, service_id: &str) {
    let Some(attachment) = certificates
        .pointer(&format!("/services/{}", escape_pointer(service_id)))
        .and_then(Value::as_object)
    else {
        return;
    };
    for (name, value) in attachment {
        service.insert(name.clone(), value.clone());
    }
}

fn is_mdoc_document_signer(profile: &Value) -> bool {
    profile.get("credential_format").and_then(Value::as_str) == Some("MDOC")
        && profile.get("key_purpose").and_then(Value::as_str) == Some("mdoc_dsc")
}

/// Derive strict policy from server-owned material/receipts, never request flags.
fn governed_mdoc_profile(
    certificates: &Value,
    profile: &Value,
) -> Result<
    Option<marty_signing_grant::certificate_profile::ManagedCertificateProfile>,
    CompatibilityError,
> {
    use marty_signing_grant::certificate_profile::ManagedCertificateProfile as P;
    let current = P::from_identity(
        profile
            .get("key_purpose")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        profile
            .get("credential_format")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    let mut governed = (current == Some(P::MdocIaca)).then_some(P::MdocIaca);
    let profile_id = profile
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if let Some(marker) = certificates
        .get("profiles")
        .and_then(|items| items.get(profile_id))
        .and_then(|item| item.get("certificate_profile"))
    {
        let role: P =
            serde_json::from_value(marker.clone()).map_err(|_| CompatibilityError::Unavailable)?;
        if !matches!(role, P::MdocIaca | P::MdocDocumentSigner) {
            return Err(CompatibilityError::Unavailable);
        }
        governed = Some(role);
    }
    if let Some(receipts) = certificates.get("mdoc_dsc_issuance") {
        let receipts = receipts
            .as_object()
            .ok_or(CompatibilityError::Unavailable)?;
        for receipt in receipts.values() {
            let id = receipt
                .get("dsc_profile_id")
                .and_then(Value::as_str)
                .ok_or(CompatibilityError::Unavailable)?;
            if id == profile_id {
                if governed.is_some_and(|role| role != P::MdocDocumentSigner) {
                    return Err(CompatibilityError::Unavailable);
                }
                governed = Some(P::MdocDocumentSigner);
            }
        }
    }
    if governed.is_some() && governed != current {
        return Err(CompatibilityError::Conflict(
            "Governed mdoc certificate role cannot be relabelled.".into(),
        ));
    }
    Ok(governed)
}

fn validate_mdoc_identity_certificate(
    service: &mut Map<String, Value>,
    certificates: &Value,
    profile: &Value,
    public_jwk: &Value,
) -> Result<(), CompatibilityError> {
    let governed = governed_mdoc_profile(certificates, profile)?;
    if !is_mdoc_document_signer(profile) {
        return Ok(());
    }
    let Some(pem) = service.get("cert_pem").and_then(Value::as_str) else {
        return Ok(());
    };
    let chain = service
        .get("cert_chain_pem")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let inspected = documents::inspect_certificate(&InspectCertificateRequest {
        cert_pem: pem.into(),
        cert_chain_pem: Some(chain.into()),
        expected_public_jwk: Some(public_jwk.clone()),
    });
    let validated = if let Some(profile) = governed {
        crate::mdoc_certificate::validate_attachment(pem, chain, profile)
    } else {
        crate::mdoc_certificate::validate_public_import(pem, chain)
    };
    match (inspected, validated) {
        (Ok(inspected), Ok(x5c)) if inspected.public_key_matches == Some(true) => {
            service.insert("x5c".into(), json!(x5c));
        }
        _ => clear_certificate(service),
    }
    Ok(())
}

fn merge_profile_certificate(
    service: &mut Map<String, Value>,
    certificates: &Value,
    profile: &Value,
    service_id: &str,
) {
    let passport = profile.get("credential_format").and_then(Value::as_str) == Some("ICAO_EMRTD");
    let mdoc = !matches!(governed_mdoc_profile(certificates, profile), Ok(None));
    if passport || mdoc {
        clear_certificate(service);
    }
    let attachment = profile_certificate(certificates, profile);
    if let Some(attachment) = attachment {
        clear_certificate(service);
        let current_key = profile.get("signing_key_reference").and_then(Value::as_str);
        if attachment
            .get("signing_key_reference")
            .and_then(Value::as_str)
            == current_key
        {
            for (name, value) in attachment {
                if matches!(
                    name.as_str(),
                    "cert_pem" | "cert_chain_pem" | "cert_expires_at" | "updated_at" | "x5c"
                ) {
                    service.insert(name.clone(), value.clone());
                }
            }
        }
        return;
    }
    // Governed certificate roles are tied to the selected issuer identity,
    // never a shared signing service. Other formats retain legacy overrides.
    if !passport && !mdoc {
        merge_certificate(service, certificates, service_id);
    }
}

fn clear_certificate(service: &mut Map<String, Value>) {
    for name in ["cert_pem", "cert_chain_pem", "cert_expires_at", "x5c"] {
        service.remove(name);
    }
}

fn profile_certificate<'a>(
    certificates: &'a Value,
    profile: &Value,
) -> Option<&'a Map<String, Value>> {
    profile
        .get("id")
        .and_then(Value::as_str)
        .and_then(|id| certificates.pointer(&format!("/profiles/{}", escape_pointer(id))))
        .and_then(Value::as_object)
}

fn escape_pointer(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

fn validate_prepared_issuer_binding(
    request: &IssuerDidSignRequest,
    identity: &Value,
) -> Result<(), CompatibilityError> {
    if request
        .verification_method_id
        .as_deref()
        .is_some_and(|expected| {
            identity
                .get("verification_method_id")
                .and_then(Value::as_str)
                != Some(expected)
        })
    {
        return Err(CompatibilityError::Conflict(
            "Issuer verification method changed after credential preparation.".into(),
        ));
    }
    if request.expected_key_version.is_some_and(|version| {
        version == 0
            || request.expected_public_jwk.is_none()
            || identity["key_version"].as_u64() != Some(version)
    }) {
        return Err(CompatibilityError::Conflict(
            "Issuer key version changed after credential preparation".into(),
        ));
    }
    if let Some(expected) = &request.expected_public_jwk {
        if request
            .verification_method_id
            .as_deref()
            .is_none_or(str::is_empty)
        {
            return Err(CompatibilityError::Invalid(
                "An expected issuer public key requires its verification method.".into(),
            ));
        }
        let expected = documents::public_jwk_projection(expected).map_err(|_| {
            CompatibilityError::Invalid(
                "Expected issuer key must be valid public key material.".into(),
            )
        })?;
        if !documents::same_public_jwk(&expected, &identity["public_jwk"]) {
            return Err(CompatibilityError::Conflict(
                "Issuer public key changed after credential preparation.".into(),
            ));
        }
    }
    Ok(())
}

fn required<'a>(value: &'a Value, name: &str) -> Result<&'a str, CompatibilityError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CompatibilityError::Invalid(format!("Issuer profile is missing {name}.")))
}

fn clean(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn normalized_or(value: &str, fallback: &str) -> String {
    clean(Some(value)).unwrap_or_else(|| fallback.into())
}

fn map_profile_error(error: profiles::ProfileError) -> CompatibilityError {
    match error {
        profiles::ProfileError::Invalid(detail) => CompatibilityError::Invalid(detail),
        profiles::ProfileError::Conflict(detail) => CompatibilityError::Conflict(detail),
        profiles::ProfileError::NotFound(detail) => CompatibilityError::NotFound(detail),
        profiles::ProfileError::Storage(_) | profiles::ProfileError::Corrupt(_) => {
            CompatibilityError::Unavailable
        }
    }
}

fn map_registry_binding_error(error: crate::registry::RegistryError) -> CompatibilityError {
    match error {
        crate::registry::RegistryError::Conflict => {
            CompatibilityError::Conflict("Signing registry update is already in progress.".into())
        }
        crate::registry::RegistryError::PreconditionFailed => {
            CompatibilityError::PreconditionFailed
        }
        crate::registry::RegistryError::Invalid(detail) => CompatibilityError::Invalid(detail),
        crate::registry::RegistryError::SecretCapabilityUnavailable => {
            CompatibilityError::SecretCapabilityUnavailable
        }
        crate::registry::RegistryError::Storage(_) | crate::registry::RegistryError::Corrupt(_) => {
            CompatibilityError::Unavailable
        }
    }
}

fn default_issuer_mode() -> String {
    "org_managed".into()
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[test]
    fn governed_mdoc_receipt_cannot_be_downgraded_by_relabelling_profile_or_dropping_attachment_marker(
    ) {
        let profile =
            json!({"id":"profile-a", "key_purpose":"mdoc_dsc", "credential_format":"MDOC"});
        let certificates = json!({"mdoc_dsc_issuance":{"receipt":{"dsc_profile_id":"profile-a"}},"profiles":{"profile-a":{}}});
        assert_eq!(governed_mdoc_profile(&certificates, &profile).unwrap(), Some(marty_signing_grant::certificate_profile::ManagedCertificateProfile::MdocDocumentSigner));
        let mut changed = profile.clone();
        changed["key_purpose"] = json!("vc_jwt_issuer");
        assert!(governed_mdoc_profile(&certificates, &changed).is_err());
        changed = profile.clone();
        changed["credential_format"] = json!("SD_JWT_VC");
        assert!(governed_mdoc_profile(&certificates, &changed).is_err());
        assert_eq!(governed_mdoc_profile(&json!({}), &profile).unwrap(), None);
        let marker_only =
            json!({"profiles":{"profile-a":{"certificate_profile":"mdoc_document_signer"}}});
        assert_eq!(governed_mdoc_profile(&marker_only, &profile).unwrap(), Some(marty_signing_grant::certificate_profile::ManagedCertificateProfile::MdocDocumentSigner));
        assert!(governed_mdoc_profile(&marker_only, &changed).is_err());
        assert!(governed_mdoc_profile(&json!({"mdoc_dsc_issuance": []}), &profile).is_err());
    }

    #[test]
    fn delegated_receipt_reference_is_exclusive_at_the_final_signing_boundary() {
        use marty_signing_grant::delegated_decision::{KEY_PURPOSE, WIRE_FORMAT};
        let mut registry =
            json!({"key_reference_purposes":{"provider":{"receipt-key":[KEY_PURPOSE]}}});
        let service = json!({"key_purposes":[KEY_PURPOSE,"vc_jwt_issuer"], "credential_formats":[WIRE_FORMAT]});
        let check = |registry: &Value, service: &Value, purpose, algorithm, key| {
            authorize_signing_binding(
                registry,
                service.as_object().unwrap(),
                "provider",
                key,
                purpose,
                algorithm,
            )
        };
        for algorithm in ["ES256", "EdDSA"] {
            assert!(check(
                &registry,
                &service,
                Some(KEY_PURPOSE),
                Some(algorithm),
                Some("receipt-key")
            )
            .is_ok());
        }
        for purpose in [None, Some("vc_jwt_issuer"), Some("lti_tool_signing")] {
            assert!(check(
                &registry,
                &service,
                purpose,
                Some("ES256"),
                Some("receipt-key")
            )
            .is_err());
        }
        for algorithm in [None, Some("RS256"), Some("ES384")] {
            assert!(check(
                &registry,
                &service,
                Some(KEY_PURPOSE),
                algorithm,
                Some("receipt-key")
            )
            .is_err());
        }
        assert!(check(&registry, &service, Some(KEY_PURPOSE), Some("ES256"), None).is_err());
        assert!(check(
            &registry,
            &service,
            Some(KEY_PURPOSE),
            Some("ES256"),
            Some("other-key")
        )
        .is_err());
        let mut wildcard = service.clone();
        wildcard["credential_formats"] = json!(["*"]);
        assert!(check(
            &registry,
            &wildcard,
            Some(KEY_PURPOSE),
            Some("ES256"),
            Some("receipt-key")
        )
        .is_err());
        registry["key_reference_purposes"]["provider"]["receipt-key"] =
            json!([KEY_PURPOSE, "vc_jwt_issuer"]);
        for purpose in [Some(KEY_PURPOSE), Some("vc_jwt_issuer")] {
            assert!(check(
                &registry,
                &service,
                purpose,
                Some("ES256"),
                Some("receipt-key")
            )
            .is_err());
        }
    }

    #[test]
    fn mdoc_iaca_reference_cannot_be_relabelled_for_generic_payload_signing() {
        let mut registry =
            json!({"key_reference_purposes":{"provider":{"iaca-key":["mdoc_iaca"]}}});
        let service = json!({"key_purposes":["mdoc_iaca", "vc_jwt_issuer"]});
        let service = service.as_object().unwrap();
        assert!(authorize_signing_binding(
            &registry,
            service,
            "provider",
            Some("iaca-key"),
            Some("mdoc_iaca"),
            Some("ES256")
        )
        .is_ok());
        for purpose in [None, Some("vc_jwt_issuer"), Some("csca")] {
            assert!(authorize_signing_binding(
                &registry,
                service,
                "provider",
                Some("iaca-key"),
                purpose,
                Some("ES256")
            )
            .is_err());
        }
        registry["key_reference_purposes"]["provider"]["iaca-key"] =
            json!(["mdoc_iaca", "vc_jwt_issuer"]);
        assert!(authorize_signing_binding(
            &registry,
            service,
            "provider",
            Some("iaca-key"),
            Some("mdoc_iaca"),
            Some("ES256")
        )
        .is_err());
    }

    #[test]
    fn prepared_issuer_binding_rejects_rotation_or_method_change() {
        let key = json!({"kty":"OKP", "crv":"Ed25519", "x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"});
        let request = IssuerDidSignRequest {
            expected_key_version: None,
            organization_id: "tenant-1".into(),
            issuer_did: "did:web:issuer.example".into(),
            credential_format: "dc+sd-jwt".into(),
            key_purpose: "vc_jwt_issuer".into(),
            algorithm: "EdDSA".into(),
            key_reference: Some("same-managed-reference".into()),
            verification_method_id: Some("did:web:issuer.example#key-1".into()),
            expected_public_jwk: Some(key.clone()),
            payload_b64: Some(URL_SAFE_NO_PAD.encode(b"prepared signing input")),
            payload_hex: None,
        };
        let identity = json!({
            "verification_method_id":"did:web:issuer.example#key-1",
            "public_jwk":key
        });
        assert!(validate_prepared_issuer_binding(&request, &identity).is_ok());
        let mut version_bound = request.clone();
        version_bound.expected_key_version = Some(1);
        let mut versioned = identity.clone();
        versioned["key_version"] = json!(1);
        assert!(validate_prepared_issuer_binding(&version_bound, &versioned).is_ok());
        versioned["key_version"] = json!(2);
        assert!(matches!(
            validate_prepared_issuer_binding(&version_bound, &versioned),
            Err(CompatibilityError::Conflict(_))
        ));
        let mut rotated = identity.clone();
        rotated["public_jwk"]["x"] = json!("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI");
        assert!(matches!(
            validate_prepared_issuer_binding(&request, &rotated),
            Err(CompatibilityError::Conflict(_))
        ));
        let mut changed_method = identity.clone();
        changed_method["verification_method_id"] = json!("did:web:issuer.example#other");
        assert!(matches!(
            validate_prepared_issuer_binding(&request, &changed_method),
            Err(CompatibilityError::Conflict(_))
        ));
        let unbound = IssuerDidSignRequest {
            verification_method_id: None,
            ..request.clone()
        };
        assert!(matches!(
            validate_prepared_issuer_binding(&unbound, &identity),
            Err(CompatibilityError::Invalid(_))
        ));
        let mut private = request;
        private.expected_public_jwk.as_mut().unwrap()["d"] =
            json!("must-not-accept-private-material");
        assert!(matches!(
            validate_prepared_issuer_binding(&private, &identity),
            Err(CompatibilityError::Invalid(_))
        ));
    }

    #[test]
    fn certificate_authorization_rejects_resolved_key_or_payload_change() {
        let request = IssuerDidSignRequest {
            expected_key_version: None,
            organization_id: "tenant-1".into(),
            issuer_did: "did:web:issuer.example".into(),
            credential_format: "ICAO_EMRTD".into(),
            key_purpose: "csca".into(),
            algorithm: "ES256".into(),
            key_reference: None,
            payload_b64: Some(URL_SAFE_NO_PAD.encode(b"certificate bytes")),
            verification_method_id: None,
            expected_public_jwk: None,
            payload_hex: None,
        };
        let profile = json!({
            "signing_service_id": "managed-openbao-transit",
            "signing_key_reference": "csca-key-1"
        });
        let actual = FinalSignBinding {
            organization_id: "tenant-1",
            route: "/v1/signing-keys/services/managed-openbao-transit/sign",
            service_id: Some("managed-openbao-transit"),
            issuer_did: None,
            key_reference: Some("csca-key-1"),
            key_purpose: "csca",
            algorithm: "ES256",
            payload: b"certificate bytes",
        };
        assert!(SignAuthorization::certificate(&request, &profile)
            .unwrap()
            .authorizes(actual));
        assert!(SignAuthorization::certificate(&request, &profile)
            .unwrap()
            .authorizes_issuer_request(&request));
        assert!(!SignAuthorization::certificate(&request, &profile)
            .unwrap()
            .authorizes_issuer_request(&IssuerDidSignRequest {
                issuer_did: "did:web:other.example".into(),
                ..request.clone()
            }));
        assert!(!SignAuthorization::certificate(&request, &profile)
            .unwrap()
            .authorizes(FinalSignBinding {
                key_reference: Some("other-key"),
                ..actual
            }));
        assert!(!SignAuthorization::certificate(&request, &profile)
            .unwrap()
            .authorizes(FinalSignBinding {
                payload: b"different bytes",
                ..actual
            }));
    }

    #[test]
    fn crl_authorization_is_distinct_and_bound_to_exact_tbs_key_and_mdoc_tuple() {
        let request = IssuerDidSignRequest {
            expected_key_version: None,
            organization_id: "tenant-1".into(),
            issuer_did: "did:web:issuer.example".into(),
            credential_format: "MDOC".into(),
            key_purpose: "mdoc_iaca".into(),
            algorithm: "ES256".into(),
            key_reference: None,
            payload_b64: Some(URL_SAFE_NO_PAD.encode(b"prepared CRL TBS")),
            verification_method_id: None,
            expected_public_jwk: None,
            payload_hex: None,
        };
        let profile = json!({"signing_service_id":"managed-openbao-transit",
            "signing_key_reference":"iaca-key"});
        let actual = FinalSignBinding {
            organization_id: "tenant-1",
            route: "/v1/signing-keys/services/managed-openbao-transit/sign",
            service_id: Some("managed-openbao-transit"),
            issuer_did: None,
            key_reference: Some("iaca-key"),
            key_purpose: "mdoc_iaca",
            algorithm: "ES256",
            payload: b"prepared CRL TBS",
        };
        assert!(SignAuthorization::crl(&request, &profile)
            .unwrap()
            .authorizes(actual));
        assert!(!SignAuthorization::crl(&request, &profile)
            .unwrap()
            .authorizes(FinalSignBinding {
                payload: b"different TBS",
                ..actual
            }));
        assert!(!SignAuthorization::crl(&request, &profile)
            .unwrap()
            .authorizes(FinalSignBinding {
                key_reference: Some("foreign-key"),
                ..actual
            }));
        assert!(!SignAuthorization::crl(&request, &profile)
            .unwrap()
            .authorizes_issuer_request(&IssuerDidSignRequest {
                credential_format: "VC_JWT".into(),
                ..request.clone()
            }));
        assert!(SignAuthorization::crl(&request, &profile).is_ok());
        assert!(SignAuthorization::crl(
            &IssuerDidSignRequest {
                key_purpose: "vc_jwt_issuer".into(),
                ..request
            },
            &profile
        )
        .is_err());
    }

    #[derive(Deserialize)]
    struct Contract {
        schema_version: u8,
        request: IssuerContextRequest,
        profile_document: Value,
        registry: Value,
        certificates: Value,
        expected: Value,
    }

    #[derive(Deserialize)]
    struct IdentityContract {
        schema_version: u8,
        request: ResolveIssuerDidRequest,
        profile_document: Value,
        registry: Value,
        certificates: Value,
        did_document: Value,
        expected_without_resolved_at: Value,
    }

    #[derive(Deserialize)]
    struct SigningContract {
        schema_version: u8,
        service: Map<String, Value>,
        cases: Vec<SigningCase>,
    }

    #[derive(Deserialize)]
    struct SigningCase {
        name: String,
        registry: Value,
        request: Value,
        expected: Option<Value>,
        expected_error: Option<Value>,
    }

    #[test]
    fn issuer_context_selects_one_did_and_includes_profile_certificate_chain() {
        let contract: Contract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-context-behavior.json"
        ))
        .expect("issuer context contract");
        assert_eq!(contract.schema_version, 1);
        let result = resolve_issuer_context(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.request,
        )
        .expect("issuer context");
        assert_eq!(result, contract.expected);
    }

    #[test]
    fn issuer_context_format_selects_compatible_profile_without_false_ambiguity() {
        let mut contract: Contract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-context-behavior.json"
        ))
        .unwrap();
        let mut jwt = contract.profile_document["profiles"][0].clone();
        jwt["id"] = json!("jwt-profile");
        jwt["credential_format"] = json!("VC_JWT");
        contract.profile_document["profiles"]
            .as_array_mut()
            .unwrap()
            .push(jwt);
        contract.registry["services"][0]["credential_formats"] =
            json!(["dc+sd-jwt", "jwt_vc_json"]);
        for format in ["VC_JWT", "JWT_VC", "jwt_vc_json"] {
            contract.request.credential_format = Some(format.into());
            let result = resolve_issuer_context(
                &contract.profile_document,
                &contract.registry,
                &contract.certificates,
                &contract.request,
            )
            .expect("select JWT capability, not the SD-JWT-only profile");
            assert_eq!(result["issuer_profile_id"], "jwt-profile");
        }
        for format in ["SD_JWT_VC", "sd_jwt_vc", "dc+sd-jwt"] {
            contract.request.credential_format = Some(format.into());
            let result = resolve_issuer_context(
                &contract.profile_document,
                &contract.registry,
                &contract.certificates,
                &contract.request,
            )
            .expect("preserve legitimate SD-JWT aliases");
            assert_eq!(result["issuer_profile_id"], "profile-1");
        }
        // Two genuinely compatible profiles still require explicit disposition.
        contract.request.credential_format = Some("jwt_vc_json".into());
        let mut duplicate = contract.profile_document["profiles"][1].clone();
        duplicate["id"] = json!("other-jwt-profile");
        contract.profile_document["profiles"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert!(matches!(
            resolve_issuer_context(
                &contract.profile_document,
                &contract.registry,
                &contract.certificates,
                &contract.request,
            ),
            Err(CompatibilityError::AmbiguousProfile)
        ));
    }

    #[test]
    fn issuer_context_rejects_unsupported_or_incompatible_formats_without_fallback() {
        let mut contract: Contract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-context-behavior.json"
        ))
        .unwrap();
        contract.request.credential_format = Some("JWT_VC".into());
        assert!(matches!(
            resolve_issuer_context(
                &contract.profile_document,
                &contract.registry,
                &contract.certificates,
                &contract.request,
            ),
            Err(CompatibilityError::ProfileNotFound)
        ));
        contract.request.credential_format = Some("unsupported-format".into());
        assert!(matches!(
            resolve_issuer_context(
                &contract.profile_document,
                &contract.registry,
                &contract.certificates,
                &contract.request,
            ),
            Err(CompatibilityError::Invalid(_))
        ));
        for format in [None, Some("   ".into())] {
            contract.request.credential_format = format;
            let result = resolve_issuer_context(
                &contract.profile_document,
                &contract.registry,
                &contract.certificates,
                &contract.request,
            )
            .expect("missing format preserves existing optional behavior");
            assert_eq!(result, contract.expected);
        }
    }

    #[test]
    fn issuer_context_requested_format_must_also_be_supported_by_selected_service() {
        let mut contract: Contract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-context-behavior.json"
        ))
        .unwrap();
        contract.request.credential_format = Some("JWT_VC".into());
        contract.profile_document["profiles"][0]["credential_format"] = json!("VC_JWT");
        // The profile advertises JWT while its bound service only supports SD-JWT.
        let error = resolve_issuer_context(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.request,
        )
        .unwrap_err();
        assert!(matches!(error, CompatibilityError::Invalid(_)));
        assert!(error
            .to_string()
            .contains("credential_format 'jwt_vc_json'"));
        // Omission continues to preserve the previous service capability semantics.
        contract.request.credential_format = None;
        assert!(resolve_issuer_context(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.request,
        )
        .is_ok());
    }

    #[test]
    fn passport_certificates_are_profile_bound_even_with_a_shared_kms_service() {
        let mut contract: Contract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-context-behavior.json"
        ))
        .expect("issuer context contract");
        let first = &mut contract.profile_document["profiles"][0];
        first["credential_format"] = json!("ICAO_EMRTD");
        first["key_purpose"] = json!("x509_doc_signer");
        let mut second = first.clone();
        second["id"] = json!("profile-2");
        second["issuer_did"] = json!("did:web:issuer.example:orgs:other");
        second["signing_key_reference"] = json!("other-key");
        contract.profile_document["profiles"]
            .as_array_mut()
            .unwrap()
            .push(second);
        // Service capabilities use the canonical wire format; profiles use the native enum.
        contract.registry["services"][0]["credential_formats"] = json!(["icao_emrtd"]);
        contract.registry["services"][0]["key_purposes"] = json!(["x509_doc_signer"]);
        contract.registry["key_reference_purposes"]["service-1"] =
            json!({"issuer-key": ["x509_doc_signer"], "other-key": ["x509_doc_signer"]});
        contract.certificates = json!({
            "services": {"service-1": {"x5c": ["wrong-shared-certificate"]}},
            "profiles": {
                "profile-1": {"signing_key_reference": "issuer-key", "x5c": ["first-dsc"]},
                "profile-2": {"signing_key_reference": "other-key", "x5c": ["second-dsc"]}
            }
        });
        contract.request.key_purpose = Some("x509_doc_signer".into());
        contract.request.credential_format = Some("ICAO_EMRTD".into());
        let first = resolve_issuer_context(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.request,
        )
        .expect("first passport issuer");
        assert_eq!(first["issuer_x5c"], json!(["first-dsc"]));
        contract.request.issuer_did = Some("did:web:issuer.example:orgs:other".into());
        let second = resolve_issuer_context(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.request,
        )
        .expect("second passport issuer");
        assert_eq!(second["issuer_x5c"], json!(["second-dsc"]));

        contract.certificates["profiles"]["profile-2"]["signing_key_reference"] =
            json!("retired-key");
        let stale = resolve_issuer_context(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.request,
        )
        .expect("stale certificate is not used");
        assert_eq!(stale["issuer_x5c"], json!([]));
        contract.certificates["profiles"]
            .as_object_mut()
            .unwrap()
            .remove("profile-2");
        let missing = resolve_issuer_context(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.request,
        )
        .expect("shared service certificate is not used for passport");
        assert_eq!(missing["issuer_x5c"], json!([]));
    }

    #[tokio::test]
    async fn issuer_identity_matches_language_neutral_behavior() {
        let contract: IdentityContract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-identity-behavior.json"
        ))
        .expect("issuer identity contract");
        assert_eq!(contract.schema_version, 1);
        let mut result = resolve_issuer_identity(
            &contract.profile_document,
            &contract.registry,
            &contract.certificates,
            &contract.did_document,
            &contract.request,
        )
        .await
        .expect("issuer identity");
        result
            .pointer_mut("/resolver")
            .and_then(Value::as_object_mut)
            .expect("resolver")
            .remove("resolved_at");
        assert_eq!(result, contract.expected_without_resolved_at);

        let mut stale_certificates = contract.certificates.clone();
        stale_certificates["profiles"] = json!({"profile-1": {
            "signing_key_reference": "issuer-key",
            "public_jwk": {"kty": "EC", "crv": "P-256", "x": "stale-x", "y": "stale-y"},
            "x5c": ["stale-dsc"],
            "cert_expires_at": "2035-01-01T00:00:00Z"
        }});
        let stale = resolve_issuer_identity(
            &contract.profile_document,
            &contract.registry,
            &stale_certificates,
            &contract.did_document,
            &contract.request,
        )
        .await
        .expect("rotated identity remains resolvable for certificate replacement");
        assert_eq!(stale["issuer_x5c"], json!([]));
    }

    #[test]
    fn provider_neutral_custody_uses_the_compatible_registry_default() {
        let registry = json!({
            "services": [
                {
                    "id": "provider-a",
                    "key_reference": "issuer-a",
                    "credential_formats": ["dc+sd-jwt"],
                    "key_purposes": ["vc_jwt_issuer"],
                    "algorithms": ["ES256"]
                },
                {
                    "id": "provider-b",
                    "key_reference": "issuer-b",
                    "credential_formats": ["dc+sd-jwt"],
                    "key_purposes": ["vc_jwt_issuer"],
                    "algorithms": ["ES256"]
                }
            ],
            "default_service_id": "provider-b",
            "format_defaults": {},
            "type_defaults": {},
            "key_reference_purposes": {}
        });
        assert_eq!(
            select_identity_custody(
                &registry,
                "SD_JWT_VC",
                "vc_jwt_issuer",
                "ES256",
                "managed-key"
            )
            .expect("compatible default custody"),
            ("provider-b".into(), "issuer-b".into())
        );

        let mut incompatible = registry;
        incompatible["services"][1]["algorithms"] = json!(["RS256"]);
        assert!(matches!(
            select_identity_custody(
                &incompatible,
                "SD_JWT_VC",
                "vc_jwt_issuer",
                "ES256",
                "managed-key"
            ),
            Err(CompatibilityError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn existing_identity_keeps_its_provider_key_and_published_method_when_defaults_change() {
        let contract: IdentityContract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-identity-behavior.json"
        ))
        .expect("issuer identity contract");
        let mut registry = contract.registry.clone();
        registry["services"].as_array_mut().unwrap().push(json!({
            "id": "provider-b",
            "service_type": "aws-kms",
            "key_reference": "arn:aws:kms:us-east-2:111122223333:key/11111111-2222-3333-4444-555555555555",
            "key_purposes": ["vc_jwt_issuer"],
            "credential_formats": ["dc+sd-jwt"],
            "algorithms": ["ES256"]
        }));
        registry["default_service_id"] = json!("provider-b");
        registry["type_defaults"] = json!({"vc_jwt_issuer": "provider-b"});
        registry["format_defaults"] = json!({"dc+sd-jwt": "provider-b"});
        // Even the original registration's default key must not replace the
        // explicit reference already bound to this issuer profile.
        registry["services"][0]["key_reference"] = json!("another-default-key");
        let resolved = resolve_issuer_identity(
            &contract.profile_document,
            &registry,
            &contract.certificates,
            &contract.did_document,
            &contract.request,
        )
        .await
        .expect("an existing identity does not follow new defaults");
        assert_eq!(
            resolved["issuer_profile"]["signing_service_id"],
            "service-1"
        );
        assert_eq!(resolved["signing_key_reference"], "issuer-key");
        assert_eq!(
            resolved["verification_method_id"], "did:web:issuer.example:orgs:acme#issuer-key",
            "previously published method IDs remain valid"
        );

        registry["services"].as_array_mut().unwrap().remove(0);
        assert!(matches!(
            resolve_issuer_identity(
                &contract.profile_document,
                &registry,
                &contract.certificates,
                &contract.did_document,
                &contract.request,
            )
            .await,
            Err(CompatibilityError::NotFound(_))
        ));
    }

    #[test]
    fn provider_public_key_algorithm_is_derived_from_key_material() {
        let p384 = json!({"kty": "EC", "crv": "P-384"});
        assert_eq!(
            validate_public_key_algorithm(p384.as_object().unwrap(), Some("ES384"), "key").unwrap(),
            "ES384"
        );
        assert!(matches!(
            validate_public_key_algorithm(p384.as_object().unwrap(), Some("ES256"), "key"),
            Err(CompatibilityError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn provider_rebind_keeps_the_did_and_requires_the_replacement_publication() {
        let contract: IdentityContract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-identity-behavior.json"
        ))
        .expect("issuer identity contract");
        let replacement_method_id = "did:web:issuer.example:orgs:acme#provider-b-issuer-key";
        let mut replacement_profile = contract.profile_document["profiles"][0].clone();
        replacement_profile["signing_service_id"] = json!("provider-b");
        replacement_profile["signing_key_reference"] = json!("provider-b-key");
        replacement_profile["verification_method_id"] = json!(replacement_method_id);
        let profile_document = json!({"profiles": [replacement_profile]});
        let mut registry = contract.registry.clone();
        registry["services"]
            .as_array_mut()
            .expect("services")
            .push(json!({
                "id": "provider-b",
                "name": "Replacement issuer signer",
                "service_type": "custom-transit-compatible",
                "key_reference": "provider-b-key",
                "key_purposes": ["vc_jwt_issuer"],
                "credential_formats": ["dc+sd-jwt"],
                "algorithms": ["ES256"]
            }));
        registry["key_reference_purposes"]["provider-b"] =
            json!({"provider-b-key": ["vc_jwt_issuer"]});
        let mut request = contract.request.clone();
        request.verification_method_id = Some(replacement_method_id.into());
        let mut certificates = contract.certificates.clone();
        certificates["profiles"] = json!({"profile-1": {
            "signing_key_reference": "issuer-key",
            "public_jwk": {"kty": "EC", "crv": "P-256", "x": "public-x", "y": "public-y"},
            "x5c": ["old-dsc"]
        }});

        let unpublished = resolve_issuer_identity(
            &profile_document,
            &registry,
            &certificates,
            &contract.did_document,
            &request,
        )
        .await
        .expect_err("an unpublished replacement key must fail closed");
        assert!(matches!(unpublished, CompatibilityError::NotFound(_)));

        let mut did_document = contract.did_document;
        did_document["verificationMethod"]
            .as_array_mut()
            .expect("verification methods")
            .push(json!({
                "id": replacement_method_id,
                "type": "JsonWebKey",
                "controller": request.issuer_did,
                "publicKeyJwk": {
                    "kty": "EC", "crv": "P-256", "x": "replacement-x", "y": "replacement-y"
                }
            }));
        did_document["assertionMethod"]
            .as_array_mut()
            .expect("assertion methods")
            .push(json!(replacement_method_id));
        let resolved = resolve_issuer_identity(
            &profile_document,
            &registry,
            &certificates,
            &did_document,
            &request,
        )
        .await
        .expect("published replacement identity");
        assert_eq!(resolved["issuer_did"], request.issuer_did);
        assert_eq!(resolved["verification_method_id"], replacement_method_id);
        assert_eq!(resolved["issuer_x5c"], json!([]));
        assert_eq!(
            resolved["issuer_profile"]["signing_service_id"],
            "provider-b"
        );
        assert_eq!(
            did_document["verificationMethod"]
                .as_array()
                .expect("verification methods")
                .len(),
            2,
            "the old key remains published so existing credentials stay verifiable"
        );
    }

    #[test]
    fn did_public_jwk_strips_private_parameters() {
        let method = json!({
            "id": "did:web:issuer.example#key-1",
            "publicKeyJwk": {"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "d": "secret"}
        });
        let jwk = public_jwk_from_method(&method).expect("public JWK");
        assert!(!jwk.contains_key("d"));
        assert_eq!(jwk.get("kid"), method.get("id"));
    }

    #[test]
    fn managed_p521_public_keys_resolve_to_es512() {
        let jwk = json!({
            "kty": "EC",
            "crv": "P-521",
            "x": "public-x",
            "y": "public-y"
        });
        assert_eq!(algorithm_for_jwk(jwk.as_object().unwrap()), Some("ES512"));
    }

    #[test]
    fn service_signing_authorization_matches_language_neutral_behavior() {
        let contract: SigningContract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-signing-authorization-behavior.json"
        ))
        .expect("signing authorization contract");
        assert_eq!(contract.schema_version, 1);
        for case in contract.cases {
            let payload = signing_payload(
                case.request.get("payload_b64").and_then(Value::as_str),
                case.request.get("payload_hex").and_then(Value::as_str),
            )
            .expect("contract payload");
            let mut service = contract.service.clone();
            if let Some(reference) = case.request.get("key_reference").cloned() {
                service.insert("key_reference".into(), reference);
            }
            let authorization = authorize_signing_binding(
                &case.registry,
                &service,
                "service-1",
                case.request.get("key_reference").and_then(Value::as_str),
                case.request.get("key_purpose").and_then(Value::as_str),
                case.request.get("algorithm").and_then(Value::as_str),
            )
            .and_then(|()| {
                selected_algorithm(
                    &service,
                    case.request.get("algorithm").and_then(Value::as_str),
                )
            });
            if let Some(expected) = case.expected {
                assert_eq!(
                    encode_hex(&payload),
                    expected["payload_hex"],
                    "{}",
                    case.name
                );
                assert_eq!(authorization.expect(&case.name), expected["algorithm"]);
            } else {
                let error = authorization.expect_err(&case.name);
                let expected = case.expected_error.expect("expected error");
                assert!(
                    error
                        .to_string()
                        .contains(expected["contains"].as_str().unwrap()),
                    "{}: {error}",
                    case.name
                );
                let status = match error {
                    CompatibilityError::BadRequest(_) => 400,
                    CompatibilityError::Conflict(_) => 409,
                    CompatibilityError::Invalid(_) => 422,
                    _ => 500,
                };
                assert_eq!(status, expected["status"], "{}", case.name);
            }
        }
    }
    #[test]
    fn explicit_jwt_vc_public_context_and_custody_require_exact_capability() {
        for formats in [
            None,
            Some(json!([])),
            Some(json!(["jwt_vc_json"])),
            Some(json!(["application/vc+jwt"])),
        ] {
            let mut contract: Contract = serde_json::from_str(include_str!(
                "../../../../contracts/gateway-issuer-context-behavior.json"
            ))
            .unwrap();
            contract.request.credential_format = Some("application/vc+jwt".into());
            contract.profile_document["profiles"][0]["credential_format"] =
                json!("VC_JWT_DIRECT_V1");
            let allowed = formats
                .as_ref()
                .is_some_and(|v| v == &json!(["application/vc+jwt"]));
            let service = contract.registry["services"][0].as_object_mut().unwrap();
            service.remove("credential_formats");
            if let Some(formats) = formats {
                service.insert("credential_formats".into(), formats);
            }
            assert_eq!(
                resolve_issuer_context(
                    &contract.profile_document,
                    &contract.registry,
                    &contract.certificates,
                    &contract.request
                )
                .is_ok(),
                allowed
            );
            assert_eq!(
                select_identity_custody(
                    &contract.registry,
                    "VC_JWT_DIRECT_V1",
                    "vc_jwt_issuer",
                    "ES256",
                    "issuer-key"
                )
                .is_ok(),
                allowed
            );
            assert_eq!(
                supports(
                    contract.registry["services"][0].as_object().unwrap(),
                    "credential_formats",
                    "application/vc+jwt"
                ),
                allowed
            );
            if allowed {
                contract.profile_document["profiles"][0]["algorithm"] = json!("ES512");
                contract.registry["services"][0]["algorithms"] = json!(["ES512"]);
                assert!(resolve_issuer_context(
                    &contract.profile_document,
                    &contract.registry,
                    &contract.certificates,
                    &contract.request
                )
                .is_err());
                assert!(select_identity_custody(
                    &contract.registry,
                    "VC_JWT_DIRECT_V1",
                    "vc_jwt_issuer",
                    "ES512",
                    "issuer-key"
                )
                .is_err());
            }
        }
        let contract: Contract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-issuer-context-behavior.json"
        ))
        .unwrap();
        for format in [
            "application/vc+jwt",
            "VC_JWT_DIRECT_V1",
            " vc-jwt-direct-v1 ",
        ] {
            for purpose in ["oid4vp_request_signing", "lti_tool_signing"] {
                assert!(profiles::custody_format(&CustodyFormatRequest {
                    credential_format: format.into(),
                    key_purpose: purpose.into(),
                })
                .is_err());
                assert!(select_identity_custody(
                    &contract.registry,
                    format,
                    purpose,
                    "ES256",
                    "issuer-key"
                )
                .is_err());
            }
        }
        // Wildcard semantics are retained only for historical formats.
        assert!(supports(&Map::new(), "credential_formats", "jwt_vc_json"));
        assert!(supports(
            json!({"credential_formats":[]}).as_object().unwrap(),
            "credential_formats",
            "jwt_vc_json"
        ));
    }
}
