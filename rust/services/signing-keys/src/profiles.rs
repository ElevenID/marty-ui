//! Canonical issuer-profile validation, selection, and persistence.

use marty_crypto::certificate::load_certificate_pem;
use redis::{aio::ConnectionManager, AsyncCommands};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::private_material::contains_private_key;

const PROFILE_STATUSES: &[&str] = &["draft", "active", "revoked"];
const ISSUER_MODES: &[&str] = &["org_managed", "elevenid_managed", "elevenid_alias_for_org"];
const ATTESTATION_MODES: &[&str] = &["disabled", "optional", "required"];
const STATUS_POLICIES: &[&str] = &["disabled", "if_present", "required"];
const ALGORITHMS: &[&str] = &["ES256", "ES384", "ES512", "RS256", "EdDSA"];
const KEY_PURPOSES: &[&str] = &[
    "vc_jwt_issuer",
    "mdoc_dsc",
    "mdoc_iaca",
    "x509_doc_signer",
    "holder_binding",
    "demo_holder_binding",
    "presentation_signing",
    "oid4vp_request_signing",
    "vdsnc_signing",
    "csca",
    "jwks_signing",
    "lti_tool_signing",
    marty_signing_grant::delegated_decision::KEY_PURPOSE,
];
pub(crate) const PROTOCOL_FORMATS: &[&str] = &[
    "MDOC",
    "SD_JWT_VC",
    "VC_JWT",
    "VC_JWT_DIRECT_V1",
    "JSON_LD",
    "ZK_MDOC",
    "ICAO_EMRTD",
    marty_signing_grant::delegated_decision::PROFILE_FORMAT,
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    NotFound(String),
    #[error("issuer profile storage is unavailable: {0}")]
    Storage(String),
    #[error("stored issuer profile document is malformed: {0}")]
    Corrupt(String),
}

#[derive(Clone)]
pub struct ProfileStore {
    connection: ConnectionManager,
}

impl ProfileStore {
    pub fn from_connection(connection: ConnectionManager) -> Self {
        Self { connection }
    }

    pub fn dsc_issuance_store(&self) -> crate::dsc_issuance_store::DscIssuanceStore {
        crate::dsc_issuance_store::DscIssuanceStore::from_connection(self.connection.clone())
    }

    pub async fn list(&self, organization_id: &str) -> Result<Value, ProfileError> {
        self.load_with_raw(organization_id)
            .await
            .map(|(_, document)| document)
    }

    async fn load_with_raw(
        &self,
        organization_id: &str,
    ) -> Result<(Option<String>, Value), ProfileError> {
        let mut connection = self.connection.clone();
        let payload: Option<String> = connection
            .get(storage_key(organization_id))
            .await
            .map_err(|error| ProfileError::Storage(error.to_string()))?;
        let document = match payload.as_deref() {
            Some(payload) => serde_json::from_str::<Value>(payload)
                .map_err(|error| ProfileError::Corrupt(error.to_string()))?,
            None => json!({"profiles": [], "revision": 0}),
        };
        validate_document(&document)?;
        validate_scoped_document(&document, organization_id)?;
        Ok((payload, document))
    }

    pub async fn get(
        &self,
        organization_id: &str,
        profile_id: &str,
    ) -> Result<Value, ProfileError> {
        self.list(organization_id)
            .await?
            .get("profiles")
            .and_then(Value::as_array)
            .and_then(|profiles| {
                profiles
                    .iter()
                    .find(|profile| profile.get("id").and_then(Value::as_str) == Some(profile_id))
            })
            .cloned()
            .ok_or_else(|| ProfileError::NotFound("Issuer profile not found.".to_string()))
    }

    pub async fn put(
        &self,
        organization_id: &str,
        profile_id: &str,
        profile: Value,
    ) -> Result<Value, ProfileError> {
        validate_stored_profile(&profile, organization_id, Some(profile_id))?;
        let mut baseline: Option<Option<Value>> = None;
        for _ in 0..128 {
            let (previous, mut document) = self.load_with_raw(organization_id).await?;
            let profiles = document["profiles"]
                .as_array_mut()
                .expect("validated profile array");
            let current = profiles
                .iter()
                .find(|candidate| candidate.get("id").and_then(Value::as_str) == Some(profile_id))
                .cloned();
            if let Some(expected) = &baseline {
                if &current != expected {
                    return Err(ProfileError::Conflict(
                        "Issuer profile changed during update.".into(),
                    ));
                }
            } else {
                baseline = Some(current);
            }
            if let Some(existing) = profiles
                .iter_mut()
                .find(|candidate| candidate.get("id").and_then(Value::as_str) == Some(profile_id))
            {
                *existing = profile.clone();
            } else {
                profiles.push(profile.clone());
            }
            if self
                .save_if_unchanged(organization_id, previous.as_deref(), &mut document)
                .await?
            {
                return Ok(profile);
            }
            tokio::task::yield_now().await;
        }
        Err(ProfileError::Conflict(
            "Concurrent issuer profile updates did not settle.".into(),
        ))
    }

    pub async fn delete(
        &self,
        organization_id: &str,
        profile_id: &str,
    ) -> Result<(), ProfileError> {
        let mut baseline: Option<Value> = None;
        for _ in 0..128 {
            let (previous, mut document) = self.load_with_raw(organization_id).await?;
            let profiles = document["profiles"]
                .as_array_mut()
                .expect("validated profile array");
            let current = profiles
                .iter()
                .find(|candidate| candidate.get("id").and_then(Value::as_str) == Some(profile_id))
                .cloned()
                .ok_or_else(|| ProfileError::NotFound("Issuer profile not found.".into()))?;
            if baseline
                .as_ref()
                .is_some_and(|expected| expected != &current)
            {
                return Err(ProfileError::Conflict(
                    "Issuer profile changed during deletion.".into(),
                ));
            }
            baseline = Some(current);
            let original = profiles.len();
            profiles
                .retain(|profile| profile.get("id").and_then(Value::as_str) != Some(profile_id));
            if profiles.len() == original {
                return Err(ProfileError::NotFound(
                    "Issuer profile not found.".to_string(),
                ));
            }
            if self
                .save_if_unchanged(organization_id, previous.as_deref(), &mut document)
                .await?
            {
                return Ok(());
            }
            tokio::task::yield_now().await;
        }
        Err(ProfileError::Conflict(
            "Concurrent issuer profile updates did not settle.".into(),
        ))
    }

    pub async fn find(
        &self,
        organization_id: &str,
        request: FindProfilesRequest,
    ) -> Result<Vec<Value>, ProfileError> {
        validate_find_request(&request)?;
        let document = self.list(organization_id).await?;
        Ok(find_profiles(
            document["profiles"]
                .as_array()
                .expect("validated profile array"),
            organization_id,
            &request,
        ))
    }

    pub async fn find_duplicate(
        &self,
        organization_id: &str,
        request: DuplicateProfileRequest,
    ) -> Result<DuplicateProfileResponse, ProfileError> {
        let document = self.list(organization_id).await?;
        duplicate_profile(
            document["profiles"]
                .as_array()
                .expect("validated profile array"),
            &request,
        )
    }

    async fn save_if_unchanged(
        &self,
        organization_id: &str,
        previous: Option<&str>,
        document: &mut Value,
    ) -> Result<bool, ProfileError> {
        let revision = document
            .get("revision")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let next = revision
            .checked_add(1)
            .filter(|value| *value <= 9_007_199_254_740_991)
            .ok_or_else(|| ProfileError::Corrupt("issuer profile revision overflowed".into()))?;
        document["revision"] = json!(next);
        validate_document(document)?;
        let payload = serde_json::to_string(document)
            .map_err(|error| ProfileError::Corrupt(error.to_string()))?;
        let mut connection = self.connection.clone();
        let saved: i32 = redis::Script::new(
            "local current = redis.call('GET', KEYS[1])
             if ARGV[1] == '0' then
               if current then return 0 end
             elseif current ~= ARGV[2] then
               return 0
             end
             redis.call('SET', KEYS[1], ARGV[3])
             return 1",
        )
        .key(storage_key(organization_id))
        .arg(if previous.is_some() { "1" } else { "0" })
        .arg(previous.unwrap_or_default())
        .arg(payload)
        .invoke_async(&mut connection)
        .await
        .map_err(|error| ProfileError::Storage(error.to_string()))?;
        Ok(saved == 1)
    }
}

/// A recorded managed reference must not be provisioned again after KMS loss.
/// Include inactive profiles: their published keys may still verify old data.
pub(crate) fn managed_reference_has_history(
    registry: &Value,
    profile_document: &Value,
    reference: &str,
) -> bool {
    let bound = registry
        .get("key_reference_purposes")
        .and_then(|bindings| bindings.get("managed-openbao-transit"))
        .and_then(Value::as_object)
        .is_some_and(|bindings| bindings.contains_key(reference));
    let service = registry
        .get("services")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|service| {
            service.get("id").and_then(Value::as_str) == Some("managed-openbao-transit")
        })
        .any(|service| {
            service.get("key_reference").and_then(Value::as_str) == Some(reference)
                || service
                    .get("key_aliases")
                    .and_then(Value::as_array)
                    .is_some_and(|aliases| {
                        aliases
                            .iter()
                            .any(|alias| alias.as_str() == Some(reference))
                    })
        });
    let profile = profile_document
        .get("profiles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|profile| {
            profile.get("signing_service_id").and_then(Value::as_str)
                == Some("managed-openbao-transit")
                && profile.get("signing_key_reference").and_then(Value::as_str) == Some(reference)
        });
    bound || service || profile
}

#[cfg(test)]
mod managed_reference_tests {
    use super::*;

    #[test]
    fn demo_holder_profiles_keep_a_distinct_es256_sd_jwt_identity() {
        let body = json!({"issuer_did":"did:web:demo.example:holder", "signing_service_id":"managed-openbao-transit",
            "key_purpose":"demo_holder_binding", "credential_format":"SD_JWT_VC", "algorithm":"ES256"});
        let normalize = |body| {
            normalize_profile(
                "org-1",
                NormalizeProfileRequest {
                    body,
                    existing: None,
                    now: Some("2026-11-04T00:00:00Z".into()),
                    profile_id: Some("demo-holder".into()),
                },
            )
        };
        let profile = normalize(body.clone()).unwrap();
        assert_eq!(
            profile_wire_format(profile.as_object().unwrap()).as_deref(),
            Some("dc+sd-jwt")
        );
        for (field, value) in [
            ("algorithm", "EdDSA"),
            ("algorithm", "RS256"),
            ("algorithm", ""),
            ("credential_format", "VC_JWT"),
            ("credential_format", "MDOC"),
            ("credential_format", ""),
        ] {
            let mut invalid = body.clone();
            invalid[field] = json!(value);
            assert!(normalize(invalid).is_err(), "{field}={value}");
        }
        for format in ["SD_JWT_VC", "dc+sd-jwt"] {
            assert_eq!(
                custody_format(&CustodyFormatRequest {
                    key_purpose: "demo_holder_binding".into(),
                    credential_format: format.into()
                })
                .unwrap()
                .wire_format,
                "dc+sd-jwt"
            );
        }
        assert!(custody_format(&CustodyFormatRequest {
            key_purpose: "demo_holder_binding".into(),
            credential_format: "VC_JWT".into()
        })
        .is_err());
        assert_eq!(
            crate::domain::managed_key_purposes("demo-holder-tenant-key"),
            &["demo_holder_binding"]
        );
        assert!(
            !crate::domain::managed_key_purposes("cred-issuer-tenant-key")
                .contains(&"demo_holder_binding")
        );
        assert!(
            !crate::domain::managed_key_purposes("oid4vp-verifier-tenant-key")
                .contains(&"demo_holder_binding")
        );
    }

    #[test]
    fn explicit_jwt_vc_profiles_reject_unusable_algorithms_before_public_selection() {
        for (format, algorithm, accepted) in [
            ("VC_JWT_DIRECT_V1", "ES256", true),
            ("VC_JWT_DIRECT_V1", "ES384", true),
            ("VC_JWT_DIRECT_V1", "EdDSA", true),
            ("VC_JWT_DIRECT_V1", "RS256", true),
            ("VC_JWT_DIRECT_V1", "ES512", false),
            ("VC_JWT_DIRECT_V1", "", false),
            ("VC_JWT", "ES512", true),
        ] {
            let body = json!({
                "id": "public-test-profile", "organization_id": "org-example",
                "status": "active", "issuer_did": "did:example:issuer",
                "signing_service_id": "external-service", "signing_key_reference": "issuer-key",
                "credential_format": format, "key_purpose": "vc_jwt_issuer", "algorithm": algorithm
            });
            assert_eq!(
                normalize_profile(
                    "org-example",
                    NormalizeProfileRequest {
                        body: body.clone(),
                        existing: None,
                        now: None,
                        profile_id: None,
                    }
                )
                .is_ok(),
                accepted,
                "normalization: {format}/{algorithm}",
            );
            assert_eq!(
                validate_binding(&ValidateBindingRequest {
                    profile: body.clone(),
                    service: json!({"id": "external-service", "credential_formats": ["application/vc+jwt", "jwt_vc_json"], "algorithms": [algorithm]}),
                    registry: json!({}),
                }).is_ok(),
                accepted,
                "binding: {format}/{algorithm}",
            );
            assert_eq!(
                find_profiles(
                    &[body],
                    "org-example",
                    &FindProfilesRequest {
                        active_only: true,
                        require_public_identity: true,
                        ..FindProfilesRequest::default()
                    }
                )
                .len(),
                usize::from(accepted),
                "public selection: {format}/{algorithm}",
            );
        }
    }

    #[test]
    fn profile_storage_rejects_nested_private_material_on_write_and_read() {
        let public = json!({
            "id": "profile-1", "organization_id": "org-1",
            "signing_key_reference": "transit/keys/issuer-v4",
            "public_jwk": {"kty": "OKP", "crv": "Ed25519", "x": "public-only"}
        });
        assert!(validate_stored_profile(&public, "org-1", Some("profile-1")).is_ok());
        let mut private = public.clone();
        private["metadata"] = json!({"encoded": "{\"kty\":\"EC\",\"d\":\"private-scalar\"}"});
        assert!(matches!(
            validate_stored_profile(&private, "org-1", Some("profile-1")),
            Err(ProfileError::Invalid(_))
        ));
        let document = json!({"revision": 1, "profiles": [private]});
        assert!(matches!(
            validate_scoped_document(&document, "org-1"),
            Err(ProfileError::Corrupt(_))
        ));
    }

    #[test]
    fn historical_managed_references_cannot_be_reprovisioned() {
        let fresh = json!({"profiles": []});
        let registry = json!({
            "key_reference_purposes": {"managed-openbao-transit": {}},
            "services": [{"id": "managed-openbao-transit", "key_aliases": []}]
        });
        assert!(!managed_reference_has_history(
            &registry,
            &fresh,
            "fresh-key"
        ));

        let bound = json!({
            "key_reference_purposes": {"managed-openbao-transit": {"old-key": ["vc_jwt_issuer"]}},
            "services": []
        });
        assert!(managed_reference_has_history(&bound, &fresh, "old-key"));

        let aliased = json!({
            "services": [{"id": "managed-openbao-transit", "key_aliases": ["old-key"]}]
        });
        assert!(managed_reference_has_history(&aliased, &fresh, "old-key"));

        let revoked = json!({"profiles": [{
            "status": "revoked", "signing_service_id": "managed-openbao-transit",
            "signing_key_reference": "old-key"
        }]});
        assert!(managed_reference_has_history(
            &registry, &revoked, "old-key"
        ));
    }

    #[test]
    fn delegated_receipt_profiles_require_exclusive_explicit_configuration_and_stay_nonpublic() {
        use marty_signing_grant::delegated_decision::{KEY_PURPOSE, PROFILE_FORMAT, WIRE_FORMAT};
        for algorithm in ["ES256", "EdDSA"] {
            let body = json!({
                "id":"receipt-profile", "organization_id":"org-1", "status":"active",
                "issuer_did":"did:web:receipt.example", "verification_method_id":"did:web:receipt.example#key-1",
                "signing_service_id":"receipt-service", "signing_key_reference":"receipt-key",
                "credential_format":PROFILE_FORMAT, "key_purpose":KEY_PURPOSE, "algorithm":algorithm
            });
            let normalized = normalize_profile(
                "org-1",
                NormalizeProfileRequest {
                    body: body.clone(),
                    existing: None,
                    now: None,
                    profile_id: None,
                },
            )
            .unwrap();
            assert_eq!(normalized["key_purpose"], KEY_PURPOSE);
            let binding = ValidateBindingRequest {
                profile: body.clone(),
                service: json!({"id":"receipt-service","credential_formats":[WIRE_FORMAT],"key_purposes":[KEY_PURPOSE,"vc_jwt_issuer"],"algorithms":[algorithm]}),
                registry: json!({"key_reference_purposes":{"receipt-service":{"receipt-key":[KEY_PURPOSE]}}}),
            };
            assert!(validate_binding(&binding).is_ok());
            assert!(find_profiles(
                &[body],
                "org-1",
                &FindProfilesRequest {
                    active_only: true,
                    require_public_identity: true,
                    ..Default::default()
                }
            )
            .is_empty());
            for (path, value) in [
                ("/credential_formats", json!(["*"])),
                ("/credential_formats", json!([])),
                ("/key_purposes", json!([])),
            ] {
                let mut invalid = binding.clone();
                *invalid.service.pointer_mut(path).unwrap() = value;
                assert!(validate_binding(&invalid).is_err());
            }
            for purposes in [
                json!([]),
                json!([KEY_PURPOSE, "vc_jwt_issuer"]),
                json!(["vc_jwt_issuer"]),
            ] {
                let mut invalid = binding.clone();
                invalid.registry["key_reference_purposes"]["receipt-service"]["receipt-key"] =
                    purposes;
                assert!(validate_binding(&invalid).is_err());
            }
            for (field, value) in [
                ("algorithm", "RS256"),
                ("credential_format", "VC_JWT"),
                ("key_purpose", "vc_jwt_issuer"),
            ] {
                let mut invalid = binding.clone();
                invalid.profile[field] = json!(value);
                assert!(validate_binding(&invalid).is_err());
                assert!(normalize_profile(
                    "org-1",
                    NormalizeProfileRequest {
                        body: invalid.profile,
                        existing: None,
                        now: None,
                        profile_id: None
                    }
                )
                .is_err());
            }
            assert_eq!(
                custody_format(&CustodyFormatRequest {
                    key_purpose: KEY_PURPOSE.into(),
                    credential_format: PROFILE_FORMAT.into()
                })
                .unwrap()
                .wire_format,
                WIRE_FORMAT
            );
            assert!(custody_format(&CustodyFormatRequest {
                key_purpose: "vc_jwt_issuer".into(),
                credential_format: PROFILE_FORMAT.into()
            })
            .is_err());
            let mut relabelled = binding.clone();
            relabelled.profile["key_purpose"] = json!("vc_jwt_issuer");
            relabelled.registry["key_reference_purposes"]["receipt-service"]["receipt-key"] =
                json!(["vc_jwt_issuer"]);
            assert!(validate_binding(&relabelled).is_err());
            assert!(find_profiles(
                &[relabelled.profile],
                "org-1",
                &FindProfilesRequest {
                    require_public_identity: true,
                    ..Default::default()
                }
            )
            .is_empty());
        }
    }

    #[test]
    fn managed_profile_binding_rejects_foreign_tuple_and_namespaced_keys() {
        let own = crate::registry::managed_key_reference_for_fields(
            "org-a",
            "did:example:issuer",
            "vc_jwt_issuer",
            "VC_JWT",
            "ES256",
        );
        let foreign = crate::registry::managed_key_reference_for_fields(
            "org-b",
            "did:example:issuer",
            "vc_jwt_issuer",
            "VC_JWT",
            "ES256",
        );
        let mut binding = ValidateBindingRequest {
            profile: json!({
                "organization_id": "org-a", "issuer_did": "did:example:issuer",
                "credential_format": "VC_JWT", "key_purpose": "vc_jwt_issuer",
                "algorithm": "ES256", "signing_key_reference": own
            }),
            service: json!({
                "id": "managed-openbao-transit", "key_purposes": ["vc_jwt_issuer"],
                "algorithms": ["ES256"]
            }),
            registry: json!({}),
        };
        assert!(validate_binding(&binding).is_ok());
        binding.profile["signing_key_reference"] = json!(foreign);
        assert!(validate_binding(&binding).is_err());
        let foreign_namespace = Uuid::new_v5(&Uuid::NAMESPACE_URL, b"org-b")
            .simple()
            .to_string();
        binding.profile["signing_key_reference"] =
            json!(format!("cred-issuer-{foreign_namespace}-issuer-es256"));
        assert!(validate_binding(&binding).is_err());
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NormalizeProfileRequest {
    pub body: Value,
    #[serde(default)]
    pub existing: Option<Value>,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidateBindingRequest {
    pub profile: Value,
    pub service: Value,
    pub registry: Value,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FindProfilesRequest {
    #[serde(default)]
    pub active_only: bool,
    #[serde(default)]
    pub issuer_did: Option<String>,
    #[serde(default)]
    pub issuer_mode: Option<String>,
    #[serde(default)]
    pub key_purpose: Option<String>,
    #[serde(default)]
    pub credential_format: Option<String>,
    #[serde(default)]
    pub wire_credential_format: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub allow_missing_algorithm: bool,
    #[serde(default)]
    pub require_signing_service: bool,
    #[serde(default)]
    pub require_signing_key_reference: bool,
    #[serde(default)]
    pub require_public_identity: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DuplicateProfileRequest {
    pub profile: Value,
    #[serde(default)]
    pub service_key_reference: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustodyFormatRequest {
    pub credential_format: String,
    pub key_purpose: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CustodyFormatResponse {
    pub wire_format: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DuplicateProfileResponse {
    pub profile: Option<Value>,
    pub found: bool,
}

pub fn normalize_profile(
    organization_id: &str,
    request: NormalizeProfileRequest,
) -> Result<Value, ProfileError> {
    let body = object(&request.body, "issuer profile body must be an object")?;
    let existing = request
        .existing
        .as_ref()
        .map(|value| object(value, "existing issuer profile must be an object"))
        .transpose()?;
    let field = |name: &str| {
        body.get(name)
            .or_else(|| existing.and_then(|item| item.get(name)))
    };
    let string_field = |name: &str, default: &str| {
        field(name)
            .and_then(Value::as_str)
            .unwrap_or(default)
            .to_string()
    };
    let status = string_field("status", "draft");
    allowed("status", &status, PROFILE_STATUSES)?;
    let issuer_did = string_field("issuer_did", "");
    if issuer_did.is_empty() {
        return Err(ProfileError::Invalid("issuer_did is required.".to_string()));
    }
    if !issuer_did.starts_with("did:") {
        return Err(ProfileError::Invalid(
            "issuer_did must be a DID string.".to_string(),
        ));
    }
    let signing_service_id = string_field("signing_service_id", "");
    if signing_service_id.is_empty() {
        return Err(ProfileError::Invalid(
            "signing_service_id is required.".to_string(),
        ));
    }
    let key_purpose = string_field("key_purpose", "vc_jwt_issuer");
    allowed("key_purpose", &key_purpose, KEY_PURPOSES)?;
    let algorithm = string_field("algorithm", "");
    if !algorithm.is_empty() {
        allowed("algorithm", &algorithm, ALGORITHMS)?;
    }
    let credential_format = string_field("credential_format", "");
    if !credential_format.is_empty() {
        allowed(
            "protocol credential_format",
            &credential_format,
            PROTOCOL_FORMATS,
        )?;
    }
    if protocol_wire_format(&credential_format).as_deref() == Some("application/vc+jwt")
        && key_purpose != "vc_jwt_issuer"
    {
        return Err(ProfileError::Invalid(
            "Explicit JWT-VC requires vc_jwt_issuer.".into(),
        ));
    }
    if !crate::domain::explicit_algorithm_allowed(&credential_format, &algorithm) {
        return Err(ProfileError::Invalid(
            "Explicit JWT-VC requires ES256, ES384, EdDSA, or RS256.".into(),
        ));
    }
    if key_purpose == "mdoc_iaca" && (credential_format != "MDOC" || algorithm != "ES256") {
        return Err(ProfileError::Invalid(
            "Managed mdoc IACA requires MDOC and ES256.".into(),
        ));
    }
    if key_purpose == "demo_holder_binding"
        && (credential_format != "SD_JWT_VC" || algorithm != "ES256")
    {
        return Err(ProfileError::Invalid(
            "Demo holder keys require SD_JWT_VC and ES256.".into(),
        ));
    }
    if (key_purpose == marty_signing_grant::delegated_decision::KEY_PURPOSE
        || credential_format == marty_signing_grant::delegated_decision::PROFILE_FORMAT)
        && (key_purpose != marty_signing_grant::delegated_decision::KEY_PURPOSE
            || credential_format != marty_signing_grant::delegated_decision::PROFILE_FORMAT
            || !matches!(algorithm.as_str(), "ES256" | "EdDSA"))
    {
        return Err(ProfileError::Invalid("Delegated decision profiles require their dedicated format/purpose and ES256 or EdDSA.".into()));
    }
    let issuer_mode = string_field("issuer_mode", "org_managed");
    allowed("issuer_mode", &issuer_mode, ISSUER_MODES)?;
    let policy = normalize_attestation_policy(field("key_attestation_policy"))?;
    let now = request.now.unwrap_or_else(now_iso);
    let id = request
        .profile_id
        .or_else(|| existing.and_then(|profile| string(profile, "id")))
        .unwrap_or_else(|| format!("ip-{}", &Uuid::new_v4().simple().to_string()[..16]));
    Ok(json!({
        "id": id,
        "organization_id": organization_id,
        "name": string_field("name", ""),
        "issuer_mode": issuer_mode,
        "issuer_did": issuer_did,
        "signing_service_id": signing_service_id,
        "signing_key_reference": string_field("signing_key_reference", ""),
        "verification_method_id": string_field("verification_method_id", ""),
        "key_purpose": key_purpose,
        "credential_format": credential_format,
        "algorithm": algorithm,
        "key_attestation_policy": policy,
        "status": status,
        "created_at": existing
            .and_then(|profile| string(profile, "created_at"))
            .unwrap_or_else(|| now.clone()),
        "updated_at": now,
    }))
}

pub fn validate_binding(request: &ValidateBindingRequest) -> Result<(), ProfileError> {
    let profile = object(&request.profile, "profile must be an object")?;
    let service = object(&request.service, "service must be an object")?;
    let service_id = string(service, "id").unwrap_or_default();
    let explicit_direct = profile
        .get("credential_format")
        .and_then(Value::as_str)
        .is_some_and(|format| {
            protocol_wire_format(format).as_deref() == Some("application/vc+jwt")
        });
    if explicit_direct
        && !crate::domain::explicit_format_allowed(
            service.get("credential_formats"),
            "application/vc+jwt",
        )
    {
        return Err(ProfileError::Invalid(
            "Signing service lacks the explicit application/vc+jwt capability.".into(),
        ));
    }
    let purpose = string(profile, "key_purpose").unwrap_or_else(|| "vc_jwt_issuer".to_string());
    if explicit_direct && purpose != "vc_jwt_issuer" {
        return Err(ProfileError::Invalid(
            "Explicit JWT-VC requires vc_jwt_issuer.".into(),
        ));
    }
    let algorithm = string(profile, "algorithm").unwrap_or_default();
    if !crate::domain::explicit_algorithm_allowed(
        &string(profile, "credential_format").unwrap_or_default(),
        &algorithm,
    ) {
        return Err(ProfileError::Invalid(
            "Explicit JWT-VC requires ES256, ES384, EdDSA, or RS256.".into(),
        ));
    }
    let service_purposes = strings(service.get("key_purposes"));
    if !service_purposes.is_empty() && !service_purposes.contains(&purpose) {
        return Err(ProfileError::Invalid(format!(
            "Signing service '{service_id}' is not configured for key_purpose '{purpose}'."
        )));
    }
    if (purpose == marty_signing_grant::delegated_decision::KEY_PURPOSE
        || string(profile, "credential_format").as_deref()
            == Some(marty_signing_grant::delegated_decision::PROFILE_FORMAT))
        && (purpose != marty_signing_grant::delegated_decision::KEY_PURPOSE
            || string(profile, "credential_format").as_deref()
                != Some(marty_signing_grant::delegated_decision::PROFILE_FORMAT)
            || !matches!(algorithm.as_str(), "ES256" | "EdDSA")
            || !service_purposes.contains(&purpose)
            || !strings(service.get("credential_formats"))
                .iter()
                .any(|format| format == marty_signing_grant::delegated_decision::WIRE_FORMAT))
    {
        return Err(ProfileError::Invalid(
            "Delegated decision signing requires an explicitly registered dedicated tuple.".into(),
        ));
    }
    let service_algorithms = strings(service.get("algorithms"));
    if !algorithm.is_empty()
        && !service_algorithms.is_empty()
        && !service_algorithms.contains(&algorithm)
    {
        return Err(ProfileError::Invalid(format!(
            "Signing service '{service_id}' does not support algorithm '{algorithm}'."
        )));
    }
    let key_reference = string(profile, "signing_key_reference").unwrap_or_default();
    if service_id.is_empty() || key_reference.is_empty() {
        return Err(ProfileError::Invalid(
            "Issuer profiles require an explicit signing key reference.".to_string(),
        ));
    }
    if service_id == "managed-openbao-transit" {
        let organization_id = string(profile, "organization_id").unwrap_or_default();
        if !crate::registry::managed_profile_key_belongs_to_tenant(
            &organization_id,
            &request.profile,
            &key_reference,
        ) {
            return Err(ProfileError::Invalid(
                "Managed signing key does not belong to this tenant and profile.".to_string(),
            ));
        }
    }
    let reference_purposes = request.registry["key_reference_purposes"][&service_id]
        [&key_reference]
        .as_array()
        .map(|values| strings(Some(&Value::Array(values.clone()))))
        .unwrap_or_default();
    if reference_purposes.contains(&"lti_tool_signing".to_string()) && purpose != "lti_tool_signing"
    {
        return Err(ProfileError::Invalid(format!(
            "Key reference '{key_reference}' is reserved for LTI tool signing and cannot be assigned to an issuer profile."
        )));
    }
    if purpose == "lti_tool_signing"
        && !reference_purposes.is_empty()
        && reference_purposes != ["lti_tool_signing"]
    {
        return Err(ProfileError::Invalid(format!(
            "Key reference '{key_reference}' must be registered exclusively for lti_tool_signing."
        )));
    }
    let receipt_purpose = marty_signing_grant::delegated_decision::KEY_PURPOSE;
    if (purpose == receipt_purpose && reference_purposes != [receipt_purpose])
        || (purpose != receipt_purpose
            && reference_purposes
                .iter()
                .any(|value| value == receipt_purpose))
    {
        return Err(ProfileError::Invalid(
            "Delegated receipt keys must have an exclusive, explicit purpose binding.".into(),
        ));
    }
    if !reference_purposes.is_empty() && !reference_purposes.contains(&purpose) {
        return Err(ProfileError::Invalid(format!(
            "Key reference '{key_reference}' is not registered for issuer key_purpose '{purpose}'."
        )));
    }
    Ok(())
}

pub fn normalize_attestation_policy(value: Option<&Value>) -> Result<Value, ProfileError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(default_policy());
    };
    let policy = object(value, "key_attestation_policy must be an object.")?;
    let mode = string(policy, "mode").unwrap_or_else(|| "disabled".to_string());
    allowed("key attestation mode", &mode, ATTESTATION_MODES)?;
    let status_validation =
        string(policy, "status_validation").unwrap_or_else(|| "required".to_string());
    allowed(
        "key attestation status_validation",
        &status_validation,
        STATUS_POLICIES,
    )?;
    let roots = required_string_list(policy, "trusted_root_certificates_pem")?;
    let algorithms = required_string_list(policy, "allowed_algorithms")?;
    supported_algorithms("key attestation", &algorithms)?;
    if mode != "disabled" && (roots.is_empty() || algorithms.is_empty()) {
        return Err(ProfileError::Invalid(
            "Enabled key attestation policy requires trusted roots and allowed algorithms."
                .to_string(),
        ));
    }
    let status_roots = required_string_list(policy, "status_list_trusted_root_certificates_pem")?;
    let tls_roots = required_string_list(policy, "status_list_tls_ca_certificates_pem")?;
    for certificate in roots.iter().chain(&status_roots).chain(&tls_roots) {
        load_certificate_pem(certificate).map_err(|_| {
            ProfileError::Invalid(
                "key_attestation_policy contains an invalid trusted root certificate.".to_string(),
            )
        })?;
    }
    let max_age = bounded_integer(policy, "max_age_seconds", 300, 1, 86_400)?;
    let require_nonce = boolean(policy, "require_nonce", true)?;
    let status_algorithms = required_string_list(policy, "status_list_allowed_algorithms")?;
    supported_algorithms("status-list", &status_algorithms)?;
    let status_max_age =
        bounded_integer(policy, "status_list_max_age_seconds", 86_400, 1, 604_800)?;
    let allow_private_hosts = boolean(policy, "status_list_allow_private_hosts", false)?;
    let origins = required_string_list(policy, "status_list_allowed_origins")?
        .into_iter()
        .map(|origin| normalize_origin(&origin))
        .collect::<Result<Vec<_>, _>>()?;
    if mode != "disabled" && status_validation != "disabled" && origins.is_empty() {
        return Err(ProfileError::Invalid(
            "Enabled key attestation status validation requires at least one status-list allowed origin."
                .to_string(),
        ));
    }
    Ok(json!({
        "mode": mode,
        "trusted_root_certificates_pem": roots,
        "allowed_algorithms": algorithms,
        "required_key_storage": required_string_list(policy, "required_key_storage")?,
        "required_user_authentication": required_string_list(policy, "required_user_authentication")?,
        "max_age_seconds": max_age,
        "require_nonce": require_nonce,
        "status_validation": status_validation,
        "status_list_allowed_origins": origins,
        "status_list_trusted_root_certificates_pem": status_roots,
        "status_list_allowed_algorithms": status_algorithms,
        "status_list_max_age_seconds": status_max_age,
        "status_list_allow_private_hosts": allow_private_hosts,
        "status_list_tls_ca_certificates_pem": tls_roots,
    }))
}

pub fn duplicate_profile(
    profiles: &[Value],
    request: &DuplicateProfileRequest,
) -> Result<DuplicateProfileResponse, ProfileError> {
    let profile = object(&request.profile, "profile must be an object")?;
    let requested_reference = string(profile, "signing_key_reference").unwrap_or_default();
    let found = profiles.iter().find(|candidate| {
        candidate.as_object().is_some_and(|candidate| {
            string(candidate, "status").as_deref() != Some("revoked")
                && same(candidate, profile, "issuer_did")
                && same(candidate, profile, "signing_service_id")
                && (string(candidate, "signing_key_reference")
                    .filter(|value| !value.is_empty())
                    .or_else(|| request.service_key_reference.clone())
                    .unwrap_or_default()
                    == requested_reference)
                && string(candidate, "key_purpose")
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| "vc_jwt_issuer".to_string())
                    == string(profile, "key_purpose")
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| "vc_jwt_issuer".to_string())
                && optional_match(candidate, profile, "credential_format")
                && optional_algorithm_match(candidate, profile)
        })
    });
    let Some(found) = found else {
        return Ok(DuplicateProfileResponse {
            profile: None,
            found: false,
        });
    };
    let mut repaired = found.clone();
    let repaired_object = repaired.as_object_mut().expect("matched profile object");
    for field in [
        "signing_key_reference",
        "key_purpose",
        "credential_format",
        "algorithm",
        "name",
    ] {
        if string(repaired_object, field).is_none_or(|value| value.is_empty()) {
            if let Some(value) = profile.get(field).filter(|value| !value.is_null()) {
                repaired_object.insert(field.to_string(), value.clone());
            }
        }
    }
    if string(profile, "status").as_deref() == Some("active")
        && string(repaired_object, "status").as_deref() != Some("active")
    {
        repaired_object.insert("status".to_string(), Value::String("active".to_string()));
    }
    Ok(DuplicateProfileResponse {
        profile: Some(repaired),
        found: true,
    })
}

pub fn find_profiles(
    profiles: &[Value],
    organization_id: &str,
    request: &FindProfilesRequest,
) -> Vec<Value> {
    profiles
        .iter()
        .filter(|profile| {
            let Some(profile) = profile.as_object() else {
                return false;
            };
            string(profile, "organization_id").as_deref() == Some(organization_id)
                && crate::domain::explicit_algorithm_allowed(
                    &string(profile, "credential_format").unwrap_or_default(),
                    &string(profile, "algorithm").unwrap_or_default(),
                )
                && (!request.active_only
                    || string(profile, "status")
                        .is_some_and(|status| status.eq_ignore_ascii_case("active")))
                && request
                    .issuer_did
                    .as_ref()
                    .is_none_or(|value| string(profile, "issuer_did").as_ref() == Some(value))
                && request.issuer_mode.as_ref().is_none_or(|value| {
                    string(profile, "issuer_mode")
                        .filter(|mode| !mode.trim().is_empty())
                        .unwrap_or_else(|| "org_managed".to_string())
                        == *value
                })
                && request.key_purpose.as_ref().is_none_or(|value| {
                    string(profile, "key_purpose")
                        .filter(|purpose| !purpose.trim().is_empty())
                        .unwrap_or_else(|| "vc_jwt_issuer".to_string())
                        == *value
                })
                && request.credential_format.as_ref().is_none_or(|value| {
                    string(profile, "credential_format").as_ref() == Some(value)
                })
                && request
                    .wire_credential_format
                    .as_ref()
                    .is_none_or(|value| profile_wire_format(profile).as_ref() == Some(value))
                && request.algorithm.as_ref().is_none_or(|value| {
                    let stored = string(profile, "algorithm").unwrap_or_default();
                    (request.allow_missing_algorithm && stored.trim().is_empty())
                        || canonical_algorithm(Some(&stored)) == *value
                })
                && (!request.require_signing_service
                    || string(profile, "signing_service_id").is_some_and(|value| !value.is_empty()))
                && (!request.require_signing_key_reference
                    || string(profile, "signing_key_reference")
                        .is_some_and(|value| !value.is_empty()))
                && (!request.require_public_identity || is_public_identity(profile))
        })
        .cloned()
        .collect()
}

pub fn custody_format(
    request: &CustodyFormatRequest,
) -> Result<CustodyFormatResponse, ProfileError> {
    if (request.key_purpose == marty_signing_grant::delegated_decision::KEY_PURPOSE
        || protocol_wire_format(&request.credential_format).as_deref()
            == Some(marty_signing_grant::delegated_decision::WIRE_FORMAT))
        && (request.key_purpose != marty_signing_grant::delegated_decision::KEY_PURPOSE
            || protocol_wire_format(&request.credential_format).as_deref()
                != Some(marty_signing_grant::delegated_decision::WIRE_FORMAT))
    {
        return Err(ProfileError::Invalid(
            "Delegated decision custody requires its exact format and purpose.".into(),
        ));
    }
    if request.key_purpose == "demo_holder_binding"
        && !matches!(
            request.credential_format.as_str(),
            "SD_JWT_VC" | "dc+sd-jwt"
        )
    {
        return Err(ProfileError::Invalid(
            "Demo holder keys require the SD_JWT_VC family.".into(),
        ));
    }
    if request.key_purpose == "mdoc_iaca" && !request.credential_format.eq_ignore_ascii_case("MDOC")
    {
        return Err(ProfileError::Invalid(
            "Managed mdoc IACA requires the MDOC certificate family.".into(),
        ));
    }
    if protocol_wire_format(&request.credential_format).as_deref() == Some("application/vc+jwt")
        && request.key_purpose != "vc_jwt_issuer"
    {
        return Err(ProfileError::Invalid(
            "Explicit JWT-VC requires vc_jwt_issuer.".into(),
        ));
    }
    let purpose_format = match request.key_purpose.as_str() {
        marty_signing_grant::delegated_decision::KEY_PURPOSE => {
            Some(marty_signing_grant::delegated_decision::WIRE_FORMAT)
        }
        "oid4vp_request_signing" => Some("oauth-authz-req+jwt"),
        "lti_tool_signing" => Some("lti_tool_jwt"),
        "vdsnc_signing" | "csca" | "mdoc_iaca" => Some("mso_mdoc"),
        _ => None,
    };
    let wire_format = purpose_format
        .map(str::to_string)
        .or_else(|| protocol_wire_format(&request.credential_format))
        .ok_or_else(|| {
            ProfileError::Invalid(format!(
                "Unsupported credential_format '{}'.",
                request.credential_format
            ))
        })?;
    Ok(CustodyFormatResponse { wire_format })
}

fn validate_find_request(request: &FindProfilesRequest) -> Result<(), ProfileError> {
    if let Some(mode) = &request.issuer_mode {
        allowed("issuer_mode", mode, ISSUER_MODES)?;
    }
    if let Some(purpose) = &request.key_purpose {
        allowed("key_purpose", purpose, KEY_PURPOSES)?;
    }
    if let Some(format) = &request.credential_format {
        allowed("protocol credential_format", format, PROTOCOL_FORMATS)?;
    }
    if let Some(algorithm) = &request.algorithm {
        allowed("algorithm", algorithm, ALGORITHMS)?;
    }
    Ok(())
}

fn is_public_identity(profile: &Map<String, Value>) -> bool {
    if string(profile, "key_purpose").as_deref()
        == Some(marty_signing_grant::delegated_decision::KEY_PURPOSE)
        || string(profile, "credential_format").as_deref()
            == Some(marty_signing_grant::delegated_decision::PROFILE_FORMAT)
    {
        return false;
    }
    string(profile, "issuer_did").is_some_and(|value| value.starts_with("did:"))
        && string(profile, "credential_format")
            .is_some_and(|value| PROTOCOL_FORMATS.contains(&value.to_ascii_uppercase().as_str()))
        && string(profile, "algorithm")
            .is_some_and(|value| ALGORITHMS.contains(&canonical_algorithm(Some(&value)).as_str()))
}

fn profile_wire_format(profile: &Map<String, Value>) -> Option<String> {
    let purpose = string(profile, "key_purpose")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "vc_jwt_issuer".to_string());
    let purpose_format = match purpose.as_str() {
        marty_signing_grant::delegated_decision::KEY_PURPOSE => {
            Some(marty_signing_grant::delegated_decision::WIRE_FORMAT)
        }
        "oid4vp_request_signing" => Some("oauth-authz-req+jwt"),
        "lti_tool_signing" => Some("lti_tool_jwt"),
        "vdsnc_signing" => Some("mso_mdoc"),
        "csca" | "mdoc_iaca" => Some("mso_mdoc"),
        _ => None,
    };
    purpose_format
        .map(str::to_string)
        .or_else(|| protocol_wire_format(&string(profile, "credential_format")?))
}

pub(crate) fn protocol_wire_format(protocol_format: &str) -> Option<String> {
    match protocol_format
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
        .as_str()
    {
        "delegated_decision_jws" | "mip_delegated_decision+jws" => {
            Some(marty_signing_grant::delegated_decision::WIRE_FORMAT.to_string())
        }
        "mdoc" | "mso_mdoc" => Some("mso_mdoc".to_string()),
        "sd_jwt_vc" | "dc+sd_jwt" | "vc+sd_jwt" => Some("dc+sd-jwt".to_string()),
        "vc_jwt" | "jwt_vc" | "jwt_vc_json" => Some("jwt_vc_json".to_string()),
        "vc_jwt_direct_v1" | "application/vc+jwt" => Some("application/vc+jwt".to_string()),
        "json_ld" | "ldp_vc" => Some("ldp_vc".to_string()),
        "zk_mdoc" => Some("zk_mdoc".to_string()),
        "icao_emrtd" => Some("icao_emrtd".to_string()),
        "vds_nc" => Some("vds_nc".to_string()),
        _ => None,
    }
}

fn validate_document(document: &Value) -> Result<(), ProfileError> {
    if document.get("revision").is_some_and(|revision| {
        revision
            .as_u64()
            .is_none_or(|value| value > 9_007_199_254_740_991)
    }) {
        return Err(ProfileError::Corrupt(
            "issuer profile revision is invalid".into(),
        ));
    }
    let profiles = document
        .get("profiles")
        .and_then(Value::as_array)
        .ok_or_else(|| ProfileError::Corrupt("profiles must be an array".to_string()))?;
    if profiles.iter().any(|profile| !profile.is_object()) {
        return Err(ProfileError::Corrupt(
            "profiles must contain only objects".to_string(),
        ));
    }
    Ok(())
}

fn validate_scoped_document(document: &Value, organization_id: &str) -> Result<(), ProfileError> {
    for profile in document["profiles"]
        .as_array()
        .expect("validated profile array")
    {
        if profile.get("organization_id").and_then(Value::as_str) != Some(organization_id) {
            return Err(ProfileError::Corrupt(
                "profile organization does not match its storage scope".to_string(),
            ));
        }
        if contains_private_key(profile) {
            return Err(ProfileError::Corrupt(
                "issuer profile contains private key material".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_stored_profile(
    profile: &Value,
    organization_id: &str,
    profile_id: Option<&str>,
) -> Result<(), ProfileError> {
    if contains_private_key(profile) {
        return Err(ProfileError::Invalid(
            "Issuer profile must not contain private key material.".to_string(),
        ));
    }
    let profile = object(profile, "profile must be an object")?;
    if string(profile, "organization_id").as_deref() != Some(organization_id) {
        return Err(ProfileError::Invalid(
            "Issuer profile organization does not match its storage scope.".to_string(),
        ));
    }
    if profile_id.is_some_and(|id| string(profile, "id").as_deref() != Some(id)) {
        return Err(ProfileError::Invalid(
            "Issuer profile ID does not match its storage key.".to_string(),
        ));
    }
    Ok(())
}

fn default_policy() -> Value {
    json!({
        "mode": "disabled",
        "trusted_root_certificates_pem": [],
        "allowed_algorithms": [],
        "required_key_storage": [],
        "required_user_authentication": [],
        "max_age_seconds": 300,
        "require_nonce": true,
        "status_validation": "required",
        "status_list_allowed_origins": [],
        "status_list_trusted_root_certificates_pem": [],
        "status_list_allowed_algorithms": [],
        "status_list_max_age_seconds": 86400,
        "status_list_allow_private_hosts": false,
        "status_list_tls_ca_certificates_pem": [],
    })
}

fn allowed(name: &str, value: &str, allowed: &[&str]) -> Result<(), ProfileError> {
    if allowed.contains(&value) {
        return Ok(());
    }
    Err(ProfileError::Invalid(format!(
        "Invalid {name} '{value}'. Must be one of {allowed:?}."
    )))
}

fn supported_algorithms(name: &str, algorithms: &[String]) -> Result<(), ProfileError> {
    let unsupported = algorithms
        .iter()
        .filter(|algorithm| !ALGORITHMS.contains(&algorithm.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if unsupported.is_empty() {
        Ok(())
    } else {
        Err(ProfileError::Invalid(format!(
            "Unsupported {name} algorithms: {unsupported:?}."
        )))
    }
}

fn required_string_list(
    object: &Map<String, Value>,
    name: &str,
) -> Result<Vec<String>, ProfileError> {
    let Some(value) = object.get(name) else {
        return Ok(Vec::new());
    };
    let values = value.as_array().ok_or_else(|| {
        ProfileError::Invalid(format!(
            "key_attestation_policy.{name} must be an array of non-empty strings."
        ))
    })?;
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    ProfileError::Invalid(format!(
                        "key_attestation_policy.{name} must be an array of non-empty strings."
                    ))
                })
        })
        .collect()
}

fn bounded_integer(
    object: &Map<String, Value>,
    name: &str,
    default: i64,
    minimum: i64,
    maximum: i64,
) -> Result<i64, ProfileError> {
    let value = object.get(name).map_or(Some(default), Value::as_i64);
    value
        .filter(|value| (*value >= minimum) && (*value <= maximum))
        .ok_or_else(|| {
            ProfileError::Invalid(format!(
                "key_attestation_policy.{name} must be from {minimum} through {maximum}."
            ))
        })
}

fn boolean(object: &Map<String, Value>, name: &str, default: bool) -> Result<bool, ProfileError> {
    object
        .get(name)
        .map_or(Some(default), Value::as_bool)
        .ok_or_else(|| {
            ProfileError::Invalid(format!("key_attestation_policy.{name} must be a boolean."))
        })
}

fn normalize_origin(origin: &str) -> Result<String, ProfileError> {
    let parsed = Url::parse(origin).map_err(|_| invalid_origin())?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid_origin());
    }
    let host = parsed.host_str().expect("validated host").to_lowercase();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(match parsed.port() {
        Some(port) if port != 443 => format!("https://{host}:{port}"),
        _ => format!("https://{host}"),
    })
}

fn invalid_origin() -> ProfileError {
    ProfileError::Invalid(
        "key_attestation_policy.status_list_allowed_origins must contain HTTPS origins without paths or credentials."
            .to_string(),
    )
}

fn object<'a>(value: &'a Value, message: &str) -> Result<&'a Map<String, Value>, ProfileError> {
    value
        .as_object()
        .ok_or_else(|| ProfileError::Invalid(message.to_string()))
}

fn string(object: &Map<String, Value>, name: &str) -> Option<String> {
    object.get(name).and_then(Value::as_str).map(str::to_string)
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn same(left: &Map<String, Value>, right: &Map<String, Value>, field: &str) -> bool {
    left.get(field) == right.get(field)
}

fn optional_match(left: &Map<String, Value>, right: &Map<String, Value>, field: &str) -> bool {
    string(left, field).is_none_or(|value| value.is_empty()) || left.get(field) == right.get(field)
}

fn optional_algorithm_match(left: &Map<String, Value>, right: &Map<String, Value>) -> bool {
    let candidate = string(left, "algorithm").unwrap_or_default();
    candidate.is_empty()
        || canonical_algorithm(Some(&candidate))
            == canonical_algorithm(string(right, "algorithm").as_deref())
}

fn canonical_algorithm(value: Option<&str>) -> String {
    let value = value.unwrap_or("ES256");
    ALGORITHMS
        .iter()
        .find(|algorithm| algorithm.eq_ignore_ascii_case(value))
        .copied()
        .unwrap_or(value)
        .to_string()
}

pub fn storage_key(organization_id: &str) -> String {
    format!("org:{organization_id}:issuer-profiles")
}

fn now_iso() -> String {
    marty_service_contracts::utc_timestamp::format_micros(OffsetDateTime::now_utc(), true)
}
