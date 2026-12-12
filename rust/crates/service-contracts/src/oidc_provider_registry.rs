//! Deployment-owned OIDC registration metadata. This module never performs
//! discovery, reads provider credentials, or accepts browser-supplied endpoints.

use std::{
    collections::BTreeSet,
    io::Read,
    sync::{Arc, OnceLock},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_REGISTRY_BYTES: u64 = 1024 * 1024;
pub const OIDC_SIGNING_ALGORITHMS: &[&str] = &[
    "ES256", "ES384", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
];
pub const PROVIDER_ID_METADATA: &str = "x-marty-oidc-provider-id";
pub const PROVIDER_REVISION_METADATA: &str = "x-marty-oidc-provider-revision";
pub const PROVIDER_DIGEST_METADATA: &str = "x-marty-oidc-provider-digest";
static CONFIGURED_REGISTRY: OnceLock<Result<Option<Arc<TrustedOidcProviderRegistry>>, String>> =
    OnceLock::new();

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderRegistrationReference {
    pub id: String,
    pub revision: u64,
    pub configuration_digest: String,
}

impl OidcProviderRegistrationReference {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_identifier(&self.id)
            || self.revision == 0
            || !self
                .configuration_digest
                .strip_prefix("sha256:")
                .is_some_and(|value| {
                    value.len() == 64
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
        {
            return Err("OIDC provider registration reference is invalid".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcProviderAdapter {
    Keycloak,
    SupabaseTotp,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QualifiedOidcCapability {
    AuthorizationCodePkce,
    SignedIdToken,
    FreshAuthentication,
    ExistingMemberLogin,
    NativePasswordTotp,
    ProviderLogout,
    KeycloakPasskeyEnrollment,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderScope {
    pub organization_id: String,
    pub application_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderRegistration {
    pub id: String,
    pub revision: u64,
    pub display_name: String,
    pub adapter: OidcProviderAdapter,
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub client_authentication: String,
    /// Logical deployment-owned credential reference; never a file path or key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_reference: Option<String>,
    pub scopes: Vec<String>,
    pub allowed_algorithms: Vec<String>,
    pub leeway_seconds: u64,
    pub jwks_cache_seconds: u64,
    /// Only the currently implemented adapter capabilities may be qualified.
    pub qualified_capabilities: Vec<QualifiedOidcCapability>,
    pub authorized_scopes: Vec<OidcProviderScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_authorization_origin: Option<String>,
}

/// Safe for authenticated management catalogs; credential references and paths
/// intentionally remain in deployment configuration only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OidcProviderRegistrationMetadata {
    pub provider_registration: OidcProviderRegistrationReference,
    pub display_name: String,
    pub adapter: OidcProviderAdapter,
    pub issuer: String,
    pub client_id: String,
    pub external_issuer: Option<String>,
    pub qualified_capabilities: Vec<QualifiedOidcCapability>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedOidcProviderRegistry {
    pub schema_version: u32,
    pub registrations: Vec<OidcProviderRegistration>,
}

impl TrustedOidcProviderRegistry {
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_REGISTRY_BYTES {
            return Err("OIDC provider registry exceeds the size limit".into());
        }
        let registry: Self = serde_json::from_slice(bytes)
            .map_err(|_| "OIDC provider registry is not valid versioned JSON".to_owned())?;
        registry.validate()?;
        Ok(registry)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1
            || self.registrations.is_empty()
            || self.registrations.len() > 128
        {
            return Err("OIDC provider registry version or registration count is invalid".into());
        }
        let mut identities = BTreeSet::new();
        let mut credentials = BTreeSet::new();
        for registration in &self.registrations {
            registration.validate()?;
            if !identities.insert((&registration.id, registration.revision)) {
                return Err(
                    "OIDC provider registry contains a duplicate registration revision".into(),
                );
            }
            if registration
                .credentials_reference
                .as_ref()
                .is_some_and(|reference| !credentials.insert(reference))
            {
                return Err("OIDC provider credentials must have one registration owner".into());
            }
        }
        Ok(())
    }

    pub fn resolve_reference(
        &self,
        organization_id: &str,
        application_id: &str,
        reference: &OidcProviderRegistrationReference,
    ) -> Result<&OidcProviderRegistration, String> {
        reference.validate()?;
        let registration = self
            .registrations
            .iter()
            .find(|entry| {
                entry.id == reference.id
                    && entry.revision == reference.revision
                    && entry.authorized_scopes.iter().any(|scope| {
                        scope.organization_id == organization_id
                            && scope.application_id == application_id
                    })
            })
            .ok_or_else(|| {
                "OIDC provider registration is unavailable for this application".to_owned()
            })?;
        if registration.reference()? != *reference {
            return Err("OIDC provider registration configuration changed".into());
        }
        Ok(registration)
    }

    pub fn validate_selection(
        &self,
        organization_id: &str,
        application_id: &str,
        reference: &OidcProviderRegistrationReference,
        client_id: &str,
        external_issuer: Option<&str>,
    ) -> Result<&OidcProviderRegistration, String> {
        let registration = self.resolve_reference(organization_id, application_id, reference)?;
        if registration.client_id != client_id || registration.external_issuer() != external_issuer
        {
            return Err(
                "OIDC application binding does not match its registered issuer and client".into(),
            );
        }
        Ok(registration)
    }

    pub fn catalog(
        &self,
        organization_id: &str,
        application_id: &str,
    ) -> Result<Vec<OidcProviderRegistrationMetadata>, String> {
        self.registrations
            .iter()
            .filter(|entry| {
                entry.authorized_scopes.iter().any(|scope| {
                    scope.organization_id == organization_id
                        && scope.application_id == application_id
                })
            })
            .map(OidcProviderRegistration::metadata)
            .collect()
    }
}

impl OidcProviderRegistration {
    pub fn external_issuer(&self) -> Option<&str> {
        match self.adapter {
            OidcProviderAdapter::Keycloak => None,
            OidcProviderAdapter::SupabaseTotp => Some(&self.issuer),
        }
    }

    pub fn reference(&self) -> Result<OidcProviderRegistrationReference, String> {
        // Canonicalize all set-like fields. Field order is fixed by the struct;
        // the domain tag prevents digest reuse by another contract.
        let mut canonical = self.clone();
        canonical.scopes.sort();
        canonical.allowed_algorithms.sort();
        canonical.qualified_capabilities.sort();
        canonical.authorized_scopes.sort();
        let encoded = serde_json::to_vec(&canonical)
            .map_err(|_| "OIDC registration cannot be encoded".to_owned())?;
        let mut digest = Sha256::new();
        digest.update(b"marty.oidc/provider-registration/v1\0");
        digest.update(encoded);
        Ok(OidcProviderRegistrationReference {
            id: self.id.clone(),
            revision: self.revision,
            configuration_digest: format!("sha256:{:x}", digest.finalize()),
        })
    }

    pub fn metadata(&self) -> Result<OidcProviderRegistrationMetadata, String> {
        Ok(OidcProviderRegistrationMetadata {
            provider_registration: self.reference()?,
            display_name: self.display_name.clone(),
            adapter: self.adapter,
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            external_issuer: self.external_issuer().map(str::to_owned),
            qualified_capabilities: self.qualified_capabilities.clone(),
        })
    }

    fn validate(&self) -> Result<(), String> {
        use QualifiedOidcCapability::*;
        let invalid = || "OIDC provider registration metadata is invalid or unsupported".to_owned();
        if !valid_identifier(&self.id)
            || self.revision == 0
            || self.display_name.trim() != self.display_name
            || self.display_name.is_empty()
            || self.display_name.len() > 128
            || self.display_name.chars().any(char::is_control)
            || !valid_https_url(&self.issuer)
            || self.issuer.ends_with('/')
            || !valid_https_url(&self.redirect_uri)
            || self.client_id.is_empty()
            || self.client_id.len() > 128
            || !self.client_id.bytes().all(|byte| byte.is_ascii_graphic())
            || self
                .credentials_reference
                .as_deref()
                .is_some_and(|reference| !valid_identifier(reference))
            || !matches!(
                self.client_authentication.as_str(),
                "none" | "client_secret_post" | "client_secret_basic"
            )
            || (self.client_authentication != "none" && self.credentials_reference.is_none())
            || self.leeway_seconds > 300
            || !(1..=3600).contains(&self.jwks_cache_seconds)
            || self.scopes.is_empty()
            || self.scopes.len() > 16
            || !self.scopes.iter().any(|scope| scope == "openid")
            || self.scopes.iter().any(|scope| {
                scope.is_empty()
                    || scope.len() > 128
                    || !scope.bytes().all(|byte| byte.is_ascii_graphic())
            })
            || self.scopes.iter().collect::<BTreeSet<_>>().len() != self.scopes.len()
            || self.allowed_algorithms.is_empty()
            || self.allowed_algorithms.len() > OIDC_SIGNING_ALGORITHMS.len()
            || self
                .allowed_algorithms
                .iter()
                .any(|algorithm| !OIDC_SIGNING_ALGORITHMS.contains(&algorithm.as_str()))
            || self
                .allowed_algorithms
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.allowed_algorithms.len()
            || self
                .qualified_capabilities
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.qualified_capabilities.len()
            || [
                AuthorizationCodePkce,
                SignedIdToken,
                FreshAuthentication,
                ExistingMemberLogin,
            ]
            .iter()
            .any(|capability| !self.qualified_capabilities.contains(capability))
            || self.authorized_scopes.is_empty()
            || self.authorized_scopes.len() > 256
            || self.authorized_scopes.iter().collect::<BTreeSet<_>>().len()
                != self.authorized_scopes.len()
            || self.authorized_scopes.iter().any(|scope| {
                uuid::Uuid::parse_str(&scope.organization_id).map_or(true, |id| {
                    id.is_nil() || id.to_string() != scope.organization_id
                }) || !valid_identifier(&scope.application_id)
            })
        {
            return Err(invalid());
        }
        match self.adapter {
            OidcProviderAdapter::Keycloak => {
                if self.native_authorization_origin.is_some()
                    || self.qualified_capabilities.contains(&NativePasswordTotp)
                    || (self.client_authentication == "none"
                        && self.credentials_reference.is_some())
                {
                    return Err(invalid());
                }
            }
            OidcProviderAdapter::SupabaseTotp => {
                if !self.issuer.ends_with("/auth/v1")
                    || uuid::Uuid::parse_str(&self.client_id).is_err()
                    || self.allowed_algorithms != ["ES256"]
                    || self.credentials_reference.is_none()
                    || !self.qualified_capabilities.contains(&NativePasswordTotp)
                    || self
                        .qualified_capabilities
                        .contains(&KeycloakPasskeyEnrollment)
                    || self.qualified_capabilities.contains(&ProviderLogout)
                    || self
                        .native_authorization_origin
                        .as_ref()
                        .is_none_or(|origin| {
                            !valid_https_url(origin)
                                || url::Url::parse(origin).map_or(true, |url| {
                                    url.origin().ascii_serialization() != *origin
                                })
                        })
                {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
}

pub fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn valid_https_url(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 2048
        && value.bytes().all(|byte| byte.is_ascii_graphic())
        && url::Url::parse(value).is_ok_and(|url| valid_https_endpoint(&url))
}

/// Structural endpoint policy; callers retain their raw input limits and exact
/// registered issuer, origin and path comparisons.
pub fn valid_https_endpoint(url: &url::Url) -> bool {
    url.scheme() == "https"
        && url.host_str().is_some_and(|host| !host.contains('*'))
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

/// A process lifetime snapshot. Registry rotation is an explicit deployment
/// change; sessions and bindings continue to require the exact content digest.
pub fn configured_registry() -> Result<Option<Arc<TrustedOidcProviderRegistry>>, String> {
    CONFIGURED_REGISTRY
        .get_or_init(|| {
            let Some(path) = std::env::var_os("OIDC_PROVIDER_REGISTRY_FILE") else {
                return Ok(None);
            };
            if path.is_empty() {
                return Err("OIDC_PROVIDER_REGISTRY_FILE is empty".into());
            }
            Ok(Some(Arc::new(read_registry_file(std::path::Path::new(
                &path,
            ))?)))
        })
        .clone()
}

pub fn read_registry_file(path: &std::path::Path) -> Result<TrustedOidcProviderRegistry, String> {
    let file = std::fs::File::open(path)
        .map_err(|_| "OIDC provider registry file cannot be read".to_owned())?;
    if !file
        .metadata()
        .map_err(|_| "OIDC provider registry metadata unavailable".to_owned())?
        .is_file()
    {
        return Err("OIDC provider registry must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_REGISTRY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "OIDC provider registry file cannot be read".to_owned())?;
    TrustedOidcProviderRegistry::from_json(&bytes)
}
