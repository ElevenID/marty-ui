//! Runtime adapters selected only by deployment registrations and a trusted
//! Flow application binding. Browser data can identify an attempt, never an issuer.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    sync::Arc,
};

use marty_service_contracts::oidc_provider_registry::{
    OidcProviderAdapter, OidcProviderRegistration, OidcProviderRegistrationMetadata,
    OidcProviderRegistrationReference, QualifiedOidcCapability, TrustedOidcProviderRegistry,
};
use serde::Deserialize;

use crate::{
    OidcClient, OidcClientAuthMethod, OidcConfig, OidcMaxAge, OidcPrompt, OidcProvider, PortError,
    ReqwestOidcHttpClient, SupabaseNativeConfig,
};

#[derive(Clone)]
pub struct RegisteredOidcProvider {
    pub registration: OidcProviderRegistrationMetadata,
    pub provider: Arc<dyn OidcProvider>,
    pub redirect_uri: String,
}

pub struct RegisteredOidcProviders {
    registry: Arc<TrustedOidcProviderRegistry>,
    providers: BTreeMap<(String, u64), RegisteredOidcProvider>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderCredentialsFile {
    schema_version: u32,
    credentials: Vec<ProviderCredentials>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderCredentials {
    reference: String,
    provider_registration_id: String,
    provider_registration_revision: u64,
    issuer: String,
    client_id: String,
    #[serde(default)]
    client_secret_file: Option<String>,
    #[serde(default)]
    native_publishable_key_file: Option<String>,
}

impl RegisteredOidcProviders {
    pub async fn connect(
        registry: Arc<TrustedOidcProviderRegistry>,
        credentials_path: Option<&Path>,
        expected_redirect_uri: &str,
    ) -> Result<Self, PortError> {
        registry.validate().map_err(configuration)?;
        let credentials = match credentials_path {
            Some(path) => {
                let bytes = read_bounded_file(path, 1024 * 1024, false)?;
                let value: ProviderCredentialsFile = serde_json::from_slice(&bytes)
                    .map_err(|_| configuration("Provider credential ownership file is invalid"))?;
                if value.schema_version != 1 || value.credentials.len() > 128 {
                    return Err(configuration(
                        "Provider credential ownership file version or count is invalid",
                    ));
                }
                value.credentials
            }
            None => Vec::new(),
        };
        let mut references = BTreeSet::new();
        for credential in &credentials {
            if !references.insert(&credential.reference) {
                return Err(configuration(
                    "Provider credential references must be unique",
                ));
            }
            let owner = registry.registrations.iter().find(|entry| {
                entry.credentials_reference.as_deref() == Some(credential.reference.as_str())
            });
            if owner.is_none_or(|entry| {
                entry.id != credential.provider_registration_id
                    || entry.revision != credential.provider_registration_revision
                    || entry.issuer != credential.issuer
                    || entry.client_id != credential.client_id
            }) {
                return Err(configuration(
                    "Provider credentials have no exact registered owner",
                ));
            }
        }
        let mut providers = BTreeMap::new();
        for registration in &registry.registrations {
            if registration.redirect_uri != expected_redirect_uri {
                return Err(configuration(
                    "Provider callback does not match the trusted Auth callback",
                ));
            }
            let credential = registration
                .credentials_reference
                .as_ref()
                .map(|reference| {
                    credentials
                        .iter()
                        .find(|credential| credential.reference == *reference)
                        .ok_or_else(|| {
                            configuration("Registered provider credentials are unavailable")
                        })
                })
                .transpose()?;
            let secret = credential
                .and_then(|credential| credential.client_secret_file.as_deref())
                .map(read_secret_file)
                .transpose()?;
            if (registration.client_authentication == "none") != secret.is_none() {
                return Err(configuration("Provider client secret does not match the registered client authentication method"));
            }
            let config = registered_oidc_config(registration, secret);
            let client = match registration.adapter {
                OidcProviderAdapter::Keycloak => {
                    if credential
                        .is_some_and(|credential| credential.native_publishable_key_file.is_some())
                    {
                        return Err(configuration(
                            "Keycloak cannot use native Supabase credentials",
                        ));
                    }
                    OidcClient::with_reqwest(config)?
                }
                OidcProviderAdapter::SupabaseTotp => {
                    let publishable_key = read_secret_file(
                        credential
                            .and_then(|credential| {
                                credential.native_publishable_key_file.as_deref()
                            })
                            .ok_or_else(|| {
                                configuration(
                                    "Native provider publishable key ownership is missing",
                                )
                            })?,
                    )?;
                    let native = SupabaseNativeConfig {
                        authorization_origin: registration
                            .native_authorization_origin
                            .clone()
                            .ok_or_else(|| {
                                configuration("Native authorization origin is unavailable")
                            })?,
                        publishable_key,
                    }
                    .validate(&config)?;
                    OidcClient::discover_external(config, Arc::new(ReqwestOidcHttpClient::new()?))
                        .await?
                        .with_supabase_native(native)?
                }
            };
            client.health_check().await?;
            let capabilities = client.capabilities()?;
            if registration
                .qualified_capabilities
                .contains(&QualifiedOidcCapability::ProviderLogout)
                && !capabilities.provider_logout_supported
                || registration
                    .qualified_capabilities
                    .contains(&QualifiedOidcCapability::KeycloakPasskeyEnrollment)
                    && !capabilities.passkey_enrollment_supported
            {
                return Err(configuration(
                    "Provider discovery does not support the registered capability set",
                ));
            }
            providers.insert(
                (registration.id.clone(), registration.revision),
                RegisteredOidcProvider {
                    registration: registration.metadata().map_err(configuration)?,
                    provider: Arc::new(client),
                    redirect_uri: registration.redirect_uri.clone(),
                },
            );
        }
        Ok(Self {
            registry,
            providers,
        })
    }

    pub fn resolve_reference(
        &self,
        organization_id: &str,
        application_id: &str,
        reference: &OidcProviderRegistrationReference,
    ) -> Result<RegisteredOidcProvider, PortError> {
        self.registry
            .resolve_reference(organization_id, application_id, reference)
            .map_err(configuration)?;
        self.providers
            .get(&(reference.id.clone(), reference.revision))
            .cloned()
            .ok_or_else(|| configuration("Registered provider runtime is unavailable"))
    }

    pub fn resolve_selection(
        &self,
        selection: &crate::ManagedOidcProviderSelection,
    ) -> Result<RegisteredOidcProvider, PortError> {
        let registration = self
            .registry
            .validate_selection(
                &selection.organization_id,
                &selection.application_id,
                &selection.provider_registration,
                &selection.client_id,
                selection.external_issuer.as_deref(),
            )
            .map_err(configuration)?;
        if let Some(assurance) = &selection.assurance {
            assurance
                .validate_capabilities(&registration.qualified_capabilities)
                .map_err(configuration)?;
        }
        self.resolve_reference(
            &selection.organization_id,
            &selection.application_id,
            &selection.provider_registration,
        )
    }

    pub fn native_origin_allowed(
        &self,
        organization_id: &str,
        application_id: &str,
        origin: &str,
    ) -> bool {
        self.registry.registrations.iter().any(|registration| {
            registration.native_authorization_origin.as_deref() == Some(origin)
                && registration.authorized_scopes.iter().any(|scope| {
                    scope.organization_id == organization_id
                        && scope.application_id == application_id
                })
        })
    }

    pub fn has_native_provider(&self, organization_id: &str, application_id: &str) -> bool {
        self.registry.registrations.iter().any(|registration| {
            registration.native_authorization_origin.is_some()
                && registration.authorized_scopes.iter().any(|scope| {
                    scope.organization_id == organization_id
                        && scope.application_id == application_id
                })
        })
    }
}

pub(crate) fn registered_oidc_config(
    registration: &OidcProviderRegistration,
    client_secret: Option<String>,
) -> OidcConfig {
    OidcConfig {
        issuer_url: registration.issuer.clone(),
        external_issuer_url: registration.issuer.clone(),
        client_id: registration.client_id.clone(),
        client_secret,
        client_auth_method: Some(match registration.client_authentication.as_str() {
            "client_secret_basic" => OidcClientAuthMethod::ClientSecretBasic,
            "client_secret_post" => OidcClientAuthMethod::ClientSecretPost,
            _ => OidcClientAuthMethod::None,
        }),
        prompt: vec![OidcPrompt::Consent, OidcPrompt::Login],
        max_age: OidcMaxAge::Seconds(0),
        redirect_uri: registration.redirect_uri.clone(),
        scopes: registration.scopes.clone(),
        allowed_algorithms: registration.allowed_algorithms.clone(),
        leeway_seconds: registration.leeway_seconds,
        jwks_cache_seconds: registration.jwks_cache_seconds,
    }
}

fn configuration(message: impl Into<String>) -> PortError {
    PortError::new("oidc_provider_registry_invalid", message)
}

fn read_secret_file(path: &str) -> Result<String, PortError> {
    if !Path::new(path).is_absolute() {
        return Err(configuration("Provider credential paths must be absolute"));
    }
    let bytes = read_bounded_file(Path::new(path), 16 * 1024, true)?;
    let value = String::from_utf8(bytes)
        .map_err(|_| configuration("Provider credential file is invalid"))?;
    let value = value.trim_end_matches(['\r', '\n']);
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(configuration(
            "Provider credential file is empty or invalid",
        ));
    }
    Ok(value.to_owned())
}

fn read_bounded_file(path: &Path, maximum: u64, secret: bool) -> Result<Vec<u8>, PortError> {
    let file = std::fs::File::open(path)
        .map_err(|_| configuration("Provider configuration file cannot be read"))?;
    let metadata = file
        .metadata()
        .map_err(|_| configuration("Provider configuration file metadata is unavailable"))?;
    if !metadata.is_file() {
        return Err(configuration(
            "Provider configuration must use regular files",
        ));
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(configuration(
                "Provider credential files must be private to their service owner",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| configuration("Provider configuration file cannot be read"))?;
    if bytes.len() as u64 > maximum {
        return Err(configuration(
            "Provider configuration exceeds its size limit",
        ));
    }
    Ok(bytes)
}
