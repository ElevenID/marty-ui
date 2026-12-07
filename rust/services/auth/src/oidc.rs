use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use marty_oid4vci::jose::validate_public_signing_jwk_json;
use marty_oid4vci::oidc::{validate_id_token, OidcIdTokenPolicy, OidcValidationError};
use oauth2::{
    basic::{
        BasicErrorResponse, BasicRevocationErrorResponse, BasicTokenIntrospectionResponse,
        BasicTokenType,
    },
    AuthType, AuthorizationCode, ClientId, ClientSecret, HttpRequest, HttpResponse,
    PkceCodeVerifier, RedirectUrl, RequestTokenError, StandardRevocableToken,
    StandardTokenResponse, TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;
use url::Url;

use crate::{
    validate_ui_locales, OidcAuthenticationFreshness, OidcAuthorizationRequest,
    OidcClientAuthMethod, OidcCodeExchange, OidcLogoutRequest, OidcMaxAge, OidcPrompt,
    OidcProvider, OidcProviderCapabilities, OidcTokenSet, OidcUserInfo, OidcValidatedIdentity,
    PortError,
};

pub const OIDC_DISCOVERY_MAX_BYTES: usize = 256 * 1024;
pub const OIDC_JWKS_MAX_BYTES: usize = 1024 * 1024;
pub const OIDC_TOKEN_RESPONSE_MAX_BYTES: usize = 256 * 1024;
const OIDC_ENDPOINT_MAX_BYTES: usize = 2_048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub external_issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_auth_method: Option<OidcClientAuthMethod>,
    pub prompt: Vec<OidcPrompt>,
    pub max_age: OidcMaxAge,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub allowed_algorithms: Vec<String>,
    pub leeway_seconds: u64,
    pub jwks_cache_seconds: u64,
}

impl OidcConfig {
    pub fn validate(mut self) -> Result<Self, PortError> {
        self.issuer_url = normalize_issuer(&self.issuer_url, "internal issuer")?;
        self.external_issuer_url = normalize_issuer(&self.external_issuer_url, "public issuer")?;
        self.validate_common()
    }

    pub(crate) fn validate_external(self) -> Result<Self, PortError> {
        external_https_url(&self.issuer_url)?;
        if self.issuer_url != self.external_issuer_url {
            return Err(config_error(
                "External OIDC requires one exact registered issuer",
            ));
        }
        self.validate_common()
    }

    fn validate_common(self) -> Result<Self, PortError> {
        if self.client_id.trim().is_empty() {
            return Err(config_error("OIDC client ID is required"));
        }
        match self.selected_client_auth_method() {
            OidcClientAuthMethod::None if self.client_secret.is_some() => {
                return Err(config_error(
                    "Public OIDC clients cannot supply a client secret",
                ));
            }
            OidcClientAuthMethod::ClientSecretPost | OidcClientAuthMethod::ClientSecretBasic
                if self
                    .client_secret
                    .as_ref()
                    .is_none_or(|secret| secret.is_empty()) =>
            {
                return Err(config_error(
                    "Confidential OIDC clients require a non-empty client secret",
                ));
            }
            _ => {}
        }
        OidcPrompt::validate_list(&self.prompt)?;
        if self
            .max_age
            .seconds()
            .is_some_and(|seconds| seconds > 86_400)
        {
            return Err(config_error("OIDC max age must not exceed 86400 seconds"));
        }
        if self.redirect_uri.trim().is_empty() {
            return Err(config_error("OIDC redirect URI is required"));
        }
        Url::parse(&self.redirect_uri)
            .map_err(|error| config_error(format!("OIDC redirect URI is invalid: {error}")))?;
        if self.scopes.is_empty() || self.scopes.iter().any(|scope| scope.trim().is_empty()) {
            return Err(config_error("OIDC scopes must contain non-empty values"));
        }
        if !self.scopes.iter().any(|scope| scope == "openid") {
            return Err(config_error("OIDC requires the openid scope"));
        }
        if self.allowed_algorithms.is_empty() {
            return Err(config_error(
                "OIDC allowed algorithm list must not be empty",
            ));
        }
        let unique = self
            .allowed_algorithms
            .iter()
            .collect::<std::collections::HashSet<_>>();
        if unique.len() != self.allowed_algorithms.len() {
            return Err(config_error("OIDC allowed algorithms must be unique"));
        }
        if self.allowed_algorithms.iter().any(|algorithm| {
            !matches!(
                algorithm.as_str(),
                "ES256"
                    | "ES384"
                    | "EdDSA"
                    | "RS256"
                    | "RS384"
                    | "RS512"
                    | "PS256"
                    | "PS384"
                    | "PS512"
            )
        }) {
            return Err(config_error(
                "OIDC algorithm policy contains an unsupported signature algorithm",
            ));
        }
        if self.leeway_seconds > 300 {
            return Err(config_error(
                "OIDC clock leeway must be between 0 and 300 seconds",
            ));
        }
        if !(1..=3_600).contains(&self.jwks_cache_seconds) {
            return Err(config_error(
                "OIDC JWKS cache duration must be between 1 and 3600 seconds",
            ));
        }
        Ok(self)
    }

    #[must_use]
    pub fn selected_client_auth_method(&self) -> OidcClientAuthMethod {
        self.client_auth_method
            .unwrap_or(if self.client_secret.is_some() {
                OidcClientAuthMethod::ClientSecretPost
            } else {
                OidcClientAuthMethod::None
            })
    }

    #[must_use]
    pub fn authorization_endpoint(&self) -> String {
        format!("{}/protocol/openid-connect/auth", self.external_issuer_url)
    }

    #[must_use]
    pub fn token_endpoint(&self) -> String {
        format!("{}/protocol/openid-connect/token", self.issuer_url)
    }

    #[must_use]
    pub fn logout_endpoint(&self) -> String {
        format!(
            "{}/protocol/openid-connect/logout",
            self.external_issuer_url
        )
    }

    #[must_use]
    pub fn discovery_endpoint(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer_url.trim_end_matches('/')
        )
    }
}

fn normalize_issuer(value: &str, name: &str) -> Result<String, PortError> {
    let normalized = value.trim_end_matches('/');
    let parsed = Url::parse(normalized)
        .map_err(|error| config_error(format!("OIDC {name} URL is invalid: {error}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(config_error(format!(
            "OIDC {name} must be an absolute HTTP(S) URL"
        )));
    }
    Ok(normalized.to_owned())
}

fn config_error(message: impl Into<String>) -> PortError {
    PortError::new("invalid_oidc_configuration", message)
}

#[async_trait]
pub trait OidcHttpClient: Send + Sync {
    async fn revoke_supabase_bootstrap(
        &self,
        _issuer: &str,
        _publishable_key: &str,
        _client_id: &str,
        _token: &str,
    ) -> Result<(), PortError> {
        Err(PortError::new(
            "native_revocation_unavailable",
            "Native provider revocation is unavailable",
        ))
    }
    async fn get_json_object(
        &self,
        url: &str,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<Value, PortError>;

    /// Execute an SDK-built request without redirects or unbounded response buffering.
    async fn request(
        &self,
        request: HttpRequest,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<HttpResponse, PortError>;
}

type TokenClient = oauth2::Client<
    BasicErrorResponse,
    StandardTokenResponse<OidcTokenFields, BasicTokenType>,
    BasicTokenIntrospectionResponse,
    StandardRevocableToken,
    BasicRevocationErrorResponse,
>;

// Treat the ID token as opaque text until Marty Core verifies the original JWT.
#[derive(Debug, Deserialize, Serialize)]
struct OidcTokenFields {
    id_token: Option<String>,
}

impl oauth2::ExtraTokenFields for OidcTokenFields {}

struct TokenExchangeTransport(Arc<dyn OidcHttpClient>);

impl<'c> oauth2::AsyncHttpClient<'c> for TokenExchangeTransport {
    type Error = PortError;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<HttpResponse, PortError>> + Send + 'c>,
    >;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        self.0
            .request(request, OIDC_TOKEN_RESPONSE_MAX_BYTES, "token response")
    }
}

#[derive(Clone)]
pub struct ReqwestOidcHttpClient {
    client: reqwest::Client,
}

impl ReqwestOidcHttpClient {
    pub fn new() -> Result<Self, PortError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| PortError::new("oidc_http_configuration_failed", error.to_string()))?;
        Ok(Self { client })
    }

    async fn bounded_json(
        response: reqwest::Response,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<Value, PortError> {
        let body = Self::bounded_response(response, max_bytes, document_name).await?;
        let value: Value = serde_json::from_slice(body.body()).map_err(|_| {
            PortError::new(
                "invalid_oidc_json",
                format!("OIDC {document_name} is not valid JSON"),
            )
        })?;
        if !value.is_object() {
            return Err(PortError::new(
                "invalid_oidc_json",
                format!("OIDC {document_name} must be an object"),
            ));
        }
        Ok(value)
    }

    async fn bounded_response(
        mut response: reqwest::Response,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<HttpResponse, PortError> {
        if !response.status().is_success() {
            return Err(PortError::new(
                "oidc_http_request_failed",
                format!("OIDC {document_name} returned HTTP {}", response.status()),
            ));
        }
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            return Err(PortError::new(
                "oidc_resource_limit",
                format!("OIDC {document_name} exceeds the size limit"),
            ));
        }
        let mut result = HttpResponse::new(Vec::new());
        *result.status_mut() = response.status();
        *result.headers_mut() = response.headers().clone();
        while let Some(chunk) = response.chunk().await.map_err(|_| {
            PortError::new(
                "oidc_http_request_failed",
                format!("OIDC {document_name} read failed"),
            )
        })? {
            let body = result.body_mut();
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(PortError::new(
                    "oidc_resource_limit",
                    format!("OIDC {document_name} exceeds the size limit"),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(result)
    }
}

#[async_trait]
impl OidcHttpClient for ReqwestOidcHttpClient {
    async fn revoke_supabase_bootstrap(
        &self,
        issuer: &str,
        publishable_key: &str,
        client_id: &str,
        token: &str,
    ) -> Result<(), PortError> {
        let invalid = || {
            PortError::new(
                "native_revocation_failed",
                "Native provider sessions could not be revoked",
            )
        };
        let mut grant_url =
            Url::parse(&format!("{issuer}/user/oauth/grants")).map_err(|_| invalid())?;
        grant_url
            .query_pairs_mut()
            .append_pair("client_id", client_id);
        let grant = self
            .client
            .delete(grant_url)
            .header("apikey", publishable_key)
            .bearer_auth(token)
            .send()
            .await
            .map(|response| response.status().as_u16() == 204)
            .map_err(|_| invalid());
        // Always attempt local-session cleanup, even if grant revocation failed.
        let local = self
            .client
            .post(format!("{issuer}/logout?scope=local"))
            .header("apikey", publishable_key)
            .bearer_auth(token)
            .send()
            .await
            .map(|response| response.status().as_u16() == 204)
            .map_err(|_| invalid());
        if !grant? || !local? {
            return Err(invalid());
        }
        Ok(())
    }
    async fn get_json_object(
        &self,
        url: &str,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<Value, PortError> {
        let response = self.client.get(url).send().await.map_err(|error| {
            PortError::new(
                "oidc_http_request_failed",
                format!("OIDC {document_name} request failed: {error}"),
            )
        })?;
        Self::bounded_json(response, max_bytes, document_name).await
    }

    async fn request(
        &self,
        request: HttpRequest,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<HttpResponse, PortError> {
        let (parts, body) = request.into_parts();
        let response = self
            .client
            .request(parts.method, parts.uri.to_string())
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(|_| {
                PortError::new(
                    "oidc_http_request_failed",
                    format!("OIDC {document_name} request failed"),
                )
            })?;
        let response = Self::bounded_response(response, max_bytes, document_name).await?;
        // Require one complete JSON document before the SDK reads token fields.
        serde_json::from_slice::<serde::de::IgnoredAny>(response.body())
            .map_err(|_| invalid_token_response())?;
        Ok(response)
    }
}

struct JwksCache {
    document: Option<Value>,
    expires_at: Instant,
}

#[derive(Debug, Clone, Serialize)]
pub struct OidcPreflightReport {
    pub schema: &'static str,
    pub status: &'static str,
    pub issuer: String,
    pub token_endpoint_auth_method: OidcClientAuthMethod,
    pub compatible_signing_algorithms: Vec<String>,
    pub provider: OidcProviderCapabilities,
    pub limitations: Vec<&'static str>,
}

/// Opaque metadata-only configuration. It cannot be passed to the operational
/// provider or code-exchange constructors, and carries no operator credential.
pub struct OidcPreflightConfig {
    pub(crate) config: OidcConfig,
    pub(crate) external: bool,
}

/// Read discovery and public keys only. This cannot verify client registration,
/// credentials, callback registration, returned identity claims or managed Flow completion.
pub async fn preflight_oidc(config: OidcPreflightConfig) -> Result<OidcPreflightReport, PortError> {
    if config.external {
        let client =
            OidcClient::discover_external(config.config, Arc::new(ReqwestOidcHttpClient::new()?))
                .await?;
        client.preflight_report(&client.provider_jwks(false).await?)
    } else {
        OidcClient::with_reqwest(config.config)?.preflight().await
    }
}

/// Discovery-backed endpoints for an explicitly registered external issuer.
/// Endpoints are frozen at construction; a JWKS refresh cannot silently change
/// the token destination or move client credentials to a different origin.
#[derive(Clone, Debug)]
struct ExternalOidcEndpoints {
    authorization: String,
    token: String,
    jwks: String,
    logout: Option<String>,
}

fn external_https_url(value: &str) -> Result<Url, PortError> {
    if value.len() > OIDC_ENDPOINT_MAX_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(config_error(
            "External OIDC URL is invalid or exceeds the size limit",
        ));
    }
    let url = Url::parse(value).map_err(|_| config_error("External OIDC URL is invalid"))?;
    if url.scheme() != "https"
        || url.host_str().is_none_or(|host| host.contains('*'))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(config_error(
            "External OIDC URLs require HTTPS without credentials, query or fragment",
        ));
    }
    Ok(url)
}

fn metadata_values<'a>(
    document: &'a Value,
    field: &str,
) -> Result<Option<Vec<&'a str>>, PortError> {
    let Some(value) = document.get(field) else {
        return Ok(None);
    };
    let invalid = || {
        config_error(format!(
            "OIDC discovery {field} must be a bounded string array"
        ))
    };
    let values = value
        .as_array()
        .filter(|values| values.len() <= 64)
        .ok_or_else(invalid)?;
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(invalid)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

impl ExternalOidcEndpoints {
    fn from_discovery(config: &OidcConfig, document: &Value) -> Result<Self, PortError> {
        if document.get("issuer").and_then(Value::as_str)
            != Some(config.external_issuer_url.as_str())
        {
            return Err(PortError::new(
                "oidc_discovery_issuer_mismatch",
                "OIDC discovery issuer does not match configured issuer",
            ));
        }
        let issuer = external_https_url(&config.external_issuer_url)?;
        let endpoint = |field: &str| {
            let raw = document
                .get(field)
                .and_then(Value::as_str)
                .ok_or_else(|| config_error(format!("OIDC discovery requires {field}")))?;
            let url = external_https_url(raw)?;
            if url.origin() != issuer.origin() {
                return Err(PortError::new(
                    "untrusted_oidc_endpoint",
                    "OIDC endpoint origin does not match the registered issuer",
                ));
            }
            Ok(url.to_string())
        };
        let method = config.selected_client_auth_method().as_str();
        if !metadata_values(document, "token_endpoint_auth_methods_supported")?
            .unwrap_or_else(|| vec!["client_secret_basic"])
            .contains(&method)
        {
            return Err(config_error(
                "OIDC discovery does not support the registered client authentication method",
            ));
        }
        if !metadata_values(document, "response_types_supported")?
            .is_some_and(|types| types.contains(&"code"))
            || !metadata_values(document, "code_challenge_methods_supported")?
                .is_some_and(|methods| methods.contains(&"S256"))
        {
            return Err(config_error(
                "OIDC discovery must advertise code and S256 PKCE",
            ));
        }
        if !metadata_values(document, "id_token_signing_alg_values_supported")?.is_some_and(
            |algorithms| {
                config
                    .allowed_algorithms
                    .iter()
                    .any(|algorithm| algorithms.contains(&algorithm.as_str()))
            },
        ) {
            return Err(config_error(
                "OIDC discovery must advertise a registered signing algorithm",
            ));
        }
        if metadata_values(document, "prompt_values_supported")?.is_some_and(|supported| {
            config
                .prompt
                .iter()
                .any(|prompt| !supported.contains(&prompt.as_str()))
        }) {
            return Err(config_error(
                "OIDC discovery does not support the registered prompt policy",
            ));
        }
        Ok(Self {
            authorization: endpoint("authorization_endpoint")?,
            token: endpoint("token_endpoint")?,
            jwks: endpoint("jwks_uri")?,
            logout: document
                .get("end_session_endpoint")
                .map(|_| endpoint("end_session_endpoint"))
                .transpose()?,
        })
    }
}

/// Shared OIDC relying-party client. Keycloak's internal/public URL mapping
/// is a deployment adapter; external providers use validated discovery.
pub struct OidcClient {
    config: OidcConfig,
    http: Arc<dyn OidcHttpClient>,
    jwks: Mutex<JwksCache>,
    external: Option<ExternalOidcEndpoints>,
    native_authentication: Option<crate::SupabaseNativeConfig>,
}

/// Compatibility name for existing managed-Keycloak callers. No second client.
pub type KeycloakOidcProvider = OidcClient;

impl OidcClient {
    pub fn new(config: OidcConfig, http: Arc<dyn OidcHttpClient>) -> Result<Self, PortError> {
        Ok(Self {
            config: config.validate()?,
            http,
            jwks: Mutex::new(JwksCache {
                document: None,
                expires_at: Instant::now(),
            }),
            external: None,
            native_authentication: None,
        })
    }

    /// Construct the protocol adapter for an operator-registered external
    /// issuer. This is not an application admission decision: callers must
    /// independently select and enforce an approved organization Flow.
    /// Never pass browser input or arbitrary organization-supplied URLs here.
    pub async fn discover_external(
        config: OidcConfig,
        http: Arc<dyn OidcHttpClient>,
    ) -> Result<Self, PortError> {
        let config = config.validate_external()?;
        let document = http
            .get_json_object(
                &config.discovery_endpoint(),
                OIDC_DISCOVERY_MAX_BYTES,
                "discovery document",
            )
            .await?;
        let external = ExternalOidcEndpoints::from_discovery(&config, &document)?;
        let client = Self {
            config,
            http,
            jwks: Mutex::new(JwksCache {
                document: None,
                expires_at: Instant::now(),
            }),
            external: Some(external),
            native_authentication: None,
        };
        client.preflight().await?;
        Ok(client)
    }

    /// Enable signed native proof only on a validated external client.
    pub fn with_supabase_native(
        mut self,
        config: crate::SupabaseNativeConfig,
    ) -> Result<Self, PortError> {
        if self.external.is_none() {
            return Err(config_error(
                "Supabase native proof requires external discovery",
            ));
        }
        self.native_authentication = Some(config.validate(&self.config)?);
        Ok(self)
    }

    pub fn with_reqwest(config: OidcConfig) -> Result<Self, PortError> {
        Self::new(config, Arc::new(ReqwestOidcHttpClient::new()?))
    }

    /// Resolve discovery and JWKS before the service becomes ready.
    pub async fn health_check(&self) -> Result<(), PortError> {
        self.provider_jwks(true).await.map(|_| ())
    }

    pub async fn preflight(&self) -> Result<OidcPreflightReport, PortError> {
        let jwks = self.provider_jwks(true).await?;
        self.preflight_report(&jwks)
    }

    fn preflight_report(&self, jwks: &Value) -> Result<OidcPreflightReport, PortError> {
        let keys = jwks
            .get("keys")
            .and_then(Value::as_array)
            .filter(|keys| !keys.is_empty() && keys.len() <= 64)
            .ok_or_else(|| {
                PortError::new(
                    "invalid_oidc_jwks",
                    "OIDC preflight requires 1..64 public keys",
                )
            })?;
        if keys.iter().any(|key| {
            !key.is_object()
                || ["d", "rsa_d", "p", "q", "dp", "dq", "qi", "oth", "k"]
                    .iter()
                    .any(|field| key.get(field).is_some())
        }) {
            return Err(PortError::new(
                "invalid_oidc_jwks",
                "OIDC preflight refuses malformed or private key material",
            ));
        }
        let compatible_signing_algorithms = self
            .config
            .allowed_algorithms
            .iter()
            .filter(|algorithm| {
                keys.iter().any(|key| {
                    unambiguous_key_id(key, keys)
                        && compatible_key_type(key, algorithm)
                        && validate_public_signing_jwk_json(&key.to_string(), algorithm).is_ok()
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        if compatible_signing_algorithms.is_empty() {
            return Err(PortError::new(
                "unsupported_oidc_signing_key",
                "OIDC discovery and public keys have no compatible allowed signing algorithm",
            ));
        }
        Ok(OidcPreflightReport {
            schema: "elevenid.oidc-provider-preflight/v1",
            status: "metadata_compatible",
            issuer: self.config.external_issuer_url.clone(),
            token_endpoint_auth_method: self.config.selected_client_auth_method(),
            compatible_signing_algorithms,
            provider: self.capabilities()?,
            limitations: vec!["Client credentials and redirect registration were not tested", "A live login must verify claims, managed Flow completion and existing organization membership"],
        })
    }

    async fn provider_jwks(&self, force_refresh: bool) -> Result<Value, PortError> {
        let mut cache = self.jwks.lock().await;
        if !force_refresh && cache.document.is_some() && Instant::now() < cache.expires_at {
            return Ok(cache.document.clone().expect("document checked as present"));
        }
        let jwks = self.fetch_provider_jwks().await?;
        cache.document = Some(jwks.clone());
        cache.expires_at = Instant::now() + Duration::from_secs(self.config.jwks_cache_seconds);
        Ok(jwks)
    }

    async fn fetch_provider_jwks(&self) -> Result<Value, PortError> {
        if let Some(external) = &self.external {
            return self.fetch_jwks(&external.jwks).await;
        }
        let discovery = self
            .http
            .get_json_object(
                &self.config.discovery_endpoint(),
                OIDC_DISCOVERY_MAX_BYTES,
                "discovery document",
            )
            .await?;
        let discovered_issuer = discovery
            .get("issuer")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let discovered_issuer = discovered_issuer.trim_end_matches('/');
        if discovered_issuer != self.config.external_issuer_url {
            return Err(PortError::new(
                "oidc_discovery_issuer_mismatch",
                "OIDC discovery issuer does not match configured issuer",
            ));
        }
        let jwks_uri = self.trusted_internal_jwks_uri(
            discovery
                .get("jwks_uri")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        self.fetch_jwks(jwks_uri.as_str()).await
    }

    async fn fetch_jwks(&self, jwks_uri: &str) -> Result<Value, PortError> {
        let jwks = self
            .http
            .get_json_object(jwks_uri, OIDC_JWKS_MAX_BYTES, "JWKS document")
            .await?;
        if !jwks.get("keys").is_some_and(Value::is_array) {
            return Err(PortError::new(
                "invalid_oidc_jwks",
                "OIDC JWKS response is malformed",
            ));
        }
        Ok(jwks)
    }

    fn validated_identity(&self, claims: Value) -> Result<OidcValidatedIdentity, PortError> {
        let access_claims = Value::Object(serde_json::Map::new());
        let user_info = OidcUserInfo::from_claims(&claims, Some(&access_claims));
        Ok(OidcValidatedIdentity {
            user_info,
            id_token_claims: claims,
            access_token_claims: access_claims,
        })
    }

    fn trusted_internal_jwks_uri(&self, jwks_uri: &str) -> Result<Url, PortError> {
        let expected = Url::parse(&self.config.external_issuer_url)
            .map_err(|error| config_error(error.to_string()))?;
        let discovered = Url::parse(jwks_uri).map_err(|_| {
            PortError::new(
                "invalid_oidc_jwks_uri",
                "OIDC jwks_uri must be an absolute HTTP(S) URL",
            )
        })?;
        if !matches!(discovered.scheme(), "http" | "https") {
            return Err(PortError::new(
                "invalid_oidc_jwks_uri",
                "OIDC jwks_uri must be an absolute HTTP(S) URL",
            ));
        }
        if discovered.origin() != expected.origin() {
            return Err(PortError::new(
                "untrusted_oidc_jwks_uri",
                "OIDC jwks_uri origin does not match configured issuer",
            ));
        }
        let issuer_path = expected.path().trim_end_matches('/');
        if !issuer_path.is_empty() && !discovered.path().starts_with(&format!("{issuer_path}/")) {
            return Err(PortError::new(
                "untrusted_oidc_jwks_uri",
                "OIDC jwks_uri is outside the configured issuer path",
            ));
        }
        let mut internal =
            Url::parse(&self.config.issuer_url).map_err(|error| config_error(error.to_string()))?;
        internal.set_path(discovered.path());
        internal.set_query(discovered.query());
        internal.set_fragment(None);
        Ok(internal)
    }

    async fn validate(
        &self,
        id_token: &str,
        expected_audience: &str,
        expected_nonce: Option<&str>,
        access_token: Option<&str>,
    ) -> Result<Value, PortError> {
        if expected_nonce.is_some_and(str::is_empty) {
            return Err(PortError::new(
                "oidc_nonce_required",
                "OIDC nonce is required",
            ));
        }
        let allowed = self
            .config
            .allowed_algorithms
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        for refreshed in [false, true] {
            let jwks = self.provider_jwks(refreshed).await?;
            let jwks_json = serde_json::to_string(&jwks).map_err(|error| {
                PortError::new(
                    "invalid_oidc_jwks",
                    format!("JWKS serialization failed: {error}"),
                )
            })?;
            let policy = OidcIdTokenPolicy {
                expected_issuer: &self.config.external_issuer_url,
                expected_audience,
                expected_nonce,
                access_token,
                allowed_algorithms: &allowed,
                leeway_seconds: self.config.leeway_seconds,
            };
            match validate_id_token(id_token, &jwks_json, &policy) {
                Ok(claims) => return Ok(claims),
                Err(OidcValidationError::KeyNotFound(_)) if !refreshed => {}
                Err(error) => {
                    return Err(PortError::new(
                        "oidc_token_validation_failed",
                        error.to_string(),
                    ));
                }
            }
        }
        Err(PortError::new(
            "oidc_token_validation_failed",
            "OIDC.KEY_NOT_FOUND: provider key was not found after refresh",
        ))
    }
}

#[async_trait]
impl OidcProvider for OidcClient {
    fn issuer(&self) -> Option<&str> {
        Some(&self.config.external_issuer_url)
    }

    fn external_issuer(&self) -> Option<&str> {
        self.external
            .as_ref()
            .map(|_| self.config.external_issuer_url.as_str())
    }

    fn native_authentication_origin(&self) -> Option<&str> {
        self.native_authentication
            .as_ref()
            .map(|config| config.authorization_origin.as_str())
    }

    async fn validate_native_authentication(
        &self,
        token: &str,
        identity: &OidcValidatedIdentity,
        started_at: i64,
        now: i64,
    ) -> Result<crate::NativeAuthenticationEvidence, PortError> {
        if self.native_authentication.is_none() || token.len() > 16_384 {
            return Err(PortError::new(
                "native_authentication_unsupported",
                "Native authentication is not configured or proof exceeds its limit",
            ));
        }
        let claims = self.validate(token, "authenticated", None, None).await?;
        crate::NativeAuthenticationEvidence::from_verified_claims(
            &claims,
            identity,
            &self.config.external_issuer_url,
            started_at,
            now,
        )
    }

    async fn revoke_native_authentication(&self, token: &str) -> Result<(), PortError> {
        let config = self.native_authentication.as_ref().ok_or_else(|| {
            PortError::new(
                "native_authentication_unsupported",
                "Native authentication is not configured",
            )
        })?;
        self.http
            .revoke_supabase_bootstrap(
                &self.config.external_issuer_url,
                &config.publishable_key,
                &self.config.client_id,
                token,
            )
            .await
    }
    fn capabilities(&self) -> Result<OidcProviderCapabilities, PortError> {
        Ok(OidcProviderCapabilities {
            provider_mode: if self.external.is_some() {
                "external"
            } else {
                "keycloak"
            },
            provider_name: if self.external.is_some() {
                "OIDC".into()
            } else {
                "11ID".into()
            },
            registration_supported: false,
            account_url: None,
            recovery_url: None,
            passkey_enrollment_supported: self.supports_passkey_enrollment(),
            provider_logout_supported: self
                .external
                .as_ref()
                .is_none_or(|endpoints| endpoints.logout.is_some())
                && self.native_authentication.is_none(),
        })
    }

    fn authentication_freshness(
        &self,
        request: &OidcAuthorizationRequest,
    ) -> Option<OidcAuthenticationFreshness> {
        if request.registration {
            return None;
        }
        let max_age = if request.reauthenticate {
            Some(0)
        } else {
            self.config.max_age.seconds()
        };
        max_age.map(|max_age_seconds| OidcAuthenticationFreshness {
            max_age_seconds,
            leeway_seconds: self.config.leeway_seconds,
        })
    }

    fn supports_passkey_enrollment(&self) -> bool {
        self.external.is_none()
    }

    fn passkey_enrollment_url(
        &self,
        request: &OidcAuthorizationRequest,
        id_token_hint: &str,
    ) -> Result<String, PortError> {
        if !self.supports_passkey_enrollment() || request.registration || id_token_hint.is_empty() {
            return Err(PortError::new(
                "passkey_enrollment_unsupported",
                "Native Keycloak enrollment is unavailable",
            ));
        }
        let mut enrollment_request = request.clone();
        enrollment_request.reauthenticate = true;
        let mut url = Url::parse(&self.authorization_url(&enrollment_request)?)
            .map_err(|error| config_error(error.to_string()))?;
        url.query_pairs_mut()
            .append_pair("kc_action", "webauthn-register-passwordless")
            .append_pair("id_token_hint", id_token_hint);
        Ok(url.into())
    }

    fn authorization_url(&self, request: &OidcAuthorizationRequest) -> Result<String, PortError> {
        if request.registration {
            return Err(PortError::new(
                "oidc_registration_unsupported",
                "Authentication requires an existing organization member",
            ));
        }
        let endpoint = self.external.as_ref().map_or_else(
            || self.config.authorization_endpoint(),
            |endpoints| endpoints.authorization.clone(),
        );
        let mut url = Url::parse(&endpoint).map_err(|error| config_error(error.to_string()))?;
        let redirect_uri = request
            .redirect_uri
            .as_deref()
            .unwrap_or(&self.config.redirect_uri);
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.config.client_id)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("scope", &self.config.scopes.join(" "))
                .append_pair("state", &request.state)
                .append_pair("nonce", &request.nonce)
                .append_pair("code_challenge", &request.code_challenge)
                .append_pair("code_challenge_method", "S256");
            if !request.registration {
                let prompts = if request.reauthenticate {
                    vec![OidcPrompt::Consent, OidcPrompt::Login]
                } else {
                    self.config.prompt.clone()
                };
                if !prompts.is_empty() {
                    query.append_pair(
                        "prompt",
                        &prompts
                            .iter()
                            .map(|prompt| prompt.as_str())
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                }
                if let Some(freshness) = self.authentication_freshness(request) {
                    query.append_pair("max_age", &freshness.max_age_seconds.to_string());
                }
            }
            if let Some(locales) = &request.ui_locales {
                query.append_pair("ui_locales", &validate_ui_locales(locales)?);
            }
        }
        Ok(url.into())
    }

    async fn exchange_code(&self, request: &OidcCodeExchange) -> Result<OidcTokenSet, PortError> {
        let token_endpoint = self.external.as_ref().map_or_else(
            || self.config.token_endpoint(),
            |endpoints| endpoints.token.clone(),
        );
        let mut client = TokenClient::new(ClientId::new(self.config.client_id.clone()))
            .set_auth_type(
                if self.config.selected_client_auth_method()
                    == OidcClientAuthMethod::ClientSecretBasic
                {
                    AuthType::BasicAuth
                } else {
                    AuthType::RequestBody
                },
            )
            .set_token_uri(
                TokenUrl::new(token_endpoint).map_err(|error| config_error(error.to_string()))?,
            )
            .set_redirect_uri(
                RedirectUrl::new(
                    request
                        .redirect_uri
                        .clone()
                        .unwrap_or_else(|| self.config.redirect_uri.clone()),
                )
                .map_err(|error| config_error(error.to_string()))?,
            );
        if let Some(secret) = &self.config.client_secret {
            client = client.set_client_secret(ClientSecret::new(secret.clone()));
        }
        let transport = TokenExchangeTransport(Arc::clone(&self.http));
        let tokens = client
            .exchange_code(AuthorizationCode::new(request.code.clone()))
            .set_pkce_verifier(PkceCodeVerifier::new(request.code_verifier.clone()))
            .request_async(&transport)
            .await
            .map_err(|error| match error {
                RequestTokenError::Request(error) => error,
                // SDK errors may contain token bodies or provider-controlled error_description.
                // Neither belongs in logs or a public authentication error.
                _ => invalid_token_response(),
            })?;
        if tokens.token_type() != &BasicTokenType::Bearer
            || tokens.access_token().secret().is_empty()
        {
            return Err(invalid_token_response());
        }
        // Parsing is not authentication: the original signed token goes to Marty Core's
        // canonical validator before any claims can create a principal or session.
        Ok(OidcTokenSet {
            access_token: tokens.access_token().secret().clone(),
            id_token: tokens.extra_fields().id_token.clone(),
            refresh_token: tokens.refresh_token().map(|token| token.secret().clone()),
        })
    }

    async fn validate_tokens(
        &self,
        id_token: &str,
        access_token: &str,
        expected_nonce: &str,
    ) -> Result<OidcValidatedIdentity, PortError> {
        let claims = self
            .validate(
                id_token,
                &self.config.client_id,
                Some(expected_nonce),
                Some(access_token),
            )
            .await?;
        self.validated_identity(claims)
    }

    fn logout_url(&self, request: &OidcLogoutRequest) -> Result<Option<String>, PortError> {
        // Native bootstrap grants are revoked before Marty session creation.
        if self.native_authentication.is_some() {
            return Ok(None);
        }
        let endpoint = match &self.external {
            Some(endpoints) => match &endpoints.logout {
                Some(endpoint) => endpoint.clone(),
                None => return Ok(None),
            },
            None => self.config.logout_endpoint(),
        };
        let mut url = Url::parse(&endpoint).map_err(|error| config_error(error.to_string()))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("client_id", &self.config.client_id);
            if let Some(id_token) = &request.id_token {
                query.append_pair("id_token_hint", id_token);
            }
            query.append_pair(
                "post_logout_redirect_uri",
                &request.post_logout_redirect_uri,
            );
        }
        Ok(Some(url.into()))
    }
}

fn invalid_token_response() -> PortError {
    PortError::new(
        "invalid_oidc_token_response",
        "OIDC token response is invalid",
    )
}

fn compatible_key_type(key: &Value, algorithm: &str) -> bool {
    match algorithm {
        "ES256" => key["kty"] == "EC" && key["crv"] == "P-256",
        "ES384" => key["kty"] == "EC" && key["crv"] == "P-384",
        "EdDSA" => key["kty"] == "OKP" && key["crv"] == "Ed25519",
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => key["kty"] == "RSA",
        _ => false,
    }
}

fn unambiguous_key_id(key: &Value, keys: &[Value]) -> bool {
    let Some(kid) = key
        .get("kid")
        .and_then(Value::as_str)
        .filter(|kid| !kid.is_empty() && kid.len() <= OIDC_ENDPOINT_MAX_BYTES)
    else {
        return false;
    };
    keys.iter()
        .filter(|candidate| candidate.get("kid").and_then(Value::as_str) == Some(kid))
        .count()
        == 1
}
