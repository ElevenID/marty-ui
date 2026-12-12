use marty_service_runtime::config;
use std::{collections::HashMap, net::SocketAddr};

use thiserror::Error;
use tonic::metadata::AsciiMetadataValue;
use url::Url;

use mmf_messaging::OutboxDispatcherConfig;

use crate::{
    ManagedAuthenticationContext, OidcClientAuthMethod, OidcConfig, OidcMaxAge,
    OidcPreflightConfig, OidcPrompt, SessionCookieConfig, UiOriginPolicy,
};

pub const RETIRED_CREDENTIAL_LOGIN_SETTINGS: [&str; 7] = [
    "CREDENTIAL_LOGIN_MODE",
    "CREDENTIAL_LOGIN_POLICY_ID",
    "CREDENTIAL_LOGIN_TRUST_PROFILE_ID",
    "CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID",
    "CREDENTIAL_LOGIN_ISSUER_DID",
    "CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER",
    "CREDENTIAL_LOGIN_CREATE_USERS",
];

#[derive(Clone, Debug)]
pub struct AuthServiceConfig {
    pub passkeys_enabled: bool,
    pub environment: String,
    pub release_version: String,
    pub build_revision: String,
    pub http_addr: SocketAddr,
    pub grpc_addr: SocketAddr,
    pub database_url: String,
    pub database_max_connections: u32,
    pub redis_url: String,
    pub redis_database: u32,
    pub oidc: OidcConfig,
    pub provider_registry: Option<
        std::sync::Arc<
            marty_service_contracts::oidc_provider_registry::TrustedOidcProviderRegistry,
        >,
    >,
    pub provider_credentials_file: Option<std::path::PathBuf>,
    pub supabase_native: Option<crate::SupabaseNativeConfig>,
    pub authentication_context: ManagedAuthenticationContext,
    pub ui_origins: UiOriginPolicy,
    pub session_ttl_seconds: i64,
    pub cookie: SessionCookieConfig,
    pub post_logout_redirect_uri: String,
    pub credential_login_application_id: String,
    pub credential_login_organization_id: String,
    pub credential_login_webhook_secret: String,
    pub auth_service_internal_url: String,
    pub impersonation_handoff_cookie_name: String,
    pub credential_callback_timestamp_skew_seconds: i64,
    pub credential_login_pending_ttl_seconds: u64,
    pub credential_login_completion_ttl_seconds: u64,
    pub credential_login_claim_lease_seconds: u64,
    pub auth_rate_limit_rpm: u64,
    pub outbox: OutboxDispatcherConfig,
    pub flow_grpc_target: String,
    pub organization_grpc_target: String,
    pub event_stream_grpc_target: String,
    pub grpc_service_token: String,
    pub allow_plaintext_grpc: bool,
    pub workload_client_tls: Option<AuthWorkloadClientTlsFiles>,
    pub workload_server_tls: Option<AuthWorkloadServerTlsFiles>,
}

pub use marty_service_runtime::WorkloadTlsFiles as AuthWorkloadClientTlsFiles;

pub type AuthWorkloadServerTlsFiles = AuthWorkloadClientTlsFiles;

#[derive(Debug, Error)]
pub enum AuthConfigError {
    #[error("AUTH.CONFIGURATION: {0}")]
    Invalid(String),
}

/// Parse only OIDC settings. Discovery preflight does not need database,
/// cache, service credentials, migration or workload TLS configuration.
pub fn oidc_config_from_values(
    values: impl IntoIterator<Item = (String, String)>,
) -> Result<OidcConfig, AuthConfigError> {
    oidc_config_from_map(&values.into_iter().collect())
}

/// Metadata preflight never loads a secret file or uses an operator secret.
/// Confidential clients select their method explicitly. The private marker
/// exists only inside this opaque value and is never used in an HTTP request.
pub fn oidc_preflight_config_from_values(
    values: impl IntoIterator<Item = (String, String)>,
) -> Result<OidcPreflightConfig, AuthConfigError> {
    let mut inherited_credential = false;
    let mut values = values
        .into_iter()
        .filter(|(name, _)| {
            let secret = matches!(
                name.as_str(),
                "OIDC_CLIENT_SECRET" | "OIDC_CLIENT_SECRET_FILE"
            );
            inherited_credential |= secret;
            !secret
        })
        .collect::<HashMap<_, _>>();
    if inherited_credential
        && values
            .get("OIDC_TOKEN_ENDPOINT_AUTH_METHOD")
            .is_none_or(String::is_empty)
    {
        return Err(invalid("OIDC metadata preflight requires an explicit client authentication method when credential settings are inherited"));
    }
    let method = OidcClientAuthMethod::parse(
        values
            .get("OIDC_TOKEN_ENDPOINT_AUTH_METHOD")
            .map(String::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or("none"),
    )
    .map_err(|error| invalid(error.to_string()))?;
    values.insert(
        "OIDC_TOKEN_ENDPOINT_AUTH_METHOD".into(),
        method.as_str().into(),
    );
    if method != OidcClientAuthMethod::None {
        values.insert(
            "OIDC_CLIENT_SECRET".into(),
            "metadata-preflight-private-marker".into(),
        );
    }
    let external = matches!(
        values.get("OIDC_PROVIDER_MODE").map(String::as_str),
        Some("external" | "managed_external")
    );
    Ok(OidcPreflightConfig {
        config: oidc_config_for_provider(&values, external)?,
        external,
    })
}

fn oidc_config_from_map(values: &HashMap<String, String>) -> Result<OidcConfig, AuthConfigError> {
    oidc_config_for_provider(values, false)
}

fn oidc_config_for_provider(
    values: &HashMap<String, String>,
    external_preflight: bool,
) -> Result<OidcConfig, AuthConfigError> {
    let get = |name: &str| values.get(name).map(String::as_str);
    reject_unmanaged_oidc_settings(values, external_preflight)?;
    let ui_base = get("UI_BASE_URL").unwrap_or("http://localhost:3000");
    let (issuer, client_id) = if external_preflight {
        (
            required(get("OIDC_ISSUER_URL"), "OIDC_ISSUER_URL")?,
            required(get("OIDC_CLIENT_ID"), "OIDC_CLIENT_ID")?,
        )
    } else {
        let realm = required(get("KEYCLOAK_REALM"), "KEYCLOAK_REALM")?;
        (
            get("OIDC_ISSUER_URL")
                .map(str::to_owned)
                .unwrap_or_else(|| format!("http://localhost:8180/realms/{realm}")),
            get("OIDC_CLIENT_ID").unwrap_or("marty-ui").into(),
        )
    };
    let api_callback = get("AUTH_PUBLIC_API_ORIGIN")
        .filter(|value| !value.is_empty())
        .map(crate::http_kernel::api_callback_url)
        .transpose()
        .map_err(|error| invalid(error.to_string()))?;
    let redirect_uri = get("OIDC_REDIRECT_URI")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            api_callback
                .clone()
                .unwrap_or_else(|| format!("{}/v1/auth/callback", ui_base.trim_end_matches('/')))
        });
    if api_callback
        .as_ref()
        .is_some_and(|expected| expected != &redirect_uri)
    {
        return Err(invalid(
            "OIDC_REDIRECT_URI must match AUTH_PUBLIC_API_ORIGIN/v1/auth/callback",
        ));
    }
    let allowed_algorithms = list(get("OIDC_ALLOWED_ALGORITHMS").unwrap_or("RS256"));
    let config = OidcConfig {
        issuer_url: issuer.clone(),
        external_issuer_url: get("OIDC_EXTERNAL_ISSUER_URL").unwrap_or(&issuer).into(),
        client_id,
        client_secret: get("OIDC_CLIENT_SECRET").map(str::to_owned),
        client_auth_method: get("OIDC_TOKEN_ENDPOINT_AUTH_METHOD")
            .filter(|value| !value.is_empty())
            .map(OidcClientAuthMethod::parse)
            .transpose()
            .map_err(|error| invalid(error.to_string()))?,
        prompt: OidcPrompt::parse_list(get("OIDC_PROMPT").unwrap_or("consent login"))
            .map_err(|error| invalid(error.to_string()))?,
        max_age: OidcMaxAge::parse(
            get("OIDC_MAX_AGE_SECONDS")
                .filter(|value| !value.is_empty())
                .unwrap_or("0"),
        )
        .map_err(|error| invalid(error.to_string()))?,
        redirect_uri,
        scopes: list(get("OIDC_SCOPES").unwrap_or("openid,profile,email")),
        allowed_algorithms,
        leeway_seconds: number(get("OIDC_LEEWAY_SECONDS"), 60, "OIDC_LEEWAY_SECONDS")?,
        jwks_cache_seconds: number(
            get("OIDC_JWKS_CACHE_SECONDS"),
            300,
            "OIDC_JWKS_CACHE_SECONDS",
        )?,
    };
    if external_preflight {
        config.validate_external()
    } else {
        config.validate()
    }
    .map_err(|error| invalid(error.to_string()))
}

impl AuthServiceConfig {
    pub fn from_env() -> Result<Self, AuthConfigError> {
        Self::from_values(std::env::vars())
    }

    pub fn from_values(
        values: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, AuthConfigError> {
        let values = values.into_iter().collect::<HashMap<_, _>>();
        let get = |name: &str| values.get(name).map(String::as_str);
        for name in RETIRED_CREDENTIAL_LOGIN_SETTINGS {
            if values.contains_key(name) {
                return Err(invalid(format!(
                    "{name} is retired; remove it and configure the organization's credential-login application binding in Flow"
                )));
            }
        }
        let managed_external = get("OIDC_PROVIDER_MODE") == Some("managed_external");
        reject_unmanaged_oidc_settings(&values, managed_external)?;
        let provider_registry = get("OIDC_PROVIDER_REGISTRY_FILE")
            .map(|path| {
                if path.is_empty() {
                    return Err(invalid("OIDC_PROVIDER_REGISTRY_FILE is empty"));
                }
                marty_service_contracts::oidc_provider_registry::read_registry_file(
                    std::path::Path::new(path),
                )
                .map(std::sync::Arc::new)
                .map_err(invalid)
            })
            .transpose()?;
        let registry_mode = provider_registry.is_some();
        let environment = match get("ENVIRONMENT")
            .unwrap_or("production")
            .to_ascii_lowercase()
            .as_str()
        {
            "production" | "prod" => "production",
            "beta" => "beta",
            "development" | "dev" | "local" | "test" => "development",
            _ => return Err(invalid("ENVIRONMENT is invalid")),
        }
        .to_owned();
        let ui_base = get("UI_BASE_URL").unwrap_or("http://localhost:3000");
        let ui_additional = get("UI_ALLOWED_ORIGINS")
            .or_else(|| get("UI_ADDITIONAL_BASE_URLS"))
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        let mut ui_origins = UiOriginPolicy::new(ui_base, ui_additional)
            .map_err(|error| invalid(error.to_string()))?;
        if let Some(origin) = get("AUTH_PUBLIC_API_ORIGIN").filter(|value| !value.is_empty()) {
            ui_origins = ui_origins
                .with_api_callback_origin(origin)
                .map_err(|error| invalid(error.to_string()))?;
        }
        let oidc = if let Some(registry) = &provider_registry {
            // This compatibility config supplies only the common callback.
            // Runtime selection always comes from Flow, never entry order.
            let registration = registry
                .registrations
                .first()
                .ok_or_else(|| invalid("OIDC provider registry is empty"))?;
            let callback = crate::http_kernel::api_callback_url(&required(
                get("AUTH_PUBLIC_API_ORIGIN"),
                "AUTH_PUBLIC_API_ORIGIN",
            )?)
            .map_err(|error| invalid(error.to_string()))?;
            if !callback.starts_with("https://")
                || registry
                    .registrations
                    .iter()
                    .any(|entry| entry.redirect_uri != callback)
            {
                return Err(invalid("Every registered provider must use AUTH_PUBLIC_API_ORIGIN/v1/auth/callback over HTTPS"));
            }
            crate::provider_registry::registered_oidc_config(registration, None)
        } else {
            oidc_config_for_provider(&values, managed_external)?
        };
        let supabase_native = if managed_external {
            // This selects only the registered protocol transport. Flow still
            // owns admission and exact organization/application/issuer policy.
            let native = crate::SupabaseNativeConfig {
                authorization_origin: required(
                    get("SUPABASE_AUTH_UI_ORIGIN"),
                    "SUPABASE_AUTH_UI_ORIGIN",
                )?,
                publishable_key: required(
                    get("SUPABASE_PUBLISHABLE_KEY"),
                    "SUPABASE_PUBLISHABLE_KEY",
                )?,
            }
            .validate(&oidc)
            .map_err(|error| invalid(error.to_string()))?;
            if get("AUTH_PUBLIC_API_ORIGIN").is_none_or(str::is_empty)
                || !oidc.redirect_uri.starts_with("https://")
            {
                return Err(invalid(
                    "Managed external OIDC requires an explicit HTTPS Gateway callback",
                ));
            }
            Some(native)
        } else {
            None
        };
        let session_ttl_seconds = number(
            get("SESSION_TTL_SECONDS"),
            86_400_i64,
            "SESSION_TTL_SECONDS",
        )?;
        if session_ttl_seconds <= 0 {
            return Err(invalid("SESSION_TTL_SECONDS must be positive"));
        }
        let deployed = matches!(environment.as_str(), "production" | "beta");
        let allow_plaintext_grpc = boolean(get("ALLOW_PLAINTEXT_GRPC"), !deployed)?;
        if deployed && allow_plaintext_grpc {
            return Err(invalid("deployed Auth cannot enable plaintext gRPC"));
        }
        let (workload_client_tls, workload_server_tls) = workload_tls(&values, &environment)?;
        let flow_grpc_target = grpc_target(
            get("FLOW_GRPC_TARGET").unwrap_or("flow:9011"),
            allow_plaintext_grpc,
        )?;
        let organization_grpc_target = grpc_target(
            get("ORG_GRPC_TARGET").unwrap_or("organization:9002"),
            allow_plaintext_grpc,
        )?;
        if (managed_external || registry_mode)
            && (allow_plaintext_grpc
                || workload_client_tls.is_none()
                || workload_server_tls.is_none()
                || !flow_grpc_target.starts_with("https://")
                || get("ORG_GRPC_TARGET").is_none()
                || !organization_grpc_target.starts_with("https://"))
        {
            return Err(invalid(
                "Managed external OIDC requires Auth workload TLS and an explicit HTTPS Organization private mutual-TLS target",
            ));
        }
        if workload_client_tls.is_some() && !organization_grpc_target.starts_with("https://") {
            return Err(invalid(
                "ORG_GRPC_TARGET must use HTTPS with a remote workload identity",
            ));
        }
        let event_stream_grpc_target = grpc_target(
            get("ES_GRPC_TARGET").unwrap_or("event-stream:9015"),
            allow_plaintext_grpc,
        )?;
        if workload_client_tls.is_some() && !event_stream_grpc_target.starts_with("https://") {
            return Err(invalid(
                "ES_GRPC_TARGET must use HTTPS with a remote workload identity",
            ));
        }
        let grpc_service_token = minimum_secret(get("GRPC_SERVICE_TOKEN"), "GRPC_SERVICE_TOKEN")?;
        AsciiMetadataValue::try_from(grpc_service_token.as_str())
            .map_err(|_| invalid("GRPC_SERVICE_TOKEN is not valid gRPC metadata"))?;
        let cookie_secure = boolean(get("COOKIE_SECURE"), true)?;
        let cookie = SessionCookieConfig {
            name: get("AUTH_SESSION_COOKIE_NAME")
                .unwrap_or("sessionId")
                .into(),
            secure: cookie_secure,
            same_site: get("COOKIE_SAMESITE").unwrap_or("lax").into(),
            maximum_age_seconds: u64::try_from(session_ttl_seconds)
                .map_err(|_| invalid("SESSION_TTL_SECONDS is out of range"))?,
            path: get("COOKIE_PATH").unwrap_or("/").into(),
        };
        cookie
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        if (managed_external || registry_mode)
            && (!cookie.secure || cookie.same_site.eq_ignore_ascii_case("strict"))
        {
            return Err(invalid(
                "Managed native OIDC requires a secure Lax or None session cookie",
            ));
        }
        let credential_login_organization_id = required(
            get("CREDENTIAL_LOGIN_ORGANIZATION_ID")
                .or_else(|| get("AUTH_ORGANIZATION_ID"))
                .or_else(|| get("MARTY_ORG_ID")),
            "CREDENTIAL_LOGIN_ORGANIZATION_ID",
        )?;
        let credential_login_application_id =
            get("CREDENTIAL_LOGIN_APPLICATION_ID").unwrap_or("credential-login");
        if !crate::managed_credential::valid_managed_application_id(credential_login_application_id)
        {
            return Err(invalid("CREDENTIAL_LOGIN_APPLICATION_ID is invalid"));
        }
        let authentication_context = ManagedAuthenticationContext {
            organization_id: required(
                get("AUTH_ORGANIZATION_ID").or(Some(credential_login_organization_id.as_str())),
                "AUTH_ORGANIZATION_ID",
            )?,
            application_id: get("AUTH_APPLICATION_ID").unwrap_or("oidc-login").into(),
            client_id: if registry_mode {
                String::new()
            } else {
                oidc.client_id.clone()
            },
        };
        if !crate::managed_credential::valid_managed_application_id(
            &authentication_context.application_id,
        ) {
            return Err(invalid("AUTH_APPLICATION_ID is invalid"));
        }
        let passkeys_enabled = boolean(
            get("KEYCLOAK_PASSKEYS_ENABLED").filter(|v| !v.is_empty()),
            false,
        )?;
        if (managed_external || registry_mode)
            && ((managed_external && passkeys_enabled)
                || get("AUTH_ORGANIZATION_ID").is_none()
                || !uuid::Uuid::parse_str(&authentication_context.organization_id).is_ok_and(
                    |id| !id.is_nil() && id.to_string() == authentication_context.organization_id,
                )
                || get("AUTH_APPLICATION_ID").is_none())
        {
            return Err(invalid(
                "Managed external OIDC requires explicit organization/application registration and no Keycloak passkey actions",
            ));
        }
        let config = Self {
            passkeys_enabled,
            environment,
            release_version: get("MARTY_RELEASE_VERSION").unwrap_or("development").into(),
            build_revision: get("MARTY_UI_SHA").unwrap_or("unknown").into(),
            http_addr: listener(get("AUTH_HTTP_ADDR"), get("AUTH_SERVICE_PORT"), 8_001)?,
            grpc_addr: listener(get("AUTH_GRPC_ADDR"), get("AUTH_GRPC_PORT"), 9_001)?,
            database_url: required(get("DATABASE_URL"), "DATABASE_URL")?,
            database_max_connections: number(
                get("AUTH_DATABASE_MAX_CONNECTIONS"),
                20,
                "AUTH_DATABASE_MAX_CONNECTIONS",
            )?,
            redis_url: required(get("REDIS_URL"), "REDIS_URL")?,
            redis_database: number(get("AUTH_REDIS_DATABASE"), 0, "AUTH_REDIS_DATABASE")?,
            oidc,
            provider_registry,
            provider_credentials_file: get("OIDC_PROVIDER_CREDENTIALS_FILE")
                .map(std::path::PathBuf::from),
            supabase_native,
            authentication_context,
            ui_origins,
            session_ttl_seconds,
            cookie,
            post_logout_redirect_uri: get("OIDC_POST_LOGOUT_REDIRECT_URI")
                .unwrap_or(ui_base)
                .into(),
            credential_login_application_id: credential_login_application_id.into(),
            credential_login_organization_id: credential_login_organization_id.clone(),
            credential_login_webhook_secret: minimum_secret(
                get("FLOW_WEBHOOK_SECRET"),
                "FLOW_WEBHOOK_SECRET",
            )?,
            auth_service_internal_url: origin(
                get("AUTH_SERVICE_INTERNAL_URL").unwrap_or("http://auth:8001"),
                "AUTH_SERVICE_INTERNAL_URL",
            )?,
            impersonation_handoff_cookie_name: get("IMPERSONATION_HANDOFF_COOKIE_NAME")
                .unwrap_or("marty_impersonation_handoff")
                .into(),
            credential_callback_timestamp_skew_seconds: number(
                get("CREDENTIAL_CALLBACK_TIMESTAMP_SKEW_SECONDS"),
                300,
                "CREDENTIAL_CALLBACK_TIMESTAMP_SKEW_SECONDS",
            )?,
            credential_login_pending_ttl_seconds: number(
                get("CREDENTIAL_LOGIN_PENDING_TTL_SECONDS"),
                900,
                "CREDENTIAL_LOGIN_PENDING_TTL_SECONDS",
            )?,
            credential_login_completion_ttl_seconds: number(
                get("CREDENTIAL_LOGIN_COMPLETION_TTL_SECONDS"),
                300,
                "CREDENTIAL_LOGIN_COMPLETION_TTL_SECONDS",
            )?,
            credential_login_claim_lease_seconds: number(
                get("CREDENTIAL_LOGIN_CLAIM_LEASE_SECONDS"),
                30,
                "CREDENTIAL_LOGIN_CLAIM_LEASE_SECONDS",
            )?,
            auth_rate_limit_rpm: number(get("AUTH_RATE_LIMIT_RPM"), 30, "AUTH_RATE_LIMIT_RPM")?,
            outbox: OutboxDispatcherConfig {
                batch_size: number(get("AUTH_OUTBOX_BATCH_SIZE"), 100, "AUTH_OUTBOX_BATCH_SIZE")?,
                lease_duration_ms: number(
                    get("AUTH_OUTBOX_LEASE_DURATION_MS"),
                    30_000,
                    "AUTH_OUTBOX_LEASE_DURATION_MS",
                )?,
                poll_interval_ms: number(
                    get("AUTH_OUTBOX_POLL_INTERVAL_MS"),
                    250,
                    "AUTH_OUTBOX_POLL_INTERVAL_MS",
                )?,
                retry_base_ms: number(
                    get("AUTH_OUTBOX_RETRY_BASE_MS"),
                    1_000,
                    "AUTH_OUTBOX_RETRY_BASE_MS",
                )?,
                retry_max_ms: number(
                    get("AUTH_OUTBOX_RETRY_MAX_MS"),
                    60_000,
                    "AUTH_OUTBOX_RETRY_MAX_MS",
                )?,
                partition: None,
            },
            flow_grpc_target,
            organization_grpc_target,
            event_stream_grpc_target,
            grpc_service_token,
            allow_plaintext_grpc,
            workload_client_tls,
            workload_server_tls,
        };
        if config.http_addr == config.grpc_addr
            || config.database_max_connections == 0
            || config.impersonation_handoff_cookie_name.trim().is_empty()
            || config.credential_callback_timestamp_skew_seconds <= 0
            || config.credential_login_pending_ttl_seconds == 0
            || config.credential_login_completion_ttl_seconds == 0
            || config.credential_login_claim_lease_seconds == 0
            || config.auth_rate_limit_rpm == 0
            || config.outbox.validate().is_err()
        {
            return Err(invalid(
                "Auth runtime limits, listeners, and provider settings are invalid",
            ));
        }
        Ok(config)
    }
}

fn reject_unmanaged_oidc_settings(
    values: &HashMap<String, String>,
    external_preflight: bool,
) -> Result<(), AuthConfigError> {
    let get = |name: &str| values.get(name).map(String::as_str).unwrap_or_default();
    let registry = values.contains_key("OIDC_PROVIDER_REGISTRY_FILE");
    if !registry && values.contains_key("OIDC_PROVIDER_CREDENTIALS_FILE") {
        return Err(invalid(
            "OIDC_PROVIDER_CREDENTIALS_FILE requires OIDC_PROVIDER_REGISTRY_FILE",
        ));
    }
    if get("OIDC_PROVIDER_MODE") == "registry" && !registry {
        return Err(invalid(
            "OIDC_PROVIDER_MODE=registry requires OIDC_PROVIDER_REGISTRY_FILE",
        ));
    }
    if registry
        && (!matches!(get("OIDC_PROVIDER_MODE"), "" | "registry")
            || [
                "OIDC_ISSUER_URL",
                "OIDC_EXTERNAL_ISSUER_URL",
                "OIDC_CLIENT_ID",
                "OIDC_CLIENT_SECRET",
                "OIDC_TOKEN_ENDPOINT_AUTH_METHOD",
                "OIDC_SCOPES",
                "OIDC_ALLOWED_ALGORITHMS",
                "OIDC_REDIRECT_URI",
                "OIDC_PROMPT",
                "OIDC_MAX_AGE_SECONDS",
                "OIDC_LEEWAY_SECONDS",
                "OIDC_JWKS_CACHE_SECONDS",
            ]
            .iter()
            .any(|name| !get(name).is_empty()))
    {
        return Err(invalid("Registered providers must own their issuer, client, callback, credentials and verification policy; remove legacy OIDC overrides"));
    }
    if !(matches!(get("OIDC_PROVIDER_MODE"), "" | "keycloak")
        || registry && get("OIDC_PROVIDER_MODE") == "registry"
        || external_preflight
            && matches!(get("OIDC_PROVIDER_MODE"), "external" | "managed_external"))
    {
        return Err(invalid("Direct external OIDC is retired; use the approved organization Authentication Flow and a registered managed provider"));
    }
    let managed_external = external_preflight && get("OIDC_PROVIDER_MODE") == "managed_external";
    if managed_external && get("OIDC_NATIVE_PROOF_MODE") != "supabase_totp" {
        return Err(invalid(
            "Managed external OIDC currently requires the Supabase TOTP assurance adapter",
        ));
    }
    if !managed_external
        && (!matches!(get("OIDC_NATIVE_PROOF_MODE"), "" | "disabled")
            || ["SUPABASE_AUTH_UI_ORIGIN", "SUPABASE_PUBLISHABLE_KEY"]
                .iter()
                .any(|name| !get(name).is_empty()))
    {
        return Err(invalid("Native Supabase authentication requires the explicit managed external Authentication Flow path"));
    }
    if !matches!(get("OIDC_USERINFO_MODE"), "" | "disabled")
        || [
            "OIDC_TRUSTED_ENDPOINT_ORIGINS",
            "OIDC_PROVIDER_NAME",
            "OIDC_ACCOUNT_URL",
            "OIDC_RECOVERY_URL",
        ]
        .iter()
        .any(|name| !get(name).is_empty())
    {
        return Err(invalid("Unmanaged provider overrides are retired; configure the organization's Authentication Flow and registered issuer/client"));
    }
    if [
        "KEYCLOAK_ADMIN_URL",
        "MARTY_API_CLIENT_ID",
        "MARTY_API_CLIENT_SECRET",
    ]
    .iter()
    .any(|name| !get(name).is_empty())
    {
        return Err(invalid("Auth's Keycloak Admin/email enrollment integration is retired; remove its admin credentials and use managed OIDC account settings/passkey enrollment"));
    }
    if boolean(
        values
            .get("KEYCLOAK_TOKEN_EXCHANGE_ENABLED")
            .map(String::as_str),
        false,
    )? {
        return Err(invalid("Keycloak token exchange is retired from Auth; sessions require a completed organization-managed Authentication Flow"));
    }
    Ok(())
}

fn required(value: Option<&str>, name: &str) -> Result<String, AuthConfigError> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid(format!("{name} is required")))
}

fn minimum_secret(value: Option<&str>, name: &str) -> Result<String, AuthConfigError> {
    let value = required(value, name)?;
    if value.len() < 32 {
        Err(invalid(format!("{name} must contain at least 32 bytes")))
    } else {
        Ok(value)
    }
}

fn list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

fn number<T: std::str::FromStr + Copy>(
    value: Option<&str>,
    default: T,
    name: &str,
) -> Result<T, AuthConfigError> {
    config::number_or(value, default).map_err(|_| invalid(format!("{name} is invalid")))
}

fn boolean(value: Option<&str>, default: bool) -> Result<bool, AuthConfigError> {
    value.map_or(Ok(default), |raw| {
        config::boolean(raw, config::BooleanVocabulary::AsciiInsensitive)
            .map_err(|_| invalid("boolean configuration is invalid"))
    })
}

fn listener(
    address: Option<&str>,
    port: Option<&str>,
    default_port: u16,
) -> Result<SocketAddr, AuthConfigError> {
    let value = address
        .map(str::to_owned)
        .unwrap_or_else(|| format!("0.0.0.0:{}", port.unwrap_or(&default_port.to_string())));
    value
        .parse()
        .map_err(|_| invalid(format!("listener address {value:?} is invalid")))
}

fn grpc_target(value: &str, allow_plaintext: bool) -> Result<String, AuthConfigError> {
    let value = if value.contains("://") {
        value.to_owned()
    } else {
        format!("http://{value}")
    };
    let parsed = Url::parse(&value).map_err(|_| invalid("gRPC target is invalid"))?;
    if parsed.scheme() == "http" && !allow_plaintext {
        return Err(invalid("plaintext gRPC is disabled"));
    }
    origin(&value, "gRPC target")
}

fn origin(value: &str, name: &str) -> Result<String, AuthConfigError> {
    let parsed = Url::parse(value).map_err(|_| invalid(format!("{name} is invalid")))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid(format!(
            "{name} must be an uncredentialed HTTP(S) origin"
        )));
    }
    Ok(value.trim_end_matches('/').into())
}

fn workload_tls(
    values: &HashMap<String, String>,
    environment: &str,
) -> Result<
    (
        Option<AuthWorkloadClientTlsFiles>,
        Option<AuthWorkloadServerTlsFiles>,
    ),
    AuthConfigError,
> {
    let value = |name: &str| {
        values
            .get(name)
            .map(String::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let ca = value("GRPC_WORKLOAD_TLS_CA_CERT");
    let parse_role = |prefix: &str| {
        AuthWorkloadClientTlsFiles::from_values(
            |name| values.get(name).map(String::as_str),
            marty_service_runtime::TlsIdentityNames::new(prefix),
            "GRPC_WORKLOAD_TLS_CA_CERT",
            false,
            std::time::Duration::from_secs(10),
            64,
        )
        .map_err(invalid)
    };
    let client = parse_role("GRPC_WORKLOAD_TLS_CLIENT")?;
    let server = parse_role("GRPC_WORKLOAD_TLS_SERVER")?;
    if ca.is_some() && client.is_none() && server.is_none() {
        return Err(invalid("workload TLS CA requires a remote identity"));
    }
    if matches!(environment, "production" | "beta") && (client.is_none() || server.is_none()) {
        return Err(invalid(
            "deployed workload TLS requires outbound client identity and inbound server identity",
        ));
    }
    Ok((client, server))
}

fn invalid(message: impl Into<String>) -> AuthConfigError {
    AuthConfigError::Invalid(message.into())
}
