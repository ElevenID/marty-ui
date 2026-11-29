use marty_service_runtime::config;
use std::{collections::HashMap, net::SocketAddr};

use thiserror::Error;
use tonic::metadata::AsciiMetadataValue;
use url::Url;

use mmf_messaging::OutboxDispatcherConfig;

use crate::{
    KeycloakAdminConfig, OidcClientAuthMethod, OidcConfig, OidcMaxAge, OidcPreflightConfig,
    OidcPrompt, OidcProviderMode, OidcUserInfoMode, SessionCookieConfig, UiOriginPolicy,
};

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
    pub supabase_native: Option<crate::SupabaseNativeConfig>,
    pub ui_origins: UiOriginPolicy,
    pub session_ttl_seconds: i64,
    pub cookie: SessionCookieConfig,
    pub post_logout_redirect_uri: String,
    pub credential_login_application_id: Option<String>,
    pub credential_login_policy_id: String,
    pub credential_login_trust_profile_id: Option<String>,
    pub credential_login_organization_id: String,
    pub credential_login_issuer_did: String,
    pub credential_login_webhook_secret: String,
    pub auth_service_internal_url: String,
    pub applicant_service_url: String,
    pub impersonation_handoff_cookie_name: String,
    pub credential_login_require_existing_keycloak_user: bool,
    pub credential_login_create_users: bool,
    pub credential_callback_timestamp_skew_seconds: i64,
    pub credential_login_pending_ttl_seconds: u64,
    pub credential_login_completion_ttl_seconds: u64,
    pub credential_login_claim_lease_seconds: u64,
    pub keycloak_admin: Option<KeycloakAdminConfig>,
    pub outbound_http_timeout_seconds: u64,
    pub auth_rate_limit_rpm: u64,
    pub outbox: OutboxDispatcherConfig,
    pub flow_grpc_target: String,
    pub organization_grpc_target: String,
    pub event_stream_grpc_target: String,
    pub grpc_service_token: String,
    pub default_organization_id: String,
    pub default_organization_slug: String,
    pub default_organization_name: String,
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
    oidc_config_from_map(&values).map(OidcPreflightConfig)
}

fn oidc_config_from_map(values: &HashMap<String, String>) -> Result<OidcConfig, AuthConfigError> {
    let get = |name: &str| values.get(name).map(String::as_str);
    let provider_mode = match get("OIDC_PROVIDER_MODE").unwrap_or("keycloak") {
        "keycloak" => OidcProviderMode::Keycloak,
        "external" => OidcProviderMode::External,
        _ => return Err(invalid("OIDC_PROVIDER_MODE must be keycloak or external")),
    };
    let realm = if provider_mode == OidcProviderMode::Keycloak {
        required(get("KEYCLOAK_REALM"), "KEYCLOAK_REALM")?
    } else {
        String::new()
    };
    let ui_base = get("UI_BASE_URL").unwrap_or("http://localhost:3000");
    let (issuer, client_id) = if provider_mode == OidcProviderMode::External {
        (
            required(get("OIDC_ISSUER_URL"), "OIDC_ISSUER_URL")?,
            required(get("OIDC_CLIENT_ID"), "OIDC_CLIENT_ID")?,
        )
    } else {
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
    OidcConfig {
        provider_mode,
        trusted_endpoint_origins: list(get("OIDC_TRUSTED_ENDPOINT_ORIGINS").unwrap_or_default()),
        issuer_url: issuer.clone(),
        external_issuer_url: get("OIDC_EXTERNAL_ISSUER_URL").unwrap_or(&issuer).into(),
        client_id,
        client_secret: get("OIDC_CLIENT_SECRET").map(str::to_owned),
        client_auth_method: get("OIDC_TOKEN_ENDPOINT_AUTH_METHOD")
            .filter(|value| !value.is_empty())
            .map(OidcClientAuthMethod::parse)
            .transpose()
            .map_err(|error| invalid(error.to_string()))?,
        userinfo_mode: OidcUserInfoMode::parse(
            get("OIDC_USERINFO_MODE")
                .filter(|value| !value.is_empty())
                .unwrap_or("disabled"),
        )
        .map_err(|error| invalid(error.to_string()))?,
        prompt: OidcPrompt::parse_list(get("OIDC_PROMPT").unwrap_or("consent login"))
            .map_err(|error| invalid(error.to_string()))?,
        max_age: OidcMaxAge::parse(
            get("OIDC_MAX_AGE_SECONDS")
                .filter(|value| !value.is_empty())
                .unwrap_or("0"),
        )
        .map_err(|error| invalid(error.to_string()))?,
        provider_name: get("OIDC_PROVIDER_NAME")
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        account_url: get("OIDC_ACCOUNT_URL")
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        recovery_url: get("OIDC_RECOVERY_URL")
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        redirect_uri,
        scopes: list(get("OIDC_SCOPES").unwrap_or("openid,profile,email")),
        allowed_algorithms,
        leeway_seconds: number(get("OIDC_LEEWAY_SECONDS"), 60, "OIDC_LEEWAY_SECONDS")?,
        jwks_cache_seconds: number(
            get("OIDC_JWKS_CACHE_SECONDS"),
            300,
            "OIDC_JWKS_CACHE_SECONDS",
        )?,
    }
    .validate()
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
        let provider_mode = match get("OIDC_PROVIDER_MODE").unwrap_or("keycloak") {
            "keycloak" => OidcProviderMode::Keycloak,
            "external" => OidcProviderMode::External,
            _ => return Err(invalid("OIDC_PROVIDER_MODE must be keycloak or external")),
        };
        let realm = if provider_mode == OidcProviderMode::Keycloak {
            required(get("KEYCLOAK_REALM"), "KEYCLOAK_REALM")?
        } else {
            String::new()
        };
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
        let oidc = oidc_config_from_map(&values)?;
        let supabase_native = match get("OIDC_NATIVE_PROOF_MODE").unwrap_or("disabled") {
            "disabled" if get("SUPABASE_AUTH_UI_ORIGIN").is_none_or(str::is_empty) && get("SUPABASE_PUBLISHABLE_KEY").is_none_or(str::is_empty) => None,
            "supabase_totp" => Some(crate::SupabaseNativeConfig {
                authorization_origin: required(get("SUPABASE_AUTH_UI_ORIGIN"), "SUPABASE_AUTH_UI_ORIGIN")?,
                publishable_key: required(get("SUPABASE_PUBLISHABLE_KEY"), "SUPABASE_PUBLISHABLE_KEY")?,
            }.validate(&oidc).map_err(|error| invalid(error.message))?),
            _ => return Err(invalid("OIDC_NATIVE_PROOF_MODE must be disabled without Supabase inputs, or supabase_totp with complete public configuration")),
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
        if supabase_native.is_some() && cookie.same_site.eq_ignore_ascii_case("strict") {
            return Err(invalid("Native cross-origin callback requires SameSite=Lax or secure SameSite=None cookies"));
        }
        let keycloak_admin = if provider_mode == OidcProviderMode::External {
            if [
                "KEYCLOAK_ADMIN_URL",
                "MARTY_API_CLIENT_ID",
                "MARTY_API_CLIENT_SECRET",
            ]
            .iter()
            .any(|name| get(name).is_some_and(|value| !value.trim().is_empty()))
                || boolean(get("KEYCLOAK_TOKEN_EXCHANGE_ENABLED"), false)?
                || boolean(
                    get("CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER"),
                    false,
                )?
                || boolean(get("CREDENTIAL_LOGIN_CREATE_USERS"), false)?
                || boolean(
                    get("KEYCLOAK_PASSKEYS_ENABLED").filter(|v| !v.is_empty()),
                    false,
                )?
            {
                return Err(invalid(
                    "External OIDC cannot configure Keycloak Admin, account requirements, user creation, or token exchange",
                ));
            }
            None
        } else {
            keycloak_admin(&values, &realm)?
        };
        let credential_login_organization_id = required(
            get("CREDENTIAL_LOGIN_ORGANIZATION_ID").or_else(|| get("MARTY_ORG_ID")),
            "CREDENTIAL_LOGIN_ORGANIZATION_ID",
        )?;
        let credential_login_application_id = match get("CREDENTIAL_LOGIN_MODE")
            .unwrap_or("legacy_static")
        {
            "legacy_static" => None,
            "managed" => {
                let application_id =
                    get("CREDENTIAL_LOGIN_APPLICATION_ID").unwrap_or("credential-login");
                if !crate::managed_credential::valid_managed_application_id(application_id) {
                    return Err(invalid("CREDENTIAL_LOGIN_APPLICATION_ID is invalid"));
                }
                if boolean(get("CREDENTIAL_LOGIN_CREATE_USERS"), false)?
                    || boolean(
                        get("CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER"),
                        false,
                    )?
                {
                    return Err(invalid(
                        "Managed credential login uses existing organization principals and cannot enable legacy Keycloak account options",
                    ));
                }
                Some(application_id.to_owned())
            }
            _ => {
                return Err(invalid(
                    "CREDENTIAL_LOGIN_MODE must be legacy_static or managed",
                ))
            }
        };
        let (credential_login_policy_id, credential_login_issuer_did) =
            if credential_login_application_id.is_none() {
                (
                    required(
                        get("CREDENTIAL_LOGIN_POLICY_ID"),
                        "CREDENTIAL_LOGIN_POLICY_ID",
                    )?,
                    required(
                        get("CREDENTIAL_LOGIN_ISSUER_DID").or_else(|| get("OID4VP_ISSUER_DID")),
                        "CREDENTIAL_LOGIN_ISSUER_DID",
                    )?,
                )
            } else {
                // Managed selection comes only from Flow's org/application binding.
                // Legacy environment values never act as a fallback.
                (String::new(), String::new())
            };
        let config = Self {
            passkeys_enabled: boolean(
                get("KEYCLOAK_PASSKEYS_ENABLED").filter(|v| !v.is_empty()),
                false,
            )?,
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
            supabase_native,
            ui_origins,
            session_ttl_seconds,
            cookie,
            post_logout_redirect_uri: get("OIDC_POST_LOGOUT_REDIRECT_URI")
                .unwrap_or(ui_base)
                .into(),
            credential_login_application_id,
            credential_login_policy_id,
            credential_login_trust_profile_id: get("CREDENTIAL_LOGIN_TRUST_PROFILE_ID")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            credential_login_organization_id: credential_login_organization_id.clone(),
            credential_login_issuer_did,
            credential_login_webhook_secret: minimum_secret(
                get("FLOW_WEBHOOK_SECRET"),
                "FLOW_WEBHOOK_SECRET",
            )?,
            auth_service_internal_url: origin(
                get("AUTH_SERVICE_INTERNAL_URL").unwrap_or("http://auth:8001"),
                "AUTH_SERVICE_INTERNAL_URL",
            )?,
            applicant_service_url: origin(
                get("APPLICANT_SERVICE_URL").unwrap_or("http://applicant:8006"),
                "APPLICANT_SERVICE_URL",
            )?,
            impersonation_handoff_cookie_name: get("IMPERSONATION_HANDOFF_COOKIE_NAME")
                .unwrap_or("marty_impersonation_handoff")
                .into(),
            credential_login_require_existing_keycloak_user: boolean(
                get("CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER"),
                false,
            )?,
            credential_login_create_users: boolean(get("CREDENTIAL_LOGIN_CREATE_USERS"), false)?,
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
            keycloak_admin,
            outbound_http_timeout_seconds: number(
                get("AUTH_OUTBOUND_HTTP_TIMEOUT_SECONDS"),
                30,
                "AUTH_OUTBOUND_HTTP_TIMEOUT_SECONDS",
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
            default_organization_id: get("MARTY_ORG_ID")
                .unwrap_or(&credential_login_organization_id)
                .into(),
            default_organization_slug: get("MARTY_ORG_SLUG").unwrap_or("marty").into(),
            default_organization_name: get("MARTY_ORG_NAME").unwrap_or("Marty").into(),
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
            || config.outbound_http_timeout_seconds == 0
            || config.outbound_http_timeout_seconds > 300
            || config.auth_rate_limit_rpm == 0
            || config.outbox.validate().is_err()
            || (config.credential_login_create_users && config.keycloak_admin.is_none())
            || (config.credential_login_require_existing_keycloak_user
                && config.keycloak_admin.is_none())
        {
            return Err(invalid(
                "Auth runtime limits, listeners, and provider settings are invalid",
            ));
        }
        Ok(config)
    }
}

fn keycloak_admin(
    values: &HashMap<String, String>,
    realm: &str,
) -> Result<Option<KeycloakAdminConfig>, AuthConfigError> {
    let value = |name: &str| {
        values
            .get(name)
            .map(String::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let admin_url = value("KEYCLOAK_ADMIN_URL");
    let client_id = value("MARTY_API_CLIENT_ID");
    let client_secret = value("MARTY_API_CLIENT_SECRET");
    let present = [admin_url, client_id, client_secret]
        .into_iter()
        .flatten()
        .count();
    if present == 0 {
        return Ok(None);
    }
    if present != 3 {
        return Err(invalid(
            "Keycloak admin integration requires KEYCLOAK_ADMIN_URL, MARTY_API_CLIENT_ID, and MARTY_API_CLIENT_SECRET",
        ));
    }
    KeycloakAdminConfig {
        admin_url: admin_url.expect("all Keycloak admin values checked").into(),
        realm: realm.into(),
        client_id: client_id.expect("all Keycloak admin values checked").into(),
        client_secret: client_secret
            .expect("all Keycloak admin values checked")
            .into(),
        timeout_seconds: number(
            value("KEYCLOAK_ADMIN_TIMEOUT_SECONDS"),
            8,
            "KEYCLOAK_ADMIN_TIMEOUT_SECONDS",
        )?,
        token_exchange_enabled: boolean(value("KEYCLOAK_TOKEN_EXCHANGE_ENABLED"), false)?,
    }
    .validate()
    .map(Some)
    .map_err(|error| invalid(error.to_string()))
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
