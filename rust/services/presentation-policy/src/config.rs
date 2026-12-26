use marty_service_runtime::config;
use std::{collections::BTreeMap, fs, net::SocketAddr, path::PathBuf, time::Duration};

use thiserror::Error;
use url::Url;
use uuid::Uuid;

const MINIMUM_SECRET_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeEnvironment {
    Development,
    Test,
    Beta,
    Production,
}

impl RuntimeEnvironment {
    #[must_use]
    pub const fn is_deployed(self) -> bool {
        matches!(self, Self::Beta | Self::Production)
    }
}

pub use marty_service_runtime::WorkloadTlsFiles as WorkloadServerTlsFiles;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PresentationPolicyServiceConfig {
    pub did_resolution_base_urls: Vec<String>,
    pub did_web_allowed_hosts: Vec<String>,
    pub external_status_fixture_transport: Option<crate::ExternalStatusFixtureTransport>,
    pub environment: RuntimeEnvironment,
    pub http_addr: SocketAddr,
    pub grpc_addr: SocketAddr,
    pub database_url: String,
    pub database_max_connections: u32,
    pub marty_organization_id: Uuid,
    pub organization_grpc_target: String,
    pub organization_grpc_ca_cert: Option<PathBuf>,
    pub trust_profile_url: String,
    pub credential_template_url: String,
    pub organization_url: String,
    pub credential_status_url_template: String,
    pub service_token: Option<String>,
    pub issuance_api_key: Option<String>,
    pub signing_registry_url: String,
    pub signing_registry_api_key: Option<String>,
    pub dependency_timeout: Duration,
    pub workload_server_tls: Option<WorkloadServerTlsFiles>,
    pub managed_owner_channels: Option<crate::ManagedOwnerChannelConfig>,
    pub release_version: String,
    pub build_revision: String,
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PresentationPolicyConfigError {
    #[error("PRESENTATION_POLICY.CONFIGURATION: {name} is required")]
    Missing { name: &'static str },
    #[error("PRESENTATION_POLICY.CONFIGURATION: {name} is invalid")]
    Invalid { name: &'static str },
    #[error("PRESENTATION_POLICY.CONFIGURATION: {name} must contain at least {minimum} bytes")]
    SecretTooShort { name: &'static str, minimum: usize },
    #[error("PRESENTATION_POLICY.CONFIGURATION: {name}_FILE could not be read")]
    SecretFile { name: &'static str },
}

impl PresentationPolicyServiceConfig {
    pub fn from_env() -> Result<Self, PresentationPolicyConfigError> {
        crate::certificate_revocation::snapshot()
            .map_err(|_| invalid(crate::certificate_revocation::FILE_ENV))?;
        Self::from_values(std::env::vars())
    }

    pub fn from_values(
        values: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, PresentationPolicyConfigError> {
        let mut values = values.into_iter().collect::<BTreeMap<_, _>>();
        for name in [
            "GRPC_SERVICE_TOKEN",
            "ISSUANCE_API_KEY",
            "SIGNING_KEYS_INTERNAL_API_KEY",
        ] {
            load_secret(&mut values, name)?;
        }
        let environment = environment(value(&values, "ENVIRONMENT").unwrap_or("development"))?;
        let http_addr = listener(
            &values,
            "PRESENTATION_POLICY_HTTP_ADDR",
            "PRESENTATION_POLICY_SERVICE_PORT",
            8009,
        )?;
        let grpc_addr = listener(
            &values,
            "PRESENTATION_POLICY_GRPC_ADDR",
            "PP_GRPC_PORT",
            9009,
        )?;
        if http_addr == grpc_addr {
            return Err(invalid("PRESENTATION_POLICY_GRPC_ADDR"));
        }
        let database_url = required(&values, "DATABASE_URL")?.replacen(
            "postgresql+asyncpg://",
            "postgresql://",
            1,
        );
        validate_url(&database_url, "DATABASE_URL", &["postgres", "postgresql"])?;
        let database_max_connections = number(
            &values,
            "PRESENTATION_POLICY_DATABASE_MAX_CONNECTIONS",
            20_u32,
        )?;
        if database_max_connections == 0 || database_max_connections > 100 {
            return Err(invalid("PRESENTATION_POLICY_DATABASE_MAX_CONNECTIONS"));
        }
        let marty_organization_id = value(&values, "MARTY_ORG_ID")
            .unwrap_or("00000000-0000-0000-0000-000000000001")
            .parse()
            .map_err(|_| invalid("MARTY_ORG_ID"))?;
        let organization_grpc_target =
            grpc_target(value(&values, "ORG_GRPC_TARGET").unwrap_or("organization:9002"))?;
        let organization_grpc_ca_cert = value(&values, "ORG_GRPC_CA_CERT").map(PathBuf::from);
        if environment.is_deployed() && organization_grpc_ca_cert.is_none() {
            return Err(PresentationPolicyConfigError::Missing {
                name: "ORG_GRPC_CA_CERT",
            });
        }
        if organization_grpc_ca_cert.is_some() && !organization_grpc_target.starts_with("https://")
        {
            return Err(invalid("ORG_GRPC_TARGET"));
        }
        let trust_profile_url = service_url(
            value(&values, "TRUST_PROFILE_SERVICE_URL").unwrap_or("http://trust-profile:8004"),
            "TRUST_PROFILE_SERVICE_URL",
        )?;
        let credential_template_url = service_url(
            value(&values, "CREDENTIAL_TEMPLATE_SERVICE_URL")
                .unwrap_or("http://credential-template:8003"),
            "CREDENTIAL_TEMPLATE_SERVICE_URL",
        )?;
        let organization_url = service_url(
            value(&values, "ORGANIZATION_SERVICE_URL").unwrap_or("http://organization:8002"),
            "ORGANIZATION_SERVICE_URL",
        )?;
        let issuance_url = service_url(
            value(&values, "ISSUANCE_NATIVE_SERVICE_URL")
                .or_else(|| value(&values, "ISSUANCE_SERVICE_URL"))
                .unwrap_or("http://issuance-native:8005"),
            "ISSUANCE_NATIVE_SERVICE_URL",
        )?;
        let credential_status_url_template = value(&values, "MIP_CREDENTIAL_STATUS_URL_TEMPLATE")
            .map(str::to_owned)
            .unwrap_or_else(|| {
                format!("{issuance_url}/v1/issuance/credentials/{{credential_id}}/status")
            });
        validate_status_template(&credential_status_url_template)?;
        let service_token = secret(&values, "GRPC_SERVICE_TOKEN", environment)?;
        let issuance_api_key = if value(&values, "MIP_CREDENTIAL_STATUS_URL_TEMPLATE").is_some() {
            value(&values, "ISSUANCE_API_KEY").map(str::to_owned)
        } else {
            secret(&values, "ISSUANCE_API_KEY", environment)?
        };
        let workload_server_tls = workload_server_tls(&values, environment)?;
        let signing_registry_url = service_url(
            value(&values, "SIGNING_KEYS_SERVICE_URL").unwrap_or("http://signing-keys:8017"),
            "SIGNING_KEYS_SERVICE_URL",
        )?;
        let registry_endpoint =
            Url::parse(&signing_registry_url).map_err(|_| invalid("SIGNING_KEYS_SERVICE_URL"))?;
        if !registry_endpoint.username().is_empty()
            || registry_endpoint.password().is_some()
            || registry_endpoint.query().is_some()
            || registry_endpoint.fragment().is_some()
            || registry_endpoint.path() != "/"
        {
            return Err(invalid("SIGNING_KEYS_SERVICE_URL"));
        }
        // Match the registry owner's 16-byte minimum, including development.
        // Other service secrets retain their independent 32-byte policy.
        let signing_registry_api_key = value(&values, "SIGNING_KEYS_INTERNAL_API_KEY")
            .map(|key| {
                if key.len() < 16 {
                    Err(PresentationPolicyConfigError::SecretTooShort {
                        name: "SIGNING_KEYS_INTERNAL_API_KEY",
                        minimum: 16,
                    })
                } else {
                    Ok(key.to_owned())
                }
            })
            .transpose()?;
        let did_resolution_base_urls = value(&values, "DID_RESOLUTION_BASE_URL")
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        for base in &did_resolution_base_urls {
            let parsed = Url::parse(base).map_err(|_| invalid("DID_RESOLUTION_BASE_URL"))?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(invalid("DID_RESOLUTION_BASE_URL"));
            }
        }
        let did_web_allowed_hosts = value(&values, "DID_WEB_ALLOWED_HOSTS")
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let external_status_fixture_transport = status_fixture_transport(&values, environment)?;
        Ok(Self {
            external_status_fixture_transport,
            did_resolution_base_urls,
            did_web_allowed_hosts,
            environment,
            http_addr,
            grpc_addr,
            database_url,
            database_max_connections,
            marty_organization_id,
            organization_grpc_target,
            organization_grpc_ca_cert,
            trust_profile_url,
            credential_template_url,
            organization_url,
            credential_status_url_template,
            service_token,
            issuance_api_key,
            signing_registry_url,
            signing_registry_api_key,
            dependency_timeout: Duration::from_secs(number(
                &values,
                "PRESENTATION_POLICY_DEPENDENCY_TIMEOUT_SECONDS",
                5_u64,
            )?),
            workload_server_tls,
            managed_owner_channels: crate::ManagedOwnerChannelConfig::from_values(&values)?,
            release_version: value(&values, "MARTY_RELEASE_VERSION")
                .unwrap_or(env!("CARGO_PKG_VERSION"))
                .to_owned(),
            build_revision: value(&values, "MARTY_UI_SHA")
                .unwrap_or("unknown")
                .to_owned(),
        })
    }

    #[must_use]
    pub const fn service_authentication_required(&self) -> bool {
        self.environment.is_deployed()
    }
}

fn status_fixture_transport(
    values: &BTreeMap<String, String>,
    environment: RuntimeEnvironment,
) -> Result<Option<crate::ExternalStatusFixtureTransport>, PresentationPolicyConfigError> {
    match (
        value(values, "PRESENTATION_POLICY_STATUS_FIXTURE_ORIGIN"),
        value(values, "PRESENTATION_POLICY_STATUS_FIXTURE_CA_FILE"),
    ) {
        (None, None) => Ok(None),
        (Some(origin), Some(path)) if !environment.is_deployed() => {
            use std::io::Read;
            let mut pem = Vec::new();
            fs::File::open(path)
                .and_then(|file| file.take(256 * 1024 + 1).read_to_end(&mut pem))
                .map_err(|_| invalid("PRESENTATION_POLICY_STATUS_FIXTURE_CA_FILE"))?;
            Ok(Some(
                crate::ExternalStatusFixtureTransport::new(origin, pem)
                    .map_err(|_| invalid("PRESENTATION_POLICY_STATUS_FIXTURE_ORIGIN"))?,
            ))
        }
        _ => Err(invalid("PRESENTATION_POLICY_STATUS_FIXTURE_ORIGIN")),
    }
}

fn environment(value: &str) -> Result<RuntimeEnvironment, PresentationPolicyConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "development" | "dev" | "local" => Ok(RuntimeEnvironment::Development),
        "test" => Ok(RuntimeEnvironment::Test),
        "beta" => Ok(RuntimeEnvironment::Beta),
        "production" | "prod" => Ok(RuntimeEnvironment::Production),
        _ => Err(invalid("ENVIRONMENT")),
    }
}

fn workload_server_tls(
    values: &BTreeMap<String, String>,
    environment: RuntimeEnvironment,
) -> Result<Option<WorkloadServerTlsFiles>, PresentationPolicyConfigError> {
    const CERT: &str = "GRPC_WORKLOAD_TLS_SERVER_CERT";
    if values.contains_key("GRPC_WORKLOAD_TLS_SERVER_KEY") {
        return Err(invalid("GRPC_WORKLOAD_TLS_SERVER_KEY"));
    }
    let files = WorkloadServerTlsFiles::from_values(
        |name| values.get(name).map(String::as_str),
        marty_service_runtime::TlsIdentityNames::new("GRPC_WORKLOAD_TLS_SERVER"),
        "GRPC_WORKLOAD_TLS_CA_CERT",
        value(values, "GRPC_WORKLOAD_TLS_CA_CERT").is_some(),
        std::time::Duration::from_secs(10),
        64,
    )
    .map_err(|_| invalid(CERT))?;
    if files.is_none() && environment.is_deployed() {
        return Err(PresentationPolicyConfigError::Missing { name: CERT });
    }
    Ok(files)
}

fn secret(
    values: &BTreeMap<String, String>,
    name: &'static str,
    environment: RuntimeEnvironment,
) -> Result<Option<String>, PresentationPolicyConfigError> {
    match value(values, name) {
        Some(value) if value.len() >= MINIMUM_SECRET_BYTES => Ok(Some(value.to_owned())),
        Some(_) => Err(PresentationPolicyConfigError::SecretTooShort {
            name,
            minimum: MINIMUM_SECRET_BYTES,
        }),
        None if environment.is_deployed() => Err(PresentationPolicyConfigError::Missing { name }),
        None => Ok(None),
    }
}

fn listener(
    values: &BTreeMap<String, String>,
    address_name: &'static str,
    port_name: &'static str,
    default_port: u16,
) -> Result<SocketAddr, PresentationPolicyConfigError> {
    if let Some(address) = value(values, address_name) {
        return address.parse().map_err(|_| invalid(address_name));
    }
    Ok(SocketAddr::from((
        [0, 0, 0, 0],
        number(values, port_name, default_port)?,
    )))
}

fn grpc_target(value: &str) -> Result<String, PresentationPolicyConfigError> {
    if value.chars().any(char::is_whitespace) {
        return Err(invalid("ORG_GRPC_TARGET"));
    }
    Ok(if value.contains("://") {
        value.into()
    } else {
        format!("http://{value}")
    })
}

fn service_url(value: &str, name: &'static str) -> Result<String, PresentationPolicyConfigError> {
    validate_url(value, name, &["http", "https"])?;
    Ok(value.trim_end_matches('/').to_owned())
}

fn validate_status_template(value: &str) -> Result<(), PresentationPolicyConfigError> {
    if !value.contains("{credential_id}") {
        return Err(invalid("MIP_CREDENTIAL_STATUS_URL_TEMPLATE"));
    }
    validate_url(
        &value.replace("{credential_id}", "test"),
        "MIP_CREDENTIAL_STATUS_URL_TEMPLATE",
        &["http", "https"],
    )
}

fn validate_url(
    value: &str,
    name: &'static str,
    schemes: &[&str],
) -> Result<(), PresentationPolicyConfigError> {
    let parsed = Url::parse(value).map_err(|_| invalid(name))?;
    if !schemes.contains(&parsed.scheme()) || parsed.host_str().is_none() {
        return Err(invalid(name));
    }
    Ok(())
}

fn number<T>(
    values: &BTreeMap<String, String>,
    name: &'static str,
    default: T,
) -> Result<T, PresentationPolicyConfigError>
where
    T: std::str::FromStr,
{
    config::number_or(value(values, name), default).map_err(|_| invalid(name))
}

fn required(
    values: &BTreeMap<String, String>,
    name: &'static str,
) -> Result<String, PresentationPolicyConfigError> {
    value(values, name)
        .map(str::to_owned)
        .ok_or(PresentationPolicyConfigError::Missing { name })
}

fn value<'a>(values: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    config::trimmed_nonempty(values.get(name).map(String::as_str))
}

fn load_secret(
    values: &mut BTreeMap<String, String>,
    name: &'static str,
) -> Result<(), PresentationPolicyConfigError> {
    if value(values, name).is_some() {
        return Ok(());
    }
    let file_name = format!("{name}_FILE");
    let Some(path) = value(values, &file_name) else {
        return Ok(());
    };
    let secret =
        fs::read_to_string(path).map_err(|_| PresentationPolicyConfigError::SecretFile { name })?;
    if secret.trim().is_empty() {
        return Err(PresentationPolicyConfigError::SecretFile { name });
    }
    values.insert(name.into(), secret.trim().into());
    Ok(())
}

fn invalid(name: &'static str) -> PresentationPolicyConfigError {
    PresentationPolicyConfigError::Invalid { name }
}

#[cfg(test)]
mod fixture_transport_config_tests {
    use super::*;

    #[test]
    fn fixture_exception_is_absent_by_default_and_requires_a_pair() {
        let origin = "PRESENTATION_POLICY_STATUS_FIXTURE_ORIGIN";
        let ca = "PRESENTATION_POLICY_STATUS_FIXTURE_CA_FILE";
        assert!(
            status_fixture_transport(&BTreeMap::new(), RuntimeEnvironment::Development)
                .unwrap()
                .is_none()
        );
        for values in [
            BTreeMap::from([(origin.into(), "https://localhost:8443".into())]),
            BTreeMap::from([(ca.into(), "/not-read.pem".into())]),
        ] {
            assert!(matches!(
                status_fixture_transport(&values, RuntimeEnvironment::Test),
                Err(PresentationPolicyConfigError::Invalid {
                    name: "PRESENTATION_POLICY_STATUS_FIXTURE_ORIGIN"
                })
            ));
        }
        let values = BTreeMap::from([
            (origin.into(), "https://localhost:8443".into()),
            (ca.into(), "/not-read.pem".into()),
        ]);
        for environment in [RuntimeEnvironment::Beta, RuntimeEnvironment::Production] {
            assert!(
                matches!(
                    status_fixture_transport(&values, environment),
                    Err(PresentationPolicyConfigError::Invalid {
                        name: "PRESENTATION_POLICY_STATUS_FIXTURE_ORIGIN"
                    })
                ),
                "deployed modes must reject before reading a CA file"
            );
        }
    }
}
