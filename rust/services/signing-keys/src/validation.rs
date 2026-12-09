//! Canonical signing-service registration validation.

use std::{env, fs};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::domain::{key_purposes, service_capabilities, service_type};
use crate::kms::{self, ProviderRequest};

const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

#[derive(Debug, Clone, Deserialize)]
pub struct ValidationRequest {
    #[serde(flatten)]
    pub service_config: serde_json::Map<String, Value>,
    #[serde(default = "default_live_probe")]
    pub live_probe: bool,
}

fn default_live_probe() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationResult {
    pub ok: bool,
    pub checks: Vec<ValidationCheck>,
    pub validated_at: String,
    pub basis: String,
}

pub async fn validate(request: ValidationRequest) -> ValidationResult {
    let body = Value::Object(request.service_config);
    let requested_type = trimmed(body.get("service_type")).unwrap_or_default();
    if service_type(requested_type).id != requested_type {
        return ValidationResult {
            ok: false,
            checks: vec![ValidationCheck {
                name: "Service type".into(),
                status: "fail".into(),
                detail: "Signing service type is unsupported.".into(),
                source: "baseline".into(),
            }],
            validated_at: marty_service_contracts::utc_timestamp::format_with_offset(
                OffsetDateTime::now_utc(),
            ),
            basis: "configuration".into(),
        };
    }
    let payload = normalize_payload(&body);
    let mut checks = Vec::new();
    append_baseline_checks(&payload, &mut checks);
    append_provider_checks(&payload, &mut checks);

    let can_probe = !checks.iter().any(|check| check.status == "fail");
    if request.live_probe && can_probe {
        if payload["protocol"] == "vault-transit-compatible" {
            validate_custom_transit(&payload, &mut checks).await;
        } else if let Some(validator_url) = validator_url(string(&payload, "provider")) {
            validate_bridge(&payload, &validator_url, &mut checks).await;
        } else {
            validate_provider_adapter(&payload, &mut checks).await;
        }
    }

    ValidationResult {
        ok: !checks.iter().any(|check| check.status == "fail"),
        checks,
        validated_at: marty_service_contracts::utc_timestamp::format_with_offset(
            OffsetDateTime::now_utc(),
        ),
        basis: if request.live_probe && can_probe {
            "live"
        } else {
            "configuration"
        }
        .into(),
    }
}

fn normalize_payload(body: &Value) -> Value {
    let requested_type = trimmed(body.get("service_type")).expect("validated service type");
    let definition = service_type(requested_type);
    let algorithms = dedupe(string_list(body.get("algorithms")));
    let key_purposes = dedupe(string_list(body.get("key_purposes")));
    json!({
        "id": trimmed(body.get("id")).unwrap_or_default(),
        "service_type": definition.id,
        "provider": definition.provider,
        "protocol": definition.protocol,
        "connection_fields": definition.connection_fields,
        "name": trimmed(body.get("name")).unwrap_or_default(),
        "endpoint": trimmed(body.get("endpoint")).unwrap_or_default(),
        "region": trimmed(body.get("region")).unwrap_or_default(),
        "mount": trimmed(body.get("mount")).unwrap_or("transit"),
        "namespace": trimmed(body.get("namespace")).unwrap_or_default(),
        "auth_mode": trimmed(body.get("auth_mode")).unwrap_or_default(),
        "auth_reference": trimmed(body.get("auth_reference")).unwrap_or_default(),
        "ca_cert_file": trimmed(body.get("ca_cert_file")).unwrap_or_default(),
        "key_reference": trimmed(body.get("key_reference")).unwrap_or_default(),
        "key_aliases": dedupe(string_list(body.get("key_aliases"))),
        "algorithms": algorithms,
        "key_purposes": key_purposes,
    })
}

fn append_baseline_checks(payload: &Value, checks: &mut Vec<ValidationCheck>) {
    let auth_mode = string(payload, "auth_mode");
    let auth_reference = string(payload, "auth_reference");
    if auth_mode == "service_token" && kms::validate_transit_auth_config(payload).is_err() {
        add(
            checks,
            "Authentication reference",
            "fail",
            "Mounted OpenBao token is only available to the managed service at its configured endpoint.",
            "baseline",
        );
    } else if requires_auth_reference(auth_mode) && auth_reference.is_empty() {
        add(
            checks,
            "Authentication reference",
            "fail",
            "Provide a credential or secret reference for this auth mode.",
            "baseline",
        );
    } else {
        add(
            checks,
            "Authentication reference",
            "pass",
            "Authentication mode and reference look ready.",
            "baseline",
        );
    }

    if string(payload, "key_reference").is_empty() {
        add(
            checks,
            "Key reference",
            "fail",
            "Key reference is required.",
            "baseline",
        );
    } else {
        add(
            checks,
            "Key reference",
            "pass",
            "Key reference was provided.",
            "baseline",
        );
    }

    let algorithms = string_list(payload.get("algorithms"));
    if algorithms.is_empty() {
        add(
            checks,
            "Algorithm coverage",
            "fail",
            "Select at least one supported signing algorithm.",
            "baseline",
        );
    } else {
        add(
            checks,
            "Algorithm coverage",
            "pass",
            format!("Selected algorithms: {}", algorithms.join(", ")),
            "baseline",
        );
    }

    let purposes = string_list(payload.get("key_purposes"));
    if !purposes.is_empty() {
        let definitions = key_purposes();
        let incompatible = purposes
            .iter()
            .filter(|purpose| {
                !definitions.iter().any(|definition| {
                    definition.id == purpose.as_str()
                        && algorithms.iter().any(|algorithm| {
                            definition.allowed_algorithms.contains(&algorithm.as_str())
                        })
                })
            })
            .collect::<Vec<_>>();
        if incompatible.is_empty() {
            add(
                checks,
                "Key purpose algorithm fit",
                "pass",
                "Selected algorithms are compatible with all declared key purposes.",
                "baseline",
            );
        } else {
            add(
                checks,
                "Key purpose algorithm fit",
                "fail",
                format!(
                    "No selected signing algorithm supports declared key purpose(s) {}.",
                    incompatible
                        .into_iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                "baseline",
            );
        }
    }
}

fn append_provider_checks(payload: &Value, checks: &mut Vec<ValidationCheck>) {
    let provider = string(payload, "provider");
    let service_type_id = string(payload, "service_type");
    let key_reference = string(payload, "key_reference");
    if !key_reference.is_empty() {
        let (valid, pass, fail) = match provider {
            "aws" => (
                kms::aws_key_arn(payload).is_ok(),
                "AWS key reference looks like a valid KMS key ARN.",
                "AWS key reference must be a key ARN in the configured region (arn:partition:kms:region:account:key/<id>).",
            ),
            "azure" => (
                kms::azure_key_path(payload).is_ok(),
                "Azure key reference looks like a Key Vault key identifier.",
                "Azure key reference must name a key in the configured Key Vault or Managed HSM.",
            ),
            "gcp" => (
                kms::gcp_key_version_reference(payload).is_ok(),
                "GCP key reference looks like a Cloud KMS resource path.",
                "GCP key reference must pin projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<v>.",
            ),
            _ => (false, "", ""),
        };
        if !pass.is_empty() {
            if valid {
                add(checks, "Provider key format", "pass", pass, "provider");
            } else {
                add(checks, "Provider key format", "fail", fail, "provider");
            }
        }
    }

    append_provider_auth(payload, checks);
    let algorithms = string_list(payload.get("algorithms"));
    let supported = service_capabilities()
        .into_iter()
        .find(|capability| capability.service_type_id == service_type_id)
        .map(|capability| capability.capabilities.supported_algorithms)
        .unwrap_or_default();
    if !algorithms.is_empty() && !supported.is_empty() {
        let unsupported = algorithms
            .iter()
            .filter(|algorithm| !supported.contains(&algorithm.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        if unsupported.is_empty() {
            add(
                checks,
                "Provider algorithm fit",
                "pass",
                format!(
                    "Selected algorithms are compatible with expected {provider} signer capabilities."
                ),
                "provider",
            );
        } else {
            add(
                checks,
                "Provider algorithm fit",
                "fail",
                format!(
                    "Selected algorithms are not supported by {provider}: {}.",
                    unsupported.join(", ")
                ),
                "provider",
            );
        }
    }
}

fn append_provider_auth(payload: &Value, checks: &mut Vec<ValidationCheck>) {
    let name = match string(payload, "provider") {
        "openbao" | "hashicorp-vault" | "custom" => "Transit",
        "aws" => "AWS",
        "azure" => "Azure",
        "gcp" => "GCP",
        _ => return,
    };
    match kms::validate_service_auth_config(payload) {
        Ok(()) => add(
            checks,
            "Provider auth policy",
            "pass",
            format!("{name} credential configuration matches the selected auth mode."),
            "provider",
        ),
        Err(error) => add(
            checks,
            "Provider auth policy",
            "fail",
            error.to_string(),
            "provider",
        ),
    }
}

async fn validate_provider_adapter(payload: &Value, checks: &mut Vec<ValidationCheck>) {
    match kms::verify(ProviderRequest {
        service_config: payload.clone(),
    })
    .await
    {
        Ok(result) if result.checks.is_empty() => add(
            checks,
            "Provider connectivity",
            if result.ok { "pass" } else { "fail" },
            "Adapter live validation completed.",
            "adapter",
        ),
        Ok(result) => {
            let ok = result.ok;
            for check in result.checks {
                add(
                    checks,
                    &check.name,
                    &check.status,
                    check.detail,
                    &check.source,
                );
            }
            if let Some(error) = result.error {
                add(
                    checks,
                    "Adapter error",
                    if result.ok { "warning" } else { "fail" },
                    error,
                    "adapter",
                );
            }
            if !ok && !checks.iter().any(|check| check.status == "fail") {
                add(
                    checks,
                    "Provider connectivity",
                    "fail",
                    "Provider live validation did not succeed.",
                    "adapter",
                );
            }
        }
        Err(error) => add(
            checks,
            "Provider connectivity",
            "fail",
            format!("Adapter live validation failed unexpectedly: {error}"),
            "adapter",
        ),
    }
    if payload["service_type"] == "aws-kms" && !checks.iter().any(|check| check.status == "fail") {
        validate_aws_public_key(payload, checks).await;
    }
}

async fn validate_aws_public_key(payload: &Value, checks: &mut Vec<ValidationCheck>) {
    // Reuse the canonical read-only adapter: this pins the ARN and parses the
    // public key without creating or importing a key, or producing a signature.
    let public = match kms::public_key_existing(ProviderRequest {
        service_config: payload.clone(),
    })
    .await
    {
        Ok(public) => public,
        Err(error) => {
            add(
                checks,
                "Signing key compatibility",
                "fail",
                error.to_string(),
                "adapter",
            );
            return;
        }
    };
    let algorithms = string_list(payload.get("algorithms"));
    let supported = string_list(public.get("signing_algorithms"));
    let public_algorithm = kms::managed_public_key_algorithm(&public["public_jwk"]);
    let compatible = public["key_usage"] == "SIGN_VERIFY"
        && !algorithms.is_empty()
        && algorithms.iter().all(|algorithm| {
            public_algorithm == Some(algorithm.as_str())
                && kms::aws_signing_algorithm(algorithm)
                    .is_ok_and(|native| supported.iter().any(|value| value == native))
        });
    add(
        checks,
        "Signing key compatibility",
        if compatible { "pass" } else { "fail" },
        if compatible {
            "Public key metadata supports every selected signing algorithm. Runtime signing permission is checked when signing."
        } else {
            "AWS KMS key usage or algorithms do not match the requested signing configuration."
        },
        "adapter",
    );
}

async fn validate_custom_transit(payload: &Value, checks: &mut Vec<ValidationCheck>) {
    if let Err(error) = kms::validate_transit_auth_config(payload) {
        add(
            checks,
            "Provider auth",
            "fail",
            error.to_string(),
            "adapter",
        );
        return;
    }
    let endpoint = string(payload, "endpoint");
    if endpoint.is_empty() {
        add(
            checks,
            "Provider connectivity",
            "fail",
            "Transit endpoint is required for live validation.",
            "live",
        );
        add(
            checks,
            "Signer capability",
            "warning",
            "Skipped signer capability check because provider endpoint is missing.",
            "live",
        );
        return;
    }
    let mount = string(payload, "mount").trim_matches('/');
    let key_reference = string(payload, "key_reference");
    let token = transit_token(payload);
    let namespace = string(payload, "namespace");
    let client = match kms::transit_http_client(payload) {
        Ok(client) => client,
        Err(_) => {
            add(
                checks,
                "Provider connectivity",
                "fail",
                "Transit HTTPS client is unavailable.",
                "live",
            );
            return;
        }
    };
    let mut health = client
        .get(format!("{}/v1/sys/health", endpoint.trim_end_matches('/')))
        .timeout(PROBE_TIMEOUT);
    if !token.is_empty() {
        health = health.header("X-Vault-Token", &token);
    }
    if !namespace.is_empty() {
        health = health.header("X-Vault-Namespace", namespace);
    }
    match health.send().await {
        Ok(response) => {
            let code = response.status().as_u16();
            if [200, 429, 472, 473, 501].contains(&code) {
                add(
                    checks,
                    "Provider connectivity",
                    "pass",
                    "Connected to transit-compatible provider health endpoint.",
                    "live",
                );
            } else {
                add(
                    checks,
                    "Provider connectivity",
                    "fail",
                    format!("Provider health check returned HTTP {code}."),
                    "live",
                );
            }
        }
        Err(error) => {
            add(
                checks,
                "Provider connectivity",
                "fail",
                format!("Unable to reach provider endpoint: {error}"),
                "live",
            );
            add(
                checks,
                "Provider auth",
                "warning",
                "Skipped provider auth check because connectivity failed.",
                "live",
            );
            add(
                checks,
                "Signer capability",
                "warning",
                "Skipped signer capability check because connectivity failed.",
                "live",
            );
            return;
        }
    }

    if token.is_empty() {
        add(
            checks,
            "Provider auth",
            "warning",
            "Live auth validation requires a token-based auth mode or managed service token.",
            "live",
        );
    } else {
        let request = client
            .get(format!(
                "{}/v1/auth/token/lookup-self",
                endpoint.trim_end_matches('/')
            ))
            .timeout(PROBE_TIMEOUT)
            .header("X-Vault-Token", &token);
        let request = if namespace.is_empty() {
            request
        } else {
            request.header("X-Vault-Namespace", namespace)
        };
        let status = request
            .send()
            .await
            .map(|response| response.status().as_u16());
        match status {
            Ok(200) => add(
                checks,
                "Provider auth",
                "pass",
                "Token authentication validated against provider.",
                "live",
            ),
            Ok(code) => add(
                checks,
                "Provider auth",
                "fail",
                format!("Provider rejected token authentication (HTTP {code})."),
                "live",
            ),
            Err(error) => add(
                checks,
                "Provider auth",
                "fail",
                format!("Provider auth check failed: {error}"),
                "live",
            ),
        }
    }

    if key_reference.is_empty() {
        add(
            checks,
            "Signer capability",
            "fail",
            "Key reference is required to verify signing capability.",
            "live",
        );
        return;
    }
    let request = client
        .post(format!(
            "{}/v1/{mount}/sign/{key_reference}",
            endpoint.trim_end_matches('/')
        ))
        .timeout(PROBE_TIMEOUT)
        .json(&json!({"input": "dGVzdA=="}));
    let request = if token.is_empty() {
        request
    } else {
        request.header("X-Vault-Token", &token)
    };
    let request = if namespace.is_empty() {
        request
    } else {
        request.header("X-Vault-Namespace", namespace)
    };
    let response = request.send().await;
    match response {
        Ok(response) if response.status().is_success() => {
            let has_signature = kms::bounded_provider_json(response, kms::MAX_PROVIDER_JSON_BYTES)
                .await
                .ok()
                .and_then(|value| {
                    value
                        .pointer("/data/signature")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .is_some_and(|value| !value.is_empty());
            add(
                checks,
                "Signer capability",
                if has_signature { "pass" } else { "fail" },
                if has_signature {
                    "Provider signed a test payload with the requested key reference."
                } else {
                    "Provider responded but did not return a signature payload."
                },
                "live",
            );
        }
        Ok(response) if response.status().as_u16() == 404 => add(
            checks,
            "Signer capability",
            "fail",
            "Provider could not find the referenced signing key.",
            "live",
        ),
        Ok(response) if matches!(response.status().as_u16(), 401 | 403) => add(
            checks,
            "Signer capability",
            "fail",
            "Provider denied signing operation for the configured identity.",
            "live",
        ),
        Ok(response) => add(
            checks,
            "Signer capability",
            "fail",
            format!(
                "Provider sign check returned HTTP {}.",
                response.status().as_u16()
            ),
            "live",
        ),
        Err(error) => add(
            checks,
            "Signer capability",
            "fail",
            format!("Provider sign check failed: {error}"),
            "live",
        ),
    }
}

async fn validate_bridge(payload: &Value, validator_url: &str, checks: &mut Vec<ValidationCheck>) {
    let Some(client) = provider_client(checks) else {
        return;
    };
    let auth_reference = string(payload, "auth_reference");
    let mut health_request = client
        .get(format!("{}/health", validator_url.trim_end_matches('/')))
        .timeout(PROBE_TIMEOUT)
        .header("Accept", "application/json");
    if !auth_reference.is_empty() {
        health_request = health_request.header("X-Auth-Reference", auth_reference);
    }
    let health = match health_request.send().await {
        Ok(response) => response,
        Err(error) => {
            add(
                checks,
                "Provider connectivity",
                "fail",
                format!("Could not reach provider validator bridge: {error}"),
                "live",
            );
            add(
                checks,
                "Provider auth",
                "warning",
                "Skipped provider auth check because validator probe failed.",
                "live",
            );
            add(
                checks,
                "Signer capability",
                "warning",
                "Skipped signer capability check because validator probe failed.",
                "live",
            );
            return;
        }
    };
    if health.status().as_u16() != 200 {
        let detail = format!(
            "Validator health probe returned HTTP {}.",
            health.status().as_u16()
        );
        append_bridge_failure(checks, &detail);
        return;
    }
    let validation_payload = json!({
        "service_type": payload.get("service_type"),
        "provider": payload.get("provider"),
        "region": payload.get("region"),
        "endpoint": payload.get("endpoint"),
        "auth_mode": payload.get("auth_mode"),
        "auth_reference": auth_reference,
        "key_reference": payload.get("key_reference"),
        "algorithms": payload.get("algorithms"),
    });
    let mut request = client
        .post(format!(
            "{}/v1/signing/validate",
            validator_url.trim_end_matches('/')
        ))
        .timeout(PROBE_TIMEOUT)
        .header("Accept", "application/json")
        .json(&validation_payload);
    if !auth_reference.is_empty() {
        request = request.header("X-Auth-Reference", auth_reference);
    }
    match request.send().await {
        Ok(response) if response.status().as_u16() == 200 => {
            let body = kms::bounded_provider_json(response, kms::MAX_PROVIDER_JSON_BYTES)
                .await
                .unwrap_or_default();
            if body.get("ok").and_then(Value::as_bool) == Some(true) {
                add(
                    checks,
                    "Provider connectivity",
                    "pass",
                    "Connected to provider validator bridge.",
                    "live",
                );
                add(
                    checks,
                    "Provider auth",
                    "pass",
                    "Validator bridge reported provider authentication success.",
                    "live",
                );
                add(
                    checks,
                    "Signer capability",
                    "pass",
                    "Validator bridge completed a remote sign-capability probe.",
                    "live",
                );
            } else {
                append_bridge_failure(checks, "Validator returned a non-success response payload.");
            }
        }
        Ok(response) => append_bridge_failure(
            checks,
            &format!(
                "Validator sign-capability probe returned HTTP {}.",
                response.status().as_u16()
            ),
        ),
        Err(error) => append_bridge_failure(
            checks,
            &format!("Could not reach provider validator bridge: {error}"),
        ),
    }
}

fn append_bridge_failure(checks: &mut Vec<ValidationCheck>, detail: &str) {
    add(
        checks,
        "Provider connectivity",
        "fail",
        "Provider validator bridge is reachable but validation did not succeed.",
        "live",
    );
    add(checks, "Provider auth", "warning", detail, "live");
    add(checks, "Signer capability", "warning", detail, "live");
}

fn validator_url(provider: &str) -> Option<String> {
    let name = match provider {
        // AWS registration must inspect the pinned key through the same native
        // adapter and workload identity that runtime operations will use.
        "azure" => "AZURE_KEY_VAULT_VALIDATOR_URL",
        "gcp" => "GCP_CLOUD_KMS_VALIDATOR_URL",
        _ => return None,
    };
    env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn transit_token(payload: &Value) -> String {
    match string(payload, "auth_mode") {
        "service_token" if kms::validate_transit_auth_config(payload).is_ok() => {
            secret_value("BAO_TOKEN")
                .or_else(|| secret_value("OPENBAO_SERVICE_TOKEN"))
                .unwrap_or_default()
        }
        "token" => string(payload, "auth_reference").to_string(),
        _ => String::new(),
    }
}

fn secret_value(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let path = env::var(format!("{name}_FILE")).ok()?;
            fs::read_to_string(path)
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
}

fn provider_client(checks: &mut Vec<ValidationCheck>) -> Option<Client> {
    match kms::provider_http_client() {
        Ok(client) => Some(client),
        Err(_) => {
            add(
                checks,
                "Provider connectivity",
                "fail",
                "KMS HTTP client is unavailable.",
                "live",
            );
            None
        }
    }
}

fn add(
    checks: &mut Vec<ValidationCheck>,
    name: &str,
    status: &str,
    detail: impl Into<String>,
    source: &str,
) {
    checks.push(ValidationCheck {
        name: name.to_string(),
        status: status.to_string(),
        detail: detail.into(),
        source: source.to_string(),
    });
}

fn requires_auth_reference(mode: &str) -> bool {
    matches!(
        mode,
        "token"
            | "approle"
            | "access_key"
            | "client_secret"
            | "certificate"
            | "service_account"
            | "api_key"
    )
}

fn trimmed(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn string<'a>(value: &'a Value, name: &str) -> &'a str {
    value.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

fn dedupe(values: Vec<String>) -> Vec<String> {
    let mut result = Vec::new();
    for value in values {
        if !result.contains(&value) {
            result.push(value);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn malformed_provider_configuration_fails_closed() {
        let result = validate(ValidationRequest {
            service_config: serde_json::Map::from_iter([(
                "service_type".into(),
                Value::String("aws-kms".into()),
            )]),
            live_probe: false,
        })
        .await;
        assert!(!result.ok);
        assert!(result
            .checks
            .iter()
            .any(|check| check.name == "Key reference" && check.status == "fail"));
        assert!(result
            .checks
            .iter()
            .any(|check| check.name == "Algorithm coverage" && check.status == "fail"));
    }

    #[tokio::test]
    async fn external_transit_validation_rejects_mounted_token_even_without_live_probe() {
        let config = json!({
            "service_type": "openbao-transit",
            "auth_mode": "service_token",
            "endpoint": "https://external.example",
            "key_reference": "signer",
            "algorithms": ["ES256"]
        });
        let result = validate(ValidationRequest {
            service_config: config.as_object().unwrap().clone(),
            live_probe: false,
        })
        .await;
        assert!(!result.ok);
        assert!(result
            .checks
            .iter()
            .any(|check| { check.name == "Authentication reference" && check.status == "fail" }));
    }

    #[tokio::test]
    async fn unsupported_transit_auth_does_not_pass_registration_preflight() {
        let config = json!({
            "service_type": "custom-transit-compatible",
            "auth_mode": "mtls",
            "key_reference": "signer",
            "algorithms": ["ES256"]
        });
        let result = validate(ValidationRequest {
            service_config: config.as_object().unwrap().clone(),
            live_probe: false,
        })
        .await;
        assert!(!result.ok);
        assert!(result
            .checks
            .iter()
            .any(|check| { check.name == "Provider auth policy" && check.status == "fail" }));
    }

    #[tokio::test]
    async fn unknown_service_type_fails_before_any_provider_probe() {
        let config = json!({
            "service_type": "not-a-kms",
            "auth_mode": "token",
            "auth_reference": "tenant-token",
            "endpoint": "https://external.example"
        });
        let result = validate(ValidationRequest {
            service_config: config.as_object().unwrap().clone(),
            live_probe: true,
        })
        .await;
        assert!(!result.ok);
        assert_eq!(result.checks.len(), 1);
        assert_eq!(result.checks[0].name, "Service type");
    }

    #[tokio::test]
    async fn aws_validation_rejects_auth_mode_reference_mismatch() {
        for (mode, reference) in [
            ("access_key", "opaque-reference-only"),
            ("assume_role", r#"{"role_arn":"not-an-arn"}"#),
            ("iam_role", "unexpected-credential"),
        ] {
            let config = json!({
                "service_type": "aws-kms",
                "auth_mode": mode,
                "auth_reference": reference,
                "key_reference": "arn:aws:kms:us-east-1:111122223333:key/test",
                "algorithms": ["ES256"]
            });
            let result = validate(ValidationRequest {
                service_config: config.as_object().unwrap().clone(),
                live_probe: false,
            })
            .await;
            assert!(!result.ok, "{mode} must fail");
            assert!(result
                .checks
                .iter()
                .any(|check| { check.name == "Provider auth policy" && check.status == "fail" }));
        }
    }

    #[tokio::test]
    async fn azure_validation_rejects_literal_tokens_and_local_certificate_keys() {
        for (mode, reference) in [
            ("managed_identity", "literal-bearer-token"),
            ("client_secret", "literal-bearer-token"),
            ("certificate", r#"{"private_key":"local-key"}"#),
        ] {
            let config = json!({
                "service_type": "azure-key-vault",
                "auth_mode": mode,
                "auth_reference": reference,
                "key_reference": "https://vault.azure.net/keys/test",
                "algorithms": ["ES256"]
            });
            let result = validate(ValidationRequest {
                service_config: config.as_object().unwrap().clone(),
                live_probe: false,
            })
            .await;
            assert!(!result.ok, "{mode} must fail");
            assert!(result
                .checks
                .iter()
                .any(|check| { check.name == "Provider auth policy" && check.status == "fail" }));
        }
    }

    #[tokio::test]
    async fn azure_validation_accepts_vault_uri_and_rejects_cross_vault_key() {
        let config = json!({
            "service_type": "azure-key-vault",
            "endpoint": "https://issuer.vault.azure.net",
            "auth_mode": "managed_identity",
            "key_reference": "https://issuer.vault.azure.net/keys/signing-key/version-1",
            "algorithms": ["ES256"]
        });
        let accepted = validate(ValidationRequest {
            service_config: config.as_object().unwrap().clone(),
            live_probe: false,
        })
        .await;
        assert!(accepted.ok);
        let mut cross_vault = config;
        cross_vault["key_reference"] = json!("https://other.vault.azure.net/keys/signing-key");
        let rejected = validate(ValidationRequest {
            service_config: cross_vault.as_object().unwrap().clone(),
            live_probe: false,
        })
        .await;
        assert!(!rejected.ok);
        assert!(rejected
            .checks
            .iter()
            .any(|check| check.name == "Provider key format" && check.status == "fail"));
    }

    #[tokio::test]
    async fn gcp_validation_rejects_bearer_and_service_account_private_key() {
        for (mode, reference) in [
            ("workload_identity", "literal-bearer-token"),
            ("service_account", r#"{"private_key":"local-key"}"#),
            ("service_account", r#"{"email":"not-a-service-account"}"#),
        ] {
            let config = json!({
                "service_type": "gcp-cloud-kms",
                "auth_mode": mode,
                "auth_reference": reference,
                "key_reference": "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
                "algorithms": ["ES256"]
            });
            let result = validate(ValidationRequest {
                service_config: config.as_object().unwrap().clone(),
                live_probe: false,
            })
            .await;
            assert!(!result.ok, "{mode} must fail");
            assert!(result
                .checks
                .iter()
                .any(|check| { check.name == "Provider auth policy" && check.status == "fail" }));
        }
    }
}
