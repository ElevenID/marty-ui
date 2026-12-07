use std::collections::BTreeMap;

use marty_auth::{is_rate_limited_auth_path, AuthDependency, AuthRuntime, AuthServiceConfig};
use mmf_platform::{GrpcTransportSecurity, GrpcTrustMode};
use serde_json::Value;

fn baseline(environment: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::from([
        ("ENVIRONMENT".into(), environment.into()),
        ("KEYCLOAK_REALM".into(), "marty".into()),
        ("DATABASE_URL".into(), "postgresql://db/auth".into()),
        ("REDIS_URL".into(), "redis://redis:6379/0".into()),
        ("UI_BASE_URL".into(), "https://elevenidllc.com".into()),
        (
            "UI_ALLOWED_ORIGINS".into(),
            "https://beta.elevenidllc.com".into(),
        ),
        ("CREDENTIAL_LOGIN_ORGANIZATION_ID".into(), "org-1".into()),
        ("FLOW_WEBHOOK_SECRET".into(), "s".repeat(32)),
        ("GRPC_SERVICE_TOKEN".into(), "g".repeat(32)),
        ("ALLOW_PLAINTEXT_GRPC".into(), "false".into()),
    ]);
    if environment == "beta" {
        values.extend(remote_tls_values());
        values.insert("FLOW_GRPC_TARGET".into(), "https://flow:9011".into());
        values.insert("ORG_GRPC_TARGET".into(), "https://organization:9002".into());
        values.insert("ES_GRPC_TARGET".into(), "https://event-stream:9015".into());
    }
    values
}

fn remote_tls_values() -> Vec<(String, String)> {
    [
        ("GRPC_WORKLOAD_TLS_CA_CERT", "/secrets/ca.pem"),
        ("GRPC_WORKLOAD_TLS_CLIENT_CERT", "/secrets/client.pem"),
        ("GRPC_WORKLOAD_TLS_CLIENT_KMS_ADDR", "https://bao:8200"),
        (
            "GRPC_WORKLOAD_TLS_CLIENT_KMS_CA_CERT",
            "/secrets/bao-ca.pem",
        ),
        (
            "GRPC_WORKLOAD_TLS_CLIENT_KMS_TOKEN_FILE",
            "/secrets/client-token",
        ),
        ("GRPC_WORKLOAD_TLS_CLIENT_KMS_KEY_NAME", "auth-client"),
        ("GRPC_WORKLOAD_TLS_CLIENT_KMS_KEY_VERSION", "1"),
        ("GRPC_WORKLOAD_TLS_SERVER_CERT", "/secrets/server.pem"),
        ("GRPC_WORKLOAD_TLS_SERVER_KMS_ADDR", "https://bao:8200"),
        (
            "GRPC_WORKLOAD_TLS_SERVER_KMS_CA_CERT",
            "/secrets/bao-ca.pem",
        ),
        (
            "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE",
            "/secrets/server-token",
        ),
        ("GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_NAME", "auth-server"),
        ("GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_VERSION", "1"),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value.into()))
    .collect()
}

fn contract() -> Value {
    serde_json::from_str(include_str!(
        "../../../../contracts/auth-executable-behavior.json"
    ))
    .unwrap()
}

#[test]
fn aws_workload_tls_preserves_both_roles_and_rejects_mixed_or_missing_identity() {
    let mut values = baseline("beta");
    let arn = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012";
    for role in ["CLIENT", "SERVER"] {
        let prefix = format!("GRPC_WORKLOAD_TLS_{role}");
        for suffix in ["ADDR", "CA_CERT", "TOKEN_FILE", "KEY_NAME", "KEY_VERSION"] {
            values.remove(&format!("{prefix}_KMS_{suffix}"));
        }
        for (suffix, value) in [
            ("PROVIDER", "aws-kms"),
            ("REGION", "us-east-1"),
            ("KEY_ARN", arn),
        ] {
            values.insert(format!("{prefix}_KMS_{suffix}"), value.into());
        }
    }
    let config = AuthServiceConfig::from_values(values.clone()).unwrap();
    for tls in [
        config.workload_client_tls.unwrap(),
        config.workload_server_tls.unwrap(),
    ] {
        assert_eq!(tls.ca_certificate.to_str(), Some("/secrets/ca.pem"));
        let marty_service_runtime::RemoteTlsIdentityFiles::AwsKms(identity) = tls.identity else {
            panic!("configured AWS identity must reach runtime");
        };
        assert_eq!(identity.key_arn, arn);
        assert!(identity.kms.endpoint.is_none());
    }
    for field in [
        "GRPC_WORKLOAD_TLS_CLIENT_KMS_TOKEN_FILE",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_ADDR",
    ] {
        let mut mixed = values.clone();
        mixed.insert(field.into(), "leftover-openbao".into());
        assert!(AuthServiceConfig::from_values(mixed).is_err(), "{field}");
    }
    values.remove("GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_ARN");
    assert!(AuthServiceConfig::from_values(values).is_err());
}

#[test]
fn complete_beta_configuration_is_normalized_without_hidden_fallbacks() {
    let config = AuthServiceConfig::from_values(baseline("beta")).unwrap();
    assert_eq!(config.http_addr.to_string(), "0.0.0.0:8001");
    assert_eq!(config.grpc_addr.to_string(), "0.0.0.0:9001");
    assert_eq!(config.flow_grpc_target, "https://flow:9011");
    assert_eq!(config.credential_login_application_id, "credential-login");
    assert_eq!(config.credential_login_organization_id, "org-1");
    assert_eq!(config.organization_grpc_target, "https://organization:9002");
    assert_eq!(config.event_stream_grpc_target, "https://event-stream:9015");
    assert_eq!(config.grpc_service_token, "g".repeat(32));
    assert_eq!(config.oidc.issuer_url, "http://localhost:8180/realms/marty");
    assert_eq!(
        config.oidc.redirect_uri,
        "https://elevenidllc.com/v1/auth/callback"
    );
    assert_eq!(config.session_ttl_seconds, 86_400);
    assert_eq!(config.cookie.name, "sessionId");
}

#[test]
fn credential_login_always_uses_a_trusted_application_binding() {
    let values = baseline("beta");
    let config = AuthServiceConfig::from_values(values.clone()).unwrap();
    assert_eq!(config.credential_login_application_id, "credential-login");
    for application in ["tenant-login", "login_2.test", "a"] {
        let mut changed = values.clone();
        changed.insert("CREDENTIAL_LOGIN_APPLICATION_ID".into(), application.into());
        assert_eq!(
            AuthServiceConfig::from_values(changed)
                .unwrap()
                .credential_login_application_id,
            application
        );
    }
    for invalid in [
        "",
        "../login",
        "login/other",
        " login",
        "login?org=other",
        "Login",
        "é",
    ] {
        let mut changed = values.clone();
        changed.insert("CREDENTIAL_LOGIN_APPLICATION_ID".into(), invalid.into());
        assert!(
            AuthServiceConfig::from_values(changed).is_err(),
            "{invalid}"
        );
    }
    let mut long = values;
    long.insert("CREDENTIAL_LOGIN_APPLICATION_ID".into(), "a".repeat(65));
    assert!(AuthServiceConfig::from_values(long).is_err());
}

#[test]
fn every_retired_static_login_setting_rejects_even_blank_or_false_values() {
    for name in marty_auth::RETIRED_CREDENTIAL_LOGIN_SETTINGS {
        for value in ["", "false", "managed", "legacy_static", "old-selection"] {
            let mut values = baseline("beta");
            values.insert(name.into(), value.into());
            let error = AuthServiceConfig::from_values(values)
                .unwrap_err()
                .to_string();
            assert!(error.contains(name), "{name}={value}: {error}");
            assert!(error.contains("remove") && error.contains("application binding"));
        }
    }
}

#[test]
fn credential_login_organization_is_explicit_or_trusted_marty_default_and_never_inferred() {
    let mut values = baseline("beta");
    values.insert("MARTY_ORG_ID".into(), "trusted-default".into());
    assert_eq!(
        AuthServiceConfig::from_values(values.clone())
            .unwrap()
            .credential_login_organization_id,
        "org-1"
    );
    values.remove("CREDENTIAL_LOGIN_ORGANIZATION_ID");
    assert_eq!(
        AuthServiceConfig::from_values(values.clone())
            .unwrap()
            .credential_login_organization_id,
        "trusted-default"
    );
    values.insert("CREDENTIAL_LOGIN_ORGANIZATION_ID".into(), " ".into());
    assert!(AuthServiceConfig::from_values(values.clone()).is_err());
    values.remove("CREDENTIAL_LOGIN_ORGANIZATION_ID");
    values.remove("MARTY_ORG_ID");
    assert!(AuthServiceConfig::from_values(values).is_err());
}

#[test]
fn static_console_startup_keeps_ui_and_api_callback_separate() {
    let mut values = baseline("beta");
    values.insert("UI_BASE_URL".into(), "https://console.example".into());
    values.insert(
        "AUTH_PUBLIC_API_ORIGIN".into(),
        "https://api.example".into(),
    );
    let config = AuthServiceConfig::from_values(values).unwrap();
    assert_eq!(config.ui_origins.primary(), "https://console.example");
    assert_eq!(
        config.oidc.redirect_uri,
        "https://api.example/v1/auth/callback"
    );
    assert_eq!(
        config
            .ui_origins
            .oidc_callback_url(config.ui_origins.primary()),
        config.oidc.redirect_uri
    );
}

#[test]
fn oidc_login_uses_only_trusted_organization_application_and_keycloak_client() {
    let mut values = baseline("development");
    let config = AuthServiceConfig::from_values(values.clone()).unwrap();
    assert_eq!(config.authentication_context.organization_id, "org-1");
    assert_eq!(config.authentication_context.application_id, "oidc-login");
    assert_eq!(config.authentication_context.client_id, "marty-ui");
    values.insert("AUTH_ORGANIZATION_ID".into(), "managed-org".into());
    values.insert("AUTH_APPLICATION_ID".into(), "console-login".into());
    let config = AuthServiceConfig::from_values(values.clone()).unwrap();
    assert_eq!(config.authentication_context.organization_id, "managed-org");
    assert_eq!(
        config.authentication_context.application_id,
        "console-login"
    );
    for application in ["", "../login", "Login", "login?org=other"] {
        values.insert("AUTH_APPLICATION_ID".into(), application.into());
        assert!(AuthServiceConfig::from_values(values.clone()).is_err());
    }
}

#[test]
fn retired_external_native_and_token_exchange_paths_require_explicit_migration() {
    for (name, value) in [
        ("OIDC_PROVIDER_MODE", "external"),
        ("OIDC_NATIVE_PROOF_MODE", "supabase_totp"),
        ("SUPABASE_AUTH_UI_ORIGIN", "https://authorization.example"),
        ("SUPABASE_PUBLISHABLE_KEY", "synthetic-public-key"),
        ("OIDC_USERINFO_MODE", "fallback"),
        ("OIDC_TRUSTED_ENDPOINT_ORIGINS", "https://foreign.example"),
        ("KEYCLOAK_TOKEN_EXCHANGE_ENABLED", "true"),
    ] {
        let mut values = baseline("development");
        values.insert(name.into(), value.into());
        let error = AuthServiceConfig::from_values(values)
            .unwrap_err()
            .to_string();
        assert!(error.contains("Flow"), "{name}: {error}");
    }
}

#[test]
fn retired_admin_enrollment_credentials_are_not_accepted_by_auth() {
    for name in [
        "KEYCLOAK_ADMIN_URL",
        "MARTY_API_CLIENT_ID",
        "MARTY_API_CLIENT_SECRET",
    ] {
        let mut values = baseline("development");
        values.insert(name.into(), "retired-admin-config".into());
        let error = AuthServiceConfig::from_values(values)
            .unwrap_err()
            .to_string();
        assert!(error.contains("Admin/email enrollment integration is retired"));
        assert!(!error.contains("retired-admin-config"));
    }
}

#[test]
fn passkey_enrollment_is_opt_in_and_owned_only_by_managed_keycloak() {
    let mut values = baseline("development");
    assert!(
        !AuthServiceConfig::from_values(values.clone())
            .unwrap()
            .passkeys_enabled
    );
    values.insert("KEYCLOAK_PASSKEYS_ENABLED".into(), "true".into());
    assert!(
        AuthServiceConfig::from_values(values)
            .unwrap()
            .passkeys_enabled
    );
}

#[test]
fn required_settings_secrets_and_production_transport_fail_closed() {
    let expected = contract()["required_configuration"]
        .as_array()
        .unwrap()
        .clone();
    for name in expected {
        let name = name.as_str().unwrap();
        let mut values = baseline("beta");
        values.remove(name);
        assert!(AuthServiceConfig::from_values(values).is_err(), "{name}");
    }
    let mut short_secret = baseline("beta");
    short_secret.insert("FLOW_WEBHOOK_SECRET".into(), "short".into());
    assert!(AuthServiceConfig::from_values(short_secret).is_err());

    let mut short_service_token = baseline("beta");
    short_service_token.insert("GRPC_SERVICE_TOKEN".into(), "short".into());
    assert!(AuthServiceConfig::from_values(short_service_token).is_err());

    let mut invalid_service_token = baseline("beta");
    invalid_service_token.insert(
        "GRPC_SERVICE_TOKEN".into(),
        format!("{}\n{}", "g".repeat(16), "g".repeat(16)),
    );
    assert!(AuthServiceConfig::from_values(invalid_service_token).is_err());

    let mut production = baseline("production");
    production.remove("ALLOW_PLAINTEXT_GRPC");
    assert!(AuthServiceConfig::from_values(production).is_err());

    let mut production = baseline("production");
    production.remove("ALLOW_PLAINTEXT_GRPC");
    production.insert("FLOW_GRPC_TARGET".into(), "https://flow:9011".into());
    production.insert("ORG_GRPC_TARGET".into(), "https://organization:9002".into());
    production.insert("ES_GRPC_TARGET".into(), "https://event-stream:9015".into());
    production.extend(remote_tls_values());
    assert!(AuthServiceConfig::from_values(production).is_ok());

    let mut partial = baseline("beta");
    partial.remove("GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE");
    assert!(AuthServiceConfig::from_values(partial).is_err());

    let mut outbound_only = baseline("beta");
    outbound_only.retain(|name, _| !name.starts_with("GRPC_WORKLOAD_TLS_"));
    outbound_only.extend(remote_tls_values().into_iter().filter(|(name, _)| {
        name == "GRPC_WORKLOAD_TLS_CA_CERT" || name.starts_with("GRPC_WORKLOAD_TLS_CLIENT_")
    }));
    assert!(AuthServiceConfig::from_values(outbound_only.clone()).is_err());
    for (name, value) in remote_tls_values() {
        outbound_only.insert(name, value);
    }
    assert!(AuthServiceConfig::from_values(outbound_only).is_ok());
}

#[test]
fn retired_tls_private_key_files_are_rejected() {
    for name in [
        "GRPC_WORKLOAD_TLS_CLIENT_KEY",
        "GRPC_WORKLOAD_TLS_SERVER_KEY",
    ] {
        let mut values = baseline("production");
        values.extend(remote_tls_values());
        values.insert(name.into(), "/secrets/retired-key".into());
        assert!(AuthServiceConfig::from_values(values).is_err(), "{name}");
    }
}

#[test]
fn mmf_runtime_requires_every_declared_dependency_before_activation() {
    let behavior = contract();
    let config = AuthServiceConfig::from_values(baseline("beta")).unwrap();
    let runtime = AuthRuntime::new(&config).unwrap();
    assert!(!runtime.state().readiness().unwrap().ready);
    assert!(runtime.activate().is_err());
    let actual = AuthDependency::all()
        .map(|dependency| dependency.name())
        .collect::<Vec<_>>();
    let expected = behavior["required_runtime_components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
    for dependency in AuthDependency::all() {
        runtime.mark_healthy(dependency).unwrap();
    }
    runtime.activate().unwrap();
    assert!(runtime.state().readiness().unwrap().ready);
    runtime.drain().unwrap();
    assert!(!runtime.state().readiness().unwrap().ready);
    runtime.stop().unwrap();
    assert!(!behavior["python_fallback"].as_bool().unwrap());
    assert!(!behavior["deployment_during_slice"].as_bool().unwrap());
}

#[test]
fn unauthenticated_rate_limit_paths_match_the_language_neutral_contract() {
    let rate_limit = &contract()["rate_limit"];
    for path in rate_limit["limited_paths"].as_array().unwrap() {
        assert!(is_rate_limited_auth_path(path.as_str().unwrap()));
    }
    for path in rate_limit["excluded_paths"].as_array().unwrap() {
        assert!(!is_rate_limited_auth_path(path.as_str().unwrap()));
    }
    assert_eq!(rate_limit["backend_failure_status"], 503);
    assert_eq!(rate_limit["limit_status"], 429);
}

#[test]
fn outbound_grpc_security_is_selected_by_the_shared_mmf_factory() {
    let plaintext = marty_auth::workload_channel_factory("http://flow:9011").unwrap();
    assert_eq!(
        plaintext.config().security,
        GrpcTransportSecurity::Plaintext
    );
    assert_eq!(plaintext.config().trust, GrpcTrustMode::NativeRoots);

    let server_tls = marty_auth::workload_channel_factory("https://flow.example:9011").unwrap();
    assert_eq!(
        server_tls.config().security,
        GrpcTransportSecurity::ServerTls
    );
    assert_eq!(server_tls.config().trust, GrpcTrustMode::NativeRoots);
}

#[test]
fn managed_supabase_registration_needs_no_keycloak_and_requires_assurance_and_workload_tls() {
    let mut values = baseline("beta");
    values.remove("KEYCLOAK_REALM");
    values.extend(
        [
            ("OIDC_PROVIDER_MODE", "managed_external"),
            (
                "OIDC_ISSUER_URL",
                "https://project.supabase.invalid/auth/v1",
            ),
            ("OIDC_CLIENT_ID", "11111111-1111-4111-8111-111111111111"),
            ("OIDC_TOKEN_ENDPOINT_AUTH_METHOD", "none"),
            ("OIDC_ALLOWED_ALGORITHMS", "ES256"),
            ("OIDC_PROMPT", "login"),
            ("OIDC_MAX_AGE_SECONDS", "0"),
            ("OIDC_NATIVE_PROOF_MODE", "supabase_totp"),
            (
                "SUPABASE_AUTH_UI_ORIGIN",
                "https://authorization.example.invalid",
            ),
            (
                "SUPABASE_PUBLISHABLE_KEY",
                "sb_publishable_synthetic_test_key_only",
            ),
            ("AUTH_PUBLIC_API_ORIGIN", "https://api.example.invalid"),
            (
                "AUTH_ORGANIZATION_ID",
                "22222222-2222-4222-8222-222222222222",
            ),
            ("AUTH_APPLICATION_ID", "oidc-login"),
            ("ORG_GRPC_TARGET", "https://organization:19002"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    );
    let config = AuthServiceConfig::from_values(values.clone()).unwrap();
    assert!(config.supabase_native.is_some());
    assert_eq!(
        config.oidc.external_issuer_url,
        "https://project.supabase.invalid/auth/v1"
    );
    assert!(!config.passkeys_enabled);
    assert_eq!(
        config.organization_grpc_target,
        "https://organization:19002"
    );
    let mut missing_org_target = values.clone();
    missing_org_target.remove("ORG_GRPC_TARGET");
    assert!(AuthServiceConfig::from_values(missing_org_target).is_err());
    for (name, bad) in [
        ("OIDC_PROVIDER_MODE", "external"),
        ("OIDC_NATIVE_PROOF_MODE", "disabled"),
        ("OIDC_ALLOWED_ALGORITHMS", "RS256"),
        ("OIDC_MAX_AGE_SECONDS", "omit"),
        (
            "SUPABASE_AUTH_UI_ORIGIN",
            "https://authorization.example.invalid/path",
        ),
        ("SUPABASE_PUBLISHABLE_KEY", "sb_secret_synthetic"),
        ("ALLOW_PLAINTEXT_GRPC", "true"),
        ("FLOW_GRPC_TARGET", "http://flow:9011"),
        ("ORG_GRPC_TARGET", "http://organization:19002"),
        ("KEYCLOAK_PASSKEYS_ENABLED", "true"),
        ("COOKIE_SAMESITE", "strict"),
    ] {
        let mut invalid = values.clone();
        invalid.insert(name.into(), bad.into());
        assert!(AuthServiceConfig::from_values(invalid).is_err(), "{name}");
    }
}
