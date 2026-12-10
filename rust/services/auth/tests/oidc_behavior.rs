use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use axum::http::{header, Method, Response};
use marty_auth::{
    KeycloakOidcProvider, OidcAuthorizationRequest, OidcCodeExchange, OidcConfig, OidcHttpClient,
    OidcLogoutRequest, OidcProvider, PortError,
};
use serde_json::{json, Value};
use url::Url;

#[derive(Default)]
struct FakeHttp {
    discovery: Mutex<Option<Value>>,
    jwks: Mutex<VecDeque<Value>>,
    post_response: Mutex<Option<Value>>,
    raw_post_response: Mutex<Option<(u16, Vec<u8>)>>,
    post_error: Mutex<Option<PortError>>,
    get_urls: Mutex<Vec<String>>,
    posted_form: Mutex<Vec<(String, String)>>,
    post_urls: Mutex<Vec<String>>,
    basic_auth: Mutex<Option<String>>,
}

#[async_trait]
impl OidcHttpClient for FakeHttp {
    async fn get_json_object(
        &self,
        url: &str,
        _max_bytes: usize,
        _document_name: &str,
    ) -> Result<Value, PortError> {
        self.get_urls.lock().expect("GET lock").push(url.to_owned());
        if url.ends_with("/.well-known/openid-configuration") {
            return self
                .discovery
                .lock()
                .expect("discovery lock")
                .clone()
                .ok_or_else(|| PortError::new("missing_fixture", "missing discovery"));
        }
        self.jwks
            .lock()
            .expect("JWKS lock")
            .pop_front()
            .ok_or_else(|| PortError::new("missing_fixture", "missing JWKS"))
    }

    async fn request(
        &self,
        request: oauth2::HttpRequest,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<oauth2::HttpResponse, PortError> {
        assert_eq!(request.method(), Method::POST);
        assert_eq!(max_bytes, marty_auth::OIDC_TOKEN_RESPONSE_MAX_BYTES);
        assert_eq!(document_name, "token response");
        assert_eq!(
            request.headers()[header::CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        *self.basic_auth.lock().unwrap() = request
            .headers()
            .get(header::AUTHORIZATION)
            .map(|value| value.to_str().unwrap().to_owned());
        *self.posted_form.lock().expect("form lock") = url::form_urlencoded::parse(request.body())
            .into_owned()
            .collect();
        self.post_urls
            .lock()
            .expect("POST lock")
            .push(request.uri().to_string());
        if let Some(error) = self.post_error.lock().unwrap().clone() {
            return Err(error);
        }
        let (status, body) = if let Some(response) = self.raw_post_response.lock().unwrap().clone()
        {
            response
        } else {
            let response = self
                .post_response
                .lock()
                .expect("post lock")
                .clone()
                .ok_or_else(|| PortError::new("missing_fixture", "missing POST response"))?;
            (200, serde_json::to_vec(&response).unwrap())
        };
        Ok(Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap())
    }
}

fn config() -> OidcConfig {
    OidcConfig {
        issuer_url: "http://keycloak:8080/realms/marty/".to_owned(),
        external_issuer_url: "https://identity.example/realms/marty/".to_owned(),
        client_id: "marty-ui".to_owned(),
        client_secret: Some("secret".to_owned()),
        client_auth_method: None,
        prompt: vec![
            marty_auth::OidcPrompt::Consent,
            marty_auth::OidcPrompt::Login,
        ],
        max_age: marty_auth::OidcMaxAge::default(),
        redirect_uri: "https://ui.example/v1/auth/callback".to_owned(),
        scopes: vec![
            "openid".to_owned(),
            "email".to_owned(),
            "profile".to_owned(),
        ],
        allowed_algorithms: vec!["ES256".to_owned()],
        leeway_seconds: 30,
        jwks_cache_seconds: 300,
    }
}

fn provider(http: Arc<FakeHttp>) -> KeycloakOidcProvider {
    KeycloakOidcProvider::new(config(), http).expect("valid provider")
}

fn code_challenge() -> oauth2::PkceCodeChallenge {
    oauth2::PkceCodeChallenge::from_code_verifier_sha256(
        &oauth2::PkceCodeVerifier::new("v".repeat(43)),
    )
}

fn signed_token() -> (String, Value) {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/oidc_public_id_token.json"))
        .expect("public OIDC ID token fixture");
    let token = fixture["id_token"]
        .as_str()
        .expect("signed public ID token")
        .to_owned();
    (token, fixture["jwks"].clone())
}

#[test]
fn authorization_registration_and_logout_urls_preserve_keycloak_contract() {
    let provider = provider(Arc::new(FakeHttp::default()));
    let login = provider
        .authorization_url(&OidcAuthorizationRequest {
            state: "state-1".to_owned(),
            code_challenge: code_challenge(),
            nonce: "nonce-1".to_owned(),
            redirect_uri: None,
            registration: false,
            ui_locales: None,
            reauthenticate: false,
        })
        .expect("login URL");
    let login = Url::parse(&login).expect("parse login URL");
    let query = login
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(login.path(), "/realms/marty/protocol/openid-connect/auth");
    assert_eq!(
        query.get("scope").map(AsRef::as_ref),
        Some("openid email profile")
    );
    assert_eq!(
        query.get("prompt").map(AsRef::as_ref),
        Some("consent login")
    );
    assert_eq!(query.get("max_age").map(AsRef::as_ref), Some("0"));
    assert_eq!(
        query.get("code_challenge_method").map(AsRef::as_ref),
        Some("S256")
    );

    let registration = provider
        .authorization_url(&OidcAuthorizationRequest {
            state: "state-1".to_owned(),
            code_challenge: code_challenge(),
            nonce: "nonce-1".to_owned(),
            redirect_uri: None,
            registration: true,
            ui_locales: None,
            reauthenticate: false,
        })
        .expect_err("unmanaged registration must be unavailable");
    assert_eq!(registration.code, "oidc_registration_unsupported");

    let logout = provider
        .logout_url(&OidcLogoutRequest {
            id_token: Some("id-token".to_owned()),
            post_logout_redirect_uri: "https://ui.example/".to_owned(),
        })
        .expect("logout URL")
        .expect("logout URL present");
    let logout = Url::parse(&logout).expect("parse logout URL");
    assert_eq!(
        logout.path(),
        "/realms/marty/protocol/openid-connect/logout"
    );
    assert!(logout
        .query_pairs()
        .any(|(name, value)| name == "id_token_hint" && value == "id-token"));
}

#[tokio::test]
async fn validation_uses_canonical_kernel_and_refreshes_once_for_rotated_keys() {
    let http = Arc::new(FakeHttp::default());
    *http.discovery.lock().expect("discovery lock") = Some(json!({
        "issuer": "https://identity.example/realms/marty",
        "jwks_uri": "https://identity.example/realms/marty/protocol/openid-connect/certs"
    }));
    let (token, jwks) = signed_token();
    http.jwks
        .lock()
        .expect("JWKS lock")
        .extend([json!({"keys": []}), jwks]);
    let identity = provider(http.clone())
        .validate_tokens(&token, "opaque-access-token", "nonce-1")
        .await
        .expect("valid identity after key rotation");
    assert_eq!(identity.user_info.sub, "user-1");
    assert_eq!(identity.id_token_claims["email"], "alice@example.com");
    assert_eq!(identity.access_token_claims, json!({}));
    let urls = http.get_urls.lock().expect("GET lock");
    assert_eq!(
        urls.iter()
            .filter(|url| url.ends_with("/.well-known/openid-configuration"))
            .count(),
        2
    );
    assert_eq!(
        urls.iter()
            .filter(|url| url.ends_with("/protocol/openid-connect/certs"))
            .count(),
        2
    );
    assert!(urls
        .iter()
        .filter(|url| url.ends_with("/protocol/openid-connect/certs"))
        .all(|url| url.starts_with("http://keycloak:8080/")));
}

#[tokio::test]
async fn untrusted_discovery_and_jwks_origins_fail_before_key_fetch() {
    let http = Arc::new(FakeHttp::default());
    *http.discovery.lock().expect("discovery lock") = Some(json!({
        "issuer": "https://identity.example/realms/marty",
        "jwks_uri": "https://attacker.example/keys"
    }));
    let (token, _) = signed_token();
    let error = provider(http.clone())
        .validate_tokens(&token, "opaque", "nonce-1")
        .await
        .expect_err("untrusted JWKS origin must fail");
    assert_eq!(error.code, "untrusted_oidc_jwks_uri");
    assert_eq!(http.get_urls.lock().expect("GET lock").len(), 1);
}

#[tokio::test]
async fn token_exchange_preserves_pkce_redirect_and_client_auth_fields() {
    let http = Arc::new(FakeHttp::default());
    let id_token = "raw-id-token";
    *http.post_response.lock().expect("post lock") = Some(json!({
        "access_token": "access-token",
        "token_type": "Bearer",
        "id_token": id_token,
        "refresh_token": "refresh-token"
    }));
    let tokens = provider(http.clone())
        .exchange_code(&OidcCodeExchange {
            code: "code-1".to_owned(),
            code_verifier: "verifier".to_owned(),
            redirect_uri: Some("https://beta.example/v1/auth/callback".to_owned()),
        })
        .await
        .expect("token exchange");
    assert_eq!(tokens.access_token, "access-token");
    assert_eq!(tokens.id_token.as_deref(), Some(id_token));
    assert_eq!(tokens.refresh_token.as_deref(), Some("refresh-token"));
    let form = http
        .posted_form
        .lock()
        .expect("form lock")
        .iter()
        .cloned()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some("https://beta.example/v1/auth/callback")
    );
    assert_eq!(
        form.get("client_secret").map(String::as_str),
        Some("secret")
    );
    assert_eq!(form["client_id"], "marty-ui");
    assert_eq!(form["code"], "code-1");
    assert_eq!(form["code_verifier"], "verifier");
}

#[tokio::test]
async fn token_exchange_leaves_id_token_validation_to_the_canonical_verifier() {
    let (mut noncanonical, jwks) = signed_token();
    // Preserve invalid trailing signature bits for Marty Core's strict decoder.
    assert_eq!(noncanonical.pop(), Some('g'));
    noncanonical.push('h');
    for id_token in ["", "not.a.jwt", noncanonical.as_str()] {
        let http = Arc::new(FakeHttp::default());
        *http.post_response.lock().unwrap() = Some(json!({
            "access_token": "opaque-access-token",
            "token_type": "Bearer",
            "id_token": id_token
        }));
        *http.discovery.lock().unwrap() = Some(json!({
            "issuer": "https://identity.example/realms/marty",
            "jwks_uri": "https://identity.example/realms/marty/protocol/openid-connect/certs"
        }));
        http.jwks.lock().unwrap().push_back(jwks.clone());
        let provider = provider(http);
        let tokens = provider.exchange_code(&exchange_request()).await.unwrap();
        assert_eq!(tokens.id_token.as_deref(), Some(id_token));
        assert_eq!(
            provider
                .validate_tokens(id_token, &tokens.access_token, "nonce-1")
                .await
                .unwrap_err()
                .code,
            "oidc_token_validation_failed"
        );
    }
}

#[tokio::test]
async fn token_exchange_keeps_optional_tokens_and_transport_errors_explicit() {
    let http = Arc::new(FakeHttp::default());
    *http.post_response.lock().unwrap() = Some(json!({
        "access_token": "access-token",
        "token_type": "Bearer"
    }));
    let provider = provider(http.clone());
    let tokens = provider.exchange_code(&exchange_request()).await.unwrap();
    assert_eq!(tokens.access_token, "access-token");
    assert_eq!(tokens.id_token, None);
    assert_eq!(tokens.refresh_token, None);
    // The application still requires an ID token before creating a session.
    assert!(http.get_urls.lock().unwrap().is_empty());

    let transport_error = PortError::new(
        "oidc_resource_limit",
        "OIDC token response exceeds the size limit",
    );
    *http.post_error.lock().unwrap() = Some(transport_error.clone());
    assert_eq!(
        provider
            .exchange_code(&exchange_request())
            .await
            .unwrap_err(),
        transport_error
    );
}

#[tokio::test]
async fn token_exchange_rejects_malformed_responses_without_exposing_provider_content() {
    for (status, body) in [
        (200, r#"{"access_token":"","token_type":"Bearer"}"#),
        (
            200,
            r#"{"access_token":"private-token","token_type":"MAC"}"#,
        ),
        (200, r#"{"access_token":"private-token"}"#),
        (200, r#"{"token_type":"Bearer"}"#),
        (
            200,
            r#"{"access_token":"private-token","token_type":"Bearer","id_token":123}"#,
        ),
        (
            200,
            r#"{"access_token":"private-token","provider_detail":private-details}"#,
        ),
        (
            400,
            r#"{"error":"invalid_grant","error_description":"private-details","error_uri":"https://identity.example/private-details"}"#,
        ),
    ] {
        let http = Arc::new(FakeHttp::default());
        *http.raw_post_response.lock().unwrap() = Some((status, body.as_bytes().to_vec()));
        let error = provider(http)
            .exchange_code(&exchange_request())
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_oidc_token_response");
        for diagnostic in [error.to_string(), format!("{error:?}")] {
            assert!(!diagnostic.contains("private-"));
        }
    }
}

#[test]
fn invalid_configuration_fails_closed() {
    let mut invalid = config();
    invalid.allowed_algorithms.clear();
    let error = KeycloakOidcProvider::new(invalid, Arc::new(FakeHttp::default()))
        .err()
        .expect("empty algorithm list must fail");
    assert_eq!(error.code, "invalid_oidc_configuration");
}

fn authorization_request(registration: bool) -> OidcAuthorizationRequest {
    OidcAuthorizationRequest {
        state: "state-1".into(),
        code_challenge: code_challenge(),
        nonce: "nonce-1".into(),
        redirect_uri: None,
        registration,
        ui_locales: None,
        reauthenticate: false,
    }
}

#[test]
fn managed_capabilities_do_not_advertise_an_unbound_account_console() {
    for issuer in [
        "http://localhost:8180/realms/marty",
        "https://identity.example/realms/marty",
    ] {
        let mut config = config();
        config.external_issuer_url = issuer.into();
        let provider = KeycloakOidcProvider::new(config, Arc::new(FakeHttp::default())).unwrap();
        let capabilities = provider.capabilities().unwrap();
        assert_eq!(capabilities.provider_mode, "keycloak");
        assert_eq!(capabilities.provider_name, "11ID");
        assert!(!capabilities.registration_supported);
        assert!(capabilities.provider_logout_supported);
        assert!(capabilities.account_url.is_none());
    }
}

#[test]
fn passkey_enrollment_uses_pkce_fresh_authentication_and_subject_bound_id_token_hint() {
    let provider = provider(Arc::new(FakeHttp::default()));
    let url = Url::parse(
        &provider
            .passkey_enrollment_url(&authorization_request(false), "signed+hint")
            .unwrap(),
    )
    .unwrap();
    let query = url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(
        query.get("kc_action").unwrap(),
        "webauthn-register-passwordless"
    );
    assert_eq!(query.get("id_token_hint").unwrap(), "signed+hint");
    assert_eq!(query.get("code_challenge_method").unwrap(), "S256");
    assert_eq!(query.get("state").unwrap(), "state-1");
    assert_eq!(query.get("prompt").unwrap(), "consent login");
    assert_eq!(query.get("max_age").unwrap(), "0");
    assert!(provider
        .passkey_enrollment_url(&authorization_request(true), "hint")
        .is_err());
    assert!(provider
        .passkey_enrollment_url(&authorization_request(false), "")
        .is_err());
}

fn exchange_request() -> OidcCodeExchange {
    OidcCodeExchange {
        code: "one-time-code".into(),
        code_verifier: "verifier".into(),
        redirect_uri: Some("https://ui.example/v1/auth/callback".into()),
    }
}

#[tokio::test]
async fn configured_prompts_locales_and_freshness_are_typed_and_step_up_only_strengthens() {
    let http = keycloak_http();
    let mut config = config();
    config.prompt = vec![marty_auth::OidcPrompt::SelectAccount];
    config.max_age = marty_auth::OidcMaxAge::Omit;
    let provider = KeycloakOidcProvider::new(config, http).unwrap();
    provider.health_check().await.unwrap();
    let mut request = authorization_request(false);
    request.ui_locales = Some("fr-CA en".into());
    let url = Url::parse(&provider.authorization_url(&request).unwrap()).unwrap();
    assert!(url
        .query_pairs()
        .any(|(name, value)| name == "prompt" && value == "select_account"));
    assert!(url
        .query_pairs()
        .any(|(name, value)| name == "ui_locales" && value == "fr-CA en"));
    assert!(!url.query_pairs().any(|(name, _)| name == "max_age"));
    assert!(provider.authentication_freshness(&request).is_none());
    request.reauthenticate = true;
    let url = Url::parse(&provider.authorization_url(&request).unwrap()).unwrap();
    assert!(url
        .query_pairs()
        .any(|(name, value)| name == "max_age" && value == "0"));
    assert!(url
        .query_pairs()
        .any(|(name, value)| name == "prompt" && value == "consent login"));
    assert_eq!(
        provider
            .authentication_freshness(&request)
            .unwrap()
            .max_age_seconds,
        0
    );
    request.ui_locales = Some("en&prompt=none".into());
    assert!(provider.authorization_url(&request).is_err());
}

#[tokio::test]
async fn preflight_is_read_only_and_capabilities_contain_no_credentials() {
    let http = keycloak_http();
    let provider = KeycloakOidcProvider::new(config(), http.clone()).unwrap();
    let report = provider.preflight().await.unwrap();
    assert_eq!(report.status, "metadata_compatible");
    assert_eq!(report.compatible_signing_algorithms, ["ES256"]);
    assert_eq!(report.provider.provider_name, "11ID");
    assert!(!report.provider.registration_supported);
    assert!(report.provider.passkey_enrollment_supported);
    assert!(report.provider.provider_logout_supported);
    let serialized = serde_json::to_value(&report).unwrap();
    assert!(serialized.get("client_secret").is_none());
    assert!(serialized["provider"].get("client_id").is_none());
    assert!(http.post_urls.lock().unwrap().is_empty());
    for jwks in [
        json!({"keys": []}),
        json!({"keys": [{"kty": "oct", "k": "private"}]}),
        json!({"keys": [{"kty": "RSA", "n": "invalid", "e": "AQAB"}]}),
    ] {
        let http = keycloak_http();
        *http.jwks.lock().unwrap() = VecDeque::from([jwks]);
        assert!(KeycloakOidcProvider::new(config(), http)
            .unwrap()
            .preflight()
            .await
            .is_err());
    }
}

#[tokio::test]
async fn preflight_requires_a_public_signing_key_that_core_can_select_unambiguously() {
    let valid_key = signed_token().1["keys"][0].clone();
    let mut missing_kid = valid_key.clone();
    missing_kid.as_object_mut().unwrap().remove("kid");
    let mut private_key = valid_key.clone();
    private_key["rsa_d"] = json!("synthetic-private-material");
    for keys in [
        vec![missing_kid.clone()],
        vec![valid_key.clone(), valid_key.clone()],
        vec![valid_key.clone(), private_key],
    ] {
        let http = keycloak_http();
        *http.jwks.lock().unwrap() = VecDeque::from([json!({"keys": keys})]);
        assert!(KeycloakOidcProvider::new(config(), http)
            .unwrap()
            .preflight()
            .await
            .is_err());
    }
    // An unusable unrelated key does not hide a usable unique signing key.
    let http = keycloak_http();
    *http.jwks.lock().unwrap() = VecDeque::from([json!({"keys": [missing_kid, valid_key]})]);
    assert!(KeycloakOidcProvider::new(config(), http)
        .unwrap()
        .preflight()
        .await
        .is_ok());
}

fn keycloak_http() -> Arc<FakeHttp> {
    let http = Arc::new(FakeHttp::default());
    *http.discovery.lock().unwrap() = Some(json!({
        "issuer": "https://identity.example/realms/marty",
        "jwks_uri": "https://identity.example/realms/marty/protocol/openid-connect/certs"
    }));
    http.jwks.lock().unwrap().push_back(signed_token().1);
    http
}

fn external_fixture() -> (OidcConfig, Value) {
    let mut config = config();
    let issuer = "https://project.supabase.invalid/auth/v1";
    config.issuer_url = issuer.into();
    config.external_issuer_url = issuer.into();
    let discovery = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "id_token_signing_alg_values_supported": ["ES256"]
    });
    (config, discovery)
}

#[tokio::test]
async fn discovered_external_client_reuses_exchange_and_disables_keycloak_actions() {
    let (config, discovery) = external_fixture();
    let http = Arc::new(FakeHttp::default());
    *http.discovery.lock().unwrap() = Some(discovery);
    let (_, jwks) = signed_token();
    http.jwks.lock().unwrap().push_back(jwks);
    *http.post_response.lock().unwrap() = Some(json!({
        "access_token": "opaque",
        "token_type": "Bearer",
        "id_token": "original-id-token"
    }));
    let client = marty_auth::OidcClient::discover_external(config, http.clone())
        .await
        .unwrap();
    let request = OidcAuthorizationRequest {
        state: "state-1".into(),
        code_challenge: code_challenge(),
        nonce: "nonce-1".into(),
        redirect_uri: None,
        registration: false,
        ui_locales: None,
        reauthenticate: false,
    };
    let url = Url::parse(&client.authorization_url(&request).unwrap()).unwrap();
    assert_eq!(url.path(), "/auth/v1/oauth/authorize");
    assert!(url
        .query_pairs()
        .any(|(k, v)| k == "code_challenge_method" && v == "S256"));
    assert!(url
        .query_pairs()
        .any(|(k, v)| k == "nonce" && v == "nonce-1"));
    let tokens = client.exchange_code(&exchange_request()).await.unwrap();
    assert_eq!(tokens.id_token.as_deref(), Some("original-id-token"));
    assert_eq!(
        http.post_urls.lock().unwrap().as_slice(),
        ["https://project.supabase.invalid/auth/v1/oauth/token"]
    );
    assert!(!client.supports_passkey_enrollment());
    assert!(client.passkey_enrollment_url(&request, "id").is_err());
    assert!(!client.capabilities().unwrap().provider_logout_supported);
    assert!(client
        .logout_url(&OidcLogoutRequest {
            id_token: Some("original-id-token".into()),
            post_logout_redirect_uri: "https://ui.example/".into(),
        })
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn discovery_rejects_wrong_issuer_endpoints_and_incompatible_protocol_before_key_fetch() {
    for (field, value) in [
        ("issuer", json!("https://project.supabase.invalid/auth/v1/")),
        (
            "authorization_endpoint",
            json!("http://project.supabase.invalid/auth/v1/oauth/authorize"),
        ),
        ("token_endpoint", json!("https://foreign.invalid/token")),
        (
            "token_endpoint",
            json!("https://project.supabase.invalid/token?client_secret=foreign"),
        ),
        (
            "jwks_uri",
            json!("https://user@project.supabase.invalid/keys"),
        ),
        (
            "jwks_uri",
            json!("https://project.supabase.invalid/keys#fragment"),
        ),
        (
            "end_session_endpoint",
            json!("https://foreign.invalid/logout"),
        ),
        ("response_types_supported", json!(["token"])),
        ("code_challenge_methods_supported", json!(["plain"])),
        ("token_endpoint_auth_methods_supported", json!(["none"])),
        ("id_token_signing_alg_values_supported", json!(["RS256"])),
    ] {
        let (config, mut discovery) = external_fixture();
        discovery[field] = value;
        let http = Arc::new(FakeHttp::default());
        *http.discovery.lock().unwrap() = Some(discovery);
        assert!(
            marty_auth::OidcClient::discover_external(config, http.clone())
                .await
                .is_err(),
            "{field}"
        );
        assert_eq!(http.get_urls.lock().unwrap().len(), 1);
        assert!(http.post_urls.lock().unwrap().is_empty());
    }
}

#[test]
fn external_metadata_preflight_does_not_enable_the_retired_runtime() {
    let values = [
        ("OIDC_PROVIDER_MODE", "external"),
        (
            "OIDC_ISSUER_URL",
            "https://project.supabase.invalid/auth/v1",
        ),
        ("OIDC_CLIENT_ID", "synthetic-client"),
        ("OIDC_TOKEN_ENDPOINT_AUTH_METHOD", "client_secret_basic"),
        ("OIDC_ALLOWED_ALGORITHMS", "ES256"),
        ("OIDC_CLIENT_SECRET_FILE", "/no-such-secret-file"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert!(marty_auth::oidc_preflight_config_from_values(values.clone()).is_ok());
    assert!(marty_auth::oidc_config_from_values(values.clone()).is_err());
    assert!(marty_auth::AuthServiceConfig::from_values(values).is_err());
}

#[tokio::test]
async fn external_discovery_preserves_canonical_verification_and_pins_key_endpoint() {
    // Reuse the public signed fixture, with a discovery-based endpoint layout
    // different from Keycloak's. The token is still verified by Marty Core.
    let (mut config, mut discovery) = external_fixture();
    let issuer = "https://identity.example/realms/marty";
    config.issuer_url = issuer.into();
    config.external_issuer_url = issuer.into();
    discovery["issuer"] = json!(issuer);
    discovery["authorization_endpoint"] = json!("https://identity.example/authorize");
    discovery["token_endpoint"] = json!("https://identity.example/token");
    discovery["jwks_uri"] = json!("https://identity.example/keys");
    let http = Arc::new(FakeHttp::default());
    *http.discovery.lock().unwrap() = Some(discovery);
    let (token, jwks) = signed_token();
    http.jwks.lock().unwrap().push_back(jwks);
    let client = marty_auth::OidcClient::discover_external(config, http.clone())
        .await
        .unwrap();
    let identity = client
        .validate_tokens(&token, "opaque-access-token", "nonce-1")
        .await
        .unwrap();
    assert_eq!(identity.user_info.sub, "user-1");
    assert_eq!(identity.id_token_claims["iss"], issuer);
    assert!(client
        .validate_tokens(&token, "opaque-access-token", "wrong-nonce")
        .await
        .is_err());

    // A new discovery document must not silently reroute a registered client.
    *http.discovery.lock().unwrap() = Some(json!({
        "issuer": issuer,
        "token_endpoint": "https://foreign.invalid/token",
        "jwks_uri": "https://foreign.invalid/keys"
    }));
    let (_, jwks) = signed_token();
    http.jwks.lock().unwrap().push_back(jwks);
    client.health_check().await.unwrap();
    assert_eq!(
        http.get_urls.lock().unwrap().as_slice(),
        [
            "https://identity.example/realms/marty/.well-known/openid-configuration",
            "https://identity.example/keys",
            "https://identity.example/keys",
        ]
    );
    assert!(http.post_urls.lock().unwrap().is_empty());
}
