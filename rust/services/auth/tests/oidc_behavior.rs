use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use axum::http::{header, Method, Response};
use base64::Engine as _;
use marty_auth::{
    KeycloakOidcProvider, OidcAuthorizationRequest, OidcCodeExchange, OidcConfig, OidcHttpClient,
    OidcLogoutRequest, OidcProvider, OidcProviderMode, PortError,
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
    basic_auth: Mutex<Option<(String, String)>>,
    userinfo: Mutex<Option<Value>>,
    userinfo_requests: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl OidcHttpClient for FakeHttp {
    async fn get_userinfo_json_object(
        &self,
        url: &str,
        token: &str,
        max_bytes: usize,
    ) -> Result<Value, PortError> {
        assert_eq!(max_bytes, marty_auth::OIDC_USERINFO_MAX_BYTES);
        self.userinfo_requests
            .lock()
            .unwrap()
            .push((url.into(), token.into()));
        self.userinfo
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| PortError::new("missing_fixture", "missing UserInfo"))
    }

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
        request: openidconnect::HttpRequest,
        max_bytes: usize,
        document_name: &str,
    ) -> Result<openidconnect::HttpResponse, PortError> {
        assert_eq!(request.method(), Method::POST);
        assert_eq!(max_bytes, marty_auth::OIDC_TOKEN_RESPONSE_MAX_BYTES);
        assert_eq!(document_name, "token response");
        assert_eq!(
            request.headers()[header::CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        *self.basic_auth.lock().unwrap() =
            request
                .headers()
                .get(header::AUTHORIZATION)
                .map(|authorization| {
                    let credentials = base64::engine::general_purpose::STANDARD
                        .decode(
                            authorization
                                .to_str()
                                .unwrap()
                                .strip_prefix("Basic ")
                                .expect("Basic client authentication"),
                        )
                        .unwrap();
                    let credentials = String::from_utf8(credentials).unwrap();
                    let (client_id, client_secret) = credentials.split_once(':').unwrap();
                    let form = format!("client_id={client_id}&client_secret={client_secret}");
                    let values = url::form_urlencoded::parse(form.as_bytes())
                        .into_owned()
                        .collect::<Vec<_>>();
                    (values[0].1.clone(), values[1].1.clone())
                });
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
        provider_mode: OidcProviderMode::Keycloak,
        trusted_endpoint_origins: Vec::new(),
        issuer_url: "http://keycloak:8080/realms/marty/".to_owned(),
        external_issuer_url: "https://identity.example/realms/marty/".to_owned(),
        client_id: "marty-ui".to_owned(),
        client_secret: Some("secret".to_owned()),
        client_auth_method: None,
        userinfo_mode: marty_auth::OidcUserInfoMode::Disabled,
        prompt: vec![
            marty_auth::OidcPrompt::Consent,
            marty_auth::OidcPrompt::Login,
        ],
        max_age: marty_auth::OidcMaxAge::default(),
        provider_name: None,
        account_url: None,
        recovery_url: None,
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
            code_challenge: "challenge".to_owned(),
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
            code_challenge: "challenge".to_owned(),
            nonce: "nonce-1".to_owned(),
            redirect_uri: None,
            registration: true,
            ui_locales: None,
            reauthenticate: false,
        })
        .expect("registration URL");
    let registration = Url::parse(&registration).expect("parse registration URL");
    assert_eq!(
        registration.path(),
        "/realms/marty/protocol/openid-connect/registrations"
    );
    assert!(!registration.query_pairs().any(|(name, _)| name == "prompt"));
    assert!(!registration
        .query_pairs()
        .any(|(name, _)| name == "max_age"));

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
    let (id_token, _) = signed_token();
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
    assert_eq!(tokens.id_token.as_deref(), Some(id_token.as_str()));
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
async fn token_exchange_preserves_noncanonical_signature_for_canonical_rejection() {
    let http = Arc::new(FakeHttp::default());
    let (mut id_token, jwks) = signed_token();
    // The SDK accepts nonzero unused base64 bits and re-encodes this signature.
    // Marty Core must receive the original spelling so its strict decoder rejects it.
    assert_eq!(id_token.pop(), Some('g'));
    id_token.push('h');
    *http.post_response.lock().unwrap() = Some(json!({
        "access_token": "opaque-access-token",
        "token_type": "Bearer",
        "id_token": id_token
    }));
    *http.discovery.lock().unwrap() = Some(json!({
        "issuer": "https://identity.example/realms/marty",
        "jwks_uri": "https://identity.example/realms/marty/protocol/openid-connect/certs"
    }));
    http.jwks.lock().unwrap().push_back(jwks);
    let provider = provider(http);
    let tokens = provider.exchange_code(&exchange_request()).await.unwrap();
    assert_eq!(tokens.id_token.as_deref(), Some(id_token.as_str()));
    assert_eq!(
        provider
            .validate_tokens(
                tokens.id_token.as_deref().unwrap(),
                &tokens.access_token,
                "nonce-1",
            )
            .await
            .unwrap_err()
            .code,
        "oidc_token_validation_failed"
    );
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
    let (id_token, _) = signed_token();
    let valid = json!({
        "access_token": "private-access-token",
        "token_type": "Bearer",
        "id_token": id_token,
        "refresh_token": "private-refresh-token",
        "provider_detail": "private-provider-details"
    });
    let mut cases = Vec::new();
    for field in ["access_token", "token_type"] {
        let mut response = valid.clone();
        response.as_object_mut().unwrap().remove(field);
        cases.push((
            format!("missing {field}"),
            200,
            serde_json::to_vec(&response).unwrap(),
        ));
    }
    for (field, value) in [
        ("access_token", json!("")),
        ("access_token", json!(["private-access-token"])),
        ("token_type", json!("MAC")),
        ("token_type", json!("")),
        ("id_token", json!("")),
        ("id_token", json!("private-invalid-id-token")),
        ("expires_in", json!("private-invalid-expiry")),
    ] {
        let mut response = valid.clone();
        response[field] = value;
        cases.push((
            format!("invalid {field}"),
            200,
            serde_json::to_vec(&response).unwrap(),
        ));
    }
    cases.extend([
        (
            "malformed JSON".into(),
            200,
            br#"{"access_token":"private-access-token","provider_detail":private-provider-details}"#.to_vec(),
        ),
        (
            "OAuth error".into(),
            400,
            serde_json::to_vec(&json!({
                "error": "invalid_grant",
                "error_description": "private-provider-details private-access-token",
                "error_uri": "https://identity.example/private-provider-details"
            })).unwrap(),
        ),
    ]);
    for (case, status, body) in cases {
        let http = Arc::new(FakeHttp::default());
        *http.raw_post_response.lock().unwrap() = Some((status, body));
        let error = provider(http)
            .exchange_code(&exchange_request())
            .await
            .expect_err(&case);
        assert_eq!(error.code, "invalid_oidc_token_response", "{case}");
        for diagnostic in [error.to_string(), format!("{error:?}")] {
            assert!(!diagnostic.contains("private-"), "{case}");
            assert!(!diagnostic.contains(&id_token), "{case}");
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

fn external_config() -> OidcConfig {
    let mut config = config();
    config.provider_mode = OidcProviderMode::External;
    config.issuer_url = "https://identity.example/realms/marty".into();
    config.external_issuer_url.clone_from(&config.issuer_url);
    config
}

fn external_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/external_oidc_public_id_tokens.json"))
        .expect("public external OIDC fixture")
}

fn external_http() -> Arc<FakeHttp> {
    let http = Arc::new(FakeHttp::default());
    *http.discovery.lock().unwrap() = Some(json!({
        "issuer": "https://identity.example/realms/marty",
        "authorization_endpoint": "https://identity.example/oauth2/authorize",
        "token_endpoint": "https://identity.example/oauth2/token",
        "jwks_uri": "https://identity.example/public/keys",
        "response_types_supported": ["code"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"]
    }));
    http.jwks
        .lock()
        .unwrap()
        .push_back(external_fixture()["jwks"].clone());
    *http.post_response.lock().unwrap() = Some(json!({
        "access_token": "access",
        "token_type": "Bearer",
        "id_token": external_fixture()["tokens"]["verified"]
    }));
    http
}

fn authorization_request(registration: bool) -> OidcAuthorizationRequest {
    OidcAuthorizationRequest {
        state: "state-1".into(),
        code_challenge: "challenge".into(),
        nonce: "nonce-1".into(),
        redirect_uri: None,
        registration,
        ui_locales: None,
        reauthenticate: false,
    }
}

#[test]
fn management_console_uses_only_managed_public_issuer_and_encodes_the_return_location() {
    let provider = provider(Arc::new(FakeHttp::default()));
    let target = "https://ui.example/console/profile?section=security&from=passkeys";
    let url = Url::parse(&provider.passkey_management_url(target).unwrap()).unwrap();
    assert_eq!(
        url.path(),
        "/realms/marty/account/account-security/signing-in"
    );
    assert_eq!(url.fragment(), None);
    let query = url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(query.get("referrer_uri").unwrap(), target);
    assert!(provider
        .passkey_management_url("javascript:alert(1)")
        .is_none());
    let external =
        KeycloakOidcProvider::new(external_config(), Arc::new(FakeHttp::default())).unwrap();
    assert!(external.passkey_management_url(target).is_none());
}

#[test]
fn managed_capabilities_keep_provider_details_without_publishing_http_account_links() {
    for (issuer, account_url) in [
        ("http://localhost:8180/realms/marty", None),
        (
            "https://identity.example/realms/marty",
            Some("https://identity.example/realms/marty/account/"),
        ),
    ] {
        let mut config = config();
        config.external_issuer_url = issuer.into();
        let provider = KeycloakOidcProvider::new(config, Arc::new(FakeHttp::default())).unwrap();
        let capabilities = provider.capabilities().unwrap();
        assert_eq!(capabilities.provider_mode, "keycloak");
        assert_eq!(capabilities.provider_name, "11ID");
        assert!(capabilities.registration_supported);
        assert!(capabilities.provider_logout_supported);
        assert_eq!(capabilities.account_url.as_deref(), account_url);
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
async fn external_discovery_drives_existing_code_flow_without_keycloak_urls() {
    let http = external_http();
    let provider = KeycloakOidcProvider::new(external_config(), http.clone()).unwrap();
    assert_eq!(
        provider
            .authorization_url(&authorization_request(false))
            .unwrap_err()
            .code,
        "oidc_metadata_unavailable"
    );
    provider.health_check().await.unwrap();
    let login = Url::parse(
        &provider
            .authorization_url(&authorization_request(false))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(login.path(), "/oauth2/authorize");
    let query = login
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    for (name, value) in [
        ("response_type", "code"),
        ("client_id", "marty-ui"),
        ("state", "state-1"),
        ("nonce", "nonce-1"),
        ("code_challenge", "challenge"),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(query.get(name).map(AsRef::as_ref), Some(value));
    }
    provider.exchange_code(&exchange_request()).await.unwrap();
    assert_eq!(
        *http.post_urls.lock().unwrap(),
        ["https://identity.example/oauth2/token"]
    );
    let form = http
        .posted_form
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(form["client_secret"], "secret");
    assert_eq!(form["code_verifier"], "verifier");
    assert_eq!(form["redirect_uri"], "https://ui.example/v1/auth/callback");
    assert!(http
        .get_urls
        .lock()
        .unwrap()
        .iter()
        .all(|url| !url.contains("protocol/openid-connect")));
}

#[tokio::test]
async fn external_registration_and_logout_require_explicit_provider_metadata() {
    let http = external_http();
    // This is dynamic client registration, never an end-user signup URL.
    http.discovery.lock().unwrap().as_mut().unwrap()["registration_endpoint"] =
        json!("https://identity.example/clients/register");
    let provider = KeycloakOidcProvider::new(external_config(), http.clone()).unwrap();
    provider.health_check().await.unwrap();
    assert_eq!(
        provider
            .authorization_url(&authorization_request(true))
            .unwrap_err()
            .code,
        "oidc_registration_unsupported"
    );
    let logout = OidcLogoutRequest {
        id_token: Some("private-id-token".into()),
        post_logout_redirect_uri: "https://ui.example/".into(),
    };
    assert_eq!(provider.logout_url(&logout).unwrap(), None);

    {
        let mut discovery = http.discovery.lock().unwrap();
        let discovery = discovery.as_mut().unwrap();
        discovery["prompt_values_supported"] = json!(["login", "consent", "create"]);
        discovery["end_session_endpoint"] = json!("https://identity.example/session/end");
    }
    http.jwks
        .lock()
        .unwrap()
        .push_back(external_fixture()["jwks"].clone());
    provider.health_check().await.unwrap();
    let signup = Url::parse(
        &provider
            .authorization_url(&authorization_request(true))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(signup.path(), "/oauth2/authorize");
    assert!(signup
        .query_pairs()
        .any(|(name, value)| name == "prompt" && value == "create"));
    assert!(!signup.query_pairs().any(|(name, _)| name == "max_age"));
    let logout = Url::parse(&provider.logout_url(&logout).unwrap().unwrap()).unwrap();
    assert_eq!(logout.path(), "/session/end");
    assert!(logout
        .query_pairs()
        .any(|(name, value)| name == "id_token_hint" && value == "private-id-token"));
}

#[tokio::test]
async fn external_untrusted_metadata_never_receives_code_or_client_secret() {
    for field in [
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "end_session_endpoint",
    ] {
        for url in [
            "https://attacker.example/collect",
            "http://identity.example/collect",
            "https://user:password@identity.example/collect",
            "https://identity.example/collect#fragment",
            "https://identity.example/collect?client_id=other",
        ] {
            let http = external_http();
            http.discovery.lock().unwrap().as_mut().unwrap()[field] = json!(url);
            let provider = KeycloakOidcProvider::new(external_config(), http.clone()).unwrap();
            assert!(
                provider.exchange_code(&exchange_request()).await.is_err(),
                "{field}: {url}"
            );
            assert!(http.post_urls.lock().unwrap().is_empty());
            assert!(http.posted_form.lock().unwrap().is_empty());
            assert_eq!(http.get_urls.lock().unwrap().len(), 1);
            assert!(provider
                .authorization_url(&authorization_request(false))
                .is_err());
        }
    }
}

#[tokio::test]
async fn external_explicit_endpoint_origins_are_bounded_and_preserve_exact_issuer() {
    let http = external_http();
    {
        let mut discovery = http.discovery.lock().unwrap();
        let discovery = discovery.as_mut().unwrap();
        discovery["authorization_endpoint"] = json!("https://login.example/authorize");
        discovery["token_endpoint"] = json!("https://login.example/token");
        discovery["jwks_uri"] = json!("https://keys.example/jwks");
    }
    let mut config = external_config();
    config.trusted_endpoint_origins = vec![
        "https://login.example/".into(),
        "https://keys.example".into(),
    ];
    let provider = KeycloakOidcProvider::new(config, http.clone()).unwrap();
    provider.exchange_code(&exchange_request()).await.unwrap();
    assert_eq!(
        *http.post_urls.lock().unwrap(),
        ["https://login.example/token"]
    );
    let fixture = external_fixture();
    let identity = provider
        .validate_tokens(
            fixture["tokens"]["verified"].as_str().unwrap(),
            "opaque-access-token",
            "nonce-1",
        )
        .await
        .unwrap();
    assert_eq!(
        identity.id_token_claims["iss"],
        "https://identity.example/realms/marty"
    );
    assert_eq!(identity.user_info.sub, "user-1");

    let http = external_http();
    let mut config = external_config();
    config.issuer_url.push('/');
    config.external_issuer_url.push('/');
    let provider = KeycloakOidcProvider::new(config, http.clone()).unwrap();
    assert_eq!(
        provider
            .exchange_code(&exchange_request())
            .await
            .unwrap_err()
            .code,
        "oidc_discovery_issuer_mismatch"
    );
    assert!(http.post_urls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn external_unsupported_client_authentication_fails_before_post() {
    for methods in [
        None,
        Some(json!(["client_secret_basic"])),
        Some(json!(["private_key_jwt"])),
        Some(json!(["none"])),
        Some(json!([])),
        Some(json!("client_secret_post")),
    ] {
        let http = external_http();
        {
            let mut discovery = http.discovery.lock().unwrap();
            let discovery = discovery.as_mut().unwrap();
            if let Some(methods) = methods {
                discovery["token_endpoint_auth_methods_supported"] = methods;
            } else {
                discovery
                    .as_object_mut()
                    .unwrap()
                    .remove("token_endpoint_auth_methods_supported");
            }
        }
        let provider = KeycloakOidcProvider::new(external_config(), http.clone()).unwrap();
        assert!(provider.exchange_code(&exchange_request()).await.is_err());
        assert!(http.post_urls.lock().unwrap().is_empty());
        assert_eq!(http.get_urls.lock().unwrap().len(), 1);
    }
    let http = external_http();
    http.discovery.lock().unwrap().as_mut().unwrap()["token_endpoint_auth_methods_supported"] =
        json!(["none"]);
    let mut config = external_config();
    config.client_secret = None;
    let provider = KeycloakOidcProvider::new(config, http.clone()).unwrap();
    provider.exchange_code(&exchange_request()).await.unwrap();
    assert!(!http
        .posted_form
        .lock()
        .unwrap()
        .iter()
        .any(|(name, _)| name == "client_secret"));
}

#[tokio::test]
async fn external_incompatible_signing_metadata_fails_before_jwks_or_token_exchange() {
    for (advertised, expected) in [
        (json!([]), "unsupported_oidc_signing_algorithm"),
        (json!(["RS256"]), "unsupported_oidc_signing_algorithm"),
        (json!(["HS256"]), "unsupported_oidc_signing_algorithm"),
        (json!(["none"]), "unsupported_oidc_signing_algorithm"),
        (json!(null), "invalid_oidc_metadata"),
        (json!("ES256"), "invalid_oidc_metadata"),
        (json!({"alg": "ES256"}), "invalid_oidc_metadata"),
        (json!([""]), "invalid_oidc_metadata"),
        (json!(["ES256", false]), "invalid_oidc_metadata"),
        (json!(vec!["ES256"; 65]), "invalid_oidc_metadata"),
    ] {
        let http = external_http();
        http.discovery.lock().unwrap().as_mut().unwrap()["id_token_signing_alg_values_supported"] =
            advertised;
        let provider = KeycloakOidcProvider::new(external_config(), http.clone()).unwrap();
        assert_eq!(provider.health_check().await.unwrap_err().code, expected);
        assert_eq!(
            provider
                .authorization_url(&authorization_request(false))
                .unwrap_err()
                .code,
            "oidc_metadata_unavailable"
        );
        assert_eq!(
            provider
                .exchange_code(&exchange_request())
                .await
                .unwrap_err()
                .code,
            expected
        );
        assert!(http.post_urls.lock().unwrap().is_empty());
        assert!(http.posted_form.lock().unwrap().is_empty());
        assert_eq!(http.get_urls.lock().unwrap().len(), 2);
        assert!(http
            .get_urls
            .lock()
            .unwrap()
            .iter()
            .all(|url| url.ends_with("/.well-known/openid-configuration")));
    }
    // Unsigned ID tokens are refused before discovery, including an
    // out-of-band configuration that mistakenly lists that value.
    let http = external_http();
    http.discovery.lock().unwrap().as_mut().unwrap()["id_token_signing_alg_values_supported"] =
        json!(["none"]);
    let mut config = external_config();
    config.allowed_algorithms = vec!["none".into()];
    assert_eq!(
        KeycloakOidcProvider::new(config, http).err().unwrap().code,
        "invalid_oidc_configuration"
    );
}

#[tokio::test]
async fn external_signing_metadata_requires_intersection_without_expanding_token_policy() {
    let http = external_http();
    http.discovery.lock().unwrap().as_mut().unwrap()["id_token_signing_alg_values_supported"] =
        json!(["ES256"]);
    let mut config = external_config();
    config.allowed_algorithms = vec!["RS256".into(), "ES256".into()];
    let provider = KeycloakOidcProvider::new(config, http).unwrap();
    provider.health_check().await.unwrap();
    let fixture = external_fixture();
    let token = fixture["tokens"]["verified"].as_str().unwrap();
    assert!(provider
        .validate_tokens(token, "access", "nonce-1")
        .await
        .is_ok());

    let http = external_http();
    http.discovery.lock().unwrap().as_mut().unwrap()["id_token_signing_alg_values_supported"] =
        json!(["ES256", "RS256"]);
    let mut config = external_config();
    config.allowed_algorithms = vec!["RS256".into()];
    let provider = KeycloakOidcProvider::new(config, http).unwrap();
    provider.health_check().await.unwrap();
    assert_eq!(
        provider
            .validate_tokens(token, "access", "nonce-1")
            .await
            .unwrap_err()
            .code,
        "oidc_token_validation_failed"
    );
}

#[tokio::test]
async fn external_omitted_algorithm_metadata_and_unadvertised_scopes_remain_compatible() {
    let http = external_http();
    // Discovery allows providers to omit supported scopes from this list.
    http.discovery.lock().unwrap().as_mut().unwrap()["scopes_supported"] = json!(["openid"]);
    let mut config = external_config();
    config.scopes.push("private:groups".into());
    let expected_scopes = config.scopes.join(" ");
    let provider = KeycloakOidcProvider::new(config, http.clone()).unwrap();
    provider.health_check().await.unwrap();
    let login = Url::parse(
        &provider
            .authorization_url(&authorization_request(false))
            .unwrap(),
    )
    .unwrap();
    assert!(login
        .query_pairs()
        .any(|(name, value)| name == "scope" && value == expected_scopes));
    provider.exchange_code(&exchange_request()).await.unwrap();
    assert_eq!(http.post_urls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn external_verified_identity_gate_runs_after_signature_nonce_and_issuer_validation() {
    let fixture = external_fixture();
    let http = external_http();
    let provider = KeycloakOidcProvider::new(external_config(), http).unwrap();
    let verified = fixture["tokens"]["verified"].as_str().unwrap();
    let identity = provider
        .validate_tokens(verified, "access", "nonce-1")
        .await
        .unwrap();
    assert!(identity.user_info.email_verified);
    assert_eq!(identity.user_info.email, "alice@example.com");
    for case in [
        "unverified",
        "missing_verification",
        "string_verification",
        "missing_email",
        "blank_email",
        "blank_subject",
    ] {
        let token = fixture["tokens"][case].as_str().unwrap();
        assert_eq!(
            provider
                .validate_tokens(token, "access", "nonce-1")
                .await
                .unwrap_err()
                .code,
            "oidc_verified_email_required",
            "{case}"
        );
    }
    assert_eq!(
        provider
            .validate_tokens(verified, "access", "wrong-nonce")
            .await
            .unwrap_err()
            .code,
        "oidc_token_validation_failed"
    );
    let mut tampered = verified.to_owned();
    let signature = tampered.rfind('.').unwrap() + 1;
    tampered.replace_range(
        signature..signature + 1,
        if &verified[signature..signature + 1] == "A" {
            "B"
        } else {
            "A"
        },
    );
    assert_eq!(
        provider
            .validate_tokens(&tampered, "access", "nonce-1")
            .await
            .unwrap_err()
            .code,
        "oidc_token_validation_failed"
    );
}

#[test]
fn external_configuration_rejects_ambiguous_or_unbounded_endpoint_authority() {
    for origin in [
        "http://identity.example",
        "https://*.example",
        "https://identity.example/path",
        "https://identity.example?query=value",
        "https://identity.example#fragment",
        "https://user@identity.example",
    ] {
        let mut config = external_config();
        config.trusted_endpoint_origins = vec![origin.into()];
        assert!(config.validate().is_err(), "{origin}");
    }
    let mut duplicate = external_config();
    duplicate.trusted_endpoint_origins = vec![
        "https://login.example".into(),
        "https://login.example/".into(),
    ];
    assert!(duplicate.validate().is_err());
    let mut excessive = external_config();
    excessive.trusted_endpoint_origins = (0..9)
        .map(|index| format!("https://login{index}.example"))
        .collect();
    assert!(excessive.validate().is_err());
    let mut split_issuer = external_config();
    split_issuer.issuer_url = "https://internal.example/issuer".into();
    assert!(split_issuer.validate().is_err());
    let mut legacy = config();
    legacy.trusted_endpoint_origins = vec!["https://login.example".into()];
    assert!(legacy.validate().is_err());
}

#[tokio::test]
async fn basic_auth_is_explicit_and_discovery_omission_uses_the_standard_default() {
    for advertised in [
        None,
        Some(json!(["client_secret_basic", "client_secret_post"])),
    ] {
        let http = external_http();
        let mut config = external_config();
        config.client_auth_method = Some(marty_auth::OidcClientAuthMethod::ClientSecretBasic);
        config.client_id = "client:id+with spaces".into();
        config.client_secret = Some("synthetic:secret+with spaces".into());
        if let Some(methods) = advertised {
            http.discovery.lock().unwrap().as_mut().unwrap()
                ["token_endpoint_auth_methods_supported"] = methods;
        } else {
            http.discovery
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("token_endpoint_auth_methods_supported");
        }
        let provider = KeycloakOidcProvider::new(config, http.clone()).unwrap();
        provider.exchange_code(&exchange_request()).await.unwrap();
        assert_eq!(
            *http.basic_auth.lock().unwrap(),
            Some((
                "client:id+with spaces".into(),
                "synthetic:secret+with spaces".into()
            ))
        );
        let form = http.posted_form.lock().unwrap();
        assert!(!form
            .iter()
            .any(|(name, _)| matches!(name.as_str(), "client_id" | "client_secret")));
        assert!(form.iter().any(|(name, _)| name == "code_verifier"));
    }
}

#[test]
fn explicit_client_authentication_and_account_links_fail_closed() {
    use marty_auth::OidcClientAuthMethod as Method;
    for (method, secret) in [
        (Method::None, Some("secret".into())),
        (Method::ClientSecretBasic, None),
        (Method::ClientSecretPost, None),
    ] {
        let mut config = external_config();
        config.client_auth_method = Some(method);
        config.client_secret = secret;
        assert!(config.validate().is_err());
    }
    for account_url in [
        "http://identity.example/account",
        "https://other.example/account",
        "https://user@identity.example/account",
        "javascript:alert(1)",
    ] {
        let mut config = external_config();
        config.account_url = Some(account_url.into());
        assert!(config.validate().is_err());
    }
    let mut config = external_config();
    config.account_url = Some("https://identity.example/account#security".into());
    config.recovery_url = Some("https://help.example/recovery".into());
    config.trusted_endpoint_origins = vec!["https://help.example".into()];
    assert!(config.validate().is_ok());
}

fn userinfo_http(response: Value) -> Arc<FakeHttp> {
    let http = external_http();
    http.discovery.lock().unwrap().as_mut().unwrap()["userinfo_endpoint"] =
        json!("https://identity.example/profile");
    *http.userinfo.lock().unwrap() = Some(response);
    http
}

fn userinfo_config() -> OidcConfig {
    let mut config = external_config();
    config.userinfo_mode = marty_auth::OidcUserInfoMode::Fallback;
    config
}

#[tokio::test]
async fn userinfo_fills_verified_profile_only_and_preserves_signed_claims() {
    let fixture = external_fixture();
    for token in ["missing_verification", "missing_email"] {
        let http = userinfo_http(json!({
            "sub": "user-1", "email": "alice@example.com", "email_verified": true,
            "name": "Alice Example", "given_name": "Alice", "family_name": "Example",
            "roles": ["administrator"], "realm_access": {"roles": ["admin"]},
            "organization_id": "attacker-org", "auth_time": 4_102_444_800_i64,
        }));
        let provider = KeycloakOidcProvider::new(userinfo_config(), http.clone()).unwrap();
        let identity = provider
            .validate_tokens(
                fixture["tokens"][token].as_str().unwrap(),
                "synthetic-access-token",
                "nonce-1",
            )
            .await
            .unwrap();
        assert_eq!(identity.user_info.email, "alice@example.com");
        assert!(identity.user_info.email_verified);
        let signed = marty_auth::OidcUserInfo::from_claims(&identity.id_token_claims, None);
        assert_eq!(identity.user_info.roles, signed.roles);
        assert_eq!(identity.user_info.organization_id, signed.organization_id);
        assert!(identity.id_token_claims.get("auth_time").is_none());
        assert_eq!(identity.access_token_claims, json!({}));
        assert_eq!(
            *http.userinfo_requests.lock().unwrap(),
            [(
                "https://identity.example/profile".into(),
                "synthetic-access-token".into()
            )]
        );
        assert!(http.post_urls.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn userinfo_rejects_identity_conflicts_and_never_repairs_invalid_tokens() {
    let fixture = external_fixture();
    for (response, expected) in [
        (
            json!({"sub": "other-user", "email": "alice@example.com", "email_verified": true}),
            "oidc_userinfo_subject_mismatch",
        ),
        (
            json!({"sub": "user-1", "email": "other@example.com", "email_verified": true}),
            "oidc_userinfo_email_mismatch",
        ),
        (
            json!({"sub": "user-1", "email": "alice@example.com", "email_verified": false}),
            "oidc_verified_email_required",
        ),
        (
            json!({"sub": "user-1", "email": "alice@example.com", "email_verified": "true"}),
            "oidc_verified_email_required",
        ),
        (
            json!({"sub": "user-1", "email_verified": true}),
            "oidc_verified_email_required",
        ),
    ] {
        let http = userinfo_http(response);
        let provider = KeycloakOidcProvider::new(userinfo_config(), http).unwrap();
        let error = provider
            .validate_tokens(
                fixture["tokens"]["missing_verification"].as_str().unwrap(),
                "access",
                "nonce-1",
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, expected);
    }
    for (token, nonce, expected) in [
        ("unverified", "nonce-1", "oidc_verified_email_required"),
        (
            "string_verification",
            "nonce-1",
            "oidc_verified_email_required",
        ),
        ("verified", "wrong-nonce", "oidc_token_validation_failed"),
    ] {
        let http = userinfo_http(
            json!({"sub": "user-1", "email": "alice@example.com", "email_verified": true}),
        );
        let provider = KeycloakOidcProvider::new(userinfo_config(), http.clone()).unwrap();
        assert_eq!(
            provider
                .validate_tokens(fixture["tokens"][token].as_str().unwrap(), "access", nonce)
                .await
                .unwrap_err()
                .code,
            expected
        );
        assert!(http.userinfo_requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn userinfo_is_opt_in_and_never_sends_bearer_tokens_to_untrusted_endpoints() {
    for endpoint in [
        "https://attacker.example/profile",
        "http://identity.example/profile",
        "https://identity.example/profile?access_token=preset",
        "https://identity.example/profile#fragment",
    ] {
        let http = userinfo_http(json!({}));
        http.discovery.lock().unwrap().as_mut().unwrap()["userinfo_endpoint"] = json!(endpoint);
        let provider = KeycloakOidcProvider::new(userinfo_config(), http.clone()).unwrap();
        assert!(provider.health_check().await.is_err());
        assert!(http.userinfo_requests.lock().unwrap().is_empty());
        assert_eq!(http.get_urls.lock().unwrap().len(), 1);
    }
    let http = userinfo_http(
        json!({"sub": "user-1", "email": "alice@example.com", "email_verified": true}),
    );
    let provider = KeycloakOidcProvider::new(external_config(), http.clone()).unwrap();
    assert!(provider
        .validate_tokens(
            external_fixture()["tokens"]["missing_verification"]
                .as_str()
                .unwrap(),
            "access",
            "nonce-1"
        )
        .await
        .is_err());
    assert!(http.userinfo_requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn configured_prompts_locales_and_freshness_are_typed_and_step_up_only_strengthens() {
    let http = external_http();
    let mut config = external_config();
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
        .any(|(name, value)| name == "prompt" && value == "select_account"));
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
async fn unsupported_prompt_policy_fails_before_credentials_or_key_fetch() {
    let http = external_http();
    http.discovery.lock().unwrap().as_mut().unwrap()["prompt_values_supported"] =
        json!(["consent", "select_account"]);
    let provider = KeycloakOidcProvider::new(external_config(), http.clone()).unwrap();
    assert_eq!(
        provider
            .exchange_code(&exchange_request())
            .await
            .unwrap_err()
            .code,
        "unsupported_oidc_prompt"
    );
    assert_eq!(http.get_urls.lock().unwrap().len(), 1);
    assert!(http.post_urls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn preflight_is_read_only_and_capabilities_contain_no_credentials() {
    let http = external_http();
    let mut config = external_config();
    config.provider_name = Some("Example identity".into());
    config.account_url = Some("https://identity.example/account#security".into());
    config.recovery_url = Some("https://identity.example/recover".into());
    let provider = KeycloakOidcProvider::new(config, http.clone()).unwrap();
    let report = provider.preflight().await.unwrap();
    assert_eq!(report.status, "metadata_compatible");
    assert_eq!(report.compatible_signing_algorithms, ["ES256"]);
    assert_eq!(report.provider.provider_name, "Example identity");
    assert!(!report.provider.registration_supported);
    assert!(!report.provider.passkey_enrollment_supported);
    assert!(!report.provider.provider_logout_supported);
    let serialized = serde_json::to_value(&report).unwrap();
    assert!(serialized.get("client_secret").is_none());
    assert!(serialized["provider"].get("client_id").is_none());
    assert!(http.post_urls.lock().unwrap().is_empty());
    assert!(http.userinfo_requests.lock().unwrap().is_empty());
    for jwks in [
        json!({"keys": []}),
        json!({"keys": [{"kty": "oct", "k": "private"}]}),
        json!({"keys": [{"kty": "RSA", "n": "invalid", "e": "AQAB"}]}),
    ] {
        let http = external_http();
        *http.jwks.lock().unwrap() = VecDeque::from([jwks]);
        assert!(KeycloakOidcProvider::new(external_config(), http)
            .unwrap()
            .preflight()
            .await
            .is_err());
    }
}

#[tokio::test]
async fn preflight_requires_a_public_signing_key_that_core_can_select_unambiguously() {
    let valid_key = external_fixture()["jwks"]["keys"][0].clone();
    let mut missing_kid = valid_key.clone();
    missing_kid.as_object_mut().unwrap().remove("kid");
    let mut private_key = valid_key.clone();
    private_key["rsa_d"] = json!("synthetic-private-material");
    for keys in [
        vec![missing_kid.clone()],
        vec![valid_key.clone(), valid_key.clone()],
        vec![valid_key.clone(), private_key],
    ] {
        let http = external_http();
        *http.jwks.lock().unwrap() = VecDeque::from([json!({"keys": keys})]);
        assert!(KeycloakOidcProvider::new(external_config(), http)
            .unwrap()
            .preflight()
            .await
            .is_err());
    }
    // An unusable unrelated key does not hide a usable unique signing key.
    let http = external_http();
    *http.jwks.lock().unwrap() = VecDeque::from([json!({"keys": [missing_kid, valid_key]})]);
    assert!(KeycloakOidcProvider::new(external_config(), http)
        .unwrap()
        .preflight()
        .await
        .is_ok());
}
