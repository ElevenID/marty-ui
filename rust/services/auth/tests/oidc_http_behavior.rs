use std::sync::{Arc, Mutex};

use axum::{
    http::{header, HeaderMap, Request, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use base64::Engine as _;
use marty_auth::{
    oidc_config_from_values, KeycloakOidcProvider, OidcCodeExchange, OidcHttpClient, OidcProvider,
    ReqwestOidcHttpClient,
};
use serde_json::json;

async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (origin, task)
}

fn client() -> ReqwestOidcHttpClient {
    marty_service_runtime::install_tls_crypto_provider();
    ReqwestOidcHttpClient::new().unwrap()
}

#[tokio::test]
async fn native_revocation_scopes_the_client_and_always_attempts_local_cleanup() {
    for grant_status in [
        StatusCode::NO_CONTENT,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::TEMPORARY_REDIRECT,
    ] {
        let observations = Arc::new(Mutex::new(Vec::new()));
        let grants = observations.clone();
        let logout = observations.clone();
        let (origin, server) = serve(
            Router::new()
                .route(
                    "/auth/v1/user/oauth/grants",
                    delete(move |headers: HeaderMap, uri: axum::http::Uri| {
                        let grants = grants.clone();
                        async move {
                            assert_eq!(headers["apikey"], "sb_publishable_synthetic");
                            assert_eq!(
                                headers[header::AUTHORIZATION],
                                "Bearer synthetic-native-token"
                            );
                            assert_eq!(uri.query(), Some("client_id=fixture-client"));
                            grants.lock().unwrap().push("grant");
                            (
                                grant_status,
                                [(header::LOCATION, "https://attacker.invalid/")],
                            )
                        }
                    }),
                )
                .route(
                    "/auth/v1/logout",
                    post(move |headers: HeaderMap, uri: axum::http::Uri| {
                        let logout = logout.clone();
                        async move {
                            assert_eq!(
                                headers[header::AUTHORIZATION],
                                "Bearer synthetic-native-token"
                            );
                            assert_eq!(uri.query(), Some("scope=local"));
                            logout.lock().unwrap().push("local");
                            StatusCode::NO_CONTENT
                        }
                    }),
                ),
        )
        .await;
        let result = client()
            .revoke_supabase_bootstrap(
                &format!("{origin}/auth/v1"),
                "sb_publishable_synthetic",
                "fixture-client",
                "synthetic-native-token",
            )
            .await;
        assert_eq!(result.is_ok(), grant_status == StatusCode::NO_CONTENT);
        assert_eq!(*observations.lock().unwrap(), ["grant", "local"]);
        server.abort();
    }
}

#[tokio::test]
async fn basic_credentials_are_form_encoded_before_header_encoding_and_absent_from_body() {
    let observed = Arc::new(Mutex::new(None));
    let capture = observed.clone();
    let (origin, server) = serve(Router::new().route(
        "/realms/marty/protocol/openid-connect/token",
        post(move |headers: HeaderMap, body: String| {
            let capture = capture.clone();
            async move {
                *capture.lock().unwrap() = Some((headers, body));
                Json(json!({
                    "access_token": "synthetic-access",
                    "token_type": "Bearer",
                    "id_token": "raw-id-token"
                }))
            }
        }),
    ))
    .await;
    let config = oidc_config_from_values([
        ("KEYCLOAK_REALM".into(), "marty".into()),
        ("OIDC_ISSUER_URL".into(), format!("{origin}/realms/marty")),
        (
            "OIDC_EXTERNAL_ISSUER_URL".into(),
            "https://identity.example/realms/marty".into(),
        ),
        ("OIDC_CLIENT_ID".into(), "client:id with+space".into()),
        (
            "OIDC_CLIENT_SECRET".into(),
            "synthetic:secret with+space".into(),
        ),
        (
            "OIDC_TOKEN_ENDPOINT_AUTH_METHOD".into(),
            "client_secret_basic".into(),
        ),
        (
            "OIDC_REDIRECT_URI".into(),
            "https://ui.example/v1/auth/callback".into(),
        ),
        ("OIDC_ALLOWED_ALGORITHMS".into(), "ES256".into()),
    ])
    .unwrap();
    let provider = KeycloakOidcProvider::new(config, Arc::new(client())).unwrap();
    let tokens = provider
        .exchange_code(&OidcCodeExchange {
            code: "synthetic-code".into(),
            code_verifier: "synthetic-verifier".into(),
            redirect_uri: None,
        })
        .await
        .unwrap();
    assert_eq!(tokens.access_token, "synthetic-access");
    assert_eq!(tokens.id_token.as_deref(), Some("raw-id-token"));
    let (headers, body) = observed.lock().unwrap().take().unwrap();
    let expected = base64::engine::general_purpose::STANDARD
        .encode("client%3Aid+with%2Bspace:synthetic%3Asecret+with%2Bspace");
    assert_eq!(headers[header::AUTHORIZATION], format!("Basic {expected}"));
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "application/x-www-form-urlencoded"
    );
    assert!(!body.contains("client_id"));
    assert!(!body.contains("secret"));
    assert!(body.contains("code_verifier=synthetic-verifier"));
    server.abort();
}

#[tokio::test]
async fn authenticated_requests_never_follow_redirects_or_forward_credentials() {
    let forwarded = Arc::new(Mutex::new(0_u32));
    let capture = forwarded.clone();
    let destination = get(move || {
        let capture = capture.clone();
        async move {
            *capture.lock().unwrap() += 1;
            Json(json!({}))
        }
    })
    .post({
        let capture = forwarded.clone();
        move || {
            let capture = capture.clone();
            async move {
                *capture.lock().unwrap() += 1;
                Json(json!({}))
            }
        }
    });
    let (destination_origin, destination_server) =
        serve(Router::new().route("/collect", destination)).await;
    let location = format!("{destination_origin}/collect");
    let redirect = move || {
        let location = location.clone();
        async move {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, location)],
            )
                .into_response()
        }
    };
    let (origin, server) =
        serve(Router::new().route("/redirect", get(redirect.clone()).post(redirect))).await;
    let client = client();
    assert!(client
        .get_userinfo_json_object(&format!("{origin}/redirect"), "synthetic-bearer", 1024)
        .await
        .is_err());
    let credentials = base64::engine::general_purpose::STANDARD.encode("client:synthetic-secret");
    let request = Request::builder()
        .method("POST")
        .uri(format!("{origin}/redirect"))
        .header(header::AUTHORIZATION, format!("Basic {credentials}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(b"grant_type=authorization_code&code=synthetic-code".to_vec())
        .unwrap();
    assert!(client
        .request(request, 1024, "token response")
        .await
        .is_err());
    assert_eq!(*forwarded.lock().unwrap(), 0);
    server.abort();
    destination_server.abort();
}

#[tokio::test]
async fn raw_token_transport_bounds_responses_and_redacts_http_failure_details() {
    let (origin, server) = serve(
        Router::new()
            .route(
                "/large",
                post(|| async { Json(json!({"access_token": "x".repeat(2048)})) }),
            )
            .route(
                "/failure",
                post(|| async {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "error": "invalid_grant",
                            "error_description": "private-provider-detail"
                        })),
                    )
                }),
            )
            .route(
                "/trailing",
                post(|| async {
                    r#"{"access_token":"private-token","token_type":"Bearer"} private-trailer"#
                }),
            )
            .route(
                "/extra-value",
                post(|| async {
                    r#"{"access_token":"private-token","token_type":"Bearer"} {"private-second":true}"#
                }),
            ),
    )
    .await;
    let client = client();
    for (path, expected_code) in [
        ("large", "oidc_resource_limit"),
        (
            "failure?client_secret=private-query-secret",
            "oidc_http_request_failed",
        ),
        ("trailing", "invalid_oidc_token_response"),
        ("extra-value", "invalid_oidc_token_response"),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri(format!("{origin}/{path}"))
            .header(header::AUTHORIZATION, "Basic private-credentials")
            .body(Vec::new())
            .unwrap();
        let error = client
            .request(request, 128, "token response")
            .await
            .unwrap_err();
        assert_eq!(error.code, expected_code);
        for diagnostic in [error.to_string(), format!("{error:?}")] {
            assert!(!diagnostic.contains("private-"));
            assert!(!diagnostic.contains(&origin));
        }
    }
    server.abort();
}

#[tokio::test]
async fn userinfo_uses_only_bearer_header_and_enforces_response_bounds_and_shape() {
    let observed = Arc::new(Mutex::new(None));
    let capture = observed.clone();
    let (origin, server) = serve(
        Router::new()
            .route(
                "/profile",
                get(move |headers: HeaderMap| {
                    let capture = capture.clone();
                    async move {
                        *capture.lock().unwrap() = Some(headers);
                        Json(json!({"sub": "user-1"}))
                    }
                }),
            )
            .route(
                "/large",
                get(|| async { Json(json!({"data": "x".repeat(2048)})) }),
            )
            .route("/array", get(|| async { Json(json!([{"sub": "user-1"}])) })),
    )
    .await;
    let client = client();
    assert_eq!(
        client
            .get_userinfo_json_object(&format!("{origin}/profile"), "synthetic-bearer", 1024)
            .await
            .unwrap()["sub"],
        "user-1"
    );
    assert_eq!(
        observed.lock().unwrap().as_ref().unwrap()[header::AUTHORIZATION],
        "Bearer synthetic-bearer"
    );
    for path in ["large", "array"] {
        assert!(client
            .get_userinfo_json_object(&format!("{origin}/{path}"), "synthetic-bearer", 128)
            .await
            .is_err());
    }
    server.abort();
}
