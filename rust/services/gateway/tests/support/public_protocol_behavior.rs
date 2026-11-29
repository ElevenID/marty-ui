mod public_protocol_behavior {
    use super::*;
    use crate::public_protocol::{PublicProtocolProxy, KEYCLOAK_SERVICE};
    use axum::http::HeaderMap;

    struct Captured {
        method: String,
        target: String,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    #[derive(Default)]
    struct Witness {
        requests: tokio::sync::Mutex<Vec<Captured>>,
    }

    async fn owner(State(witness): State<Arc<Witness>>, request: Request) -> Response {
        let (parts, body) = request.into_parts();
        let body = to_bytes(body, 2 * 1024 * 1024).await.unwrap();
        let is_redirect = parts.uri.path().ends_with("/auth");
        let unavailable = parts.uri.path().ends_with("/token/introspect");
        let preflight = parts.method == axum::http::Method::OPTIONS;
        witness.requests.lock().await.push(Captured {
            method: parts.method.to_string(),
            target: parts.uri.to_string(),
            headers: parts.headers,
            body: body.to_vec(),
        });
        let mut response = Response::new(Body::from("protocol-owner"));
        response
            .headers_mut()
            .insert("cache-control", "no-store".parse().unwrap());
        if is_redirect {
            *response.status_mut() = StatusCode::FOUND;
            response.headers_mut().insert("location", "https://public.example:8443/realms/11id/login-actions/authenticate?session_code=owner".parse().unwrap());
            response.headers_mut().append(
                "set-cookie",
                "AUTH_SESSION_ID=first; Path=/realms/11id/; Secure; HttpOnly; SameSite=Lax"
                    .parse()
                    .unwrap(),
            );
            response.headers_mut().append(
                "set-cookie",
                "KC_RESTART=second; Path=/realms/11id/; Secure; HttpOnly; SameSite=Lax"
                    .parse()
                    .unwrap(),
            );
        } else if unavailable {
            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        } else if preflight {
            *response.status_mut() = StatusCode::NO_CONTENT;
            *response.body_mut() = Body::empty();
            response.headers_mut().insert(
                "access-control-allow-origin",
                "https://client.example".parse().unwrap(),
            );
            response
                .headers_mut()
                .insert("access-control-allow-methods", "POST".parse().unwrap());
            response
                .headers_mut()
                .insert("vary", "Origin, User-Agent".parse().unwrap());
        }
        response
    }

    async fn upstream() -> (String, Arc<Witness>, tokio::task::JoinHandle<()>) {
        let witness = Arc::new(Witness::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .fallback(any(owner))
            .with_state(witness.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{address}"), witness, task)
    }

    fn state(url: &str, realm: Option<&str>, response_limit: usize) -> Arc<GatewayRuntimeState> {
        let registry = Arc::new(
            StaticServiceRegistry::from_urls(&BTreeMap::from([
                ("flows".into(), url.into()),
                (KEYCLOAK_SERVICE.into(), url.into()),
            ]))
            .unwrap(),
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let upstream = Arc::new(
            crate::transport::ReqwestUpstream::with_client(response_limit, client).unwrap(),
        );
        let proxy =
            PublicProtocolProxy::new(registry, upstream, "https://public.example:8443", realm)
                .unwrap();
        let mut state = runtime_state();
        let mutable = Arc::get_mut(&mut state).unwrap();
        crate::public_protocol::add_routes(Arc::get_mut(&mut mutable.routes).unwrap(), realm)
            .unwrap();
        mutable.public_protocol = Some(Arc::new(proxy));
        mutable.owners = Arc::new(UnavailableOwner);
        state
    }

    #[tokio::test]
    async fn public_protocol_preserves_signed_query_and_never_follows_redirects() {
        let (url, witness, task) = upstream().await;
        let router = gateway_router(state(&url, Some("11id"), 4096));
        let target = "/realms/11id/protocol/saml?SAMLRequest=a%2Bb%2Fc&RelayState=a+b&SigAlg=http%3A%2F%2Fsig&Signature=z%3D&same=1&same=2";
        let response = router
            .clone()
            .oneshot(Request::builder().uri(target).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get("etag").is_none());
        let auth = "/realms/11id/protocol/openid-connect/auth?client_id=browser&redirect_uri=https%3A%2F%2Fclient.example%2Fcb";
        let response = router
            .oneshot(Request::builder().uri(auth).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers()["location"],
            "https://public.example:8443/realms/11id/login-actions/authenticate?session_code=owner"
        );
        let cookies = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            cookies,
            [
                "AUTH_SESSION_ID=first; Path=/realms/11id/; Secure; HttpOnly; SameSite=Lax",
                "KC_RESTART=second; Path=/realms/11id/; Secure; HttpOnly; SameSite=Lax",
            ]
        );
        let requests = witness.requests.lock().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].target, target);
        assert_eq!(requests[1].target, auth);
        task.abort();
    }

    #[tokio::test]
    async fn public_protocol_preserves_owner_credentials_and_strips_spoofed_workload_identity() {
        let (url, witness, task) = upstream().await;
        let router = gateway_router(state(&url, Some("11id"), 4096));
        let form = "grant_type=authorization_code&code=a%2Bb%2Fc&redirect_uri=https%3A%2F%2Fclient.example%2Fcb";
        let mut request = Request::builder()
            .method("POST")
            .uri("/realms/11id/protocol/openid-connect/token")
            .header("authorization", "Basic c3ludGhldGljOmNsaWVudA==")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", "AUTH_SESSION_ID=one")
            .header("cookie", "KC_RESTART=two")
            .header("host", "attacker.example")
            .header("forwarded", "proto=http;host=attacker.example")
            .header("x-forwarded-host", "attacker.example")
            .header("x-forwarded-proto", "http")
            .body(Body::from(form))
            .unwrap();
        for name in [
            "x-user-id",
            "x-authenticated-user-id",
            "x-organization-id",
            "x-api-key",
            "x-service-token",
            "x-grpc-service-token",
            "grpc-service-token",
            "x-internal-api-key",
            "x-forwarded-for",
            "x-real-ip",
        ] {
            request
                .headers_mut()
                .insert(name, "spoofed".parse().unwrap());
        }
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/realms/11id/protocol/openid-connect/userinfo")
                    .header("authorization", "Bearer provider-token")
                    .header("dpop", "provider-proof")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let requests = witness.requests.lock().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].body, form.as_bytes());
        assert_eq!(
            requests[0].headers["authorization"],
            "Basic c3ludGhldGljOmNsaWVudA=="
        );
        assert_eq!(
            requests[0].headers["cookie"],
            "AUTH_SESSION_ID=one; KC_RESTART=two"
        );
        assert_eq!(requests[0].headers["host"], "public.example:8443");
        assert_eq!(
            requests[0].headers["x-forwarded-host"],
            "public.example:8443"
        );
        assert_eq!(requests[0].headers["x-forwarded-proto"], "https");
        assert_eq!(requests[0].headers["x-forwarded-port"], "8443");
        for name in [
            "x-user-id",
            "x-authenticated-user-id",
            "x-organization-id",
            "x-api-key",
            "x-service-token",
            "x-grpc-service-token",
            "grpc-service-token",
            "x-internal-api-key",
            "x-forwarded-for",
            "x-real-ip",
            "forwarded",
        ] {
            assert!(
                !requests[0].headers.contains_key(name),
                "forwarded private header {name}"
            );
        }
        assert_eq!(
            requests[1].headers["authorization"],
            "Bearer provider-token"
        );
        assert_eq!(requests[1].headers["dpop"], "provider-proof");
        task.abort();
    }

    #[tokio::test]
    async fn public_protocol_never_replays_or_retries_token_exchanges_and_keeps_owner_cors() {
        let (url, witness, task) = upstream().await;
        let router = gateway_router(state(&url, Some("11id"), 4096));
        for _ in 0..2 {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/realms/11id/protocol/openid-connect/token")
                        .header("idempotency-key", "same-client-key")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from("grant_type=authorization_code&code=single-use"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response.headers().contains_key("idempotency-replayed"));
        }
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/realms/11id/protocol/openid-connect/token/introspect")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("token=synthetic"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response = router
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/realms/11id/protocol/openid-connect/token")
                    .header("origin", "https://beta.elevenidllc.com")
                    .header("access-control-request-method", "POST")
                    .header("access-control-request-headers", "authorization")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response.headers()["access-control-allow-origin"],
            "https://client.example"
        );
        assert_eq!(response.headers()["access-control-allow-methods"], "POST");
        assert_eq!(response.headers()["vary"], "Origin, User-Agent");
        let requests = witness.requests.lock().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[3].method, "OPTIONS");
        assert_eq!(
            requests[3].headers["origin"],
            "https://beta.elevenidllc.com"
        );
        task.abort();
    }

    #[tokio::test]
    async fn public_protocol_admits_only_selected_realm_and_flow_did() {
        let (url, witness, task) = upstream().await;
        let router = gateway_router(state(&url, Some("11id"), 4096));
        for (method, path) in [
            ("GET", "/realms/master/.well-known/openid-configuration"),
            ("GET", "/realms/other/protocol/openid-connect/certs"),
            ("GET", "/realms/11id/admin"),
            ("POST", "/realms/11id/clients-registrations/openid-connect"),
            ("GET", "/realms/11id/protocol/openid-connect/token"),
            ("GET", "/resources/cache/admin/theme/admin.js"),
            ("GET", "/realms/11id/login-actions/../../master"),
            ("GET", "/realms/11id/login-actions/%2e%2e/%2e%2e/master"),
            ("GET", "/realms/11id/login-actions//authenticate"),
            ("POST", "/oid4vp/did.json"),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "admitted {method} {path}"
            );
        }
        let disabled = gateway_router(state(&url, None, 4096));
        for path in [
            "/realms/11id/.well-known/openid-configuration",
            "/resources/cache/login/theme/login.css",
        ] {
            let response = disabled
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        assert!(witness.requests.lock().await.is_empty());
        let response = disabled
            .oneshot(
                Request::builder()
                    .uri("/oid4vp/did.json")
                    .header("authorization", "Bearer do-not-send-to-flow")
                    .header("cookie", "sessionId=do-not-send-to-flow")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let requests = witness.requests.lock().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].target, "/oid4vp/did.json");
        assert!(!requests[0].headers.contains_key("authorization"));
        assert!(!requests[0].headers.contains_key("cookie"));
        task.abort();
    }

    #[tokio::test]
    async fn public_protocol_bounds_bodies_and_rejects_ambiguous_credentials() {
        let (url, witness, task) = upstream().await;
        let mut limited = state(&url, Some("11id"), 4096);
        Arc::get_mut(&mut limited).unwrap().maximum_body_bytes = 8;
        let router = gateway_router(limited);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/realms/11id/protocol/saml")
                    .header("content-type", "application/xml")
                    .body(Body::from("0123456789"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/realms/11id/protocol/openid-connect/userinfo")
                    .header("authorization", "Bearer first")
                    .header("authorization", "Bearer second")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(witness.requests.lock().await.is_empty());
        let response = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/realms/11id/protocol/saml")
                    .header("content-type", "application/xml")
                    .body(Body::from("<saml/>"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = gateway_router(state(&url, Some("11id"), 4))
            .oneshot(
                Request::builder()
                    .uri("/realms/11id/protocol/openid-connect/certs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(witness.requests.lock().await.len(), 2);
        task.abort();
    }

    #[tokio::test]
    async fn public_protocol_keeps_device_and_saml_continuations_in_the_selected_realm() {
        let (url, witness, task) = upstream().await;
        let router = gateway_router(state(&url, Some("11id"), 4096));
        for (method, path, content_type, body) in [
            (
                "GET",
                "/realms/11id/device?user_code=ABCD-EFGH",
                "application/x-www-form-urlencoded",
                "",
            ),
            (
                "POST",
                "/realms/11id/device/",
                "application/x-www-form-urlencoded",
                "user_code=ABCD-EFGH",
            ),
            (
                "GET",
                "/realms/11id/device/status",
                "application/x-www-form-urlencoded",
                "",
            ),
            (
                "GET",
                "/realms/11id/protocol/saml/clients/customer-app?RelayState=a%2Bb",
                "application/x-www-form-urlencoded",
                "",
            ),
            (
                "POST",
                "/realms/11id/protocol/saml/resolve",
                "application/soap+xml",
                "<soap/>",
            ),
            (
                "GET",
                "/realms/11id/protocol/openid-connect/forgot-credentials?client_id=customer-app",
                "application/x-www-form-urlencoded",
                "",
            ),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("content-type", content_type)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "lost continuation {method} {path}"
            );
        }
        for path in [
            "/realms/other/device",
            "/realms/master/protocol/saml/clients/customer-app",
            "/realms/11id/protocol/saml/clients/customer-app/admin",
        ] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        let requests = witness.requests.lock().await;
        assert_eq!(requests.len(), 6);
        assert_eq!(requests[1].body, b"user_code=ABCD-EFGH");
        assert_eq!(requests[4].body, b"<soap/>");
        task.abort();
    }

    #[tokio::test]
    async fn application_binding_management_keeps_tenant_checks_without_instance_lookup() {
        let mut state = runtime_state();
        Arc::get_mut(&mut state).unwrap().owners = Arc::new(UnavailableOwner);
        let router = gateway_router(state);
        let path = "/v1/flows/application-bindings/credential-login?organization_id=org-1";
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("cookie", "sessionId=valid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // This fixture has view/edit permission, but lacks activation authority.
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/flows/application-bindings/credential-login")
                    .header("cookie", "sessionId=valid")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"organization_id":"org-1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = router
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
