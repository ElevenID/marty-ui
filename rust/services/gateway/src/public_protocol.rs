//! Bounded public ingress for protocol owners. These routes keep their own
//! OAuth/OIDC/SAML client, bearer-token, session and CSRF checks; a Marty console
//! session is neither required nor substituted for those protocol identities.
//! Upstreams come only from the deployment registry, never from a request URL.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use axum::{
    body::to_bytes,
    extract::Request,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use mmf_platform::{
    AuthenticationType, GatewayRequest, HttpMethod, PlatformError, RouteConfig, RouteMatchType,
    RouteTable, ServiceQuery, ServiceRegistry,
};
use url::Url;

use crate::transport::ReqwestUpstream;

pub const KEYCLOAK_SERVICE: &str = "keycloak-public";
const MAXIMUM_QUERY_BYTES: usize = 16 * 1024;
const MAXIMUM_PROTOCOL_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum Owner {
    Flow,
    Keycloak,
}

/// Only `admit` can mint this marker, after the bounded path and method match.
#[derive(Clone, Copy)]
pub(crate) struct ProtocolOwnerRequest {
    owner: Owner,
}

pub struct PublicProtocolProxy {
    routes: RouteTable,
    registry: Arc<dyn ServiceRegistry>,
    upstream: Arc<ReqwestUpstream>,
    authority: String,
    scheme: String,
    port: u16,
}

impl PublicProtocolProxy {
    pub fn new(
        registry: Arc<dyn ServiceRegistry>,
        upstream: Arc<ReqwestUpstream>,
        public_origin: &str,
        keycloak_realm: Option<&str>,
    ) -> Result<Self, PlatformError> {
        let origin = Url::parse(public_origin).map_err(|_| invalid_origin())?;
        if !matches!(origin.scheme(), "http" | "https")
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(invalid_origin());
        }
        let authority = origin[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        let mut routes = RouteTable::default();
        add_routes(&mut routes, keycloak_realm)?;
        Ok(Self {
            routes,
            registry,
            upstream,
            authority,
            scheme: origin.scheme().into(),
            port: origin.port_or_known_default().ok_or_else(invalid_origin)?,
        })
    }

    pub(crate) fn admit(&self, method: HttpMethod, path: &str) -> Option<ProtocolOwnerRequest> {
        if !safe_path(path) {
            return None;
        }
        let request = GatewayRequest::new(method, path, 0);
        let found = self.routes.find(&request).ok()?;
        let owner = match found.route.upstream_service.as_str() {
            "flows" => Owner::Flow,
            KEYCLOAK_SERVICE => Owner::Keycloak,
            _ => return None,
        };
        Some(ProtocolOwnerRequest { owner })
    }

    pub(crate) async fn dispatch(
        &self,
        admitted: ProtocolOwnerRequest,
        request: Request,
        maximum_body_bytes: usize,
    ) -> Response {
        let (parts, body) = request.into_parts();
        let raw_query = parts.uri.query();
        if raw_query.is_some_and(|query| query.len() > MAXIMUM_QUERY_BYTES) {
            return axum::http::StatusCode::URI_TOO_LONG.into_response();
        }
        let method = match parts.method.as_str() {
            "GET" => HttpMethod::Get,
            "HEAD" => HttpMethod::Head,
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            "PATCH" => HttpMethod::Patch,
            "DELETE" => HttpMethod::Delete,
            "OPTIONS" => HttpMethod::Options,
            _ => return axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response(),
        };
        // Recheck at dispatch, so future middleware cannot widen admission by
        // changing the URI or method while retaining an extension marker.
        if self
            .admit(method, parts.uri.path())
            .is_none_or(|current| current.owner != admitted.owner)
        {
            return axum::http::StatusCode::NOT_FOUND.into_response();
        }
        let body = match to_bytes(body, maximum_body_bytes.min(MAXIMUM_PROTOCOL_BODY_BYTES)).await {
            Ok(body) => body,
            Err(_) => return axum::http::StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        };
        let mut headers = match protocol_headers(&parts.headers, admitted.owner) {
            Ok(headers) => headers,
            Err(()) => return axum::http::StatusCode::BAD_REQUEST.into_response(),
        };
        // The external authority is deployment configuration. Never trust a
        // caller's Host, Forwarded or X-Forwarded-* values for issuer URLs.
        headers.insert("host".into(), self.authority.clone());
        headers.insert("x-forwarded-host".into(), self.authority.clone());
        headers.insert("x-forwarded-proto".into(), self.scheme.clone());
        headers.insert("x-forwarded-port".into(), self.port.to_string());
        let mut upstream_request = GatewayRequest::new(method, parts.uri.path(), 0);
        upstream_request.headers = headers;
        upstream_request.body = Some(body.to_vec());
        let service = match admitted.owner {
            Owner::Flow => "flows",
            Owner::Keycloak => KEYCLOAK_SERVICE,
        };
        let instances = self
            .registry
            .discover(&ServiceQuery {
                service_name: service.into(),
                healthy_only: true,
                ..ServiceQuery::default()
            })
            .await;
        let instance = match instances {
            Ok(instances) => match instances.into_iter().next() {
                Some(instance) => instance,
                None => return axum::http::StatusCode::BAD_GATEWAY.into_response(),
            },
            Err(_) => return axum::http::StatusCode::BAD_GATEWAY.into_response(),
        };
        // One send only. Authorization codes, refresh tokens, logout and signed
        // responses must never enter the generic retry or idempotency cache.
        match self
            .upstream
            .send_protocol(&instance, upstream_request, raw_query)
            .await
        {
            Ok(mut response) => {
                strip_hop_by_hop(&mut response.headers);
                crate::runtime::upstream_response(response)
            }
            Err(PlatformError::UpstreamTimeout(_)) => {
                axum::http::StatusCode::GATEWAY_TIMEOUT.into_response()
            }
            Err(_) => axum::http::StatusCode::BAD_GATEWAY.into_response(),
        }
    }
}

fn invalid_origin() -> PlatformError {
    PlatformError::InvalidConfiguration(
        "public protocol ingress requires a credential-free HTTP(S) origin".into(),
    )
}

pub(crate) fn valid_realm(realm: &str) -> bool {
    !realm.is_empty()
        && realm.len() <= 128
        && realm != "master"
        && realm
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn is_namespace(path: &str) -> bool {
    path == "/realms"
        || path.starts_with("/realms/")
        || path.starts_with("/resources/")
        || path == "/oid4vp"
        || path.starts_with("/oid4vp/")
}

fn safe_path(path: &str) -> bool {
    path.len() <= 2048
        && path.starts_with('/')
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~' | b'@' | b'+')
        })
        && path
            .split('/')
            .skip(1)
            .all(|segment| segment != "." && segment != "..")
        && !path.contains("//")
}

/// Register only the selected realm's public protocol/account/broker surfaces.
/// Provider administration and dynamic client registration are not public routes.
pub fn add_routes(
    table: &mut RouteTable,
    keycloak_realm: Option<&str>,
) -> Result<(), PlatformError> {
    add_route(
        table,
        "/oid4vp/did.json",
        "flows",
        &[HttpMethod::Get, HttpMethod::Head],
    )?;
    let Some(realm) = keycloak_realm else {
        return Ok(());
    };
    if !valid_realm(realm) {
        return Err(PlatformError::InvalidConfiguration(
            "invalid public Keycloak realm".into(),
        ));
    }
    use HttpMethod::{Delete, Get, Head, Options, Patch, Post, Put};
    let root = format!("/realms/{realm}");
    for (suffix, methods) in [
        ("", vec![Get, Head, Options]),
        ("/", vec![Get, Head, Options]),
        (
            "/.well-known/openid-configuration",
            vec![Get, Head, Options],
        ),
        ("/protocol/openid-connect/auth", vec![Get, Post, Options]),
        ("/protocol/openid-connect/token", vec![Post, Options]),
        (
            "/protocol/openid-connect/userinfo",
            vec![Get, Post, Options],
        ),
        ("/protocol/openid-connect/certs", vec![Get, Head, Options]),
        ("/protocol/openid-connect/logout", vec![Get, Post, Options]),
        (
            "/protocol/openid-connect/registrations",
            vec![Get, Post, Options],
        ),
        (
            "/protocol/openid-connect/forgot-credentials",
            vec![Get, Post, Options],
        ),
        ("/protocol/openid-connect/revoke", vec![Post, Options]),
        (
            "/protocol/openid-connect/token/introspect",
            vec![Post, Options],
        ),
        ("/protocol/openid-connect/auth/device", vec![Post, Options]),
        (
            "/protocol/openid-connect/ext/ciba/auth",
            vec![Post, Options],
        ),
        (
            "/protocol/openid-connect/ext/par/request",
            vec![Post, Options],
        ),
        (
            "/protocol/openid-connect/login-status-iframe.html",
            vec![Get, Options],
        ),
        (
            "/protocol/openid-connect/login-status-iframe.html/init",
            vec![Get, Options],
        ),
        (
            "/protocol/openid-connect/3p-cookies/step1.html",
            vec![Get, Options],
        ),
        (
            "/protocol/openid-connect/3p-cookies/step2.html",
            vec![Get, Options],
        ),
        ("/protocol/saml", vec![Get, Post, Options]),
        ("/protocol/saml/descriptor", vec![Get, Head, Options]),
        ("/protocol/saml/clients/{client}", vec![Get, Head, Options]),
        ("/protocol/saml/resolve", vec![Post, Options]),
        ("/device", vec![Get, Post, Options]),
        ("/device/", vec![Get, Post, Options]),
        ("/device/status", vec![Get, Head, Options]),
        ("/login-actions/{path:path}", vec![Get, Post, Options]),
        ("/broker/{provider}", vec![Get, Post, Options]),
        ("/broker/{provider}/", vec![Get, Post, Options]),
        ("/broker/{provider}/{path:path}", vec![Get, Post, Options]),
        (
            "/account",
            vec![Get, Head, Post, Put, Patch, Delete, Options],
        ),
        (
            "/account/",
            vec![Get, Head, Post, Put, Patch, Delete, Options],
        ),
        (
            "/account/{path:path}",
            vec![Get, Head, Post, Put, Patch, Delete, Options],
        ),
    ] {
        add_route(
            table,
            &format!("{root}{suffix}"),
            KEYCLOAK_SERVICE,
            &methods,
        )?;
    }
    for surface in ["login", "account", "common"] {
        add_route(
            table,
            &format!("/resources/{{version}}/{surface}/{{path:path}}"),
            KEYCLOAK_SERVICE,
            &[Get, Head],
        )?;
    }
    Ok(())
}

fn add_route(
    table: &mut RouteTable,
    pattern: &str,
    service: &str,
    methods: &[HttpMethod],
) -> Result<(), PlatformError> {
    table.add(RouteConfig {
        name: format!("public-protocol:{pattern}"),
        pattern: pattern.into(),
        match_type: if pattern.contains('{') {
            RouteMatchType::Template
        } else {
            RouteMatchType::Exact
        },
        upstream_service: service.into(),
        methods: methods.iter().copied().collect(),
        host: None,
        required_headers: BTreeMap::new(),
        rewrite_path: None,
        timeout_ms: 30_000,
        retries: 0,
        auth_required: false,
        authentication_type: AuthenticationType::None,
        priority: 200,
        tags: BTreeSet::from(["native-extension".into(), "protocol-owner".into()]),
    })
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn protocol_headers(headers: &HeaderMap, owner: Owner) -> Result<BTreeMap<String, String>, ()> {
    let connection = headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|value| value.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let mut forwarded = BTreeMap::new();
    // Deliberately excludes all Marty workload/tenant/actor headers, API keys,
    // incoming forwarding metadata and caller-selected upstream headers.
    for name in [
        "accept",
        "accept-language",
        "accept-encoding",
        "content-type",
        "origin",
        "referer",
        "user-agent",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-fetch-user",
        "access-control-request-method",
        "access-control-request-headers",
        "if-none-match",
        "if-modified-since",
    ] {
        if connection.contains(name) {
            continue;
        }
        let values = headers.get_all(name).iter().collect::<Vec<_>>();
        if values.len() > 1
            && !matches!(
                name,
                "accept"
                    | "accept-language"
                    | "accept-encoding"
                    | "if-none-match"
                    | "access-control-request-headers"
            )
        {
            return Err(());
        }
        if !values.is_empty() {
            forwarded.insert(
                name.into(),
                values
                    .iter()
                    .map(|value| value.to_str().map_err(|_| ()))
                    .collect::<Result<Vec<_>, _>>()?
                    .join(", "),
            );
        }
    }
    if matches!(owner, Owner::Keycloak) {
        let proof = headers.get_all("dpop").iter().collect::<Vec<_>>();
        if proof.len() > 1 {
            return Err(());
        }
        if !connection.contains("dpop") {
            if let Some(value) = proof.first() {
                forwarded.insert("dpop".into(), value.to_str().map_err(|_| ())?.into());
            }
        }
        let authorization = headers.get_all("authorization").iter().collect::<Vec<_>>();
        if authorization.len() > 1 {
            return Err(());
        }
        if !connection.contains("authorization") {
            if let Some(value) = authorization.first() {
                forwarded.insert(
                    "authorization".into(),
                    value.to_str().map_err(|_| ())?.into(),
                );
            }
        }
        if !connection.contains("cookie") {
            let cookies = headers
                .get_all("cookie")
                .iter()
                .map(|value| value.to_str().map_err(|_| ()))
                .collect::<Result<Vec<_>, _>>()?;
            if !cookies.is_empty() {
                forwarded.insert("cookie".into(), cookies.join("; "));
            }
        }
    }
    Ok(forwarded)
}

fn strip_hop_by_hop(headers: &mut BTreeMap<String, String>) {
    let connection = headers
        .get("connection")
        .map(|value| {
            value
                .split(',')
                .map(|value| value.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for name in connection {
        headers.remove(&name);
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
}
