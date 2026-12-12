//! Explicit Organization identity management and Auth account-proof routes.
//! Organization management always requires a session. Auth owns its proof
//! session cookie, Origin, provider registration, state and PKCE validation.
use std::collections::{BTreeMap, BTreeSet};

use mmf_platform::{
    AuthenticationType, HttpMethod, PlatformError, RouteConfig, RouteMatchType, RouteTable,
};
use serde_json::{json, Map, Value};

pub const COLLECTION: &str =
    "/v1/organizations/{organization_id}/members/{member_id}/identity-links";
pub const ITEM: &str =
    "/v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}";
pub const REVOKE: &str = "/v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}/revoke";
pub const MIGRATE: &str = "/v1/organizations/{organization_id}/members/{member_id}/identity-links/{identity_digest}/migrate";
pub const RECOVER: &str =
    "/v1/organizations/{organization_id}/members/{member_id}/identity-links/recover";
pub const PROOF_START: &str = "/v1/auth/identity-ownership/start";
pub const PROOF_RESULT: &str = "/v1/auth/identity-ownership/results/{verification_id}";
pub const PROOF_FINALIZE: &str = "/v1/auth/identity-ownership/finalize/{verification_id}";
pub const FLOW_PROVIDERS: &str = "/v1/flows/application-bindings/{application_id}/oidc-providers";

pub fn add_routes(table: &mut RouteTable) -> Result<(), PlatformError> {
    for (path, methods) in [
        (COLLECTION, vec![HttpMethod::Get, HttpMethod::Post]),
        (ITEM, vec![HttpMethod::Get]),
        (REVOKE, vec![HttpMethod::Post]),
        (MIGRATE, vec![HttpMethod::Post]),
        (RECOVER, vec![HttpMethod::Post]),
    ] {
        table.add(route(path, methods, "organizations", true))?;
    }
    for (path, methods) in [
        (PROOF_START, vec![HttpMethod::Post]),
        (PROOF_RESULT, vec![HttpMethod::Get]),
        (PROOF_FINALIZE, vec![HttpMethod::Get]),
    ] {
        // Matches existing /v1/auth enrollment transport. Auth validates its own
        // current cookie on every proof operation; Gateway supplies no identity.
        table.add(route(path, methods, "auth", false))?;
    }
    table.add(route(FLOW_PROVIDERS, vec![HttpMethod::Get], "flows", true))?;
    Ok(())
}

fn route(
    path: &str,
    methods: Vec<HttpMethod>,
    service: &str,
    session_required: bool,
) -> RouteConfig {
    RouteConfig {
        name: format!("identity-lifecycle:{service}:{path}"),
        pattern: path.into(),
        match_type: if path.contains('{') {
            RouteMatchType::Template
        } else {
            RouteMatchType::Exact
        },
        upstream_service: service.into(),
        methods: methods.into_iter().collect(),
        host: None,
        required_headers: BTreeMap::new(),
        rewrite_path: None,
        timeout_ms: 30_000,
        retries: 0,
        auth_required: session_required,
        authentication_type: if session_required {
            AuthenticationType::Jwt
        } else {
            AuthenticationType::None
        },
        priority: if path == RECOVER { 310 } else { 300 },
        tags: BTreeSet::from(["native-extension".into(), "proxied".into()]),
    }
}

pub fn is_management_path(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.next() == Some("")
        && parts.next() == Some("v1")
        && parts.next() == Some("organizations")
        && parts.next().is_some_and(|id| !id.is_empty())
        && parts.next() == Some("members")
        && parts.next().is_some_and(|id| !id.is_empty())
        && parts.next() == Some("identity-links")
}

pub fn proof_preflight(path: &str, method: &str) -> bool {
    match (path, method) {
        (PROOF_START, "POST") => true,
        (_, "GET") => path
            .strip_prefix("/v1/auth/identity-ownership/results/")
            .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()),
        _ => false,
    }
}

pub fn add_openapi_paths(paths: &mut Map<String, Value>) {
    let digest = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let uuid = json!({"type":"string","format":"uuid"});
    let timestamp = json!({"type":"string","format":"date-time"});
    let link = json!({
        "type":"object","additionalProperties":false,
        "required":["organization_id","member_id","principal_id","identity_digest","issuer","status","created_at","revoked_at","ownership_evidence_id"],
        "properties":{
            "organization_id":uuid,"member_id":uuid,"principal_id":{"type":"string"},
            "identity_digest":digest,"issuer":{"type":["string","null"],"format":"uri"},
            "status":{"type":"string","enum":["active","revoked"]},"created_at":timestamp,
            "revoked_at":{"type":["string","null"],"format":"date-time"},
            "ownership_evidence_id":{"type":["string","null"],"format":"uuid"}
        }
    });
    let mutation = json!({"type":"object","required":["link","revoked_identity_digests"],
        "properties":{"link":link,"revoked_identity_digests":{"type":"array","items":digest}}});
    let enrollment = json!({"type":"object","additionalProperties":false,
        "required":["issuer","subject","ownership_evidence_id"],
        "properties":{"issuer":{"type":"string","format":"uri","maxLength":2048},
            "subject":{"type":"string","minLength":1,"maxLength":255},"ownership_evidence_id":uuid}});
    let mut replacement = enrollment.clone();
    replacement["required"]
        .as_array_mut()
        .expect("static required array")
        .push(json!("reason"));
    replacement["properties"]["reason"] = json!({"type":"string","minLength":1,"maxLength":512});
    for (path, method, operation_id, permission, request, response, description) in [
        (COLLECTION, "get", "list_member_identity_links", "team:view", None,
            json!({"type":"object","required":["items","next_cursor"],"properties":{
                "items":{"type":"array","items":link},"next_cursor":{"type":["string","null"]}}}),
            "Read this member's active links and retained revoked tuples. Raw provider subjects are not returned."),
        (COLLECTION, "post", "register_member_identity_link", "team:manage", Some(enrollment), mutation.clone(),
            "Consume fresh register ownership evidence and link a never-used tuple to the existing canonical member."),
        (ITEM, "get", "get_member_identity_link", "team:view", None, link,
            "Read an exact member-scoped identity digest, including a retained revoked link."),
        (REVOKE, "post", "revoke_member_identity_link", "team:manage",
            Some(json!({"type":"object","additionalProperties":false,"required":["reason"],
                "properties":{"reason":{"type":"string","minLength":1,"maxLength":512}}})), mutation.clone(),
            "Revoke this exact link. Repeating an already-completed revocation preserves the original tombstone."),
        (MIGRATE, "post", "migrate_member_identity_link", "team:manage", Some(replacement.clone()), mutation.clone(),
            "Consume migrate evidence bound to this active source digest. Atomically retire the source and link a never-used tuple to the same principal."),
        (RECOVER, "post", "recover_member_identity_links", "team:manage", Some(replacement), mutation,
            "Consume recover evidence. Atomically revoke every active link for this member and link a never-used tuple to the same principal."),
    ] {
        let mut parameters = vec![
            json!({"name":"organization_id","in":"path","required":true,"schema":uuid}),
            json!({"name":"member_id","in":"path","required":true,"schema":uuid}),
        ];
        if path.contains("{identity_digest}") {
            parameters.push(json!({"name":"identity_digest","in":"path","required":true,"schema":digest}));
        }
        if path == COLLECTION && method == "get" {
            parameters.push(json!({"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":100,"default":50}}));
            parameters.push(json!({"name":"cursor","in":"query","schema":digest}));
        }
        let status = if path == COLLECTION && method == "post" { "201" } else { "200" };
        let mut responses = Map::new();
        responses.insert(status.into(), json!({"description":"Committed result; no-store",
            "content":{"application/json":{"schema":response}}}));
        for (code, message) in [
            ("400", "Invalid request"), ("401", "Current session required; API keys are not accepted"),
            ("403", "Current tenant membership or permission denied; only an owner can change an owner's links"),
            ("404", "Scoped member or link unavailable"),
            ("409", "Tuple reserved, source changed, or ownership evidence expired, consumed, or mismatched"),
            ("503", "Backend unavailable; no partial identity mutation is committed"),
        ] {
            responses.insert(code.into(), json!({"description":message}));
        }
        let mut operation = json!({"operationId":operation_id,"tags":["organizations"],
            "description":description,"security":[{"sessionCookie":[]}],"x-required-permission":permission,
            "parameters":parameters,"responses":responses});
        if let Some(request) = request {
            operation["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":request}}});
        }
        paths.entry(path.to_owned()).or_insert_with(|| json!({}))[method] = operation;
    }
    let selector = json!({"type":"object","additionalProperties":false,
        "required":["id","revision","configuration_digest"],"properties":{
            "id":{"type":"string"},"revision":{"type":"integer","minimum":1},
            "configuration_digest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}}});
    paths.insert(PROOF_START.into(), json!({"post":{
        "operationId":"start_identity_ownership_proof","tags":["auth"],"security":[{"sessionCookie":[]}],
        "description":"Auth binds the current administrator session, allowed Origin, approved provider registration and exact purpose to a short-lived account-control proof. No browser-selected provider endpoints are accepted.",
        "requestBody":{"required":true,"content":{"application/json":{"schema":{
            "type":"object","additionalProperties":false,
            "required":["organization_id","application_id","member_id","principal_id","purpose","provider_registration"],
            "properties":{"organization_id":uuid,"application_id":{"type":"string"},"member_id":uuid,
                "principal_id":{"type":"string"},"purpose":{"type":"string","enum":["register","migrate","recover"]},
                "expected_identity_digest":{"type":["string","null"],"pattern":"^[0-9a-f]{64}$"},"provider_registration":selector}
        }}}},"responses":{"200":{"description":"Auth authorization URL and verification identifier"},
            "401":{"description":"Current administrator session required"},"403":{"description":"Origin, scope, or provider registration denied"}}
    }}));
    paths.insert(PROOF_RESULT.into(), json!({"get":{
        "operationId":"get_identity_ownership_proof_result","tags":["auth"],"security":[{"sessionCookie":[]}],
        "parameters":[{"name":"verification_id","in":"path","required":true,"schema":uuid}],
        "description":"Returns only the result bound to this current administrator session and allowed Origin. Organization evidence is consumed by the corresponding management mutation.",
        "responses":{"200":{"description":"Evidence identifier, expiry, exact issuer/subject, purpose and target scope; no-store"},
            "401":{"description":"Current session required"},"404":{"description":"Proof result unavailable for this session"}}
    }}));
    paths.insert(PROOF_FINALIZE.into(), json!({"get":{
        "operationId":"finalize_identity_ownership_proof","tags":["auth"],"security":[{"sessionCookie":[]}],
        "parameters":[{"name":"verification_id","in":"path","required":true,"schema":uuid}],
        "description":"Same-site continuation for a verified provider response. Auth revalidates the exact initiating management session before recording Organization evidence, without extending the proof expiry, then returns to the fixed console continuation.",
        "responses":{"303":{"description":"Return to the configured team UI"},
            "401":{"description":"Initiating management session required"},"404":{"description":"Verified continuation unavailable"}}
    }}));
    paths.insert(FLOW_PROVIDERS.into(), json!({"get":{
        "operationId":"list_application_oidc_providers","tags":["flows"],
        "security":[{"sessionCookie":[]},{"bearerAuth":[]},{"apiKeyAuth":[]}],
        "x-required-permission":"flow-definition:view",
        "parameters":[{"name":"application_id","in":"path","required":true,"schema":{"type":"string"}},
            {"name":"organization_id","in":"query","required":true,"schema":uuid}],
        "description":"Read public provider registration metadata approved for this organization's application binding.",
        "responses":{"200":{"description":"Scoped approved provider registrations"},
            "403":{"description":"Current tenant or flow-definition:view permission denied"}}
    }}));
}
