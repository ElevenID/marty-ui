//! Explicit review routes and the Auth-owned pre-session continuation transport.
//! Private Flow composition RPCs are deliberately absent from this public table.
use std::collections::{BTreeMap, BTreeSet};

use mmf_platform::{
    AuthenticationType, HttpMethod, PlatformError, RouteConfig, RouteMatchType, RouteTable,
};
use serde_json::{json, Map, Value};

pub const APPROVAL: &str = "/v1/flows/instances/{instance_id}/authentication-approval";
pub const DECISION: &str = "/v1/flows/instances/{instance_id}/authentication-approval/decision";
pub const CONTINUATION: &str = "/v1/auth/continuation";
pub const ADVANCE: &str = "/v1/auth/continuation/advance";
pub const FINISH: &str = "/v1/auth/continuation/finish";
pub const CANCEL: &str = "/v1/auth/continuation/cancel";

pub fn add_routes(table: &mut RouteTable) -> Result<(), PlatformError> {
    for (path, method, service, session_required) in [
        (APPROVAL, HttpMethod::Get, "flows", true),
        (DECISION, HttpMethod::Post, "flows", true),
        (CONTINUATION, HttpMethod::Get, "auth", false),
        (ADVANCE, HttpMethod::Post, "auth", false),
        (FINISH, HttpMethod::Post, "auth", false),
        (CANCEL, HttpMethod::Post, "auth", false),
    ] {
        table.add(RouteConfig {
            name: format!("authentication-composition:{service}:{path}"),
            pattern: path.into(),
            match_type: if path.contains('{') {
                RouteMatchType::Template
            } else {
                RouteMatchType::Exact
            },
            upstream_service: service.into(),
            methods: BTreeSet::from([method]),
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
            priority: 300,
            tags: BTreeSet::from(["native-extension".into(), "proxied".into()]),
        })?;
    }
    Ok(())
}

pub fn is_review_path(path: &str) -> bool {
    path.strip_prefix("/v1/flows/instances/")
        .and_then(|suffix| suffix.split_once('/'))
        .is_some_and(|(id, operation)| {
            !id.is_empty()
                && matches!(
                    operation,
                    "authentication-approval" | "authentication-approval/decision"
                )
        })
}

pub fn continuation_preflight(path: &str, method: &str) -> bool {
    matches!(
        (path, method),
        (CONTINUATION, "GET") | (ADVANCE | FINISH | CANCEL, "POST")
    )
}

pub fn add_openapi_paths(paths: &mut Map<String, Value>) {
    let principal = json!({"type":"string","minLength":1,"maxLength":255});
    let nullable_timestamp = json!({"type":["string","null"],"format":"date-time"});
    let view = json!({
        "type":"object","additionalProperties":false,
        "required":["schema_version","instance_id","organization_id","application_id","subject_principal_id",
            "status","revision","approver_principal_ids","created_at","expires_at","decided_at","decided_by","reason","consumed_at"],
        "properties":{
            "schema_version":{"type":"integer","const":1},"instance_id":principal,
            "organization_id":principal,"application_id":{"type":"string"},"subject_principal_id":principal,
            "status":{"type":"string","enum":["pending","approved","rejected","expired","cancelled","consumed"]},
            "revision":{"type":"integer","minimum":1},
            "approver_principal_ids":{"type":"array","minItems":1,"maxItems":32,"uniqueItems":true,"items":principal},
            "created_at":{"type":"string","format":"date-time"},"expires_at":{"type":"string","format":"date-time"},
            "decided_at":nullable_timestamp,"decided_by":{"type":["string","null"]},
            "reason":{"type":["string","null"],"maxLength":512},"consumed_at":nullable_timestamp
        }
    });
    for (path, method, operation_id, permission, description) in [
        (APPROVAL, "get", "get_authentication_approval", "flow-instance:view",
            "Read the durable approval for this exact authentication composition. Reading does not create a review or advance a login."),
        (DECISION, "post", "decide_authentication_approval", "flow-instance:advance",
            "Record one revision-checked decision from an active, explicitly allowed reviewer other than the login subject. Approval does not complete login; Auth separately consumes the exact result after checking current reviewer authority."),
    ] {
        let mut operation = json!({"operationId":operation_id,"tags":["flows"],
            "security":[{"sessionCookie":[]}],"x-required-permission":permission,"description":description,
            "parameters":[{"name":"instance_id","in":"path","required":true,"schema":principal}],
            "responses":{
                "200":{"description":"Current approval; no-store","content":{"application/json":{"schema":view}}},
                "400":{"description":"Invalid request"},"401":{"description":"Current user session required; bearer and API-key reviewers are not accepted"},
                "403":{"description":"Live tenant permission, approver allowlist or no-self-approval requirement denied"},
                "404":{"description":"Authentication approval unavailable"},
                "409":{"description":"Stale revision, terminal decision or changed parent/binding/definition"},
                "503":{"description":"Live authorization provider unavailable"}
            }});
        if path == DECISION {
            operation["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{
                "type":"object","additionalProperties":false,"required":["decision","expected_revision","reason"],
                "properties":{"decision":{"type":"string","enum":["approve","reject"]},
                    "expected_revision":{"type":"integer","minimum":1},
                    "reason":{"type":"string","minLength":1,"maxLength":512,
                        "description":"Required nonblank explanation, at most 512 UTF-8 bytes, without control characters."}}
            }}}});
        }
        let mut item = Map::new();
        item.insert(method.into(), operation);
        paths.insert(path.into(), Value::Object(item));
    }
    for (path, method, operation_id, description) in [
        (CONTINUATION, "get", "get_authentication_continuation",
            "Read only the authentication continuation bound to Auth's secret pre-session cookie and allowed browser origin. This does not create an application session."),
        (ADVANCE, "post", "advance_authentication_continuation",
            "Ask Auth to advance its cookie-bound composition through owner-validated credential or approval evidence. Browser-supplied success claims are not accepted."),
        (FINISH, "post", "finish_authentication_continuation",
            "Ask Auth to consume its completed composition and finish the original registered login response. Only Auth can issue the resulting session or authorization response."),
        (CANCEL, "post", "cancel_authentication_continuation",
            "Cancel the exact pending authentication identified by Auth's secret continuation cookie."),
    ] {
        // Public at Gateway because there is not yet an application session.
        // Auth enforces its independent secret cookie and browser-origin gate.
        let mut operation = json!({"operationId":operation_id,"tags":["auth"],
            "security":[],"description":description,"x-auth-boundary":"auth-pre-session-continuation-cookie",
            "responses":{
                "400":{"description":"Invalid continuation request"},"401":{"description":"Valid continuation cookie required"},
                "403":{"description":"Browser origin or continuation scope denied"},
                "409":{"description":"Continuation is not ready"},
                "503":{"description":"Authentication continuation unavailable"}}});
        if path == CANCEL {
            operation["responses"]["204"] = json!({"description":"Continuation cancelled and cookie cleared; no-store"});
        } else {
            operation["responses"]["200"] = if path == FINISH {
                json!({"description":"Completed authentication and current allowlisted destination; no-store",
                    "content":{"application/json":{"schema":{"type":"object","additionalProperties":false,
                        "required":["redirect_uri"],"properties":{"redirect_uri":{"type":"string","format":"uri"}}}}}})
            } else { json!({"description":"Cookie-bound continuation progress; no-store"}) };
        }
        if method == "post" {
            operation["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{
                "type":"object","additionalProperties":false,"maxProperties":0
            }}}});
        }
        let mut item = Map::new();
        item.insert(method.into(), operation);
        paths.insert(path.into(), Value::Object(item));
    }
}
