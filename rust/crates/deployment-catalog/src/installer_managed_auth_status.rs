//! Read-only reconciliation of retained bootstrap evidence with the two owners.
//! Observations cannot complete a job, replace a receipt or authorize replay.

use super::*;
use std::time::{Duration as StdDuration, Instant};

const COMMON: &[&str] = &[
    "installation_id",
    "request_id",
    "authorization_sha256",
    "organization_id",
    "principal_id",
    "issuer",
];

fn shape(value: &Value, required: &[&str], optional: &[&str]) -> Result<()> {
    let fields = value.as_object().ok_or(REFUSED)?;
    require(
        required.iter().all(|key| fields.contains_key(*key))
            && fields
                .keys()
                .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str())),
    )
}

fn organization_request(grant: &Authorization, authorization_sha256: &str) -> Value {
    json!({
        "schema":"elevenid.installer-managed-auth-organization-status-request/v1",
        "installation_id":grant.boundary.installation_id,
        "request_id":grant.boundary.request_id,
        "authorization_sha256":authorization_sha256,
        "organization_id":grant.boundary.organization_id,
        "member_id":grant.review.member_id,
        "principal_id":grant.review.principal_id,
        "issuer":grant.boundary.issuer,
        "subject":grant.review.subject,
    })
}

fn validate_observation(
    value: &Value,
    request: &Value,
    started: OffsetDateTime,
    finished: OffsetDateTime,
) -> Result<()> {
    require(value["read_only"] == true && value["automatic_replay_allowed"] == false)?;
    for key in COMMON {
        require(value[*key] == request[*key])?;
    }
    let observed = instant(value["observed_at"].as_str().ok_or(REFUSED)?)?;
    // Database time is the owner snapshot time. A bounded clock allowance is
    // diagnostic only and never extends the original authorization lifetime.
    require(
        observed >= started - Duration::seconds(30) && observed <= finished + Duration::seconds(30),
    )
}

fn organization_status(
    raw: &[u8],
    request: &Value,
    started: OffsetDateTime,
    finished: OffsetDateTime,
) -> Result<Value> {
    let value: Value = decode(raw)?;
    shape(
        &value,
        &[
            "schema",
            "installation_id",
            "request_id",
            "authorization_sha256",
            "organization_id",
            "member_id",
            "principal_id",
            "issuer",
            "identity_digest",
            "state",
            "observed_at",
            "read_only",
            "automatic_replay_allowed",
        ],
        &[],
    )?;
    validate_observation(&value, request, started, finished)?;
    let mut identity = b"marty.organization/oidc-identity-link/v1\0".to_vec();
    identity.extend_from_slice(request["issuer"].as_str().ok_or(REFUSED)?.as_bytes());
    identity.push(0);
    identity.extend_from_slice(request["subject"].as_str().ok_or(REFUSED)?.as_bytes());
    require(
        value["schema"] == "elevenid.installer-managed-auth-organization-status/v1"
            && value["member_id"] == request["member_id"]
            && value["identity_digest"] == hash(&identity)
            && matches!(
                value["state"].as_str(),
                Some("unbound" | "linked" | "revoked" | "drift")
            ),
    )?;
    Ok(value)
}

fn flow_status(
    raw: &[u8],
    request: &Value,
    grant: &Authorization,
    authorization_sha256: &str,
    started: OffsetDateTime,
    finished: OffsetDateTime,
) -> Result<Value> {
    let value: Value = decode(raw)?;
    shape(
        &value,
        &[
            "schema",
            "installation_id",
            "request_id",
            "authorization_sha256",
            "request_digest",
            "organization_id",
            "principal_id",
            "application_id",
            "issuer",
            "client_id",
            "flow_definition_id",
            "flow_definition_version",
            "state",
            "observed_at",
            "read_only",
            "automatic_replay_allowed",
            "receipt",
        ],
        &["provider_registration"],
    )?;
    validate_observation(&value, request, started, finished)?;
    require(
        value["schema"] == "elevenid.installer-managed-auth-flow-status/v1"
            && value["request_digest"]
                .as_str()
                .is_some_and(|value| value.strip_prefix("sha256:").is_some_and(digest)),
    )?;
    for key in [
        "application_id",
        "client_id",
        "provider_registration",
        "flow_definition_id",
        "flow_definition_version",
    ] {
        require(value[key] == request[key])?;
    }
    match value["state"].as_str() {
        Some("applied" | "rolled_back") => {
            runtime::flow_receipt(
                &encode(&value["receipt"])?,
                grant,
                authorization_sha256,
                value["state"] == "applied",
            )?;
        }
        Some("not_applied" | "drift") => require(value["receipt"].is_null())?,
        _ => return Err(REFUSED.into()),
    }
    Ok(value)
}

struct RetainedResult {
    value: Value,
    raw: Vec<u8>,
}

fn retained_result(
    view: &LockedInspection,
    grant: &Authorization,
    authorization_sha256: &str,
    applying: bool,
) -> Result<Option<RetainedResult>> {
    let Some(raw) = view.diagnostic_record(if applying { RESULT } else { ROLLBACK }, true)? else {
        return Ok(None);
    };
    let value: Value = decode(&raw)?;
    shape(
        &value,
        &[
            "schema",
            "operation",
            "installation_id",
            "request_id",
            "authorization_sha256",
            "organization_id",
            "member_id",
            "principal_id",
            "organization_receipt_sha256",
            "flow_receipt",
            "compose_result_sha256",
            "installation_ready",
            "automatic_replay_allowed",
        ],
        &[],
    )?;
    let service = if applying {
        "installer-managed-auth-apply"
    } else {
        "installer-managed-auth-rollback"
    };
    require(
        value["schema"] == "elevenid.installer-managed-auth-result/v1"
            && value["operation"] == if applying { "applied" } else { "rolled_back" }
            && value["installation_id"] == grant.boundary.installation_id
            && value["request_id"] == grant.boundary.request_id
            && value["authorization_sha256"] == authorization_sha256
            && value["organization_id"] == grant.boundary.organization_id
            && value["member_id"] == grant.review.member_id
            && value["principal_id"] == grant.review.principal_id
            && value["organization_receipt_sha256"]
                .as_str()
                .is_some_and(digest)
            && value["compose_result_sha256"]
                == hash(&view.read_evidence(&format!("compose-setup-{service}-result.json"))?)
            && value["installation_ready"] == false
            && value["automatic_replay_allowed"] == false,
    )?;
    runtime::flow_receipt(
        &encode(&value["flow_receipt"])?,
        grant,
        authorization_sha256,
        applying,
    )?;
    Ok(Some(RetainedResult { value, raw }))
}

fn retained_intent(
    view: &LockedInspection,
    authorization_sha256: &str,
    applying: bool,
) -> Result<Option<Vec<u8>>> {
    let name = if applying {
        "managed-auth-apply-intent.json"
    } else {
        "managed-auth-rollback-intent.json"
    };
    let Some(raw) = view.diagnostic_record(name, true)? else {
        return Ok(None);
    };
    let value: Value = decode(&raw)?;
    shape(
        &value,
        &[
            "schema",
            "authorization_sha256",
            "service",
            "predecessor_sha256",
            "automatic_replay_allowed",
        ],
        &[],
    )?;
    let predecessor = if applying {
        view.read_evidence(SESSION_RECORD)?
    } else {
        match view.diagnostic_record("managed-auth-public-session.json", true)? {
            Some(raw) => raw,
            None => view.read_evidence("managed-auth-applied-session.json")?,
        }
    };
    require(
        value["schema"] == "elevenid.installer-managed-auth-intent/v1"
            && value["authorization_sha256"] == authorization_sha256
            && value["service"]
                == if applying {
                    "installer-managed-auth-apply"
                } else {
                    "installer-managed-auth-rollback"
                }
            && value["predecessor_sha256"] == hash(&predecessor)
            && value["automatic_replay_allowed"] == false,
    )?;
    Ok(Some(raw))
}

fn owner_state(organization: Option<&Value>, flow: Option<&Value>) -> &'static str {
    let (Some(organization), Some(flow)) = (organization, flow) else {
        return "unavailable";
    };
    match (organization["state"].as_str(), flow["state"].as_str()) {
        (Some("unbound"), Some("not_applied")) => "not_applied",
        (Some("linked"), Some("not_applied")) => "organization_linked_flow_pending",
        (Some("linked"), Some("applied")) => "applied",
        (Some("linked"), Some("rolled_back")) => "flow_rolled_back_organization_linked",
        (Some("revoked"), Some("rolled_back")) => "rolled_back",
        _ => "drift",
    }
}

fn comparison(
    state: &str,
    flow: Option<&Value>,
    applied: Option<&Value>,
    rolled_back: Option<&Value>,
    rollback_intent: bool,
) -> &'static str {
    if state == "unavailable" {
        return "live_observation_unavailable";
    }
    if state == "drift" {
        return "owner_drift";
    }
    if let Some(receipt) = rolled_back {
        return if state == "rolled_back"
            && flow.is_some_and(|flow| flow["receipt"] == receipt["flow_receipt"])
        {
            "matches_rollback_receipt"
        } else {
            "differs_from_retained_result"
        };
    }
    if let Some(receipt) = applied {
        if state == "applied" && flow.is_some_and(|flow| flow["receipt"] == receipt["flow_receipt"])
        {
            return "matches_apply_receipt";
        }
        return if rollback_intent
            && matches!(
                state,
                "flow_rolled_back_organization_linked" | "rolled_back"
            ) {
            "rollback_progress_without_result"
        } else {
            "differs_from_retained_result"
        };
    }
    match state {
        "not_applied" => "no_owner_result",
        "organization_linked_flow_pending" => "partial_bootstrap_without_result",
        "applied" => "owners_applied_without_result",
        _ => "owner_state_without_result",
    }
}

pub(super) fn inspect_live(
    installation: &Path,
    authorization_path: &Path,
    docker: &Path,
    staging: &Path,
    gh: &Path,
) -> Result<String> {
    let view = LockedInspection::open(installation)?;
    let tools = VerificationTools::new(staging, gh)?;
    // Expiry forbids an initial write. Historical authenticated authorization
    // remains usable to ask what happened, without reviving that authority.
    let (grant, raw, _) =
        authenticate_authorization(&view, installation, authorization_path, &tools, false)?;
    let authorization_sha256 = hash(&raw);
    let applied = retained_result(&view, &grant, &authorization_sha256, true)?;
    let rolled_back = retained_result(&view, &grant, &authorization_sha256, false)?;
    let apply_intent = retained_intent(&view, &authorization_sha256, true)?;
    let rollback_intent = retained_intent(&view, &authorization_sha256, false)?;
    let public = view.diagnostic_record("managed-auth-public-session.json", true)?;
    require(
        (rolled_back.is_none() || (applied.is_some() && rollback_intent.is_some()))
            && (applied.is_none() || apply_intent.is_some()),
    )?;
    let (_, session) = crate::installer_doctor::open_session_with_deadline(
        &view,
        installation,
        docker,
        Some(Instant::now() + StdDuration::from_secs(120)),
    )?;
    let started = OffsetDateTime::now_utc();
    let organization_request = organization_request(&grant, &authorization_sha256);
    let flow_request = grant.flow_request("status", &authorization_sha256);
    let organization = session
        .managed_auth_owner_status("organization", &encode(&organization_request)?)
        .and_then(|raw| {
            organization_status(
                raw.as_bytes(),
                &organization_request,
                started,
                OffsetDateTime::now_utc(),
            )
        })
        .ok();
    let flow = session
        .managed_auth_owner_status("flow", &encode(&flow_request)?)
        .and_then(|raw| {
            flow_status(
                raw.as_bytes(),
                &flow_request,
                &grant,
                &authorization_sha256,
                started,
                OffsetDateTime::now_utc(),
            )
        })
        .ok();
    // Bind classifications and displayed hashes to the same retained bytes.
    // The journal lock alone does not make private evidence files immutable.
    for (name, original) in [
        (RESULT, applied.as_ref().map(|result| result.raw.as_slice())),
        (
            ROLLBACK,
            rolled_back.as_ref().map(|result| result.raw.as_slice()),
        ),
        ("managed-auth-apply-intent.json", apply_intent.as_deref()),
        (
            "managed-auth-rollback-intent.json",
            rollback_intent.as_deref(),
        ),
        ("managed-auth-public-session.json", public.as_deref()),
    ] {
        require(view.diagnostic_record(name, true)?.as_deref() == original)?;
    }
    require(
        installer_verify::read_private_record(authorization_path)? == raw
            && boundary(&view, installation)? == grant.boundary,
    )?;
    view.require_unchanged()?;
    let state = owner_state(organization.as_ref(), flow.as_ref());
    let comparison = comparison(
        state,
        flow.as_ref(),
        applied.as_ref().map(|result| &result.value),
        rolled_back.as_ref().map(|result| &result.value),
        rollback_intent.is_some(),
    );
    serde_json::to_string(&json!({
        "schema":"elevenid.installer-managed-auth-live-status/v1",
        "installation_id":grant.boundary.installation_id,
        "request_id":grant.boundary.request_id,
        "authorization_sha256":authorization_sha256,
        "owner_state":state,
        "evidence_comparison":comparison,
        "organization":organization,
        "flow":flow,
        "applied_receipt_sha256":applied.as_ref().map(|result| hash(&result.raw)),
        "rollback_receipt_sha256":rolled_back.as_ref().map(|result| hash(&result.raw)),
        "apply_intent_sha256":apply_intent.as_deref().map(hash),
        "rollback_intent_sha256":rollback_intent.as_deref().map(hash),
        "public_session_sha256":public.as_deref().map(hash),
        "stored_evidence_only":false,
        "read_only":true,
        "cross_owner_snapshot_atomic":false,
        "project_resources_qualified":false,
        "installation_ready":false,
        "automatic_replay_allowed":false,
    }))
    .map_err(|_| REFUSED.into())
}
