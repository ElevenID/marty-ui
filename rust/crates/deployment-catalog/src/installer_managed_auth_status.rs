//! Read-only reconciliation of retained bootstrap evidence with the two owners.
//! Observations cannot complete a job, replace a receipt or authorize replay.

use super::*;
use crate::installer_compose::{managed_auth_job_evidence_names, ComposeSession};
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
            "member_id",
            "principal_id",
            "issuer",
            "identity_digest",
            "state",
            "observed_at",
            "read_only",
            "automatic_replay_allowed",
            "receipt",
        ],
        &[],
    )?;
    validate_observation(&value, request, started, finished)?;
    require(
        value["schema"] == "elevenid.installer-managed-auth-organization-owned-status/v1"
            && value["member_id"] == request["member_id"]
            && value["identity_digest"] == runtime::organization_identity_digest(grant)
            && value["request_digest"]
                == runtime::organization_request_digest(grant, authorization_sha256)?,
    )?;
    match value["state"].as_str() {
        Some("applied" | "rolled_back") => {
            runtime::organization_receipt(
                &encode(&value["receipt"])?,
                grant,
                authorization_sha256,
                value["state"] == "applied",
            )?;
            require(value["request_digest"] == value["receipt"]["request_digest"])?;
        }
        Some("not_applied" | "unowned" | "drift") => require(value["receipt"].is_null())?,
        _ => return Err(REFUSED.into()),
    }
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
                == runtime::flow_request_digest(grant, authorization_sha256)?,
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
    compose_raw: Vec<u8>,
    owner_outputs: Option<[Vec<u8>; 2]>,
}

pub(super) fn owner_outputs(installation: &Path, applying: bool) -> Result<[Vec<u8>; 2]> {
    let output =
        crate::installer_host_fs::directory(&installation.join("managed-auth-output"), REFUSED)?;
    let names = if applying {
        ["organization-applied.json", "flow-applied.json"]
    } else {
        ["organization-rolled-back.json", "flow-rolled-back.json"]
    };
    Ok([
        crate::installer_host_fs::read_entry(&output, names[0], 0o600, false, REFUSED)?,
        crate::installer_host_fs::read_entry(&output, names[1], 0o600, false, REFUSED)?,
    ])
}

fn compose_result_name(applying: bool) -> &'static str {
    if applying {
        "compose-setup-installer-managed-auth-apply-result.json"
    } else {
        "compose-setup-installer-managed-auth-rollback-result.json"
    }
}

fn retained_result(
    view: &LockedInspection,
    installation: &Path,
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
        &["organization_receipt"],
    )?;
    let compose_raw = view.read_evidence(compose_result_name(applying))?;
    require(
        matches!(
            value["schema"].as_str(),
            Some(
                "elevenid.installer-managed-auth-result/v1"
                    | "elevenid.installer-managed-auth-result/v2"
            )
        ) && value["operation"] == if applying { "applied" } else { "rolled_back" }
            && value["installation_id"] == grant.boundary.installation_id
            && value["request_id"] == grant.boundary.request_id
            && value["authorization_sha256"] == authorization_sha256
            && value["organization_id"] == grant.boundary.organization_id
            && value["member_id"] == grant.review.member_id
            && value["principal_id"] == grant.review.principal_id
            && value["organization_receipt_sha256"]
                .as_str()
                .is_some_and(digest)
            && value["compose_result_sha256"] == hash(&compose_raw)
            && value["installation_ready"] == false
            && value["automatic_replay_allowed"] == false,
    )?;
    runtime::flow_receipt(
        &encode(&value["flow_receipt"])?,
        grant,
        authorization_sha256,
        applying,
    )?;
    let owner_outputs = if value["schema"] == "elevenid.installer-managed-auth-result/v2" {
        runtime::organization_receipt(
            &encode(&value["organization_receipt"])?,
            grant,
            authorization_sha256,
            applying,
        )?;
        let output = owner_outputs(installation, applying)?;
        require(
            value["organization_receipt_sha256"] == hash(&output[0])
                && decode::<Value>(&output[0])? == value["organization_receipt"]
                && decode::<Value>(&output[1])? == value["flow_receipt"],
        )?;
        Some(output)
    } else {
        // A historical text confirmation cannot become durable Organization
        // ownership merely by adding a new field to the old result shape.
        require(value.get("organization_receipt").is_none())?;
        None
    };
    Ok(Some(RetainedResult {
        value,
        raw,
        compose_raw,
        owner_outputs,
    }))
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
        (Some("drift"), _) | (_, Some("drift")) => "drift",
        (Some("not_applied"), Some("not_applied")) => "not_applied",
        (Some("applied"), Some("not_applied")) => "organization_applied_flow_pending",
        (Some("applied"), Some("applied")) => "applied",
        (Some("applied"), Some("rolled_back")) => "flow_rolled_back_organization_applied",
        (Some("rolled_back"), Some("rolled_back")) => "rolled_back",
        (Some("unowned"), _) => "organization_unowned",
        _ => "drift",
    }
}

fn comparison(
    state: &str,
    organization: Option<&Value>,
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
    if state == "organization_unowned" {
        return "organization_ownership_unproven";
    }
    let matches_owners = |receipt: &Value| {
        organization.is_some_and(|value| value["receipt"] == receipt["organization_receipt"])
            && flow.is_some_and(|value| value["receipt"] == receipt["flow_receipt"])
    };
    if let Some(receipt) = rolled_back {
        if receipt["schema"] == "elevenid.installer-managed-auth-result/v1" {
            return "legacy_result_not_ownership_proof";
        }
        return if state == "rolled_back" && matches_owners(receipt) {
            "matches_rollback_receipt"
        } else {
            "differs_from_retained_result"
        };
    }
    if let Some(receipt) = applied {
        if receipt["schema"] == "elevenid.installer-managed-auth-result/v1" {
            return "legacy_result_not_ownership_proof";
        }
        if state == "applied" && matches_owners(receipt) {
            return "matches_apply_receipt";
        }
        return if rollback_intent
            && matches!(
                state,
                "flow_rolled_back_organization_applied" | "rolled_back"
            ) {
            "rollback_progress_without_result"
        } else {
            "differs_from_retained_result"
        };
    }
    match state {
        "not_applied" => "no_owner_result",
        "organization_applied_flow_pending" => "partial_bootstrap_without_result",
        "applied" => "owners_applied_without_result",
        _ => "owner_state_without_result",
    }
}

fn observe_owners(
    session: &ComposeSession,
    grant: &Authorization,
    authorization_sha256: &str,
) -> Result<(Option<Value>, Option<Value>)> {
    let started = OffsetDateTime::now_utc();
    let organization_request = grant.organization_request("status", authorization_sha256);
    let flow_request = grant.flow_request("status", authorization_sha256);
    let organization = session
        .managed_auth_owner_status("organization", &encode(&organization_request)?)
        .and_then(|raw| {
            organization_status(
                raw.as_bytes(),
                &organization_request,
                grant,
                authorization_sha256,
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
                grant,
                authorization_sha256,
                started,
                OffsetDateTime::now_utc(),
            )
        })
        .ok();
    Ok((organization, flow))
}

fn recheck_result(
    view: &LockedInspection,
    installation: &Path,
    applying: bool,
    retained: Option<&RetainedResult>,
) -> Result<()> {
    require(
        view.diagnostic_record(if applying { RESULT } else { ROLLBACK }, true)?
            .as_deref()
            == retained.map(|value| value.raw.as_slice()),
    )?;
    if let Some(retained) = retained {
        require(view.read_evidence(compose_result_name(applying))? == retained.compose_raw)?;
        if let Some(original) = &retained.owner_outputs {
            require(&owner_outputs(installation, applying)? == original)?;
        }
    }
    Ok(())
}

/// Native rollback authority comes from the exact retained apply receipts.
/// This is historical evidence only; it does not observe or mutate either owner.
pub(super) fn require_native_applied_receipt(
    view: &LockedInspection,
    installation: &Path,
    grant: &Authorization,
    authorization_sha256: &str,
) -> Result<()> {
    let applied =
        retained_result(view, installation, grant, authorization_sha256, true)?.ok_or(REFUSED)?;
    require(applied.value["schema"] == "elevenid.installer-managed-auth-result/v2")?;
    recheck_result(view, installation, true, Some(&applied))
}

/// Compare already validated native completion receipts with fresh owner reads.
/// The caller separately owns original execution evidence and resource custody;
/// these sequential observations cannot supply a missing job result.
pub(super) fn require_completed_owners(
    session: &ComposeSession,
    grant: &Authorization,
    authorization_sha256: &str,
    receipt: &Value,
    applying: bool,
) -> Result<()> {
    let expected_state = if applying { "applied" } else { "rolled_back" };
    let expected_comparison = if applying {
        "matches_apply_receipt"
    } else {
        "matches_rollback_receipt"
    };
    require(
        receipt["schema"] == "elevenid.installer-managed-auth-result/v2"
            && receipt["operation"] == expected_state,
    )?;
    let (organization, flow) = observe_owners(session, grant, authorization_sha256)?;
    let state = owner_state(organization.as_ref(), flow.as_ref());
    require(
        state == expected_state
            && comparison(
                state,
                organization.as_ref(),
                flow.as_ref(),
                applying.then_some(receipt),
                (!applying).then_some(receipt),
                false,
            ) == expected_comparison,
    )
}

/// A fresh consistency check for an already authorized, completed native apply.
/// The continuation owner separately requires its original successful Compose
/// session and full resource census. An observation cannot create missing
/// completion evidence or grant permission to replay either bootstrap writer.
pub(super) fn require_applied_owners(
    view: &LockedInspection,
    installation: &Path,
    session: &ComposeSession,
    grant: &Authorization,
    authorization_sha256: &str,
) -> Result<Value> {
    let authorization = view.read_evidence(AUTHORIZATION)?;
    require(
        hash(&authorization) == authorization_sha256
            && decode::<Authorization>(&authorization)? == *grant
            && authorization_boundary(view, installation, grant)? == grant.boundary,
    )?;
    let applied =
        retained_result(view, installation, grant, authorization_sha256, true)?.ok_or(REFUSED)?;
    require(applied.value["schema"] == "elevenid.installer-managed-auth-result/v2")?;
    let intent = retained_intent(view, authorization_sha256, true)?.ok_or(REFUSED)?;
    for name in [
        ROLLBACK,
        "managed-auth-rollback-intent.json",
        "managed-auth-rolled-back-session.json",
    ]
    .into_iter()
    .chain(managed_auth_job_evidence_names(
        "installer-managed-auth-rollback",
    )?) {
        require(view.diagnostic_record(name, true)?.is_none())?;
    }
    require_completed_owners(session, grant, authorization_sha256, &applied.value, true)?;
    recheck_result(view, installation, true, Some(&applied))?;
    require(view.read_evidence("managed-auth-apply-intent.json")? == intent)?;
    for name in [
        ROLLBACK,
        "managed-auth-rollback-intent.json",
        "managed-auth-rolled-back-session.json",
    ]
    .into_iter()
    .chain(managed_auth_job_evidence_names(
        "installer-managed-auth-rollback",
    )?) {
        require(view.diagnostic_record(name, true)?.is_none())?;
    }
    require(
        view.read_evidence(AUTHORIZATION)? == authorization
            && authorization_boundary(view, installation, grant)? == grant.boundary,
    )?;
    view.require_unchanged()?;
    Ok(applied.value)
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
    let (grant, raw, _, _) =
        authenticate_authorization(&view, installation, authorization_path, &tools, false)?;
    let authorization_sha256 = hash(&raw);
    let applied = retained_result(&view, installation, &grant, &authorization_sha256, true)?;
    let rolled_back = retained_result(&view, installation, &grant, &authorization_sha256, false)?;
    let apply_intent = retained_intent(&view, &authorization_sha256, true)?;
    let rollback_intent = retained_intent(&view, &authorization_sha256, false)?;
    let public = view.diagnostic_record("managed-auth-public-session.json", true)?;
    let setup_jobs = runtime::inspect_job_evidence(&view)?;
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
    let (organization, flow) = observe_owners(&session, &grant, &authorization_sha256)?;
    // Bind classifications and displayed hashes to the same retained bytes.
    // The journal lock alone does not make private evidence files immutable.
    for (name, original) in [
        ("managed-auth-apply-intent.json", apply_intent.as_deref()),
        (
            "managed-auth-rollback-intent.json",
            rollback_intent.as_deref(),
        ),
        ("managed-auth-public-session.json", public.as_deref()),
    ] {
        require(view.diagnostic_record(name, true)?.as_deref() == original)?;
    }
    recheck_result(&view, installation, true, applied.as_ref())?;
    recheck_result(&view, installation, false, rolled_back.as_ref())?;
    setup_jobs.recheck(&view)?;
    require(
        installer_verify::read_private_record(authorization_path)? == raw
            && boundary(&view, installation)? == grant.boundary,
    )?;
    view.require_unchanged()?;
    let state = owner_state(organization.as_ref(), flow.as_ref());
    let comparison = comparison(
        state,
        organization.as_ref(),
        flow.as_ref(),
        applied.as_ref().map(|result| &result.value),
        rolled_back.as_ref().map(|result| &result.value),
        rollback_intent.is_some(),
    );
    serde_json::to_string(&json!({
        "schema":"elevenid.installer-managed-auth-live-status/v3",
        "installation_id":grant.boundary.installation_id,
        "request_id":grant.boundary.request_id,
        "authorization_sha256":authorization_sha256,
        "owner_state":state,
        "evidence_comparison":comparison,
        "organization":organization,
        "flow":flow,
        "setup_jobs":setup_jobs.report,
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
