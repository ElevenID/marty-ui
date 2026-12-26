//! Fixed owner jobs and cumulative receipts for the reviewed first-boot grant.
//! Interrupted/uncertain jobs are never replayed and outputs are never replaced.

use super::*;
use crate::{
    installer_application::{bound, bundle_bound},
    installer_compose::{
        managed_auth_job_evidence_names, validate_managed_auth_job_completion, BoundFile,
        ComposeInputs, ComposeReceipt, ComposeSession,
    },
    installer_host_fs as fs, installer_jobs,
    installer_openbao::OpenBaoInventory,
};
use std::os::unix::fs::MetadataExt;

#[cfg(test)]
#[path = "installer_managed_auth_preparation_tests.rs"]
mod preparation_tests;

type SessionRecords = Vec<(&'static str, Vec<u8>)>;

const LAYER: &str = "deploy-config/compose/selfhost-installer/compose.managed-auth-bootstrap.yml";
const OUTPUT: &str = "managed-auth-output";
const ENVIRONMENT: &str = "managed-auth.env";
const REGISTRY: &str = "managed-auth-provider-registry.json";
const PROOFS: [&str; 2] = [
    "managed-auth-authorization.json.sigstore.json",
    "managed-auth-authorization.json.provenance.jsonl",
];
const INPUTS: [&str; 4] = [
    "managed-auth-organization-apply.json",
    "managed-auth-flow-apply.json",
    "managed-auth-flow-rollback.json",
    "managed-auth-organization-rollback.json",
];
const APPLY: &str = "installer-managed-auth-apply";
const UNDO: &str = "installer-managed-auth-rollback";
const APPLIED_SESSION: &str = "managed-auth-applied-session.json";
const PUBLIC_SESSION: &str = "managed-auth-public-session.json";
const PUBLIC_INTENT: &str = "compose-managed-auth-public-up-intent.json";
const PUBLIC_RESULT: &str = "compose-managed-auth-public-up-result.json";
const HANDOFF: &str = "managed-auth-handoff.json";
const ROLLED_BACK_SESSION: &str = "managed-auth-rolled-back-session.json";
const INSPECT_LAYER: &str =
    "deploy-config/compose/selfhost-installer/compose.managed-auth-inspect.yml";
const INSPECT_REQUEST: &str = "managed-auth-organization-inspect-request.json";
const INSPECT_RESULT: &str = "managed-auth-organization-inspection.json";
const INSPECT_SERVICE: &str = "installer-managed-auth-inspect";

fn owner_requests(grant: &Authorization, authorization_sha256: &str) -> [Value; 4] {
    [
        grant.organization_request("apply", authorization_sha256),
        grant.flow_request("apply", authorization_sha256),
        grant.flow_request("rollback", authorization_sha256),
        grant.organization_request("rollback", authorization_sha256),
    ]
}

fn authenticated_grant(
    grant: &Authorization,
    authorization_sha256: &str,
    boundary_sha256: &str,
) -> Value {
    json!({
        "schema":"elevenid.installer-managed-auth-authenticated/v1",
        "authorization_sha256":authorization_sha256,
        "boundary_sha256":boundary_sha256,
        "approval_source_sha":grant.review.approval_source_sha,
        "approval_run_id":grant.review.approval_run_id,
        "approval_run_attempt":grant.review.approval_run_attempt,
    })
}

fn setup_intent(authorization_sha256: &str, service: &str, predecessor: &[u8]) -> Value {
    json!({
        "schema":"elevenid.installer-managed-auth-intent/v1",
        "authorization_sha256":authorization_sha256, "service":service,
        "predecessor_sha256":hash(predecessor), "automatic_replay_allowed":false,
    })
}

pub(super) fn require_native_owner_requests(
    view: &LockedInspection,
    grant: &Authorization,
    authorization_sha256: &str,
) -> Result<()> {
    for (name, expected) in INPUTS
        .into_iter()
        .zip(owner_requests(grant, authorization_sha256))
    {
        require(decode::<Value>(&view.read_evidence(name)?)? == expected)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inspection {
    schema: String,
    pub(super) installation_id: String,
    pub(super) request_id: String,
    pub(super) organization_id: String,
    pub(super) member_id: String,
    automatic_replay_allowed: bool,
}

pub(super) fn inspection(view: &LockedInspection) -> Result<(Inspection, Vec<u8>)> {
    let raw = view.read_evidence(INSPECT_RESULT)?;
    let receipt: Inspection = decode(&raw)?;
    let request: Value = decode(&view.read_evidence(INSPECT_REQUEST)?)?;
    require(
        receipt.schema == "elevenid.installer-managed-auth-organization-inspection/v1"
            && !receipt.automatic_replay_allowed
            && canonical_uuid(&receipt.member_id, false)
            && request["schema"] == "elevenid.installer-managed-auth-organization-inspect/v1"
            && request["installation_id"] == receipt.installation_id
            && request["request_id"] == receipt.request_id
            && request["organization_id"] == receipt.organization_id
            && receipt.installation_id == view.journal().installation_id().to_string(),
    )?;
    Ok((receipt, raw))
}

pub(super) fn require_inspection(
    view: &LockedInspection,
    installation: &str,
    request: &str,
    organization: &str,
    member: &str,
) -> Result<()> {
    let (value, _) = inspection(view)?;
    require(
        value.installation_id == installation
            && value.request_id == request
            && value.organization_id == organization
            && value.member_id == member,
    )
}

pub(crate) fn validate_inspection_inputs(inputs: &ComposeInputs) -> Result<bool> {
    let selected = inputs
        .files
        .iter()
        .filter(|file| file.path.ends_with(INSPECT_LAYER))
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Ok(false);
    }
    require(
        selected.len() == 1
            && selected[0].path == bundle_path(inputs)?.join(INSPECT_LAYER)
            && crate::installer_oidc_registry::selected(inputs)?
            && inputs.profiles == ["setup", "installer-init"],
    )?;
    let journal = InstallerState::inspect(&inputs.installation)?;
    let evidence = fs::directory(&inputs.installation.join("evidence"), REFUSED)?;
    let raw = fs::read_entry(&evidence, INSPECT_REQUEST, 0o600, false, REFUSED)?;
    let request: Value = decode(&raw)?;
    require(
        request.as_object().is_some_and(|fields| fields.len() == 4)
            && request["schema"] == "elevenid.installer-managed-auth-organization-inspect/v1"
            && request["installation_id"] == journal.installation_id().to_string()
            && request["request_id"]
                .as_str()
                .is_some_and(|value| canonical_uuid(value, true))
            && request["organization_id"]
                .as_str()
                .is_some_and(|value| canonical_uuid(value, false))
            && inputs
                .bound_inputs
                .iter()
                .filter(|file| {
                    file.path == inputs.installation.join("evidence").join(INSPECT_REQUEST)
                        && file.sha256 == hash(&raw)
                })
                .count()
                == 1,
    )?;
    Ok(true)
}

pub(crate) fn inspect_owner(
    docker: &Path,
    installation: &Path,
    bundle: &Path,
    state: &mut InstallerState,
    bao: &OpenBaoInventory,
    images: &BTreeMap<String, String>,
    previous: SavedSession,
) -> Result<SavedSession> {
    state.require_live_phase(Phase::Provisioning)?;
    let organization = previous.model["services"]["organization"]["environment"]["MARTY_ORG_ID"]
        .as_str()
        .ok_or(REFUSED)?;
    require(
        canonical_uuid(organization, false)
            && crate::installer_oidc_registry::selected(&previous.inputs)?,
    )?;
    state.create_private_directory("managed-auth-inspection")?;
    state.write_evidence(INSPECT_REQUEST, &encode(&json!({
        "schema":"elevenid.installer-managed-auth-organization-inspect/v1",
        "installation_id":state.journal().installation_id(), "request_id":Uuid::new_v4(), "organization_id":organization,
    }))?)?;
    let mut inputs = previous.inputs.clone();
    inputs
        .files
        .push(crate::installer_application::bundle_bound(
            bundle,
            INSPECT_LAYER,
        )?);
    inputs
        .bound_inputs
        .push(bound(installation.join("evidence").join(INSPECT_REQUEST))?);
    let secrets = fs::directory(&installation.join("secrets"), REFUSED)?;
    let password = BoundFile {
        path: installation.join("secrets/marty_db_password"),
        sha256: hash(&fs::read_entry(
            &secrets,
            "marty_db_password",
            0o444,
            false,
            REFUSED,
        )?),
    };
    if !inputs
        .bound_inputs
        .iter()
        .any(|file| equal(file, &password))
    {
        inputs.bound_inputs.push(password);
    }
    inputs
        .writable_bind_roots
        .insert(installation.join("managed-auth-inspection"));
    inputs.profiles = vec!["setup".into(), "installer-init".into()];
    inputs.services = vec![INSPECT_SERVICE.into()];
    inputs.prior = Some(previous.receipt.clone());
    let operator_sha256 = installer_verify::current_operator_digest()?;
    let completed = installer_jobs::run(
        docker,
        installation,
        bundle,
        state,
        Some(bao),
        inputs.clone(),
        INSPECT_SERVICE,
        images.get("gateway").ok_or(REFUSED)?,
        &operator_sha256,
    )?;
    let directory = fs::directory(&installation.join("managed-auth-inspection"), REFUSED)?;
    let raw = fs::read_entry(&directory, "organization.json", 0o600, false, REFUSED)?;
    state.write_evidence(INSPECT_RESULT, &raw)?;
    let (inspected, _) = state.with_inspection(inspection)?;
    require(inspected.organization_id == organization)?;
    inputs.services.clear();
    inputs.prior = Some(completed.compose.clone());
    let session = ComposeSession::new_generation(
        docker,
        state.journal().runtime().ok_or(REFUSED)?,
        inputs.clone(),
    )?;
    require(session.configuration_sha256() == completed.compose.configuration_sha256)?;
    Ok(SavedSession {
        schema: previous.schema,
        installation_id: previous.installation_id,
        inputs,
        model: session.model().clone(),
        configuration_sha256: session.configuration_sha256().into(),
        receipt: completed.compose,
    })
}

fn equal<T: Serialize>(left: &T, right: &T) -> bool {
    serde_json::to_value(left).ok() == serde_json::to_value(right).ok()
}
fn bundle_path(inputs: &ComposeInputs) -> Result<PathBuf> {
    let files = inputs
        .files
        .iter()
        .filter(|file| {
            file.path
                .file_name()
                .is_some_and(|name| name == "docker-compose.yml")
        })
        .collect::<Vec<_>>();
    require(files.len() == 1)?;
    let bundle = files[0].path.parent().ok_or(REFUSED)?;
    require(bundle.starts_with(&inputs.installation) && bundle != inputs.installation)?;
    Ok(bundle.to_path_buf())
}
fn layer_path(inputs: &ComposeInputs) -> Result<PathBuf> {
    Ok(bundle_path(inputs)?.join(LAYER))
}

/// Copy only an already admitted public registry, never an Auth credential map.
pub(super) fn registry_snapshot(saved: &SavedSession) -> Result<Option<Vec<u8>>> {
    let Some(target) = saved.model["services"]["flow"]["environment"]
        ["OIDC_PROVIDER_REGISTRY_FILE"]
        .as_str()
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    let mounts = saved.model["services"]["flow"]["volumes"]
        .as_array()
        .ok_or(REFUSED)?;
    let matches = mounts
        .iter()
        .filter(|mount| mount["target"] == target)
        .collect::<Vec<_>>();
    require(matches.len() == 1 && matches[0]["type"] == "bind" && matches[0]["read_only"] == true)?;
    let source = crate::installer_compose::config_path(&matches[0]["source"])?;
    require(source.starts_with(&saved.inputs.installation))?;
    let metadata = std::fs::symlink_metadata(&source).map_err(|_| REFUSED)?;
    let mode = metadata.mode() & 0o7777;
    require(matches!(mode, 0o400 | 0o444 | 0o600))?;
    let directory = fs::directory(source.parent().ok_or(REFUSED)?, REFUSED)?;
    let raw = fs::read_entry(
        &directory,
        source
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(REFUSED)?,
        mode,
        false,
        REFUSED,
    )?;
    require(saved.receipt.input_files.get(&source) == Some(&hash(&raw)))?;
    crate::installer_json::decode(&raw).map_err(|_| REFUSED)?;
    Ok(Some(raw))
}

fn environment(raw: &[u8], registry: bool) -> Result<Vec<u8>> {
    let value = std::str::from_utf8(raw).map_err(|_| REFUSED)?;
    require(
        !value
            .lines()
            .any(|line| line.starts_with("MARTY_MANAGED_AUTH_REGISTRY_FILE=")),
    )?;
    let mut result = raw.to_vec();
    result.extend_from_slice(if registry {
        b"\nMARTY_MANAGED_AUTH_REGISTRY_FILE='/input/provider-registry.json'\n"
    } else {
        b"\nMARTY_MANAGED_AUTH_REGISTRY_FILE=''\n"
    });
    Ok(result)
}

/// A narrowly bound extra layer needs six additional immutable input bindings;
/// other installations retain their existing file-count policy.
pub(crate) fn validate_inputs(inputs: &ComposeInputs) -> Result<bool> {
    let selected = inputs
        .files
        .iter()
        .filter(|file| file.path.ends_with(LAYER))
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Ok(false);
    }
    require(
        selected.len() == 1
            && selected[0].path == layer_path(inputs)?
            && inputs.environment.path == inputs.installation.join("evidence").join(ENVIRONMENT)
            && inputs.profiles == ["setup", "installer-init"],
    )?;
    let journal = InstallerState::inspect(&inputs.installation)?;
    require(
        journal.external_oidc_selection_sha256().is_some()
            && journal.feature_profile_sha256().is_none()
            && journal.external_postgres_selection_sha256().is_none(),
    )?;
    let evidence = fs::directory(&inputs.installation.join("evidence"), REFUSED)?;
    let grant_raw = fs::read_entry(&evidence, AUTHORIZATION, 0o600, false, REFUSED)?;
    let grant: Authorization = decode(&grant_raw)?;
    require(grant.matches_scope(journal.execution_scope()))?;
    let boundary_raw = fs::read_entry(&evidence, BOUNDARY, 0o600, false, REFUSED)?;
    let bound: Boundary = decode(&boundary_raw)?;
    grant.validate(&bound, false)?;
    grant.validate_registry(&fs::read_entry(&evidence, REGISTRY, 0o600, false, REFUSED)?)?;
    let authenticated: Value = decode(&fs::read_entry(
        &evidence,
        AUTHENTICATED,
        0o600,
        false,
        REFUSED,
    )?)?;
    require(
        grant.boundary.installation_id == journal.installation_id().to_string()
            && grant.boundary.source_sha == journal.identity().source_sha
            && journal.external_oidc_selection_sha256()
                == Some(grant.boundary.external_selection_sha256.as_str())
            && authenticated["schema"] == "elevenid.installer-managed-auth-authenticated/v1"
            && authenticated["authorization_sha256"] == hash(&grant_raw)
            && authenticated["boundary_sha256"] == hash(&boundary_raw),
    )?;
    for name in INPUTS.into_iter().chain([AUTHORIZATION, REGISTRY]) {
        let file = inputs.installation.join("evidence").join(name);
        let raw = fs::read_entry(&evidence, name, 0o600, false, REFUSED)?;
        require(
            inputs
                .bound_inputs
                .iter()
                .filter(|bound| bound.path == file && bound.sha256 == hash(&raw))
                .count()
                == 1,
        )?;
    }
    let expected = owner_requests(&grant, &hash(&grant_raw));
    // Historical session extensions may precede their aggregate result. Admit
    // only the complete exact legacy pair for reading those sessions, never a
    // mixed legacy/native pair or an arbitrary identity-link operation.
    let mut legacy = expected.clone();
    for (index, action) in [(0, "bootstrap_admin"), (3, "revoke")] {
        legacy[index] = json!({
            "action":action,
            "organization_id":grant.boundary.organization_id,
            "member_id":grant.review.member_id,
            "principal_id":grant.review.principal_id,
            "issuer":grant.boundary.issuer,
            "subject":grant.review.subject,
        });
    }
    let requests = INPUTS
        .into_iter()
        .map(|name| decode::<Value>(&fs::read_entry(&evidence, name, 0o600, false, REFUSED)?))
        .collect::<Result<Vec<_>>>()?;
    require(
        requests.as_slice() == expected.as_slice() || requests.as_slice() == legacy.as_slice(),
    )?;
    Ok(true)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Extension {
    schema: String,
    original_session_sha256: String,
    predecessor_sha256: String,
    authorization_sha256: String,
    service: String,
    compose_result_sha256: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_setup_execution_digest"
    )]
    setup_execution_sha256: Option<String>,
    session: SavedSession,
}

fn present_setup_execution_digest<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn validate_extension(
    extension: &Extension,
    original: &[u8],
    previous_raw: &[u8],
    previous: &SavedSession,
    grant_raw: &[u8],
    result: &[u8],
    service: &str,
) -> Result<()> {
    let current = &extension.session;
    let receipt: ComposeReceipt = decode_large(result)?;
    let before = previous.receipt.resources.as_ref().ok_or(REFUSED)?;
    let after = receipt.resources.as_ref().ok_or(REFUSED)?;
    require(
        matches!(
            extension.schema.as_str(),
            "elevenid.installer-managed-auth-session/v1"
                | "elevenid.installer-managed-auth-session/v2"
        ) && extension.original_session_sha256 == hash(original)
            && extension.predecessor_sha256 == hash(previous_raw)
            && extension.authorization_sha256 == hash(grant_raw)
            && extension.service == service
            && extension.compose_result_sha256 == hash(result)
            && current.schema == previous.schema
            && current.installation_id == previous.installation_id
            && current.inputs.installation == previous.inputs.installation
            && current.inputs.project == previous.inputs.project
            && current.inputs.approved_images == previous.inputs.approved_images
            && current.inputs.allowed_loopback_ports == previous.inputs.allowed_loopback_ports
            && equal(
                &current.inputs.ingress_listener,
                &previous.inputs.ingress_listener,
            )
            && current.inputs.readonly_bind_roots == previous.inputs.readonly_bind_roots
            && current.inputs.services.is_empty()
            && validate_inputs(&current.inputs)?
            && current.configuration_sha256
                == crate::installer_compose::model_sha256(&current.model)?
            && current.configuration_sha256 == receipt.configuration_sha256
            && equal(&current.receipt, &receipt)
            && equal(&current.inputs.prior, &Some(receipt.clone()))
            && receipt.schema == "elevenid.installer-compose-operation/v1"
            && receipt.operation == format!("setup-{service}")
            && receipt.command_succeeded
            && receipt.observation_validated
            && receipt.client_exit_code == Some(0)
            && receipt.failure_class.is_none()
            && !receipt.installation_ready
            && receipt.engine_id == previous.receipt.engine_id
            && receipt.project == previous.receipt.project
            && before.networks == after.networks
            && before.volumes == after.volumes
            && after.containers.len() == before.containers.len() + 1
            && !before.containers.contains_key(service)
            && before
                .containers
                .iter()
                .all(|(role, identity)| after.containers.get(role) == Some(identity)),
    )?;
    let job = after.containers.get(service).ok_or(REFUSED)?;
    require(
        job.setup
            && job.service == service
            && job.image == current.model["services"][service]["image"]
            && job
                .setup_execution
                .as_ref()
                .is_some_and(|execution| execution.completed_without_restart),
    )?;
    let statuses = receipt
        .status
        .iter()
        .filter(|row| row["Service"] == service)
        .collect::<Vec<_>>();
    require(
        statuses.len() == 1
            && statuses[0]["ID"] == job.id
            && statuses[0]["State"] == "exited"
            && statuses[0]["ExitCode"] == 0,
    )?;
    let mut roots = previous.inputs.writable_bind_roots.clone();
    roots.insert(previous.inputs.installation.join(OUTPUT));
    require(roots == current.inputs.writable_bind_roots)?;
    let old_services = previous.model["services"].as_object().ok_or(REFUSED)?;
    let services = current.model["services"].as_object().ok_or(REFUSED)?;
    require(
        old_services
            .iter()
            .all(|(name, value)| services.get(name) == Some(value))
            && services.keys().all(|name| {
                old_services.contains_key(name) || [APPLY, UNDO].contains(&name.as_str())
            })
            && ["name", "networks", "volumes", "secrets", "configs"]
                .iter()
                .all(|name| previous.model[name] == current.model[name]),
    )?;
    let mut files = previous.inputs.files.clone();
    include_setup_layer(&mut files, &bundle_path(&previous.inputs)?)?;
    require(
        equal(&files, &current.inputs.files)
            && previous.inputs.bound_inputs.iter().all(|file| {
                current
                    .inputs
                    .bound_inputs
                    .iter()
                    .any(|next| equal(file, next))
            })
            && current.inputs.bound_inputs.iter().all(|file| {
                previous
                    .inputs
                    .bound_inputs
                    .iter()
                    .any(|old| equal(file, old))
                    || INPUTS
                        .into_iter()
                        .chain([AUTHORIZATION, REGISTRY])
                        .any(|name| {
                            file.path == previous.inputs.installation.join("evidence").join(name)
                        })
                    || file.path
                        == previous
                            .inputs
                            .installation
                            .join("secrets/marty_db_password")
            }),
    )?;
    let grant: Authorization = decode(grant_raw)?;
    if previous.inputs.environment.path != current.inputs.environment.path {
        let old = installer_verify::read_private_record(&previous.inputs.environment.path)?;
        let new = installer_verify::read_private_record(&current.inputs.environment.path)?;
        require(
            hash(&old) == previous.inputs.environment.sha256
                && new == environment(&old, grant.boundary.provider_registry_sha256.is_some())?
                && hash(&new) == current.inputs.environment.sha256,
        )?;
    } else {
        require(equal(
            &previous.inputs.environment,
            &current.inputs.environment,
        ))?;
    }
    Ok(())
}

/// A new session retains the complete original create/start/wait evidence.
/// Historical combined-up sessions stay readable only with their own exact
/// command and without any new custody stage or execution digest.
fn validate_setup_execution(
    view: &LockedInspection,
    extension: &Extension,
    previous: &SavedSession,
    service: &str,
) -> Result<SessionRecords> {
    let [_, _, _, _, intent_name, result_name] = managed_auth_job_evidence_names(service)?;
    let execution = validate_managed_auth_job_completion(
        view,
        service,
        &previous.receipt,
        &extension.session.receipt,
    )?;
    if let Some(execution) = execution {
        require(
            extension.schema == "elevenid.installer-managed-auth-session/v2"
                && extension.setup_execution_sha256.as_deref()
                    == Some(execution.execution_sha256.as_str())
                && execution.records.iter().any(|(name, bytes)| {
                    *name == result_name && hash(bytes) == extension.compose_result_sha256
                }),
        )?;
        return Ok(execution.records);
    }
    require(
        extension.schema == "elevenid.installer-managed-auth-session/v1"
            && extension.setup_execution_sha256.is_none(),
    )?;
    let intent = view.read_evidence(intent_name)?;
    let result = view.read_evidence(result_name)?;
    let expected = json!({
        "schema":"elevenid.installer-compose-intent/v1",
        "project":extension.session.inputs.project,
        "engine_id":extension.session.receipt.engine_id,
        "configuration_sha256":extension.session.configuration_sha256,
        "input_files":extension.session.receipt.input_files,
        "command":["up", "--no-build", "--pull", "never", "--no-deps", "--no-recreate", "--abort-on-container-exit", "--exit-code-from", service, service],
        "prior_resources":previous.receipt.resources,
        "selected_services":[service],
        "automatic_retry":false, "installation_ready":false,
    });
    require(
        decode_large::<Value>(&intent)? == expected
            && hash(&result) == extension.compose_result_sha256,
    )?;
    Ok(vec![(intent_name, intent), (result_name, result)])
}

pub(super) struct ManagedAuthJobInspection {
    pub(super) report: Value,
    records: BTreeMap<&'static str, Option<Vec<u8>>>,
}

impl ManagedAuthJobInspection {
    pub(super) fn recheck(&self, view: &LockedInspection) -> Result<()> {
        for (name, original) in &self.records {
            require(view.diagnostic_record(name, true)?.as_deref() == original.as_deref())?;
        }
        view.require_unchanged()
    }
}

/// A partial job has only retained records here. It acquires neither a live
/// helper identity nor a successful session from these filesystem observations.
pub(super) fn inspect_job_evidence(view: &LockedInspection) -> Result<ManagedAuthJobInspection> {
    let original = view.read_evidence(SESSION_RECORD)?;
    let original_session: SavedSession = decode_large(&original)?;
    let mut records = BTreeMap::from([(SESSION_RECORD, Some(original))]);
    let mut report = serde_json::Map::new();
    for (operation, service, session_name) in [
        ("apply", APPLY, APPLIED_SESSION),
        ("rollback", UNDO, ROLLED_BACK_SESSION),
    ] {
        let session = view.diagnostic_record(session_name, true)?;
        let extension = session
            .as_deref()
            .map(decode_large::<Extension>)
            .transpose()?;
        let mut phases = serde_json::Map::new();
        let mut any_record = false;
        for (phase, name) in [
            "create_intent_sha256",
            "create_result_sha256",
            "start_intent_sha256",
            "start_result_sha256",
            "completion_intent_sha256",
            "completion_result_sha256",
        ]
        .into_iter()
        .zip(managed_auth_job_evidence_names(service)?)
        {
            let raw = view.diagnostic_record(name, true)?;
            any_record |= raw.is_some();
            phases.insert(phase.into(), json!(raw.as_deref().map(hash)));
            records.insert(name, raw);
        }
        let state = match extension.as_ref().map(|value| value.schema.as_str()) {
            Some("elevenid.installer-managed-auth-session/v2") => "completed_custody_chain",
            Some("elevenid.installer-managed-auth-session/v1") => "historical_completed_job",
            Some(_) => return Err(REFUSED.into()),
            None if any_record => "retained_records_unqualified",
            None => "absent",
        };
        report.insert(operation.into(), json!({
            "state":state, "phase_record_sha256":phases,
            "session_record_sha256":session.as_deref().map(hash),
            "setup_execution_sha256":extension.as_ref().and_then(|value| value.setup_execution_sha256.as_deref()),
            "custody_chain_validated":state == "completed_custody_chain",
            "stored_evidence_only":true, "live_helper_observed":false,
            "automatic_replay_allowed":false,
        }));
        records.insert(session_name, session);
    }
    // Complete sessions must pass the ordinary predecessor, model, resource,
    // input-file and execution-chain checks before any successful classification.
    crate::installer_doctor::load_session(view, &original_session.inputs.installation)?;
    report.insert(
        "schema".into(),
        json!("elevenid.installer-managed-auth-job-evidence/v1"),
    );
    report.insert("read_only".into(), json!(true));
    let inspection = ManagedAuthJobInspection {
        report: Value::Object(report),
        records,
    };
    inspection.recheck(view)?;
    Ok(inspection)
}

fn decode_large<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
    require(!raw.is_empty() && raw.len() <= 4 * 1024 * 1024)?;
    serde_json::from_value(crate::installer_json::decode(raw).map_err(|_| REFUSED)?)
        .map_err(|_| REFUSED.into())
}

pub(crate) fn extend_session(
    view: &LockedInspection,
    original: &[u8],
    mut saved: SavedSession,
) -> Result<(SavedSession, SessionRecords)> {
    let mut predecessor = original.to_vec();
    let mut records = Vec::new();
    let mut absent = false;
    for (name, service) in [
        (APPLIED_SESSION, APPLY),
        (PUBLIC_SESSION, "public"),
        (ROLLED_BACK_SESSION, UNDO),
    ] {
        let Some(raw) = view.diagnostic_record(name, true)? else {
            // A completed owner apply may be explicitly revoked before public
            // startup. An absent apply is never a valid predecessor.
            if name == APPLIED_SESSION {
                absent = true;
            }
            continue;
        };
        require(!absent && view.diagnostic_record(BOUNDARY, true)?.is_some())?;
        let extension: Extension = decode_large(&raw)?;
        let result = view.read_evidence(&if service == "public" {
            "compose-managed-auth-public-up-result.json".into()
        } else {
            format!("compose-setup-{service}-result.json")
        })?;
        let grant_raw = view.read_evidence(AUTHORIZATION)?;
        if service == "public" {
            validate_public_extension(
                &extension,
                original,
                &predecessor,
                &saved,
                &grant_raw,
                &result,
            )?;
        } else {
            validate_extension(
                &extension,
                original,
                &predecessor,
                &saved,
                &grant_raw,
                &result,
                service,
            )?;
            records.extend(validate_setup_execution(view, &extension, &saved, service)?);
        }
        saved = extension.session;
        predecessor = raw.clone();
        records.push((name, raw));
    }
    Ok((saved, records))
}

fn validate_public_extension(
    extension: &Extension,
    original: &[u8],
    predecessor: &[u8],
    previous: &SavedSession,
    grant: &[u8],
    result: &[u8],
) -> Result<()> {
    let current = &extension.session;
    let receipt: ComposeReceipt = decode_large(result)?;
    let before = previous.receipt.resources.as_ref().ok_or(REFUSED)?;
    let after = receipt.resources.as_ref().ok_or(REFUSED)?;
    let mut expected_inputs = previous.inputs.clone();
    expected_inputs.prior = Some(receipt.clone());
    let roles = runtime_services(&previous.model)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    require(
        extension.schema == "elevenid.installer-managed-auth-public-session/v1"
            && extension.setup_execution_sha256.is_none()
            && extension.original_session_sha256 == hash(original)
            && extension.predecessor_sha256 == hash(predecessor)
            && extension.authorization_sha256 == hash(grant)
            && extension.service == "public"
            && extension.compose_result_sha256 == hash(result)
            && current.schema == previous.schema
            && current.installation_id == previous.installation_id
            && equal(&current.inputs, &expected_inputs)
            && current.model == previous.model
            && current.configuration_sha256 == previous.configuration_sha256
            && receipt.schema == "elevenid.installer-compose-operation/v1"
            && receipt.operation == "managed-auth-public-up"
            && receipt.configuration_sha256 == current.configuration_sha256
            && receipt.input_files == previous.receipt.input_files
            && equal(&current.receipt, &receipt)
            && receipt.command_succeeded
            && receipt.observation_validated
            && receipt.client_exit_code == Some(0)
            && receipt.failure_class.is_none()
            && !receipt.installation_ready
            && receipt.engine_id == previous.receipt.engine_id
            && receipt.project == previous.receipt.project
            && before.networks == after.networks
            && before.volumes == after.volumes
            && before
                .containers
                .iter()
                .all(|(role, identity)| after.containers.get(role) == Some(identity))
            && roles.iter().all(|role| after.containers.contains_key(role))
            && after.containers.iter().all(|(role, identity)| {
                before.containers.contains_key(role)
                    || (roles.contains(role)
                        && !identity.setup
                        && identity.image == current.model["services"][role]["image"])
            }),
    )?;
    Ok(())
}

/// Constructed only after the signed qualification grant and both live owner
/// receipts have been checked against the retained installation session.
pub(crate) struct QualificationLoginStart<'a> {
    grant: &'a Authorization,
    authorization_sha256: String,
    configuration_sha256: &'a str,
    reviewed_images: &'a Value,
}

impl QualificationLoginStart<'_> {
    pub(super) fn verify(
        &self,
        state: &InstallerState,
        inputs: &ComposeInputs,
        model: &Value,
    ) -> Result<()> {
        require(
            self.grant.is_qualification()
                && self.grant.matches_scope(state.journal().execution_scope())
                && state.journal().installation_id().to_string()
                    == self.grant.boundary.installation_id
                && state.journal().runtime().is_some_and(|runtime| {
                    runtime.profile == crate::installer_state::RuntimeProfile::Rootless
                })
                && crate::installer_compose::model_sha256(model)? == self.configuration_sha256
                && inputs.ingress_listener.is_none()
                && crate::installer_compose::bound_ingress_listener(model, inputs)?
                    .bind_address
                    .is_loopback(),
        )?;
        require_loopback_ports(model)?;
        for role in &inputs.services {
            let reference = model["services"][role]["image"].as_str().ok_or(REFUSED)?;
            require(self.reviewed_images[reference].as_str().is_some())?;
        }
        state.with_inspection(|view| {
            view.require_path_binding(&inputs.installation)?;
            require(
                hash(&view.read_evidence(AUTHORIZATION)?) == self.authorization_sha256
                    && view
                        .diagnostic_record(crate::installer_hosting::RECORD, true)?
                        .is_none(),
            )?;
            self.grant.validate(&self.grant.boundary, true)
        })
    }

    pub(crate) fn verify_images(
        &self,
        docker: &crate::installer_runtime::DockerRunner,
    ) -> Result<()> {
        crate::installer_compose::require_reviewed_image_ids(docker, self.reviewed_images)
    }
}

fn require_loopback_ports(model: &Value) -> Result<()> {
    for service in model["services"].as_object().ok_or(REFUSED)?.values() {
        if let Some(ports) = service.get("ports") {
            for port in ports.as_array().ok_or(REFUSED)? {
                require(port["host_ip"].as_str().is_some_and(|address| {
                    address
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
                }))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn qualification_login_requires_explicit_loopback_port_bindings() {
    let loopback = json!({
        "services": {
            "auth": {},
            "openbao": {"ports": [{"host_ip": "127.0.0.1"}]},
            "installer-ingress": {"ports": [{"host_ip": "::1"}]}
        }
    });
    assert!(require_loopback_ports(&loopback).is_ok());
    for port in [
        json!({"host_ip": "0.0.0.0"}),
        json!({"host_ip": "::"}),
        json!({"host_ip": "192.0.2.1"}),
        json!({"host_ip": "localhost"}),
        json!({"published": "8443"}),
        json!("127.0.0.1:8443:8443"),
    ] {
        let mut model = loopback.clone();
        model["services"]["auth"]["ports"] = json!([port]);
        assert!(require_loopback_ports(&model).is_err(), "accepted {port}");
    }
    let mut malformed = loopback;
    malformed["services"]["auth"]["ports"] = json!({"host_ip": "127.0.0.1"});
    assert!(require_loopback_ports(&malformed).is_err());
}

fn start_public(
    docker: &Path,
    state: &mut InstallerState,
    previous: &SavedSession,
    original: &[u8],
    predecessor: &[u8],
    grant: &[u8],
    qualification: Option<&QualificationLoginStart<'_>>,
) -> Result<()> {
    let mut inputs = previous.inputs.clone();
    inputs.services = runtime_services(&previous.model)?;
    inputs.prior = Some(previous.receipt.clone());
    let session =
        ComposeSession::new_generation(docker, state.journal().runtime().ok_or(REFUSED)?, inputs)?;
    require(session.model() == &previous.model)?;
    if qualification.is_none() {
        session.pull()?;
    }
    let receipt = session.up_wait_managed_auth(
        state,
        true,
        qualification,
        std::time::Duration::from_secs(720),
    )?;
    let result = state.with_inspection(|view| view.read_evidence(PUBLIC_RESULT))?;
    let mut saved = previous.clone();
    saved.inputs.prior = Some(receipt.clone());
    saved.receipt = receipt;
    let extension = Extension {
        schema: "elevenid.installer-managed-auth-public-session/v1".into(),
        original_session_sha256: hash(original),
        predecessor_sha256: hash(predecessor),
        authorization_sha256: hash(grant),
        service: "public".into(),
        compose_result_sha256: hash(&result),
        setup_execution_sha256: None,
        session: saved,
    };
    validate_public_extension(&extension, original, predecessor, previous, grant, &result)?;
    state.write_evidence(PUBLIC_SESSION, &encode(&extension)?)
}

fn handoff(
    grant: &Authorization,
    authorization_sha256: &str,
    owner_result: &[u8],
    public_session: &[u8],
) -> Result<Vec<u8>> {
    encode(&json!({
        "schema":"elevenid.installer-managed-auth-handoff/v1",
        "installation_id":grant.boundary.installation_id,
        "request_id":grant.boundary.request_id,
        "authorization_sha256":authorization_sha256,
        "owner_result_sha256":hash(owner_result), "public_session_sha256":hash(public_session),
        "public_startup_observed":true, "installed_journey_qualified":false,
        "installation_ready":false, "automatic_replay_allowed":false,
    }))
}

struct PublicContinuation {
    saved: SavedSession,
    records: BTreeMap<&'static str, Option<Vec<u8>>>,
}

impl PublicContinuation {
    fn record(&self, name: &str) -> Result<&[u8]> {
        self.records
            .get(name)
            .and_then(Option::as_deref)
            .ok_or_else(|| REFUSED.into())
    }

    fn recheck(&self, view: &LockedInspection, installation: &Path) -> Result<()> {
        for (name, original) in &self.records {
            require(view.diagnostic_record(name, true)?.as_deref() == original.as_deref())?;
        }
        require(equal(
            &self.saved,
            &crate::installer_doctor::load_session(view, installation)?,
        ))?;
        view.require_unchanged()
    }
}

fn validate_public_intent(raw: &[u8], applied: &SavedSession) -> Result<()> {
    let intent = json!({
        "schema":"elevenid.installer-compose-intent/v1",
        "project":applied.inputs.project,
        "engine_id":applied.receipt.engine_id,
        "configuration_sha256":applied.configuration_sha256,
        "input_files":applied.receipt.input_files,
        "command":["up", "--no-build", "--pull", "never", "--no-recreate", "--wait", "--wait-timeout", "720"],
        "prior_resources":applied.receipt.resources,
        "selected_services":runtime_services(&applied.model)?,
        "automatic_retry":false, "installation_ready":false,
    });
    require(decode_large::<Value>(raw)? == intent)
}

/// Only completed owner/session evidence can authorize the next public phase.
/// An uncertain public intent is preserved and cannot be replayed or adopted.
fn public_continuation(
    view: &LockedInspection,
    installation: &Path,
    grant: &Authorization,
    raw: &[u8],
) -> Result<PublicContinuation> {
    require(authorization_boundary(view, installation, grant)? == grant.boundary)?;
    let authorization_sha256 = hash(raw);
    require_native_owner_requests(view, grant, &authorization_sha256)?;
    let records = [
        SESSION_RECORD,
        AUTHORIZATION,
        AUTHENTICATED,
        APPLIED_SESSION,
        RESULT,
        "managed-auth-apply-intent.json",
        PUBLIC_INTENT,
        PUBLIC_RESULT,
        PUBLIC_SESSION,
        HANDOFF,
        ROLLBACK,
        ROLLED_BACK_SESSION,
        "managed-auth-rollback-intent.json",
    ]
    .into_iter()
    .chain(INPUTS)
    .chain(managed_auth_job_evidence_names(UNDO)?)
    .map(|name| Ok((name, view.diagnostic_record(name, true)?)))
    .collect::<Result<BTreeMap<_, _>>>()?;
    let value = PublicContinuation {
        saved: crate::installer_doctor::load_session(view, installation)?,
        records,
    };
    require(value.record(AUTHORIZATION)? == raw)?;
    for name in [
        ROLLBACK,
        ROLLED_BACK_SESSION,
        "managed-auth-rollback-intent.json",
    ]
    .into_iter()
    .chain(managed_auth_job_evidence_names(UNDO)?)
    {
        require(value.records[name].is_none())?;
    }
    let applied: Extension = decode_large(value.record(APPLIED_SESSION)?)?;
    if let Some(public_raw) = value.records[PUBLIC_SESSION].as_deref() {
        let public: Extension = decode_large(public_raw)?;
        validate_public_extension(
            &public,
            value.record(SESSION_RECORD)?,
            value.record(APPLIED_SESSION)?,
            &applied.session,
            raw,
            value.record(PUBLIC_RESULT)?,
        )?;
        validate_public_intent(value.record(PUBLIC_INTENT)?, &applied.session)?;
        require(equal(&value.saved, &public.session))?;
        if let Some(existing) = value.records[HANDOFF].as_deref() {
            let expected = handoff(
                grant,
                &authorization_sha256,
                value.record(RESULT)?,
                public_raw,
            )?;
            require(existing == expected.as_slice())?;
        }
    } else {
        require(
            [PUBLIC_INTENT, PUBLIC_RESULT, HANDOFF]
                .into_iter()
                .all(|name| value.records[name].is_none())
                && equal(&value.saved, &applied.session),
        )?;
    }
    value.recheck(view, installation)?;
    Ok(value)
}

fn require_completed_census(saved: &SavedSession, session: &ComposeSession) -> Result<()> {
    let resources = session.observe_resources()?;
    require(saved.receipt.resources.as_ref() == Some(&resources))?;
    let observed = crate::installer_doctor::summarize(&resources, &session.status()?)?;
    require(
        observed["all_expected_states_observed"] == true
            && session.observe_resources()? == resources,
    )
}

fn confirmed_public_continuation(
    view: &LockedInspection,
    installation: &Path,
    docker: &Path,
    grant: &Authorization,
    raw: &[u8],
) -> Result<PublicContinuation> {
    let value = public_continuation(view, installation, grant, raw)?;
    let (saved, session) = crate::installer_doctor::open_session_with_deadline(
        view,
        installation,
        docker,
        Some(std::time::Instant::now() + std::time::Duration::from_secs(120)),
    )?;
    require(equal(&saved, &value.saved))?;
    require_completed_census(&saved, &session)?;
    let owner_result =
        status::require_applied_owners(view, installation, &session, grant, &hash(raw))?;
    require(decode::<Value>(value.record(RESULT)?)? == owner_result)?;
    require_completed_census(&saved, &session)?;
    value.recheck(view, installation)?;
    Ok(value)
}

/// Explicit continuation of confirmed owner apply, without setup replay.
/// Existing public execution must already have its complete successful session;
/// only a wholly unstarted public phase may invoke the original startup once.
pub(super) fn resume(
    docker: &Path,
    installation: &Path,
    state: &mut InstallerState,
    grant: &Authorization,
    raw: &[u8],
) -> Result<String> {
    require(!grant.is_qualification())?;
    continue_login(docker, installation, state, grant, raw, None)
}

pub(super) fn resume_qualification(
    docker: &Path,
    installation: &Path,
    state: &mut InstallerState,
    grant: &Authorization,
    raw: &[u8],
    reviewed_images: &Value,
) -> Result<String> {
    require(grant.is_qualification())?;
    continue_login(
        docker,
        installation,
        state,
        grant,
        raw,
        Some(reviewed_images),
    )
}

fn continue_login(
    docker: &Path,
    installation: &Path,
    state: &mut InstallerState,
    grant: &Authorization,
    raw: &[u8],
    reviewed_images: Option<&Value>,
) -> Result<String> {
    state.require_live_phase(Phase::Provisioning)?;
    let before = state.with_inspection(|view| {
        confirmed_public_continuation(view, installation, docker, grant, raw)
    })?;
    let mut completed = if before.records[PUBLIC_SESSION].is_some() {
        before
    } else {
        let qualification = reviewed_images.map(|images| QualificationLoginStart {
            grant,
            authorization_sha256: hash(raw),
            configuration_sha256: &before.saved.receipt.configuration_sha256,
            reviewed_images: images,
        });
        start_public(
            docker,
            state,
            &before.saved,
            before.record(SESSION_RECORD)?,
            before.record(APPLIED_SESSION)?,
            raw,
            qualification.as_ref(),
        )?;
        let after = state.with_inspection(|view| {
            confirmed_public_continuation(view, installation, docker, grant, raw)
        })?;
        for (name, original) in &before.records {
            if ![PUBLIC_INTENT, PUBLIC_RESULT, PUBLIC_SESSION].contains(name) {
                require(after.records.get(name) == Some(original))?;
            }
        }
        require(after.records[PUBLIC_SESSION].is_some())?;
        after
    };
    let expected = handoff(
        grant,
        &hash(raw),
        completed.record(RESULT)?,
        completed.record(PUBLIC_SESSION)?,
    )?;
    if let Some(existing) = completed.records[HANDOFF].as_deref() {
        require(existing == expected.as_slice())?;
        return String::from_utf8(existing.to_vec()).map_err(|_| REFUSED.into());
    }
    state.write_evidence(HANDOFF, &expected)?;
    completed.records.insert(HANDOFF, Some(expected.clone()));
    state.with_inspection(|view| completed.recheck(view, installation))?;
    String::from_utf8(expected).map_err(|_| REFUSED.into())
}

pub(super) fn organization_identity_digest(grant: &Authorization) -> String {
    let mut identity = b"marty.organization/oidc-identity-link/v1\0".to_vec();
    identity.extend_from_slice(grant.boundary.issuer.as_bytes());
    identity.push(0);
    identity.extend_from_slice(grant.review.subject.as_bytes());
    hash(&identity)
}

fn normalize_request_timestamps(request: &mut Value) -> Result<()> {
    let fields = request.as_object_mut().ok_or(REFUSED)?;
    // Match the owner DTOs' shared UTC serialization before canonical ordering.
    // Different RFC3339 offset/fraction spellings describe the same request.
    for name in ["created_at", "expires_at"] {
        let value = fields.get(name).and_then(Value::as_str).ok_or(REFUSED)?;
        let normalized = marty_service_contracts::utc_timestamp::parse(value)
            .and_then(marty_service_contracts::utc_timestamp::format)
            .ok_or(REFUSED)?;
        fields.insert(name.into(), json!(normalized));
    }
    Ok(())
}

pub(super) fn organization_request_digest(
    grant: &Authorization,
    authorization_sha256: &str,
) -> Result<String> {
    let mut request = grant.organization_request("apply", authorization_sha256);
    let fields = request.as_object_mut().ok_or(REFUSED)?;
    require(fields.remove("subject").is_some())?;
    fields.insert(
        "identity_digest".into(),
        json!(organization_identity_digest(grant)),
    );
    normalize_request_timestamps(&mut request)?;
    request.sort_all_objects();
    let mut bytes = b"marty.organization/installer-auth-bootstrap/v1\0".to_vec();
    bytes.extend_from_slice(&encode(&request)?);
    Ok(format!("sha256:{}", hash(&bytes)))
}

pub(super) fn flow_request_digest(
    grant: &Authorization,
    authorization_sha256: &str,
) -> Result<String> {
    let mut request = grant.flow_request("apply", authorization_sha256);
    let fields = request.as_object_mut().ok_or(REFUSED)?;
    // The Flow DTO omits a missing provider reference when serializing itself.
    if fields
        .get("provider_registration")
        .is_some_and(Value::is_null)
    {
        fields.remove("provider_registration");
    }
    normalize_request_timestamps(&mut request)?;
    // Match oid4vp-contract::digest_domain_json: canonicalize the domain/value
    // envelope with the same pinned primitive; Organization uses another domain
    // framing and must retain its separate digest above.
    let envelope = json!({"domain":"marty.flow/installer-auth-bootstrap/v1", "value":request});
    let encoded = serde_json::to_string(&envelope).map_err(|_| REFUSED)?;
    marty_canonical_digest::canonical_digest_json(&encoded).map_err(|_| REFUSED.into())
}

pub(super) fn organization_receipt(
    raw: &[u8],
    grant: &Authorization,
    authorization_sha256: &str,
    applying: bool,
) -> Result<Value> {
    let value: Value = decode(raw)?;
    let fields = value.as_object().ok_or(REFUSED)?;
    let expected_fields = [
        "schema",
        "operation",
        "installation_id",
        "request_id",
        "authorization_sha256",
        "organization_id",
        "member_id",
        "principal_id",
        "issuer",
        "identity_digest",
        "request_digest",
        "linked",
        "automatic_replay_allowed",
    ];
    require(
        fields.len() == expected_fields.len()
            && expected_fields
                .into_iter()
                .all(|name| fields.contains_key(name)),
    )?;
    let request = grant.organization_request(
        if applying { "apply" } else { "rollback" },
        authorization_sha256,
    );
    require(
        value["schema"] == "elevenid.installer-managed-auth-organization-receipt/v1"
            && value["operation"] == request["operation"]
            && value["identity_digest"] == organization_identity_digest(grant)
            && value["request_digest"] == organization_request_digest(grant, authorization_sha256)?
            && value["linked"] == applying
            && value["automatic_replay_allowed"] == false,
    )?;
    for name in [
        "installation_id",
        "request_id",
        "authorization_sha256",
        "organization_id",
        "member_id",
        "principal_id",
        "issuer",
    ] {
        require(value[name] == request[name])?;
    }
    Ok(value)
}

pub(super) fn flow_receipt(
    raw: &[u8],
    grant: &Authorization,
    authorization_sha256: &str,
    applying: bool,
) -> Result<Value> {
    let value: Value = decode(raw)?;
    let fields = value.as_object().ok_or(REFUSED)?;
    let expected_fields = [
        "schema",
        "operation",
        "installation_id",
        "request_id",
        "authorization_sha256",
        "organization_id",
        "principal_id",
        "application_id",
        "issuer",
        "client_id",
        "flow_definition_id",
        "flow_definition_version",
        "binding_revision",
        "configuration_digest",
        "enabled",
        "automatic_replay_allowed",
    ];
    require(
        expected_fields
            .iter()
            .all(|name| fields.contains_key(*name))
            && fields.keys().all(|name| {
                expected_fields.contains(&name.as_str()) || name == "provider_registration"
            }),
    )?;
    let request = grant.flow_request(
        if applying { "apply" } else { "rollback" },
        authorization_sha256,
    );
    require(
        value["schema"] == "elevenid.installer-managed-auth-flow-receipt/v1"
            && value["operation"] == request["operation"]
            && value["automatic_replay_allowed"] == false
            && value["enabled"] == applying
            && value["binding_revision"].as_u64() == Some(if applying { 1 } else { 2 })
            && value["configuration_digest"]
                .as_str()
                .is_some_and(|text| text.strip_prefix("sha256:").is_some_and(digest)),
    )?;
    for key in [
        "installation_id",
        "request_id",
        "authorization_sha256",
        "organization_id",
        "principal_id",
        "application_id",
        "issuer",
        "client_id",
        "flow_definition_id",
        "flow_definition_version",
        "provider_registration",
    ] {
        require(value[key] == request[key])?;
    }
    Ok(value)
}

struct SetupPredecessor {
    saved: SavedSession,
    original: Vec<u8>,
    raw: Vec<u8>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "Keep original authenticated job, outputs and publication scope explicit."
)]
fn complete_setup_job(
    docker: &Path,
    installation: &Path,
    state: &mut InstallerState,
    grant: &Authorization,
    raw: &[u8],
    previous: &SetupPredecessor,
    mut inputs: ComposeInputs,
    completed: ComposeReceipt,
    applying: bool,
    existing_session: Option<&[u8]>,
    before_publish: impl Fn(&LockedInspection, Option<&[u8]>) -> Result<()>,
) -> Result<String> {
    let service = if applying { APPLY } else { UNDO };
    let session_name = if applying {
        APPLIED_SESSION
    } else {
        ROLLED_BACK_SESSION
    };
    let result_name = if applying { RESULT } else { ROLLBACK };
    let authorization_sha256 = hash(raw);
    let outputs = status::owner_outputs(installation, applying)?;
    let owner = organization_receipt(&outputs[0], grant, &authorization_sha256, applying)?;
    let flow = flow_receipt(&outputs[1], grant, &authorization_sha256, applying)?;
    inputs.services.clear();
    inputs.prior = Some(completed.clone());
    let session = ComposeSession::new(
        docker,
        state.journal().runtime().ok_or(REFUSED)?,
        inputs.clone(),
    )?;
    let result = state.with_inspection(|view| {
        view.read_evidence(&format!("compose-setup-{service}-result.json"))
    })?;
    let setup_execution_sha256 = state.with_inspection(|view| {
        let execution = validate_managed_auth_job_completion(
            view,
            service,
            &previous.saved.receipt,
            &completed,
        )?
        .ok_or(REFUSED)?;
        require(execution.records.iter().any(|(name, bytes)| {
            *name == format!("compose-setup-{service}-result.json") && bytes == &result
        }))?;
        Ok(execution.execution_sha256)
    })?;
    let extension = Extension {
        schema: "elevenid.installer-managed-auth-session/v2".into(),
        original_session_sha256: hash(&previous.original),
        predecessor_sha256: hash(&previous.raw),
        authorization_sha256: authorization_sha256.clone(),
        service: service.into(),
        compose_result_sha256: hash(&result),
        setup_execution_sha256: Some(setup_execution_sha256),
        session: SavedSession {
            schema: previous.saved.schema.clone(),
            installation_id: previous.saved.installation_id.clone(),
            inputs,
            model: session.model().clone(),
            configuration_sha256: session.configuration_sha256().into(),
            receipt: completed,
        },
    };
    validate_extension(
        &extension,
        &previous.original,
        &previous.raw,
        &previous.saved,
        raw,
        &result,
        service,
    )?;
    let execution_records = state.with_inspection(|view| {
        validate_setup_execution(view, &extension, &previous.saved, service)
    })?;
    let receipt = json!({
        "schema":"elevenid.installer-managed-auth-result/v2", "operation":if applying { "applied" } else { "rolled_back" },
        "installation_id":grant.boundary.installation_id, "request_id":grant.boundary.request_id,
        "authorization_sha256":authorization_sha256, "organization_id":grant.boundary.organization_id,
        "member_id":grant.review.member_id, "principal_id":grant.review.principal_id,
        "organization_receipt_sha256":hash(&outputs[0]), "organization_receipt":owner,
        "flow_receipt":flow,
        "compose_result_sha256":hash(&result), "installation_ready":false, "automatic_replay_allowed":false,
    });
    let encoded = encode(&receipt)?;
    let extension_raw = encode(&extension)?;
    require(existing_session.is_none_or(|existing| existing == extension_raw.as_slice()))?;
    require_completed_census(&extension.session, &session)?;
    status::require_completed_owners(&session, grant, &authorization_sha256, &receipt, applying)?;
    require_completed_census(&extension.session, &session)?;
    state.with_inspection(|view| {
        before_publish(view, None)?;
        require(
            view.diagnostic_record(session_name, true)?.as_deref() == existing_session
                && view.diagnostic_record(result_name, true)?.is_none()
                && status::owner_outputs(installation, applying)? == outputs,
        )?;
        for (name, bytes) in &execution_records {
            require(view.read_evidence(name)? == *bytes)?;
        }
        view.require_unchanged()
    })?;
    if existing_session.is_none() {
        state.write_evidence(session_name, &extension_raw)?;
    }
    state.with_inspection(|view| {
        before_publish(view, Some(&extension_raw))?;
        require(
            view.read_evidence(session_name)? == extension_raw
                && view.diagnostic_record(result_name, true)?.is_none()
                && status::owner_outputs(installation, applying)? == outputs
                && equal(
                    &crate::installer_doctor::load_session(view, installation)?,
                    &extension.session,
                ),
        )?;
        for (name, bytes) in &execution_records {
            require(view.read_evidence(name)? == *bytes)?;
        }
        view.require_unchanged()
    })?;
    state.write_evidence(result_name, &encoded)?;
    String::from_utf8(encoded).map_err(|_| REFUSED.into())
}

fn include_setup_layer(files: &mut Vec<BoundFile>, bundle: &Path) -> Result<()> {
    let layer = bundle.join(LAYER);
    if !files.iter().any(|file| file.path == layer) {
        files.push(bundle_bound(bundle, LAYER)?);
    }
    Ok(())
}

fn setup_inputs(
    installation: &Path,
    saved: &SavedSession,
    service: &str,
) -> Result<(ComposeInputs, PathBuf)> {
    require(matches!(service, APPLY | UNDO))?;
    let mut inputs = saved.inputs.clone();
    let bundle = bundle_path(&inputs)?;
    include_setup_layer(&mut inputs.files, &bundle)?;
    inputs.environment = bound(installation.join("evidence").join(ENVIRONMENT))?;
    inputs.writable_bind_roots.insert(installation.join(OUTPUT));
    for name in INPUTS.into_iter().chain([AUTHORIZATION, REGISTRY]) {
        let file = bound(installation.join("evidence").join(name))?;
        if !inputs.bound_inputs.iter().any(|old| equal(old, &file)) {
            inputs.bound_inputs.push(file);
        }
    }
    let password = installation.join("secrets/marty_db_password");
    let secret_dir = fs::directory(password.parent().ok_or(REFUSED)?, REFUSED)?;
    let secret = fs::read_entry(&secret_dir, "marty_db_password", 0o444, false, REFUSED)?;
    let password = BoundFile {
        path: password,
        sha256: hash(&secret),
    };
    if !inputs.bound_inputs.iter().any(|old| equal(old, &password)) {
        inputs.bound_inputs.push(password);
    }
    inputs.profiles = vec!["setup".into(), "installer-init".into()];
    inputs.services = vec![service.into()];
    inputs.prior = Some(saved.receipt.clone());
    Ok((inputs, bundle))
}

struct SetupContinuation {
    previous: SetupPredecessor,
    saved: SavedSession,
    session_name: &'static str,
    records: BTreeMap<&'static str, Option<Vec<u8>>>,
    applied_outputs: Option<[Vec<u8>; 2]>,
}

impl SetupContinuation {
    fn record(&self, name: &str) -> Result<&[u8]> {
        self.records
            .get(name)
            .and_then(Option::as_deref)
            .ok_or_else(|| REFUSED.into())
    }

    fn recheck(
        &self,
        view: &LockedInspection,
        installation: &Path,
        published_session: Option<&[u8]>,
    ) -> Result<()> {
        for (name, original) in &self.records {
            let expected = if *name == self.session_name {
                published_session.or(original.as_deref())
            } else {
                original.as_deref()
            };
            require(view.diagnostic_record(name, true)?.as_deref() == expected)?;
        }
        if let Some(outputs) = &self.applied_outputs {
            require(&status::owner_outputs(installation, true)? == outputs)?;
        }
        let saved = crate::installer_doctor::load_session(view, installation)?;
        if let Some(raw) = published_session {
            let extension: Extension = decode_large(raw)?;
            require(equal(&saved, &extension.session))?;
        } else {
            require(equal(&saved, &self.saved))?;
        }
        view.require_unchanged()
    }
}

/// Recover the original predecessor even when its successor session was written
/// before a crash. Later/public/opposite operations cannot become a new baseline
/// for the same retained intent, and native outputs never replace CLI evidence.
fn setup_snapshot(
    view: &LockedInspection,
    installation: &Path,
    grant: &Authorization,
    raw: &[u8],
    applying: bool,
) -> Result<SetupContinuation> {
    require(authorization_boundary(view, installation, grant)? == grant.boundary)?;
    let authorization_sha256 = hash(raw);
    let service = if applying { APPLY } else { UNDO };
    let session_name = if applying {
        APPLIED_SESSION
    } else {
        ROLLED_BACK_SESSION
    };
    let records = [
        SESSION_RECORD,
        BOUNDARY,
        AUTHORIZATION,
        "managed-auth-authorization.json.sigstore.json",
        "managed-auth-authorization.json.provenance.jsonl",
        AUTHENTICATED,
        REGISTRY,
        ENVIRONMENT,
        "openbao-observation.json",
        APPLIED_SESSION,
        RESULT,
        "managed-auth-apply-intent.json",
        PUBLIC_INTENT,
        PUBLIC_RESULT,
        PUBLIC_SESSION,
        HANDOFF,
        ROLLBACK,
        ROLLED_BACK_SESSION,
        "managed-auth-rollback-intent.json",
    ]
    .into_iter()
    .chain(INPUTS)
    .chain(managed_auth_job_evidence_names(if applying {
        UNDO
    } else {
        APPLY
    })?)
    .map(|name| Ok((name, view.diagnostic_record(name, true)?)))
    .collect::<Result<BTreeMap<_, _>>>()?;
    let record = |name: &str| -> Result<&[u8]> {
        records
            .get(name)
            .and_then(Option::as_deref)
            .ok_or_else(|| REFUSED.into())
    };
    require(records[if applying { RESULT } else { ROLLBACK }].is_none())?;
    let original = record(SESSION_RECORD)?.to_vec();
    let (predecessor_raw, previous, applied_outputs) = if applying {
        for name in [
            PUBLIC_INTENT,
            PUBLIC_RESULT,
            PUBLIC_SESSION,
            HANDOFF,
            ROLLBACK,
            ROLLED_BACK_SESSION,
            "managed-auth-rollback-intent.json",
        ]
        .into_iter()
        .chain(managed_auth_job_evidence_names(UNDO)?)
        {
            require(records[name].is_none())?;
        }
        (
            original.clone(),
            decode_large::<SavedSession>(&original)?,
            None,
        )
    } else {
        require(record(AUTHORIZATION)? == raw)?;
        require_native_owner_requests(view, grant, &authorization_sha256)?;
        status::require_native_applied_receipt(view, installation, grant, &authorization_sha256)?;
        require(
            decode::<Value>(record("managed-auth-apply-intent.json")?)?
                == setup_intent(&authorization_sha256, APPLY, &original),
        )?;
        let applied: Extension = decode_large(record(APPLIED_SESSION)?)?;
        let outputs = Some(status::owner_outputs(installation, true)?);
        if let Some(public_raw) = records[PUBLIC_SESSION].as_deref() {
            let public: Extension = decode_large(public_raw)?;
            validate_public_intent(record(PUBLIC_INTENT)?, &applied.session)?;
            if let Some(existing) = records[HANDOFF].as_deref() {
                require(
                    existing
                        == handoff(grant, &authorization_sha256, record(RESULT)?, public_raw)?
                            .as_slice(),
                )?;
            }
            (public_raw.to_vec(), public.session, outputs)
        } else {
            require(
                [PUBLIC_INTENT, PUBLIC_RESULT, HANDOFF]
                    .into_iter()
                    .all(|name| records[name].is_none()),
            )?;
            (record(APPLIED_SESSION)?.to_vec(), applied.session, outputs)
        }
    };
    let saved = crate::installer_doctor::load_session(view, installation)?;
    if let Some(raw) = records[session_name].as_deref() {
        let target: Extension = decode_large(raw)?;
        require(
            target.schema == "elevenid.installer-managed-auth-session/v2"
                && target.service == service
                && equal(&saved, &target.session),
        )?;
    } else {
        require(equal(&saved, &previous))?;
    }
    let value = SetupContinuation {
        previous: SetupPredecessor {
            saved: previous,
            original,
            raw: predecessor_raw,
        },
        saved,
        session_name,
        records,
        applied_outputs,
    };
    value.recheck(view, installation, None)?;
    Ok(value)
}

/// Complete immutable preparation is required for either recovery entry point.
/// A missing input is not reconstructed, and the original environment remains
/// authoritative even before the first helper has recorded a configuration hash.
fn setup_continuation(
    view: &LockedInspection,
    installation: &Path,
    grant: &Authorization,
    raw: &[u8],
    applying: bool,
) -> Result<SetupContinuation> {
    let value = setup_snapshot(view, installation, grant, raw, applying)?;
    let authorization_sha256 = hash(raw);
    require_native_owner_requests(view, grant, &authorization_sha256)?;
    require(
        value.record(AUTHORIZATION)? == raw
            && decode::<Value>(value.record(AUTHENTICATED)?)?
                == authenticated_grant(
                    grant,
                    &authorization_sha256,
                    &hash(value.record(BOUNDARY)?),
                )
            && decode::<Value>(value.record(if applying {
                "managed-auth-apply-intent.json"
            } else {
                "managed-auth-rollback-intent.json"
            })?)?
                == setup_intent(
                    &authorization_sha256,
                    if applying { APPLY } else { UNDO },
                    &value.previous.raw,
                ),
    )?;
    for name in PROOFS {
        require(!value.record(name)?.is_empty())?;
    }
    let original: SavedSession = decode_large(&value.previous.original)?;
    let original_environment =
        installer_verify::read_private_record(&original.inputs.environment.path)?;
    require(
        hash(&original_environment) == original.inputs.environment.sha256
            && value.record(ENVIRONMENT)?
                == environment(
                    &original_environment,
                    grant.boundary.provider_registry_sha256.is_some(),
                )?
                .as_slice(),
    )?;
    value.recheck(view, installation, None)?;
    Ok(value)
}

/// The first helper may write only to this presently validated private sink.
/// Reopening it does not prove when it was created. Hold its descriptor through
/// execution and publication; never adopt existing native output as a new run.
struct SetupOutput {
    path: PathBuf,
    directory: std::fs::File,
    applying: bool,
    previous: BTreeMap<&'static str, Vec<u8>>,
}

impl SetupOutput {
    fn open(installation: &Path, applying: bool, applied: Option<&[Vec<u8>; 2]>) -> Result<Self> {
        require(applying == applied.is_none())?;
        let previous = applied.map_or_else(BTreeMap::new, |outputs| {
            ["organization-applied.json", "flow-applied.json"]
                .into_iter()
                .zip(outputs.iter().cloned())
                .collect()
        });
        let path = installation.join(OUTPUT);
        let value = Self {
            directory: fs::directory(&path, REFUSED)?,
            path,
            applying,
            previous,
        };
        value.recheck(false)?;
        Ok(value)
    }

    fn recheck(&self, completed: bool) -> Result<()> {
        fs::require_directory_binding(&self.path, &self.directory, REFUSED)?;
        let mut expected = self
            .previous
            .keys()
            .map(|name| (*name).to_owned())
            .collect::<BTreeSet<_>>();
        if completed {
            expected.extend(if self.applying {
                ["organization-applied.json", "flow-applied.json"].map(str::to_owned)
            } else {
                ["organization-rolled-back.json", "flow-rolled-back.json"].map(str::to_owned)
            });
        }
        require(fs::file_names(&self.directory, REFUSED)? == expected)?;
        for (name, original) in &self.previous {
            require(fs::read_entry(&self.directory, name, 0o600, false, REFUSED)? == *original)?;
        }
        fs::require_directory_binding(&self.path, &self.directory, REFUSED)
    }
}

fn require_unattempted_setup(
    view: &LockedInspection,
    value: &SetupContinuation,
    service: &str,
) -> Result<()> {
    require(value.records[value.session_name].is_none())?;
    for name in managed_auth_job_evidence_names(service)? {
        require(view.diagnostic_record(name, true)?.is_none())?;
    }
    require(equal(&value.saved, &value.previous.saved))?;
    view.require_unchanged()
}

/// Explicit continuation from successful create/start/wait barriers only.
/// The helper is never created, pulled, restarted or adopted here. A returned
/// aggregate records native completion; public startup still needs `resume`.
pub(super) fn reconcile(
    docker: &Path,
    installation: &Path,
    state: &mut InstallerState,
    grant: &Authorization,
    raw: &[u8],
    images: &BTreeMap<String, String>,
    applying: bool,
) -> Result<String> {
    state.require_live_phase(Phase::Provisioning)?;
    let before = state
        .with_inspection(|view| setup_continuation(view, installation, grant, raw, applying))?;
    let bao: OpenBaoInventory = decode(before.record("openbao-observation.json")?)?;
    let service = if applying { APPLY } else { UNDO };
    let (inputs, bundle) = setup_inputs(installation, &before.previous.saved, service)?;
    state.with_inspection(|view| before.recheck(view, installation, None))?;
    let completed = installer_jobs::reconcile_managed_auth(
        docker,
        installation,
        &bundle,
        state,
        Some(&bao),
        inputs.clone(),
        service,
        images.get("gateway").ok_or(REFUSED)?,
        &grant.boundary.operator_sha256,
        |view| {
            before.recheck(view, installation, None)?;
            // Retaining an old grant does not renew permission for a first
            // apply start. Exact owned rollback keeps its existing semantics.
            grant.validate(
                &authorization_boundary(view, installation, grant)?,
                applying,
            )
        },
    )?;
    state.with_inspection(|view| before.recheck(view, installation, None))?;
    complete_setup_job(
        docker,
        installation,
        state,
        grant,
        raw,
        &before.previous,
        inputs,
        completed.compose,
        applying,
        before.records[before.session_name].as_deref(),
        |view, published| before.recheck(view, installation, published),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Keep authenticated installer and owner scope explicit."
)]
pub(super) fn execute(
    docker: &Path,
    installation: &Path,
    proofs: &[Vec<u8>; 2],
    state: &mut InstallerState,
    grant: &Authorization,
    raw: &[u8],
    images: &BTreeMap<String, String>,
    applying: bool,
) -> Result<String> {
    state.require_live_phase(Phase::Provisioning)?;
    let authorization_sha256 = hash(raw);
    let service = if applying { APPLY } else { UNDO };
    let intent_name = if applying {
        "managed-auth-apply-intent.json"
    } else {
        "managed-auth-rollback-intent.json"
    };
    let (mut initial, prepared) = state.with_inspection(|view| {
        let value = setup_snapshot(view, installation, grant, raw, applying)?;
        require_unattempted_setup(view, &value, service)?;
        let prepared = value.records[intent_name].is_some();
        if prepared || !applying {
            for (name, proof) in PROOFS.into_iter().zip(proofs) {
                require(value.record(name)? == proof.as_slice())?;
            }
        }
        if applying && !prepared {
            // No partial preparation is repaired. In particular a retained
            // grant without its outer intent cannot become a new operation.
            for name in [AUTHORIZATION, AUTHENTICATED, ENVIRONMENT]
                .into_iter()
                .chain(PROOFS)
                .chain(INPUTS)
            {
                require(value.records[name].is_none())?;
            }
            require(!fs::file_names(view.installation_directory(), REFUSED)?.contains(OUTPUT))?;
        }
        grant.validate(
            &authorization_boundary(view, installation, grant)?,
            applying,
        )?;
        value.recheck(view, installation, None)?;
        Ok((value, prepared))
    })?;
    if applying && !prepared {
        state.create_private_directory(OUTPUT)?;
    }
    let output = SetupOutput::open(installation, applying, initial.applied_outputs.as_ref())?;
    if !prepared {
        let mut records = Vec::new();
        if applying {
            records.push((AUTHORIZATION, raw.to_vec()));
            records.extend(PROOFS.into_iter().zip(proofs.iter().cloned()));
            records.push((
                AUTHENTICATED,
                encode(&authenticated_grant(
                    grant,
                    &authorization_sha256,
                    &hash(initial.record(BOUNDARY)?),
                ))?,
            ));
            for (name, request) in INPUTS
                .into_iter()
                .zip(owner_requests(grant, &authorization_sha256))
            {
                records.push((name, encode(&request)?));
            }
            let original_environment = installer_verify::read_private_record(
                &initial.previous.saved.inputs.environment.path,
            )?;
            require(
                hash(&original_environment) == initial.previous.saved.inputs.environment.sha256,
            )?;
            records.push((
                ENVIRONMENT,
                environment(
                    &original_environment,
                    grant.boundary.provider_registry_sha256.is_some(),
                )?,
            ));
        }
        records.push((
            intent_name,
            encode(&setup_intent(
                &authorization_sha256,
                service,
                &initial.previous.raw,
            ))?,
        ));
        for (name, bytes) in records {
            state.write_evidence(name, &bytes)?;
            initial.records.insert(name, Some(bytes));
        }
        state.with_inspection(|view| initial.recheck(view, installation, None))?;
        output.recheck(false)?;
    }
    // Both first invocation and fully prepared re-entry use this exact boundary.
    // Once any target phase record exists, only explicit phase reconciliation
    // may continue; ordinary apply/rollback cannot fall back to another create.
    let before = state.with_inspection(|view| {
        let value = setup_continuation(view, installation, grant, raw, applying)?;
        initial.recheck(view, installation, None)?;
        require_unattempted_setup(view, &value, service)?;
        for (name, proof) in PROOFS.into_iter().zip(proofs) {
            require(value.record(name)? == proof.as_slice())?;
        }
        Ok(value)
    })?;
    let bao: OpenBaoInventory = decode(before.record("openbao-observation.json")?)?;
    let (inputs, bundle) = setup_inputs(installation, &before.previous.saved, service)?;
    let completed = installer_jobs::start_managed_auth(
        docker,
        installation,
        &bundle,
        state,
        Some(&bao),
        inputs.clone(),
        service,
        images.get("gateway").ok_or(REFUSED)?,
        &grant.boundary.operator_sha256,
        !prepared && !grant.is_qualification(),
        |view| {
            before.recheck(view, installation, None)?;
            output.recheck(false)?;
            // An original retained authorization does not renew mutation
            // authority. Check again just before both first create and start.
            grant.validate(
                &authorization_boundary(view, installation, grant)?,
                applying,
            )
        },
    )?;
    state.with_inspection(|view| before.recheck(view, installation, None))?;
    output.recheck(true)?;
    let encoded = complete_setup_job(
        docker,
        installation,
        state,
        grant,
        raw,
        &before.previous,
        inputs,
        completed.compose,
        applying,
        None,
        |view, published| {
            before.recheck(view, installation, published)?;
            output.recheck(true)
        },
    )?;
    if applying && !grant.is_qualification() {
        return resume(docker, installation, state, grant, raw);
    }
    Ok(encoded)
}
