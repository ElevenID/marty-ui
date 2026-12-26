//! One first-boot owner job with its created identity retained before execution.
//! Failed or missing phase results remain uncertain; observation never replays
//! the job or converts its current database state into an earlier CLI success.

use super::*;
use crate::installer_state::{LockedInspection, Phase};

const NOT_STARTED: &str = "0001-01-01T00:00:00Z";
const CREATE: [&str; 7] = [
    "up",
    "--no-build",
    "--pull",
    "never",
    "--no-deps",
    "--no-start",
    "--no-recreate",
];

#[derive(Clone, Copy)]
enum Stage {
    Created,
    Started,
    Completed,
}

pub(crate) fn managed_auth_job_evidence_names(service: &str) -> Result<[&'static str; 6]> {
    match service {
        "installer-managed-auth-apply" => Ok([
            "compose-setup-installer-managed-auth-apply-create-intent.json",
            "compose-setup-installer-managed-auth-apply-create-result.json",
            "compose-setup-installer-managed-auth-apply-start-intent.json",
            "compose-setup-installer-managed-auth-apply-start-result.json",
            "compose-setup-installer-managed-auth-apply-intent.json",
            "compose-setup-installer-managed-auth-apply-result.json",
        ]),
        "installer-managed-auth-rollback" => Ok([
            "compose-setup-installer-managed-auth-rollback-create-intent.json",
            "compose-setup-installer-managed-auth-rollback-create-result.json",
            "compose-setup-installer-managed-auth-rollback-start-intent.json",
            "compose-setup-installer-managed-auth-rollback-start-result.json",
            "compose-setup-installer-managed-auth-rollback-intent.json",
            "compose-setup-installer-managed-auth-rollback-result.json",
        ]),
        _ => Err(REFUSED.into()),
    }
}

fn operation(service: &str, stage: Stage) -> String {
    match stage {
        Stage::Created => format!("setup-{service}-create"),
        Stage::Started => format!("setup-{service}-start"),
        Stage::Completed => format!("setup-{service}"),
    }
}

fn pair(stage: Stage) -> usize {
    match stage {
        Stage::Created => 0,
        Stage::Started => 2,
        Stage::Completed => 4,
    }
}

fn resources(receipt: &ComposeReceipt) -> Result<&ProjectResources> {
    receipt.resources.as_ref().ok_or_else(|| REFUSED.into())
}

fn helper<'a>(resources: &'a ProjectResources, service: &str) -> Result<&'a ContainerIdentity> {
    let helper = resources.containers.get(service).ok_or(REFUSED)?;
    require(
        helper.setup
            && helper.service == service
            && digest(&helper.id)
            && digest(&helper.config_hash),
    )?;
    Ok(helper)
}

fn execution<'a>(resources: &'a ProjectResources, service: &str) -> Result<&'a SetupExecution> {
    helper(resources, service)?
        .setup_execution
        .as_ref()
        .ok_or_else(|| REFUSED.into())
}

fn timestamp(value: &str) -> Result<time::OffsetDateTime> {
    require(value.len() <= 64)?;
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|_| REFUSED.into())
}

fn execution_started(execution: &SetupExecution) -> Result<()> {
    require(execution.started_at != NOT_STARTED)?;
    let started = timestamp(&execution.started_at)?;
    if execution.finished_at == NOT_STARTED {
        require(!execution.completed_without_restart)
    } else {
        require(timestamp(&execution.finished_at)? >= started)
    }
}

/// Removing only this new helper must reproduce every original resource.
fn added_helper(prior: &ProjectResources, current: &ProjectResources, service: &str) -> Result<()> {
    let helper = helper(current, service)?;
    require(
        !prior.containers.contains_key(service)
            && prior.containers.values().all(|old| old.id != helper.id),
    )?;
    let mut remaining = current.clone();
    remaining.containers.remove(service);
    require(&remaining == prior)
}

fn same_helper(before: &ProjectResources, current: &ProjectResources, service: &str) -> Result<()> {
    helper(before, service)?;
    helper(current, service)?;
    let mut normalized = current.clone();
    normalized
        .containers
        .get_mut(service)
        .ok_or(REFUSED)?
        .setup_execution = before.containers[service].setup_execution.clone();
    require(normalized == *before)
}

fn same_started(
    before: &ProjectResources,
    current: &ProjectResources,
    service: &str,
) -> Result<()> {
    same_helper(before, current, service)?;
    let previous = execution(before, service)?;
    let observed = execution(current, service)?;
    execution_started(previous)?;
    execution_started(observed)?;
    require(
        previous.started_at == observed.started_at
            && (previous.finished_at == NOT_STARTED || previous == observed),
    )
}

fn census(
    prior: &ProjectResources,
    current: &ProjectResources,
    rows: &[Value],
    service: &str,
    stage: Stage,
) -> Result<()> {
    added_helper(prior, current, service)?;
    let selected = rows
        .iter()
        .filter(|row| row["Service"] == service)
        .collect::<Vec<_>>();
    require(selected.len() == 1 && selected[0]["ID"] == helper(current, service)?.id)?;
    let others = rows
        .iter()
        .filter(|row| row["Service"] != service)
        .cloned()
        .collect::<Vec<_>>();
    require(completed(prior, &others))?;
    let execution = execution(current, service)?;
    let row = selected[0];
    match stage {
        Stage::Created => require(
            row["State"] == "created"
                && row["ExitCode"] == 0
                && execution.started_at == NOT_STARTED
                && execution.finished_at == NOT_STARTED
                && !execution.completed_without_restart,
        ),
        Stage::Started => {
            execution_started(execution)?;
            // Full inspect and Compose ps are sequential observations. A fast
            // helper can finish between them; only its original start is claimed.
            require(matches!(row["State"].as_str(), Some("running" | "exited")))
        }
        Stage::Completed => {
            execution_started(execution)?;
            require(
                row["State"] == "exited"
                    && row["ExitCode"] == 0
                    && execution.finished_at != NOT_STARTED
                    && execution.completed_without_restart,
            )
        }
    }
}

fn successful(receipt: &ComposeReceipt) -> Result<()> {
    require(
        receipt.schema == "elevenid.installer-compose-operation/v1"
            && receipt.command_succeeded
            && receipt.observation_validated
            && receipt.client_exit_code == Some(0)
            && receipt.failure_class.is_none()
            && !receipt.installation_ready,
    )
}

fn same_scope(left: &ComposeReceipt, right: &ComposeReceipt) -> Result<()> {
    require(
        left.project == right.project
            && left.engine_id == right.engine_id
            && left.configuration_sha256 == right.configuration_sha256
            && left.input_files == right.input_files,
    )
}

fn intent(
    scope: &ComposeReceipt,
    service: &str,
    command: &[&str],
    before: &ProjectResources,
) -> Value {
    json!({
        "schema":"elevenid.installer-compose-intent/v1", "project":scope.project,
        "engine_id":scope.engine_id, "configuration_sha256":scope.configuration_sha256,
        "input_files":scope.input_files, "command":command, "prior_resources":before,
        "selected_services":[service], "automatic_retry":false, "installation_ready":false,
    })
}

struct RetainedPhase {
    intent: Value,
    receipt: ComposeReceipt,
    records: [(&'static str, Vec<u8>); 2],
}

/// Only complete successful phase pairs can authorize the next original phase.
/// Presence is checked separately from receipt validity so a lost result, an
/// out-of-order record, or a legacy combined job cannot become a fresh attempt.
fn prefix_stage(present: [bool; 6]) -> Result<Stage> {
    match present {
        [true, true, false, false, false, false] => Ok(Stage::Created),
        [true, true, true, true, false, false] => Ok(Stage::Started),
        [true, true, true, true, true, true] => Ok(Stage::Completed),
        _ => Err(REFUSED.into()),
    }
}

struct RetainedJobPrefix {
    stage: Stage,
    created: RetainedPhase,
    started: Option<RetainedPhase>,
    finished: Option<RetainedPhase>,
    records: Vec<(&'static str, Option<Vec<u8>>)>,
}

impl RetainedJobPrefix {
    fn recheck(&self, view: &LockedInspection) -> Result<()> {
        for (name, original) in &self.records {
            require(view.diagnostic_record(name, true)? == *original)?;
        }
        view.require_unchanged()
    }

    /// A continuation may add only its previously absent suffix. Every byte
    /// already retained at admission remains the original owner's evidence.
    fn recheck_retained(&self, view: &LockedInspection) -> Result<()> {
        for (name, original) in &self.records {
            if let Some(original) = original {
                require(view.read_evidence(name)? == *original)?;
            }
        }
        view.require_unchanged()
    }
}

impl RetainedPhase {
    fn recheck(&self, view: &LockedInspection) -> Result<()> {
        for (name, original) in &self.records {
            require(view.read_evidence(name)? == *original)?;
        }
        view.require_unchanged()
    }

    fn supplied(&self, expected: &ComposeReceipt) -> Result<()> {
        require(sha256(&self.records[1].1) == crate::installer_jobs::receipt_digest(expected)?)
    }
}

fn retained(view: &LockedInspection, service: &str, stage: Stage) -> Result<RetainedPhase> {
    let names = managed_auth_job_evidence_names(service)?;
    let index = pair(stage);
    retained_bytes(
        service,
        stage,
        view.read_evidence(names[index])?,
        view.read_evidence(names[index + 1])?,
    )
}

fn retained_bytes(
    service: &str,
    stage: Stage,
    intent_raw: Vec<u8>,
    result_raw: Vec<u8>,
) -> Result<RetainedPhase> {
    let names = managed_auth_job_evidence_names(service)?;
    let index = pair(stage);
    let intent = crate::installer_json::decode(&intent_raw).map_err(|_| REFUSED)?;
    let receipt: ComposeReceipt =
        serde_json::from_value(crate::installer_json::decode(&result_raw).map_err(|_| REFUSED)?)
            .map_err(|_| REFUSED)?;
    successful(&receipt)?;
    require(receipt.operation == operation(service, stage))?;
    Ok(RetainedPhase {
        intent,
        receipt,
        records: [(names[index], intent_raw), (names[index + 1], result_raw)],
    })
}

fn validate_created(prior: &ComposeReceipt, service: &str, created: &RetainedPhase) -> Result<()> {
    successful(prior)?;
    require(
        created.receipt.project == prior.project
            && created.receipt.engine_id == prior.engine_id
            && digest(&created.receipt.configuration_sha256)
            && !created.receipt.input_files.is_empty(),
    )?;
    census(
        resources(prior)?,
        resources(&created.receipt)?,
        &created.receipt.status,
        service,
        Stage::Created,
    )?;
    require(created.intent == intent(&created.receipt, service, &CREATE, resources(prior)?))
}

fn validate_started(
    prior: &ComposeReceipt,
    service: &str,
    created: &RetainedPhase,
    started: &RetainedPhase,
) -> Result<()> {
    same_scope(&created.receipt, &started.receipt)?;
    let initial = resources(&created.receipt)?;
    same_helper(initial, resources(&started.receipt)?, service)?;
    census(
        resources(prior)?,
        resources(&started.receipt)?,
        &started.receipt.status,
        service,
        Stage::Started,
    )?;
    require(
        started.intent
            == intent(
                &started.receipt,
                service,
                &["start", &helper(initial, service)?.id],
                initial,
            ),
    )
}

fn validate_completed(
    prior: &ComposeReceipt,
    service: &str,
    created: &RetainedPhase,
    started: &RetainedPhase,
    finished: &RetainedPhase,
) -> Result<()> {
    same_scope(&created.receipt, &finished.receipt)?;
    let before: ProjectResources =
        serde_json::from_value(finished.intent["prior_resources"].clone()).map_err(|_| REFUSED)?;
    added_helper(resources(prior)?, &before, service)?;
    same_started(resources(&started.receipt)?, &before, service)?;
    same_started(&before, resources(&finished.receipt)?, service)?;
    census(
        resources(prior)?,
        resources(&finished.receipt)?,
        &finished.receipt.status,
        service,
        Stage::Completed,
    )?;
    require(
        finished.intent
            == intent(
                &finished.receipt,
                service,
                &["wait", &helper(&before, service)?.id],
                &before,
            ),
    )
}

fn retained_prefix(
    view: &LockedInspection,
    service: &str,
    prior: &ComposeReceipt,
) -> Result<RetainedJobPrefix> {
    let records = managed_auth_job_evidence_names(service)?
        .into_iter()
        .map(|name| Ok((name, view.diagnostic_record(name, true)?)))
        .collect::<Result<Vec<_>>>()?;
    let stage = prefix_stage(std::array::from_fn(|index| records[index].1.is_some()))?;
    let phase = |stage| {
        let index = pair(stage);
        retained_bytes(
            service,
            stage,
            records[index].1.clone().ok_or(REFUSED)?,
            records[index + 1].1.clone().ok_or(REFUSED)?,
        )
    };
    let created = phase(Stage::Created)?;
    validate_created(prior, service, &created)?;
    let started = match stage {
        Stage::Created => None,
        Stage::Started | Stage::Completed => {
            let started = phase(Stage::Started)?;
            validate_started(prior, service, &created, &started)?;
            Some(started)
        }
    };
    let finished = match stage {
        Stage::Completed => {
            let finished = phase(Stage::Completed)?;
            validate_completed(
                prior,
                service,
                &created,
                started.as_ref().ok_or(REFUSED)?,
                &finished,
            )?;
            Some(finished)
        }
        Stage::Created | Stage::Started => None,
    };
    let prefix = RetainedJobPrefix {
        stage,
        created,
        started,
        finished,
        records,
    };
    prefix.recheck(view)?;
    Ok(prefix)
}

/// All original phase bytes, not a reconstructed success or a new receipt.
pub(crate) struct ManagedAuthJobEvidence {
    pub(crate) execution_sha256: String,
    pub(crate) records: Vec<(&'static str, Vec<u8>)>,
}

/// Historical single-operation jobs have no create/start records. The caller
/// separately validates their original intent and legacy session schema. Any
/// present custody marker instead requires this complete successful chain.
pub(crate) fn validate_managed_auth_job_completion(
    view: &LockedInspection,
    service: &str,
    prior: &ComposeReceipt,
    completed: &ComposeReceipt,
) -> Result<Option<ManagedAuthJobEvidence>> {
    let names = managed_auth_job_evidence_names(service)?;
    let mut present = 0;
    for name in &names[..4] {
        present += usize::from(view.diagnostic_record(name, true)?.is_some());
    }
    if present == 0 {
        return Ok(None);
    }
    require(present == 4)?;
    let created = retained(view, service, Stage::Created)?;
    let started = retained(view, service, Stage::Started)?;
    let finished = retained(view, service, Stage::Completed)?;
    finished.supplied(completed)?;
    validate_created(prior, service, &created)?;
    validate_started(prior, service, &created, &started)?;
    validate_completed(prior, service, &created, &started, &finished)?;
    for phase in [&created, &started, &finished] {
        phase.recheck(view)?;
    }
    let records = created
        .records
        .into_iter()
        .chain(started.records)
        .chain(finished.records)
        .collect::<Vec<_>>();
    let hashes = records
        .iter()
        .map(|(name, raw)| (*name, sha256(raw)))
        .collect::<BTreeMap<_, _>>();
    let canonical = serde_json::to_value(hashes).map_err(|_| REFUSED)?;
    let execution_sha256 = sha256(&serde_json::to_vec(&canonical).map_err(|_| REFUSED)?);
    Ok(Some(ManagedAuthJobEvidence {
        execution_sha256,
        records,
    }))
}

impl ComposeSession {
    fn managed_auth_job_scope(&self, view: &LockedInspection, service: &str) -> Result<()> {
        managed_auth_job_evidence_names(service)?;
        require(
            !self.cleanup_only
                && self.generation_transition.is_none()
                && self.feature_producer_observation.is_none()
                && self.runtime_recovery_roles.is_none()
                && self.inputs.services == [service]
                && self.inputs.profiles == ["setup", "installer-init"]
                && self.inputs.prior.is_some()
                && !self.prior().containers.contains_key(service)
                && self.model["services"][service]["labels"][SETUP_LABEL] == "setup"
                && self.model["services"][service]["restart"] == "no"
                && self.model["services"][service]["user"] == "0:0"
                && empty(self.model["services"][service].get("depends_on"))
                && view.journal().phase() == Phase::Provisioning
                && view.journal().compose_project() == self.inputs.project
                && view.journal().runtime() == Some(&self.binding)
                && crate::installer_managed_auth::validate_inputs(&self.inputs)?,
        )?;
        view.require_path_binding(&self.inputs.installation)?;
        // The retained-input validator accepts exact legacy pairs for reads.
        // A new phased execution requires the native request pair instead.
        let request = crate::installer_json::decode(
            &view.read_evidence("managed-auth-organization-apply.json")?,
        )
        .map_err(|_| REFUSED)?;
        require(
            request["schema"] == "elevenid.installer-managed-auth-organization/v1"
                && request["operation"] == "apply",
        )?;
        self.recheck()
    }

    fn managed_auth_receipt_scope(&self, receipt: &ComposeReceipt) -> Result<()> {
        require(
            receipt.project == self.inputs.project
                && receipt.engine_id == self.binding.engine_id
                && receipt.configuration_sha256 == self.configuration_sha256
                && receipt.input_files == self.bindings,
        )
    }

    /// Supplement the shared census with execution state that SetupExecution
    /// intentionally does not retain for running containers, notably restarts.
    fn managed_auth_job_process(
        &self,
        current: &ProjectResources,
        service: &str,
        stage: Stage,
    ) -> Result<()> {
        let helper = helper(current, service)?;
        let recorded = execution(current, service)?;
        let inspected: Vec<Value> =
            serde_json::from_str(&self.docker.run_checked(&["inspect", &helper.id])?)
                .map_err(|_| REFUSED)?;
        require(inspected.len() == 1)?;
        let container = &inspected[0];
        let state = &container["State"];
        require(
            container["Id"] == helper.id
                && container["Config"]["Image"] == helper.image
                && container["Config"]["User"] == "0:0"
                && container["Config"]["Labels"]["com.docker.compose.project"]
                    == self.inputs.project
                && container["Config"]["Labels"]["com.docker.compose.service"] == service
                && container["Config"]["Labels"]["com.docker.compose.config-hash"]
                    == helper.config_hash
                && container["HostConfig"]["RestartPolicy"]["Name"] == "no"
                && container["RestartCount"] == 0
                && state["Paused"] == false
                && state["Restarting"] == false
                && state["Dead"] == false
                && state["OOMKilled"] == false
                && state["Error"] == ""
                && state["StartedAt"] == recorded.started_at,
        )?;
        self.live_policy(container)?;
        match stage {
            Stage::Created => require(
                state["Status"] == "created"
                    && state["Running"] == false
                    && state["Pid"] == 0
                    && recorded.started_at == NOT_STARTED
                    && state["FinishedAt"] == NOT_STARTED
                    && recorded.finished_at == NOT_STARTED,
            ),
            Stage::Started => {
                execution_started(recorded)?;
                let finished = state["FinishedAt"].as_str().ok_or(REFUSED)?;
                require(recorded.finished_at == NOT_STARTED || finished == recorded.finished_at)?;
                match state["Status"].as_str() {
                    Some("running") => require(
                        state["Running"] == true
                            && state["Pid"].as_u64().is_some_and(|pid| pid > 0)
                            && finished == NOT_STARTED,
                    ),
                    Some("exited") => require(
                        state["Running"] == false
                            && state["Pid"] == 0
                            && finished != NOT_STARTED
                            && timestamp(finished)? >= timestamp(&recorded.started_at)?,
                    ),
                    _ => Err(REFUSED.into()),
                }
            }
            Stage::Completed => require(
                retained_setup_completed(container)
                    && state["Pid"] == 0
                    && state["FinishedAt"] == recorded.finished_at
                    && recorded.finished_at != NOT_STARTED
                    && timestamp(&recorded.finished_at)? >= timestamp(&recorded.started_at)?,
            ),
        }
    }

    fn observe_managed_auth_job(&self, service: &str, stage: Stage) -> Result<ProjectResources> {
        let observed = self.observe(true)?;
        added_helper(&self.prior(), &observed, service)?;
        self.managed_auth_job_process(&observed, service, stage)?;
        Ok(observed)
    }

    fn managed_auth_job_intent(
        &self,
        writer: &mut Evidence<'_>,
        service: &str,
        stage: Stage,
        command: &[&str],
        before: &ProjectResources,
    ) -> Result<()> {
        self.write(writer, &operation(service, stage), "intent", &json!({
            "schema":"elevenid.installer-compose-intent/v1", "project":self.inputs.project,
            "engine_id":self.binding.engine_id, "configuration_sha256":self.configuration_sha256,
            "input_files":self.bindings, "command":command, "prior_resources":before,
            "selected_services":[service], "automatic_retry":false, "installation_ready":false,
        }))
    }

    fn create_managed_auth_job(
        &self,
        state: &mut InstallerState,
        service: &str,
        before_phase: impl FnOnce(&LockedInspection) -> Result<()>,
    ) -> Result<ComposeReceipt> {
        state.require_live_phase(Phase::Provisioning)?;
        state.with_inspection(|view| {
            self.managed_auth_job_scope(view, service)?;
            for name in managed_auth_job_evidence_names(service)? {
                require(view.diagnostic_record(name, true)?.is_none())?;
            }
            Ok(())
        })?;
        let before = self.observe(false)?;
        require(before == self.prior() && completed(&before, &self.status()?))?;
        state.with_inspection(|view| {
            self.managed_auth_job_scope(view, service)?;
            for name in managed_auth_job_evidence_names(service)? {
                require(view.diagnostic_record(name, true)?.is_none())?;
            }
            before_phase(view)
        })?;
        let mut writer = Evidence::Install(state);
        self.managed_auth_job_intent(&mut writer, service, Stage::Created, &CREATE, &before)?;
        let result = self.compose(&CREATE, true, Duration::from_secs(180));
        let resources = self.observe_managed_auth_job(service, Stage::Created);
        let rows = self.status();
        let complete = matches!((&resources, &rows), (Ok(current), Ok(rows))
            if census(&before, current, rows, service, Stage::Created).is_ok());
        self.receipt(
            &mut writer,
            &operation(service, Stage::Created),
            &result,
            complete,
            resources,
            rows,
        )
    }

    fn start_managed_auth_job(
        &self,
        state: &mut InstallerState,
        service: &str,
        supplied: &ComposeReceipt,
        authorize_first_start: impl FnOnce(&LockedInspection) -> Result<()>,
    ) -> Result<ComposeReceipt> {
        state.require_live_phase(Phase::Provisioning)?;
        let created = state.with_inspection(|view| {
            self.managed_auth_job_scope(view, service)?;
            let created = retained(view, service, Stage::Created)?;
            created.supplied(supplied)?;
            self.managed_auth_receipt_scope(&created.receipt)?;
            validate_created(
                self.inputs.prior.as_ref().ok_or(REFUSED)?,
                service,
                &created,
            )?;
            for name in &managed_auth_job_evidence_names(service)?[2..] {
                require(view.diagnostic_record(name, true)?.is_none())?;
            }
            Ok(created)
        })?;
        let before = self.observe_managed_auth_job(service, Stage::Created)?;
        require(&before == resources(&created.receipt)?)?;
        census(
            &self.prior(),
            &before,
            &self.status()?,
            service,
            Stage::Created,
        )?;
        state.with_inspection(|view| {
            created.recheck(view)?;
            for name in &managed_auth_job_evidence_names(service)?[2..] {
                require(view.diagnostic_record(name, true)?.is_none())?;
            }
            authorize_first_start(view)
        })?;
        let id = &helper(&before, service)?.id;
        let command = ["start", id.as_str()];
        let mut writer = Evidence::Install(state);
        self.managed_auth_job_intent(&mut writer, service, Stage::Started, &command, &before)?;
        self.recheck()?;
        let result = self
            .docker
            .run_checked_with_timeout(&command, Duration::from_secs(60));
        let observed = self.observe_managed_auth_job(service, Stage::Started);
        let rows = self.status();
        let complete = result
            .as_ref()
            .is_ok_and(|output| output.trim() == id.as_str())
            && matches!((&observed, &rows), (Ok(current), Ok(rows))
                if same_helper(&before, current, service).is_ok()
                    && census(&self.prior(), current, rows, service, Stage::Started).is_ok());
        self.receipt(
            &mut writer,
            &operation(service, Stage::Started),
            &result,
            complete,
            observed,
            rows,
        )
    }

    fn wait_managed_auth_job(
        &self,
        state: &mut InstallerState,
        service: &str,
        supplied_created: &ComposeReceipt,
        supplied_started: &ComposeReceipt,
    ) -> Result<ComposeReceipt> {
        state.require_live_phase(Phase::Provisioning)?;
        let (created, started) = state.with_inspection(|view| {
            self.managed_auth_job_scope(view, service)?;
            let created = retained(view, service, Stage::Created)?;
            let started = retained(view, service, Stage::Started)?;
            created.supplied(supplied_created)?;
            started.supplied(supplied_started)?;
            self.managed_auth_receipt_scope(&created.receipt)?;
            let prior = self.inputs.prior.as_ref().ok_or(REFUSED)?;
            validate_created(prior, service, &created)?;
            validate_started(prior, service, &created, &started)?;
            for name in &managed_auth_job_evidence_names(service)?[4..] {
                require(view.diagnostic_record(name, true)?.is_none())?;
            }
            Ok((created, started))
        })?;
        let before = self.observe_managed_auth_job(service, Stage::Started)?;
        same_started(resources(&started.receipt)?, &before, service)?;
        census(
            &self.prior(),
            &before,
            &self.status()?,
            service,
            Stage::Started,
        )?;
        state.with_inspection(|view| {
            created.recheck(view)?;
            started.recheck(view)?;
            for name in &managed_auth_job_evidence_names(service)?[4..] {
                require(view.diagnostic_record(name, true)?.is_none())?;
            }
            Ok(())
        })?;
        let id = &helper(&before, service)?.id;
        let command = ["wait", id.as_str()];
        let mut writer = Evidence::Install(state);
        self.managed_auth_job_intent(&mut writer, service, Stage::Completed, &command, &before)?;
        self.recheck()?;
        // Cancelling a bounded Docker wait never signals the owned container.
        // A lost/failed wait is retained and is not retried by this lifecycle.
        let result = self
            .docker
            .run_checked_with_timeout(&command, Duration::from_secs(MAX_WAIT));
        let observed = self.observe_managed_auth_job(service, Stage::Completed);
        let rows = self.status();
        let complete = result.as_ref().is_ok_and(|output| output.trim() == "0")
            && matches!((&observed, &rows), (Ok(current), Ok(rows))
                if same_started(&before, current, service).is_ok()
                    && census(&self.prior(), current, rows, service, Stage::Completed).is_ok());
        self.receipt(
            &mut writer,
            &operation(service, Stage::Completed),
            &result,
            complete,
            observed,
            rows,
        )
    }

    /// Only apply/rollback use this fresh one-shot lifecycle. The inspection job
    /// and every other setup service retain their existing execution boundary.
    pub(crate) fn run_managed_auth_setup_job(
        &self,
        state: &mut InstallerState,
        service: &str,
        before_phase: impl Fn(&LockedInspection) -> Result<()>,
    ) -> Result<ComposeReceipt> {
        let created = self.create_managed_auth_job(state, service, &before_phase)?;
        let started = self.start_managed_auth_job(state, service, &created, before_phase)?;
        let finished = self.wait_managed_auth_job(state, service, &created, &started)?;
        state.with_inspection(|view| {
            require(
                validate_managed_auth_job_completion(
                    view,
                    service,
                    self.inputs.prior.as_ref().ok_or(REFUSED)?,
                    &finished,
                )?
                .is_some(),
            )
        })?;
        Ok(finished)
    }

    /// Continue only a fully retained successful prefix of this same owner job.
    /// The original intent/result names stay exclusive. An uncertain phase is
    /// never retried, and a completed chain supplies its original receipt only.
    pub(crate) fn reconcile_managed_auth_setup_job(
        &self,
        state: &mut InstallerState,
        service: &str,
        authorize_first_start: impl FnOnce(&LockedInspection) -> Result<()>,
    ) -> Result<ComposeReceipt> {
        state.require_live_phase(Phase::Provisioning)?;
        let prior = self.inputs.prior.as_ref().ok_or(REFUSED)?;
        let prefix = state.with_inspection(|view| {
            self.managed_auth_job_scope(view, service)?;
            let prefix = retained_prefix(view, service, prior)?;
            self.managed_auth_receipt_scope(&prefix.created.receipt)?;
            prefix.recheck(view)?;
            Ok(prefix)
        })?;
        let finished = match prefix.stage {
            Stage::Created => {
                let started = self.start_managed_auth_job(
                    state,
                    service,
                    &prefix.created.receipt,
                    authorize_first_start,
                )?;
                self.wait_managed_auth_job(state, service, &prefix.created.receipt, &started)?
            }
            Stage::Started => self.wait_managed_auth_job(
                state,
                service,
                &prefix.created.receipt,
                &prefix.started.as_ref().ok_or(REFUSED)?.receipt,
            )?,
            Stage::Completed => {
                let finished = &prefix.finished.as_ref().ok_or(REFUSED)?.receipt;
                let observed = self.observe_managed_auth_job(service, Stage::Completed)?;
                require(&observed == resources(finished)?)?;
                census(
                    &self.prior(),
                    &observed,
                    &self.status()?,
                    service,
                    Stage::Completed,
                )?;
                finished.clone()
            }
        };
        self.recheck()?;
        state.with_inspection(|view| {
            require(
                validate_managed_auth_job_completion(view, service, prior, &finished)?.is_some(),
            )?;
            prefix.recheck_retained(view)
        })?;
        Ok(finished)
    }
}

#[cfg(test)]
mod reconciliation_prefix_tests {
    use super::*;

    #[test]
    fn only_complete_ordered_phase_pairs_can_continue() {
        for presence in 0_u8..64 {
            let records = std::array::from_fn(|index| presence & (1 << index) != 0);
            let admitted = prefix_stage(records);
            assert_eq!(
                admitted.is_ok(),
                matches!(presence, 0b000011 | 0b001111 | 0b111111),
                "record presence {presence:06b}",
            );
        }
    }
}
