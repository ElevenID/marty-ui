//! Native consumer for the protected, disposable first-administrator grant.
use super::*;
use crate::{installer_bundle, installer_command};

pub(super) fn retained_stage(view: &LockedInspection) -> Result<QualificationStage> {
    let ExecutionScope::ManagedAuthOwnerReview(scope) = view.journal().execution_scope() else {
        return Err(REFUSED.into());
    };
    let permit_raw = view.read_evidence("managed-auth-stage-permit.json")?;
    let receipt = view.read_evidence("managed-auth-stage-consumption.json")?;
    let qualification_inputs = view.read_evidence("managed-auth-qualification-inputs.json")?;
    let request = view.read_evidence("managed-auth-stage-request.json")?;
    let permit: Value = decode(&permit_raw)?;
    require(
        hash(&permit_raw) == scope.permit_sha256
            && hash(&receipt) == scope.controller_consumption_sha256
            && hash(&qualification_inputs) == scope.qualification_inputs_sha256
            && permit["context_sha256"] == scope.context_sha256
            && permit["approved_request_sha256"] == hash(&request)
            && permit["qualification_inputs_sha256"] == scope.qualification_inputs_sha256
            && permit["signer_run_attempt"] == 1,
    )?;
    let signer_source_sha = permit["signer_source_sha"].as_str().ok_or(REFUSED)?;
    require(
        signer_source_sha.len() == 40
            && signer_source_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
    )?;
    Ok(QualificationStage {
        permit_sha256: scope.permit_sha256.clone(),
        controller_consumption_sha256: scope.controller_consumption_sha256.clone(),
        signer_source_sha: signer_source_sha.into(),
        signer_run_id: permit["signer_run_id"].as_u64().ok_or(REFUSED)?,
        signer_run_attempt: 1,
        context_sha256: scope.context_sha256.clone(),
        approved_request_sha256: hash(&request),
        qualification_inputs_sha256: scope.qualification_inputs_sha256.clone(),
    })
}

/// Retrieve the CA whose exact bytes were admitted by the signed stage permit.
pub(crate) fn reviewed_provider_roots(view: &LockedInspection) -> Result<Vec<u8>> {
    let stage = retained_stage(view)?;
    let raw_request = view.read_evidence("managed-auth-stage-request.json")?;
    let request: Value = decode(&raw_request)?;
    let roots = view.read_evidence("managed-auth-reviewed-provider-roots.pem")?;
    require(
        hash(&raw_request) == stage.approved_request_sha256
            && request["context"]["trusted_roots_sha256"] == hash(&roots),
    )?;
    Ok(roots)
}

pub(crate) fn qualification_images(
    view: &LockedInspection,
    installation: &Path,
) -> Result<(BTreeMap<String, String>, Value)> {
    let stage = retained_stage(view)?;
    let raw = view.read_evidence("managed-auth-qualification-inputs.json")?;
    let identity = view.journal().identity();
    require(
        hash(&raw) == stage.qualification_inputs_sha256
            && identity.inventory_sha256 == format!("sha256:{}", stage.qualification_inputs_sha256),
    )?;
    let inputs: Value = decode(&raw)?;
    let reviewed = &inputs["observed_staged_runtime"];
    let lock = view.read_evidence("prepared-selfhost-images.json")?;
    require(
        inputs["source_sha"] == identity.source_sha
            && inputs["candidate_operator_receipt"]["build"]["sha256"]
                == installer_verify::operator_digest(&installation.join("marty-deploy"))?
            && reviewed["image_lock_sha256"] == hash(&lock),
    )?;
    let references = reviewed["images"]
        .as_object()
        .ok_or(REFUSED)?
        .keys()
        .cloned()
        .collect();
    let extracted = installation.join("downloads/extracted/selfhost-prepared");
    let observed = installer_bundle::validate_qualification_bundle(&extracted, &lock, &references)?;
    require(
        serde_json::to_value(observed).map_err(|_| REFUSED)?
            == decode::<Value>(&view.read_evidence("bundle-validation.json")?)?,
    )?;
    let (_, images) = installer_bundle::qualification_image_selection(&lock)?;
    Ok((images, reviewed["images"].clone()))
}

pub(super) fn run(
    operation: &str,
    installation: &Path,
    authorization_path: &Path,
    docker: &Path,
    staging: &Path,
    gh: &Path,
) -> Result<String> {
    installer_command::require_rootless_process()?;
    let view = LockedInspection::open(installation)?;
    let raw = installer_verify::read_private_record(authorization_path)?;
    let grant: Authorization = decode(&raw)?;
    require(grant.is_qualification())?;
    let applying = matches!(
        operation,
        "apply-qualification-bootstrap" | "reconcile-qualification-bootstrap"
    );
    let bound = authorization_boundary(&view, installation, &grant)?;
    grant.validate(&bound, applying)?;
    grant.validate_registry(&view.read_evidence("managed-auth-provider-registry.json")?)?;
    let previous = view.diagnostic_record(AUTHORIZATION, true)?;
    require(applying || previous.is_some())?;
    if let Some(previous) = previous {
        require(previous == raw)?;
    }
    let tools = VerificationTools::new(staging, gh)?;
    let proof_paths = [".sigstore.json", ".provenance.jsonl"].map(|suffix| {
        let mut path = authorization_path.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    });
    let proofs = [
        installer_verify::read_private_bytes(&proof_paths[0], 1024 * 1024)?,
        installer_verify::read_private_bytes(&proof_paths[1], 1024 * 1024)?,
    ];
    require(
        installer_verify::current_operator_digest()? == bound.operator_sha256
            && installer_verify::operator_digest(&installation.join("marty-deploy"))?
                == bound.operator_sha256
            && tools.verify(
                authorization_path,
                release::PROMOTION_WORKFLOW,
                &grant.review.approval_source_sha,
                grant.review.approval_run_id,
                1,
            )? == hash(&raw)
            && installer_verify::read_private_record(authorization_path)? == raw,
    )?;
    for (path, original) in proof_paths.iter().zip(&proofs) {
        require(installer_verify::read_private_bytes(path, 1024 * 1024)? == *original)?;
    }
    let (images, reviewed_images) = qualification_images(&view, installation)?;
    let identity = view.journal().identity().clone();
    view.require_unchanged()?;
    let mut state = InstallerState::continue_managed_auth(view, installation, &identity, true)?;
    match operation {
        "resume-qualification-bootstrap" => runtime::resume_qualification(
            docker,
            installation,
            &mut state,
            &grant,
            &raw,
            &reviewed_images,
        ),
        "apply-qualification-bootstrap" | "rollback-qualification-bootstrap" => runtime::execute(
            docker,
            installation,
            &proofs,
            &mut state,
            &grant,
            &raw,
            &images,
            applying,
        ),
        "reconcile-qualification-bootstrap" | "reconcile-qualification-bootstrap-rollback" => {
            runtime::reconcile(
                docker,
                installation,
                &mut state,
                &grant,
                &raw,
                &images,
                applying,
            )
        }
        _ => Err(REFUSED.into()),
    }
}
