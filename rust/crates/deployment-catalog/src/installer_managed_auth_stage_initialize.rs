//! Initialize a fresh owner-review installation after protected stage admission.
use super::{now, require, sha256, Result, VerifiedStagePermit, LOCK, REFUSED};
use crate::{
    installer_candidate_command, installer_candidate_nonce, installer_command, installer_json,
    installer_runtime,
    installer_state::{
        Identity, InstallerState, ManagedAuthOwnerScope, Phase, RuntimeBinding, RuntimeProfile,
    },
    installer_verify,
};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

pub(super) struct Records<'a> {
    pub request: &'a [u8],
    pub permit: &'a [u8],
    pub qualification: &'a [u8],
    pub consumption: &'a [u8],
    pub provider: &'a [u8],
    pub roots: &'a [u8],
}

pub(super) struct Inputs<'a> {
    pub build_identity: &'a str,
    pub docker: &'a Path,
    pub verification_tools: &'a Path,
    pub assets: &'a Path,
    pub records: Records<'a>,
    pub operator_sha: &'a str,
    pub start_owners: bool,
}

fn require_staged_images(docker: &installer_runtime::DockerRunner, reviewed: &Value) -> Result<()> {
    require(
        docker.run_checked(&["ps", "-aq"])?.trim().is_empty()
            && docker
                .run_checked(&["volume", "ls", "-q"])?
                .trim()
                .is_empty(),
    )?;
    let images = reviewed
        .as_object()
        .filter(|entries| !entries.is_empty())
        .ok_or(REFUSED)?;
    for (reference, expected_id) in images {
        let output = docker.run_checked(&[
            "image",
            "inspect",
            "--format",
            "{\"id\":{{json .Id}},\"os\":{{json .Os}},\"arch\":{{json .Architecture}}}",
            reference,
        ])?;
        let found: Value = installer_json::decode(output.as_bytes()).map_err(|_| REFUSED)?;
        require(&found["id"] == expected_id && found["os"] == "linux" && found["arch"] == "amd64")?;
    }
    Ok(())
}

pub(super) fn stage(verified: &VerifiedStagePermit, inputs: Inputs<'_>) -> Result<PathBuf> {
    installer_command::require_rootless_process()?;
    let context = &verified.context;
    let build_tag = format!("qualification-{}", context.source_sha);
    require(
        cfg!(target_arch = "x86_64")
            && inputs.build_identity == format!("{}:{build_tag}", context.source_sha),
    )?;
    let home = installer_candidate_command::account_home()?;
    installer_runtime::private_parent(&home)?;
    let installation = home.join(format!("marty-install-{}", context.installation_id));
    require(
        matches!(fs::symlink_metadata(&installation), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
    )?;
    let installation_id = uuid::Uuid::parse_str(&context.installation_id).map_err(|_| REFUSED)?;
    let uid = unsafe { libc::geteuid() };
    let socket_path = format!("/run/user/{uid}/docker.sock");
    let reviewed: Value =
        installer_json::decode(inputs.records.qualification).map_err(|_| REFUSED)?;
    let provider = inputs
        .start_owners
        .then(|| crate::installer_oidc::prepare_reviewed(inputs.records.provider))
        .transpose()?;
    let socket = &reviewed["observed_staged_runtime"]["runtime"];
    require(socket["uid"] == uid && socket["docker_host"] == format!("unix://{socket_path}"))?;
    let socket_identity = || -> Result<()> {
        let present = fs::symlink_metadata(&socket_path).map_err(|_| REFUSED)?;
        require(socket["socket_device"] == present.dev() && socket["socket_inode"] == present.ino())
    };
    socket_identity()?;
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|_| REFUSED)?;
    let runtime = RuntimeBinding {
        docker_host: format!("unix://{socket_path}"),
        engine_id: context.engine_id.clone(),
        openbao_port: port.local_addr().map_err(|_| REFUSED)?.port(),
        profile: RuntimeProfile::Rootless,
    };
    let docker = installer_runtime::DockerRunner::from_binding(
        inputs.docker,
        &runtime,
        inputs.verification_tools,
    )?;
    let observed = docker.preflight()?;
    crate::installer_compose::require_version(&observed.compose_version)?;
    if inputs.start_owners {
        require_staged_images(&docker, &reviewed["observed_staged_runtime"]["images"])?;
    }
    socket_identity()?;
    require(now()? < verified.permit.expires_at)?;
    let registry = home.join(".marty-managed-auth-stage-nonces");
    match fs::DirBuilder::new().mode(0o700).create(&registry) {
        Ok(()) => fs::File::open(&home)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| REFUSED)?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(REFUSED.into()),
    }
    let permit_sha256 = sha256(inputs.records.permit);
    let consumed = installer_candidate_nonce::consume(
        &registry,
        &installer_candidate_nonce::Consumption {
            nonce: context.nonce.clone(),
            authorization_sha256: permit_sha256.clone(),
            context_sha256: verified.permit.context_sha256.clone(),
            installation_id,
            engine_id: context.engine_id.clone(),
        },
    )?;
    let mut state = InstallerState::create_managed_auth_owner_review(
        &installation,
        Identity {
            source_sha: context.source_sha.clone(),
            release_tag: build_tag,
            inventory_sha256: format!("sha256:{}", verified.permit.qualification_inputs_sha256),
        },
        runtime,
        ManagedAuthOwnerScope {
            permit_sha256,
            controller_consumption_sha256: sha256(inputs.records.consumption),
            context_sha256: verified.permit.context_sha256.clone(),
            qualification_inputs_sha256: verified.permit.qualification_inputs_sha256.clone(),
            guest_consumption_sha256: consumed.consumption_id.clone(),
        },
        installation_id,
    )?;
    for name in ["evidence", "downloads"] {
        state.create_private_directory(name)?;
    }
    let records = inputs.records;
    for (name, raw) in [
        ("managed-auth-stage-request.json", records.request),
        ("managed-auth-stage-permit.json", records.permit),
        (
            "managed-auth-qualification-inputs.json",
            records.qualification,
        ),
        ("managed-auth-stage-consumption.json", records.consumption),
        (
            "managed-auth-reviewed-provider-selection.json",
            records.provider,
        ),
        ("managed-auth-reviewed-provider-roots.pem", records.roots),
    ] {
        state.write_evidence(name, raw)?;
    }
    state.persist_operator(
        &std::env::current_exe().map_err(|_| REFUSED)?,
        inputs.operator_sha,
    )?;
    state.write_evidence(
        "docker-preflight.json",
        &serde_json::to_vec(&observed).map_err(|_| REFUSED)?,
    )?;
    let bundle = verified
        .extract_prepared_bundle(inputs.assets, &installation.join("downloads/extracted"))?;
    let lock = installer_verify::read_private_record(&inputs.assets.join(LOCK))?;
    require(bundle.image_lock_sha256 == sha256(&lock))?;
    state.write_evidence(LOCK, &lock)?;
    state.write_evidence(
        "bundle-validation.json",
        &serde_json::to_vec(&bundle).map_err(|_| REFUSED)?,
    )?;
    require(now()? < verified.permit.expires_at)?;
    state.advance(Phase::Verified)?;
    if let Some(provider) = provider {
        let (version, images) = crate::installer_bundle::qualification_image_selection(&lock)?;
        crate::installer_oidc::select(Some(provider), &mut state)?;
        require_staged_images(&docker, &reviewed["observed_staged_runtime"]["images"])?;
        socket_identity()?;
        require(now()? < verified.permit.expires_at)?;
        installer_command::provision_owner_runtime(
            inputs.docker,
            &installation,
            &installation.join("downloads/extracted/selfhost-prepared"),
            &images,
            &version,
            &mut state,
            inputs.operator_sha,
            port,
        )?;
    }
    drop(consumed);
    Ok(installation)
}
