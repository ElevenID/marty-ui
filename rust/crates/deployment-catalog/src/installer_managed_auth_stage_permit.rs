//! Authenticate the exact disposable owner-review inputs with the pinned installer verifier.
use crate::{
    installer_artifacts, installer_bundle, installer_json,
    installer_release::sha256,
    installer_verify::{self, VerificationTools},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
};

#[path = "installer_managed_auth_stage_initialize.rs"]
mod initialize;

type Result<T> = std::result::Result<T, String>;
const SCOPE: &str = "prepare-managed-auth-owner-review";
const REQUEST: &str = "elevenid.managed-auth-stage-request/v1";
const CONTEXT: &str = "elevenid.managed-auth-stage-context/v1";
const PERMIT: &str = "elevenid.managed-auth-stage-permit/v1";
const CONSUMPTION: &str = "elevenid.managed-auth-stage-consumption/v1";
const INPUTS: &str = "elevenid.managed-auth-qualification-inputs/v1";
const REFUSED: &str = "Managed Auth disposable stage permit verification refused";
const SOURCE_REF: &str = "refs/heads/refactor/auth-openidconnect-client";
const OPERATOR: &str = "marty-deploy-linux-amd64";
const LOCK: &str = "prepared-selfhost-images.json";
const ARCHIVE: &str = "prepared-selfhost-bundle.zip";
const ASSETS: [(&str, u64); 5] = [
    ("prepared-selfhost-bundle.json", 64 * 1024),
    (ARCHIVE, 256 * 1024 * 1024),
    (LOCK, 64 * 1024),
    ("selfhost-preparation-transaction.json", 64 * 1024),
    (OPERATOR, 128 * 1024 * 1024),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageContext {
    schema: String,
    source_sha: String,
    phase: String,
    runtime: String,
    guest_id: String,
    disk_id: String,
    engine_id: String,
    installation_id: String,
    nonce: String,
    provider_selection_sha256: String,
    trusted_roots_sha256: String,
}

impl StageContext {
    fn digest(&self) -> Result<String> {
        // The protected signer hashes sorted JSON with no trailing newline.
        let fields = BTreeMap::from([
            ("schema", &self.schema),
            ("source_sha", &self.source_sha),
            ("phase", &self.phase),
            ("runtime", &self.runtime),
            ("guest_id", &self.guest_id),
            ("disk_id", &self.disk_id),
            ("engine_id", &self.engine_id),
            ("installation_id", &self.installation_id),
            ("nonce", &self.nonce),
            ("provider_selection_sha256", &self.provider_selection_sha256),
            ("trusted_roots_sha256", &self.trusted_roots_sha256),
        ]);
        serde_json::to_vec(&fields)
            .map(|canonical| sha256(&canonical))
            .map_err(|_| REFUSED.into())
    }

    fn validate(&self) -> Result<()> {
        require(
            self.schema == CONTEXT
                && self.phase == "staged"
                && self.runtime == "rootless"
                && hex(&self.source_sha, 40)
                && [&self.guest_id, &self.engine_id, &self.installation_id]
                    .iter()
                    .all(|name| {
                        uuid::Uuid::parse_str(name).is_ok_and(|identifier| {
                            identifier.get_version_num() == 4
                                && identifier.get_variant() == uuid::Variant::RFC4122
                                && identifier.to_string() == name.as_str()
                        })
                    })
                && [
                    &self.disk_id,
                    &self.nonce,
                    &self.provider_selection_sha256,
                    &self.trusted_roots_sha256,
                ]
                .iter()
                .all(|name| hex(name, 64)),
        )
    }

    fn verify_provider_material(&self, selection: &[u8], trusted_roots: &[u8]) -> Result<()> {
        require(
            sha256(selection) == self.provider_selection_sha256
                && sha256(trusted_roots) == self.trusted_roots_sha256,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageRequest {
    schema: String,
    scope: String,
    context: StageContext,
    context_sha256: String,
    qualification_inputs_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StagePermit {
    schema: String,
    scope: String,
    approved_request_sha256: String,
    context_sha256: String,
    qualification_inputs_sha256: String,
    signer_source_sha: String,
    signer_run_id: u64,
    signer_run_attempt: u64,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageTarget {
    guest_id: String,
    disk_id: String,
    engine_id: String,
    installation_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageConsumption {
    schema: String,
    scope: String,
    nonce: String,
    target: StageTarget,
    context_sha256: String,
    qualification_inputs_sha256: String,
    approved_request_sha256: String,
    stage_permit_sha256: String,
    permit_producer_invocation: String,
    consumed_at: u64,
    expires_at: u64,
    installation_ready: bool,
    host_observation_sha256: String,
    first_process_check_sha256: String,
    final_process_check_sha256: String,
}

struct Invocation<'a> {
    request_sha: &'a str,
    signer_sha: &'a str,
    signer_run: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageAsset {
    sha256: String,
    size: u64,
}

struct StagedInputs {
    assets: BTreeMap<String, StageAsset>,
    image_references: BTreeSet<String>,
}

struct VerifiedStagePermit {
    permit: StagePermit,
    context: StageContext,
    inputs: StagedInputs,
}

fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn require(predicate: bool) -> Result<()> {
    if predicate {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}

fn verify_inputs(
    input_raw: &[u8],
    request: &StageRequest,
    operator_sha: &str,
) -> Result<StagedInputs> {
    require(sha256(input_raw) == request.qualification_inputs_sha256)?;
    let inputs: Value = installer_json::decode(input_raw).map_err(|_| REFUSED)?;
    let context = &request.context;
    let runtime = &inputs["observed_staged_runtime"];
    let preview = &inputs["completed_packaged_preview"];
    let operator = &inputs["candidate_operator_receipt"]["build"];
    let images = runtime["images"].as_object().ok_or(REFUSED)?;
    let assets: BTreeMap<String, StageAsset> =
        serde_json::from_value(inputs["observed_private_staging"].clone()).map_err(|_| REFUSED)?;
    require(
        inputs["schema"] == INPUTS
            && inputs["source_ref"] == SOURCE_REF
            && inputs["platform"] == "linux/amd64"
            && inputs["source_sha"] == context.source_sha
            && runtime["engine_id"] == context.engine_id
            && runtime["platform"] == "linux/amd64"
            && runtime["runtime"]["profile"] == "rootless"
            && !images.is_empty()
            && preview["source_sha"] == context.source_sha
            && preview["rootless_images"]["observation"]["rootless_observation"]["images"]
                == runtime["images"]
            && operator["sha256"] == operator_sha
            && assets.len() == ASSETS.len()
            && ASSETS.iter().all(|(name, limit)| {
                assets.get(*name).is_some_and(|asset| {
                    hex(&asset.sha256, 64)
                        && (1..=*limit).contains(&asset.size)
                        && if *name == OPERATOR {
                            asset.sha256 == operator_sha && operator["size"] == asset.size
                        } else {
                            preview["prepared_files"][*name] == asset.sha256
                        }
                })
            })
            && assets.get(LOCK).is_some_and(|lock| {
                runtime["image_lock_sha256"] == lock.sha256
                    && preview["rootless_images"]["observation"]["rootless_observation"]
                        ["image_lock_sha256"]
                        == lock.sha256
            }),
    )?;
    Ok(StagedInputs {
        assets,
        image_references: images.keys().cloned().collect(),
    })
}

impl VerifiedStagePermit {
    /// The caller must authenticate the receipt bytes before using this binding.
    fn bind_consumption(&self, raw: &[u8], permit_sha: &str, now: u64) -> Result<()> {
        let receipt: StageConsumption = serde_json::from_slice(raw).map_err(|_| REFUSED)?;
        let context = &self.context;
        let permit = &self.permit;
        require(
            receipt.schema == CONSUMPTION
                && receipt.scope == SCOPE
                && !receipt.installation_ready
                && receipt.nonce == context.nonce
                && receipt.target.guest_id == context.guest_id
                && receipt.target.disk_id == context.disk_id
                && receipt.target.engine_id == context.engine_id
                && receipt.target.installation_id == context.installation_id
                && receipt.context_sha256 == permit.context_sha256
                && receipt.qualification_inputs_sha256 == permit.qualification_inputs_sha256
                && receipt.approved_request_sha256 == permit.approved_request_sha256
                && receipt.stage_permit_sha256 == permit_sha
                && receipt.permit_producer_invocation
                    == format!(
                        "https://github.com/{}/actions/runs/{}/attempts/1",
                        crate::installer_release::REPOSITORY,
                        permit.signer_run_id
                    )
                && permit.issued_at <= receipt.consumed_at
                && receipt.consumed_at <= now
                && now < receipt.expires_at
                && receipt.expires_at == permit.expires_at
                && receipt.first_process_check_sha256 != receipt.final_process_check_sha256
                && [
                    &receipt.host_observation_sha256,
                    &receipt.first_process_check_sha256,
                    &receipt.final_process_check_sha256,
                ]
                .iter()
                .all(|hash| hex(hash, 64)),
        )
    }

    fn verify_assets(&self, directory: &Path) -> Result<()> {
        crate::installer_runtime::private_parent(directory)?;
        let actual = fs::read_dir(directory)
            .map_err(|_| REFUSED)?
            .map(|entry| {
                entry
                    .map_err(|_| REFUSED)?
                    .file_name()
                    .into_string()
                    .map_err(|_| REFUSED)
            })
            .collect::<std::result::Result<BTreeSet<_>, _>>()?;
        require(actual.iter().eq(self.inputs.assets.keys()))?;
        for (name, limit) in ASSETS {
            let expected = self.inputs.assets.get(name).ok_or(REFUSED)?;
            let (digest, size) =
                installer_verify::file_digest(&directory.join(name), limit, name == OPERATOR)?;
            require(digest == expected.sha256 && size == expected.size)?;
        }
        Ok(())
    }

    fn verify_prepared_bundle(
        &self,
        directory: &Path,
    ) -> Result<installer_bundle::ValidatedBundle> {
        let scratch = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|_| "cannot create private qualification scratch")?;
        self.extract_prepared_bundle(directory, &scratch.path().join("unpacked"))
    }

    fn extract_prepared_bundle(
        &self,
        directory: &Path,
        destination: &Path,
    ) -> Result<installer_bundle::ValidatedBundle> {
        let expected_lock = self.inputs.assets.get(LOCK).ok_or(REFUSED)?;
        let lock = installer_verify::read_private_record(&directory.join(LOCK))?;
        require(lock.len() as u64 == expected_lock.size && sha256(&lock) == expected_lock.sha256)?;
        let expected_archive = self.inputs.assets.get(ARCHIVE).ok_or(REFUSED)?;
        let root = installer_artifacts::extract_bundle(
            &directory.join(ARCHIVE),
            destination,
            &expected_archive.sha256,
        )?;
        installer_bundle::validate_qualification_bundle(&root, &lock, &self.inputs.image_references)
    }
}

/// Verify bindings only after the protected permit has been authenticated.
fn bound(
    request_raw: &[u8],
    permit_raw: &[u8],
    inputs: &[u8],
    expected: &Invocation<'_>,
    operator_sha: &str,
    now: u64,
) -> Result<VerifiedStagePermit> {
    let request: StageRequest = serde_json::from_slice(request_raw).map_err(|_| REFUSED)?;
    let permit: StagePermit = serde_json::from_slice(permit_raw).map_err(|_| REFUSED)?;
    request.context.validate()?;
    require(
        request.schema == REQUEST
            && request.scope == SCOPE
            && permit.schema == PERMIT
            && permit.scope == SCOPE
            && expected.request_sha == sha256(request_raw)
            && permit.approved_request_sha256 == expected.request_sha
            && request.context_sha256 == request.context.digest()?
            && permit.context_sha256 == request.context_sha256
            && permit.qualification_inputs_sha256 == request.qualification_inputs_sha256
            && permit.signer_source_sha == expected.signer_sha
            && hex(expected.signer_sha, 40)
            && permit.signer_run_id == expected.signer_run
            && 0 < expected.signer_run
            && expected.signer_run < 9_007_199_254_740_992
            && permit.signer_run_attempt == 1
            && 0 < permit.issued_at
            && permit.issued_at <= now
            && now < permit.expires_at
            && permit.expires_at - permit.issued_at <= 900,
    )?;
    let inputs = verify_inputs(inputs, &request, operator_sha)?;
    Ok(VerifiedStagePermit {
        permit,
        context: request.context,
        inputs,
    })
}

fn request_options(args: &[String]) -> Result<BTreeMap<&str, &str>> {
    let mut values = BTreeMap::new();
    let mut pairs = args.chunks_exact(2);
    for pair in &mut pairs {
        require(
            values.insert(pair[0].as_str(), pair[1].as_str()).is_none() && !pair[1].is_empty(),
        )?;
    }
    require(pairs.remainder().is_empty())?;
    Ok(values)
}

fn now() -> Result<u64> {
    u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).map_err(|_| REFUSED.into())
}

pub(super) fn run(
    args: &[String],
    consumed: bool,
    owner_review: Option<(&str, bool)>,
) -> Result<String> {
    let mut options = request_options(args)?;
    let mut take = |key| options.remove(key).ok_or(REFUSED);
    let request = Path::new(take("--request")?);
    let permit = Path::new(take("--permit")?);
    let qualification = Path::new(take("--qualification-inputs")?);
    let assets = Path::new(take("--assets-dir")?);
    let provider_selection = Path::new(take("--provider-selection")?);
    let trusted_roots = Path::new(take("--trusted-roots")?);
    let tools = Path::new(take("--verification-tools-dir")?);
    let gh = Path::new(take("--gh-bin")?);
    let docker = owner_review
        .map(|_| take("--docker-bin").map(Path::new))
        .transpose()?;
    let consumption = consumed
        .then(|| take("--controller-consumption").map(Path::new))
        .transpose()?;
    let expected = Invocation {
        request_sha: take("--approved-request-sha256")?,
        signer_sha: take("--signer-source-sha")?,
        signer_run: take("--signer-run-id")?.parse().map_err(|_| REFUSED)?,
    };
    require(
        options.is_empty()
            && hex(expected.request_sha, 64)
            && hex(expected.signer_sha, 40)
            && (1..9_007_199_254_740_992).contains(&expected.signer_run),
    )?;
    let request_raw = installer_verify::read_private_record(request)?;
    let permit_raw = installer_verify::read_private_record(permit)?;
    let input_raw = installer_verify::read_private_record(qualification)?;
    let provider_raw = installer_verify::read_private_record(provider_selection)?;
    let roots_raw = installer_verify::read_private_record(trusted_roots)?;
    let verification_tools = tools;
    let tools = VerificationTools::new(verification_tools, gh)?;
    let operator_sha = installer_verify::current_operator_digest()?;
    let permit_sha = sha256(&permit_raw);
    require(
        tools.verify_managed_auth_stage(permit, expected.signer_sha, expected.signer_run)?
            == permit_sha,
    )?;
    let receipt = consumption
        .map(|path| {
            let raw = installer_verify::read_private_record(path)?;
            let digest = sha256(&raw);
            require(
                tools.verify_managed_auth_stage(path, expected.signer_sha, expected.signer_run)?
                    == digest
                    && installer_verify::read_private_record(path)? == raw,
            )?;
            Ok::<_, String>((raw, digest))
        })
        .transpose()?;
    require(
        installer_verify::read_private_record(request)? == request_raw
            && installer_verify::read_private_record(permit)? == permit_raw
            && installer_verify::read_private_record(qualification)? == input_raw
            && installer_verify::read_private_record(provider_selection)? == provider_raw
            && installer_verify::read_private_record(trusted_roots)? == roots_raw
            && installer_verify::current_operator_digest()? == operator_sha,
    )?;
    let verified = bound(
        &request_raw,
        &permit_raw,
        &input_raw,
        &expected,
        &operator_sha,
        now()?,
    )?;
    verified
        .context
        .verify_provider_material(&provider_raw, &roots_raw)?;
    verified.verify_assets(assets)?;
    let bundle = verified.verify_prepared_bundle(assets)?;
    let observed_at = now()?;
    require(observed_at < verified.permit.expires_at)?;
    if let Some((raw, _)) = &receipt {
        verified.bind_consumption(raw, &permit_sha, observed_at)?;
    }
    let installation = if let (Some((build_identity, start_owners)), Some(docker), Some((raw, _))) =
        (owner_review, docker, &receipt)
    {
        Some(initialize::stage(
            &verified,
            initialize::Inputs {
                build_identity,
                docker,
                verification_tools,
                assets,
                operator_sha: &operator_sha,
                start_owners,
                records: initialize::Records {
                    request: &request_raw,
                    permit: &permit_raw,
                    qualification: &input_raw,
                    consumption: raw,
                    provider: &provider_raw,
                    roots: &roots_raw,
                },
            },
        )?)
    } else {
        None
    };
    let owner_services_started = owner_review.is_some_and(|(_, start)| start);
    let schema = if owner_services_started {
        "elevenid.managed-auth-native-owner-review-provisioning/v1"
    } else if installation.is_some() {
        "elevenid.managed-auth-native-owner-review-initialization/v1"
    } else {
        "elevenid.managed-auth-native-stage-permit-verification/v1"
    };
    Ok(json!({
        "schema": schema,
        "scope": SCOPE,
        "permit_sha256": permit_sha,
        "controller_consumption_sha256": receipt.map(|(_, digest)| digest),
        "approved_request_sha256": expected.request_sha,
        "context_sha256": verified.permit.context_sha256,
        "expires_at": verified.permit.expires_at,
        "staged_assets_verified": true,
        "prepared_bundle": bundle,
        "verified_installation": installation,
        "owner_services_started": owner_services_started,
        "installation_ready": false,
        "activation_authorized": false,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn operator_sha() -> String {
        sha256(OPERATOR.as_bytes())
    }

    fn records() -> (Vec<u8>, Value, Vec<u8>) {
        let context = json!({
            "schema": CONTEXT, "source_sha": "a".repeat(40), "phase": "staged", "runtime": "rootless",
            "guest_id": "145b75f2-49b8-466d-be95-43316d19ea51", "disk_id": "b".repeat(64),
            "engine_id": "938395e7-bec6-4d47-9093-17420a9b8d51",
            "installation_id": "4b9816e0-8d8b-4879-a446-16b7940c9b34", "nonce": "c".repeat(64),
            "provider_selection_sha256": "d".repeat(64), "trusted_roots_sha256": "e".repeat(64),
        });
        let assets = ASSETS
            .into_iter()
            .map(|(name, _)| {
                (
                    name,
                    json!({"sha256": sha256(name.as_bytes()), "size": name.len()}),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let prepared = ASSETS
            .into_iter()
            .filter(|(name, _)| *name != OPERATOR)
            .map(|(name, _)| (name, sha256(name.as_bytes())))
            .collect::<BTreeMap<_, _>>();
        let lock = sha256(LOCK.as_bytes());
        let images = json!({"localhost:5000/staged@sha256:fixture": "sha256:fixture"});
        let inputs = serde_json::to_vec(&json!({
            "schema": INPUTS, "source_sha": "a".repeat(40), "source_ref": SOURCE_REF, "platform": "linux/amd64",
            "candidate_operator_receipt": {"build": {"sha256": operator_sha(), "size": OPERATOR.len()}},
            "completed_packaged_preview": {"source_sha": "a".repeat(40), "prepared_files": prepared,
                "rootless_images": {"observation": {"rootless_observation": {"images": images, "image_lock_sha256": lock}}}},
            "observed_private_staging": assets,
            "observed_staged_runtime": {
                "engine_id": context["engine_id"], "runtime": {"profile": "rootless"},
                "platform": "linux/amd64", "images": images, "image_lock_sha256": lock
            },
        }))
        .unwrap();
        let context_sha = serde_json::from_value::<StageContext>(context.clone())
            .unwrap()
            .digest()
            .unwrap();
        assert_eq!(
            context_sha,
            "108c52593e23d666213fb0044735deea5bf40900097684bb6dc14b39bec080ce"
        );
        let request = serde_json::to_vec(&json!({
            "schema": REQUEST, "scope": SCOPE, "context": context, "context_sha256": context_sha,
            "qualification_inputs_sha256": sha256(&inputs),
        }))
        .unwrap();
        let permit = json!({
            "schema": PERMIT, "scope": SCOPE, "approved_request_sha256": sha256(&request),
            "context_sha256": context_sha, "qualification_inputs_sha256": sha256(&inputs),
            "signer_source_sha": "1".repeat(40), "signer_run_id": 999, "signer_run_attempt": 1,
            "issued_at": 100, "expires_at": 190,
        });
        (request, permit, inputs)
    }

    #[test]
    fn exact_stage_scope_requires_current_native_operator_and_reviewed_inputs() {
        let (request, permit, inputs) = records();
        let expected = Invocation {
            request_sha: &sha256(&request),
            signer_sha: &"1".repeat(40),
            signer_run: 999,
        };
        let raw = serde_json::to_vec(&permit).unwrap();
        assert!(bound(&request, &raw, &inputs, &expected, &operator_sha(), 101).is_ok());
        assert!(bound(&request, &raw, &inputs, &expected, &"a".repeat(64), 101).is_err());
        let mut changed = inputs.clone();
        changed.push(b'\n');
        assert!(bound(&request, &raw, &changed, &expected, &operator_sha(), 101).is_err());
        assert!(bound(&request, &raw, &inputs, &expected, &operator_sha(), 190).is_err());
    }

    #[test]
    fn bound_stage_refuses_changed_scope_and_signer() {
        let (request, original, inputs) = records();
        let expected = Invocation {
            request_sha: &sha256(&request),
            signer_sha: &"1".repeat(40),
            signer_run: 999,
        };
        for (field, changed) in [
            ("scope", json!("activate")),
            ("signer_run_attempt", json!(2)),
            ("signer_run_id", json!(998)),
            ("context_sha256", json!("0".repeat(64))),
            ("expires_at", json!(1001)),
        ] {
            let mut permit = original.clone();
            permit[field] = changed;
            let raw = serde_json::to_vec(&permit).unwrap();
            assert!(
                bound(&request, &raw, &inputs, &expected, &operator_sha(), 101).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn consumption_binds_the_exact_permit_target_and_live_observations() {
        let (request, permit, inputs) = records();
        let approved = sha256(&request);
        let expected = Invocation {
            request_sha: &approved,
            signer_sha: &"1".repeat(40),
            signer_run: 999,
        };
        let permit_raw = serde_json::to_vec(&permit).unwrap();
        let permit_sha = sha256(&permit_raw);
        let verified = bound(
            &request,
            &permit_raw,
            &inputs,
            &expected,
            &operator_sha(),
            130,
        )
        .unwrap();
        let context = &verified.context;
        let receipt = json!({
            "schema": CONSUMPTION,
            "scope": SCOPE,
            "nonce": context.nonce,
            "target": {
                "guest_id": context.guest_id, "disk_id": context.disk_id,
                "engine_id": context.engine_id, "installation_id": context.installation_id,
            },
            "context_sha256": verified.permit.context_sha256,
            "qualification_inputs_sha256": verified.permit.qualification_inputs_sha256,
            "approved_request_sha256": approved,
            "stage_permit_sha256": permit_sha,
            "permit_producer_invocation": "https://github.com/ElevenID/marty-ui/actions/runs/999/attempts/1",
            "consumed_at": 110,
            "expires_at": 190,
            "installation_ready": false,
            "host_observation_sha256": "2".repeat(64),
            "first_process_check_sha256": "3".repeat(64),
            "final_process_check_sha256": "4".repeat(64),
        });
        let encoded = serde_json::to_vec(&receipt).unwrap();
        assert!(verified
            .bind_consumption(&encoded, &permit_sha, 130)
            .is_ok());
        assert!(verified
            .bind_consumption(&encoded, &permit_sha, 190)
            .is_err());
        assert!(verified
            .bind_consumption(&encoded, &permit_sha, 109)
            .is_err());
        for (path, changed) in [
            ("/target/disk_id", json!("a".repeat(64))),
            ("/target/installation_id", json!(context.guest_id)),
            ("/nonce", json!("a".repeat(64))),
            ("/stage_permit_sha256", json!("0".repeat(64))),
            (
                "/permit_producer_invocation",
                json!("https://github.com/ElevenID/marty-ui/actions/runs/999/attempts/2"),
            ),
            ("/installation_ready", json!(true)),
            ("/consumed_at", json!(99)),
            ("/expires_at", json!(191)),
            ("/final_process_check_sha256", json!("3".repeat(64))),
        ] {
            let mut changed_receipt = receipt.clone();
            *changed_receipt.pointer_mut(path).unwrap() = changed;
            let raw = serde_json::to_vec(&changed_receipt).unwrap();
            assert!(
                verified.bind_consumption(&raw, &permit_sha, 130).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn protected_input_binding_refuses_conflicting_package_or_runtime_evidence() {
        let (request, _, inputs) = records();
        let baseline: Value = serde_json::from_slice(&inputs).unwrap();
        for (path, changed) in [
            ("/observed_private_staging", json!({})),
            (
                "/observed_private_staging/marty-deploy-linux-amd64/size",
                json!(999),
            ),
            (
                "/observed_private_staging/prepared-selfhost-bundle.zip/sha256",
                json!("c".repeat(64)),
            ),
            (
                "/observed_staged_runtime/image_lock_sha256",
                json!("d".repeat(64)),
            ),
            (
                "/observed_staged_runtime/images",
                json!({"different": "image"}),
            ),
        ] {
            let mut inputs = baseline.clone();
            *inputs.pointer_mut(path).unwrap() = changed;
            let encoded = serde_json::to_vec(&inputs).unwrap();
            let mut request: StageRequest = serde_json::from_slice(&request).unwrap();
            request.qualification_inputs_sha256 = sha256(&encoded);
            assert!(
                verify_inputs(&encoded, &request, &operator_sha()).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn requires_the_exact_local_private_files_and_refuses_substitution() {
        let (request, permit, inputs) = records();
        let approved = sha256(&request);
        let expected = Invocation {
            request_sha: &approved,
            signer_sha: &"1".repeat(40),
            signer_run: 999,
        };
        let verified = bound(
            &request,
            &serde_json::to_vec(&permit).unwrap(),
            &inputs,
            &expected,
            &operator_sha(),
            101,
        )
        .unwrap();
        let fixture = tempfile::tempdir().unwrap();
        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for (name, _) in ASSETS {
            let path = fixture.path().join(name);
            fs::write(&path, name.as_bytes()).unwrap();
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(if name == OPERATOR { 0o700 } else { 0o600 }),
            )
            .unwrap();
        }
        assert!(verified.verify_assets(fixture.path()).is_ok());
        let unexpected = fixture.path().join("extra");
        fs::write(&unexpected, b"extra file").unwrap();
        assert!(verified.verify_assets(fixture.path()).is_err());
        fs::remove_file(unexpected).unwrap();
        let lock = fixture.path().join(LOCK);
        fs::write(&lock, b"changed").unwrap();
        assert!(verified.verify_assets(fixture.path()).is_err());
        fs::remove_file(&lock).unwrap();
        symlink(fixture.path().join(OPERATOR), &lock).unwrap();
        assert!(verified.verify_assets(fixture.path()).is_err());
    }

    #[test]
    fn reviewed_provider_selection_and_trusted_roots_must_match_the_local_bytes() {
        let (request, _, _) = records();
        let mut context = serde_json::from_slice::<StageRequest>(&request)
            .unwrap()
            .context;
        let selection = br#"{"issuer":"https://issuer.example/auth/v1"}"#;
        let roots = b"observed trust bundle";
        context.provider_selection_sha256 = sha256(selection);
        context.trusted_roots_sha256 = sha256(roots);
        assert!(context.verify_provider_material(selection, roots).is_ok());
        assert!(context.verify_provider_material(b"{}", roots).is_err());
        assert!(context
            .verify_provider_material(selection, b"another trust bundle")
            .is_err());
    }
}
