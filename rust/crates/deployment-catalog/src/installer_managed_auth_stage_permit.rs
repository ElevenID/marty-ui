//! Authenticate the exact disposable owner-review inputs with the pinned installer verifier.
use crate::{
    installer_json,
    installer_release::sha256,
    installer_verify::{self, VerificationTools},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

type Result<T> = std::result::Result<T, String>;
const SCOPE: &str = "prepare-managed-auth-owner-review";
const REQUEST: &str = "elevenid.managed-auth-stage-request/v1";
const CONTEXT: &str = "elevenid.managed-auth-stage-context/v1";
const PERMIT: &str = "elevenid.managed-auth-stage-permit/v1";
const INPUTS: &str = "elevenid.managed-auth-qualification-inputs/v1";
const REFUSED: &str = "Managed Auth disposable stage permit verification refused";
const SOURCE_REF: &str = "refs/heads/refactor/auth-openidconnect-client";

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

struct Invocation<'a> {
    request_sha: &'a str,
    signer_sha: &'a str,
    signer_run: u64,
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

fn verify_inputs(input_raw: &[u8], request: &StageRequest, operator_sha: &str) -> Result<()> {
    require(sha256(input_raw) == request.qualification_inputs_sha256)?;
    let inputs: Value = installer_json::decode(input_raw).map_err(|_| REFUSED)?;
    let context = &request.context;
    require(
        inputs["schema"] == INPUTS
            && inputs["source_ref"] == SOURCE_REF
            && inputs["platform"] == "linux/amd64"
            && inputs["source_sha"] == context.source_sha
            && inputs["observed_staged_runtime"]["engine_id"] == context.engine_id
            && inputs["observed_staged_runtime"]["runtime"]["profile"] == "rootless"
            && inputs["candidate_operator_receipt"]["build"]["sha256"] == operator_sha
            && hex(operator_sha, 64),
    )
}

/// Verify bindings only after the protected permit has been authenticated.
fn bound(
    request_raw: &[u8],
    permit_raw: &[u8],
    inputs: &[u8],
    expected: &Invocation<'_>,
    operator_sha: &str,
    now: u64,
) -> Result<(StagePermit, StageContext)> {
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
    verify_inputs(inputs, &request, operator_sha)?;
    Ok((permit, request.context))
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

pub(super) fn run(args: &[String]) -> Result<String> {
    let mut options = request_options(args)?;
    let mut take = |key| options.remove(key).ok_or(REFUSED);
    let request = Path::new(take("--request")?);
    let permit = Path::new(take("--permit")?);
    let qualification = Path::new(take("--qualification-inputs")?);
    let provider_selection = Path::new(take("--provider-selection")?);
    let trusted_roots = Path::new(take("--trusted-roots")?);
    let tools = Path::new(take("--verification-tools-dir")?);
    let gh = Path::new(take("--gh-bin")?);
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
    let tools = VerificationTools::new(tools, gh)?;
    let operator_sha = installer_verify::current_operator_digest()?;
    require(
        tools.verify_managed_auth_stage(permit, expected.signer_sha, expected.signer_run)?
            == sha256(&permit_raw),
    )?;
    require(
        installer_verify::read_private_record(request)? == request_raw
            && installer_verify::read_private_record(permit)? == permit_raw
            && installer_verify::read_private_record(qualification)? == input_raw
            && installer_verify::read_private_record(provider_selection)? == provider_raw
            && installer_verify::read_private_record(trusted_roots)? == roots_raw
            && installer_verify::current_operator_digest()? == operator_sha,
    )?;
    let now =
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).map_err(|_| REFUSED)?;
    let (accepted, context) = bound(
        &request_raw,
        &permit_raw,
        &input_raw,
        &expected,
        &operator_sha,
        now,
    )?;
    context.verify_provider_material(&provider_raw, &roots_raw)?;
    Ok(json!({
        "schema": "elevenid.managed-auth-native-stage-permit-verification/v1",
        "scope": SCOPE,
        "permit_sha256": sha256(&permit_raw),
        "approved_request_sha256": expected.request_sha,
        "context_sha256": accepted.context_sha256,
        "expires_at": accepted.expires_at,
        "installation_ready": false,
        "activation_authorized": false,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records() -> (Vec<u8>, Value, Vec<u8>) {
        let context = json!({
            "schema": CONTEXT, "source_sha": "a".repeat(40), "phase": "staged", "runtime": "rootless",
            "guest_id": "145b75f2-49b8-466d-be95-43316d19ea51", "disk_id": "b".repeat(64),
            "engine_id": "938395e7-bec6-4d47-9093-17420a9b8d51",
            "installation_id": "4b9816e0-8d8b-4879-a446-16b7940c9b34", "nonce": "c".repeat(64),
            "provider_selection_sha256": "d".repeat(64), "trusted_roots_sha256": "e".repeat(64),
        });
        let inputs = serde_json::to_vec(&json!({
            "schema": INPUTS, "source_sha": "a".repeat(40), "source_ref": SOURCE_REF, "platform": "linux/amd64",
            "candidate_operator_receipt": {"build": {"sha256": "f".repeat(64)}},
            "observed_staged_runtime": {
                "engine_id": context["engine_id"], "runtime": {"profile": "rootless"}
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
        assert!(bound(&request, &raw, &inputs, &expected, &"f".repeat(64), 101).is_ok());
        assert!(bound(&request, &raw, &inputs, &expected, &"a".repeat(64), 101).is_err());
        let mut changed = inputs.clone();
        changed.push(b'\n');
        assert!(bound(&request, &raw, &changed, &expected, &"f".repeat(64), 101).is_err());
        assert!(bound(&request, &raw, &inputs, &expected, &"f".repeat(64), 190).is_err());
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
                bound(&request, &raw, &inputs, &expected, &"f".repeat(64), 101).is_err(),
                "{field}"
            );
        }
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
