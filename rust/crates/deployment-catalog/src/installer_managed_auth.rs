//! Installation-bound first-administrator review and owner bootstrap.
//! The release/operator admission remains a separate mandatory gate. Preparing
//! a review document creates no authority: apply authenticates the exact grant
//! with the existing pinned signature/provenance verifier before any owner job.
#![cfg(target_os = "linux")]

use crate::{
    installer_doctor::{SavedSession, SESSION_RECORD},
    installer_release as release,
    installer_state::{ExecutionScope, InstallerState, LockedInspection, Phase},
    installer_verify::{self, VerificationTools},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use uuid::Uuid;

#[path = "installer_managed_auth_qualification.rs"]
mod qualification;
pub(crate) use qualification::{qualification_images, reviewed_provider_roots};
#[path = "installer_managed_auth_runtime.rs"]
mod runtime;
pub(crate) use runtime::QualificationLoginStart;
#[path = "installer_managed_auth_status.rs"]
mod status;

type Result<T> = std::result::Result<T, String>;
const REFUSED: &str = "Managed authentication bootstrap refused; preserve the installation, signed review and owner receipts";
pub(crate) const BOUNDARY: &str = "managed-auth-review-boundary.json";
const AUTHORIZATION: &str = "managed-auth-authorization.json";
const AUTHENTICATED: &str = "managed-auth-authenticated.json";
const RESULT: &str = "managed-auth-result.json";
const ROLLBACK: &str = "managed-auth-rollback-result.json";
const SCHEMA: &str = "elevenid.installer-managed-auth-authorization/v1";
const QUALIFICATION_AUTHORIZATION: &str =
    "elevenid.installer-managed-auth-qualification-authorization/v1";
const QUALIFICATION_REVIEW: &str = "elevenid.installer-managed-auth-qualification-review/v1";
fn zero(value: &u64) -> bool {
    *value == 0
}

fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}
fn hash(bytes: &[u8]) -> String {
    release::sha256(bytes)
}
fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn canonical_uuid(value: &str, version_four: bool) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| {
        !id.is_nil() && id.to_string() == value && (!version_four || id.get_version_num() == 4)
    })
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    require(!bytes.is_empty() && bytes.len() <= 65_536)?;
    serde_json::from_value(crate::installer_json::decode(bytes).map_err(|_| REFUSED)?)
        .map_err(|_| REFUSED.into())
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| REFUSED.into())
}
fn instant(value: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| REFUSED.into())
}
fn text(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.is_ascii()
        && value.len() <= maximum
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderRegistration {
    id: String,
    revision: u64,
    configuration_digest: String,
}
impl ProviderRegistration {
    fn validate(&self) -> Result<()> {
        require(
            (1..=64).contains(&self.id.len())
                && self.revision > 0
                && self.id.as_bytes()[0].is_ascii_alphanumeric()
                && self
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
                && self
                    .configuration_digest
                    .strip_prefix("sha256:")
                    .is_some_and(digest),
        )
    }
}

/// The protected reviewer must establish this exact provider account from its
/// signed provider evidence. An email, discovery receipt or unsigned review
/// document is never accepted as first-administrator authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    member_id: String,
    principal_id: String,
    subject: String,
    provider_identity_evidence_sha256: String,
    provider_identity_verified_at: String,
    flow_definition_id: String,
    flow_definition_version: u32,
    flow_definition_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_registration: Option<ProviderRegistration>,
    created_at: String,
    expires_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    approval_source_sha: String,
    #[serde(default, skip_serializing_if = "zero")]
    approval_run_id: u64,
    #[serde(default, skip_serializing_if = "zero")]
    approval_run_attempt: u64,
}
impl Review {
    fn validate(&self, signed: bool) -> Result<()> {
        let created = instant(&self.created_at)?;
        let expires = instant(&self.expires_at)?;
        let verified = instant(&self.provider_identity_verified_at)?;
        require(
            canonical_uuid(&self.member_id, false)
                && canonical_uuid(&self.principal_id, true)
                && canonical_uuid(&self.flow_definition_id, true)
                && self.principal_id != self.subject
                && text(&self.subject, 255)
                && self.subject.bytes().all(|byte| byte.is_ascii_graphic())
                && digest(&self.provider_identity_evidence_sha256)
                && self.flow_definition_version == 1
                && text(&self.flow_definition_name, 128)
                && expires - created >= Duration::seconds(1)
                && expires - created <= Duration::minutes(15)
                && verified <= created
                && created - verified <= Duration::minutes(15),
        )?;
        require(if signed {
            self.approval_source_sha.len() == 40
                && self
                    .approval_source_sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && self.approval_run_id > 0
                && self.approval_run_attempt > 0
        } else {
            self.approval_source_sha.is_empty()
                && self.approval_run_id == 0
                && self.approval_run_attempt == 0
        })?;
        if let Some(registration) = &self.provider_registration {
            registration.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Boundary {
    schema: String,
    installation_id: String,
    request_id: String,
    source_sha: String,
    release_tag: String,
    inventory_sha256: String,
    operator_sha256: String,
    installation_sha256: String,
    compose_session_sha256: String,
    organization_inspection_sha256: String,
    member_id: String,
    external_selection_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_registry_sha256: Option<String>,
    organization_id: String,
    issuer: String,
    client_id: String,
    application_id: String,
    created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QualificationStage {
    permit_sha256: String,
    controller_consumption_sha256: String,
    signer_source_sha: String,
    signer_run_id: u64,
    signer_run_attempt: u64,
    context_sha256: String,
    approved_request_sha256: String,
    qualification_inputs_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    schema: String,
    boundary: Boundary,
    review: Review,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stage: Option<QualificationStage>,
}
impl Authorization {
    fn is_qualification(&self) -> bool {
        self.schema == QUALIFICATION_AUTHORIZATION
    }
    fn matches_scope(&self, scope: &ExecutionScope) -> bool {
        match (self.schema.as_str(), self.stage.as_ref(), scope) {
            (SCHEMA, None, ExecutionScope::Unclassified) => true,
            (
                QUALIFICATION_AUTHORIZATION,
                Some(stage),
                ExecutionScope::ManagedAuthOwnerReview(owner),
            ) => {
                stage.permit_sha256 == owner.permit_sha256
                    && stage.controller_consumption_sha256 == owner.controller_consumption_sha256
                    && stage.context_sha256 == owner.context_sha256
                    && stage.qualification_inputs_sha256 == owner.qualification_inputs_sha256
            }
            _ => false,
        }
    }
    fn validate(&self, boundary: &Boundary, live: bool) -> Result<()> {
        self.review.validate(true)?;
        require(
            (self.schema == SCHEMA && self.stage.is_none()
                || self.is_qualification()
                    && self.stage.is_some()
                    && self.review.approval_run_attempt == 1)
                && &self.boundary == boundary
                && self.review.member_id == boundary.member_id
                && instant(&self.review.created_at)? >= instant(&boundary.created_at)?
                && self.review.provider_registration.is_some()
                    == boundary.provider_registry_sha256.is_some(),
        )?;
        if live {
            let now = OffsetDateTime::now_utc();
            require(
                now >= instant(&self.review.created_at)?
                    && now < instant(&self.review.expires_at)?
                    && now - instant(&self.review.provider_identity_verified_at)?
                        <= Duration::minutes(15),
            )?;
        }
        Ok(())
    }
    fn flow_request(&self, operation: &str, authorization_sha256: &str) -> Value {
        json!({
            "schema":"elevenid.installer-managed-auth-flow/v1", "operation":operation,
            "installation_id":self.boundary.installation_id, "request_id":self.boundary.request_id,
            "authorization_sha256":authorization_sha256,
            "organization_id":self.boundary.organization_id, "principal_id":self.review.principal_id,
            "application_id":self.boundary.application_id, "issuer":self.boundary.issuer,
            "client_id":self.boundary.client_id, "created_at":self.review.created_at,
            "expires_at":self.review.expires_at, "flow_definition_id":self.review.flow_definition_id,
            "flow_definition_version":self.review.flow_definition_version,
            "flow_definition_name":self.review.flow_definition_name,
            "expected_binding_revision":0, "provider_registration":self.review.provider_registration,
        })
    }
    fn organization_request(&self, operation: &str, authorization_sha256: &str) -> Value {
        json!({
            "schema":"elevenid.installer-managed-auth-organization/v1",
            "operation":operation,
            "installation_id":self.boundary.installation_id,
            "request_id":self.boundary.request_id,
            "authorization_sha256":authorization_sha256,
            "organization_id":self.boundary.organization_id, "member_id":self.review.member_id,
            "principal_id":self.review.principal_id, "issuer":self.boundary.issuer,
            "subject":self.review.subject,
            "created_at":self.review.created_at, "expires_at":self.review.expires_at,
        })
    }

    fn validate_registry(&self, raw: &[u8]) -> Result<()> {
        let Some(reference) = &self.review.provider_registration else {
            return require(raw == b"null" && self.boundary.provider_registry_sha256.is_none());
        };
        let registry = marty_service_contracts::oidc_provider_registry::TrustedOidcProviderRegistry::from_json(raw)
            .map_err(|_| REFUSED)?;
        let reference =
            marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference {
                id: reference.id.clone(),
                revision: reference.revision,
                configuration_digest: reference.configuration_digest.clone(),
            };
        require(self.boundary.provider_registry_sha256.as_deref() == Some(hash(raw).as_str()))?;
        registry
            .validate_selection(
                &self.boundary.organization_id,
                &self.boundary.application_id,
                &reference,
                &self.boundary.client_id,
                Some(&self.boundary.issuer),
            )
            .map_err(|_| REFUSED)?;
        Ok(())
    }
}

fn boundary(view: &LockedInspection, installation: &Path) -> Result<Boundary> {
    bound_review(view, installation, false)
}

fn authorization_boundary(
    view: &LockedInspection,
    installation: &Path,
    grant: &Authorization,
) -> Result<Boundary> {
    require(grant.matches_scope(view.journal().execution_scope()))?;
    if let Some(stage) = &grant.stage {
        require(*stage == qualification::retained_stage(view)?)?;
    }
    bound_review(view, installation, grant.is_qualification())
}

fn bound_review(
    view: &LockedInspection,
    installation: &Path,
    qualification: bool,
) -> Result<Boundary> {
    view.require_path_binding(installation)?;
    let value: Boundary = decode(&view.read_evidence(BOUNDARY)?)?;
    let journal = view.journal();
    require(
        (if qualification {
            matches!(
                journal.execution_scope(),
                ExecutionScope::ManagedAuthOwnerReview(_)
            ) && journal.phase() == Phase::Provisioning
        } else {
            matches!(journal.execution_scope(), ExecutionScope::Unclassified)
                && matches!(journal.phase(), Phase::Provisioning | Phase::Provisioned)
        }) && value.schema == "elevenid.installer-managed-auth-review-boundary/v1"
            && value.installation_id == journal.installation_id().to_string()
            && canonical_uuid(&value.request_id, true)
            && canonical_uuid(&value.organization_id, false)
            && value.source_sha == journal.identity().source_sha
            && value.release_tag == journal.identity().release_tag
            && journal.identity().inventory_sha256 == format!("sha256:{}", value.inventory_sha256)
            && digest(&value.operator_sha256)
            && value.installation_sha256
                == hash(&view.read_evidence("managed-auth-installation.json")?)
            && value.compose_session_sha256 == hash(&view.read_evidence(SESSION_RECORD)?)
            && value.organization_inspection_sha256
                == hash(&view.read_evidence("managed-auth-organization-inspection.json")?)
            && canonical_uuid(&value.member_id, false)
            && journal.external_oidc_selection_sha256()
                == Some(value.external_selection_sha256.as_str())
            && value.application_id == "oidc-login",
    )?;
    let registry = view.read_evidence("managed-auth-provider-registry.json")?;
    require(
        value
            .provider_registry_sha256
            .as_ref()
            .map_or(registry == b"null", |expected| {
                digest(expected) && hash(&registry) == *expected
            }),
    )?;
    let selection = crate::installer_oidc::load(view)?.ok_or(REFUSED)?;
    selection
        .configuration
        .external_oidc
        .validate_managed_transport()?;
    require(
        value.issuer == selection.configuration.external_oidc.issuer_url
            && value.client_id == selection.configuration.external_oidc.client_id
            && crate::installer_foundation::load(view)?.is_none()
            && crate::installer_postgres::load(view)?.is_none(),
    )?;
    runtime::require_inspection(
        view,
        &value.installation_id,
        &value.request_id,
        &value.organization_id,
        &value.member_id,
    )?;
    instant(&value.created_at)?;
    view.require_unchanged()?;
    Ok(value)
}

/// Retain the already authenticated startup boundary and stop for a reviewed,
/// installation-specific grant. Normal public installer admission stays closed.
pub(crate) fn stage_review(
    installation: &Path,
    state: &mut InstallerState,
    inventory: &release::Inventory,
    operator_sha256: &str,
) -> Result<()> {
    state.require_live_phase(Phase::Provisioning)?;
    if state
        .with_inspection(crate::installer_oidc::load)?
        .is_none()
    {
        return Ok(());
    }
    require(
        matches!(
            state.journal().execution_scope(),
            ExecutionScope::Unclassified
        ) && inventory.source_sha == state.journal().identity().source_sha
            && inventory.release_tag == state.journal().identity().release_tag
            && inventory.artifact("marty-deploy-linux-amd64")?.sha256 == operator_sha256,
    )?;
    record_owner_boundary(installation, state, operator_sha256)?;
    Err("Managed external startup awaits its installation-bound first-administrator review; retain the installation and do not repeat provisioning".into())
}

pub(crate) fn record_qualification_owner_boundary(
    installation: &Path,
    state: &mut InstallerState,
    operator_sha256: &str,
) -> Result<()> {
    require(
        matches!(
            state.journal().execution_scope(),
            ExecutionScope::ManagedAuthOwnerReview(_)
        ) && installer_verify::operator_digest(&installation.join("marty-deploy"))?
            == operator_sha256,
    )?;
    record_owner_boundary(installation, state, operator_sha256)
}

fn record_owner_boundary(
    installation: &Path,
    state: &mut InstallerState,
    operator_sha256: &str,
) -> Result<()> {
    state.require_live_phase(Phase::Provisioning)?;
    let Some(selection) = state.with_inspection(crate::installer_oidc::load)? else {
        return Err(REFUSED.into());
    };
    selection
        .configuration
        .external_oidc
        .validate_managed_transport()?;
    let (saved, session, journal) = state.with_inspection(|view| {
        require(
            matches!(
                view.journal().execution_scope(),
                ExecutionScope::Unclassified | ExecutionScope::ManagedAuthOwnerReview(_)
            ) && crate::installer_foundation::load(view)?.is_none()
                && crate::installer_postgres::load(view)?.is_none()
                && view.diagnostic_record(BOUNDARY, true)?.is_none(),
        )?;
        Ok((
            crate::installer_doctor::load_session(view, installation)?,
            view.read_evidence(SESSION_RECORD)?,
            view.diagnostic_record("installation.json", false)?
                .ok_or(REFUSED)?,
        ))
    })?;
    let organization = saved.model["services"]["organization"]["environment"]["MARTY_ORG_ID"]
        .as_str()
        .ok_or(REFUSED)?
        .to_owned();
    require(
        canonical_uuid(&organization, false)
            && saved.model["services"]["db-migrate"]["environment"]["MARTY_ORG_ID"] == organization,
    )?;
    let resources = saved.receipt.resources.as_ref().ok_or(REFUSED)?;
    require(
        crate::installer_oidc_registry::selected(&saved.inputs)?
            && owner_services(&saved.model)?
                .iter()
                .all(|role| resources.containers.contains_key(role))
            && ["auth", "gateway", "ui", "edge", "installer-ingress"]
                .iter()
                .all(|role| !resources.containers.contains_key(*role)),
    )?;
    state.write_evidence("managed-auth-installation.json", &journal)?;
    let registry = runtime::registry_snapshot(&saved)?;
    state.write_evidence(
        "managed-auth-provider-registry.json",
        registry.as_deref().unwrap_or(b"null"),
    )?;
    let (inspection, inspection_raw) = state.with_inspection(runtime::inspection)?;
    require(
        inspection.organization_id == organization
            && inspection.installation_id == state.journal().installation_id().to_string(),
    )?;
    let value = Boundary {
        schema: "elevenid.installer-managed-auth-review-boundary/v1".into(),
        installation_id: state.journal().installation_id().to_string(),
        request_id: inspection.request_id,
        source_sha: state.journal().identity().source_sha.clone(),
        release_tag: state.journal().identity().release_tag.clone(),
        inventory_sha256: state
            .journal()
            .identity()
            .inventory_sha256
            .strip_prefix("sha256:")
            .ok_or(REFUSED)?
            .into(),
        operator_sha256: operator_sha256.into(),
        installation_sha256: hash(&journal),
        compose_session_sha256: hash(&session),
        organization_inspection_sha256: hash(&inspection_raw),
        member_id: inspection.member_id,
        external_selection_sha256: state
            .journal()
            .external_oidc_selection_sha256()
            .ok_or(REFUSED)?
            .into(),
        provider_registry_sha256: registry.as_deref().map(hash),
        organization_id: organization,
        issuer: selection.configuration.external_oidc.issuer_url,
        client_id: selection.configuration.external_oidc.client_id,
        application_id: "oidc-login".into(),
        created_at: OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| REFUSED)?,
    };
    state.write_evidence(BOUNDARY, &encode(&value)?)?;
    Ok(())
}

pub(crate) fn require_review_boundary(
    view: &LockedInspection,
    installation: &Path,
    qualification: bool,
) -> Result<()> {
    bound_review(view, installation, qualification)?;
    let saved = crate::installer_doctor::load_session(view, installation)?;
    require(saved.receipt.command_succeeded && saved.receipt.observation_validated)
}

fn prepare_review(installation: &Path, input: &Path, qualification: bool) -> Result<String> {
    let view = LockedInspection::open(installation)?;
    let boundary = bound_review(&view, installation, qualification)?;
    let review: Review = decode(&installer_verify::read_private_record(input)?)?;
    let value = Authorization {
        schema: "elevenid.installer-managed-auth-review/v1".into(),
        boundary,
        review,
        stage: None,
    };
    value.review.validate(false)?;
    let now = OffsetDateTime::now_utc();
    require(
        instant(&value.review.created_at)? >= instant(&value.boundary.created_at)?
            && value.review.member_id == value.boundary.member_id
            && now >= instant(&value.review.created_at)?
            && now < instant(&value.review.expires_at)?
            && now - instant(&value.review.provider_identity_verified_at)? <= Duration::minutes(15)
            && value.review.provider_registration.is_some()
                == value.boundary.provider_registry_sha256.is_some(),
    )?;
    value.validate_registry(&view.read_evidence("managed-auth-provider-registry.json")?)?;
    if qualification {
        let stage = qualification::retained_stage(&view)?;
        let saved = crate::installer_doctor::load_session(&view, installation)?;
        require(
            installer_verify::operator_digest(&installation.join("marty-deploy"))?
                == value.boundary.operator_sha256
                && saved.receipt.command_succeeded
                && saved.receipt.observation_validated,
        )?;
        view.require_unchanged()?;
        let exported = Authorization {
            schema: QUALIFICATION_REVIEW.into(),
            stage: Some(stage),
            ..value
        };
        return String::from_utf8(encode(&exported)?).map_err(|_| REFUSED.into());
    }
    // The protected producer preserves these reviewed semantic values and adds
    // its own signing invocation. This unsigned document carries no authority.
    String::from_utf8(encode(&value)?).map_err(|_| REFUSED.into())
}

fn inspect(installation: &Path, qualification: bool) -> Result<String> {
    let view = LockedInspection::open(installation)?;
    let bound = bound_review(&view, installation, qualification)?;
    let applied = view.diagnostic_record(RESULT, true)?;
    let rolled_back = view.diagnostic_record(ROLLBACK, true)?;
    let public = view.diagnostic_record("managed-auth-public-session.json", true)?;
    let registry = view.read_evidence("managed-auth-provider-registry.json")?;
    let registration = if registry == b"null" {
        None
    } else {
        let registry = marty_service_contracts::oidc_provider_registry::TrustedOidcProviderRegistry::from_json(&registry).map_err(|_| REFUSED)?;
        require(registry.registrations.len() == 1)?;
        Some(registry.registrations[0].reference().map_err(|_| REFUSED)?)
    };
    let schema = if qualification {
        "elevenid.installer-managed-auth-qualification-status/v1"
    } else {
        "elevenid.installer-managed-auth-status/v1"
    };
    serde_json::to_string(&json!({
        "schema":schema, "installation_id":bound.installation_id,
        "request_id":bound.request_id, "applied_receipt_sha256":applied.as_deref().map(hash),
        "rollback_receipt_sha256":rolled_back.as_deref().map(hash),
        "public_session_sha256":public.as_deref().map(hash),
        "review_boundary":bound, "provider_registration":registration,
        "stored_evidence_only":true, "installation_ready":false, "automatic_replay_allowed":false,
    }))
    .map_err(|_| REFUSED.into())
}

type VerifiedAuthorization = (Authorization, Vec<u8>, release::Inventory, [Vec<u8>; 2]);

fn authenticate_authorization(
    view: &LockedInspection,
    installation: &Path,
    path: &Path,
    tools: &VerificationTools,
    applying: bool,
) -> Result<VerifiedAuthorization> {
    let bound = boundary(view, installation)?;
    let raw = installer_verify::read_private_record(path)?;
    let authorization: Authorization = decode(&raw)?;
    require(authorization.matches_scope(view.journal().execution_scope()))?;
    let retained = view.diagnostic_record(AUTHORIZATION, true)?;
    authorization.validate(&bound, applying && retained.is_none())?;
    authorization.validate_registry(&view.read_evidence("managed-auth-provider-registry.json")?)?;
    if let Some(retained) = retained {
        require(retained == raw)?;
    }
    // Carry the exact proof bytes across verification so later retention never
    // rereads caller-controlled sidecars after the authentication boundary.
    let proof_paths = [".sigstore.json", ".provenance.jsonl"].map(|suffix| {
        let mut proof = path.as_os_str().to_owned();
        proof.push(suffix);
        PathBuf::from(proof)
    });
    let proofs = [
        installer_verify::read_private_bytes(&proof_paths[0], 1024 * 1024)?,
        installer_verify::read_private_bytes(&proof_paths[1], 1024 * 1024)?,
    ];
    let evidence = installation.join("evidence");
    let admission_raw = view.read_evidence("installer-admission.json")?;
    let admission = release::parse_admission(&admission_raw)?;
    require(
        admission.source_sha == bound.source_sha
            && admission.release_tag == bound.release_tag
            && admission.inventory_sha256 == bound.inventory_sha256
            && admission.operator_sha256 == bound.operator_sha256
            && installer_verify::current_operator_digest()? == bound.operator_sha256
            && installer_verify::operator_digest(&installation.join("marty-deploy"))?
                == bound.operator_sha256
            && tools.verify(
                &evidence.join("installer-admission.json"),
                release::PROMOTION_WORKFLOW,
                &admission.promotion_source_sha,
                admission.promotion_run_id,
                admission.promotion_run_attempt,
            )? == hash(&admission_raw),
    )?;
    let inventory_raw = view.read_evidence("installer-inventory.json")?;
    let inventory =
        release::parse_retained_inventory(&inventory_raw, view.journal().execution_scope())?;
    require(
        hash(&inventory_raw) == bound.inventory_sha256
            && inventory.source_sha == bound.source_sha
            && inventory.release_tag == bound.release_tag
            && tools.verify_for(
                &evidence.join("installer-inventory.json"),
                (
                    &inventory.repository,
                    release::build_workflow(&inventory.release_tag)?,
                ),
                &inventory.source_sha,
                inventory.build_run_id,
                inventory.build_run_attempt,
            )? == hash(&inventory_raw)
            && tools.verify(
                path,
                release::PROMOTION_WORKFLOW,
                &authorization.review.approval_source_sha,
                authorization.review.approval_run_id,
                authorization.review.approval_run_attempt,
            )? == hash(&raw)
            && installer_verify::read_private_record(path)? == raw,
    )?;
    for (path, original) in proof_paths.iter().zip(&proofs) {
        require(installer_verify::read_private_bytes(path, 1024 * 1024)? == *original)?;
    }
    view.require_unchanged()?;
    Ok((authorization, raw, inventory, proofs))
}

/// Only explicit review/inspection is available while external installer
/// activation remains unqualified. Apply, resume, rollback and explicit setup
/// reconciliation retain the same guard; no alternative unsigned or
/// environment-enabled mutation entrypoint exists.
pub(crate) fn run(args: &[String]) -> Result<String> {
    let (operation, rest) = args.split_first().ok_or(REFUSED)?;
    let mut values = BTreeMap::new();
    let mut pairs = rest.chunks_exact(2);
    for pair in &mut pairs {
        require(
            [
                "--install-dir",
                "--review-file",
                "--authorization-file",
                "--docker-bin",
                "--verification-tools-dir",
                "--gh-bin",
            ]
            .contains(&pair[0].as_str())
                && values
                    .insert(pair[0].as_str(), PathBuf::from(&pair[1]))
                    .is_none()
                && Path::new(&pair[1]).is_absolute(),
        )?;
    }
    require(pairs.remainder().is_empty())?;
    let installation = values.remove("--install-dir").ok_or(REFUSED)?;
    match operation.as_str() {
        "prepare-bootstrap" | "prepare-qualification-bootstrap" => {
            let review = values.remove("--review-file").ok_or(REFUSED)?;
            require(values.is_empty())?;
            prepare_review(
                &installation,
                &review,
                operation == "prepare-qualification-bootstrap",
            )
        }
        "inspect-bootstrap" => {
            if values.is_empty() {
                return inspect(&installation, false);
            }
            let authorization = values.remove("--authorization-file").ok_or(REFUSED)?;
            let docker = values.remove("--docker-bin").ok_or(REFUSED)?;
            let staging = values.remove("--verification-tools-dir").ok_or(REFUSED)?;
            let gh = values.remove("--gh-bin").ok_or(REFUSED)?;
            require(values.is_empty())?;
            status::inspect_live(&installation, &authorization, &docker, &staging, &gh)
        }
        "inspect-qualification-bootstrap" => {
            require(values.is_empty())?;
            inspect(&installation, true)
        }
        "apply-bootstrap"
        | "resume-bootstrap"
        | "rollback-bootstrap"
        | "reconcile-bootstrap"
        | "reconcile-bootstrap-rollback" => {
            let authorization = values.remove("--authorization-file").ok_or(REFUSED)?;
            let docker = values.remove("--docker-bin").ok_or(REFUSED)?;
            let staging = values.remove("--verification-tools-dir").ok_or(REFUSED)?;
            let gh = values.remove("--gh-bin").ok_or(REFUSED)?;
            require(values.is_empty())?;
            crate::installer_oidc_command::require_activation()?;
            let view = LockedInspection::open(&installation)?;
            let tools = VerificationTools::new(&staging, &gh)?;
            let applying = matches!(
                operation.as_str(),
                "apply-bootstrap" | "reconcile-bootstrap"
            );
            let (grant, raw, inventory, proofs) =
                authenticate_authorization(&view, &installation, &authorization, &tools, applying)?;
            let identity = view.journal().identity().clone();
            let mut state =
                InstallerState::continue_managed_auth(view, &installation, &identity, false)?;
            if operation == "resume-bootstrap" {
                return runtime::resume(&docker, &installation, &mut state, &grant, &raw);
            }
            if matches!(
                operation.as_str(),
                "reconcile-bootstrap" | "reconcile-bootstrap-rollback"
            ) {
                return runtime::reconcile(
                    &docker,
                    &installation,
                    &mut state,
                    &grant,
                    &raw,
                    &inventory.images,
                    applying,
                );
            }
            runtime::execute(
                &docker,
                &installation,
                &proofs,
                &mut state,
                &grant,
                &raw,
                &inventory.images,
                applying,
            )
        }
        "apply-qualification-bootstrap"
        | "rollback-qualification-bootstrap"
        | "reconcile-qualification-bootstrap"
        | "reconcile-qualification-bootstrap-rollback"
        | "resume-qualification-bootstrap" => {
            let authorization = values.remove("--authorization-file").ok_or(REFUSED)?;
            let docker = values.remove("--docker-bin").ok_or(REFUSED)?;
            let staging = values.remove("--verification-tools-dir").ok_or(REFUSED)?;
            let gh = values.remove("--gh-bin").ok_or(REFUSED)?;
            require(values.is_empty())?;
            qualification::run(
                operation,
                &installation,
                &authorization,
                &docker,
                &staging,
                &gh,
            )
        }
        _ => Err(REFUSED.into()),
    }
}

pub(crate) use runtime::{
    extend_session, inspect_owner, validate_inputs, validate_inspection_inputs,
};

/// The signed Compose inventory remains the sole topology owner. Only the
/// Organization/Flow roots and their declared dependencies run before approval.
pub(crate) fn owner_services(model: &Value) -> Result<Vec<String>> {
    let services = model["services"].as_object().ok_or(REFUSED)?;
    let mut selected = BTreeSet::new();
    let mut pending = vec!["organization".to_owned(), "flow".to_owned()];
    while let Some(role) = pending.pop() {
        require(!["auth", "gateway", "ui", "edge", "installer-ingress"].contains(&role.as_str()))?;
        let service = services.get(&role).ok_or(REFUSED)?;
        if !selected.insert(role) {
            continue;
        }
        if let Some(dependencies) = service["depends_on"].as_object() {
            for (dependency, requirement) in dependencies {
                if !requirement.is_null() {
                    pending.push(dependency.clone());
                }
            }
        } else {
            require(service["depends_on"].is_null())?;
        }
        require(selected.len() <= 96)?;
    }
    Ok(selected.into_iter().collect())
}

pub(crate) fn runtime_services(model: &Value) -> Result<Vec<String>> {
    let services = model["services"].as_object().ok_or(REFUSED)?;
    let selected = services
        .iter()
        .filter(|(_, service)| service["labels"]["com.elevenid.installer.phase"] != "setup")
        .map(|(role, _)| role.clone())
        .collect::<BTreeSet<_>>();
    require(
        [
            "organization",
            "flow",
            "auth",
            "gateway",
            "edge",
            "installer-ingress",
        ]
        .iter()
        .all(|role| selected.contains(*role)),
    )?;
    for role in &selected {
        if let Some(dependencies) = services[role]["depends_on"].as_object() {
            require(dependencies.iter().all(|(dependency, requirement)| {
                requirement.is_null() || selected.contains(dependency)
            }))?;
        }
    }
    Ok(selected.into_iter().collect())
}

#[cfg(test)]
mod owner_selection_tests {
    use super::*;

    #[test]
    fn owner_start_keeps_public_services_out_of_the_dependency_closure() {
        let mut model = json!({"services": {
            "organization": {"depends_on": {"postgres": {"condition": "service_healthy"}}},
            "flow": {"depends_on": {"organization": {"condition": "service_started"},
                                   "redis": {"condition": "service_started"}}},
            "postgres": {}, "redis": {}, "auth": {}, "gateway": {}, "ui": {}, "edge": {},
            "installer-ingress": {}
        }});
        assert_eq!(
            owner_services(&model).unwrap(),
            ["flow", "organization", "postgres", "redis"]
        );
        for role in ["auth", "gateway", "ui", "edge", "installer-ingress"] {
            model["services"]["postgres"]["depends_on"] =
                json!({(role): {"condition":"service_started"}});
            assert!(
                owner_services(&model).is_err(),
                "owner phase accepted {role}"
            );
        }
    }
}

#[cfg(test)]
mod grant_scope_tests {
    use super::*;

    fn grant() -> Authorization {
        decode(&encode(&json!({
            "schema": QUALIFICATION_AUTHORIZATION,
            "boundary": {
                "schema": "elevenid.installer-managed-auth-review-boundary/v1",
                "installation_id": "22222222-2222-4222-8222-222222222222",
                "request_id": "33333333-3333-4333-8333-333333333333",
                "source_sha": "a".repeat(40), "release_tag": format!("qualification-{}", "a".repeat(40)),
                "inventory_sha256": "d".repeat(64), "operator_sha256": "b".repeat(64),
                "installation_sha256": "c".repeat(64), "compose_session_sha256": "e".repeat(64),
                "organization_inspection_sha256": "f".repeat(64),
                "member_id": "55555555-5555-4555-8555-555555555555", "external_selection_sha256": "7".repeat(64),
                "provider_registry_sha256": "8".repeat(64), "organization_id": "44444444-4444-4444-8444-444444444444",
                "issuer": "https://tenant.invalid/auth/v1", "client_id": "thread-client", "application_id": "oidc-login",
                "created_at": "2026-12-13T00:00:00Z",
            },
            "review": {
                "member_id": "55555555-5555-4555-8555-555555555555",
                "principal_id": "66666666-6666-4666-8666-666666666666", "subject": "provider-account",
                "provider_identity_evidence_sha256": "c".repeat(64),
                "provider_identity_verified_at": "2026-12-13T00:00:00Z",
                "flow_definition_id": "77777777-7777-4777-8777-777777777777",
                "flow_definition_version": 1, "flow_definition_name": "Account login",
                "provider_registration": {"id":"tenant", "revision":1, "configuration_digest":format!("sha256:{}", "f".repeat(64))},
                "created_at": "2026-12-13T00:00:00Z", "expires_at": "2026-12-13T00:05:00Z",
                "approval_source_sha": "d".repeat(40), "approval_run_id": 91, "approval_run_attempt": 1,
            },
            "stage": {
                "permit_sha256": "a".repeat(64), "controller_consumption_sha256": "b".repeat(64),
                "signer_source_sha": "b".repeat(40), "signer_run_id": 87, "signer_run_attempt": 1,
                "context_sha256": "c".repeat(64), "approved_request_sha256": "e".repeat(64),
                "qualification_inputs_sha256": "d".repeat(64),
            }
        })).unwrap()).unwrap()
    }

    #[test]
    fn qualification_grant_cannot_cross_the_release_boundary_or_another_stage() {
        let mut grant = grant();
        let scope =
            ExecutionScope::ManagedAuthOwnerReview(crate::installer_state::ManagedAuthOwnerScope {
                permit_sha256: "a".repeat(64),
                controller_consumption_sha256: "b".repeat(64),
                context_sha256: "c".repeat(64),
                qualification_inputs_sha256: "d".repeat(64),
                guest_consumption_sha256: "f".repeat(64),
            });
        assert!(grant.matches_scope(&scope));
        assert!(!grant.matches_scope(&ExecutionScope::Unclassified));
        assert!(grant.validate(&grant.boundary, false).is_ok());
        grant.review.approval_run_attempt = 2;
        assert!(grant.validate(&grant.boundary, false).is_err());
        grant.stage.as_mut().unwrap().controller_consumption_sha256 = "0".repeat(64);
        assert!(!grant.matches_scope(&scope));
        grant.schema = SCHEMA.into();
        assert!(!grant.matches_scope(&scope));
        assert!(!grant.matches_scope(&ExecutionScope::Unclassified));
        grant.stage = None;
        assert!(grant.matches_scope(&ExecutionScope::Unclassified));
    }
}

pub(crate) fn admit_runtime_start(
    state: &InstallerState,
    inputs: &crate::installer_compose::ComposeInputs,
    model: &Value,
    public: bool,
    qualification: Option<&QualificationLoginStart<'_>>,
) -> Result<BTreeSet<String>> {
    state.require_live_phase(Phase::Provisioning)?;
    let admitted_scope = match (state.journal().execution_scope(), public, qualification) {
        (ExecutionScope::Unclassified, _, None)
        | (ExecutionScope::ManagedAuthOwnerReview(_), false, None) => true,
        (ExecutionScope::ManagedAuthOwnerReview(_), true, Some(login)) => {
            login.verify(state, inputs, model)?;
            true
        }
        _ => false,
    };
    require(
        admitted_scope
            && inputs.installation.is_absolute()
            && crate::installer_oidc_registry::selected(inputs)?,
    )?;
    let expected = if public {
        runtime_services(model)?
    } else {
        owner_services(model)?
    };
    require(inputs.services == expected)?;
    state.with_inspection(|view| {
        require(
            view.diagnostic_record("compose-managed-auth-public-up-intent.json", true)?
                .is_none()
                && view
                    .diagnostic_record("managed-auth-rollback-intent.json", true)?
                    .is_none(),
        )?;
        if public {
            require(
                view.diagnostic_record(RESULT, true)?.is_some()
                    && view
                        .diagnostic_record("managed-auth-applied-session.json", true)?
                        .is_some(),
            )?;
        } else {
            require(
                view.diagnostic_record(BOUNDARY, true)?.is_none()
                    && view.diagnostic_record(AUTHORIZATION, true)?.is_none(),
            )?;
        }
        Ok(())
    })?;
    Ok(expected.into_iter().collect())
}
