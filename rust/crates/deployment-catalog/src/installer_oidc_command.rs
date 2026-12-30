//! Signed installer activation remains gated on qualified account migration
//! and approved organization-scoped application Flow bindings.
#![cfg(target_os = "linux")]

use crate::installer_state::{InstallerState, Phase};
use std::path::Path;

#[path = "installer_managed_auth_stage_permit.rs"]
mod stage_permit;

pub(crate) const MIGRATION_REQUIRED: &str = "external OIDC installation activation is not qualified; register the organization-scoped managed provider, explicitly link existing members, and activate its application Flow binding before cutover; preserve existing installation evidence";

/// Source implementation does not admit an unqualified external installation.
pub(crate) fn require_activation() -> Result<(), String> {
    Err(MIGRATION_REQUIRED.into())
}

pub(crate) fn before_provisioning(
    _installation: &Path,
    _docker: &Path,
    _image: &str,
    state: &mut InstallerState,
) -> Result<(), String> {
    state.require_live_phase(Phase::Verified)?;
    if state
        .with_inspection(crate::installer_oidc::external)?
        .is_some()
    {
        return require_activation();
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<String, String> {
    if let Some((operation @ ("verify-stage-permit" | "verify-stage-consumption"), options)) = args
        .split_first()
        .map(|(operation, options)| (operation.as_str(), options))
    {
        return stage_permit::run(options, operation == "verify-stage-consumption", None);
    }
    if args.first().is_some_and(|value| {
        matches!(
            value.as_str(),
            "prepare-bootstrap"
                | "prepare-qualification-bootstrap"
                | "inspect-bootstrap"
                | "inspect-qualification-bootstrap"
                | "apply-bootstrap"
                | "resume-bootstrap"
                | "rollback-bootstrap"
                | "reconcile-bootstrap"
                | "reconcile-bootstrap-rollback"
                | "apply-qualification-bootstrap"
                | "rollback-qualification-bootstrap"
                | "reconcile-qualification-bootstrap"
                | "reconcile-qualification-bootstrap-rollback"
                | "resume-qualification-bootstrap"
        )
    }) {
        return crate::installer_managed_auth::run(args);
    }
    Err(MIGRATION_REQUIRED.into())
}

pub fn stage_owner_review(
    args: &[String],
    build_identity: &str,
    start_owners: bool,
) -> Result<String, String> {
    stage_permit::run(args, true, Some((build_identity, start_owners)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn retired_commands_never_probe_or_rotate_external_credentials() {
        for operation in ["preflight", "rotate-secret"] {
            assert!(super::run(&[operation.into()])
                .unwrap_err()
                .contains("organization-scoped"));
        }
    }

    #[test]
    fn consumption_verification_requires_the_separate_controller_receipt() {
        let args = [
            "verify-stage-consumption",
            "--request",
            "/unopened/request.json",
            "--permit",
            "/unopened/permit.json",
            "--qualification-inputs",
            "/unopened/inputs.json",
            "--assets-dir",
            "/unopened/assets",
            "--provider-selection",
            "/unopened/provider.json",
            "--trusted-roots",
            "/unopened/roots.pem",
            "--verification-tools-dir",
            "/unopened/verification-tools",
            "--gh-bin",
            "/unopened/gh",
        ]
        .map(String::from);
        assert!(super::run(&args)
            .unwrap_err()
            .contains("disposable stage permit verification refused"));
    }

    #[test]
    fn reconciliation_preserves_the_closed_activation_gate() {
        for operation in ["reconcile-bootstrap", "reconcile-bootstrap-rollback"] {
            let args = [
                operation,
                "--install-dir",
                "/unopened/installation",
                "--authorization-file",
                "/unopened/authorization.json",
                "--docker-bin",
                "/unopened/docker",
                "--verification-tools-dir",
                "/unopened/verification-tools",
                "--gh-bin",
                "/unopened/gh",
            ]
            .map(String::from);
            assert_eq!(super::run(&args).unwrap_err(), super::MIGRATION_REQUIRED);
        }
    }
}
