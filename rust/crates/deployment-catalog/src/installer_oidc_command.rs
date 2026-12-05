//! Retired installation-owned OIDC commands. Protocol configuration belongs to
//! organization-scoped Keycloak brokers and approved application Flow bindings.
#![cfg(target_os = "linux")]

use crate::installer_state::{InstallerState, Phase};
use std::path::Path;

pub(crate) const MIGRATION_REQUIRED: &str = "installation-wide external OIDC is retired; configure the upstream as an organization-scoped Keycloak OIDC broker, link existing members explicitly, and activate its application Flow binding before cutover; preserve existing installation evidence";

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
        return Err(MIGRATION_REQUIRED.into());
    }
    Ok(())
}

pub fn run(_args: &[String]) -> Result<String, String> {
    Err(MIGRATION_REQUIRED.into())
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
}
