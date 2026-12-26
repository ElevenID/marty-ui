//! Auth's private, server-selected binding to a managed verification instance.
//! Application purpose belongs to this binding, not the public Flow schema.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{OidcUserInfo, PortError};

pub(crate) fn valid_managed_application_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedCredentialFlowBinding {
    pub organization_id: String,
    pub application_id: String,
    pub flow_definition_id: String,
    pub flow_definition_version: u32,
    pub presentation_policy_id: String,
    pub policy_configuration_digest: String,
    pub binding_revision: u64,
    pub require_active_membership: bool,
}

impl ManagedCredentialFlowBinding {
    pub fn validate(&self, organization_id: &str, application_id: &str) -> Result<(), PortError> {
        let digest = self.policy_configuration_digest.strip_prefix("sha256:");
        if self.organization_id != organization_id
            || self.application_id != application_id
            || self.organization_id.trim().is_empty()
            || !valid_managed_application_id(&self.application_id)
            || self.flow_definition_id.trim().is_empty()
            || self.flow_definition_version == 0
            || self.presentation_policy_id.trim().is_empty()
            || self.binding_revision == 0
            || !self.require_active_membership
            || !digest.is_some_and(|value| {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err(PortError::new(
                "managed_credential_binding_invalid",
                "Flow returned an invalid or mismatched application binding",
            ));
        }
        Ok(())
    }
}

/// Resolves an already linked, active organization principal. Implementations
/// must never infer the principal from email or enroll a new member here.
#[async_trait]
pub trait ManagedCredentialPrincipalResolver: Send + Sync {
    /// Resolve only an explicitly authorized link for this organization and
    /// exact verified issuer/subject. A raw provider subject or email is not a
    /// canonical member ID. Providers without a link authority remain denied.
    async fn resolve_external_subject(
        &self,
        _organization_id: &str,
        _issuer: &str,
        _subject: &str,
    ) -> Result<Option<String>, PortError> {
        Ok(None)
    }

    async fn resolve_existing_principal(
        &self,
        organization_id: &str,
        subject: &str,
    ) -> Result<Option<OidcUserInfo>, PortError>;
}
