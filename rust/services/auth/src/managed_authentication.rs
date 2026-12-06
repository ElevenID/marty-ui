use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::PortError;

/// Trusted server-selected application context, retained with one-use PKCE state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedAuthenticationContext {
    pub organization_id: String,
    pub application_id: String,
    pub client_id: String,
}

/// A completed organization-managed Flow consumed for one verified OIDC login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedOidcAuthentication {
    pub instance_id: String,
    pub flow_definition_id: String,
    pub flow_definition_version: u32,
    pub binding_revision: u64,
    pub organization_id: String,
    pub application_id: String,
}

impl ManagedOidcAuthentication {
    pub fn validate(&self, context: &ManagedAuthenticationContext) -> Result<(), PortError> {
        if self.organization_id != context.organization_id
            || self.application_id != context.application_id
            || self.instance_id.trim().is_empty()
            || self.flow_definition_id.trim().is_empty()
            || self.flow_definition_version == 0
            || self.binding_revision == 0
        {
            return Err(PortError::new(
                "managed_authentication_result_invalid",
                "The completed Flow does not match the trusted authentication application",
            ));
        }
        Ok(())
    }
}

/// External OIDC starts are pinned before browser redirection. The returned
/// Flow identity is retained alongside the one-use PKCE state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalOidcAdmission {
    pub issuer: String,
    pub flow: ManagedOidcAuthentication,
}

pub struct ExternalOidcAttempt<'a> {
    pub context: &'a ManagedAuthenticationContext,
    pub issuer: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
}

/// Only constructed by Auth after token verification and explicit identity
/// resolution. A provider subject is not itself a Marty principal.
pub struct ExternalOidcEvidence<'a> {
    pub external_subject: &'a str,
    pub principal_id: &'a str,
}

#[async_trait]
pub trait ManagedOidcAuthenticationConsumer: Send + Sync {
    async fn admit_external(
        &self,
        _attempt: &ExternalOidcAttempt<'_>,
    ) -> Result<ExternalOidcAdmission, PortError> {
        Err(external_authentication_unavailable())
    }

    async fn complete_external(
        &self,
        _attempt: &ExternalOidcAttempt<'_>,
        _admission: &ExternalOidcAdmission,
        _evidence: &ExternalOidcEvidence<'_>,
    ) -> Result<ManagedOidcAuthentication, PortError> {
        Err(external_authentication_unavailable())
    }

    /// Check the live Flow policy for an already consumed authentication.
    /// False is definitive invalidation; transport errors deny without
    /// discarding the session. No implementation may default to acceptance.
    async fn validate_binding(
        &self,
        _context: &ManagedAuthenticationContext,
        _external_issuer: Option<&str>,
        _authentication: &ManagedOidcAuthentication,
    ) -> Result<bool, PortError> {
        Err(PortError::new(
            "managed_authentication_binding_unavailable",
            "Managed OIDC binding validation is unavailable",
        ))
    }

    /// Called only after canonical issuer, audience, signature and nonce validation.
    /// Flow atomically consumes its completed result for this exact client/nonce/subject.
    async fn consume(
        &self,
        context: &ManagedAuthenticationContext,
        nonce: &str,
        subject: &str,
    ) -> Result<ManagedOidcAuthentication, PortError>;
}

fn external_authentication_unavailable() -> PortError {
    PortError::new(
        "managed_external_authentication_unavailable",
        "The external OIDC provider has no managed authentication authority",
    )
}
