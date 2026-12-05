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

#[async_trait]
pub trait ManagedOidcAuthenticationConsumer: Send + Sync {
    /// Called only after canonical issuer, audience, signature and nonce validation.
    /// Flow atomically consumes its completed result for this exact client/nonce/subject.
    async fn consume(
        &self,
        context: &ManagedAuthenticationContext,
        nonce: &str,
        subject: &str,
    ) -> Result<ManagedOidcAuthentication, PortError>;
}
