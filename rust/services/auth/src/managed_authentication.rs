use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::PortError;
use marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference;

#[derive(Clone, Debug)]
pub struct ManagedOidcProviderSelection {
    pub provider_registration: OidcProviderRegistrationReference,
    pub organization_id: String,
    pub application_id: String,
    pub client_id: String,
    pub external_issuer: Option<String>,
    pub binding_revision: u64,
    pub assurance: Option<marty_service_contracts::oidc_assurance::OidcRelyingPartyAssurance>,
    pub composition: Option<ManagedOidcCompositionReference>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedOidcCompositionReference {
    pub flow_definition_id: String,
    pub flow_definition_version: u32,
}

impl ManagedOidcCompositionReference {
    pub fn validate(&self) -> Result<(), PortError> {
        if self.flow_definition_version == 0
            || !uuid::Uuid::parse_str(&self.flow_definition_id)
                .is_ok_and(|id| !id.is_nil() && id.to_string() == self.flow_definition_id)
        {
            return Err(external_authentication_unavailable());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedOidcCompositionReceipt {
    pub instance_id: String,
    pub definition: ManagedOidcCompositionReference,
}

/// Auth retains the nonce and provider admission on the server. The browser
/// receives only an opaque, short-lived cookie and bounded progress metadata.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedOidcCompositionContext {
    pub context: ManagedAuthenticationContext,
    pub authentication: ManagedOidcAuthentication,
    pub external_issuer: Option<String>,
    pub nonce: String,
    pub principal_id: String,
    pub composition_instance_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedOidcCompositionOperation {
    Start,
    Read,
    Advance,
    Cancel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedOidcCompositionStatus {
    AwaitingCredential,
    AwaitingApproval,
    Completed,
    Consumed,
    Rejected,
    Cancelled,
    Expired,
}

pub struct ManagedOidcCompositionProgress {
    pub instance_id: String,
    pub definition: ManagedOidcCompositionReference,
    pub status: ManagedOidcCompositionStatus,
    pub expires_at: time::OffsetDateTime,
    pub authorization_url: Option<String>,
    pub verification_session_id: Option<String>,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composition: Option<ManagedOidcCompositionReceipt>,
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
        if let Some(composition) = &self.composition {
            composition.definition.validate()?;
            if !uuid::Uuid::parse_str(&composition.instance_id)
                .is_ok_and(|id| !id.is_nil() && id.to_string() == composition.instance_id)
            {
                return Err(external_authentication_unavailable());
            }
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
    async fn composition_progress(
        &self,
        _operation: ManagedOidcCompositionOperation,
        _context: &ManagedOidcCompositionContext,
    ) -> Result<ManagedOidcCompositionProgress, PortError> {
        Err(external_authentication_unavailable())
    }

    async fn consume_composition(
        &self,
        _context: &ManagedOidcCompositionContext,
    ) -> Result<ManagedOidcAuthentication, PortError> {
        Err(external_authentication_unavailable())
    }

    fn with_assurance_evidence(
        &self,
        _evidence: &marty_service_contracts::oidc_assurance::OidcRelyingPartyAssuranceEvidence,
    ) -> Result<std::sync::Arc<dyn ManagedOidcAuthenticationConsumer>, PortError> {
        Err(external_authentication_unavailable())
    }

    async fn resolve_provider(
        &self,
        _context: &ManagedAuthenticationContext,
    ) -> Result<ManagedOidcProviderSelection, PortError> {
        Err(external_authentication_unavailable())
    }

    fn for_provider_registration(
        &self,
        _reference: &OidcProviderRegistrationReference,
    ) -> Result<std::sync::Arc<dyn ManagedOidcAuthenticationConsumer>, PortError> {
        Err(external_authentication_unavailable())
    }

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
