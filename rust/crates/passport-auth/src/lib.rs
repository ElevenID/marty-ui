//! One credential per organization for the physical-document HTTP boundary.
//! This keyring does not authorize job ownership by itself: repository reads
//! and writes must still be scoped to the authenticated organization.

use std::fmt;

use marty_passport_tenant_config::{self as tenant_config, valid_key, valid_organization};

use mmf_core::constant_time_secret_eq;

/// Canonical provider-profile identifier accepted by physical callback routing
/// and its profile-scoped Transit key reference.
#[must_use]
pub fn valid_provider_profile_id(value: &str) -> bool {
    (8..=128).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[derive(Clone, Eq, PartialEq)]
pub struct PassportTenantKeyring(tenant_config::PassportTenantKeyring);

/// Selects either the frozen per-tenant credential boundary or an existing
/// internal workload credential. The latter is opt-in for trusted gateway and
/// Flow handoffs; public tenant authorization must happen before forwarding.
#[derive(Clone, Eq, PartialEq)]
pub enum PassportTenantCredentialSource {
    PerTenant(PassportTenantKeyring),
    InternalServiceToken(Box<str>),
}

pub trait PassportCredentialLookup {
    fn key_for(&self, organization_id: &str) -> Option<&str>;
}

impl PassportCredentialLookup for PassportTenantKeyring {
    fn key_for(&self, organization_id: &str) -> Option<&str> {
        PassportTenantKeyring::key_for(self, organization_id)
    }
}

impl PassportCredentialLookup for PassportTenantCredentialSource {
    fn key_for(&self, organization_id: &str) -> Option<&str> {
        PassportTenantCredentialSource::key_for(self, organization_id)
    }
}

impl fmt::Debug for PassportTenantCredentialSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PerTenant(keys) => formatter.debug_tuple("PerTenant").field(keys).finish(),
            Self::InternalServiceToken(_) => {
                formatter.write_str("InternalServiceToken([REDACTED])")
            }
        }
    }
}

impl From<PassportTenantKeyring> for PassportTenantCredentialSource {
    fn from(value: PassportTenantKeyring) -> Self {
        Self::PerTenant(value)
    }
}

impl fmt::Debug for PassportTenantKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KeyringError {
    #[error("passport tenant key configuration is invalid")]
    InvalidJson,
    #[error("passport tenant key configuration has no tenants")]
    Empty,
    #[error("passport tenant key configuration has a duplicate organization")]
    DuplicateOrganization,
    #[error("passport tenant key configuration has a duplicate API key")]
    DuplicateKey,
    #[error("passport tenant key configuration has an invalid organization")]
    InvalidOrganization,
    #[error("passport tenant key configuration has a weak or invalid API key")]
    InvalidKey,
    #[error("passport internal service credential is weak or invalid")]
    InvalidInternalServiceToken,
}

impl From<tenant_config::KeyringError> for KeyringError {
    fn from(error: tenant_config::KeyringError) -> Self {
        match error {
            tenant_config::KeyringError::InvalidJson => Self::InvalidJson,
            tenant_config::KeyringError::Empty => Self::Empty,
            tenant_config::KeyringError::DuplicateOrganization => Self::DuplicateOrganization,
            tenant_config::KeyringError::DuplicateKey => Self::DuplicateKey,
            tenant_config::KeyringError::InvalidOrganization => Self::InvalidOrganization,
            tenant_config::KeyringError::InvalidKey => Self::InvalidKey,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PassportTenantAuthError {
    #[error("X-Organization-ID header is missing")]
    MissingOrganization,
    #[error("X-API-Key header is missing")]
    MissingKey,
    #[error("Invalid API Key")]
    InvalidKey,
}

/// Exact operation-key syntax, shared by gateway pre-cache guards and native
/// cancellation validation. Trimming at the cache boundary must not create a
/// replay alias for a key the native endpoint would reject.
#[must_use]
pub fn valid_operation_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

/// An organization identity that was proven with its own passport API key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassportTenantPrincipal {
    organization_id: String,
}

impl PassportTenantPrincipal {
    #[must_use]
    pub fn organization_id(&self) -> &str {
        &self.organization_id
    }
}

impl PassportTenantKeyring {
    pub fn from_json(value: &str) -> Result<Self, KeyringError> {
        tenant_config::PassportTenantKeyring::from_json(value)
            .map(Self)
            .map_err(KeyringError::from)
    }

    #[must_use]
    pub fn key_for(&self, organization_id: &str) -> Option<&str> {
        self.0.key_for(organization_id)
    }

    pub fn authorize(
        &self,
        organization_id: &str,
        presented: Option<&str>,
    ) -> Result<(), PassportTenantAuthError> {
        self.authenticate(Some(organization_id), presented)
            .map(|_| ())
    }

    pub fn authenticate(
        &self,
        organization_id: Option<&str>,
        presented: Option<&str>,
    ) -> Result<PassportTenantPrincipal, PassportTenantAuthError> {
        let organization_id = organization_id
            .filter(|value| !value.is_empty())
            .ok_or(PassportTenantAuthError::MissingOrganization)?;
        let presented = presented
            .filter(|value| !value.is_empty())
            .ok_or(PassportTenantAuthError::MissingKey)?;
        // Unknown tenants and wrong keys share the same public result. The
        // comparison still executes for unknown tenants to avoid a trivial
        // presence oracle at this boundary.
        let expected = self
            .key_for(organization_id)
            .unwrap_or("00000000000000000000000000000000");
        let matches = constant_time_secret_eq(expected.as_bytes(), presented.as_bytes());
        if self.key_for(organization_id).is_some() && matches {
            Ok(PassportTenantPrincipal {
                organization_id: organization_id.to_owned(),
            })
        } else {
            Err(PassportTenantAuthError::InvalidKey)
        }
    }
}

impl PassportTenantCredentialSource {
    pub fn internal_service_token(value: &str) -> Result<Self, KeyringError> {
        if !valid_key(value) || value.starts_with("dev-") {
            return Err(KeyringError::InvalidInternalServiceToken);
        }
        Ok(Self::InternalServiceToken(value.into()))
    }

    #[must_use]
    pub fn key_for(&self, organization_id: &str) -> Option<&str> {
        match self {
            Self::PerTenant(keys) => keys.key_for(organization_id),
            Self::InternalServiceToken(token) if valid_organization(organization_id) => Some(token),
            Self::InternalServiceToken(_) => None,
        }
    }

    pub fn authenticate(
        &self,
        organization_id: Option<&str>,
        presented: Option<&str>,
    ) -> Result<PassportTenantPrincipal, PassportTenantAuthError> {
        match self {
            Self::PerTenant(keys) => keys.authenticate(organization_id, presented),
            Self::InternalServiceToken(expected) => {
                let organization_id = organization_id
                    .filter(|value| !value.is_empty())
                    .ok_or(PassportTenantAuthError::MissingOrganization)?;
                let presented = presented
                    .filter(|value| !value.is_empty())
                    .ok_or(PassportTenantAuthError::MissingKey)?;
                if !valid_organization(organization_id)
                    || !constant_time_secret_eq(expected.as_bytes(), presented.as_bytes())
                {
                    return Err(PassportTenantAuthError::InvalidKey);
                }
                Ok(PassportTenantPrincipal {
                    organization_id: organization_id.to_owned(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn internal_service_credential_is_opt_in_tenant_bound_and_redacted() {
        let source = PassportTenantCredentialSource::internal_service_token(A).unwrap();
        assert_eq!(source.key_for("org-a"), Some(A));
        assert_eq!(source.key_for("bad org"), None);
        assert_eq!(
            source
                .authenticate(Some("org-a"), Some(A))
                .unwrap()
                .organization_id(),
            "org-a"
        );
        assert_eq!(
            source.authenticate(Some("org-a"), Some(B)),
            Err(PassportTenantAuthError::InvalidKey)
        );
        assert_eq!(
            source.authenticate(Some("bad org"), Some(A)),
            Err(PassportTenantAuthError::InvalidKey)
        );
        assert!(!format!("{source:?}").contains(A));
        assert!(PassportTenantCredentialSource::internal_service_token("dev-token").is_err());
    }

    #[test]
    fn tenant_key_can_authorize_only_its_own_organization() {
        let ring =
            PassportTenantKeyring::from_json(&format!("{{\"org-a\":\"{A}\",\"org-b\":\"{B}\"}}"))
                .unwrap();
        assert_eq!(ring.key_for("org-a"), Some(A));
        assert_eq!(ring.authorize("org-a", Some(A)), Ok(()));
        assert_eq!(ring.authorize("org-b", Some(B)), Ok(()));
        assert_eq!(
            ring.authenticate(Some("org-b"), Some(B))
                .unwrap()
                .organization_id(),
            "org-b"
        );
        assert_eq!(
            ring.authorize("org-b", Some(A)),
            Err(PassportTenantAuthError::InvalidKey)
        );
        assert_eq!(
            ring.authorize("unknown", Some(A)),
            Err(PassportTenantAuthError::InvalidKey)
        );
        assert_eq!(
            ring.authorize("org-a", None),
            Err(PassportTenantAuthError::MissingKey)
        );
        assert_eq!(
            ring.authenticate(None, Some(A)),
            Err(PassportTenantAuthError::MissingOrganization)
        );
        assert!(!format!("{ring:?}").contains(A));
    }

    #[test]
    fn keyring_rejects_ambiguous_or_weak_secrets() {
        for (value, expected) in [
            ("{}".to_owned(), KeyringError::Empty),
            (
                format!("{{\"org-a\":\"{A}\",\"org-a\":\"{B}\"}}"),
                KeyringError::DuplicateOrganization,
            ),
            (
                format!("{{\"org-a\":\"{A}\",\"org-b\":\"{A}\"}}"),
                KeyringError::DuplicateKey,
            ),
            ("{\"org-a\":\"short\"}".to_owned(), KeyringError::InvalidKey),
            (
                format!("{{\"org a\":\"{A}\"}}"),
                KeyringError::InvalidOrganization,
            ),
        ] {
            assert_eq!(
                PassportTenantKeyring::from_json(&value).unwrap_err(),
                expected
            );
        }
    }
}
