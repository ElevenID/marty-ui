//! Explicit relying-party authentication requirements. These contracts do not
//! assert provider-side token issuance, refresh or signing-key custody gates.

use serde::{Deserialize, Serialize};

use crate::oidc_provider_registry::QualifiedOidcCapability;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcRelyingPartyAssurance {
    pub schema_version: u32,
    pub fresh_authentication: bool,
    pub native_password_totp: bool,
    pub maximum_clock_skew_seconds: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcNativePasswordTotpEvidence {
    pub provider_session_id: String,
    pub password_authenticated_at: i64,
    pub factor_authenticated_at: i64,
}

/// Auth-workload attestation of facts already checked from signed provider
/// tokens. Deserializing this value does not prove those facts; Flow accepts it
/// only on the existing private authenticated Auth completion/consume channel.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcRelyingPartyAssuranceEvidence {
    pub schema_version: u32,
    pub issuer: String,
    pub subject: String,
    pub nonce_digest: String,
    pub authentication_started_at: i64,
    pub authentication_verified_at: i64,
    pub authenticated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_password_totp: Option<OidcNativePasswordTotpEvidence>,
}

impl OidcRelyingPartyAssurance {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1
            || !self.fresh_authentication
            || self.maximum_clock_skew_seconds > 30
        {
            return Err("Only fresh relying-party authentication with at most 30 seconds clock skew is supported".into());
        }
        Ok(())
    }

    pub fn validate_capabilities(
        &self,
        capabilities: &[QualifiedOidcCapability],
    ) -> Result<(), String> {
        self.validate()?;
        if !capabilities.contains(&QualifiedOidcCapability::FreshAuthentication)
            || self.native_password_totp
                && !capabilities.contains(&QualifiedOidcCapability::NativePasswordTotp)
        {
            return Err(
                "The registered provider cannot satisfy the relying-party assurance requirements"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn validate_evidence(
        &self,
        evidence: &OidcRelyingPartyAssuranceEvidence,
        issuer: &str,
        subject: &str,
        nonce_digest: &str,
        now: i64,
    ) -> Result<(), String> {
        self.validate()?;
        let invalid = || {
            "Verified relying-party assurance does not match this authentication attempt".to_owned()
        };
        let skew = i64::from(self.maximum_clock_skew_seconds);
        if evidence.schema_version != 1
            || evidence.issuer != issuer
            || evidence.subject != subject
            || evidence.issuer.is_empty()
            || evidence.issuer.len() > 2048
            || evidence.subject.is_empty()
            || evidence.subject.len() > 255
            || evidence.nonce_digest != nonce_digest
            || !valid_digest(nonce_digest)
            || now <= 0
            || evidence.authentication_started_at <= 0
            || evidence.authentication_verified_at < evidence.authentication_started_at
            || evidence.authentication_verified_at > now.saturating_add(skew)
            || now.saturating_sub(evidence.authentication_verified_at) > 60
            || evidence
                .authentication_verified_at
                .saturating_sub(evidence.authentication_started_at)
                > 600
            || evidence.authenticated_at <= 0
            || evidence.authenticated_at < evidence.authentication_started_at.saturating_sub(skew)
            || evidence.authenticated_at > evidence.authentication_verified_at.saturating_add(skew)
        {
            return Err(invalid());
        }
        if self.native_password_totp && evidence.native_password_totp.is_none() {
            return Err(invalid());
        }
        if let Some(native) = &evidence.native_password_totp {
            if uuid::Uuid::parse_str(&native.provider_session_id).map_or(true, |id| id.is_nil())
                || native.password_authenticated_at <= 0
                || native.password_authenticated_at
                    < evidence.authentication_started_at.saturating_sub(skew)
                || native.factor_authenticated_at < native.password_authenticated_at
                || native.factor_authenticated_at
                    > evidence.authentication_verified_at.saturating_add(skew)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
