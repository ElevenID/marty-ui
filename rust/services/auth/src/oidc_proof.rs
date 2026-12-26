//! Shared protocol verification for login and account-ownership challenges.
//! This proves provider identity only. Flow admission, membership, ownership
//! permissions, native assurance, replay claims and session creation remain
//! separate authorities at the callers.

use crate::{
    OidcAuthenticationFreshness, OidcCodeExchange, OidcProvider, OidcTokenSet,
    OidcValidatedIdentity, PortError,
};

/// Transient provider tokens must never be serialized into ownership evidence.
pub struct VerifiedOidcProtocolProof {
    pub identity: OidcValidatedIdentity,
    pub tokens: OidcTokenSet,
}

// Keep the failing adapter stage independent of provider-supplied error codes.
// Enrollment still receives the original port error through the public API.
pub(crate) enum ProofFailure {
    Exchange(PortError),
    Validation(PortError),
    Proof(PortError),
}

impl From<PortError> for ProofFailure {
    fn from(error: PortError) -> Self {
        Self::Proof(error)
    }
}

pub async fn verify_oidc_protocol_proof(
    provider: &dyn OidcProvider,
    exchange: OidcCodeExchange,
    expected_nonce: &str,
    freshness: Option<&OidcAuthenticationFreshness>,
    started_at: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Result<VerifiedOidcProtocolProof, PortError> {
    verify_staged_oidc_proof(
        provider,
        exchange,
        expected_nonce,
        freshness,
        started_at,
        now,
    )
    .await
    .map_err(|failure| match failure {
        ProofFailure::Exchange(error)
        | ProofFailure::Validation(error)
        | ProofFailure::Proof(error) => error,
    })
}

pub(crate) async fn verify_staged_oidc_proof(
    provider: &dyn OidcProvider,
    exchange: OidcCodeExchange,
    expected_nonce: &str,
    freshness: Option<&OidcAuthenticationFreshness>,
    started_at: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Result<VerifiedOidcProtocolProof, ProofFailure> {
    if expected_nonce.is_empty() {
        return Err(PortError::new(
            "oidc_nonce_missing",
            "OIDC proof requires a server-owned nonce",
        )
        .into());
    }
    let tokens = provider
        .exchange_code(&exchange)
        .await
        .map_err(ProofFailure::Exchange)?;
    if tokens.access_token.is_empty() {
        return Err(PortError::new(
            "oidc_access_token_missing",
            "OIDC provider did not return an access token",
        )
        .into());
    }
    let id_token = tokens
        .id_token
        .as_deref()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            PortError::new(
                "oidc_id_token_missing",
                "OIDC provider did not return an ID token",
            )
        })?;
    // The existing canonical adapter validates signature, exact issuer/client,
    // expiry and the mandatory nonce. Do not decode or verify JWTs a second way.
    let identity = provider
        .validate_tokens(id_token, &tokens.access_token, expected_nonce)
        .await
        .map_err(ProofFailure::Validation)?;
    let subject = identity
        .id_token_claims
        .get("sub")
        .and_then(serde_json::Value::as_str);
    if subject != Some(identity.user_info.sub.as_str())
        || identity.user_info.sub.is_empty()
        || identity.user_info.sub.len() > 255
        || !identity
            .user_info
            .sub
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
        || provider.issuer().is_some_and(|issuer| {
            identity
                .id_token_claims
                .get("iss")
                .and_then(serde_json::Value::as_str)
                != Some(issuer)
        })
    {
        return Err(PortError::new(
            "oidc_protocol_identity_invalid",
            "Verified OIDC identity does not match the configured issuer and subject",
        )
        .into());
    }
    if let Some(freshness) = freshness {
        freshness.validate(
            &identity.id_token_claims,
            started_at.unix_timestamp(),
            now.unix_timestamp(),
        )?;
    }
    Ok(VerifiedOidcProtocolProof { identity, tokens })
}
