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

pub async fn verify_oidc_protocol_proof(
    provider: &dyn OidcProvider,
    exchange: OidcCodeExchange,
    expected_nonce: &str,
    freshness: Option<&OidcAuthenticationFreshness>,
    started_at: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Result<VerifiedOidcProtocolProof, PortError> {
    if expected_nonce.is_empty() {
        return Err(PortError::new(
            "oidc_nonce_missing",
            "OIDC proof requires a server-owned nonce",
        ));
    }
    let tokens = provider.exchange_code(&exchange).await?;
    if tokens.access_token.is_empty() {
        return Err(PortError::new(
            "oidc_access_token_missing",
            "OIDC provider did not return an access token",
        ));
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
        .await?;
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
        ));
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
