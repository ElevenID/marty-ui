//! Derive relying-party Flow evidence only from already verified provider facts.

use marty_service_contracts::oidc_assurance::{
    OidcNativePasswordTotpEvidence, OidcRelyingPartyAssurance, OidcRelyingPartyAssuranceEvidence,
};

use crate::{NativeAuthenticationEvidence, OidcValidatedIdentity, PortError};

/// Call after canonical OIDC proof verification and, when native evidence is
/// supplied, its one-use claim and provider-session revocation have succeeded.
pub(crate) fn verified_relying_party_assurance(
    policy: &OidcRelyingPartyAssurance,
    identity: &OidcValidatedIdentity,
    native: Option<&NativeAuthenticationEvidence>,
    nonce: &str,
    started_at: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Result<OidcRelyingPartyAssuranceEvidence, PortError> {
    let invalid = || {
        PortError::new("oidc_assurance_unavailable", "Verified provider evidence does not satisfy the application's relying-party requirements")
    };
    let issuer = identity
        .id_token_claims
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(invalid)?;
    let subject = identity
        .id_token_claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(invalid)?;
    if subject != identity.user_info.sub
        || native.is_some_and(|proof| proof.issuer != issuer || proof.subject != subject)
    {
        return Err(invalid());
    }
    let nonce_digest = marty_oid4vp_contract::digest_domain_json(
        "marty.flow/oidc-nonce/v1",
        &serde_json::json!(nonce),
    )
    .map_err(|_| invalid())?;
    let evidence = OidcRelyingPartyAssuranceEvidence {
        schema_version: 1,
        issuer: issuer.into(),
        subject: subject.into(),
        nonce_digest: nonce_digest.clone(),
        authentication_started_at: started_at.unix_timestamp(),
        authentication_verified_at: now.unix_timestamp(),
        authenticated_at: identity
            .id_token_claims
            .get("auth_time")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(invalid)?,
        native_password_totp: native.map(|proof| OidcNativePasswordTotpEvidence {
            provider_session_id: proof.provider_session_id.clone(),
            password_authenticated_at: proof.password_authenticated_at,
            factor_authenticated_at: proof.factor_authenticated_at,
        }),
    };
    policy
        .validate_evidence(
            &evidence,
            issuer,
            subject,
            &nonce_digest,
            now.unix_timestamp(),
        )
        .map_err(|_| invalid())?;
    Ok(evidence)
}
