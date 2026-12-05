//! OIDC request construction without a second cryptographic authority.
//!
//! The SDK owns wire encoding and token-response parsing. Marty Core remains
//! the only ID-token verifier. No provider key or client secret is ever loaded
//! into an SDK verification key, and even accidental SDK verification fails.

use openidconnect::{
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreErrorResponseType, CoreGenderClaim,
        CoreJsonWebKeyType, CoreJsonWebKeyUse, CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm, CoreRevocableToken, CoreRevocationErrorResponse,
        CoreTokenIntrospectionResponse, CoreTokenResponse,
    },
    AuthType, Client, ClientId, ClientSecret, EmptyAdditionalClaims, EndpointNotSet, IssuerUrl,
    JsonWebKey, JsonWebKeyAlgorithm, JsonWebKeyId, JsonWebKeySet, SignatureVerificationError,
    StandardErrorResponse,
};
use serde::{Deserialize, Serialize};

use super::{config_error, OidcClientAuthMethod, OidcConfig, PortError};

pub(super) type ProtocolClient = Client<
    EmptyAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    UnavailableKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    CoreTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
>;

pub(super) fn client(config: &OidcConfig) -> Result<ProtocolClient, PortError> {
    let mut client = ProtocolClient::new(
        ClientId::new(config.client_id.clone()),
        IssuerUrl::new(config.external_issuer_url.clone())
            .map_err(|error| config_error(error.to_string()))?,
        JsonWebKeySet::default(),
    )
    // Preserve the configured scope ordering without adding a second openid scope.
    .disable_openid_scope()
    .set_auth_type(match config.selected_client_auth_method() {
        OidcClientAuthMethod::ClientSecretBasic => AuthType::BasicAuth,
        OidcClientAuthMethod::ClientSecretPost | OidcClientAuthMethod::None => {
            AuthType::RequestBody
        }
    });
    if let Some(secret) = &config.client_secret {
        client = client.set_client_secret(ClientSecret::new(secret.clone()));
    }
    Ok(client)
}

/// An intentionally unavailable SDK key backend. All cryptographic operations
/// fail closed; this marker neither retains keys nor implements PrivateSigningKey.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct UnavailableKey;

impl JsonWebKey for UnavailableKey {
    type KeyUse = CoreJsonWebKeyUse;
    type SigningAlgorithm = CoreJwsSigningAlgorithm;

    fn key_id(&self) -> Option<&JsonWebKeyId> {
        None
    }

    fn key_type(&self) -> &CoreJsonWebKeyType {
        &CoreJsonWebKeyType::Symmetric
    }

    fn key_use(&self) -> Option<&Self::KeyUse> {
        None
    }

    fn signing_alg(&self) -> JsonWebKeyAlgorithm<&Self::SigningAlgorithm> {
        JsonWebKeyAlgorithm::Unsupported
    }

    fn new_symmetric(_key: Vec<u8>) -> Self {
        Self
    }

    fn verify_signature(
        &self,
        _algorithm: &Self::SigningAlgorithm,
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), SignatureVerificationError> {
        Err(SignatureVerificationError::UnsupportedAlg(
            "OIDC verification is owned by Marty Core".into(),
        ))
    }

    fn hash_bytes(
        &self,
        _bytes: &[u8],
        _algorithm: &Self::SigningAlgorithm,
    ) -> Result<Vec<u8>, String> {
        Err("OIDC token hash validation is owned by Marty Core".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_key_backend_cannot_authenticate_tokens() {
        let key = UnavailableKey::new_symmetric(b"synthetic-secret".to_vec());
        for algorithm in [
            CoreJwsSigningAlgorithm::HmacSha256,
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        ] {
            assert!(key
                .verify_signature(&algorithm, b"message", b"signature")
                .is_err());
            assert!(key.hash_bytes(b"access-token", &algorithm).is_err());
        }
        assert!(matches!(
            key.signing_alg(),
            JsonWebKeyAlgorithm::Unsupported
        ));
    }
}
