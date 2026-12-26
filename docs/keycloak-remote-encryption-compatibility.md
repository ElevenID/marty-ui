# Keycloak remote encryption compatibility

This is the custody boundary for the fork-derived Keycloak 26.8.0/26.8.3
candidate, not a claim that every Keycloak protocol is supported.

| Operation | Current remote-only candidate |
| --- | --- |
| RS256 signing, HS512 signing/verification | Transit, realm-scoped identities |
| Restart cookie and CIBA request ID | Existing internal token encryption SPI and scoped OpenBao direct-JWE operation |
| Realm RSA decryption (including RSA-OAEP-256) | No usable realm encryption key; fails closed |
| Generic realm AES key | No usable realm encryption key; fails closed |
| Private-key-dependent SAML operations | Not qualified |

The existing `rsa-enc-generated` and `aes-generated` registrations permit
realm initialization without generating local keys; registration is not support
for an encryption algorithm. The disposable runtime probe must confirm that
both realms expose only the intended signing keys in the admin key inventory
and only the RSA public signing key in JWKS, reject local secret/private-key
configurations across all four factories, and pass the PostgreSQL custody gate.
It does not demonstrate incoming encrypted OIDC, OID4VC or SAML interoperability.

## Reuse upstream extension points before adding implementations

Source review at the [26.8.3 tag](https://github.com/keycloak/keycloak/tree/26.8.3):

- [CekManagementProvider](https://github.com/keycloak/keycloak/blob/26.8.3/server-spi-private/src/main/java/org/keycloak/crypto/CekManagementProvider.java)
  and [RsaCekManagementProvider](https://github.com/keycloak/keycloak/blob/26.8.3/services/src/main/java/org/keycloak/crypto/RsaCekManagementProvider.java)
  are the existing algorithm extension points. Prefer extending their use where
  an incoming token needs realm-owned decryption, rather than implementing
  another JWE parser or a parallel token manager.
- [OIDCIdentityProvider](https://github.com/keycloak/keycloak/blob/26.8.3/services/src/main/java/org/keycloak/broker/oidc/OIDCIdentityProvider.java)
  obtains a realm private key and calls JWE directly; installing another CEK
  provider alone will not intercept that path.
- [OID4VCIssuerEndpoint](https://github.com/keycloak/keycloak/blob/26.8.3/services/src/main/java/org/keycloak/protocol/oid4vc/issuance/OID4VCIssuerEndpoint.java)
  likewise injects a realm private key into JWE. Qualify independently if this
  Keycloak issuance path is enabled; Marty-owned credential flows are separate.
- [SAMLIdentityProvider](https://github.com/keycloak/keycloak/blob/26.8.3/services/src/main/java/org/keycloak/broker/saml/SAMLIdentityProvider.java)
  includes direct private-key XML signing and encryption metadata handling.
  JOSE decryption support alone will not qualify SAML.
- [DefaultKeyManager](https://github.com/keycloak/keycloak/blob/26.8.3/services/src/main/java/org/keycloak/keys/DefaultKeyManager.java)
  still exposes deprecated AES-secret accessors. The fork's internal token
  encryption SPI removes the restart-cookie and CIBA dependence on them.
  Do not expose the generic AES key to satisfy unused legacy accessors.

## Next implementation increment: RSA-OAEP-256 inbound OIDC

[OpenBao Transit](https://openbao.org/docs/secrets/transit/) documents RSA OAEP
with SHA-256 for encryption/decryption; [RFC 7518 section 4.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.3)
distinguishes RSA-OAEP from RSA-OAEP-256. Do not reinterpret one JOSE algorithm
as another, or use the legacy RSA1_5 variant as fallback.

1. The existing disposable probe now exercises an externally produced
   RSA-OAEP-256 ciphertext against native Transit with a separate non-exportable
   identity and scoped token (never mounted in Keycloak). It checks exact
   version decryption, denial of SHA-1 OAEP, unknown versions and cross-realm
   access. Live qualification of the exact image is pending.
2. Reuse Keycloak's JWE parsing, authenticated content decryption and existing
   CEK extension point; add the smallest backend-neutral operation required
   for incoming realm-owned key unwrapping. Keep stock behavior unchanged in
   the upstream-friendly fork; keep remote-only absence-of-provider denial in
   the downstream fork. A per-message CEK is distinct from the persistent
   private key; explicitly qualify the allowed custody boundary before
   exposing a CEK to the JVM.
3. Provision a separate non-exportable encryption identity per realm, not the
   RS256 signing key. Restrict OpenBao permissions to metadata and decrypt
   for that identity; verify the exact algorithm and key version.
4. Prove incoming encrypted OIDC broker tokens, invalid ciphertext, wrong
   realm/kid/algorithm, key rotation, outage and PostgreSQL custody against
   the precise built artifact. Publish encryption JWKs only when usable.
5. Only then qualify additional consumers such as Keycloak OID4VC issuance
   and SAML. For generic AES, first identify an actual required caller and
   wire an operation rather than restoring local secret access.

No changes to the release gate or production configuration should advertise
these features before positive interoperability and negative custody checks pass.
