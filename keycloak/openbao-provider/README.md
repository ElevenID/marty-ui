# Keycloak 26.8.3 remote KMS integration

This pinned, unshipped Keycloak build removes generated realm private-key and
secret custody. Four higher-order `keys` factories keep Keycloak's built-in
provider IDs without creating local material. RS256 and HS512 use
non-exportable OpenBao Transit keys. The RSA-OAEP and generic AES providers
still fail closed; their dependent features remain to be qualified.

The Keycloak fork is based on the 26.8.3 release (upstream commit
`877a59c2b810b774b743818e805d132983803b0c`). It retains the upstream
CIBA changes and the 26.8.0 fork remains available for historical qualification.
Its backend-neutral
`InternalTokenEncryptionProvider` SPI delegates restart-cookie and CIBA
request-ID encryption without requiring a Java `SecretKey`. The OpenBao adapter
implements that SPI and maps the two purposes to the existing remote transport.

Source: [ElevenID/keycloak](https://github.com/ElevenID/keycloak) —
[generic SPI branch](https://github.com/ElevenID/keycloak/tree/elevenid/26.8.3-internal-token-encryption)
and [remote-only branch](https://github.com/ElevenID/keycloak/tree/elevenid/26.8.3-openbao).
The Dockerfile fetches the immutable remote-only commit
`fd591d28facfb542ec808e858e1b9d71c24c5317` and compiles its complete
`keycloak-services` and `keycloak-server-spi-private` modules. It compiles
the external provider against those same locally installed Maven artifacts.
No copied upstream Java classes or JAR-entry mutation remain. The image records
its fork repository and revision as OCI configuration labels. Both PR and
signed release qualification reject an image whose labels differ from the
Dockerfile pin; the release evidence also records the verified fork revision.
This complements (not replaces) the signed artifact and runtime custody checks.

The downstream-only fork disables the built-in key factory and local
internal encryption registrations. Only the external provider factories are
discovered; the image explicitly selects the `openbao` encryption provider.
They accept only bounded, non-secret configuration fields and reject attempted
private-key material. The shared `BaoHttp` client requires CA-verified HTTPS and reads
scoped tokens from files; it never reads an AES/HMAC CEK. The Go OpenBao
plugin performs compact
`dir` / `A256CBC-HS512` JWE with distinct realm and `cookie`/`ciba` keys.

Build the two local images from the repository root (the first Keycloak source build downloads Maven dependencies):

```sh
docker build -f openbao/didcomm-authcrypt/Dockerfile -t marty-openbao-ha-probe:local .
docker build -f keycloak/openbao-provider/Dockerfile -t marty-keycloak-openbao:local .
```

Then run the disposable PostgreSQL 15, HTTPS OpenBao and Keycloak proof. Both
packaged images are required; the obsolete standalone provider JAR/stock image
probe is no longer supported. Browser and CIBA checks always run:

```sh
python scripts/probe_keycloak_remote_rs256.py \
  --keycloak-image marty-keycloak-openbao:local \
  --openbao-image marty-openbao-ha-probe:local
```

The proof creates `master` and `11id` with separate RSA/HMAC identities,
checks direct-grant and successive refresh-token signatures against each
realm's JWKS, completes authorization-code/PKCE browser login and silent
session reuse in both `master` and `11id`. It rotates each realm's cookie
key while a login page holds a restart cookie, decrypts the old cookie using
only its scoped OpenBao token, verifies a fresh login uses the new version,
and denies new browser logins after revoking each realm's cookie token.
Direct PostgreSQL scans and the read-only Keycloak custody gate find no
`privateKey` or
generated `secret` rows after bootstrap, realm creation, token issuance and
KMS-loss denial. The probe
exports only public certificates and cleans its disposable containers.
It checks the admin-visible factory inventory and proves synthetic private
material is rejected on component creation and absent after an update.

The proof also enables a disposable CIBA client and a local
authentication-device acknowledgment endpoint. It checks that the returned
`auth_req_id` is a compact JWE using the separate `11id` CIBA remote key,
polling decrypts it to `authorization_pending`, the device callback approves
the request, and Keycloak issues independently verified tokens for the
expected user. The CIBA key rotates while the old request is pending; polling
still completes and a new request uses the new version. Revoking only the
CIBA token then denies a new request.
The device callback is a disposable simulator, not a physical device test.

This local proof does not qualify the installed stack. RSA-OAEP and other AES
flows may still fail closed. Full Keycloak session and signer rotation,
exact-image deployment, broad provider controls, and production cutover
remain. Do not publish this
image as fully KMS-only until those paths pass with the exact artifact and
database gate.


## Organization-managed authentication

The managed authentication source registers `marty-flow-admission` and
`marty-flow-completion`, the conditional `marty-flow-native-method`, and the
required-action gate `marty-flow-required`. They reuse Keycloak's OIDC
broker/issuer and native credential/passkey authentication. The narrow bridge
calls the private Flow authority over HTTPS with its existing workload trust
root and a dedicated file-backed service token.

Production compilation of all 23 Java sources, including the managed issuer and
credential-method additions below, and provider JAR packaging passed against
pinned Keycloak 26.8.0. The build used Maven 3.9.11 and Temurin JDK 21.0.9+10 from the
pinned build image, targeting Java release 17. Test compilation and execution
were skipped. Tests, runtime and installed journeys, and full Keycloak image
qualification remain pending. See the
[integration build record](../../docs/managed-authentication-integration.md)
for toolchain provenance, artifact details and remaining work.

The required first-broker flow denies unlinked users; it never creates an account or links by email. The managed browser and post-broker executions bind authentication to an approved organization Flow. The final required-action gate revalidates that completed Flow, current binding and membership after other required actions and before issuance. See [managed OIDC migration](../../docs/managed-oidc-migration.md) for exact realm/client configuration, bootstrap and transport.

These additions do not qualify a live installed browser/broker journey or change this image's pinned, unshipped KMS qualification status.

### Issuer code-exchange and refresh source

The source registers the `marty-flow-issuer` client-policy
executor. The managed realm's exact `marty-managed-issuer` profile and enabled
`STRICT` policy use one native `any-client` condition. Setup preserves unrelated
policies and reads back both collections before selecting managed sign-in;
its offline JSON helper reuses this image's existing Java/Jackson dependencies.

Code exchange asks Flow to authorize the completed, still-unexpired base
authentication before the initial token response. Refresh requires its exact
durable grant, current selection and canonical membership; the original
challenge expiry is historical. Keycloak remains the code/refresh-token
validator and token signer. RP credential/approval composition is separate.
Human offline and unsupported grants are refused; actual machine grant events,
logout and revocation retain their existing boundaries.

Realm policy administration is trusted: removing/disabling the whole policy
prevents refresh-event invocation, even though browser gates reject missing
policy on new login. This is not removal-resistant enforcement. See the
[issuer source contract](../../docs/managed-authentication-issuer-enforcement.md)
for the exact private APIs, nonce/session ownership and deferred qualification.
Production Java compilation and provider JAR packaging passed; token-exchange
and refresh runtime qualification, tests, full-image qualification and installed
acceptance remain pending. No image promotion was performed.

### Binding-selected issuer credential method source

The source adds `oidc.credential_method` for registered
Keycloak bindings, a private parent-bound canonical OID4VP child and a native
Keycloak QR/wallet challenge with explicit continue/cancel form actions. The
saved Presentation Policy determines accepted Open Badge credentials and
issuer trust. Consumption resolves only an existing enabled non-machine
Keycloak account by exact subject; no account is created or linked by email.

The `marty-flow-native-method` condition uses consumed evidence in the frozen
authentication session to select the credential method. Setup constructs
`marty-managed-browser-v3` with a conditional `marty-managed-native-v3` subflow
and an owned copy of the built-in browser graph. It preserves the previous
wrappers and built-in browser and selects v3 after the policy and execution
readbacks pass. Ordinary credential login and RP
credential/approval composition remain independent. See the
[credential-method source and migration contract](../../docs/managed-keycloak-credential-method.md).
Production Java compilation and provider JAR packaging cover these additions.
Wallet/browser runtime and installed journeys remain unqualified; the image's
existing qualification status is unchanged.
