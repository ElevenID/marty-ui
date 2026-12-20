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
