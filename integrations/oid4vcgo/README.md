# OID4VCgo issuer and verifier interoperability

This pilot uses the existing Marty OpenBao extension on separate
`oid4vci` and `didcomm` mounts. The tests provision both on a disposable
server. Production grants, Transit and plugin code stay unchanged.

Only trusted provisioning supplies the organization, slot and immutable
version. The plugin uses its existing opaque `oid4vp-haip-` key ID prefix.
The mount and exact grants keep issuer keys separate from the verifier.
An issuer receives the first two permissions for one version. A verifier
receives only the last two. Never grant both roles to one token.

| Permission | Path |
| --- | --- |
| read | oid4vci/haip/keys/{tenant}/{slot}/versions/{version} |
| update | oid4vci/haip/decrypt/{tenant}/{slot}/{version} |
| read | didcomm/haip/keys/{tenant}/{flow}/versions/{version} |
| update | didcomm/haip/decrypt/{tenant}/{flow}/{version} |

Provision a new slot and token for rotation. Publish the replacement,
drain pending requests, then retire the old grant. Neither the URL nor
the token comes from the wallet. Always use a trusted TLS origin, no
redirects, and finite SDK timeouts.

The issuer advertises ECDH-ES with A128GCM and A256GCM. Compression is
disabled because the provider must return authenticated bytes before
decompression. Only the original compact JWE crosses to OpenBao. The
issuer checks the response scope, size and authenticated plaintext
before parsing credential and deferred requests.

For a verifier, resolve `ResponseKey` from trusted request state. Publish
the public key and key ID with the signed request and retain the version
with the frozen DCQL query. `Parse` checks the envelope and key ID before
the remote call and parses the authenticated response against that query.
It does not verify credentials or consume a transaction.

The test uses OID4VCgo’s direct request builders and wallet APIs for both
redirect and DC API with A128GCM and A256GCM. The Rust request tests and
Go wallet share the mdoc entry in the [Flow contract](../../contracts/flow-request-object-behavior.json).
The wallet checks that it reads both issuer and device ES256 restrictions
as COSE algorithm -7 before presenting the requested field. The DC API A256GCM
case uses 610 KiB of synthetic portrait bytes to exercise a compact
response larger than 1 MiB. The other baseline cases disclose the given
name. The additional decision cases disclose only `age_over_18`.
The verifier checks state, issuer trust, revocation, device binding,
nonce and disclosure. Negative cases cover an unrequested credential,
wrong nonce, revoked document signer, unexpected DC API origin, retired
access and service outage. The test CA and wallet device keys stay local.
The response private key stays in the OpenBao plugin.

## Signing keys

The controller provisions three non-exportable P-256 Transit keys on the
disposable server. It binds each approved public key to a test certificate
and gives each signer update access only to its own path.

| Purpose | Transit signing path |
| --- | --- |
| mDL issuer | `transit/sign/cred-dsc-{tenant UUIDv5}-pilot` |
| Status list | `transit/sign/status-{tenant UUIDv5}-pilot` |
| Verifier request | `transit/sign/oid4vp-verifier-{tenant UUIDv5}-pilot` |

OID4VCgo accepts the fork's `openbao.NewES256Signer` directly as a
`crypto.Signer`. For registered requests Go JOSE wraps that signer and
the controller checks the signed input against Flow's original bytes.
The fork's separate Transit tests exercise FAPIgo's `NewKeyManagerFromSigners`
and record sealing. Marty still owns the pre-authorized token and flow state.
Registered exchanges use the Signing Keys profile store in disposable Redis.
The controller seeds two organization-managed profiles. Signing Keys resolves
the active profile and checks the key purpose, tenant, format and service.
A read-only client checks the selected Transit version and public JWK against
the test certificate before the controller uses its separate signing grant.
Revoking the issuer profile after reservation makes the credential route
return HTTP 503. The transaction stays authorized with no credential or
signing call. The controller stops the listener and starts a fresh Rust
process with the existing PostgreSQL transaction. An active replacement
under the same profile ID also returns 503. After the controller restores
the approved profile, another fresh process accepts the original proof and
nonce. The controller obtains a new sign-only client for the pinned version.
A replay must return the same credential and notification without signing again.

Issuance now reserves the approved public key, verification method, key reference
and Transit version in its owned transaction column before releasing the offer.
Idempotent recovery retains the original binding. Both resolution and signing
revalidate the active organization profile and the pinned version; the binding
is not a second authorization authority.
The controller passes the disposable database encryption key over stdin.
A separate OpenBao client logs in with a one-use AppRole SecretID. The workload
policy restricts signing to the document key and approved version. The test
requires the token to stop working after one signature. Role setup and SecretID
delivery still belong to the disposable controller. There is no pilot approval
table. The native signing service uses the existing payload-bound grants.

In the first registered case per transport, both keys rotate while the
offer is pending. That case retains version 1. Subsequent cases use version 2.
The controller still provisions the keys, grants and profiles for these tests.

## Reproduce

Run from this directory with Go 1.27.5 and OpenBao 2.7.4 on PATH.

```sh
go mod download
go mod verify
go vet -mod=readonly -tags=openbao_live ./...
bash live.sh
```

The script builds the existing extension in a temporary directory,
discards inherited settings, and starts an isolated in-memory TLS
server on loopback. The plugin process requires local Unix sockets.
The test uses synthetic requests and separate scoped policies.
Latency numbers describe this loopback test only.

The isolated module pins an [integration commit](https://github.com/ElevenID/OID4VCgo/commit/6ceb327481675bf6eb28ea197c750fce9ac574a8)
combining fork PRs [#1](https://github.com/ElevenID/OID4VCgo/pull/1),
[#2](https://github.com/ElevenID/OID4VCgo/pull/2),
[#3](https://github.com/ElevenID/OID4VCgo/pull/3),
[#4](https://github.com/ElevenID/OID4VCgo/pull/4),
[#6](https://github.com/ElevenID/OID4VCgo/pull/6),
[#7](https://github.com/ElevenID/OID4VCgo/pull/7),
[#8](https://github.com/ElevenID/OID4VCgo/pull/8) and
[#9](https://github.com/ElevenID/OID4VCgo/pull/9).
Remove the replacement once these APIs ship upstream.

By default the pilot calls the plugin directly. The gateway job below
also exercises the Marty signing service.

## Gateway and storage checks

The additional `gateway` job builds the existing Rust Flow acceptance
target with its locked dependencies. To run it on a development host with
Docker and Python 3, first build that target in the Rust workspace and supply the
absolute path to its test executable here.

```sh
bash live.sh "$ACCEPTANCE_EXECUTABLE"
```

The harness starts a private PostgreSQL container and a disposable TLS
OpenBao server. Each response goes through the real gateway router, Flow,
the HTTP signing client and the signing service. A test observer returns the
bytes Flow received to the Go verifier in a private temporary directory.
The gateway response never includes the plaintext. There is no direct
decryption fallback in this verification step.

The four baseline cases use synthetic flow records. A pending request with different
redirect state or a different expected DC API origin must reject the
wallet response. A cancelled request must stop before the signing call.
Both cases must preserve the stored flow and leave nonce and callback
tables empty for that transaction. For a completed flow, a conflicting
submission returns 409. A matching retry preserves the existing outcome
(already processed on redirect, completed on DC API). These four baseline
cases use prepared terminal records only for replay.

## Fresh age decisions

Each transport and encryption size gets two additional signed documents
with opposite age claims. Each starts with a separate key, scope, nonce
and pending PostgreSQL row with no result. A private Unix socket inside
the test directory connects the Flow policy adapter to the Go verifier.
Go checks the original signed request parameters, response key, state,
document trust anchor, device proof and exact disclosure. It returns one
authenticated boolean. The native Marty policy requires that value to be true.

The first verification uses a CRL listing the signer as revoked. It must
leave the row unchanged with no nonce or callback. Redirect also tests a
conflict between the outer form and the encrypted state. A fixture row
then occupies the callback slot. The valid submission must return HTTP
503 and roll back both the nonce consumption and flow update. Once the
slot is clear, the repository must commit an allow or deny decision,
one nonce consumption and one pending callback. The test validates the
receipt against both the stored result and the callback, then retries the
submission and compares all three rows.

Only then does Flow dispatch the saved event to an organization-registered
loopback listener. Before the wallet decision the harness saves a pending
login with a fixture application binding and the frozen policy revision.
Auth's callback application verifies the receipt, timestamp and signature.
An age-only allow lacks a managed subject and must fail login without a
member lookup. A deny also fails login. The receiver returns HTTP 503 after
committing that result. Auth recognizes redelivery, and a simulated clock
advance confirms claim expiry. The delivered row must clear the destination
and payload, and a third poll must find no work. Registered age checks
cannot be loaded as delegated challenges before or after completion.

These eight callback cases deliberately use a prepared request, a fixture
policy and a fixture trust profile. The signer CRL covers the certificate
only. They exercise the atomic outbox separately from registered starts.

## Registered organization flows

Eight registered exchanges start with Marty's InitiationService and an active
fixture template. A second initiation with the same key recovers the same
PostgreSQL transaction and grant. OID4VCgo resolves the projected inline offer,
checks the issuer and mDL configuration, then uses the advertised grant.
The Go wallet calls Marty's token, nonce and credential
HTTP handlers on loopback. It checks the single-use grant, no-store nonce
response and agreement between both deliveries and the committed row.
The wallet signs the proof with its device key. Issuance verifies that proof
and passes the verified holder key and approved claims to the Go document builder
backed by Transit. The wallet checks and presents the credential returned after
commit. A retry returns the same credential and notification ID without
another signature. Tenant and template lookup and document assembly use
test adapters. Issuance reserves a status index over authenticated HTTP.

The cases publish and activate a verification definition, register it
and start it through Flow. The publisher and operator have separate fixture
permissions. The tests check tenant scope, role separation, idempotent start
and a changed rule at start, request retrieval and submission. Gateway
delivers Flow's signed request directly to the wallet. Both age outcomes
run with signed GET, POST with wallet nonce and signed DC API. The wallet
selects A256GCM and checks the persisted DCQL query, claim selection,
retention, nonce, client and response key. The Transit request signer
signs Flow's exact input. The response private key stays in OpenBao.

Two cases suspend the trust profile after delivery of the signed request.
Both redirect and DC API must reject the pending submission before evaluation,
with the original flow intact and no nonce consumption or callback.

The remaining six cases run Presentation Policy evaluation over gRPC.
The Flow client and Policy server have separate non-exportable Transit
identities from the existing disposable workload fixture. The test checks
service authentication, saves the rule in PostgreSQL, and uses Policy's
native control plane, certificate policy and mdoc verifier. The verifier
receives Flow's original presentation. The Go result
is an independent comparison and supplies no claims to the service.

Policy reads credential status through the Issuance HTTP router and
tenant-scoped PostgreSQL repository. Issuance derives and stores the
status reference at commit. Missing management credentials
and a different tenant must fail. A simulated first outage leaves the flow
pending. An active retry commits a decision, receipt and exactly one nonce.
Registered starts have no callback target.

After completion Issuance suspends and then revokes the same row. Policy
must deny the original presentation after each transition without verified
claims or changes to the committed flow. The Revocation Profile service uses
PostgreSQL for reservations and Redis for token status lists. The test
checks the allocated index and public HTTP JSON against the stored list
at issuance (0), suspension (2) and revocation (1). It also checks each
transition through an authenticated loopback Issuance gRPC subscriber for
the same tenant, template, credential and transaction. Anonymous subscription
fails. After each disconnect the client subscribes again and reconciles
current status through GetCredentialStatus. Historical replay remains untested.

An independent OID4VCgo consumer checks the same reserved index at all three
states. The harness signs the published list as a CWT under a dedicated
Transit key. A disposable HTTPS mirror serves the token. The consumer pins
the status key, checks the canonical subject and expiry, and rejects the
document key, a different subject and stale evidence. This is a parallel
interoperability check. Policy still uses the issuer-bound mDL reference.

For registered DC API the test controller uses the pinned OID4VCgo
handover builder with the frozen nonce, expected origin and published
response key before presenting the request to the wallet. Flow builds its own
transcript for signed, encrypted single-mDL DCQL requests and checks the
browser origin against the request. Policy receives the signed client as
its audience. Flow retains the origin audience in the committed record.
The harness compares the transcript with Go byte for byte and passes
Flow's unchanged request to Policy. Changing only the origin must deny
without claims or a status lookup.

Trust Profile and Credential Template serve their internal HTTP routes
from migrated PostgreSQL stores. Flow's catalog adapter reads those same
records. The checks reject a foreign organization, observe template
deprecation and reject a suspended profile after completion. The test
seeds the records and uses fixtures for membership, publisher credentials
and wallet format discovery. Production trust discovery, independent
third-party publishers, delegated use and external wallets remain untested.
No production traffic or key material is used.

## Compatibility limits

The pilot requires the exact published key ID before opening a response.
It checks absent and different IDs with independently encrypted wallet
messages. Wallets that omit the ID are outside this profile. A failed
Go parse ends the operation. There is no fallback to a second verifier. Redirect accepts outer-only state and requires
equal values when both layers provide state.

Gateway registers the Flow browser submission as a POST-only
route for a UUID instance. It requires a single configured Origin,
uses explicit preflight headers and keeps identity headers out of the
upstream request. Flow rejects conflicting browser and payload origins
before opening the response. The gateway limits the entire HTTP body
to 2 MiB. This pilot opts into a 2 MiB compact limit for the remote
OID4VCgo opener. Local and default limits remain 1 MiB. Flow allows
base64url and JSON overhead only on the signing service HAIP decrypt
response. Decoded plaintext is still limited to 1 MiB and visitor session
controls to 4 KiB.


### Managed SD-JWT and certificate-bearing mdoc issuance

The installed `marty-oid4vcgo-issuer` worker is the sole assembly engine for
ES256, ES384, EdDSA, RS256/384/512 and PS256/384/512 SD-JWT (both wire types) and certificate-bearing ES256/ES384 mdoc
with P-256 device keys and nonempty claims. Native
Issuance owns the reserved credential ID, exact issuer key version, authorization,
status, holder proof, payload-bound grant, and credential commit. OID4VCgo owns
the credential encoding and verifies the returned signature. The child has no
network listener, database, private key, token or grant minter. It uses one
bounded request, one raw signing input, one signature and one credential.
The native caller never retries a selected operation with another engine.

The same checksum-pinned worker is packaged into full, dedicated Issuance and
acceptance images, including shared cold builds. Local prepared images require
the separately compiled worker alongside Rust binaries:

```sh
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o marty-oid4vcgo-issuer ./cmd/issuer
```

Managed ES256 and ES384 mdoc offers and managed SD-JWT offers without a persisted key binding must be reissued.
Never attach the currently active key to an old offer. Missing certificates,
device keys and empty mdoc element sets are rejected before signing. The issuer curve is independent of the P-256 device key. External providers
use their resolved DID verification method and public key. The worker's RSA capabilities do not expand template or provider policy.
The existing managed issuer registry admits RS256 only among RSA algorithms.
RSA issuance requires at least 2048 bits. PSS uses a salt
the length of the selected digest. This change leaves the verifier and
wallet algorithm lists unchanged. Unsupported algorithms fail before signing. Rollback is a deployment rollback to the previous qualified
release, not a second assembly attempt. The native worker integration gate
checks the exact signed request, version-bound HTTP grant and independently
verified output for both formats. The live wallet/transaction gate separately
checks real OpenBao custody and commit. The existing scoped OpenBao recovery tests now exercise both workers with version-pinned, non-exportable Transit keys instead of their superseded native assembly tests; the mdoc DSC is issued over the real remote public key.

### Production encrypted response transport

Flow uses the packaged OID4VCgo worker in `--open-haip-response` mode for both encrypted response routes. The worker validates the negotiated HAIP envelope before asking Flow to open the exact compact JWE through the tenant/flow/version-scoped Signing Keys provider. The same worker validates the authenticated JSON object, including duplicate member rejection. It has no network credentials, keys, tenant selector, or policy authority. Flow retains the exact authenticated bytes, state, origin, nonce, frozen query, and lifecycle checks. Presentation Policy applies trust, status, delegation and policy constraints.

### Frozen HAIP credential proofs

Policy submits the original DCQL query, verifier binding and presented tokens
to the worker. Single mdocs and credential sets use the same OID4VCgo
verification and issuer authorization logic. Each mdoc can have CA roots,
exact signer pins or both. A pin must match the signer certificate and the
selected query. Only a CA path can satisfy a query's CA restriction. Invalid
trust material rejects the request even if another source could match.
Core retains the governed certificate, revocation and freshness decisions.

Single mdocs and aggregates use one private worker command and item schema.
The worker enforces distinct replies and size limits. A saved credential set
keeps the aggregate limits even when the wallet selects one presentation.
For a group requiring k alternatives, Flow offers every minimal k-member
combination. The combined option limit is 64. Policy checks
the selected credentials against the saved requirements and rejects discarded
presentations.

### Provisioning mdoc certificate revocation evidence

Mount a read-only JSON file in the Presentation Policy service and set
`PRESENTATION_POLICY_CERTIFICATE_REVOCATION_FILE` to its path. Each entry
belongs to one organization and one TrustProfile. The arrays contain
standard base64 encodings of DER CRLs and OCSP responses. Replace the
example IDs and placeholders before use.

```json
[
  {
    "organization_id": "00000000-0000-0000-0000-000000000001",
    "trust_profile_id": "00000000-0000-0000-0000-000000000002",
    "crls": ["<base64 DER CRL>"],
    "ocsp_responses": ["<base64 DER OCSP response>"]
  }
]
```

Omit unused arrays. An entry needs at least one object. The service rejects
malformed or duplicate scopes on startup. The limits are 8 MiB per file,
1,024 scopes, 32 objects per method per scope and 2 MiB per decoded object.

Only methods enabled by the TrustProfile participate. HARD_FAIL requires
evidence for every enabled certificate method. Core checks issuer signatures,
certificate identity and freshness at verification time. SOFT_FAIL allows
unavailable observations with a warning. Authenticated revocation still
denies the presentation. SKIP ignores this file for that profile. Credential
status from the MSO and managed issuer follows its own policy.

Provision refreshed evidence before expiry and restart all Policy replicas
with the same file. Changes to applicable evidence change the frozen material
digest, so start a new Flow session if the binding changed. The service does
not fetch certificate evidence from wallet-provided endpoints.

For an operator-managed Compose stack, append
`-f deploy-config/compose/policy-revocation.yml` to the existing Compose file
list. Set both variables in the invoking shell before rendering the stack.

```sh
export MARTY_POLICY_REVOCATION_SOURCE="$PWD/evidence.json"
export MARTY_POLICY_REVOCATION_SHA256="$(sha256sum "$MARTY_POLICY_REVOCATION_SOURCE" | cut -d ' ' -f 1)"
```

Keep the file readable by the Policy container user. Recreate
`presentation-policy` with the updated pair on rotation. The overlay is
for direct Compose use. For a fresh managed installation, use the
[installer settings](../../docs/compose-installer.md#policy-certificate-revocation-evidence)
to import an immutable snapshot of up to 64 KiB.
For Kubernetes use the [Helm instructions](../../deploy/helm/marty/README.md#optional-certificate-revocation-evidence).

All three deployment paths set `PRESENTATION_POLICY_CERTIFICATE_REVOCATION_SHA256`
to the lowercase hex digest of the exact mounted bytes. Direct file-only
configurations remain supported. A digest without a file, a changed byte
or malformed evidence fails startup. Core still verifies signatures,
freshness and issuer scope before applying any revocation decision.
