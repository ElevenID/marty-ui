# OID4VCgo issuer and verifier interoperability

This pilot uses the existing Marty OpenBao extension on separate
`oid4vci` and `didcomm` mounts. The tests provision both on a disposable
server. Production grants, Transit, public routes and plugin code stay
unchanged.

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
redirect and DC API with A128GCM and A256GCM. The wallet verifies the
request, then presents only the requested given name from a synthetic
mDL. The verifier checks state, issuer trust, revocation, device binding,
nonce and disclosure. Negative cases cover an unrequested credential,
wrong nonce, revoked document signer, unexpected DC API origin, retired
access and service outage. Only test issuer, device and request signing
keys are local. The response private key stays in OpenBao.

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

The isolated module pins an [integration commit](https://github.com/ElevenID/OID4VCgo/commit/e2524e46bd335070f441e0cbe414a075ca465057)
combining fork PRs [#3](https://github.com/ElevenID/OID4VCgo/pull/3),
[#4](https://github.com/ElevenID/OID4VCgo/pull/4),
[#6](https://github.com/ElevenID/OID4VCgo/pull/6) and
[#7](https://github.com/ElevenID/OID4VCgo/pull/7).
Remove the replacement once these APIs ship upstream.

This pilot calls the plugin directly. Production still needs the Marty
signing service, tenant and policy checks, and atomic transaction
consumption. The test neither authorizes issuance nor changes live routes.

## Gateway replay acceptance

The additional `gateway` job builds the existing Rust Flow acceptance
target with its locked dependencies. To run it on a development host with
Docker, first build that target in the Rust workspace and supply the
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

The database contains synthetic completed flows. A conflicting submission
must return 409. A matching retry must preserve the existing response for
its transport (already processed on redirect, completed on DC API).
This test covers replay handling and the custody path. It does not establish
a new authorization decision or exercise production traffic.

The draft registers the existing Flow browser submission as a POST-only
Gateway route for a UUID instance. It requires a single configured Origin,
uses explicit preflight headers and keeps identity headers out of the
upstream request. Flow rejects conflicting browser and payload origins
before opening the response. The 2 MiB HTTP body ceiling is independent
of the OID4VCgo 1 MiB compact-response ceiling. The 4 KiB limit for visitor
session controls stays unchanged.
