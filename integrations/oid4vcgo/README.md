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

For a verifier, resolve `ResponseKey` from trusted request state, publish
the public JWK and retain the version with the frozen DCQL query. `Parse`
checks the envelope and key ID before the remote call and uses OID4VCgo
to parse the authenticated response against the query. The fixture uses
an opaque presentation. Matching state, verifying signatures and nonce,
checking disclosure and consuming the transaction still belong to the
verification flow.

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

The isolated module pins [fork #6](https://github.com/ElevenID/OID4VCgo/pull/6)
on top of [#3](https://github.com/ElevenID/OID4VCgo/pull/3) by commit.
Drop the replacement when both provider hooks ship upstream.
This test does not authorize issuance, redeem a proof, or change any
production decisions.
