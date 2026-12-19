# OID4VCgo issuer interoperability

This pilot uses the existing Marty OpenBao extension on a **separate**
`oid4vci` mount. No changes to Transit, plugin code, verifier grants,
public routes or deployment configuration are needed to run the test.

Only trusted provisioning supplies the organization, slot and immutable
version. The plugin uses its existing opaque `oid4vp-haip-` key ID prefix.
The mount and exact grants keep issuer keys separate from the verifier.
A consumer needs only the following paths for its own version.

| Permission | Path |
| --- | --- |
| read | oid4vci/haip/keys/{tenant}/{slot}/versions/{version} |
| update | oid4vci/haip/decrypt/{tenant}/{slot}/{version} |

Provision a new slot and token for rotation. Publish the replacement,
drain pending requests, then retire the old grant. Neither the URL nor
the token comes from the wallet. Always use a trusted TLS origin, no
redirects, and finite SDK timeouts.

The issuer advertises ECDH-ES with A128GCM and A256GCM. Compression is
disabled because the provider must return authenticated bytes before
decompression. Only the original compact JWE crosses to OpenBao. The
issuer checks the response scope, size and authenticated plaintext
before parsing credential and deferred requests.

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
The test uses synthetic requests and two scoped consumer policies.
Latency numbers describe this loopback test only.

The isolated module pins fork draft [#3](https://github.com/ElevenID/OID4VCgo/pull/3)
by commit. Drop the replacement when the provider hook ships upstream.
This test does not authorize issuance, redeem a proof, or change any
production decisions.
