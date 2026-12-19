# Passive issuer and verifier comparison

This temporary pilot uses [OID4VCgo v0.104.0](https://gitlab.com/idfoundry/oid4vcgo/-/tree/v0.104.0)
(MIT) and its FAPIgo v0.93.0 dependency. The Go module and checksums
pin the released code. It needs no fork, network listener, OpenBao
token, signing key or database.

Both services require the Cargo feature `oid4vcgo-shadow` **and**
`MARTY_OID4VCGO_SHADOW=1` at startup. Neither is enabled by deployment
configuration. For an isolated test, build the executable with
`go build -mod=readonly -o marty-oid4vcgo-shadow .` and place it beside
each feature-enabled service in a trusted read-only directory. Restart
without the environment flag to stop observation.

| Service | Sample after successful Marty processing | What is measured |
| --- | --- | --- |
| Issuance | Published default tenant metadata after template and proof policy resolution | OID4VCI decode and re-encode. Mixed documents receive a distinct label. |
| Flow | Frozen DCQL after standard request construction and progress recording | DCQL validation and re-encoding for SD-JWT VC and mdoc only. |

A `*_match` label means the complete JSON survived the typed round trip.
Whitespace and object order are ignored. Array order, number spelling,
empty objects and field presence matter. A `*_changed` label includes
dropped or normalized fields. Mixed issuer documents append `_mixed`
and remain outside the initial scope. The released library drops the W3C
`credential_definition` members in the public fixture. The regression
test checks both the known difference and the remaining fields.

Each service writes to its own local child through stdin. It sends no
HTTP headers, wallet proofs, signed request objects, presentation
responses or flow records. The child inherits no service environment.
Treat it as trusted because it sees public issuer URLs and query
structure. Its output contains only fixed labels. Queries with claim
value filters, SIOP, Lissi and nondefault issuer variants are skipped.
The queue holds 16 frames of at most 32 KiB. Oversize, busy or offline
samples may be lost. Restart the service to retry a failed child.

Run `bash check.sh` here with Go 1.27.5 and Rust 1.95 or newer. It checks
the real Rust transport in isolation, the Go parsers, an existing Marty
discovery fixture and the subprocess pipe. With workspace dependencies
available, also run from the rust directory.

```sh
go build -C ../integrations/oid4vcgo-shadow -mod=readonly -o ../../rust/target/debug/deps/marty-oid4vcgo-shadow .
MARTY_OID4VCGO_SHADOW=1 cargo test --locked -p marty-flow -p marty-issuance-service \
  --features marty-flow/oid4vcgo-shadow,marty-issuance-service/oid4vcgo-shadow \
  --test verification_http_behavior --test verification_request_behavior \
  --test verification_start_behavior --test verification_submission_behavior --test http_behavior
```

A matching document or query says nothing about authorization,
proof validity, replay resistance or disclosure equivalence. Do not
infer coverage from counts. Keep all current routing and decisions
with Marty. Remove the observer after comparing controlled end-to-end
cases and deciding whether to adopt or drop the candidate.
