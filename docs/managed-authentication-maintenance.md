# Managed authentication protocol ownership and maintenance

**Merged to main. Installed provider qualification remains open.**
[The integration record](managed-authentication-integration.md) tracks the
subsequent generation/build results and main integration. This M7 continuation follows
`e62e3ecdf5f8f2b9a681c031959cbd02c5e8ce4c`. It compares the responsibilities of
the already pinned protocol libraries with the Auth adapter, replaces manual
authorization parameter assembly with the existing OAuth SDK, and consolidates
shared configuration rules. The original source checkpoint ran no builds or
tests; the later integration results do not establish runtime or CI qualification.

## Pinned implementation coverage

The [workspace manifest](../rust/Cargo.toml) retains `oauth2 = 5.0.0` and Marty
Core revision `802482cebf6be568db7363b7e72e5d1936c6f25d`. This source change adds
no dependency, changes no pin, and introduces no replacement token parser or
credential verifier. The comparison is bounded to these existing owners and
the adapter behavior recorded below.

| Responsibility | Owner and source contract |
| --- | --- |
| PKCE and authorization-code URL | The pinned `oauth2` SDK generates the S256 pair and receives its typed challenge in `set_pkce_challenge`. Its authorization builder encodes response type, client, state, callback and scopes. Auth supplies the frozen values and its controlled OIDC extensions. |
| Authorization-code exchange | The same SDK builds client authentication and the verifier-bearing token request and parses the token response. Auth retains its bounded HTTP adapter and requires a nonempty bearer access token and ID token before proof can complete. |
| Signed ID-token validation | Marty Core's canonical `validate_id_token` validates the original token against the selected issuer, audience, allowed algorithms, nonce, time policy and access-token hash where applicable. Auth does not decode the token through a second verifier. |
| Deployment and endpoint selection | The existing registration and Flow binding remain authoritative. Shared service-contracts helpers define structural HTTPS endpoint rules, the exact nine supported signing algorithms and application identifiers; callers retain their input limits and exact issuer/origin/path comparisons. |
| Discovery and HTTP limits | Auth retains registered-issuer equality, required discovery capabilities, endpoint origin constraints, Keycloak internal/public mapping, redirect refusal, response-size limits and transport timeouts. A library request builder does not establish these deployment decisions. |
| JWKS lifecycle and preflight | Auth retains the per-provider cache; token validation permits one forced reload only after canonical `KeyNotFound`. Metadata preflight retains unique key IDs, public-material checks and the explicit algorithm/key-type/curve matrix alongside Core's public signing-key validation. |
| Application authentication | The shared proof helper checks identity coherence and requested freshness. Flow admission/receipt consumption, native-proof consumption and revocation, current membership, management permissions and session creation remain their existing owners' decisions. |

The pinned OAuth APIs are documented in
[`code.rs`](https://github.com/ramosbugs/oauth2-rs/blob/5.0.0/src/code.rs),
[`client.rs`](https://github.com/ramosbugs/oauth2-rs/blob/5.0.0/src/client.rs) and
[`types.rs`](https://github.com/ramosbugs/oauth2-rs/blob/5.0.0/src/types.rs).
Canonical token and key handling are in the pinned Core
[`oidc.rs`](https://github.com/ElevenID/marty-core/blob/802482cebf6be568db7363b7e72e5d1936c6f25d/marty-oid4vci/src/oidc.rs)
and
[`jose.rs`](https://github.com/ElevenID/marty-core/blob/802482cebf6be568db7363b7e72e5d1936c6f25d/marty-oid4vci/src/jose.rs).
Local integration is in [Auth's adapter](../rust/services/auth/src/oidc.rs)
and [shared login/ownership proof](../rust/services/auth/src/oidc_proof.rs).

## Typed authorization construction

`PkcePair` retains the SDK's `PkceCodeChallenge`, and the transient
`OidcAuthorizationRequest` passes that value directly to the SDK authorization
builder. The method remains S256. The verifier stays in the existing server-side
state and is supplied only at code exchange; it is not an authorization URL
parameter. Both login and account-ownership challenges use this construction.

This follows the pinned SDK's contract: RFC 6749 and RFC 7636 parameters belong
to its typed setters. Auth therefore does not reconstruct a typed PKCE challenge
from arbitrary serialized data or send PKCE through `add_extra_param`. The
controlled OIDC parameters `nonce`, `prompt`, `max_age` and `ui_locales` remain
extensions, with their existing validation and freshness policy. Keycloak's
passkey enrollment action retains its existing provider-specific parameters.

`PkcePair` and `OidcAuthorizationRequest` are transient, non-serialized Rust
types. Rust callers constructing them now supply `oauth2::PkceCodeChallenge`.
Persisted `PkceState`, the verifier representation, HTTP/protobuf contracts,
registered callback strings, and consumed-state behavior are unchanged. Typed
`RedirectUrl` construction rejects malformed internal callback overrides with
the existing `invalid_oidc_configuration` error class. OAuth URL encoding is
delegated to the existing SDK; this is not evidence that an installed provider
journey has passed.

## Shared policy consolidation

The existing
[provider registry contract](../rust/crates/service-contracts/src/oidc_provider_registry.rs)
now exports `OIDC_SIGNING_ALGORITHMS` and `valid_https_endpoint`. The algorithm
set remains `ES256`, `ES384`, `EdDSA`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`
and `PS512`. This is the supported set; each registration still selects its own
allowed subset and adapter-specific capabilities.

The structural URL helper requires HTTPS, a concrete host without wildcards,
and absence of credentials, query and fragment. Registry and Flow keep their ASCII
and length requirements. Auth keeps its existing raw-input, whitespace and
control-character checks, error mapping, and registered-origin comparisons.
The helper does not normalize, discover, trust or authorize an issuer.
Flow's application identifier validation reuses the existing `valid_identifier`
implementation with the same visibility and character/length rules.

Credential files remain Auth-owned, with their existing absolute-path, regular
file, size and permission checks. Discovery, cache refresh and preflight policy
remain in the adapter because they carry application constraints beyond the
SDK request builder. In particular, Core's public-key construction helper is
not a substitute for the preflight algorithm/key-type/curve compatibility rule
when the JWK does not declare an algorithm.

## Deferred acceptance

This completes the bounded source ownership comparison and the consolidation
described above. It does not qualify new providers, change an issuer gate, or
close the [M1–M7 acceptance plan](managed-authentication-provider-portability.md).
Generated artifacts and exact-head build, protocol behavior, registration,
key-rotation and browser regression qualification remain deferred. No dependency
resolution, installed acceptance, performance result or runtime compatibility
claim follows from the source changes. Signed installer activation remains
gated. Follow the [qualification record](managed-authentication-qualification.md)
for the merged revision and remaining acceptance work.
