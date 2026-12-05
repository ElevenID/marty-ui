# openidconnect 4.1.0: optional built-in cryptography

## Upstream provenance

- Package: `openidconnect` 4.1.0, MIT license; retain `LICENSE`.
- Published archive: <https://crates.io/api/v1/crates/openidconnect/4.1.0/download>
- Archive SHA-256: `df0d098a59353679624d406825940139e2b2d554a52b64c9fb1b1bc42a11fe5c`.
- The crates.io version metadata reports the same checksum.
- Published `.cargo_vcs_info.json` commit: `e20ddbb01ca68356f2979bc125f5613ab45b4e7e`.
- Upstream source: <https://github.com/ramosbugs/openidconnect-rs/tree/e20ddbb01ca68356f2979bc125f5613ab45b4e7e>.
- Upstream declared minimum Rust version: 1.88; the Marty prototype was checked with Rust 1.95.0.

`core-crypto.patch` contains the complete patch against the published archive.
Files other than those named in that patch are upstream copies. Package version
4.1.0 identifies the upstream base; this is a patched source distribution.

## Patch scope

Add one `core-crypto` feature, enabled by default to preserve upstream default
behavior. Six existing dependencies become optional and belong to that feature:
`dyn-clone`, `ed25519-dalek`, `hmac`, `p256`, `p384`, and `rsa`.

The same feature gates the built-in cryptographic implementation, built-in JWK
and signing-key types, aliases that depend on that JWK, and helpers used only by
the built-in backend. This includes the three concrete private signing-key APIs.
No cryptographic algorithm, request construction, response parsing, claim
validation, or error handling implementation is changed.

The three examples require `core-crypto` as well as `reqwest-blocking`, because
they use the built-in JWK and client aliases. Their default-feature behavior is
unchanged; disabling built-in cryptography skips these backend-specific examples.

With the feature disabled, the generic `Client`, `ProviderMetadata`, and
`JsonWebKey` interfaces remain available. The crypto-neutral Core enums,
`CoreTokenResponse`, and `CoreIdToken` remain available. `CoreClient`,
`CoreProviderMetadata`, `CoreJsonWebKey`, and the concrete signing-key types are
unavailable at compile time. The generic private-signing trait remains an
interface for caller-provided implementations; no built-in implementation is
available.

SHA-2 remains a normal dependency: protocol hashing, nonce handling, and optional
timing-resistant secret comparisons use it independently of the built-in key
backend.

## Marty integration contract

Depend on this source with `default-features = false`. Use the generic protocol
client with a key backend that always rejects cryptographic operations. Keep
Marty Core as the ID-token verifier. Capture the original `id_token` string from
the bounded token response before SDK parsing and pass that original string to
Marty Core. SDK token serialization can normalize noncanonical encodings; it is
not a general byte-preserving transport. Do not enable the upstream HTTP features;
use the existing bounded, redirect-disabled HTTP transport through an
`AsyncHttpClient` adapter.

The production dependency guard must reject `openidconnect`'s `core-crypto`
feature. Cargo features are additive across callers; disabling defaults on one
dependency declaration is not a global prohibition. Exclude the vendored crate
from the application workspace so workspace commands do not select its default
feature set as an independent member.

Do not call upstream discovery without preserving Marty's endpoint trust policy,
response bounds, and internal/external issuer mapping. This patch does not change
those application responsibilities or make missing discovery fields mandatory.

## Prototype validation

Executed successfully with Rust 1.95.0:

1. `cargo check --no-default-features --lib` on this crate.
2. A separate downstream crate depending on this crate with default features
   disabled compiled and passed two tests:
   - Authorization request construction preserves existing state, nonce, scopes,
     PKCE S256 challenge, and maximum authentication age.
   - Asynchronous code exchange encodes Basic client credentials according to
     OAuth, sends the PKCE verifier, and preserves the exact original signed ID
     token from Marty's existing public fixture.
3. The normal/build feature tree for this crate with default features disabled
   contains none of the six optional backend dependencies.

These checks cover the intended protocol-only integration. They are not a new
cryptographic audit, a full upstream conformance run, or proof of the complete
Marty application integration; the application's existing auth tests and
production dependency checks remain required.

The fixture test uses a canonical token and does not establish preservation of
arbitrary token encodings. The application must retain the original response
string separately, as described above, so serialization cannot change the input
to Marty's canonical validator.
