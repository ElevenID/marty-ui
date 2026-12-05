# OpenID Connect client ownership

The Rust auth service uses `openidconnect` 4.1.0 for authorization request
serialization, authorization-code exchange, OAuth client authentication,
token-response parsing and RP-initiated logout parameters. These calls remain
behind the existing `OidcProvider` port; gateway routes and session storage do
not change.

## Library boundary

`rust/services/auth/src/oidc/protocol.rs` constructs the generic SDK client with
an empty key set and an unavailable key backend. The backend rejects every
verification and token-hash operation. It cannot retain provider key material
or implement local signing. The SDK parses the token response but does not
authenticate a principal. The transport retains the original ID-token string
before SDK parsing and passes those exact bytes to the existing Marty Core
verifier. It does not reserialize the SDK token: upstream accepts some
noncanonical signature encodings that its serializer would normalize, hiding
the malformed input from Marty's strict canonical decoder.

The application continues to own:

- Exact external issuer matching, trusted endpoint origins and rejection of
  prepopulated authentication parameters before credentials are transmitted.
- Managed Keycloak internal/external endpoint mapping and registration/passkey
  extensions, plus native Supabase session cleanup.
- Bounded discovery, JWKS, token and UserInfo responses; a 30-second request
  timeout; and refusal to follow HTTP redirects.
- Public-key preflight, the configured signing-algorithm policy, canonical
  ID-token verification, and one JWKS refresh only for a missing signing key.
- Persisted state/nonce/PKCE ownership, authentication freshness, verified-email
  admission, UserInfo subject/email binding and restricted profile merging.

Discovery intentionally keeps its current compatibility policy. In particular,
the integration does not make `subject_types_supported` or an omitted
`id_token_signing_alg_values_supported` field newly mandatory, and advertised
scopes do not become a client scope allowlist.

The SDK builds the authorization-code POST, including RFC 6749 form encoding
of individual Basic-auth credentials. `OidcHttpClient::request` executes the
generated `http::Request<Vec<u8>>` using the existing reqwest 0.13 client and
returns a bounded response to the SDK. Its built-in HTTP clients are disabled.

## Token response compatibility

Successful token exchanges require HTTP 200, a JSON-compatible Content-Type when
supplied, a nonempty `access_token` and a standard
`token_type` of `Bearer` (case insensitive). A present ID token must be
syntactically parseable as an OIDC JWT, including well-typed standard claims.
Missing ID/refresh tokens remain optional
at this port; the existing login application still requires an ID token before
establishing a session.

This is intentionally stricter than the previous permissive JSON extraction,
which accepted a missing token type and returned malformed ID-token strings for
later rejection. Provider fixtures now contain standard token responses and
existing signed public ID tokens. The subsequent canonical issuer, audience,
nonce, time, signature, authorized-party and access-token-hash checks remain
mandatory and unchanged.

SDK parser errors and OAuth error responses are mapped to a static
`invalid_oidc_token_response` error. Provider-controlled bodies and
`error_description` values are not interpolated into errors or logs. Transport
errors retain their established error codes and redact request URLs/bodies.

## Dependency maintenance

The published SDK always enables its built-in cryptographic implementations,
even with its default HTTP features disabled. Those implementations reintroduce
software-signing features prohibited by Marty's production dependency guard.

`rust/vendor/openidconnect` therefore carries the published MIT-licensed source
and a seven-file feature-gating patch. The patch adds `core-crypto`, enabled by
default upstream, and makes its six backend dependencies and corresponding
built-in types optional. Marty disables defaults and explicitly rejects
`core-crypto` in the existing production feature-tree guard. The vendored package
is excluded from workspace membership to prevent workspace commands from
selecting its default backend independently.

The original archive checksum, published Git revision and complete patch are in
`rust/vendor/openidconnect/MARTY_PATCHES.md` and `core-crypto.patch`. The imported
upstream source is marked as vendored for review; the maintained patch and its
provenance remain visible. No Core, SSI, isomdl or SD-JWT pins change.

This patch is an explicit maintenance cost. Move to an upstream release or a
reviewed dependency fork when equivalent backend gates are available, retaining
the application guard and regression tests. This PR adopts protocol behavior;
it does not replace all application OIDC policy or eliminate the cost of this
adapter and patch.

## Verification

Run the focused application tests with the repository's Rust 1.95 toolchain and
authorized private dependency access:

```sh
cargo test --locked --manifest-path rust/Cargo.toml -p marty-auth \
  --test oidc_behavior --test oidc_http_behavior --test oidc_policy_behavior
cargo test --locked --manifest-path rust/Cargo.toml -p marty-auth \
  --lib oidc::protocol
python3 -m pytest tests/test_marty_core_kms_boundary.py
cargo metadata --locked --format-version 1 --manifest-path rust/Cargo.toml \
  | python3 scripts/ci/check_marty_core_kms_boundary.py
```

The HTTP tests exercise the SDK's actual code-exchange request through a local
server, including credential escaping, redirect refusal, body limits and error
redaction. Existing provider tests retain endpoint trust, key rotation,
algorithm-policy and UserInfo checks. Successful exchanges assert that the
original signed token bytes survive SDK parsing before canonical validation.
