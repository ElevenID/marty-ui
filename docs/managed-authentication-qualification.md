# Managed authentication qualification — 2026-12-13

This follow-up qualifies the accumulated PR [#2253](https://github.com/ElevenID/marty-ui/pull/2253)
source from `24da412872716a294b66011ef97a09a65fe2ef01`. It retains the bounded
Keycloak/Supabase scope and the closed external installer activation gate.

## Production compilation

The following locked Rust 1.95.0 production build completed successfully on
Linux, compiling and linking the Auth, Flow, Organization, Gateway and deployment
CLI libraries/binaries:

```sh
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 \
  cargo build --locked --manifest-path rust/Cargo.toml \
    -p marty-auth -p marty-flow -p marty-organization \
    -p marty-gateway -p marty-deployment-catalog --lib --bins
```

The clean-cache build finished in 6 minutes 44 seconds. The normal locked
dependency graph and exact private-fork revisions were preserved. Recovery of
the private source cache verified original Git blobs, trees and commits; no
private source, cache or generated binaries are published in this checkpoint.
Cargo reported the existing unused optional patch entries. No project Rust
compiler warning or error was reported.

This establishes compilation and linking of the previously unbuilt source. It
does not establish packaged startup, Docker custody, owner transactions or a
provider journey. This checkpoint's new source consists of focused Auth tests;
the production implementation is unchanged.

## Focused installer results

All five selected installer tests passed with no failures or ignored tests:

| Invocation filter | Result | Covered boundary |
| --- | --- | --- |
| `managed_auth` | 3 passed | Exact output-directory binding and contents, original applied output bytes, and the permitted ordered create/start/wait prefixes. |
| `installer_oidc_command::tests` | 2 passed | Reconciliation retains the closed activation gate; retired commands cannot probe or rotate external credentials. |

The phase-prefix test evaluates all 64 possible presence combinations of the six
immutable records and admits only the complete ordered two-, four- and six-record
prefixes. This is a classifier check, not evidence that a real Docker execution
or its result succeeded. The output tests use actual private temporary directories
and files, including a same-mode directory replacement.

```sh
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0

cargo test --locked --manifest-path rust/Cargo.toml \
  -p marty-deployment-catalog --lib managed_auth
cargo test --locked --manifest-path rust/Cargo.toml \
  -p marty-deployment-catalog --lib installer_oidc_command::tests
```

The normal default-feature library was used. No `installer-development` feature
or alternate activation path was enabled. The remaining deployment-catalog
unit suite was not selected.

## Credential-session regression coverage

Two tests extend the existing
[`application_behavior`](../rust/services/auth/tests/application_behavior.rs)
harness and call the real `AuthApplication::validate_session` boundary:

- A separately configured credential tenant is used for both owner lookups.
  An Organization outage denies validation and preserves the entire cached
  session unchanged. Once the owner recovers, current email, roles and user
  type replace stale administrator authority and are persisted. An unavailable
  OIDC binding does not supply or block credential-session authority.
- Seven refusal cases cover removed or inactive membership, mismatched owner
  principal or tenant, blank owner email, and a wrong or missing cached tenant.
  The inactive case uses the actual Organization-member projection. Refusal
  deletes the invalid session; a wrong cached tenant never selects another
  owner lookup.

The tests reuse the existing principal fake with one optional error response.
They do not introduce another authentication path or recovery mechanism.

### Executed Auth results

The final bounded Auth invocation passed all 41 selected tests, with no failures
or ignored tests:

| Test target | Result | Scope |
| --- | --- | --- |
| `application_behavior` | 20 passed | Managed login/session, PKCE/callback, ownership and binding checks, passkey enrollment, logout, and the two new credential-session cases. |
| `service_transports_behavior` | 5 passed | Exact principal projection, Flow request/response scope and shared MMF client/event boundaries. |
| `startup_behavior` | 16 passed | Trusted configuration, dependency registration, credential tenant selection, managed Supabase configuration and retired-path refusal. |

```sh
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 \
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  cargo test --locked --manifest-path rust/Cargo.toml -p marty-auth \
    --test application_behavior --test service_transports_behavior \
    --test startup_behavior
```

The first invocation had 18 passing application tests and two existing passkey
fixture failures; Cargo stopped before running the other two targets. One fixture
assigned a cached tenant different from the configured organization and its
current member, so the strengthened membership check correctly refused it. The
other compared a stale cached email with the owner-refreshed session. The new
credential-session tests both passed in that first invocation.

The corrected enrollment fixture starts with the current member email and keeps
the configured tenant. Its distinct original role is now supplied by the actual
owner fake, while contrasting provider email/administrator-role/tenant claims
verify that the callback cannot replace that authority. Full-session equality,
original session/token binding, no-new-session/no-event assertions, account-switch
refusal and revoked-session refusal remain intact. No production validator or
acceptance assertion was weakened. The complete three-target rerun then passed.

Together with the five installer checks, this is **46 passing selected tests**.
The full workspace, live PostgreSQL migrations, real Organization/Flow
transactions and installed-provider journeys were not run. The target named
`startup_behavior` checks configuration/registration; it does not start the
packaged Auth process. Pinned Rust formatting, whitespace review and the OSS
commerce-boundary check also passed.

## Remaining runtime prerequisites

The existing [packaged Auth startup fixture](packaged-auth-startup.md) still
needs a Linux Docker host, an exact matching prepared bundle and image lock,
locally available images at the selected source revision, fresh private
application state, and the owned OpenBao workload TLS/KMS setup. The qualification
workspace has no Docker daemon, and no connected development-host session was
available to this run. No fixture or service startup was attempted.
The fixture's `--help` invocation successfully loaded its imports and CLI; this
is not a startup observation.

At the inspected main revision
[`e0e39f67`](https://github.com/ElevenID/marty-ui/tree/e0e39f6731f0235c2f7d0435cad3b86f27b7c8e1),
the active
[`installer-promote.yml`](https://github.com/ElevenID/marty-ui/blob/e0e39f6731f0235c2f7d0435cad3b86f27b7c8e1/.github/workflows/installer-promote.yml)
offers only `admission` and `channel`. PR #2253's `approve-managed-auth` producer
has not been integrated there. Signed-bootstrap qualification therefore still
requires reviewed integration and qualification of that producer on protected
`main` under the existing `stack-release` environment. A draft-branch producer,
local signature or disabled activation guard is not acceptable substitute
evidence.

After matching runtime preparation and protected authorization are available,
the remaining acceptance sequence is unchanged:

1. Execute the packaged Auth startup fixture and retain its bounded evidence.
2. Qualify complete-preparation continuation, supported successful-phase
   reconciliation, public startup/handoff and reverse-order rollback. Demonstrate
   refusal and preservation of every unsupported partial, failed, lost, unpaired,
   changed or downgraded state.
3. Execute installed Keycloak and direct Supabase login and credential journeys,
   including assurance, ownership lifecycle, recovery/logout, stale membership
   and binding checks, composed credential/approval flows and Keycloak
   issuance/refresh.

No CI workflow, deployment, signed installation, service startup or activation
was performed. The PR remains draft. Managed SAML, generic non-Keycloak issuer
enforcement and arbitrary provider/graph support remain separate scope.

The [preceding full PR description](history/pr-2253-through-24da4128.md) preserves
the prior source-only checkpoint and its validation boundary.
