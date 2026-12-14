# Managed authentication qualification — 2026-12-13

This record tracks local qualification of PR
[#2253](https://github.com/ElevenID/marty-ui/pull/2253). The original build/test
checkpoint qualified source from `24da412872716a294b66011ef97a09a65fe2ef01` and
was published as `9c57d9a1ceb2b0733b2c7176492eedf28dbb8698`. The coding follow-up
below continues from that checkpoint. The bounded Keycloak/Supabase scope and
closed external installer activation gate remain unchanged.

## Packaged startup follow-up on December 13

**Packaged Auth has not started.** Codex continued
`refactor/auth-openidconnect-client` for draft PR #2253 from
`ccd846ca8e4cc92f75f53f814361993f8d15b96d`. The primary checkout had unrelated
edits. Codex owns the isolated linked checkout `marty-ui-2253` and will park
it after verifying publication and inactivity. Merge `9adcaacc9ec6c37c49e5c5023a858502976abe3a`
incorporated all 19 outstanding commits through protected main
`d2682fa2f8cb73fea487c56cbca9b2b269400ab3`. The nine overlapping paths merged
cleanly. The changes to installer runtime tests, service builds and release
workflows preserve the required startup owners. No dependency pins changed
in the follow-up fixes.

The source checkpoint for the next prepared startup run is
`be398b588caf3ec36be9af4fc16912c974b6dff1`. A preparation for any later
candidate must use that candidate's own checkout, receipt, image lock and
service images throughout. The inspected Windows preview assets and WSL
preparation were for other commits. Neither Docker Desktop (277 distinct
image IDs) nor the separate rootless Linux engine (84) had an OCI revision
matching the incoming or corrected source. No Actions run existed for the
incoming head. No image was built, pulled, relabelled or substituted.

The next step for the self-host release owner is to supply one exact prepared
ZIP, lock, preparation transaction, receipt and product descriptor with the
matching Linux/amd64 images. The qualification operator must stage them on
a local Linux engine whose private bridge gateway can be bound by the issuer,
prepare fresh service state and the owned OpenBao workload inventory, then
run the [packaged fixture](packaged-auth-startup.md). No startup observation,
Organization or Flow startup receipt, or Auth-originated issuer read exists
for this run. Protected main still offers only `admission` and `channel` in
`installer-promote.yml`. The release owner must separately integrate and
qualify `approve-managed-auth` on protected main under `stack-release` before
signed recovery can proceed. Activation remains closed. No installed journey,
deployment, workflow dispatch or PR merge took place.

### Changes and focused evidence

- Flow source `97d7bff12651a09bd86c992c3cff4f686bcd08ce` projects validated
  credential and approval compositions as verification definitions. The former
  projection rejected the custom category after definition creation. The new
  regression covers draft and active responses and refuses an invalid revision.
- Compose 5.6.1 reproduced double escaping of the database marker in 15 service
  environments. The corrected projection preserved all 19 environments on
  5.6.1 and 5.4.0. The Linux tests use the real source layers and synthetic
  inputs to validate both the first render and the frozen model. They never
  launch product services or create preparation evidence.
- Docker reported the official PostgreSQL and Redis digests in shorthand.
  The shared platform check now handles this in the startup path, preserving
  exact lock equality and Linux/amd64. The runner checks both stage and
  OpenBao lineage, actual state paths, Redis socket, KMS and registry
  projections, and the image's own build revision. It retains inspected
  service groups, initializer exits, image and container IDs, preparation
  hashes and discovery/JWKS counts before and after Auth.

| Local evidence | Result |
| --- | --- |
| Linux startup and locked-image tests | 36 passed, including 24 startup cases. The 24 also passed under Python `-O` with pytest's optimized-interpreter warning. |
| Image lock construction and four merged workflow contracts | 22 passed. |
| Rust 1.95.0 Flow tests with `FLOW_POSTGRES_TEST_URL` set | 10 passed, including PostgreSQL schema migration, binding compare-and-swap, managed OIDC admission, completion and one-use consumption. |
| Isolated HTTPS helper | A test client read discovery and the public JWKS using the fixture CA and IP SAN. Missing trust failed. The token endpoint refused POST. A temporary Linux network namespace owned the bridge and was retired. |
| Redis 7 socket probe | The fresh keyspace was empty. A test key in database 4 was detected. |

The first Windows PostgreSQL run overflowed a Rust test thread's default stack.
The same binary passed on a new disposable PostgreSQL 15.17 database with
`RUST_MIN_STACK=8388608`. This evidence uses the repository's Flow tests with
test membership providers. It does not establish installed Organization
membership or signed owner execution. The earlier run without a database
returned early in the PostgreSQL case and is excluded from the count.

### Local resource closeout

Docker Desktop engine `3dbbbe66-1c98-4e0c-b0a6-f927c05e7341` owned the two
PostgreSQL containers `ui2253-flow-af75081d5db3` and `ui2253-flow-6d370e432b9c`
and Redis container `ui2253-cache-409f7e355043`. Each was stopped, removed
and checked absent. All three used disposable tmpfs storage. No named
volumes or custom Docker networks were created. The rootless engine
`3a4ac3e2-fd9a-4dac-981d-b7fc4934d4cf` was used for inventory and Compose
rendering only. Local logs under `ui2253-qualification` alongside the checkout
retain full container IDs, image digests, test outcomes and the failed run.

No compatible inactive Flow target was identified. Codex isolated the locked
build in `ui2253-flow-target` with a 12 GiB temporary budget and 20 GiB
reserve on the Windows host. C: had over 42 GiB free before compilation.
After the database checks, targeted Cargo cleanup removed the generated
output. Windows free space increased by 2,334,507,008 bytes across cleanup.
The Linux test copies were retired after saving the logs.

## Outstanding-coding follow-up

### Flow bootstrap ownership and time checks

The locked mutation and read-only status paths now share the same retained-owner
validation. Both require the exact request/organization/application/definition,
canonical saved binding and revision, live binding/definition match, and original
durable receipt. An exact completed Apply or Rollback retry returns that validated
receipt. Legacy Inspect keeps its diagnostic response without replacing the
retained receipt. Changed owner evidence remains a refusal; it is not repaired.

First apply reads the existing PostgreSQL `clock_timestamp()` helper after the
owner/advisory-lock checks and again after the definition, binding and receipt
writes, immediately before commit. A deadline crossed during a write wait refuses
the transaction. The signed expiry is unchanged; completed historical retries and
owned rollback do not acquire a new live-grant requirement.

Three focused Flow unit tests pass. They exercise retained receipt/canonical-state
consistency, historical operations and exact expiry boundaries. They do not
exercise PostgreSQL lock waits or demonstrate transactional rollback on a running
database.
The affected Flow production library and binaries also compiled and linked with
the unchanged Rust 1.95.0 locked graph; that build completed in 1 minute 38 seconds.

```sh
cargo test --offline --locked --manifest-path rust/Cargo.toml \
  -p marty-flow --lib installer_auth_bootstrap::tests -- --nocapture
cargo build --offline --locked --manifest-path rust/Cargo.toml \
  -p marty-flow --lib --bins
```

### Packaged startup Compose compatibility

The startup fixture now reuses the existing native issuance dispatcher normalizer
for the two supported renderings of an explicit empty command, `[]` and `null`.
It still requires the exact dispatcher, service selector and present command key,
and preserves the original rendered model. Missing, executable or malformed
commands remain refused. The shared normalizer and its environment decoder now
raise explicitly, preserving their existing error contract under Python `-O`.

The existing focused helper tests passed **43 cases** in normal Python execution.
An optimized-interpreter run repeated **31 relevant cases**, all passing. These
are helper tests and call-site review, not a complete `validate_stack` fixture or
Docker startup observation. Normal and optimized startup-module imports passed.
The existing unknown `asyncio_mode` pytest configuration warning was retained;
the optimized run also printed pytest's generic disabled-assert warning.

```sh
python -m pytest -q tests/test_selfhost_bundle_rust_services.py \
  -k 'native_dispatcher_exception or native_empty_command or environment_mapping'
python -O -m pytest -q tests/test_selfhost_bundle_rust_services.py \
  -k 'native_empty_command or environment_mapping'
```

### Continuation cancellation and wallet return

The continuation page retains a separate pending-cancellation choice until an
explicit cancellation succeeds. An uncertain response keeps **Retry cancellation**
available; later status reads cannot restore wallet controls, progression or
Finish sign-in. The action callback remains stable so changing that state does
not abort the request it just started. No mutation is automatically retried.

Returning to the visible page rearms read-only status polling while retaining the
original 60-read budget and deadline. Error suspension and listener/timer cleanup
remain intact. Five focused React tests pass, covering an unresolved cancellation,
failure/status/retry, wallet visibility changes through the full poll budget,
read-error suspension, expiry while hidden, and unmount cleanup.

The first run passed four tests and failed the polling fixture because it reused
one object for every mocked GET. The real API parses a fresh JSON object per
response. Returning fresh fixture objects with the original fixed expiry corrected
the test, and all five then passed. The failed attempt is retained in the local
qualification logs.

```sh
node ui/node_modules/vitest/vitest.mjs run --root ui \
  --config vitest.application.config.ts \
  src/components/__tests__/AuthContinuationPage.test.tsx
```

The frontend used Node 24.24.0, Bun 1.4.4 and a frozen `ui/bun.lock` installation.
Dependency lifecycle scripts were skipped during installation. The existing
first-party checker-cleanup patch was applied before the production application
build below. Dependency manifests and lockfiles were unchanged. No browser
download or independent package-install qualification is claimed.

### Complete authentication UI source packaging

Both current application source-export maps were missing seven already-tracked
production files: the continuation page, authentication approval and composition
components, identity-link dialog, and their three API adapters. The maps now
include those inputs plus the continuation regression file. The current source
package has 611 inputs and selects 34 application test files with 439 cases.

The immediately preceding maps are preserved byte-for-byte under
`before-authentication-ui-completion-{original,renamed}-v2.json`. Their exact
digests, 603-input inventories, 33-file rosters and 434-case restore policies remain
accepted. The older website-tool-retirement map now uses its fixed historical
count instead of following the live suite count. Existing clean-source,
repository, digest, path and complete-inventory checks remain intact.

All **21 source-package protocol tests** passed from a clean temporary Git
snapshot containing the exact UI/contract changes. Those nine working files were
compared with the tested committed bytes. The tests include byte-for-byte export
and restore of all eight additions for both repository identities, historical
policy preservation and existing refusal behavior. Their synthetic protocol
baseline does not qualify a real independent package install or a signed release.

The application production build passed with 2,038 transformed modules and the
existing output shape of **89 files and one stylesheet**. Only Vite's existing
large-chunk warning was reported. The complete selected application roster then
passed **439 tests across all 34 files**, with no failed or skipped tests. JSDOM
reported its existing cross-document-navigation limitation; no installed browser
journey is claimed. These checks establish that the production UI compiles and
the revised package test contract matches the executed local roster.

```sh
node ui/scripts/patch-checker-worker-cleanup.mjs
node ui/scripts/build-web-surface.mjs application
node ui/node_modules/vitest/vitest.mjs run --root ui \
  --config vitest.application.config.ts --maxWorkers=2
# Run in the clean committed source snapshot:
node --test ui/scripts/export-application-source.test.mjs
```

The current follow-up has **506 passing selected cases**: 3 Flow, 43 Python,
439 application UI, and 21 source-package cases. The five continuation cases are
included in the 439-test roster. The 31-case optimized-Python run is a repeat;
the earlier 46-test checkpoint below was not rerun. Rust formatting, whitespace
and independent source reviews also passed. No installed provider journey is
established by these local results.

## Earlier production compilation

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

This established compilation and linking of the previously unbuilt source. It
did not establish packaged startup, Docker custody, owner transactions or a
provider journey. The `9c57d9a1` checkpoint added focused Auth tests and left
production implementation unchanged. The later Flow/UI/fixture corrections and
their focused checks are described above.

## Earlier focused installer results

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

## Earlier credential-session regression coverage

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

## Earlier runtime prerequisites at ccd846ca

The existing [packaged Auth startup fixture](packaged-auth-startup.md) still
needs a Linux Docker host, an exact matching prepared bundle and image lock,
locally available images at the selected source revision, fresh private
application state, and the owned OpenBao workload TLS/KMS setup. The qualification
workspace has no Docker daemon, and no connected development-host session was
available to this run. No fixture or service startup was attempted.
The fixture's `--help` invocation successfully loaded its imports and CLI; this
is not a startup observation.

At the inspected main revision
[`d2682fa2`](https://github.com/ElevenID/marty-ui/tree/d2682fa2f8cb73fea487c56cbca9b2b269400ab3),
the active
[`installer-promote.yml`](https://github.com/ElevenID/marty-ui/blob/d2682fa2f8cb73fea487c56cbca9b2b269400ab3/.github/workflows/installer-promote.yml)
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
The [description through `9c57d9a1`](history/pr-2253-through-9c57d9a1.md) preserves
the subsequent build and 46-test checkpoint before these coding corrections.
