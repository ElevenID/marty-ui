# Managed authentication qualification

## December 30 integration checkpoint

[PR #2253](https://github.com/ElevenID/marty-ui/pull/2253) merged into
[main](https://github.com/ElevenID/marty-ui/commit/33e6089c60bd7fc5e577bdc98a566d78b7413d49).
The Auth client resolves existing memberships. Native lifecycle decisions
use the [midPoint pilot](architecture/midpoint-integration.md). An identity
link, an approved Flow binding and an active membership are separate checks.

The 87 tests of the [managed login runner](../tests/scripts/run-managed-oidc-login.test.cjs)
passed on this revision. They exercise the runner with fixtures. Installed
Keycloak and direct Supabase acceptance still require a new staged target,
independent release authorization and the [browser journeys](external-oidc-browser-acceptance.md).
Earlier evidence applies only to the revisions identified below.

## December 19 qualification checkpoint

The protected preview qualified packaged startup for draft source
`a78d438c563bef43d69206ed3815cd8b108c79ec`. The prepared stack started with fresh
PostgreSQL and Redis, scoped OpenBao workload identities, the owner services, a
shared provider registry, an active organization-managed Flow binding, and a
trusted HTTPS issuer. All ten Auth health components passed. The retained
evidence also covers retirement of the preview resources.
[Protected preview run 50513745195](https://github.com/ElevenID/marty-ui/actions/runs/50513745195)

The operator build and protected collector selected the same draft source.
Qualification restored all eight locked Linux/amd64 images to a disposable
rootless guest and staged the five exact private files, including the operator.
The audit retains the image restore and staging observations after guest
retirement.
[Operator run 50513752458](https://github.com/ElevenID/marty-ui/actions/runs/50513752458)
[Collector run 50519250001](https://github.com/ElevenID/marty-ui/actions/runs/50519250001)

Protected `main` has the `managed-auth` release authorization operation under
`stack-release`. The separate stage permit authorizes preparation for an exact
owner review on a disposable installation. The permit reader passed scoped
Linux tests and a serialization check against the protected producer using
archived staging inputs and an unsigned test fixture. Live permit verification
and consumption still require a fresh staged target, trusted provider roots and
an independently approved request. Before consuming the permit, the controller
resolves each locked Linux/amd64 image reference on the live rootless engine and
checks that it still identifies the exact image observed during staging.

For previews that retain the registry, the protected workflow seals the four
prepared files for the same approved receiver and attests the transfer manifest.
`scripts/ci/open_auth_preview_prepared.py authenticate` verifies the completed
run and the exact manifest before saving its ciphertext. Pass the resulting
verified manifest digest to `open` on the private receiver. It checks the
recipient and each file digest before creating the private staging directory.

The native `external-oidc verify-stage-permit` command requires `--assets-dir`
with the exact five staged files. It checks their sizes, hashes and private
ownership against the protected preview and operator receipts. It extracts the
authenticated archive into private scratch and checks the file manifest,
rendered Compose file, embedded image lock, and exact image set observed in the
protected preview. It reports the package validation for owner review without
starting services.

The read-only `external-oidc verify-stage-consumption` command also requires a
`--controller-consumption` receipt authenticated for the same protected signing
invocation. It checks the permit digest, approved target, observation digests
and expiry. The protected workflow's optional receipt return uses the
controller selected by `MANAGED_AUTH_STAGE_CONTROLLER_USER_ID` in
`stack-release`. The controller publishes the record from its private nonce
registry to the invocation's draft transport. The signer checks the uploader
and exact record, signs it in the permit's invocation, archives its evidence,
and retires the draft. A live run must qualify this path before owner-only
provisioning can use it.

`external-oidc initialize-owner-review` uses the same protected proof and
requires the reviewed rootless Docker socket on the disposable guest. It
consumes the guest nonce, retains the verified bundle, and creates an
owner-review journal in `Verified` for the approved installation ID. The
journal uses the draft operator identity and stops at `Provisioning`.
`external-oidc prepare-owner-review` uses the same approval and starts the
owner services in that transaction. It rechecks the locked local images,
selects the reviewed provider and the shared registry, then records the live
Organization inspection and the first-administrator review boundary. Public
Auth, Gateway, UI, and ingress remain behind the signed activation stage.

`external-oidc prepare-qualification-bootstrap` exports the owner-bound review
for the separate `managed-auth-qualification` operation in the protected
`stack-release` workflow. Reviewers must approve the exact review digest and
verify the provider account evidence. The signer rechecks the completed stage
invocation, its permit and controller receipt attestations, and the original
qualification inputs. The resulting grant is scoped to the disposable draft.
The native qualification commands apply and roll back the two owner operations
only after authenticating that grant and rechecking the stored stage, package,
operator and review. The explicit reconciliation commands inspect the retained
helper instead of creating it again. `inspect-qualification-bootstrap` reports
the recorded receipts. After both owner operations complete, use
`external-oidc resume-qualification-bootstrap` with the same authorization and
attestations. The installer rechecks both live owner receipts and the reviewed
Linux/amd64 image IDs before starting the loopback login stack. An expired grant
cannot start a new login stack. Completed startup can be inspected again, but
an uncertain startup is preserved for diagnosis. The resulting handoff records
startup only. Record installed login results separately.
[Release authorization PR #2314](https://github.com/ElevenID/marty-ui/pull/2314)
[Stage evidence PR #2336](https://github.com/ElevenID/marty-ui/pull/2336)

The direct Supabase provider fixture exercised trusted HTTPS, the gateway key
check, and password plus TOTP with real GoTrue. The protected hosted run still
needs to verify the route from inside the rootless guest against the pinned
draft. The installed provider journeys require separate qualification.
[Hosted route support PR #2337](https://github.com/ElevenID/marty-ui/pull/2337)

Release acceptance still requires the installed authorization and signed
bootstrap, continuation, reconciliation, refusal cases and rollback. Run the
installed Keycloak and direct Supabase journeys through Gateway and the active
organization-managed Flow. Verify membership and identity ownership, assurance,
credentials, approval, consent, recovery, logout, cancellation, expiry and
replay refusal, current binding enforcement, and Keycloak issuance and refresh.
Record the exact installed revision and close out the qualification resources.

## December 13 checkpoint

This record tracks local qualification of PR
[#2253](https://github.com/ElevenID/marty-ui/pull/2253). The original build/test
checkpoint qualified source from `24da412872716a294b66011ef97a09a65fe2ef01` and
was published as `9c57d9a1ceb2b0733b2c7176492eedf28dbb8698`. The coding follow-up
below continues from that checkpoint. The bounded Keycloak/Supabase scope and
closed external installer activation gate remain unchanged.

## Disposable OpenBao host selection

**The available Linux operator context cannot provision the packaged
preview.** Codex resumed draft PR #2253 on `refactor/auth-openidconnect-client`
at `e437a63a4ae2417c1feb8adc775add73205a8381`. The [host check](packaged-auth-startup.md#preparation)
observed Linux/amd64 Docker engine `3a4ac3e2-fd9a-4dac-981d-b7fc4934d4cf`
with `name=rootless`. Entering its detached network namespace let the
earlier issuer test bind the bridge but left the daemon rootless and changed
the operator UID from 1000 to 0. The [preview starter](../scripts/start_selfhost_disposable_openbao.py)
requires a non-root operator. The [workload helper](../scripts/provision_selfhost_disposable_tls.py)
runs as root on the same daemon. The signed rootless installer is separate.

The release owner needs a protected preparation route for the unmerged
candidate. The qualification operator needs a shared rootful Linux/amd64
engine with bridge access and the matching locked images. At the incoming
revision neither the 84 Linux image IDs nor the 277 Docker Desktop image IDs
carried the candidate revision. The available nightly receipt was rejected
before image inspection. Use the exact selected SHA again after any edits.

The startup and locked-image suites passed all 49 tests on Linux with
Compose 5.6.1. An earlier test caught a generic error masking the Unix
socket diagnostic. The corrected check rejects a remote context before
querying its daemon. Windows ran 32 cases and skipped 17 POSIX cases.
Ruff and whitespace checks passed. No Docker resources were created.
The local `ui2253-qualification/preview-host-e437a63a4` audit retains ten
captures and hashes for the 42 staged inputs. Codex retired the temporary
Linux test directory and parks the `marty-ui-2253` worktree after verifying
publication. Packaged startup, signed recovery and installed login remain open.

## Native Auth startup and binding enforcement

**The Linux Auth process passed readiness. Packaged startup remains open.**
Codex tested `refactor/auth-openidconnect-client` at
`474eaa7d586157a9b2c9a079d938c834afbfc6f1` for draft PR #2253, including main
`d2682fa2f8cb73fea487c56cbca9b2b269400ab3`. Codex owns the linked checkout
`marty-ui-2253` through publication and verification, then parks it.

The release owner still needs to provide the [five matching preparation
files](packaged-auth-startup.md#preparation) and all locked Linux/amd64
images for one approved candidate. Both release workflows select protected
main. The next runtime step is to check those inputs against that exact SHA
and run `smoke_auth_image.py` with the prepared workload inventory and full
dependency chain. The [protected producer and merge checks](#inputs-still-needed)
remain outstanding. The installer activation gate stays closed.

### Observed startup

Rust 1.95.0 built Auth, Organization and Event Stream offline with the locked
dependencies. On a private Linux/amd64 bridge, the three binaries ran at UID
10001 in one test container with a local driver for Flow's HTTP router, gRPC
service, PostgreSQL repository and Organization membership client. PostgreSQL
15.20 and Redis ran separately with empty application storage. The driver
provided a minimal Deployment Profile table for Flow migrations. It constructed
the normal ancillary reference clients and failed on any connection to their
unused test listener. The OIDC-only definition needed none of those services.

The test used the repository's disposable OpenBao 2.5.5 helpers with additional
local workload pairs and scoped, non-exportable Transit keys. Auth used mutual
TLS to Flow and Organization's private listener. Organization inspected and
linked the fresh administrator. Flow authorized definition creation, activation
and binding through its management API. Auth and Flow read the same public
registry. Auth ran through the [registry startup script](../scripts/installer-auth-registry-start.sh),
the service entrypoint and the secret loader. Private credential files had
mode 0400 and owner UID 10001.

Run `ui2253-joined-cc6eb76b4614` started Auth last after active binding readback.
The issuer recorded no prior reads, then one discovery and one JWKS request.
All ten Auth health components passed, both readiness flags were true and
PostgreSQL contained `auth_service.audit_logs` and `auth_service.session_history`.
The Auth executable's SHA-256 was
`32540d2183cd01b5eeb2231560821c326162120789ada7c81ee8c3fd9a209ce0`.
Its reported build revision was `unknown`. No environment override supplied
a revision. These runs did not use a prepared service image, the full Compose
stack or the self-host OpenBao bootstrap. No packaged startup receipt, signed
installation, Gateway session or provider login was produced.

### Fresh binding sequence

In `ui2253-joined-5be10d35c509`, the same Auth executable, public registry and
trusted issuer were used for three starts. Each start read discovery and JWKS
once. The issuer never issued a token.

| Owner state at startup | Auth result |
| --- | --- |
| No application binding | Exited 1 with `managed_authentication_required` from Flow. Neither Auth listener was available. |
| Enabled revision 1, read back through Flow | All ten health components passed. Both readiness flags were true. Auth then shut down cleanly. |
| Disabled revision 2, written with expected revision 1 and read back through Flow | Exited 1 with the same managed Flow refusal. Neither Auth listener was available. |

The active definition was `d8fccf76-c3ca-41c1-88e3-836749ca3928` version 1.
The provider registration digest was
`sha256:95b463a4df971f19f6b75c58308a048074947684327e2f52879590df52c3105f`.
Ten private owner records, including the exact binding write and readback,
were copied and verified. This sequence checks selection at process startup.
Existing browser sessions and installed login still require their own tests.

An earlier run, `ui2253-joined-634435a5fccf`, reached Flow before its gRPC
listener was ready. Auth failed at TLS with zero issuer reads. It does not
count as a binding refusal. The local driver wait was corrected and a fresh
stack ran the sequence above. No product checks or dependency pins changed.

### Supporting tests and resource closeout

- Auth's registered provider client failed discovery without the fixture CA.
  With the CA, it read discovery and JWKS and resolved the scoped registration.
  It refused a changed application or digest. The two clients and bridge for
  `ui2253-issuer-4b04cb8a5417` were removed.
- The [private Organization contract](../rust/services/organization/tests/grpc_kms_tls.rs)
  passed against fresh PostgreSQL with the `organization-auth` OpenBao profile.
  The canonical lookup required the Auth workload and service token. The test
  also confirmed that the ordinary listener refused that private lookup.
  The OpenBao binary came from the repository's pinned image at
  `sha256:6150c4a6b62067db6141c8da7a6a6b5763f4f47c315343d0c848b40fecdfd452`.
  Run `ui2253-grpc-cd9bb38d787c` stopped at Docker environment-file setup.
  Run `ui2253-grpc-250f275ce1e1` passed using the Linux stdin path.
- An earlier Windows owner test, `ui2253-native-c7ca06eed543`, returned HTTP
  503 because the driver omitted required reference clients. On fresh storage,
  `ui2253-native-711b871eee21` passed both Organization commands and all five
  Flow HTTP operations, including revision 1 readback. The native processes
  exited and all four PostgreSQL/Redis containers were removed from Desktop
  engine `3dbbbe66-1c98-4e0c-b0a6-f927c05e7341`.

Codex retained logs, driver sources, input and binary hashes and resource IDs
in the local `ui2253-qualification` audit, including 33 verified Linux captures
under `linux-native-474eaa7d5`. Rootless engine
`3a4ac3e2-fd9a-4dac-981d-b7fc4934d4cf` has no remaining containers or bridges
for these runs. Temporary OpenBao processes, anonymous volumes, builder
`ui2253-issuer-build-xh3wm1a3`, its tmpfs target and the Linux staging tree
were retired. Initial offline staging omissions were resolved from the cached
RDF submodule and the source revision's two JSON contracts.

Each build had a 10 GiB temporary budget and 20 GiB Windows reserve. Windows
had 44,701,892,608 bytes free before the native build. Cleaning the owned
`ui2253-flow-target` recovered 3,826,147,328 bytes. Windows had 44,278,947,840
bytes free after initial Linux staging and 42,841,022,464 bytes free after
closeout. No physical space recovery is attributed to guest deletion.

## Candidate inputs and database owners on December 13

**Packaged Auth startup is still open.** Codex resumed
`refactor/auth-openidconnect-client` at `500bf40b5fab02f2e45f1a7624118bc9c102f3a2`
for draft PR #2253. The tested source is
`881a0205f91456298b198dce984599a560f9e312`. It includes protected main
`d2682fa2f8cb73fea487c56cbca9b2b269400ab3`. Codex owns the linked checkout
`marty-ui-2253` for this work and parks it after publication and verification.
The earlier checkpoints below describe their own runs.

### Inputs still needed

The self-host release owner needs an approved way to prepare a candidate
before this PR merges. Both `cd.yml` and `nightly-release.yml` select protected
main. Ordinary PR checks cannot supply the complete preparation transaction,
ZIP, lock, receipt, product descriptor and matching local images for this
branch. The available nightly receipt identifies
`5d8ea970d7a2537229bcb84a4b80bd1037be9db6`. The new
[read-only input check](packaged-auth-startup.md#preparation) refused that
receipt before contacting Docker. Use the exact SHA of the selected candidate
throughout preparation and execution, including after any subsequent edits.

The installer release owner can review the authorization producer separately.
The only producer files needed over the tested main were
`.github/workflows/installer-promote.yml`,
`scripts/installer_managed_auth_authorize.py` and
`tests/test_installer_managed_auth_authorize.py`. The producer still needs to
land on protected main and run with real `stack-release` review and evidence.
No approval, signature, activation, installed login, deployment or release was
performed. The six required PR checks still depend on GitHub Actions.

### Local results

| Source | Observation |
| --- | --- |
| `a02b4c683dd3135e51a137b831bcf0345daa4f6e` | 54 Linux startup, image platform, product descriptor and prepared-consumer tests passed. Startup now verifies every distinct locked image before writing fixture inputs and checks the running OpenBao image ID. |
| `984e18b45223f9fecba486d6820b1f02c5ab7517` | 27 new offline producer tests and 45 existing promotion/channel tests passed. The same 72 passed independently with the three files above and 14 supporting files taken directly from main. Signing was never invoked. |
| `881a0205f91456298b198dce984599a560f9e312` | Both PostgreSQL owner scenarios passed separately with Keycloak and Supabase TOTP registry fixtures. Four fresh databases ran the final source with Rust 1.95.0 and PostgreSQL 15.17. |

The Python producer previously truncated fractional seconds. Durations of
0.999999999 and 900.000000001 seconds appeared to be in range. It now compares
RFC 3339 instants at nanosecond precision and enforces the Organization
owner's version-4 installation and request UUIDs and graphic issuer policy.
The tests check the protected workflow route and exact review bytes with
synthetic inputs. They provide no signing authority.

The [owner tests](../rust/services/flow/src/installer_auth_postgres_tests.rs)
run the real Organization and Flow migrations and repositories. A minimal
Deployment Profile table supplies the unrelated Flow seed dependency. Each
expiry test observes the blocked receipt insert and holds the lock until
the PostgreSQL deadline. Organization then reports an unbound member with no
receipt. Flow reports no definition, binding or receipt. The completed case
checks both exact owner receipts, rejects changed authorization data, then
disables the binding before revoking the Organization link after expiry.
Neither rolled-back owner accepts reactivation. These are repository calls
with test identities and registration metadata. No installer, Gateway,
provider endpoint or browser took part.

To repeat each owner case, use a fresh isolated loopback database named
`managed_auth_owner_test` for each invocation, set `FLOW_POSTGRES_TEST_URL`
and point `OIDC_PROVIDER_REGISTRY_FILE` at a test registry with one registration
for organization `33333333-3333-4333-8333-333333333333` and application
`oidc-login`. Run each test by its full name with `--ignored --exact` on
the `marty-flow` library test binary. The Windows test stack was 8388608 bytes.
The first development run was cancelled because Flow's shared test lock
collided with Organization's migration lock. The dedicated database and a
10-second lock timeout avoid that conflict without changing either production
owner. The first Linux source staging omitted a JSON schema and one workflow.
Both were restored from the branch before the passing runs.

### Transport and resource closeout

Rootless engine `3a4ac3e2-fd9a-4dac-981d-b7fc4934d4cf` used a detached
network namespace. Two ordinary setup-tool probes could not bind the bridge.
In the detached network, a read-only Linux/amd64 Python client running as
UID 10001 verified the fixture CA and IP SAN. It read discovery and JWKS
once each and matched both document hashes to the issuer. This was a
transport check only. There was no Auth process. All three internal bridges
(`ui2253-issuer-5cb606ecaeb0-private`, `ui2253-issuer-05599cbd363d-private`,
`ui2253-issuer-2b7505e3b1e2-private`) and client
`83973fb18dd414b85a96159e7cceb6764f0fe5da0bdb9e63c03542c3f1261937` were
removed and checked absent.

Docker Desktop engine `3dbbbe66-1c98-4e0c-b0a6-f927c05e7341` ran seven
temporary PostgreSQL containers with tmpfs data. The final four
`ui2253-owner-` suffixes were `185d44c06c76`, `c7eb6ef810f9`, `cf59ccbbc2cf`
and `167c0df0cc4f`. Development runs used `3be7d4af3bc2`, `da3cec2bf803`
and `8df27b657583`. All seven were stopped, removed and checked absent.
Local `ui2253-qualification` retains the run logs, full IDs, binary and
registration hashes and public test inputs. Linux scratch copies were retired.
No compatible inactive Flow build output was available. Codex budgeted
6 GiB of temporary output plus a 20 GiB reserve on Windows, with
44,961,538,048 bytes free before compilation. Targeted Cargo cleanup retired
`ui2253-flow-target` after testing. Host free space rose by 2,368,499,712 bytes.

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
