# Auth and Organization: native Apalis outbox cutover

This branch is stacked on the MMF integration
([MMF #169](https://github.com/ElevenID/marty-microservices-framework/pull/169)),
the [Apalis PostgreSQL restricted-role fork #3](https://github.com/ElevenID/apalis-postgres/pull/3)
and [Platform #110](https://github.com/ElevenID/platform/pull/110).
All MMF dependencies must resolve to one revision, including the two
transitive Platform crates. The application patches apalis-core and
apalis-postgres at the workspace root; dependency-local patches do not
propagate. Auth and Organization retain their existing transactional
enqueue, worker startup, and transport APIs. Native job queues are
`mmf.outbox/auth` and `mmf.outbox/organization`, scoped by queue
and exact tenant metadata. This does not change organization-managed
authentication, midPoint or Marty authorization decisions.

## Draft qualification gate

The MMF fork was tested with a PostgreSQL 18.7 ordinary role denied access
to public/auth/storage (no extension installation). The native 16-test
suite, 7 MMF unit tests and 5 live adapter/qualification tests passed.
Platform's two affected crates passed `cargo check --locked`.

The full Application and standalone feature-regression lockfiles were refreshed
with the repository's existing restricted private-fork credential helper on
[the lockfile qualification branch](https://github.com/ElevenID/marty-ui/actions/runs/53037347705).
Both passed offline `cargo metadata --locked` with the exact Apalis core and
PostgreSQL fork revisions, one MMF revision, no `mmf-workflow`, and unchanged
private cryptographic fork revisions. The standalone probe mirrors the production
patch table. The Flow manifest constrains the selected core/backend versions so
Cargo cannot silently fall back to an unfenced registry version. Full service
compilation and runtime qualification remain required.

From an authorized Application checkout, preserving the current lockfile
as the seed, run:

```sh
cd rust
cargo update -p aws-credential-types -p aws-sdk-kms \
  -p aws-smithy-async -p aws-smithy-http -p aws-smithy-http-client \
  -p aws-smithy-runtime-api -p aws-smithy-runtime-api-macros \
  -p aws-smithy-types
cargo metadata --locked --format-version 1
cargo check --locked -p marty-auth -p marty-organization
cargo test --locked -p marty-organization --test application_postgres_integration
cargo test --locked -p marty-auth --test persistence_contract
cargo test --locked -p marty-selfhost-acceptance --test managed_postgres_contract -- --ignored
```

Use disposable PostgreSQL databases, configuring `ORGANIZATION_POSTGRES_TEST_URL` and `AUTH_POSTGRES_TEST_URL` and the managed-postgres harness via `MARTY_TEST_POSTGRES_BIN_DIR`. The source-bound cache fixture passed 24 tests. Review the full lock diff for incidental upgrades,
one MMF source/revision, one apalis-core source, and unchanged security
patches. If the exact pinned SDK's transitive requirements need more
updates, resolve them in the full graph rather than substituting a partial
lockfile. Check the normal application CI and security/license policy.
No paid CI runners are required. Ensure the draft Platform branch agrees
with main before merging (it starts from the application's existing Platform
pin, not current Platform main).

## Existing databases

Follow the MMF migration runbook. Stop every old outbox producer and worker
for that database, including Auth and Organization; back up and verify the
database; reconcile in-flight external side effects; and prevent old
versions from restarting. Use the MMF operator command with
`MMF_MIGRATION_DATABASE_URL` configured securely:

```sh
cargo run --locked -p mmf-messaging --features postgres \
  --example migrate_apalis_outbox -- --confirm-all-legacy-workers-stopped
```

Run that command from the pinned **MMF repository** checkout, not from the
Application workspace. The move is database-wide and atomic; legacy table
is removed, independent inbox retained. Fresh installations need no legacy
move and require no PostgreSQL extensions. Do not start old and new binaries
against the same database. Qualify new service health, native enqueue and
publish, queue isolation, retries, and receiver idempotency before resuming
traffic. A production cutover or rollback was not performed by this branch.

## Workflow retirement and next callback cutover

The workflow-retirement dependency pins include [MMF #170](https://github.com/ElevenID/marty-microservices-framework/pull/170)
and [Platform #111](https://github.com/ElevenID/platform/pull/111). Flow no
longer depends on the custom MMF workflow crate. Its only reference was an
unused duplicate retry calculation; the active callback retry is unchanged.
Both `rust/Cargo.lock` and `.github/feature-regression/rust-probe/Cargo.lock`
are now resolved with no `mmf-workflow` package. Run the Flow behavior
contract and PostgreSQL callback integration tests in addition to the Auth
and Organization gates above.

## Flow callback native queue cutover

The follow-up branch replaces Flow's custom due polling, claim tokens, lease
recovery and scheduling with native Apalis on the existing production outbox
fork pins. It does not depend on the experimental workflow fork. The
`flow.callbacks` job contains only a random native ID and JSON `null`.
Webhook payload, destination, tenant, signing, event identity, and expiry
remain in the Flow record. Native enqueue is in the existing finalization
transaction; a fenced native ACK and callback status/success scrub are
committed together. The native worker's automatic ACK is disabled for this
handler because a separate ACK would break the transactional boundary.
HTTP effects remain at-least-once, with the existing stable event ID.

Flow now passes its domain `CallbackEvent` directly through preparation and
finalization; the redundant MMF Message envelope and direct `mmf-messaging`
dependency are removed. The private prepared-callback correspondence digest
uses a new domain version for the changed representation; the public receipt
and signed HTTP payload formats do not change.

The callback retry limit is persisted when a job is admitted, and a new
configuration may reduce but not extend that limit. Retry delays retain the
existing bounded exponential timing, with scheduling owned by Apalis. The configured batch size now caps in-flight
workers, while native fetches use one job at a time to avoid holding unstarted
claims; request timeouts are capped below short claim leases. Existing
allowlist, signature, CA and no-redirect requirements remain in force.
A domain retention sweep runs even when delivery is disabled, projects
exhausted jobs and scrubs expired callback records; native cleanup uses
backend-owned terminal/expiry operations. A deleted parent leaves only a
random, payload-free native record, which is stopped without delivery when
claimed and removed by terminal retention.

**Existing database migration:** stop all Flow writers AND delivery workers,
take a verified backup, reconcile in-flight HTTP delivery with receivers,
and prevent old binaries from restarting. Run the normal Flow schema migration
with `FLOW_CALLBACK_APALIS_CUTOVER_CONFIRMED=true` only for that migration
process. It refuses legacy schemas without confirmation. Migration preserves
pending/retry/in-flight attempt counters, due time and expiry, marks exhausted
records dead-lettered, scrubs expired records, and removes legacy lease columns
and due index. It uses the configured max attempts for historical rows because
the old record did not persist that limit. New-install migration is automatic;
repeated migrations don't recreate native jobs or reset claims. Do not perform
a mixed-version rollout: the legacy worker and producer fail closed against
the new schema.

Qualify in a disposable database before cutover, including
`FLOW_CALLBACK_APALIS_TEST_URL` (localhost database named
`flow_callback_native_test`, initially empty) and:
```sh
cargo test --locked -p marty-flow --lib native_callback_fencing_retry_and_retention_when_configured
cargo test --locked -p marty-flow --test postgres_integration
cargo test --locked -p marty-flow --test migration_behavior
```
The native callback regression verifies a stale claim cannot change Flow,
rollback when the domain update fails, actual signed HTTP retry and success,
and expiry scrubbing. The refreshed lockfiles pass exact-source and offline metadata qualification;
full Application runtime qualification remains outstanding. No production cutover performed.

For genuine multi-step workflows, evaluate the matching claim-fenced
Apalis core/workflow and PostgreSQL fork branches
`feat/atomic-workflow-transitions`. They are separate from the current
production outbox pin, require backend-specific qualification, and do not
make external handler effects exactly-once. No callback or workflow
production cutover is performed by this retirement branch.

## Final scheduler retirement

[MMF #171](https://github.com/ElevenID/marty-microservices-framework/pull/171) removes the unused in-memory delivery store and its test-only claim state machine. The independent memory message transport and native backend routing remain. Platform #111 and both Application lockfiles now agree with MMF #171. Compared to the preceding qualified lockfiles, only the MMF and Platform source revisions changed. Six local messaging unit tests, five live restricted-role PostgreSQL tests, and the two Platform crate checks passed. The public dev/release compiler recipes have been regenerated with the exact pinned compiler image ([run 53043030501](https://github.com/ElevenID/marty-ui/actions/runs/53043030501)); the existing verification gate remains intact. The dev recipe contains 790 unique public units, the release recipe 740. Both are subsets of the new Application registry lock graph. The reconciled Platform branch includes main's patched P-521 lock and the standalone operator MMF pin; [run 53043585017](https://github.com/ElevenID/marty-ui/actions/runs/53043585017) authenticates the corresponding refreshed Application lockfiles. Only the Platform revision changed from the tested service candidate.

[Auth, Organization and Flow qualification](https://github.com/ElevenID/marty-ui/actions/runs/53037622865) passed 15 tests (one separately configured passport fenced-role case ignored). The broader managed PostgreSQL owner rehearsal on PostgreSQL 18.7 failed in the existing issuance observation exact-catalog check, not the Apalis outbox; PostgreSQL 16, the version used by the external-observation admission gate, is being qualified separately. Do not weaken schema checks or perform a production migration until readiness is established.
