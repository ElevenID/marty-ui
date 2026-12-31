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

The Application full dependency resolution is blocked in the current
environment by private `ElevenID/ssi-elevenid` Git authentication.
The isolated public MMF dependency graph resolves after updating the
AWS SDK constraints: MMF 0.2.0 also carries newer exact AWS pins.
The Application lockfile is intentionally not fabricated from a partial
graph. **This draft is not build/merge-ready until the authentic full
workspace lockfile is regenerated and qualified.**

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

The follow-up dependency pins include [MMF #170](https://github.com/ElevenID/marty-microservices-framework/pull/170)
and [Platform #111](https://github.com/ElevenID/platform/pull/111). Flow no
longer depends on the custom MMF workflow crate. Its only reference was an
unused duplicate retry calculation; the active callback retry is unchanged.
Regenerate both `rust/Cargo.lock` and
`.github/feature-regression/rust-probe/Cargo.lock` from an authenticated
checkout; confirm no `mmf-workflow` package remains. Run the Flow behavior
contract and PostgreSQL callback integration tests in addition to the Auth
and Organization gates above.

Future callback cutover: use a single fenced Apalis job per event, NOT a
workflow graph. Keep the domain callback record as the authoritative owner
of payload, destination, retention and delivery status, with a native job
carrying only its opaque event ID. Enqueue in the same transaction as the
terminal Flow state and nonce consumption. The delivery handler must check
the current claim and expiration before signing/sending; fenced terminal
acknowledgement and payload/destination scrubbing must be transactional.
Preserve existing event ID, retry bounds, receiver idempotency, tenant
authorization, and parent deletion semantics. Qualify crash-after-send,
stale claim, expiry, retention, duplicate enqueue, and migration of pending,
failed and delivered records before deleting the bespoke claim/retry SQL
and worker scheduling. Do not introduce a second generic MMF scheduler.

For genuine multi-step workflows, evaluate the matching claim-fenced
Apalis core/workflow and PostgreSQL fork branches
`feat/atomic-workflow-transitions`. They are separate from the current
production outbox pin, require backend-specific qualification, and do not
make external handler effects exactly-once. No callback or workflow
production cutover is performed by this retirement branch.
