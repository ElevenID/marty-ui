# Managed authentication bootstrap ownership and recovery

This runbook describes durable Organization ownership, read-only owner
observations, re-entry after complete local preparation, explicit setup-stage
reconciliation and continuation after completed first-administrator bootstrap.
It continues the packaged startup implementation in PR
[#2253](https://github.com/ElevenID/marty-ui/pull/2253).
Production compilation and the focused installer regression checks have now
passed; see the [qualification record](managed-authentication-qualification.md).
Docker/service execution, signed-installer recovery and installed-provider
qualification remain outstanding.

## What the report establishes

A saved installer result records an earlier operation. It does not establish
that the administrator link, Flow definition or application binding still has
that state. The new observation path compares the current owners with the exact
authenticated bootstrap request and retained results. It can also describe the
interval after Organization links the administrator and before Flow completes.

The report is diagnostic. It cannot complete a pending operation, recreate a
missing result, authorize retry, apply a grant, revoke an identity or declare an
installation ready. The existing external activation guard still rejects
`apply-bootstrap`, `resume-bootstrap`, `rollback-bootstrap`,
`reconcile-bootstrap` and `reconcile-bootstrap-rollback` until their qualification
is complete.

## Installer entry points

The existing command retains its file-only behavior:

```sh
marty-deploy external-oidc inspect-bootstrap --install-dir /absolute/installation
```

It returns the existing `elevenid.installer-managed-auth-status/v1` schema with
`stored_evidence_only: true`. It does not contact Docker or the owners.

The live source path requires the same explicit verification inputs used by
the signed bootstrap consumer:

```sh
marty-deploy external-oidc inspect-bootstrap \
  --install-dir /absolute/installation \
  --authorization-file /absolute/managed-auth-authorization.json \
  --docker-bin /absolute/docker \
  --verification-tools-dir /absolute/verification-tools \
  --gh-bin /absolute/gh
```

This form verifies the original release admission, inventory, operator and
protected-producer authorization using the existing verifier. The supplied
authorization must equal any retained authorization. Historical authorization
may be inspected after expiry; inspection does not extend its write lifetime.
The source contract does not provide a local signing or draft-branch substitute
for the protected `stack-release` producer.

Live inspection returns
`elevenid.installer-managed-auth-live-status/v3`. It includes the exact
installation, request and authorization hash, both validated owner observations,
retained result/intent hashes, an `owner_state` and an `evidence_comparison`.
The `setup_jobs` section separately describes retained apply/rollback execution
evidence; it does not claim to have observed a partial helper live.
Raw provider subjects, database credentials, container environment and command
diagnostics do not enter the report. A failed, stale or invalid owner observation
is `null`; the combined state is `unavailable`, never `not_applied`.

### Combined owner states

| `owner_state` | Organization observation | Flow observation |
| --- | --- | --- |
| `not_applied` | Original administrator remains eligible and unbound | No receipt, binding, definition or conflicting owner exists |
| `organization_applied_flow_pending` | Exact durable apply receipt and current administrator link agree | Flow has not applied the request |
| `applied` | Exact durable apply receipt and current administrator link agree | Exact durable apply receipt and current binding/definition agree |
| `flow_rolled_back_organization_applied` | Exact owned administrator link is still active | Exact owned Flow binding is disabled with its rollback receipt |
| `rolled_back` | Exact durable rollback receipt and current administrator tombstone agree | Exact owned Flow rollback receipt and current state agree |
| `organization_unowned` | The identity tuple exists without this request's durable Organization receipt | Flow is observable and does not report drift; ownership is not inferred |
| `drift` | An owner reports changed state, or the two observations form an inconsistent combination | No recovery action is inferred |
| `unavailable` | At least one owner could not be observed and validated | An unavailable read is not evidence of absence |

`evidence_comparison` separately distinguishes matching apply/rollback results,
partial bootstrap without an aggregate result, both owners applied without an
aggregate result, rollback progress without a final result, differences from a
retained result, and unavailable observations. A rollback-progress classification
requires an intent bound to the same authorization, fixed rollback service and
exact predecessor. Displayed hashes refer to the same bytes used for comparison;
the reader rechecks retained evidence before returning.

New aggregate results use `elevenid.installer-managed-auth-result/v2`, retaining
the structured Organization receipt and the hash of its exact output bytes.
Matching an aggregate requires both owner receipts to agree. Historical `/v1`
results and exact legacy input pairs remain readable, including interrupted
sessions with no aggregate. A historical text confirmation cannot prove native
ownership or authorize rollback. Reports distinguish
`organization_ownership_unproven` and `legacy_result_not_ownership_proof` from
matching native receipts.

Every live report preserves:

```json
{
  "read_only": true,
  "stored_evidence_only": false,
  "cross_owner_snapshot_atomic": false,
  "project_resources_qualified": false,
  "installation_ready": false,
  "automatic_replay_allowed": false
}
```

Each owner uses its own database snapshot. Their observations are sequential and
must not be treated as an atomic transaction across services. The report describes
owner data consistency; it does not establish provider availability, current
registry readiness, a successful login or complete runtime health.

## Owner commands and data ownership

### Organization durable bootstrap

Organization's local `installer-auth-bootstrap` accepts the bounded stdin schema
`elevenid.installer-managed-auth-organization/v1` with operation `apply`, `status`
or `rollback`. It binds the installation, request, authorization hash,
organization, member, canonical principal, issuer, subject and original grant
lifetime. The installer verifies the signed grant before invoking the local
owner; the owner command's request hash is correlation, not a signature check.

Ordinary migration `0011_installer_auth_bootstrap.sql` creates the durable receipt
table. The local owner validates that schema and never runs migrations. A fresh
apply requires the original unique, active, unbound startup administrator under
the Organization/member locks. It uses the existing canonical link writer and
commits the principal, link snapshot and receipt in the same transaction. The
database clock is checked before writing and again before commit. Existing
links without this exact receipt cannot be adopted, even when their tuple matches.

The receipt schema is
`elevenid.installer-managed-auth-organization-receipt/v1`. Its canonical Apply-form
request digest includes the exact scope, authorization hash and UTC-normalized
grant timestamps, replacing the raw subject with its identity digest. The table
retains the exact identity-link snapshot and original request ownership; neither
receipts nor observations expose the raw subject. An exact current apply retry
can return its recorded receipt after expiry without rewriting state. A rolled-back
request cannot apply again.

Rollback requires the original owned receipt and unchanged organization, member
and link. It uses the canonical revocation writer and commits the tombstone and
rollback receipt atomically. The canonical principal and roles remain intact;
no member reset or identity reassignment is performed. Repeating the exact
completed rollback returns its existing receipt without writes.

The status operation returns
`elevenid.installer-managed-auth-organization-owned-status/v1` and uses a single
`REPEATABLE READ READ ONLY` snapshot of schema, receipt, conflicts, membership
and current identity. States are `not_applied`, `applied`, `rolled_back`, `unowned`
and `drift`. Applied/rolled-back states require the matching immutable request,
exact current link snapshot and reconstructed original receipt. An existing
tuple without a receipt is `unowned`; conflicting or changed ownership is
`drift`. Status never acquires a mutation lock or enters the write method.

### Historical tuple diagnostic and Flow

Organization's existing local `oidc-bootstrap-status` accepts a bounded stdin request
with schema
`elevenid.installer-managed-auth-organization-status-request/v1`, exact installation,
request, authorization hash, organization, member, principal, issuer and subject.
It returns `elevenid.installer-managed-auth-organization-status/v1` with an
identity digest and state `unbound`, `linked`, `revoked` or `drift`.
It validates the existing schema, organization, member, roles and identity tuple
in one `REPEATABLE READ READ ONLY` transaction. The unbound state also requires
the original unique startup-administrator selection and no occupied identity
state. No member, role, link, receipt or migration is written.

That older tuple diagnostic preserves its external contract. Its echoed
installation and authorization fields correlate the question and do not prove
which request created the tuple. Live installer inspection now uses the durable
owner status above. Ordinary operator identity-link commands and the packaged
Auth startup fixture keep their existing behavior.

Flow's existing local `installer-auth-bootstrap` command accepts the existing
request shape with `operation: "status"`. It returns
`elevenid.installer-managed-auth-flow-status/v1`, with state `not_applied`,
`applied`, `rolled_back` or `drift`. The original Apply-form request digest binds
the full request. A single read-only repeatable snapshot includes schema and
tenant validation, the durable receipt, current definition and current binding.
No receipt is considered absent if a conflicting application owner, definition
or binding occupies the requested scope.

For an applied or rolled-back result, Flow compares current data with the durable
snapshots, validates the canonical OIDC graph, original definition metadata,
client/registration configuration, account policy and configuration digests,
and checks the original saved receipt. The returned receipt retains its actual
Apply or Rollback operation. Status cannot enter the existing mutation method.
Historical consistency does not depend on resolving a newer provider registry.

## Runtime transport and interruptions

The installer reuses the admitted Compose session, exact retained Organization
and Flow container IDs, digest-pinned service images, current-user Docker binding
and existing bounded process runner. It checks each owner's configuration,
runtime policy, attached owned networks/volumes and process identity before and
after its fixed status command. Both owners must already be running; this path
never starts or replaces a container.

Requests use anonymous private stdin files. The fixed command resolves the
installed service's mounted secret files through its normal loader, then runs
the local status command as UID/GID `10001:10001`. There are no arbitrary SQL,
executable, endpoint, shell-fragment or mutation-operation arguments. The lower
transport separately rejects non-status operations. Input/output are bounded to
64 KiB, each exec has a 45-second limit, and Docker inspection shares a 120-second
total deadline. Each owner also bounds its own database operation. Cancelling a
Docker client cannot prove that a daemon-side exec has exited.

Only the two retained owners are observed. An incomplete bootstrap setup
container does not become accepted and does not block these owner diagnostics.
The complete-project resource census, cleanup and mutation admission rules remain
unchanged. The runner creates only temporary local transport files; it does not
write installer evidence, start a service or alter application data.

## Explicit continuation after completed bootstrap

`resume-bootstrap` is a gated source path for finishing the existing installation
after both native owners and their setup job have completed successfully. It
requires the same five absolute-path inputs as apply: `--install-dir`,
`--authorization-file`, `--docker-bin`, `--verification-tools-dir` and `--gh-bin`.
The external activation guard still refuses this command before execution.

Continuation verifies the original signed authorization and release admission,
the retained native request files, the version-2 aggregate and both exact owner
outputs, the successful applied Compose session, and fresh matching native owner
receipts. The complete live project resource census must match its retained
ownership. The same installation lock remains held through continuation.

| Retained public-startup evidence | Source behavior |
| --- | --- |
| No public intent, result, session or handoff | Start the public runtime once through the existing admitted Compose path, then retain its successful session and handoff. |
| Complete successful public intent/result/session, handoff missing | Revalidate the original completion and live owned runtime, then write the missing handoff. |
| Complete public evidence and exact handoff | Revalidate and return that existing handoff without rewriting it. |
| Unpaired public intent/result, failed or unknown job, missing applied session/aggregate, legacy text result, changed owners/resources, or any rollback evidence | Refuse continuation and preserve the original evidence. |

The public intent must name the original fixed command, selected runtime closure,
configuration and prior resources. An observation cannot replace a missing
Compose completion or session. An expired original grant may finish an already
completed native apply; it cannot authorize a first principal/link/binding write.
Continuation never invokes either owner bootstrap writer or replays a setup job.
Normal apply and explicit continuation share the final startup/handoff path.

Owner and retained-evidence checks run again before the handoff is written or
returned. The handoff preserves its existing version-1 schema and hashes the
original aggregate and successful public session. It continues to state
`installed_journey_qualified: false`, `installation_ready: false` and
`automatic_replay_allowed: false`. Sequential owner observations are not a
cross-service transaction.

An interrupted setup execution remains a separate recovery boundary.
`resume-bootstrap` requires its completed setup session and aggregate. The
custody lifecycle below retains the helper identity before starting it; explicit
reconciliation can advance only its successful phase prefixes or finish local
publication from the complete original execution chain. Missing or failed
execution results cannot be supplied by owner observations.

## Setup-job custody

New apply and rollback jobs use three separate native operations:

1. **Create without starting.** The selected helper must be absent, and the
   complete previous project census and dependency health must be valid. Compose
   creates only that fixed helper without dependencies or replacement. The
   successful create receipt records its full ID and never-started timestamps.
2. **Start the recorded ID.** Before starting, the installer rechecks the exact
   successful creation, unchanged resource census and still-created helper.
   An exclusive intent names `docker start` and that full ID. The start result
   retains the original execution timestamp and validates the acknowledgement.
3. **Wait for that execution.** The installer validates the recorded start and
   original timestamp, records an exclusive `docker wait` intent for the same
   ID, and checks the client result, returned job exit code and inspected terminal
   state. The ordinary final setup result describes this actual wait operation.

Every phase has its own immutable intent/result pair. Image, configuration,
input-file hashes, project/engine identity, service selection and complete
predecessor resources remain bound across the six records. Only the selected
helper's original execution timestamps may advance; unrelated containers,
networks and volumes remain exact. Restarted or replaced helpers cannot complete
the recorded execution. The ordinary read-only inspection job keeps its existing
setup path.

New `elevenid.installer-managed-auth-session/v2` records pin
`setup_execution_sha256`, a digest of all six original phase records. The
Organization/Flow result aggregate remains version 2, and still independently
validates the owner outputs. Historical setup sessions remain version 1 and
require their exact original combined Compose command, no new custody stages,
and no execution digest. Public-session and handoff schemas remain version 1.
Removing a custody field or relabelling a new session cannot downgrade it into
historical evidence.

Failed or lost create/start/wait results remain authoritative failures or unknown
outcomes. The installer neither repeats a phase nor converts a later observed
exit into an earlier successful client result. A helper may continue after a
client timeout; preserve the recorded phase and private owner outputs.

### Re-entry after complete preparation and before helper creation

The existing `apply-bootstrap` and `rollback-bootstrap` commands can re-enter one
earlier boundary: all local preparation and the fixed outer operation intent
were retained, but no selected Compose phase was attempted. Use the same five
absolute-path inputs listed for continuation. This adds no command or unsigned
recovery path; the same closed activation guard applies.
A fresh invocation keeps its ordinary initial preparation; the re-entry rules
below apply to an already retained attempt.

The supplied authorization and its Sigstore/provenance proof bytes must match
the full retained preparation. The consumer captures those proof bytes before
verification, compares them again afterward and retains the captured bytes.
The authenticated marker, all four native request files, managed environment,
registry and original predecessor must also validate exactly. The selected
operation's aggregate, setup session and all six Compose intent/result records
must be absent. The original live resource census must match the predecessor,
with the selected helper absent, before the first exclusive create intent is
written. Re-entry uses the already available admitted images and skips image
pulling; a fresh invocation retains its ordinary image acquisition.

The installer holds and rechecks the same private output directory and its
contents. Apply requires that directory to be empty. Rollback requires exactly
the original validated `organization-applied.json` and `flow-applied.json` files;
rollback outputs or unexpected entries are refused. Retained preparation files
and the outer intent are reused unchanged. The helper's create/start/wait records
and native output files are produced by the normal first execution.
The directory binding is checked before create/start and before session/aggregate
publication. Completed apply permits exactly its two output files; completed
rollback permits those original files plus the two rollback outputs. This binds
the directory used during the invocation; it does not retrospectively prove when
that directory was created.

| Retained preparation and execution evidence | Existing apply/rollback command behavior |
| --- | --- |
| Exact complete preparation and outer intent; no selected phase, setup session or aggregate | Revalidate the signed request, predecessor and output directory, then execute the first helper lifecycle through the ordinary admitted path. |
| Missing preparation file or intent, truncated/malformed or conflicting bytes, or a historical output-directory-only state | Refuse; do not fill missing preparation, replace files or adopt the directory as authority. |
| Any selected Compose intent or result exists | Refuse; never fall back to fresh creation or automatically dispatch reconciliation. Only the separate successful-prefix reconciliation contract below can continue that execution. |
| Selected setup session or aggregate already exists | Refuse first-job re-entry; use completed apply continuation or read-only inspection as applicable. |

The original apply grant must remain live, with fresh reviewed identity evidence,
before first create and again before first start. Retaining that grant does not
extend its lifetime. Rollback preserves the existing exact owned-request and
expiry rules. Fresh invocation, prepared re-entry and setup reconciliation share
the same predecessor admission: incomplete public-startup artifacts cannot be
skipped to select an earlier baseline.

After successful native completion, ordinary `apply-bootstrap` still enters the
existing public-startup/handoff continuation. `rollback-bootstrap` returns its
rollback result. The reconciliation commands below keep their narrower return
boundary: apply reconciliation publishes its aggregate and requires a separate
`resume-bootstrap` for public startup.

### Explicit reconciliation of incomplete setup stages

Two separate gated commands select the original apply or rollback direction:

```sh
marty-deploy external-oidc reconcile-bootstrap \
  --install-dir /absolute/installation \
  --authorization-file /absolute/managed-auth-authorization.json \
  --docker-bin /absolute/docker \
  --verification-tools-dir /absolute/verification-tools \
  --gh-bin /absolute/gh

marty-deploy external-oidc reconcile-bootstrap-rollback \
  --install-dir /absolute/installation \
  --authorization-file /absolute/managed-auth-authorization.json \
  --docker-bin /absolute/docker \
  --verification-tools-dir /absolute/verification-tools \
  --gh-bin /absolute/gh
```

These commands describe the source contract; the unchanged activation guard
refuses them before execution. Each requires the original retained signed
authorization, authenticated native requests, fixed operation intent and exact
predecessor session. The existing verifier rechecks the release admission,
inventory, operator and protected-producer signature. The same installation
lock remains held. Reconciliation never creates a new grant, request or helper,
and it accepts no caller-selected container ID or command. A first start lets
the original native owners produce their output files; local publication cannot
manufacture or replace those outputs.

| Original retained phase evidence | Permitted source action |
| --- | --- |
| Successful create intent/result; all four start/wait records absent | Revalidate the exact never-started helper and complete predecessor resources, start that recorded ID once, then perform the first wait. |
| Successful create and start pairs; both wait records absent | Revalidate the original helper ID and execution timestamp, then perform its first wait. |
| All six original phase records successful | Validate the completed execution, exact private native owner outputs and current owned state; retain the matching setup session or publish it if absent, then write the missing aggregate. No setup command runs. |
| No successful create pair, any unpaired or failed phase, conflicting evidence, changed helper/resources, or an existing target aggregate | Refuse reconciliation and preserve every original record. |

The successful create/start/wait records must share their original input hashes,
configuration, project/engine identity, predecessor census and full helper ID.
The helper must retain zero restarts and the original execution timestamp. The
source reuses the same native phase methods and their exclusive intent/result
writes; it never repairs an ambiguous intent or reruns a phase whose result is
lost. A later terminal observation or an owner database receipt cannot replace
the actual start acknowledgement or successful `docker wait` output.

A first apply start checks the original grant's live lifetime and reviewed
identity-evidence freshness again immediately before retaining the start intent.
Waiting for an already recorded start, or finishing local publication after all
six records succeed, may use that original authorization after expiry. This does
not extend an owner's mutation lifetime or turn a later owner failure into
success. Rollback retains its existing exact owned-request and expiry rules;
partial apply evidence is not sufficient authority to begin rollback.

`apply-bootstrap` and `reconcile-bootstrap` refuse any public-startup or rollback
evidence at admission. Both rollback entry points use the completed public
session when present, with its matching original intent/result and any existing
exact handoff. Otherwise, the public intent, result and handoff must all be
absent before the successful applied session can serve as the predecessor.
Partial public artifacts cannot be skipped.

Final publication requires both canonical native output receipts to match fresh
owner observations; the complete owned resource census is checked before and
after those reads. Owner observations remain sequential, with no cross-service
atomicity claim. An existing target
setup session is reused only if it exactly validates against the original chain
and predecessor; this covers interruption after session publication and before
the aggregate. The original phase records, native outputs and session are never
overwritten. Evidence bytes and absence are rechecked around the operation.

Apply reconciliation returns the version-2 aggregate and leaves public startup
to an explicit `resume-bootstrap`. Rollback reconciliation returns its missing
rollback aggregate without starting public services. An existing aggregate is
not rewritten: completed apply proceeds through `resume-bootstrap`, while
inspection can report an already completed rollback. Every result retains
`installation_ready: false` and `automatic_replay_allowed: false`.

### Retained job diagnostics

The live report's `setup_jobs` section uses
`elevenid.installer-managed-auth-job-evidence/v1`, with `read_only: true` and
fixed apply/rollback entries:

| State | Meaning |
| --- | --- |
| `absent` | No setup session or phase record exists. This is a file observation, not proof about Docker state. |
| `retained_records_unqualified` | One or more phase records exist without a validated completed setup session. |
| `historical_completed_job` | The original version-1 combined-operation session validates; no new custody-chain claim is made. |
| `completed_custody_chain` | The version-2 session and all six original phase records validate together. |

The section reports only phase/session hashes and the validated execution digest.
Each entry states `stored_evidence_only: true`, `live_helper_observed: false` and
`automatic_replay_allowed: false`. It exposes no helper stdout, status rows,
configuration, mounted paths or provider subject. All cached records, including
their absence, are rechecked after the owner observations. Partial-record hashes
provide inspection evidence; they do not authorize starting, replaying or adopting
a helper. A successful prefix without a completed session remains
`retained_records_unqualified` in inspection. Only the separate authenticated
reconciliation path can check whether its exact next phase is still permissible.
Complete preparation before the first create leaves that job's phase evidence
`absent`; this observation does not authorize existing-command re-entry.

## Remaining qualification

Run the actual packaged startup first, then qualify these status cases against
the signed installation and native owners: untouched state; Organization complete
with Flow absent; both owners complete with a missing aggregate result; Flow
rollback complete before Organization revocation; complete rollback; changed
membership, binding or definition; matching legacy tuple without ownership;
conflicting receipt; unavailable owner; and
changed retained evidence. Preserve original failures and do not synthesize
completion receipts.

Qualify continuation after completed owner apply but before public startup;
after complete public startup but before handoff; and with an existing exact
handoff. Include expired original authorization, owner drift, unavailable owners,
changed resource custody, incomplete public artifacts and rollback evidence.
Also qualify interruptions before/after each create/start/wait record, lost or
failed client responses, nonzero job exits, helper restarts/replacement, unrelated
resource changes and tampered or downgraded execution-chain evidence. Reconciliation
qualification must cover both directions at the exact two-, four- and six-record
boundaries, a matching session with a missing aggregate, expired authorization
before a first apply start versus after the original start, and unavailable or
changed owners before publication. Confirm that failed/unpaired phases, existing
aggregates and legacy combined-operation evidence cannot be reconciled.

Qualify existing-command re-entry after complete preparation but before the first
create intent in both directions. Include changed proof bytes, missing or partial
preparation, a directory-only state, unexpected output entries, directory
replacement, changed predecessor resources, public artifacts without a session,
and an expired grant before create or start. Any selected phase file must prevent
the original command from creating another helper. These cases remain distinct
from successful-prefix reconciliation; neither path repairs a failed operation.

Production compilation and the focused output-directory, phase-prefix and closed
activation checks passed in the [qualification follow-up](managed-authentication-qualification.md).
These local checks do not establish Docker acknowledgement/timing behavior,
actual interruption recovery or owner/database outcomes. No service, Docker,
signed-bootstrap or CI execution was performed. M1 packaged startup, M2 signed
recovery and rollback acceptance, and M3 installed Keycloak/Supabase and credential
journeys remain outstanding.
