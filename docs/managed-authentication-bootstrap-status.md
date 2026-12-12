# Managed authentication bootstrap status

This source checkpoint adds read-only owner observations and an installer report
for interrupted first-administrator bootstrap. It continues the packaged startup
implementation in PR [#2253](https://github.com/ElevenID/marty-ui/pull/2253).
The new paths have not been built or executed. Test, service, signed-installer
and installed-provider qualification remain outstanding.

## What the report establishes

A saved installer result records an earlier operation. It does not establish
that the administrator link, Flow definition or application binding still has
that state. The new observation path compares the current owners with the exact
authenticated bootstrap request and retained results. It can also describe the
interval after Organization links the administrator and before Flow completes.

The report is diagnostic. It cannot complete a pending operation, recreate a
missing result, authorize retry, apply a grant, revoke an identity or declare an
installation ready. The existing external activation guard still rejects
`apply-bootstrap` and `rollback-bootstrap` until their qualification is complete.

## Installer entry points

The existing command retains its file-only behavior:

```sh
marty-deploy oidc inspect-bootstrap --install-dir /absolute/installation
```

It returns the existing `elevenid.installer-managed-auth-status/v1` schema with
`stored_evidence_only: true`. It does not contact Docker or the owners.

The live source path requires the same explicit verification inputs used by
the signed bootstrap consumer:

```sh
marty-deploy oidc inspect-bootstrap \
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
`elevenid.installer-managed-auth-live-status/v1`. It includes the exact
installation, request and authorization hash, both validated owner observations,
retained result/intent hashes, an `owner_state` and an `evidence_comparison`.
Raw provider subjects, database credentials, container environment and command
diagnostics do not enter the report. A failed, stale or invalid owner observation
is `null`; the combined state is `unavailable`, never `not_applied`.

### Combined owner states

| `owner_state` | Organization observation | Flow observation |
| --- | --- | --- |
| `not_applied` | Original administrator remains eligible and unbound | No receipt, binding, definition or conflicting owner exists |
| `organization_linked_flow_pending` | Exact administrator link is active | Flow has not applied the request |
| `applied` | Exact administrator link is active | Exact durable apply receipt and current binding/definition agree |
| `flow_rolled_back_organization_linked` | Exact administrator link is still active | Exact owned Flow binding is disabled with its rollback receipt |
| `rolled_back` | Exact administrator link is tombstoned | Exact owned Flow rollback receipt and current state agree |
| `drift` | An owner reports changed state, or the two observations form an inconsistent combination | No recovery action is inferred |
| `unavailable` | At least one owner could not be observed and validated | An unavailable read is not evidence of absence |

`evidence_comparison` separately distinguishes matching apply/rollback results,
partial bootstrap without an aggregate result, both owners applied without an
aggregate result, rollback progress without a final result, differences from a
retained result, and unavailable observations. A rollback-progress classification
requires an intent bound to the same authorization, fixed rollback service and
exact predecessor. Displayed hashes refer to the same bytes used for comparison;
the reader rechecks retained evidence before returning.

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

Organization's local `oidc-bootstrap-status` accepts a bounded stdin request
with schema
`elevenid.installer-managed-auth-organization-status-request/v1`, exact installation,
request, authorization hash, organization, member, principal, issuer and subject.
It returns `elevenid.installer-managed-auth-organization-status/v1` with an
identity digest and state `unbound`, `linked`, `revoked` or `drift`.
It validates the existing schema, organization, member, roles and identity tuple
in one `REPEATABLE READ READ ONLY` transaction. The unbound state also requires
the original unique startup-administrator selection and no occupied identity
state. No member, role, link, receipt or migration is written.

Organization retains a canonical identity tuple, not an installation-bound
bootstrap request receipt. Echoed installation and authorization fields correlate
the observation with the question being asked. They do not independently prove
which installation created the tuple. The installer supplies the authenticated
grant and retained execution evidence.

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

## Remaining qualification

Run the actual packaged startup first, then qualify these status cases against
the signed installation and native owners: untouched state; Organization complete
with Flow absent; both owners complete with a missing aggregate result; Flow
rollback complete before Organization revocation; complete rollback; changed
membership, binding or definition; conflicting receipt; unavailable owner; and
changed retained evidence. Preserve original failures and do not synthesize
completion receipts.

These source changes do not complete M1 startup execution, M2 signed recovery
and rollback acceptance, or M3 installed Keycloak/Supabase and credential journeys.
