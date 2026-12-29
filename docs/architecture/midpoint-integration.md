# midPoint organization lifecycle migration

Status: accepted direction; implementation/qualification in progress. The
isolated [lab](../../deploy/midpoint/lab/README.md) is the first executable
slice, not production admission. midPoint is the intended standard
organization lifecycle authority, not another login provider.

## Ownership

| Owner | Responsibility |
| --- | --- |
| midPoint | Organizations, person lifecycle, memberships, roles, identity governance approvals and provisioning |
| Marty Flow | Approved versioned organization/application authentication bindings, assurance, credential/approval composition and delegated authorization |
| Marty Auth | Existing registry-selected provider transport, proof, session and ownership evidence |
| Organization facade | Existing GetOrganization, GetMember, GetMemberPermissions and domain-specific APIs; stable identity mapping, verified provider links, local authorization projection |
| MMF | Existing TenantMembershipProvider, transport, outbox/inbox and authorization primitives |
| Marty services | Trust, credential templates, issuance, verification, presentation, machine identities and delegation |
| Deployment | Provider registrations, OpenBao custody, versioned configuration and release qualification |

PR [#2253](https://github.com/ElevenID/marty-ui/pull/2253) remains an independent
authentication migration. Start from main and integrate its accepted changes
when available. Preserve the trusted provider registry and exact issuer/subject
ownership flow; midPoint does not issue a Marty session. Treat the console as a
separately registered relying party; qualify managed Keycloak issuer behavior
first, and direct Supabase independently. Do not accept raw browser tokens,
email matching, JIT linking, or provider roles as Marty authority. Keep
controlled break-glass recovery distinct from user login.

## Migration and data boundaries

- Map ordinary midPoint OrgType objects to stable Marty organization UUIDs.
  Map person OIDs to stable principal identifiers; do not use email or an
  upstream issuer's subject as a domain primary key. Keep organization-scoped
  membership IDs and exact verified identity links intact. Native midPoint
  tenantRef supports only one tenant per object; ordinary org assignments are
  a candidate, not proof of isolation. Test assigned role authorization and
  data visibility before allowing organization administrators into the console.
- Use a narrow authenticated REST/provisioning adapter, not direct access to
  the midPoint database. Reuse the existing service contracts and MMF
  transports, avoid a universal second policy engine or new authentication
  abstraction. No additional network service unless independently justified.
- Keep the local read model derived from versioned lifecycle changes with
  idempotency, durable reconciliation and explicit missing/stale state.
  Do not treat a cache TTL as revocation safety. Sensitive operations must
  retain the current serialized membership/role authorization guarantee
  (see locked_membership.rs); coordinate provider revocation with a local
  fence or retain local mutation authority until an equivalent protocol is
  proven. No direct administrative writer bypassing the revocation boundary.
- One authoritative lifecycle writer after cutover; no indefinite dual write.
  Validate exported/imported identifiers, memberships, role permissions,
  audit, and existing credential/flow references before switching. Maintain
  an explicit rollback plan and remove old CRUD, SCIM only where equivalent
  coverage is proven, and duplicated UI after acceptance.

## Shadow observation and governance candidate

The Organization service now contains a read-only midPoint client using
the existing workspace HTTP client. It deliberately has no startup wiring,
configuration switch, writer, or membership-provider implementation.
The shadow repository supplies already-mapped person and organization OIDs; the
client checks both response OIDs and inspects effective parent-organization
references. A missing or filtered reference yields `NotReported`, never a
deletion. The result does not grant permissions, prove direct assignment,
establish account activation, or identify a login subject. HTTP denial,
not-found, invalid responses and dependency failures are explicit failures.
The two reads are not an atomic snapshot; they cannot qualify revocation.

The lab includes a scoped REST reviewer role and a separate technical
observer role, both read-only. Dynamic manager relations and item-level
allowlists avoid granting a reviewer access to a shared person's other
affiliations. The observer is a trusted service identity, not a login
provider or a tenant user. The live lab verified the candidate REST read/denial semantics; the fixtures
are not production roles. Native UI, search and target-scoped writes remain
unqualified.

Before enabling any lifecycle writes, qualify these invariants:

1. A unique retained identity mapping links provider instance and OID to
   Marty organization/principal IDs; verified issuer/subject links are
   owned by Marty, not inferred from email or midPoint name.
2. Every governed change affecting an existing membership is admitted
   through the same local transaction/authorization fence as protected
   writes. Stage an intention and durably fence affected local permissions
   before allowing the remote change. Use the existing outbox machinery;
   no independent midPoint database writer or second event-bus service.
3. A timeout, missing object, ambiguous version, failed delivery, or restart
   must leave the affected change fenced until a trusted reconciliation
   proves the result. Never restore permissions based on an unversioned
   observation or guess whether a remote mutation committed.
4. Direct midPoint UI mutations, automatic provisioning and privileged
   maintenance must not bypass that protocol. Qualify native approval
   workflows as staged requests rather than direct lifecycle commits.
   If that cannot be demonstrated, keep current local mutation authority
   and do not activate midPoint-backed enforcement.

The console read role intentionally omits search, global shared-person
modification, assignment operations and credentials. In particular, a
selector on the shared person alone is insufficient to scope assignment
writes to one organization. Target-scoped assignment operations and
the native console navigation/theme must be qualified separately.

## Retained mapping checkpoint

Migration 0012 adds an append-only object mapping table in the existing
Organization database; numbers 0009–0011 remain reserved for #2253. The
single typed table reserves each object OID uniquely per midPoint instance;
a local organization and a canonical principal each map to one object in
that instance. The instance UUID is assigned by the trusted deployment
operator and must change when replacing the identity repository, not when
merely changing its URL. The client is bound to that explicit instance.

The operator-only repository method takes an exact existing member ID,
organization UUID and canonical v4 principal UUID, locks that local
membership, and records both mappings in one transaction. It never
overwrites conflicts, creates members, binds OIDC subjects, or grants
permissions. A shared canonical principal can map to the same midPoint
person across multiple organizations. Legacy noncanonical IDs require a
reviewed migration before mapping; the mapper is not evidence that an
existing UUID is canonical. No login claim or email is accepted as proof.
The verified identity-link ownership and installer flows in #2253 remain
separate. No remote endpoint or startup sync calls the mapper.

Shadow observation resolves the current member and both object mappings in
one database query within the selected instance before calling midPoint.
Its local status and remote link are diagnostics, not an atomic snapshot or
an authorization decision. Retain mappings after local deletion to avoid
silent OID reassignment; deliberate retirement, privacy retention and
instance replacement require an approved operator procedure before cutover.
The additive migration and PostgreSQL tests are not installed qualification.
Run the existing repository test target against a **disposable** database:
`cargo test -p marty-organization --test postgres_integration midpoint_mapping`
from `rust/`, with `ORGANIZATION_POSTGRES_TEST_URL` set to that database.
The fixture retains synthetic tombstones; never run it on production data.

## Staged revocation checkpoint

Migration 0013 and the internal application method stage a single existing
mapped membership revocation. The authenticated organization owner is
re-authorized with the existing locked membership/role permission check;
API keys and owner self-revocation are rejected. The method locks the target
member and organization, resolves only the retained OID mappings, and commits
a deactivated member with no role assignments, an immutable intent, and
the existing member-removed audit/outbox event in one transaction. Exact
operation retries do not emit a second event. The actor is retained in the
intent and the audit event. Cache invalidation follows the existing path.

A composite foreign key from the intent to the exact deactivated member
prevents status/identity changes or deletion of that row (including cascading
organization deletion); the existing unique member identity prevents
replacement by a second row. A role-insert guard locks the same member row,
and an intent-insert guard refuses outstanding roles or mismatched mappings.
This is an intentionally conservative first fence: it does not release a
member on a timeout or a remote observation. There is no release, completion,
or remote mutation path yet. Only synthetic disposable fixtures may invoke
the method until the native assignment write and reconciliation protocol
is qualified. Existing authorization contracts are unchanged for unstaged
members; the new foreign key and role guards require database/concurrency
qualification.

## Versioned assignment plans and readbacks

Migration 0014 retains the first observed direct ordinary organization
assignment ID, opaque object version and optional strong ETag for each
staged intent. Retrying preparation returns the retained candidate instead of
silently targeting a replacement assignment. Missing/ambiguous assignment
data, manager relations, duplicate IDs and mismatched people are not admitted.
A candidate delta deletes only that assignment container; it is inspectable
but is **not** authorized for dispatch. Readbacks are append-only diagnostics:
unchanged, still reported, changed, or not reported. The latter is not a
completion receipt or proof of a committed mutation. The local fence stays
in place in every case; no snapshot or credential is persisted.

The upstream [REST modify operation](https://docs.evolveum.com/midpoint/reference/master/interfaces/rest/operations/modify-op-rest/)
documents item deltas, but does not establish an atomic REST version
precondition. The [Prism delta semantics](https://docs.evolveum.com/midpoint/devel/prism/concepts/deltas/)
allow ID-only container deletion without checking value contents. A stale ID
must not become a write against a changed target. Do not assume a GET version
or an HTTP header implies server-side compare-and-swap.

The isolated lab checker now has an explicit conditional revocation probe:
require a strong ETag before the first write, change a synthetic description
to make the token obsolete, require a stale assignment deletion to be refused
with unchanged state, then require the fresh exact delete to preserve the
other organization. No production mutation code uses this probe. A successful
sequential probe is only preliminary evidence; qualify concurrent changes,
timeouts, native governance authorization and durable delivery before
admitting a dispatcher. If the stock API lacks the precondition, investigate
a narrow upstream-supported conditional-write extension or an equivalent
provably exclusive governance writer rather than inventing a local CAS.

Do not enable console writes, remote dispatch, controlled release or
re-enrollment, or switch lifecycle authority while these gates remain open.

## Live qualification checkpoint (2026-12-28)

Independent standard-runner [run 52382947713](https://github.com/ElevenID/marty-ui/actions/runs/52382947713)
started midPoint and PostgreSQL, reached authenticated REST in 40.7 seconds
after starting the application, and imported all eight synthetic fixtures.
The first probe exposed Prism JSON's singleton multi-valued representation.
The Python checker and Rust observation/reconciliation readers now accept
objects and arrays for those fields, while rejecting malformed values.

Fresh [run 52383324412](https://github.com/ElevenID/marty-ui/actions/runs/52383324412)
reached authenticated REST in 35.5 seconds, imported all eight fixtures,
and passed scoped visibility, cross-organization isolation, observer links
and negative write checks. The conditional probe stopped before its first
write because the stock 4.11.2 GET provided no strong ETag. This is a real
qualification failure, not evidence that stale writes are safe or that
every upstream API lacks a conditional operation. The existing local
authorization fence and the no-dispatch decision remain intact.

### Next qualification priority: native lifecycle, not another CRUD engine

Prefer midPoint-native assignment requests, approval and provisioning
configuration over a new custom Marty-to-midPoint write engine. Determine
whether a native approval/provisioning stage can insist on a durable Marty
fence acknowledgement before committing an access-affecting governance
change. Evaluate retries, rejected approval, administrator bypass, process
restart, concurrent changes and a second organization surviving removal.
Use upstream-supported resource mappings and reconciliation rather than
a custom event bus whenever they satisfy those requirements. A notification
or periodic sync alone must not qualify as the fence.

If an unavoidable direct REST write remains, investigate an upstream
conditional modify feature at the model/repository boundary first. An
optimistic-locking version internally does not establish an atomic REST
precondition. Do not expose an unqualified writer, implement a second
lifecycle UI, or accept a proxy-side GET-then-PATCH as CAS. Retain local
mutation authority until the native lifecycle path passes the same fence
invariants above. The console's tenant-scoped write/search and login tests
remain separate, as does Marty provider selection.

## Native removal approval qualification (2026-12-28)

Stock 4.11.2 live qualification used a separate synthetic organization and member
with a second unrelated organization. Two role-local configurations failed:
[direct inducement](https://github.com/ElevenID/marty-ui/actions/runs/52421012862)
and [higher-order metarole](https://github.com/ElevenID/marty-ui/actions/runs/52421297577)
both committed the removal before approval. These fixtures were superseded.

The [scoped global policy trial](https://github.com/ElevenID/marty-ui/actions/runs/52421646808)
held the operation, while initially returning HTTP 500 for the assigned
approver's decision. The
[corrected trial](https://github.com/ElevenID/marty-ui/actions/runs/52421942454)
used a typed work-item output and case-read restrictions. It verified:

- Initial authenticated startup in 40.7 seconds and all synthetic imports.
- Native approval work item tied to the expected person, target organization
  and separate assigned gate identity; both original memberships remain until
  a decision.
- The unrelated reviewer cannot complete the work item, and the gate
  credential cannot change the user's assignments.
- Rejection preserves both memberships. Approval removes only the intended
  membership and preserves the other assignment's identifier.
- The original scoped REST governance test passed. The separate CAS probe
  remains blocked without a strong ETag; the overall live job is red for
  this reason, not a failed native decision.

This is a **candidate native approval gate**, not an admitted Marty fence.
The request was made by a disposable administrator; no tenant request role,
durable Marty acknowledgement, case delta correlation, concurrent change,
replay, restart, raw/privileged bypass or actual UI path has been qualified.
The gate credential uses broad REST transport access in the lab but narrow
model authorization. Do not deploy those fixtures or allow that credential
in production. Scope transport actions and case fields independently.

Next, qualify an ordinary organization-admin request identity with both
subject and target scope and explicit item restrictions. Correlate the
immutable case's exact proposed assignment delta with the existing Marty
revocation intent, commit the local fence before completing the designated
work item, and test recovery without completing a different or changed case.
Keep no-dispatch, no-release and legacy authority until all invariants pass.
Do not assume global policy constraints cover raw maintenance or object
deletion. Evaluate upstream-supported provisioning as a separate mechanism
for lifecycle state projection. Requalify the latest supported maintenance
version and its default role security changes before production packaging.

## Scoped requester and case correlation qualification

The [initial trial](https://github.com/ElevenID/marty-ui/actions/runs/52425183268)
denied unauthorized operations but also rejected the intended unassignment.
Explicit assignment target values and narrow model reads allowed the
[second trial](https://github.com/ElevenID/marty-ui/actions/runs/52425490131)
to create and correlate a case, reject the removal, and accept approval,
but the approved change did not converge with the execution selector
still dependent on membership. A
[stable synthetic-person execution selector](https://github.com/ElevenID/marty-ui/actions/runs/52425862401)
then passed rejection and removal. This suggests the execution scope must
not depend on the relationship being removed; it is not proof of the
specific internal cause of the earlier failure.

The [reusable requester trial](https://github.com/ElevenID/marty-ui/actions/runs/52426134895)
passed in the disposable 4.11.2 lab (authenticated startup 30.5s). Its
request authorization uses the native manager relation for direct
descendant users and separately limits unassignment to the manager's
reference organization and default membership relation. Execution-only
assignment modification is typed to users, independent of that relationship;
it grants no request-phase blanket modify. Narrow model name reads
support native processing. This is a candidate role, not production
authorization. Broad execution-phase scope requires adversarial validation
of every reachable request and background execution route.

The lab verified:

- Out-of-scope subject and target removals, profile edits, assignment
  additions, a mixed authorized/unauthorized delta, and tested raw-mode
  removal attempts were denied before a case or membership change.
- An ordinary manager requested an exact single assignment removal, which
  remained pending; the case's requestor, person OID, target organization,
  work-item assignee, primary delta kind/path and assignment ID correlated.
  Additional primary delta containers or multiple deletion values fail
  the lab check. A supplied target reference must agree with the known
  assignment. This is a diagnostic parser for the qualified REST shape,
  not a production contract or proof of immutability.
- An unrelated reviewer could not complete the item and the gate identity
  could not modify assignments directly. Rejection preserved both links;
  approval removed the exact intended link and retained the other ID.
- Earlier governance visibility checks passed. The direct REST CAS test
  still fails without a strong ETag, so the independent live job remains red.

Next: implement an append-only mapping of the exact instance/case/work
item and local revocation intent, derive actor authorization from trusted
identity mapping, and make the existing durable transaction fence a
prerequisite to an approval decision. Revalidate the case and its exact
delta on retry; qualify duplicate cases, case changes, restart, ambiguous
completion, authorization revocation, privileged/background bypass and
console routing. Do not enable a dispatcher based on the lab-only
synthetic approval, or permit the independent upstream case to authorize
Marty access. Generalize and admit the global policy coverage across
governed memberships separately, rather than deploying its synthetic
name selectors.

## License and packaging

Use upstream midPoint 4.11.2 under EUPL-1.2-or-later; preserve notices and
corresponding source for covered distributions/remote use. Keep independently
licensed Marty services separate via service APIs. Do not incorporate private
commercial code into a covered work without separately established rights;
audit dependencies, copyright ownership and release manifests before
commercial distribution. Keep licensing enforcement on independent commercial
features, never on customers' open-source midPoint rights. The lab uses
original configuration rather than copying vendor documentation.

## Milestones

Deletion and reuse are prioritized before further adapter expansion when safe.
Consolidate duplicate setup/membership presentation into the shared organization
membership hub; preserve the guarded destination, explicit active-membership
check and server-side authority. Keep native midPoint console adoption and
removal of superseded lifecycle operations ahead of deployment packaging.
Do not remove the active lifecycle implementation until its replacement passes
authorization, reconciliation and cutover gates. In particular, organization
creation, member/role/invitation mutation and SCIM endpoints need a verified
replacement or an explicit compatibility contract; Marty session selection,
identity linkage, authorization and protocol-specific settings remain local.

1. **Lab**: startup and synthetic imports passed on stock 4.11.2, scoped
   governance passed; conditional write blocked. See live qualification below.
   Resource measurements and native console qualification remain pending.
2. Consolidate existing membership clients out of Flow; keep MMF's existing
   trait and service contracts; prove unchanged behavior on main.
3. Qualify midPoint organizational archetypes, scoped administrative roles,
   provisioning/reconciliation, exact identifier contract and native console.
4. Implement narrow lifecycle adapter and local projection/fencing; rebase
   after #2253, preserve identity linking and signed bootstrap ownership.
5. Exercise managed-provider login, revocation races, cross-tenant reads and
   writes, failure/restart, reconciliation and migration rollback.
6. Package an admitted Compose/Helm deployment using reviewed image digests
   and secret custody, resource measurements, source notices and SBOM.
7. Cut over a disposable full-stack installation before production; complete
   removal of superseded lifecycle/UI code after the gates pass. Measure net
   maintained code removed; do not indefinitely retain parallel administration.

No paid infrastructure or weakening of merge/release protections is required.
No public production endpoint is enabled by this branch's initial slice.

## Native team and role cutover candidate

The stacked draft branch replaces TeamPage and RolesPage with one native
console handoff. This removes the custom tables, editors, dialogs and direct
mutation calls, not the underlying Marty API contract. Old bookmarks and
dashboard links still reach the handoff; query parameters are not forwarded.

A deployment must explicitly publish `midpointConsoleOrigin` in the public
runtime configuration after the authority cutover is admitted, pointing to a
dedicated HTTPS origin serving native midPoint at /midpoint/. Do not configure
the same origin as Marty, pass tokens, impersonate the user, or infer native
permissions from the UI link. Missing and malformed configuration fail closed.
Users must authenticate to midPoint and select their authorized organization.
No production runtime config or credentials are changed by this candidate.

Native equivalents: Org structure/manager-scoped member administration,
role catalog and role details, native request-access and cases. See upstream
[GUI authorization](https://docs.evolveum.com/midpoint/reference/support-4.11/security/authorization/admin-gui/),
[multi-tenant administration](https://docs.evolveum.com/midpoint/reference/support-4.11/samples/multitenant-saas/)
and [request access](https://docs.evolveum.com/midpoint/reference/support-4.11/admin-gui/request-access/).
Use object/target/item authorization scoped to the authenticated native principal,
not merely menu visibility.

Do not merge this branch until a scoped native manager and role administrator
can sign in and complete the applicable operations without cross-tenant access.
Requalify the removed UI's behavioral requirements: invitations and admission,
explicit default role/replacement behavior, system/owner role protection,
separate view/invite/assign/manage grants, request and approval isolation,
revocation fences, retry/restart, account/tenant switching, and keyboard use.
Native role-to-Marty permission projection and revocation invalidation must be
verified end to end before legacy editor removal is admitted. Keep backend
tests and APIs while they remain active. The base branch retains the old UI and
its UI tests until this candidate is admitted; do not deploy the candidate
without the native service, admission checks and an operator rollback plan.

The cutover candidate also replaces membership and role review bookmarks with
the same handoff. Team review requires team:view; role review requires
role:view (the previous unsupported role-review page only linked to the other
screens). Native work-item authorization is separate; a Marty view grant
never grants native case completion. The now-unused UI membership-review
client and its legacy-page/client tests are removed on this stacked branch;
the real permission-hook scope and no-legacy-request tests cover the handoff.
Retain the previous native Marty API behavior tests on the base before cutover.

## Durable native case observation

An internal read-only checkpoint associates a pending native case/work item
with an already committed local revocation intent and its first retained
assignment plan. Requester identity is resolved from the immutable mapping of
the staged local actor; gate identity comes from reviewed instance
configuration. Fresh case and person observations must match the exact
requester, object, target, single assignment removal and gate work item,
and the original person version. The append-only case binding reserves the
whole case per instance and refuses conflicting retries or changed versions.
This is not authorization to complete the case: the live shape and concurrency,
cache-invalidation acknowledgement, native scope and retry/approval recovery
must be qualified before any dispatcher. No fence release or remote write.

### Native console qualification checkpoint

The live lab run [52496199051](https://github.com/ElevenID/marty-ui/actions/runs/52496199051)
confirmed direct case GET, case version, exact assignment delta and work item
correlation for both approval and rejection. Startup was 45.8 seconds. The
stock REST conditional assignment probe stopped without writing because the
response lacked a strong ETag. This remains a blocker for that write path.

The next lab candidate uses a distinct read-only tenant manager with native
GUI list actions and model read rules scoped by manager organization relation.
It tests direct access to Academy users/roles, denial for Workforce-only
objects and write attempts, and native browser list visibility. This is
configuration plus lab qualification, not a parallel administration UI.
Do not grant production mutations or infer membership lifecycle equivalence
from the read-only check. Production permission projection, write scope,
admission, revocation/recovery and SSO remain separate gates.
