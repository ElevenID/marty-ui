# Native administration and organization lifecycle

Use the stock midPoint 4.11.2 console for organization and identity governance.
The [team and role cutover](https://github.com/ElevenID/marty-ui/pull/2444)
is complete. The [onboarding cutover](https://github.com/ElevenID/marty-ui/pull/2450)
retires local onboarding, invitation codes and profile editing. Directory
enrollment remains limited to disposable development and test installations.

## Ownership

| Owner | Responsibility |
| --- | --- |
| midPoint | Organization and person profiles, access requests, memberships, roles, work items, provisioning and service ownership |
| Marty Flow | Approved versioned organization/application authentication bindings, assurance, credential/approval composition and delegated authorization |
| Marty Auth | Existing registry-selected provider transport, proof, session and ownership evidence |
| Organization facade | Existing GetOrganization, GetMember, GetMemberPermissions and domain-specific APIs, stable identity mapping, verified provider links, local authorization projection |
| MMF | Existing TenantMembershipProvider, transport, outbox/inbox and authorization primitives |
| Marty services | Trust, credential templates, issuance, verification, presentation, machine authentication, credential application adjudication and delegation enforcement |
| Deployment | Provider registrations, OpenBao custody, versioned configuration and release qualification |

[Managed login](https://github.com/ElevenID/marty-ui/pull/2253) uses the
trusted provider registry and exact issuer/subject ownership flow. midPoint does not issue a Marty session. Treat the console as a
separately registered relying party. Qualify managed Keycloak issuer behavior
first, and direct Supabase independently. Do not accept raw browser tokens,
email matching, JIT linking, or provider roles as Marty authority. Keep
controlled break-glass recovery distinct from user login.

## Native navigation and organization selection

Organization setup, discovery, joining, invitations and membership decisions
now lead to the same console. Existing bookmarks drop incoming invitation
secrets. A return destination for a protected Marty operation stays local.
Use **Refresh access** after a decision. Only a current active membership
from `GET /v1/organizations/mine` can enter the organization console. An
old identity snapshot, preference or caller-supplied list cannot restore it.

Administrators create and edit the organization in midPoint. Creating an
`OrgType` alone does not allocate a Marty tenant. Use the
[restricted bootstrap](#restricted-tenant-bootstrap) to bind the technical
tenant and its independently authenticated owner.
The HTTP creation switch `ORGANIZATION_CREATION_ENABLED` defaults to false.
Limit explicit enablement to technical provisioning. A configured midPoint
directory also requires an approved owner binding. The general organization
profile PATCH route is retired for all tenants. Marty retains resource
defaults and execution environment settings.

People use native profile self-service. The local account page shows
provider-supplied details and Marty references and keeps passkey enrollment.
There is no session-only picture writer. A midPoint edit cannot rebind
an IdP subject or amend its claims.

## Team and role management

Team, Roles, the dashboard shortcuts and both request review bookmarks
share one native console handoff. The former editors, roster polling,
role-label checks and management clients are removed. All three role and
request bookmarks use the same scoped view. The Marty routes still require the
corresponding organization-scoped `team:view` or `role:view` permission.
Native model and work-item authorization apply independently.

For a disposable UI supply `UI_MIDPOINT_CONSOLE_ORIGIN` to the UI container
at startup. Both startup hooks publish `midpointConsoleOrigin`. An isolated
Compose override for a separately installed console looks like this.

```yaml
services:
  ui:
    environment:
      UI_MIDPOINT_CONSOLE_ORIGIN: https://governance.example.org
```

Use a dedicated HTTPS origin and register the console separately with the IdP.
The handoff opens the fixed `/midpoint/` path. It never forwards a token,
tenant identifier or query string. Missing, invalid and same-origin
configuration disable the link. This setting is independent of the server
pilot. Leave deployed runtime configuration unchanged until rollout.

The Team page also offers Marty sign-in identity review by exact membership
ID. The provider returns to `/console/org/team`. Marty removes the member
and verification parameters from the address bar, fetches only the selected
organization's matching membership and requires an explicit confirmation.
Changing the principal or organization discards the review. No provider
parameters go to midPoint.

For enrolled tenants, external principal resolution and identity review use
the live directory projection. Identity operations check the actor before
opening a write transaction, then restrict the locked local grants to the
same verified roles and permissions. Enrollment and proof recording also
recheck the target's active membership. An authorized operator can revoke
links on an inactive target. A remote change after the last observation
still needs reconciliation. Protected installer activation stays closed.

## Native account enrollment

The [enrollment example](../../deploy/midpoint/enrollment/) is opt-in for
an isolated midPoint 4.11.2 instance. It enables the stock registration
form for **everyone who can reach that instance**. Keep it off shared or
public installations. The [lab](../../deploy/midpoint/lab/README.md)
binds to loopback and captures messages inside its disposable container.
No deployed runtime configuration loads this example.

Start with the stock user template settings and security policy. The lab
sets the public URL and a local mail sink first. It then applies these
changes once, relative to `/midpoint/ws/rest/`.

| Method | Collection or object | Body |
| --- | --- | --- |
| POST | `valuePolicies` | `mail-code-policy.json` |
| POST | `objectTemplates` | `registration-name.json` |
| PATCH | `systemConfigurations/00000000-0000-0000-0000-000000000001` | `registration-system.json` |
| PATCH | `securityPolicies/00000000-0000-0000-0000-000000000120` | `registration-policy.json` |

The registration channel generates a separate account name for each new
applicant. midPoint sends the confirmation link and keeps the account
disabled until the recipient confirms. The mail code has a ten-minute
lifetime. Both the native notifier and the name mapping work with the
stock scripting restrictions.

Registration grants no role, organization membership or Marty session.
The lab sets up a separate permission to request membership and an
unrelated organization for the existing cross-tenant case. Only approved
membership confers the target organization's default role. No address
or midPoint username is used as a Marty identity binding.

## Organization service pilot

Seventeen legacy Organization HTTP routes have been retired across all tenants.
Use midPoint to invite or remove members and to manage roles and role
assignments. The gateway and Organization service no longer serve the
profile writer, team snapshot, local discovery and joins, invitations, direct member
writes, pending membership decisions or role writes. Stop older writers
before migration 0018. It permanently drops join codes. Reissue outstanding
invitations in midPoint. Existing inactive members stay inactive and audit
history remains available. See [membership review](../organization-membership-review.md).

Stop earlier Organization binaries and seed jobs before migration 0020.
It permanently drops the old discovery, join method and approval flags.
Back up any settings needed for rollback. Configure admission in midPoint
before reopening access. No old flag becomes a membership or permission.
Technical creation accepts omitted fields or the fixed compatibility
defaults only. HTTP responses retain `PRIVATE`, `invite`, `requires_approval=false`
and `is_discoverable=false`. These describe the retired local directory,
never the actual native admission policy.

Use the native midPoint directory for discovery and membership administration.
The Organization gRPC service has retired `ListOrganizations` and `ListMembers`
alongside `CreateOrganization`, `UpdateOrganization`, `AddMember`, `UpdateMember`
and `RemoveMember`. Their Envoy HTTP bindings are also retired. Regenerate
clients against the current proto. The organization lookup reserves fields
11–13 where the former admission settings appeared. The separate Gateway
HTTP API retains its authorized reads, restricted technical creation and
Marty settings. Member lookup, permissions and sign-in identity review
remain available. Auth resolves an existing linked membership. It cannot
assign admin access from an email supplied during login.

The platform's configured bootstrap still runs separately at startup.
The disposable passport operator uses a short-lived test key. Its private
service membership is the intersection of the current catalog, the existing
API key scope policy and seven named Flow permissions. The separate Gateway
scopes for Flow, templates and applications are unchanged. The key creates
no directory member or role. Only the internal acceptance command requests
this limit. It rejects an enrolled tenant, including a retained directory pin.
The key creation audit and outbox record contain the limit. Cleanup revokes
the key. Existing explicit service memberships can still narrow permissions.

Before issuing a new operator key, finish any earlier disposable runs with
their original binary, apply migration 0021 and update every Organization
replica. Older readers do not enforce the new key column. Revoke all limited
keys before rolling back. Existing keys with a null limit retain their
original behavior. Use midPoint for role and membership changes. General
role creation, role deletion and member removal commands have been retired.

Use SCIM only for reads, including for tenants awaiting enrollment. The
Gateway proxies GET. The service exposes seven discovery and read endpoints.
Discovery advertises no PATCH support and declares all attributes read-only.
Both layers require `team:view` for Users and `role:view` for Groups in the
selected tenant. Stop write clients before upgrade. The Gateway no longer
routes POST, PUT, PATCH or DELETE for SCIM. Move their assignments to midPoint.
No existing membership or provider binding is converted by this change.

An enrolled organization's HTTP representation includes `midpoint_managed`
and all tenants omit join codes. No identity, token or organization ID
is sent with the link. A native decision
alone cannot create a Marty login. Only explicitly reviewed memberships
can receive new local authorization from native decisions.

### Restricted tenant bootstrap

In development or test, preselect one new tenant and one independently
authenticated Marty owner. Keep the service isolated. Stop replicas before
changing the private directory file. Enabling the creation switch **without**
a directory still allows standalone creation by any signed-in user who can
reach the endpoint. Never use that mode for a midPoint tenant.

1. In midPoint create the organization with a Gateway-compatible technical
   name. Assign a separate [bootstrap role](../../deploy/midpoint/governance/)
   to just this organization. Configure native approval for direct grants to
   the reviewed person. Give the requester no direct assignment bypass.
   Check a rejection first. Record OIDs through administrative review,
   separately from proof of the signed-in Marty principal.
2. Reserve a fresh Marty organization UUID in `organization_ids`. Add a
   top-level `bootstrap` object to `MARTY_MIDPOINT_DIRECTORY_FILE`. Supply
   `organization_id`, the canonical v4 `principal_id`, and midPoint OIDs
   `remote_org`, `remote_person` and `remote_role` from the selected instance.
   Do not map this role to a Marty permission. Omit regular bindings for
   this new tenant. Startup does not allocate the tenant or its first pin.
3. Temporarily enable `ORGANIZATION_CREATION_ENABLED`. As the reviewed
   owner, submit the existing authenticated Gateway
   `POST /v1/organizations` with only `name` and `display_name`, both set
   to the exact native technical name. Omit legacy admission fields.
   Leave the descriptive profile in midPoint. Never send owner IDs or OIDs.
4. The read-only observer checks the active organization, active person,
   ordinary direct and effective membership, and the same kind of grant for
   the dedicated active role. Its only parent must be this organization.
   A second read must agree. Approval policy enforcement belongs to midPoint.
   The service consumes the effective assignment and cannot distinguish an
   administrator's direct grant from a completed work item. Remote reads
   and the local commit are separate operations.
5. The tenant, owner, reviewed mappings, directory pin, audit event and
   outbox message commit together. An exact retry with a still-valid grant
   returns the active tenant without reassigning ownership or emitting
   another event. Confirm `midpoint_managed`, `owner_id` and
   `membership.is_owner` or inspect `GET /v1/organizations/mine`.
   For this new tenant only, verify seven unassigned, non-default roles in
   the owner’s role list. Check the exact grants below for
   `compliance_profile_reader`, `trust_profile_reader`, `credential_template_reader`,
   `credential_template_editor`, `presentation_policy_reviewer`,
   `deployment_profile_reviewer` and `agent_inventory_reviewer`.
   Review each local UUID and its matching native
   role OID separately. Bind only approved pairs. Never reuse the bootstrap
   grant. Existing tenants receive no new roles.
6. Close the window even after failure. On success remove the temporary
   role assignment, disable creation, remove `bootstrap` and keep the
   organization in `organization_ids` across restarts. The local primary
   owner remains responsible for Marty operations. Removing a bootstrap
   grant blocks another bootstrap request and never transfers ownership.
   Qualify regular user access and revocation separately before rollout.

### Directory enrollment

In development or test, one trusted observer can cover multiple explicitly
selected organizations in the same midPoint repository. The platform
organization, beta and production are excluded. Stop all service replicas
before enrolling tenants. Use a disposable database with known local
assignments. Live changes and mixed configurations are unsupported.

1. Run the Organization migrations. Assign a stable instance UUID to the
   midPoint repository and keep it across URL changes. Use a new instance
   UUID if the repository is replaced.
2. Review the existing member, principal and custom role IDs against
   midPoint OIDs. Include the reviewed pairs under `bindings` in the private
   file below. Existing installations can keep their stored mappings and
   omit `bindings`. Each new tenant needs at least one membership pair.
3. Mount a private JSON file readable by the service. Set
   `MARTY_MIDPOINT_DIRECTORY_FILE` to its path and restart. The file must
   contain `instance_id`, `organization_ids`, `rest_url`, `username` and
   `password`. Use a nonempty list of distinct organization UUIDs. The
   original single `organization_id` is also accepted. Use a dedicated
   read-only technical observer and an HTTPS URL
   ending in `/midpoint/ws/rest/` at the root. HTTP is allowed only on numeric
   loopback. Keep the file out of source control, logs and public UI config.

When supplied, `bindings` requires `memberships` and `roles` arrays and
accepts an optional `provision` array. Use `[]` for an empty list. Every
entry repeats the selected instance and organization IDs.

| Array | Required UUID fields |
| --- | --- |
| `memberships` | `instance_id`, `organization_id`, `member_id`, `principal_id`, `remote_org`, `remote_person` |
| `provision` | Same fields as `memberships`, with a stable member UUID reserved in advance for a new member |
| `roles` | `instance_id`, `organization_id`, `role_id`, `remote_role` |

At startup the service imports membership pairs first, then custom roles,
then pins the existing organizations under the same database lock. A
conflicting OID, missing `memberships` row in Marty, system role or different instance
aborts the entire transaction. An exact repeat is safe. Removing input rows
never releases a retained binding. Review remote OIDs before the first run.
The import only reserves identifiers. It performs no provider link, remote
write, local membership creation or permission grant.

After enrollment, run `marty-organization midpoint-compare` with the same
service environment and private file to compare active, non-owner members
listed in `bindings.memberships` and `bindings.provision`. Use it after
new memberships have been created. It uses all stored role mappings. The command
performs no migration or enrollment and emits one JSON object keyed by
membership ID, with the observed person version, projected role IDs and
the permission keys found only locally or only in midPoint. Compare before
relying on the pilot. Any failed observation or mismatched member pair
fails the command without a partial report. Treat this output as private
diagnostic data. A difference never grants access.

The service verifies active people, organizations and custom roles. A role
must belong to exactly the mapped organization. Organization membership
must be direct, ordinary and effective. A mapped role requires a matching
direct assignment and effective membership, with one exception. A single
first-order user inducement for ordinary members can supply the local
default role. The observer must see the inducement target, focus type,
order constraint and effective user role. The service rereads the
organization when relying on this policy and always rereads the person.
Changes invalidate the observation.

### Temporary access

Set validity on the direct assignment in midPoint. Give the scoped observer
read access to `assignment/activation` items `validFrom`, `validTo`,
`administrativeStatus` and `effectiveStatus` before enabling timed access.
Validate the exact expiry through the observer as well as the approver.
An older item allowlist can hide a deadline. Leave administrative overrides
unset. Keep the native
[focus validity scan](https://docs.evolveum.com/midpoint/reference/support-4.11/tasks/specific/focus-validity-scan/)
running and synchronize clocks.

Marty requires an ordinary effective link and treats the observed dates
as a strict access limit, including while a scan is pending. Use RFC 3339
with an explicit offset. Start is inclusive and end is exclusive. Elapsed
or disabled role assignments cannot confer permission. Other independent
grants remain eligible. Invalid dates, inconsistent organization membership
or expiry during the locked read require a fresh observation. A temporary
organization or bootstrap grant cannot create a permanent primary owner.
Reconcile after expiration to remove the stored role and emit normal audit
events. No scheduling service or expiry table is needed in Marty.

A final locked local read intersects the observed role IDs with
the active member's current roles. The default observer can only narrow
access within that limit. Ownership stays with the verified local primary owner.

These reads feed the organization picker, identity review, SCIM membership,
role counts, HTTP membership checks and gRPC membership and permission
responses. An unverified active member is excluded from directory results
and denied membership authorization. Unavailable dependencies return errors.
Unenrolled tenants retain their existing membership directory for reads.

Migration 0017 stores the selected organization and instance pairs.
Existing tenants are pinned at startup under the schema migration lock.
New tenants are pinned in the owner creation transaction. Each must reference a
reviewed organization mapping. Shadow mappings alone never enroll anyone.
Restarting with the same scope or adding mapped tenants is supported.
A missing file, omitted tenant or changed instance after enrollment stops
startup before requests are served. Restore the original configuration
to recover. To reset the pilot, discard the disposable database. Do not
reuse a local role set as a rollback source after native revocation.

### Reconcile reviewed memberships

To enable local writes for a person, put the exact reviewed pair in
`bindings.provision` only. For a new member, use the canonical Marty
principal UUID and an unused member UUID. The observer never guesses an
identity from an email, links a login or sends a command to midPoint.
Include each approved custom role for the organization in `bindings.roles`.
The service rejects duplicate targets, overlapping observation and
provisioning entries, and targets without a reviewed role set.

The development service runs one sequential pass on startup and waits
60 seconds between passes. An effective organization membership plus at
least one verified role can create a member. An existing active member
can gain or lose reviewed roles, including the last one. Confirmed loss
of organization membership or a disabled person clears roles and
deactivates the member. Inactive members, owners and members with roles
outside the reviewed set require operator review. There is no automatic
reactivation, including after a staged revocation.

Each pass checks the person twice and compares the local membership
again under lock. A changed snapshot, ambiguous response or failed read
defers that member while live authorization still requires a successful
projection. Membership, role changes, system audit and outbox messages
commit together. Replays produce no duplicate events. Cache invalidation
follows commit. Removing a target stops reconciliation on restart and
does not revoke stored roles. Revoke in midPoint and confirm the result
before removing a target. Keep the original tenant pins in place.

## Retained mapping checkpoint

Migration 0012 adds an append-only object mapping table in the existing
Organization database. Migrations 0009–0011 install managed identity support. The
single typed table reserves each object OID uniquely per midPoint instance.
A local organization and a canonical principal each map to one object in
that instance. The instance UUID is assigned by the trusted deployment
operator and must change when replacing the identity repository, not when
merely changing its URL. The client is bound to that explicit instance.

The operator-reviewed membership binding takes an exact existing member ID,
organization UUID and canonical v4 principal UUID, locks that local
membership, and records both mappings in one transaction. It never
overwrites conflicts, creates members, binds OIDC subjects, or grants
permissions. A shared canonical principal can map to the same midPoint
person across multiple organizations. Legacy noncanonical IDs require a
reviewed migration before mapping. The mapper is not evidence that an
existing UUID is canonical. No login claim or email is accepted as proof.
The identity-link ownership and installer flows remain separate. Only the private startup file supplies mappings to the service.

Migration 0016 extends the same instance-scoped mapping to custom role IDs
and their owning organization. System and owner roles are excluded. Keep
mappings after local deletion to prevent silent OID reassignment. Establish
a retention and instance replacement procedure before rollout.

From `rust/`, set `ORGANIZATION_POSTGRES_TEST_URL` to a disposable database
and run `cargo test -p marty-organization --test postgres_integration midpoint_mapping`.
The fixtures leave synthetic retained identifiers behind.

## Native revocation and retained history

midPoint owns the request, approval, rejection and case history. The
Organization service observes the resulting ordinary assignments. There
is no local staging API, approval case mirror or remote assignment writer.
A decision, an HTTP acknowledgement or a missing object alone never
authorizes a change. An incomplete read fails closed for access and defers
reconciliation. A verified role withdrawal retracts that permission without
removing the member. Confirmed loss of the organization deactivates only
that membership. A disabled person is denied across all enrolled tenants.
The protected local primary owner remains separate.

Stop prior replicas before migrating. Fresh databases skip pilot migrations
0013–0015. Migration 0019 removes the four staging tables and their dedicated
guards only when all four tables are empty. If evidence exists, the upgrade
retains the tables, historical membership fences and integrity checks.
A retained fence still prevents reactivation, retargeting, deletion or new
role grants. Never drop retained data to unblock startup. Use a new disposable
database for a clean pilot. Object mappings, tenant pins and audit events
remain independent of staging.

## Native work items

The [disposable live lab](../../deploy/midpoint/lab/README.md)
[verified](https://github.com/ElevenID/marty-ui/actions/runs/52624969612)
tenant-scoped Users and Roles lists, membership requests,
membership removal, role removal and role grants. MidPoint supplied the
default role on admission and retracted it on removal while preserving the
user's other organization. No second role write was needed. Rejections and
opposite decisions replayed on closed cases left assignments unchanged.
This exercises synthetic native cases and read-only GUI access. It does
not establish end-to-end Marty enforcement or production manager access.

A manager can also nominate a named existing person for membership in
the synthetic organization. MidPoint assigns the decision to the invitee.
Rejection leaves their other organization untouched. Acceptance supplies
the same default role as self-requested admission. This is an in-product
decision for a known midPoint identity. Work item notices are separate
from registration mail. No Marty login, account link or local membership
is created.

The [notification and role replacement run](https://github.com/ElevenID/marty-ui/actions/runs/52626234517)
uses midPoint's work item notifier with mail redirected to a file inside
the disposable container. The two invitation work items produce two notices
for the synthetic invitee across the initial decisions and replays. No mail
leaves the lab. The scoped native recomputation task replaces an existing
member's effective default while preserving every direct assignment.

For a provisioned pair, the replacement must have a reviewed role mapping
and be marked as a local default. An observation-only pair also requires an
existing local entitlement. Verify the effective permissions before relying
on a new default. Neither path establishes a verified Marty login.

## Native governance of agents and Marty access

For enrolled tenants, Marty checks each human agent operator against the
live midPoint membership before opening the inventory or enrollment
transaction. Each locked authorization can use only the same membership
and roles with unchanged permissions. A fresh operation observes withdrawal
even before local reconciliation. Enrollment still needs a valid session,
view and enroll permissions and proof of key control. The observer cannot
suspend an agent, transfer ownership or issue a delegation. A native
change after the initial read still needs reconciliation.

Use [service objects](https://docs.evolveum.com/midpoint/features/current/nhi/)
for non-human identity inventory. The [reusable governance objects](../../deploy/midpoint/governance/)
define a `ServiceType` archetype, an `org:owner` relation, a tenant-scoped
reader and a **Marty agents** collection. For these services the reader sees
names, display names, archetype references and the native `identifier`.
Use the last field only for the reviewed Marty registration UUID. Compare
the **Marty registration ID** in both inventories against the active tenant,
service OID and original owner. A missing, duplicate or stale value requires
manual review. Never resolve a principal or grant from this field.
The view filters the display. Model authorization independently restricts the
read to the manager's direct organization. Ownership grants no right to act
as the agent. Marty retains the registered principal, public-key binding,
credential status, delegation terms, revocation, audit and execution checks.

The [agent profile editor](../../deploy/midpoint/governance/05-agent-profile-editor.xml)
allows a manager to change `displayName` and `description` only for explicitly
selected service OIDs in their direct scope. The technical name, identifier, archetype,
assignments and activation are outside that grant. Use a separately reviewed
binding between the tenant, Marty registration UUID and native service OID.
A label, provider subject or owner relation cannot establish that binding.
Keep the requester and service owner separate. Confirm the native owner
decision and fresh service values before considering an edit complete.
An HTTP success can mean the request is awaiting approval.

Stop calling `PATCH /v1/organizations/{organization_id}/agents/{agent_id}`.
The register, inspect, history, key and lifecycle APIs remain available.
Marty displays the last recorded registration details, including any earlier
edits, and preserves the existing audit history. Native display changes stay
in midPoint. The logical application reference stays fixed.

The disposable lab separates profile editing from a service owner's
decision on [disablement and archival](https://docs.evolveum.com/midpoint/reference/support-4.11/concepts/activation/).
It checks native readback only. There is no automatic change to Marty.
A disabled or archived native service can still have an active Marty identity.
Keep the temporary field permissions confined to the lab.

For a reviewed change, independently verify the stored pair of service OID
and Marty registration UUID, tenant, principal, current owner and revision.
Use the corresponding authorized Gateway operation for the intended action.
Suspension has no automatic resume. Revocation and retirement are permanent.
The Gateway requires the next revision, exact resulting status and expected
key count. Read back the specific registration and its history before marking
the operation complete. On a timeout, conflicting revision or invalid response,
reconcile before any retry. Do not translate a native re-enable into a new
Marty registration or delegation. Automated enforcement still requires a
durable, reviewed binding and correlation to the precise approved change.

**Access to Marty resources.** In the disposable lab an
eligible member selects each reader independently in the native role
catalog. A separate approver decides each request. A manager can request
withdrawal. The [requester and approval rule](../../deploy/midpoint/governance/)
use the same three explicit role OIDs. All readers are non-requestable by
default. Each role has one menu destination on `console.example.invalid`.
For isolated testing replace only the origin with the trusted Marty UI
origin. Keep user, tenant, token and permission out of the URL.

| Native role | Fixed console path | Exact permissions on the bound Marty role | Gateway inventory |
| --- | --- | --- | --- |
| Compliance Profile Reader | `/console/org/policies/compliance` | `compliance-profile:view` | `GET /v1/compliance-profiles` |
| Trust Profile Reader | `/console/org/trust/profiles` | `trust-profile:view` | `GET /v1/trust-profiles` |
| Credential Template Reader | `/console/org/templates/credentials` | `credential-template:view` | `GET /v1/credential-templates` |
| Presentation Policy Reviewer | `/console/org/policies/presentation` | `presentation-policy:view` | `GET /v1/presentation-policies` |
| Deployment Profile Reviewer | `/console/org/deploy/profiles` | `deployment-profile:view` | `GET /v1/deployment-profiles` |
| Agent Inventory Reviewer | `/console/org/agents` | `agent-identity:view` | `GET /v1/organizations/{organization_id}/agents` |
| Credential Template Editor | `/console/org/templates/credentials` | `credential-template:view`, `credential-template:edit` | Same inventory |

A template reader still needs an independent workforce grant for console
entry. Applicant access remains unchanged. The editor stays non-requestable.
A manager nominates an editor under separate approval in the lab.
The second nomination includes a deadline. Confirm it on the pending
work item, then check that the editor menu disappears after native
recomputation and the independent Compliance reader remains.
Withdrawing editing while the reader remains must preserve viewing for
an eligible member. Check every other role for overlapping rights.
Marty owns the templates, draft updates, validation and publication.
No template payload passes through midPoint.

Keep policy, deployment and agent inventory review out of self-service. A direct manager
nominates one duty at a time under independent approval in the lab.
None requires a template or trust grant. Deployment viewing includes
all tenant lanes and profile metadata. Withhold it from anyone restricted
to one environment. The policy service also checks view permission during
evaluation. The Gateway must independently authorize the requested operation.
A reviewer alone cannot start verification, mint API keys or modify profiles.
Keep payloads, secret references, evaluation and validation in Marty.
The deployment wizard is the single creation path. Existing editors send
only changed metadata fields and reload the selected tenant through the Gateway.

Agent inventory review covers the tenant's registrations, history and
enrollment inspection where enabled. It grants no registration, enrollment,
key rotation, suspension or delegation authority. The fixed link requires the
existing opt-in UI, Gateway and Organization features. Check the selected
tenant again after sign-in. No service data passes in the URL.

Bind each role's exact OID to a separate reviewed, non-default custom role
in the same tenant. The menu grants no access. The browser must establish
its own Marty session through a managed flow. Every identity refresh
withholds the previous principal and permissions while the session and
memberships load. An unchanged account can keep its selection.
The console uses the active membership and access flags from the Gateway. It never promotes provider groups, remembered organizations
or role names into tenant permissions. An applicant-mode session selects
an organization before resuming the requested page, even when a previous
selection is stored. Duplicate tenant IDs are ineligible even if one
row reports an active owner. When neither saved selection remains valid,
organization mode can open the only eligible tenant. With several remaining
memberships the user must choose one. A failed membership refresh clears
the live selection and grants until another successful read.

The scoped permissions endpoint requires `organization:view`. Do not
add that grant to a reader. For a narrower membership, the console reads
`GET /v1/organizations/mine` again and requires a single active, eligible
match for the selected tenant. The earlier list only chooses the endpoint.
A missing, ambiguous or revoked grant cannot load the inventory. A
membership refresh invalidates page permissions even if the user and
tenant stay the same. Inventory reads carry the selected `organization_id`.
Withdrawing Trust must preserve Compliance. The Gateway and owning
service retain scope checks and validation for every operation.
The [disposable lab](../../deploy/midpoint/lab/),
Organization PostgreSQL test, Gateway authorization tests and
console callback test exercise separate boundaries. The console test uses
simulated HTTP responses through login, tenant selection, inventory and
revocation. An end-to-end provider session spanning both installations
remains a release gate.

| Resource | Next native responsibility | Authority retained in Marty |
| --- | --- | --- |
| Compliance Profiles | Qualify installed reader access, then review a proposed change by immutable reference | Inventory, schema and system presets, edits, activation and suspension |
| Trust Profiles | Qualify installed reader withdrawal before considering steward grants | Trust anchors, validation, activation and trust decisions |
| Credential Templates | Qualify editor withdrawal and independent reader access on an installed tenant | Schema, versions, issuer bindings, publication and issuance |
| Presentation Policies | Qualify withdrawal of the nominated reviewer on an installed tenant | Claim requirements, alternatives, authorization and verification |
| Deployment Profiles | Qualify tenant-wide review separately from environment-specific operator access | Deployment bindings, secrets, policy validation and rollout |

[Archetypes](https://docs.evolveum.com/midpoint/reference/support-4.11/schema/archetypes/configuration/)
and [GUI views](https://docs.evolveum.com/midpoint/reference/support-4.11/admin-gui/admin-gui-config/)
can group services and requestable roles without new React screens. Use an
extension only for a missing immutable external reference or governance
metadata. Never mirror Marty configuration, keys or policy documents.
A ConnId [shadow](https://docs.evolveum.com/midpoint/reference/support-4.11/resources/shadow/)
persists identity even with attribute caching disabled. Defer direct
connector writes until the Gateway can verify tenant, actor, operation,
resource revision and replay protection on every submitted change. Reject
a stale decision and re-read canonical state after any ambiguous response.

An upstream contribution worth evaluating is a declarative HTTP connector
with per-operation authorization, conditional writes and validation-error
mapping. Reproduce the gap against stock connectors first. A privileged
[generated script](https://docs.evolveum.com/midpoint/reference/support-4.11/midpilot/connector-generator/)
would introduce another implementation to maintain. No Java plugin,
privileged script or new proxy is required by this pilot.

## Replacement order

1. Exercise native discovery, access requests, invitations and approved
   bootstrap through a real managed login and the Gateway. Qualify Keycloak
   and Supabase separately. Test lost responses and grant withdrawal with
   a tenant administrator before expanding the development pilot.
2. Qualify the first workforce reader request through the Gateway, then
   move further application grants to native assignments. Remove compatibility
   fields when the public schema and private clients can move together.
   Credential applications still require Marty evidence and issuer decisions.
3. Correlate service records with exact Marty principal IDs and qualify
   owner changes, suspension and deprovisioning. Keep every delegation
   check in Marty. Retire duplicate metadata controls only after readback.
4. Qualify the three readers, nominated editor and each nominated reviewer
   with both installed login providers before expanding beyond the lab. Retire a
   resource editor only after the native path preserves validation,
   concurrency and tenant tests.

Compare handwritten runtime sources against the parent of each cutover.
Record UI, Rust, startup scripts and migrations separately. Exclude tests,
fixtures, generated source maps and documentation. Require a net decrease
and preserve behavioral coverage when replacing a production path.

## License and packaging

Use upstream midPoint 4.11.2 under EUPL-1.2-or-later. Preserve notices and
corresponding source for covered distributions/remote use. Keep independently
licensed Marty services separate via service APIs. Do not incorporate private
commercial code into a covered work without separately established rights.
Audit dependencies, copyright ownership and release manifests before
commercial distribution. Keep licensing enforcement on independent commercial
features, never on customers' open-source midPoint rights. The lab uses
original configuration rather than copying vendor documentation.

## Remaining rollout gates

1. Qualify provider-managed enrollment, restricted registration access
   and real mail delivery with scoped manager and approver actions.
   Verify account switching, tenant isolation, accessibility and owner
   protection. The disposable registration test uses a local password
   and redirected mail.
2. Qualify provisioning under concurrent native changes and service restarts.
   Exercise every protected write, cache invalidation failure and revocation
   race. Review recovery of disabled memberships and ambiguous decisions.
3. Exercise migration, reconciliation and rollback in a disposable full
   installation. Review resource use, image digests, secret custody, notices
   and SBOM before packaging. Keep the candidate out of production until
   the full path has passed.
