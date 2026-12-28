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
The caller must supply already-mapped person and organization OIDs; the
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
provider or a tenant user. The live lab must verify the authorization
semantics; the fixtures are not production roles.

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

1. **Lab**: upstream version, private database, synthetic multi-org fixtures.
   Static checks first, actual startup/import and measurements pending.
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
7. Cut over a disposable full-stack installation before production; delete
   superseded lifecycle and UI code, keeping only necessary compatibility
   and Marty-domain responsibilities. Measure net maintained code removed.

No paid infrastructure or weakening of merge/release protections is required.
No public production endpoint is enabled by this branch's initial slice.
