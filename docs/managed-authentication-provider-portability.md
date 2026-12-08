# Provider-neutral managed authentication: staged implementation

This branch must not ship as Keycloak-only. The first checkpoint separates an
OIDC relying-party client from the identity-server implementation. It keeps
the existing managed Keycloak runtime behavior and adds the same client with
immutable, validated external discovery endpoints. It does not activate a new
runtime mode or claim hosted Supabase qualification.

## Target architecture and staged delivery

The target is organization-managed authentication, not a replacement identity
server or another provider-specific login stack. Keep the public Gateway,
existing Auth, Organization and Flow services, and existing deployment and
secret/key ownership. A provider authenticates a person; Marty determines
which tenant/application can accept that evidence and which canonical member
receives the session.

```mermaid
flowchart TD
  Console[Organization console] --> Binding[Approved versioned application binding]
  Installer[Signed installation and reviewed bootstrap] --> Binding
  Installer --> Organization[Organization: canonical membership and identity links]
  Binding --> Flow[Flow: admission, policy, completion]
  Flow --> Registry[Trusted provider registration and capability]
  Registry --> Keycloak
  Registry --> Supabase
  Registry --> Other[Other qualified OIDC providers]
  Browser --> Gateway --> Auth[Auth: state, PKCE, proof and shared session]
  Auth --> Flow
  Auth --> Organization
  Auth --> Registry
  Custody[Existing OpenBao / deployment secret and key custody] --> Registry
```

- **Organization** owns membership, roles, ownership, explicit issuer/subject
  links, owner-authorized administration and audit. No provider metadata or
  email match grants Marty authority.
- **Flow** owns the approved organization/application binding, definition and
  registration revision, policy, assurance requirements and one-use admission
  and completion. Disable/replace behavior for existing sessions must be an
  explicit policy; no stale binding may create a new session.
- **Auth** executes provider transports, validates signed evidence and exact
  state/nonce, and creates/validates the existing application session. It
  must not provision members or fall back to an unmanaged provider.
- **Deployment** owns trusted registration, endpoint constraints, provider
  capabilities and secret references; use existing configuration primitives,
  not arbitrary URL discovery from organization/browser input. Provider
  selection should eventually reference a qualified registry entry with
  tenant/application scope and immutable revision. Do not create another
  microservice or grant a generic installer administrator credential.
- **Providers** own upstream authentication and their own protocol/issuance
  operations. Consuming OIDC is not proof of issuer-side Marty Flow control.
  Qualify issuance/refresh gating and remote-key custody independently.

The present runtime selects one deployment issuer/client and supports a fixed
two-step OIDC graph plus the explicit Supabase password/TOTP proof adapter.
Broader registry selection and composed assurance are future checkpoints, not
supported features. The original open-source adoption requirement remains:
the existing `oauth2` crate and Marty Core verifier are reused; no new
`openidconnect-rs` dependency was added. Compare remaining custom discovery,
JWKS and claim handling against maintained libraries before adopting more code.

| Milestone | Implementation and acceptance gate |
| --- | --- |
| M1. Stabilize | Reconcile main; correct workload TLS end to end without breaking other Organization clients; centralize session validation and fence stale writes; define binding invalidation; compile, lint, regenerate descriptors and pass existing contracts. |
| M2. Fresh signed installation | Bind an explicitly verified first administrator/owner and approved Flow definition, issuer/client and version to reviewed installation evidence. Reuse Flow validation, activation and binding compare-and-swap. Require bounded replay-safe receipts, recovery, renewal and rollback. |
| M3. Qualify both providers | Render Helm/Compose; prove real Keycloak and Supabase-only Gateway browser login, password/TOTP, prior consent, membership changes, recovery, logout, upgrades and migration; preserve custody and existing Keycloak behavior. |
| M4. Registry | Reuse existing organization, Flow and deployment configuration; separate trusted registration and organization selection; pin provider capabilities and revision; support multiple configured providers without fallback. |
| M5. Identity lifecycle | Owner-authorized, audited enrollment, verified link/unlink/revoke, migration and recovery. Keep explicit account ownership evidence. |
| M6. Flow composition | Reuse existing Flow kernel and qualified assurance adapters for credential/step-up/approval graphs. Qualify relying-party versus issuer-side enforcement, including refresh. |
| M7. Maintenance reduction | Compare supported protocol library coverage, eliminate duplicate handling, retain dependency pins and regression contracts; measure source, test and lockfile changes. |

Keep the signed external installer activation gate until M2/M3 evidence is
complete; source checks alone are not a qualified installation. Maintain a
zero-cost deployment option. Use reviewable checkpoints and report the exact
tested head, not earlier CI results.

### Workload authentication correction

The pinned MMF transport currently provides either server-only or required
client-certificate TLS, not optional verified client certificates. Organization
currently uses server-only TLS, while the private external identity lookup
requires the exact Auth workload certificate plus service authentication.
Do not remove that authorization check or change every existing Organization
consumer's TLS policy without migration. Reuse the shared keyless workload
transport for a dedicated private Auth-to-Organization path, or a qualified
shared MMF optional-client-cert mode that preserves existing callers. The source implementation selects a private Organization listener on
`19002` only for managed external Helm/Compose deployments. Auth uses its
existing remote-held workload client identity to connect. Organization
reuses its server identity and workload CA, the shared keyless acceptor and
the existing RPC service; a listener interceptor accepts only the exact Auth
certificate identity. The existing listener on `9002` and its consumers are
unchanged. No new secret, key, microservice or public route is introduced.
The private address and CA must be configured together, with a strong
service token and the existing server identity.

Prove server-only clients cannot perform identity lookup, the exact Auth
client can, other workloads cannot, and public Gateway routes remain absent.
This transport remains source-only until real mutual-TLS and deployed
render/qualification evidence is available.

### Session validation and binding invalidation

Profile mutation and passkey return now reuse the shared session validator.
The shared cache records a fixed-expiry revocation marker before deleting
an existing session; reads honor that marker and stale writes cannot restore
authorization. This uses existing CacheStore operations and does not add
Redis-specific scripts. Regression tests cover both the refused profile
operation and a stale physical cache write.

Auth now checks the live organization/application binding through the
private, Auth-workload-only `ValidateBoundOidcAuthentication` RPC before
creating an OIDC session and during shared session validation. Flow reuses
the existing definition and binding lock order, verifies the selected
definition/version/revision and exact client/issuer, and validates the
definition snapshot. This is a read-only policy check of a trusted Auth
receipt, not a second admission or consumption. Admission expiry is not
session expiry. A definitive mismatch or missing binding invalidates the
session; an authority error denies access without deleting the session.
Independently managed credential-login sessions retain their existing
policy. Older OIDC sessions lacking a managed receipt are rejected.
This source checkpoint adds no new persistence or public HTTP route.
The private descriptor was updated structurally; full compilation,
protoc regeneration/parity, live PostgreSQL and workload-TLS qualification
remain required. Future provider registry revisions still need to be
represented in the Flow binding when that registry is implemented.

## Read-only external metadata qualification

Use the existing executable preflight (not ordinary service startup):

```sh
OIDC_PROVIDER_MODE=external \
OIDC_ISSUER_URL=https://PROJECT.supabase.co/auth/v1 \
OIDC_CLIENT_ID=REGISTERED_CLIENT_ID \
OIDC_TOKEN_ENDPOINT_AUTH_METHOD=client_secret_basic \
OIDC_ALLOWED_ALGORITHMS=ES256 \
OIDC_PROMPT=login \
marty-auth oidc-preflight
```

Select the authentication method and algorithm actually registered for the
client. This mode deliberately ignores inherited client secret values/files,
does not open databases or caches, and never exchanges a code. Discovery must
advertise code, S256 and a compatible signing algorithm. All external protocol
endpoints must be exact HTTPS URLs on the operator-registered issuer origin;
cross-origin metadata is not implicitly trusted. An absent logout endpoint is
reported as unsupported, not fabricated from a Keycloak URL.

Ordinary Auth startup still rejects the retired unmanaged external mode. A successful
metadata preflight cannot create an application session or certify MFA, logout,
provider migration or mandatory issuer-side Flow admission.

## Shared Flow authority checkpoint

The application binding now accepts an exact external issuer reference in
`oidc.external_issuer`, mutually exclusive with `identity_provider`.
It participates in the existing configuration digest and definition pin.
The console preserves the reference on read, save and disable. It does not
perform network discovery using this value.

Two internal RPCs reuse the existing Auth mutual-TLS workload identity:
`StartBoundExternalOidcAuthentication` and
`CompleteBoundExternalOidcAuthentication`. The former pins the exact
organization, application, client, external issuer, state and nonce to the
existing Flow instance. The latter takes verified identity evidence and its
canonical member mapping from Auth, rechecks the live binding and membership,
and atomically advances and consumes that same instance in PostgreSQL.
The Keycloak bridge and its existing consume RPC reject external admissions.

The typed Auth transport and the shared Auth application now admit before
redirect, retain the exact admission with PKCE state, validate the ID token,
require verified provider assurance and an explicit issuer/subject link,
complete the same Flow and use the existing member/session path. Old issuer
sessions cannot send their ID tokens to a replacement provider.

Organization now owns explicit identity links, and its private
`ResolveExternalOidcPrincipal` RPC requires the exact Auth workload TLS
identity and service token. The canonical member ID is pinned independently
of the provider subject. A revoked link or inactive/changed member no longer
resolves. The link digest and tombstone live in Organization's own schema;
no public lookup or write route is introduced.

## Explicit link migration

Before switching providers, use the Organization service's existing owned
database migration command, then run its local `oidc-identity-link`
administration command with a reviewed JSON document on stdin:

```json
{
  "action": "register",
  "organization_id": "22222222-2222-4222-8222-222222222222",
  "member_id": "33333333-3333-4333-8333-333333333333",
  "principal_id": "existing-marty-principal",
  "issuer": "https://PROJECT.supabase.co/auth/v1",
  "subject": "44444444-4444-4444-8444-444444444444"
}
```

All values above are illustrative. The installation operator must establish
the external account's ownership from trusted migration evidence before
registration. A local command with Organization's database authority is
not an authenticated organization-owner API and does not establish identity
proof. Revocation uses `"action": "revoke"` with the same exact fields.
A revoked tuple cannot be reassigned or silently restored. Owner-facing
link administration and installed qualification remain outstanding.

## Initial canonical administrator (local operator checkpoint)

After the normal Organization startup has seeded the installation's first
administrator placeholder and system role, the local `oidc-identity-link`
command additionally accepts `"action": "bootstrap_admin"`. Use the exact
installation `MARTY_ORG_ID`, the reviewed placeholder's member UUID, a new
independent canonical UUIDv4, the registered issuer and the external account's
verified subject. Establish account ownership from trusted provider evidence;
the email is not an identity link. This operation must run before admitting
public traffic, not from a browser or an unauthenticated Gateway request.

The command claims only an active, unbound system-admin placeholder in an
active organization with no owner, canonical memberships or prior OIDC links.
It preserves the existing roles and commits the principal and issuer/subject
link in one Organization-owned transaction. An exact active retry is read-only;
a different tuple or a revoked link is refused. It does not provision a
Supabase user, create new roles or approve a Flow.

This is a local owner-database operation, not signed installer orchestration.
It remains necessary to bind the operator-reviewed request to installation
evidence, validate and activate the approved application Flow via its existing
authority, and qualify restart/recovery and the installed browser journey.
Do not remove the signed installer's activation gate on the strength of this
source checkpoint alone.

## Managed Supabase Auth executable registration

The explicit `OIDC_PROVIDER_MODE=managed_external` selects a registered
external client transport, not a login policy or a bypass. Configure
`OIDC_NATIVE_PROOF_MODE=supabase_totp`, the exact HTTPS project issuer,
registered client UUID and credentials, ES256, max age zero,
`SUPABASE_AUTH_UI_ORIGIN`, the project's publishable key, an explicit HTTPS
`AUTH_PUBLIC_API_ORIGIN`, `AUTH_ORGANIZATION_ID` and
`AUTH_APPLICATION_ID`. Auth requires mutual-TLS service transports and a
secure Lax/None cookie. The existing approved application binding must pin
the exact external issuer and client before redirect; Keycloak passkey
actions are unavailable in this mode.

The existing static companion's `native_mfa_post` uses the existing Gateway
callback path. GET cannot substitute for the required native POST. The
origin is frozen with the one-use PKCE state. The shared callback checks the
original ID token, native signed AAL2/password/TOTP evidence and its actual
event times; claims are not synthesized. The existing atomic cache claims
the native session once and Auth revokes the bootstrap grants/session before
Flow completion. Only then does the existing member/session path run.
Provider tokens are not retained in the native-mode application session.
The earlier of the actual verified authentication events supplies step-up
freshness. Link resolution is rechecked before session creation and during
session validation.

This is a source-level Auth executable integration, not a qualified
Supabase-only deployment.

The Helm external selection requires a typed `nativeSupabaseTotp` adapter.
The existing Compose external provider layer now projects
`OIDC_PROVIDER_MODE=managed_external`, the public Gateway callback and
canonical organization/app selection, removes the Keycloak workloads and
their Flow bridge token, and preserves all other workload TLS and signing
dependencies. The authenticated environment renderer admits only an explicit
supported native selection; legacy selections remain readable as historical
evidence. The signed installer CLI still refuses activation: an operator
must first have a qualified way to provision the initial canonical member
and activate the approved Flow without an authenticated console session.
Imported AWS foundation activation remains blocked.

Real Helm/Compose renders, signed installer admission/renewal, actual
provider metadata and browser/MFA/consent/logout paths still need
qualification. Never activate this configuration in production from the
unverified branch.

## Invariants for the next checkpoint

- The organization/application binding, not installation provider mode or a
  browser hint, selects an approved authentication Flow. Deployment
  registration supplies trusted endpoint/secret references; the organization
  cannot introduce arbitrary outbound destinations.
- Reuse the existing Flow instance, admission, expiry, membership and
  consumption authority. The Auth workload must admit before redirect,
  freeze the exact provider/issuer, client, binding revision, nonce and state,
  verify evidence using the shared client and complete/consume once.
  Keycloak's issuer-side gate remains a distinct optional adapter.
- The canonical member identity must be linked explicitly to issuer + subject.
  Never link by email, accept user_metadata for authority, or interpret a
  matching subject across two issuers as an account migration.
- Supabase can serve as the upstream OIDC issuer without Keycloak for Marty
  sign-in. Reuse integrations/supabase-auth-ui and the reviewed native
  assurance evidence as needed, without reintroducing its old parallel
  account/session path. Verify MFA and authentication-event freshness from
  signed evidence, not from the consent page or an invented claim.
- Issuer-side control is independent of consuming upstream identity: a
  provider must prove an unavoidable transaction-bound Flow gate for every
  human authorization/issuance/refresh path it claims to manage. Supabase's
  custom access token hook requires a separate qualification; its consent
  page cannot enforce this when prior consent exists. Do not advertise
  managed Supabase issuance or OpenBao remote-key custody until proven.
- Keep Gateway the sole public ElevenID entry point, existing authenticated
  workload boundaries, OpenBao custody, and a zero-cost deployment option.

## Acceptance

Exercise missing/disabled/stale bindings, provider/issuer/client mix-up,
subject migration, nonce and state replay, membership changes, actual
signed MFA evidence, logout/revocation, and a real installed Supabase login
with Keycloak absent. Retain the existing Keycloak browser/broker tests.
Do not replace installed acceptance with mock success.

Upstream references:
- https://supabase.com/docs/guides/auth/oauth-server
- https://supabase.com/docs/guides/auth/auth-hooks/custom-access-token-hook
- https://supabase.com/docs/guides/auth/auth-hooks

## December 7 — M1 CI remediation

The CI run on `bbb0585` passed Flow service tests, Helm, UI, public
protocol, security, supply chain and credential browser gates. The explicit
managed-OIDC PostgreSQL integration test passed. The remaining failures
included the frozen behavior oracle, unsigned installer TLS wiring,
Kubernetes renewal fixtures, a revoked passkey enrollment expectation,
conformance Compose interpolation and the packaged selfhost loader.

- Accept only the existing Flow server identity's two explicitly named
  managed-authority HTTPS references in the Flow service; keep the ordinary
  exact inventory and refuse missing, wrong or duplicate alias references.
- Keep the Keycloak Flow bridge token and workload CA outside the renewable
  KMS role set; verify retained bytes in the Kubernetes renewal tests.
- Keep account-switch rejection and require revoked-session deletion; no
  replacement session or authentication event is permitted.
- Include the beta native issuance service's required inputs in the
  conformance fixture. Align the frozen oracle with the approved managed
  provider rejection; retain exact observations and report mismatch IDs only.

These corrections are source-reviewed, not yet CI-qualified. The isolated
packaged selfhost loader still needs root-cause confirmation; retain its
pending-operation recovery boundary. Signed external installation activation,
first-admin/Flow orchestration and installed provider qualification remain
blocked. No production changes or new dependencies.

## December 7 — M1 dependency and public contract remediation

CI run 47912323050 finished with six failing lanes. The previously reported
provider-neutral configuration oracle now agrees; the remaining observation
is the profile-save error message. Preserve the established public 503
contract while retaining shared session validation. Classify core HTTP routes
by their declared path, not their former count. Exercise both retired global
login and a genuinely enabled optional integration in the existing root-owned
staging case, preserving its exact test receipt. Apply the two CI rustfmt
hunks without weakening validation.

RustSec advisories RUSTSEC-2026-0649 and RUSTSEC-2026-0650 require
serde_json >= 1.0.157. Raise the workspace minimum and standalone probe pin,
and align both lockfiles with the registry checksum and preserve_order
dependency on existing foldhash 0.2.0. No advisory exception is introduced.
Cargo's locked resolution and compilation still need CI confirmation.

Platform PR #104 passed both Platform CI lanes on f402f74aeaf4ab4e4563e054aa232591c64bd00a.
Compare the imported crate trees before changing the pin: six other
Platform crate trees and workspace manifest are unchanged; the selfhost
bundle source differs only in its acceptance validator (test-target
metadata also changed). Align workspace, probe, packager and release
source pins to that exact reviewed commit in this draft. The dependency
PR is not merged; require its integration on the maintained branch before
final merge. The real packaged loader must still prove the correction.

No production changes. Keep signed external installation activation
closed until qualified. These are source corrections awaiting current-head CI.

## M1 — patched JSON contract and expired clock exception

CI 47987252163 passed the frozen authentication probe and Flow tests.
The unsigned installer suite reached 1058 passing tests and one failure:
serde_json 1.0.157 intentionally rejects the reserved RawValue object
marker that the previous fixture accepted. Keep the patched parser and
duplicate-member/nesting defenses; explicitly refuse the reserved key
(including escaped spelling), retain literal Number-key semantics and
ordinary string values. This is a deliberate stricter installer input
contract, not a workaround for the upstream vulnerability.

The supply-chain entrypoint stopped before running cargo-deny because the
previously authorized Chrono maintenance exception expired at
2026-12-08 00:00 UTC. The earlier migration (#2139) merged but the candidate
still has 12 direct workspace consumers. Marty Core #465 is merged;
the remaining clock migration and dependent interfaces need coordinated
qualification. Do not extend the exception or retire its enforcement to
make this feature branch green. Resolve the clock migration separately
from the managed OIDC ownership changes and integrate the qualified result.
The patched JSON supply-chain result is therefore still unverified.

External signed installer admission remains closed. No production changes.
