# Provider-neutral managed authentication: staged implementation

This branch preserves managed Keycloak and implements `managed_external`
authentication for the registered Supabase adapter through organization-owned
Flow authority. The relying-party client remains separate from the upstream
identity server. Signed first-administrator/bootstrap activation and installed
provider browser journeys remain the M2/M3 gates below; source support does not
establish those installation or hosted-provider results.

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

The December 9 live contract below proves the private channel and production
handler with real mutual TLS and PostgreSQL: the exact Auth workload can
resolve a linked principal, other callers cannot, and existing server-only
clients retain their ordinary RPC access. The new mandatory
[packaged Organization checkpoint](#packaged-organization-process-checkpoint)
is implemented but awaits hosted execution. Successful Auth process startup
and installed provider journeys remain separate qualification gates. Managed
external Helm/Compose rendering is qualified in the hosted evidence below.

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
Canonical descriptor regeneration and the Python/Rust parity contracts passed
on December 9; the regenerated descriptor is byte-identical to the checked-in
artifact. Flow's database atomicity also passed with real PostgreSQL. The
workload transport evidence and remaining installed qualification gates are
recorded below.
Future provider registry revisions still need to be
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

Managed external Helm/Compose models passed the hosted renderer gates recorded
below. Signed installer admission/renewal, actual provider metadata and
browser/MFA/consent/logout paths still need qualification. Never activate this
configuration in production from the unverified branch.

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

## December 7 — M1 CI remediation (historical)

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

## December 7 — M1 dependency and public contract remediation (historical)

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

## December 7 — M1 patched JSON contract and expired clock exception (historical)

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

## December 9 — M1 descriptor and workload transport qualification

The integrated clock retirement removes all 12 direct workspace Chrono
dependencies; the unchanged dependency policy and frozen behavior probes pass.
The separate retirement PR #2270 passed all six workflows at `abeb9a41`.
Auth CI at `374c07a0` failed the contracts lane on the stale descriptor digest;
the other substantive lanes passed. The expected digest still described the
earlier main schema.

Regenerating all descriptors with the exact `requirements-proto.txt` tools
produced bytes identical to the checked-in Auth artifact. Its SHA-256 is
`87d517b18dad1c9e48128d535ac9a65f464a07bd1f4698f44d6a5ce37fa3ffc5`.
The corrected digest preserves every private/public method assertion and the
existing admission capability contract. All four Python schema/parity tests
and all five Rust descriptor contract tests passed.

`marty-organization` now explicitly enables the existing service-runtime
`workload-identity` feature used by its production handler. Workspace feature
unification had masked this missing declaration in standalone builds. No
dependency version or lockfile changes accompany the correction.

The new `grpc_kms_tls` integration target passed with PostgreSQL 16.10 and
OpenBao 2.5.5. It uses the production Organization application, PostgreSQL
store, gRPC handler/interceptor and shared keyless transport. The existing
native workload fixture now has an `organization-auth` profile; its default
Policy/Flow profile, scoped signers and non-exportable remote keys are retained.

The connected test resolves an explicitly linked canonical member with the
exact Auth certificate and service token. It rejects a missing token, a
missing client certificate and a CA-trusted certificate carrying another
workload URI. The existing server-only listener still serves its ordinary
authenticated health RPC and refuses the private identity lookup. The
no-certificate case requires a concrete transport error with an underlying
cause, and a fresh successful Auth lookup follows it. This preserves proof of
transport refusal without depending on one Tonic status-code representation.
The exact ignored test was explicitly executed: one passed, zero failed,
zero ignored. This is live channel/handler/store evidence; it is not a packaged
Auth/Organization process or installed browser acceptance result.

CI now requires this exact test on its dedicated fresh database and also runs
the existing Gateway association/ownership wrapper. The contracts lane
requests Clippy from the existing pinned Rust toolchain because that wrapper
requires it. Both steps remain mandatory; dependency identity/checksum,
offline/locked execution and free-space guards are unchanged. Hosted CI
48380031815 at `ffff8055` passed the full Gateway wrapper, including database
execution and Clippy, as well as the canonical descriptor and real managed
external Helm/Compose renderer gates.

That run reached the new Organization/Auth test but failed its numeric status
allowlist: the certificate-free refusal mapped to `Cancelled` rather than the
locally observed `Unknown`. Tonic's HTTP/2/connection error mapping can use
different status codes for transport closure. The test now relies on the
concrete local Tonic transport error and underlying cause, followed by a fresh
successful Auth lookup. Server-returned gRPC statuses have no error source and
cannot satisfy this assertion. The revised exact test passed again with real
PostgreSQL/OpenBao; its standalone build, formatting and Clippy also passed.
The failed hosted result remains recorded. The corrected baseline
[`d7fbbb27`](https://github.com/ElevenID/marty-ui/commit/d7fbbb273f82c3f7a6a268b9c80e2476ac5060f1),
tree `5df4007bbf8dc8f423c0e215c51107b60e751fec`, passed all six workflows,
including [CI 48389038750](https://github.com/ElevenID/marty-ui/actions/runs/48389038750)
and [Contracts 148607716822](https://github.com/ElevenID/marty-ui/actions/runs/48389038750/job/148607716822).
That evidence predates the packaged checkpoint below.

### Packaged Organization process checkpoint

The [image runner](../scripts/smoke_organization_auth_image.py) now launches the
real Organization image with its normal secret-loading entrypoint and
UID/GID `10001:10001`, owned fresh PostgreSQL/Redis, and the existing native
[`organization-auth` fixture](../scripts/with_disposable_policy_owner_kms.py).
Separate read-only fixture mounts keep server and client signer credentials
apart and contain only their required certificates and secrets. The image owns
migrations, configuration and both listeners; the driver checks database
freshness before startup and the image's health, version and runtime identity
before probing.

After the existing reviewed host dependency fetch, the
[probe build helper](../scripts/build_organization_contract_probe.py) compiles
[the existing Rust integration target](../rust/services/organization/tests/grpc_kms_tls.rs)
on the host with `--locked --offline` and an allowlisted environment without
source-reader credentials. It selects the exact executable from that Cargo
invocation's JSON records. A temporary Docker context contains only that binary
and a generated COPY-only Dockerfile, based on the already loaded Organization
image. The helper selects the daemon-integrated builder with `--pull=false`
and `--network none`; its recipe has no RUN instruction or external frontend.
The separate probe inherits UID/GID `10001:10001`.

The exact ignored test,
`packaged_auth_lookup_requires_kms_backed_mutual_tls_and_service_token`,
seeds an explicit canonical link through the existing application/store only
after the image has created the schema. It shares the original successful
lookup, authentication-refusal and ordinary-listener assertions; it never
migrates the database or creates listeners. The
[image CI job](../.github/workflows/ci.yml) requires an executed result of one
passed, zero failed and zero ignored, alongside the retained ordinary image
smoke.

The refactored Rust target compiled locally. Its endpoint guard passed, and the
original exact native contract passed again with PostgreSQL 16.10 and OpenBao
2.5.5: one passed, zero failed, zero ignored. Formatting and target Clippy with
warnings denied also passed. Targeted Python checks passed for scoped fixture
inputs, the actual secret loader, cleanup and diagnostics.

[CI 48449411945](https://github.com/ElevenID/marty-ui/actions/runs/48449411945)
rejected the initial probe-stage/named-context design under the pinned
repository policy before any image runtime. The correction restores the
approved [CI Dockerfile](../rust/services/Dockerfile.ci) and original source
context prohibitions unchanged, and uses the host build path above.
The exact unchanged pinned policy subsequently passed with zero findings.
The redesigned path passed 65 focused packaging, credential, context and CI
selector checks. Its artifact selector also selected the real compiled test
binary already qualified by the native PostgreSQL/OpenBao run, with identical
SHA-256 bytes.
**Actual packaged execution and a new hosted result remain pending**; neither
the earlier green baseline nor the rejected run qualifies this revision.

The next M1 slice is successful Auth process startup with the real Flow
downstream stack and an HTTPS issuer fixture. Current configuration and
negative-startup tests do not establish that result. Current-head CI, packaged
startup and the remaining M1 regressions must pass before advancing acceptance.
M2 signed administrator/bootstrap activation, M3 installed Keycloak/Supabase
browser journeys, owner-authenticated identity administration and issuer-side
gating remain separately unqualified.
Signed external installer admission remains closed.
