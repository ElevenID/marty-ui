# Provider-neutral managed authentication: staged implementation

**Current checkpoint: production integration; installed qualification pending.**
The [integration build record](managed-authentication-integration.md) tracks
canonical artifact regeneration, production compilation, main integration and
the resulting corrections. Current-head compilation and focused local checks
resumed on 2026-12-13; their exact scope is in the
[qualification record](managed-authentication-qualification.md). No installed
service, installer or browser journey has qualified the later source.
Historical evidence below belongs only to its named
revision, including the `72ad1920bc328293a090eaf7f6937888c7af44e0` baseline.

The current source preserves managed Keycloak and the existing single-provider
`managed_external` Supabase adapter, and adds deployment-owned provider registry
selection, signed-bootstrap orchestration, owner-authorized identity lifecycle
operations, explicit relying-party assurance, and shared protocol verification.
Auth remains a relying-party client. A separate source adapter now gates managed
Keycloak code exchange and refresh through Flow. Source also lets a registered
Keycloak binding select a canonical credential presentation as its issuer
authentication method; its saved Presentation Policy determines accepted
credentials. Neither establishes generic provider issuance/refresh control or
installed acceptance. Signed external installation and apply/rollback remain
unconditionally gated pending qualification. M1 full Auth process startup, M2
installation/recovery and M3 installed provider journeys are still incomplete.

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
  Registry -.-> Other[Other adapters: future qualification]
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
  selection in the current source references a deployment-qualified registry
  entry with exact tenant/application scope, revision and content digest. Do not create another
  microservice or grant a generic installer administrator credential.
- **Providers** own upstream authentication and their own protocol/issuance
  operations. Consuming OIDC is not proof of issuer-side Marty Flow control.
  Qualify issuance/refresh gating and remote-key custody independently.

The historical validated baseline selected one deployment issuer/client. The
current source can load multiple registered Keycloak and Supabase
TOTP adapters, while each approved organization/application binding selects one
exact registration. The provider admission retains its two authentication and
existing-membership steps. A separately selected composition definition now
adds a canonical credential child and/or explicit human approval before Auth
creates the Marty session. Optional assurance requirements also check fresh
signed authentication and native password/TOTP evidence. Each selected stage
has a durable owner; arbitrary graphs and custom hooks remain rejected.
The existing `oauth2` crate and Marty Core verifier remain the protocol owners;
no `openidconnect-rs` dependency or replacement JWT verifier was added.

| Milestone | Current source and remaining acceptance gate |
| --- | --- |
| M1. Stabilize | Canonical artifacts are regenerated; production build results are tracked in the integration record. Historical workload/session and packaged Organization evidence is retained below. Full packaged Auth startup with real Flow and HTTPS issuer remains pending. |
| M2. Fresh signed installation | Source adds bounded signed review/application orchestration, Organization bootstrap followed by Flow validation/activation/binding CAS, durable owner receipts and ordered rollback. External installation and apply/rollback remain gated; execution, renewal, recovery and interruption qualification are pending. |
| M3. Qualify both providers | Earlier renderer results are historical. Current registry projections and real Keycloak/Supabase-only browser, MFA, consent, membership, recovery, logout, upgrade and migration journeys have not run. |
| M4. Registry | Source adds scoped deployment registrations, immutable ID/revision/digest, exact credential ownership, public management catalog and private Flow-selected runtime adapters. Qualification remains pending. |
| M5. Identity lifecycle | Source adds session-bound provider ownership proof, review, explicit audited register/revoke/migrate/recover actions, and owner-only mutation of an owner's identity. No installed lifecycle journey has run. |
| M6. Flow composition | Source adds versioned fresh/native assurance, an explicit composition definition, canonical OID4VP child start/receipt consumption, parent-bound human approval and a pre-session Auth continuation. Separate managed Keycloak issuer/refresh enforcement and a binding-selected issuer credential method have source and production-build evidence in the integration record. Runtime tests, installed qualification and other provider gates retain independent requirements. |
| M7. Maintenance reduction | Login and ownership proof share code exchange, canonical verification and freshness handling. A bounded pinned-library ownership comparison adds typed SDK authorization construction and shared endpoint/algorithm/identifier rules. Canonical artifacts are regenerated. The qualification record scopes the current local checks; broader runtime/regression qualification remains pending. The integration record identifies main's subsequent SSI pin advance. |

Keep the signed external installer activation gate until M2/M3 evidence is
complete; source checks alone are not a qualified installation. Maintain a
zero-cost deployment option. Use reviewable checkpoints and report the exact
tested head, not earlier CI results.

### Implemented source is distinct from deferred qualification

The recovered M6 roadmap explicitly calls for credential/step-up/approval
graphs. The source now includes the concrete relying-party child-consumption
and approval contracts, in addition to the earlier fresh/native declaration.
See [managed authentication composition](managed-authentication-composition.md)
for the exact separate-definition and browser continuation contract. The
separate [Keycloak credential method](managed-keycloak-credential-method.md)
now implements the earlier Open Badge upstream-method source scope through a
pinned canonical credential binding and native Keycloak challenge. Accepted
credentials and issuer trust come from the saved Presentation Policy. A Marty
pre-session credential check does not establish that issuer method's installed
behavior or qualify its issuance/refresh path.

| Area | Source and remaining scope | Execution separately deferred |
| --- | --- | --- |
| Credential composition | Implemented relying-party parent/child binding, canonical signed wallet request and owner-persisted receipt/nonce recovery, exact principal/policy checks and one-use consumption; no ordinary credential-login callback can independently create a session | Composed browser/wallet, cancellation, expiry/replay and concurrent parent/child qualification |
| Authentication approval | Implemented versioned approver allowlist, live `flow-instance:advance` authority, no self-approval, durable decision/expiry, parent evidence binding and one-use completion; applicant issuance approval remains separate | Approver permission changes, cancellation, stale/replayed decisions and resumed authentication |
| Issuer-side/refresh enforcement | Implemented managed Keycloak client-policy executor, exact setup/readback and private Flow authorize/refresh operations with immutable issuer grants; RP composition remains separate, and no generic Supabase enforcement adapter exists | Qualify the configured policy, prior consent/SSO, existing sessions/grants, nonce isolation, refresh after challenge expiry and current-member/binding refusal; realm-admin removal remains a trusted configuration boundary |
| Issuer credential method | Implemented registered-Keycloak-only `oidc.credential_method`, exact child binding revision, private parent-bound OID4VP operations, native QR/continue/cancel challenge and versioned conditional browser wrapper; ordinary credential login and RP composition remain independent | Wallet/issuer/browser and required-action journeys, duplicate/expired/cancelled presentations, current dependency refusal, existing-account resolution and migration from the previous wrapper |
| Maintenance reduction | Shared login/ownership proof, typed OAuth SDK authorization construction and common endpoint/algorithm/identifier rules are implemented; the bounded ownership comparison records why exact discovery, HTTP/cache and preflight constraints remain in Auth | Exact-head dependency, behavior and regression qualification; generated artifacts and installed provider journeys |

The [M7 source guide](managed-authentication-maintenance.md) records the pinned
SDK/Core coverage and the remaining application-owned policy. Typed PKCE is
retained only in transient Rust requests; persisted state, HTTP/proto contracts
and dependency pins are unchanged. Source consolidation does not establish
runtime compatibility or complete the separate provider acceptance work.

See [managed Keycloak issuer enforcement](managed-authentication-issuer-enforcement.md)
for the exact configured gate, durable grant and trusted realm-administration
boundary. The initial grant permits an unconsumed completed base receipt;
refresh checks that historical grant without treating the old challenge TTL as
the issuer session lifetime. Neither operation attests later RP composition.

SAML remains the separate conditional protocol-role/adapter investigation from
the architecture plan. No unsupported adapter is enabled merely to make the
roadmap appear complete. Gateway already proxies selected Keycloak SAML
protocol/descriptor routes; that does not establish a managed SAML adapter.
Relying-party composition, the Keycloak issuer gate and its credential method
await installed execution; other provider gates and conditional SAML work retain
separate scope. This checkpoint does not claim every provider or graph.

## Current source contracts

### Deployment registration and credential ownership

[The shared registry contract](../rust/crates/service-contracts/src/oidc_provider_registry.rs)
defines `schema_version: 1` and a bounded `registrations` array. Each entry owns
`id`, a positive `revision`, `display_name`, `adapter`, exact HTTPS `issuer`,
`client_id`, `redirect_uri`, `client_authentication`, scopes, allowed algorithms,
clock/JWKS limits, `qualified_capabilities` and exact `authorized_scopes`
(`organization_id`, `application_id`). Supported adapters are `keycloak` and
`supabase_totp`. Unknown adapters/capabilities, duplicate revisions, wildcard
scopes and mismatched credentials are rejected. This metadata declares an
operator-reviewed adapter capability; it is not hosted acceptance evidence.

The registration reference is `{id, revision, configuration_digest}`. IDs use
the bounded lowercase application-identifier syntax; digests use `sha256:` plus
64 lowercase hexadecimal digits. `OidcProviderRegistration::reference()` hashes
the versioned, domain-separated registration after ordering its set-like fields.
Bindings must use the computed reference. Editing registration content without
updating the bound digest invalidates the old selection, even if the ID/revision
is reused. The process loads an immutable registry snapshot; rotation requires
an explicit deployment change.

| Setting | Ownership and behavior |
| --- | --- |
| `OIDC_PROVIDER_REGISTRY_FILE` | The same public registration snapshot is mounted into Flow and Auth, normally `/etc/marty/oidc-provider-registry.json`. Flow never reads provider credentials or performs discovery. |
| `OIDC_PROVIDER_MODE=registry` | Auth selects its provider through the private Flow binding resolver. Legacy issuer/client/secret/algorithm/prompt overrides are rejected in this mode. |
| `OIDC_PROVIDER_CREDENTIALS_FILE` | Auth-only ownership mapping, normally `/etc/marty/oidc-provider-credentials.json`; it is invalid without a registry. |
| `AUTH_PUBLIC_API_ORIGIN` | Every registration must use its exact HTTPS `/v1/auth/callback` URI. A request cannot override that registered callback. |
| `AUTH_ORGANIZATION_ID`, `AUTH_APPLICATION_ID` | Trusted server-side scope for ordinary login. Browser input does not select an issuer, application or fallback provider. |

The Auth credential file has `schema_version: 1` and a `credentials` array. An
entry maps its logical `reference` to `provider_registration_id`,
`provider_registration_revision`, exact `issuer` and `client_id`, with optional
`client_secret_file` and `native_publishable_key_file` absolute paths. The
registration's `credentials_reference` must have exactly one matching owner.
Public clients cannot supply a client secret; confidential methods require it.
Secret files must be bounded regular files private to their service owner.
Neither credential paths/references nor values appear in the management catalog.

[The Auth adapter loader](../rust/services/auth/src/provider_registry.rs) reuses
the existing OIDC client and explicit Supabase native verifier. Supabase entries
require `/auth/v1`, a client UUID, ES256, an exact HTTPS native authorization
origin, and the qualified native password/TOTP capability. They cannot advertise
Keycloak passkey actions or a provider logout redirect: native bootstrap grants
are revoked before an application session is created. Keycloak's existing
transport and explicit passkey capability remain available. Unknown or missing
registrations fail closed; registry mode never falls back to the legacy adapter.

### Public catalog, binding selection and frozen login state

The existing Gateway management boundary exposes
`GET /v1/flows/application-bindings/{application_id}/oidc-providers?organization_id=...`.
It requires the authenticated tenant context and `flow-definition:view`. The
response contains `schema_version`, `registry_configured`, the exact organization
and application, and `providers` with public registration reference, display name,
adapter, issuer/client, external issuer where applicable, and qualified
capabilities. The console offers these registered choices rather than editable
outbound issuer URLs or provider credentials.

The existing binding's `oidc` object retains `client_id`, optional Keycloak
`identity_provider` and optional `external_issuer`, and adds
`provider_registration`, optional `assurance`, and optional `composition`.
A configured registry requires the reference; its
scope/client/issuer must match exactly. No-registry legacy bindings remain
readable and executable through their existing path. Disabling a saved binding
preserves its original configuration, including an obsolete registration pin.

The new private `ResolveBoundOidcProvider` RPC requires the exact Auth workload
and service token. Auth resolves the enabled binding before registry-mode
readiness and again for each new login. PKCE state freezes the registration,
Flow binding revision, client, callback, nonce and assurance policy. External
admission must match that revision before redirect. Both Keycloak and external
completion must return the frozen revision; later binding or assurance changes
invalidate the attempt. Registration metadata also accompanies existing private
completion, consumption and live-session binding checks, where Flow compares it
with the locked binding. Stale sessions cannot use a replacement provider or
send their old ID token to a replacement logout endpoint.

### Explicit relying-party assurance and shared verification

The optional binding field is:

```json
{
  "assurance": {
    "schema_version": 1,
    "fresh_authentication": true,
    "native_password_totp": true,
    "maximum_clock_skew_seconds": 5
  }
}
```

This fragment belongs inside `oidc`. It requires a registered provider with the
corresponding capability. Fresh authentication is mandatory when the declaration
is present; supported clock skew is 0–30 seconds. `native_password_totp` may be
false for fresh-authentication-only policy. Its presence changes the existing
binding configuration digest and revision. Missing declarations retain legacy
behavior; they do not disable the existing Supabase native-proof requirement.

[The shared assurance contract](../rust/crates/service-contracts/src/oidc_assurance.rs)
and [Auth evidence adapter](../rust/services/auth/src/oidc_assurance.rs) carry
verified issuer/subject, nonce digest, challenge/verification times, signed
`auth_time`, and optional actual native password/TOTP event times. Auth applies
`max_age=0` with the bounded skew and attests native evidence only after the
existing one-use claim and provider revocation succeed. Flow accepts this typed
evidence only from the private authenticated Auth channel, checks it inside its
existing completion/consumption transaction, and retains it with the consumed
admission. Tokens and browser `verified` flags are not proof inputs to Flow.

[`verify_oidc_protocol_proof`](../rust/services/auth/src/oidc_proof.rs) is reused
by ordinary login and account ownership proof. It performs code exchange,
requires the returned tokens, delegates signature/issuer/client/nonce checks to
the existing canonical verifier, checks identity coherence and applies the
requested freshness policy. Native assurance, replay, link resolution,
membership, management permission and session creation remain separate owner
checks. No protocol or signing-library version/pin was changed. Shared
`serde_json`, `sha2`, `url` and `uuid` dependencies were added using existing
workspace versions, with their lockfile dependency list edited manually.

The provider admission still accepts exactly its existing authentication and
membership graph. The additional stages execute in the separate composition
below; they are never inserted into or silently skipped by the Keycloak bridge.
Custom hooks and unsupported dependencies remain rejected. This source does
not add provider-generic issuer-side issuance/refresh-token gates, generic MFA,
SAML or arbitrary OIDC provider support; existing Keycloak hooks retain their
separate scope and qualification obligations.

### Canonical credential/approval composition before the application session

`oidc.composition = {flow_definition_id, flow_definition_version}` selects an
active `urn:marty:flow:oidc-authentication-composition:v1` definition in the same
organization. The binding retains its private definition snapshot and digest.
Its exact sequence is authentication → existing membership → optional
`verify_credential` → optional `approve_authentication`, with at least one
additional stage. A credential step pins an already approved credential
application binding by `{application_id, binding_revision}`. Approval pins its
explicit canonical approver allowlist and bounded deadline in the definition.

After consuming the provider result, Auth calls private registered-workload
composition start. Flow binds the new parent to that exact consumed result,
provider pin, nonce, canonical member and current definition/binding. The
credential adapter reuses canonical OID4VP preparation and finalization with no
ordinary login callback. Its child can only advance the parent through the
owner's committed receipt and matching durable nonce row, exact signed `sub`,
frozen policy/query/signer and one-use child record. Approval requires the pinned
reviewer, current organization permission and a different acting principal;
it cannot be supplied by a generic Flow advance or issuance approval event.

The browser continuation at `/auth/continue` uses a private capability cookie.
GET `/v1/auth/continuation` reads progress; explicit `/advance`, `/finish` and
`/cancel` POSTs mutate state. Provider tokens and the parent nonce stay private;
continuation requests use the capability cookie, not browser-stored or URL
request selectors. The wallet still receives its canonical public request URI.
Auth withholds the application session
until one-use final Flow consumption and fresh membership/link/binding checks.
Pending lifetime is bounded by the parent, signed ID-token expiry, 15 minutes
and any shorter actual credential/approval deadline. Final consumption retains
those evidence deadlines through owner reads and the database write. A consumed
composition receipt is a historical session prerequisite; its former challenge
expiry does not itself expire the established session. Missing or mismatched
composition receipts fail the live binding validator.

The [composition guide](managed-authentication-composition.md) records the exact
RPCs, UI choices and source owners. These are implemented source contracts,
not executed browser/wallet or reviewer acceptance results.

### Session-bound ownership proof and explicit identity lifecycle

[Auth ownership proof](../rust/services/auth/src/identity_enrollment.rs) starts
at `POST /v1/auth/identity-ownership/start` from a valid management session and
allowed browser origin. Auth asks Organization for the actor's live
`team:manage` authority in the selected organization; it does not infer that
authority from provider claims or from the organization where the session began.
The selected target provider must be an exact registration authorized for the
requested organization/application.

The source journey is **start → existing provider callback → same-site finalize
→ review → explicit lifecycle mutation**. A separate `owner_` state namespace
retains PKCE, nonce, registration, requested member/principal/purpose, original
management-session digest and expiry. The normal registered callback invokes
the shared proof verifier with fresh authentication. Native callbacks require
the frozen provider's exact origin, signed password/TOTP proof, one-use claim
and bootstrap revocation. Ownership dispatch occurs before login-scope native
origin checks; the ownership adapter checks its own scoped provider.

The callback does not create a Marty session or identity link. It redirects to
`GET /v1/auth/identity-ownership/finalize/{verification_id}`, where the original
management session and live Organization permission are checked again. This
same-site GET supports the existing Lax cookie without relaxing cross-site
cookie policy. Auth then uses the private Auth-workload-only
`RecordExternalOidcOwnershipEvidence` RPC to record bounded, one-use evidence.
The review result is available through the session-bound results endpoint and
returns to the organization team page for a separate explicit action.

[Organization's lifecycle owner](../rust/services/organization/src/identity_lifecycle.rs)
and [management routes](../rust/services/organization/src/identity_lifecycle_http.rs)
implement scoped list/read/register/revoke/migrate/recover operations beneath
`/v1/organizations/{organization_id}/members/{member_id}/identity-links`.
Register, migration and recovery require the exact Auth-attested evidence;
replacement actions bind the expected identity digest. Organization rechecks
active membership, canonical principal, actor permission, target ownership,
expiry and one-use evidence inside its transaction. Only an organization owner
may mutate the owner's own identity links; `team:manage` alone is insufficient
for that target. Revocation leaves a tombstone; migration/recovery never silently
resurrect a retired tuple. Audit/event writes belong to the same Organization
owner transaction. Provider email equality and browser-supplied verification
claims grant no authority.

### Signed bootstrap and durable rollback source

[Installer managed-auth orchestration](../rust/crates/deployment-catalog/src/installer_managed_auth.rs)
and [its runtime adapter](../rust/crates/deployment-catalog/src/installer_managed_auth_runtime.rs)
derive the initial Compose dependency closure from Organization and Flow.
`prepare-bootstrap` produces an unsigned, immutable review request bound to the
installation, request, admitted release/source/inventory, operator/session,
provider selection and registry snapshot. Preparation is not approval or
activation. The protected promotion signing path and authorization helper are
separate from the runtime installer and do not grant it a generic administrator
credential.

The apply source authenticates exact signature/provenance and the original
admitted release before a fixed setup job invokes Organization's local
`installer-auth-bootstrap`, followed by Flow's local
[`installer-auth-bootstrap`](../rust/services/flow/src/installer_auth_bootstrap.rs).
Flow reuses validation, activation, definition persistence and binding CAS in an
owner transaction. Its durable bootstrap record retains the exact request,
definition and binding ownership. Organization reuses its canonical first-member
writer and commits the principal, explicit issuer/subject tuple and durable
installation/request receipt in one transaction. Neither owner adopts existing
unowned state. Provider claims cannot seed roles or replace the reviewed first
administrator.

Owner receipts aggregate under `elevenid.installer-managed-auth-result/v2` and
cumulative applied/public/rolled-back session evidence preserves exact resource
identities. The source starts the remaining runtime/public roles from the
retained Compose inventory only after both owner receipts exist; registry-mode
Auth readiness requires that enabled Flow binding. Rollback first disables the
exact owned Flow binding and then tombstones the exact Organization tuple with
its durable rollback receipt. Historical `/v1` text acknowledgements remain
readable but cannot authorize native rollback.
Partial or unknown jobs block further action. Default `inspect-bootstrap` reads
stored evidence; its explicit [live status form](managed-authentication-bootstrap-status.md)
authenticates the grant and compares current read-only Organization/Flow
observations with those records. A linked administrator with Flow still absent,
missing final result, partial rollback or owner drift remains a diagnostic state.
The installer does not automatically replay an uncertain mutation or manufacture
a completion receipt.

[Registry projection](../rust/crates/deployment-catalog/src/installer_oidc_registry.rs)
and the [Compose registry layer](../deploy-config/compose/selfhost-installer/compose.oidc-registry.yml)
share the public snapshot with Flow/Auth. Auth-only credential inputs are copied
into private UID-10001 tmpfs before the normal entrypoint. The issuer, client,
registration digest and approved snapshot remain bound to the signed request.
**The external installation and apply/rollback gates remain unconditionally
closed.** No part of this source checkpoint is an executed install, restart,
rollback, renewal, public cutover or hosted-provider result.

### Historical deferral of generated artifacts and qualification

The following paragraph records the earlier source-only checkpoint. Its
generation/build deferral was superseded by the
[integration record](managed-authentication-integration.md), and the subsequent
resumption of focused tests is recorded in the
[qualification follow-up](managed-authentication-qualification.md). It is not a
current prohibition on compilation or local test execution.

Canonical Flow/Organization proto source changed. Rust bindings will be derived
from it at the next authorized build. `config/envoy/proto_descriptor.pb` remains
untouched: the pinned `grpcio-tools==1.85.1`,
`googleapis-common-protos==1.76.0` and `protobuf==7.36.2` generation environment
was unavailable, and the user prohibited running compilers. There is no manual
descriptor patch or alternate-compiler workaround. Descriptor regeneration,
digest/parity updates, formatting, builds, all tests, policy/CI gates and actual
runtime/browser qualification are deferred. Necessary existing Rust fixture
literals were updated mechanically for the new optional fields. No tests or
runtime assertions were executed for this source checkpoint.

### Historical workload authentication correction

The pinned MMF transport provided either server-only or required
client-certificate TLS, not optional verified client certificates. Organization's
ordinary listener uses server-only TLS, while the private external identity lookup
requires the exact Auth workload certificate plus service authentication.
Do not remove that authorization check or change every existing Organization
consumer's TLS policy without migration. The correction reused the shared
keyless workload transport for a dedicated private Auth-to-Organization path.
It selects a private Organization listener on
`19002` only for managed external Helm/Compose deployments. Auth uses its
existing remote-held workload client identity to connect. Organization
reuses its server identity and workload CA, the shared keyless acceptor and
the existing RPC service; a listener interceptor accepts only the exact Auth
certificate identity. The existing listener on `9002` and its consumers are
unchanged. That correction introduced no new secret, key, microservice or public route.
The private address and CA must be configured together, with a strong
service token and the existing server identity.

The December 9 live contract below proves the private channel and production
handler with real mutual TLS and PostgreSQL: the exact Auth workload can
resolve a linked principal, other callers cannot, and existing server-only
clients retain their ordinary RPC access. The mandatory
[packaged Organization checkpoint](#packaged-organization-process-checkpoint)
subsequently passed on the historical `72ad1920` head. Successful full Auth
process startup and installed provider journeys remain separate qualification
gates. The hosted rendering and packaged evidence below do not qualify the
new registry, bootstrap or ownership source.

### Historical session validation baseline and current registry extension

The validated baseline made profile mutation and passkey return reuse the shared session validator.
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
Independently managed credential-login instances retain their frozen admission
policy. Both credential and OIDC sessions now recheck the exact current active
Organization member and refresh cached roles, email and user type. Credential
validation uses its separately configured login tenant; an authority outage
denies validation without deleting the cached session. Older OIDC sessions
lacking a managed receipt are rejected.
That earlier correction added no persistence or public HTTP route. Canonical
descriptor regeneration and the Python/Rust parity contracts passed on
December 9 for that baseline; its regenerated descriptor was byte-identical to
the checked-in artifact. Flow's database atomicity also passed with real
PostgreSQL. The workload transport evidence is recorded below. The current
unexecuted source additionally pins the provider registration and assurance
policy in the Flow binding and session checks, adds lifecycle persistence and
protected management routes, and requires new generated-artifact qualification.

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
the original private lookup remains unavailable over public HTTP. The current
source adds the separate permission-checked lifecycle management routes
described above; those routes do not expose the private lookup or let a browser
assert provider ownership.

## Explicit link migration: retained local operator path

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
A revoked tuple cannot be reassigned or silently restored. The current source
adds the owner-facing, session-bound proof and explicit lifecycle operations
described above. Their installed qualification remains outstanding; the local
database command does not substitute for that management proof boundary.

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

The command itself is a local owner-database operation. The current unexecuted
installer source now wraps that owner operation in signed review/application
orchestration and then calls Flow's existing validation, activation and binding
authority through its local bootstrap adapter. Restart/recovery, interruption,
rollback and the installed browser journey still require qualification. The
signed installer's activation gate remains closed.

## Managed Supabase Auth executable registration: retained single-provider path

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
The existing single-provider Compose external layer projects
`OIDC_PROVIDER_MODE=managed_external`, the public Gateway callback and
canonical organization/app selection, removes the Keycloak workloads and
their Flow bridge token, and preserves all other workload TLS and signing
dependencies. The authenticated environment renderer admits only an explicit
supported native selection; legacy selections remain readable as historical
evidence. The new registry projection is an additional unexecuted source path;
it uses `OIDC_PROVIDER_MODE=registry` and exact registration references instead
of mixing legacy issuer/client overrides with registry configuration. The signed
installer CLI still refuses activation. Bootstrap source now exists, but it has
not qualified initial canonical-member creation and approved Flow activation
without a preexisting console session. Imported AWS foundation activation
remains blocked.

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
  Keycloak's issuer-side gate remains a distinct, required adapter within the
  managed Keycloak realm; selecting another issuer does not inherit that gate.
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

## Acceptance to run after execution is authorized

No acceptance was executed for the current source checkpoint. Exercise
missing/disabled/stale bindings, provider/issuer/client mix-up,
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

## December 9 — M1 descriptor and workload transport qualification (historical)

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
The corrected historical head
[`72ad1920`](https://github.com/ElevenID/marty-ui/commit/72ad1920bc328293a090eaf7f6937888c7af44e0)
then passed the Rust Service Images job in
[CI 48452212355](https://github.com/ElevenID/marty-ui/actions/runs/48452212355/job/148831209593).
Both the contract-probe build and mandatory packaged runtime step succeeded.
The retained log reports the exact test above as `ok` and records
`1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out`.
The runner confirmed the normal Organization entrypoint and UID `10001`.
This is packaged Organization process evidence for that head; it does not
qualify the subsequent registry, bootstrap, lifecycle, assurance or shared-proof
source changes.

The next M1 slice is successful Auth process startup with the real Flow
downstream stack and an HTTPS issuer fixture. Current configuration and
negative-startup tests do not establish that result. Canonical artifact
regeneration and selected production builds are now recorded in
[the integration checkpoint](managed-authentication-integration.md). Required
CI, packaged startup and the remaining M1 regressions remain pending.
M2 signed administrator/bootstrap activation and rollback, M3 installed
Keycloak/Supabase browser journeys, owner-authenticated identity administration
and issuer-side gating remain separately unqualified.
Signed external installer admission remains closed.
