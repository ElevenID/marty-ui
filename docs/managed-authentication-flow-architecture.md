# Managed authentication flows and federation

**Status: production integration; installed qualification pending.**
[The integration record](managed-authentication-integration.md) tracks the
generation/build results and main-integration corrections. Current-head
compilation and focused local checks are tracked in the
[qualification record](managed-authentication-qualification.md). Packaged service
startup, signed installer operations, installed browser journeys and new CI
remain pending.
Historical results and their exact revisions, including the `72ad1920` baseline,
are retained in [the portability checkpoint](managed-authentication-provider-portability.md).

Scope: Marty Gateway, Flow, Auth, organization console, OIDC federation, SAML federation, and the Supabase authorization companion.

## Product intent

Authentication is an organization-managed use case, not a collection of installation-specific protocol switches. An organization should be able to configure an Authentication Flow in the console, bind it to existing Marty primitives, validate and activate a versioned definition, and have Auth execute that definition when an application starts authentication.

An organization/application binding selects an approved Flow for an authentication use case. The public Marty Flow schema and its protocol-oriented `FlowType` remain unchanged. Flow owns orchestration; protocol adapters perform the protocol-specific exchanges. Auth remains the session boundary and must not allow a Flow result to assign application roles or bypass organization membership.

Source bindings cover Open Badge authentication through OID4VP and OIDC
authentication through managed Keycloak or the explicit managed Supabase
adapter. The current source adds a deployment-owned registry for multiple
configured providers; an organization/application binding selects one exact
registration. These paths share application bindings while retaining distinct
protocol contracts. SAML remains a future managed adapter. The separate
[Keycloak issuer gate](managed-authentication-issuer-enforcement.md) now has
source for code exchange and refresh. A separate
[Keycloak credential method](managed-keycloak-credential-method.md) now selects
the canonical credential Flow as issuer authentication through a native
Keycloak challenge. Its saved Presentation Policy determines accepted
credentials and trust. Installed qualification and other providers' enforcement
remain separate claims.

## Current source ownership and acceptance boundary

| Owner | Current source responsibility |
| --- | --- |
| Deployment | Versioned provider registration, exact HTTPS endpoints and client, scoped capability declaration, credential ownership and immutable registry snapshot |
| Managed Keycloak | Native OIDC/broker/token validation and signing, binding-selected credential challenge, exact installed issuer client policy, and Flow authorization before human code/refresh token responses |
| Flow | Approved definition/version, application binding, registration reference and assurance policy; durable admission, completion and consumption |
| Auth | Registered provider transport, canonical OIDC proof, native assurance/revocation, exact current member resolution and application session; separate management-session-bound ownership proof |
| Organization | Canonical membership, roles, exact issuer/subject links, one-use ownership evidence, explicit audited register/revoke/migrate/recover actions and owner-only changes to owner identities |
| Installer | Signed review/application source, owner-first bootstrap, cumulative owner receipts and ordered durable rollback; activation remains gated |
| Gateway and console | Existing public ingress and permission-checked management, registered provider choices, explicit issuer credential-binding revision selection, assurance declaration and review before lifecycle mutation |

M4 registry selection, M5 identity lifecycle, M6 relying-party assurance and
credential/approval composition, and M7 shared proof and protocol-policy
consolidation have source implementations. The
[M7 source guide](managed-authentication-maintenance.md) records the bounded
pinned-library comparison, typed OAuth SDK authorization construction and
shared endpoint/algorithm/identifier rules. Persisted state, HTTP/proto
contracts and protocol/signing pins are unchanged by that consolidation.
M6 now has an explicit authentication parent, canonical OID4VP
child and human approval adapter, with Auth withholding the session until
completion. The managed Keycloak issuer adapter separately records a durable
base-authentication grant and rechecks current selection/member on refresh; it
does not consume or attest the later RP composition. The issuer credential
method now uses its own parent-bound canonical child and private consumption
before Keycloak account selection. These source changes are not completed
product acceptance.
M2 signed bootstrap/rollback source also
exists, but external installation and apply/rollback gates remain
unconditionally closed. Full packaged Auth startup with real Flow and a trusted
HTTPS issuer (M1), installed bootstrap/recovery (M2) and both installed provider
journeys (M3) remain unqualified. The historical packaged Organization success
does not establish those results.

The canonical Flow/Organization descriptor and its owned digest/inventory
fixtures are regenerated with the pinned tools in
[`requirements-proto.txt`](../requirements-proto.txt). The production service
builds generated the Rust bindings. [The integration record](managed-authentication-integration.md)
tracks generation, formatting and production-build results. Parity and runtime
tests remain pending.

## Source audit: integration baseline

The pre-integration code path traced at `c8345137df6e5bad4bf4bc1e0ee7c50874d249b2` is:

1. `rust/services/auth/src/main.rs` constructs `CredentialLoginHttpApplication`.
2. Its `CredentialLoginStartConfig` is populated from static `AuthServiceConfig` values: `credential_login_policy_id`, `credential_login_trust_profile_id`, `credential_login_organization_id`, and `credential_login_issuer_did`.
3. `CredentialLoginHttpApplication::start` calls its `CredentialVerificationStarter` port.
4. `rust/services/auth/src/service_transports.rs` implements that port as `GrpcCredentialVerificationStarter`. It calls FlowService `StartVerification`, passing the policy, trust profile, organization, issuer DID and callback URL.
5. `rust/services/flow/src/grpc_service.rs::start_verification` calls `prepare_profiled_verification_start`, creates and persists a verification transaction, and returns its OID4VP request URI.
6. The wallet presents the credential. The Flow verification callback is delivered to Auth, where `CredentialCallbackApplication` validates the callback proof, builds the user and creates the Marty session.

This baseline is a Flow-service-owned OID4VP verification transaction, but it does **not execute an organization-managed `flow_definition` instance**. The Auth caller uses the dedicated `StartVerification` RPC and does not supply a `flow_definition_id`. Implementation must connect these lifecycles; changing an RPC name alone cannot establish managed execution.

## Existing managed Flow foundation

The repository already has:

- Organization-scoped Flow definitions, draft/active/paused/archived states and versions.
- Flow types including `Oid4vpPresentation`, `Siopv2`, OID4VCI issuance and credential lifecycle flows.
- Protocol sequences and required references in `rust/services/flow/src/domain.rs`.
- Flow definition validation and activation in `rust/services/flow/src/grpc_service.rs`.
- `StartFlowInstance`, `GetFlowInstance`, `AdvanceFlowInstance`, `GetFlowResult` and artifact RPCs in `proto/v1/flow_service.proto`.
- A seeded active `Marty Open Badge Login Flow` in `rust/services/flow/migrations/0002_builtin_flows.sql`. Its extension describes start-login, verify-membership-credential and login-complete actions, and references a Presentation Policy and Trust Profile.
- A console Flow wizard at `ui/src/components/console/flows/FlowDefinitionWizard.jsx` and protocol type selector at `ui/src/components/console/flows/steps/FlowTypeStep.jsx`.

The seed is evidence of intended product direction, not evidence that the Auth login runtime executes it.

## Reuse and protocol compatibility

Authentication purpose is an organization/application selection binding, not a new field in the public Flow schema or a new core primitive. The binding references the existing Flow definition and its version. A display name, tag, or caller-provided policy identifier is not an execution selector.

Use the existing owners and contracts:

| Concern | Existing implementation to reuse |
| --- | --- |
| Immutable organization/definition/version binding | `VerificationDefinitionBinding` in `rust/services/flow/src/defined_verification.rs` |
| Definition and dependency validation | `validate_definition_references`, active-definition checks and the existing policy configuration digest |
| Managed instance state and private context | `instance_execution.rs` and `PostgresFlowRepository` |
| OID4VP request, signing, wallet transport and verification | Existing Flow providers and canonical request/submission lifecycle |
| Delegated verification admission | `DelegationChallengeAdmission` and `FlowDelegatedVerificationStarter` |
| Persisted delegated challenge lookup | `FlowDelegationOid4vpChallengeStore`; retain the existing instance and frozen request |
| Delegated management actions | Existing delegated-command authorization, with the selected organization and action permissions |

The existing defined-verification adapter only accepts its supported built-in graph. It rejects custom extensions, hooks, approval steps and issuance behavior. The seeded Open Badge login Flow contains extension actions. Integration must preserve and execute their meaning, or reject the unsupported definition with an actionable error; it must never flatten the graph or silently skip those steps.

Human authentication and delegated operation authorization have distinct typed outcomes. A selected Flow or valid workload credential does not create a delegation grant. Delegated execution must still pass the existing grant, consent, session, actor, action, audience, resource and validity checks, including revalidation at the existing admission/use boundaries. Keep the operation audience separate from the OID4VP verifier audience. Retain the current single-hop delegation contract; this work does not introduce subdelegation.

## Baseline integration gaps

These are findings from the source audit before integration. The implemented contract below addresses application selection, managed admission and account-resolution boundaries; the staged acceptance and federation work remain explicit.

1. **No explicit application binding.** The current FlowType is protocol/execution oriented. An OID4VP presentation may be for login, age verification, membership verification or another business purpose. Add a typed organization/application binding outside the public Flow schema, rather than selecting by a name convention or overloading FlowType.
2. **Auth has static login dependencies.** The request-time OID4VP start is configured from environment values rather than resolving the selected organization's active Authentication Flow.
3. **Dedicated verification RPC vs managed instance.** `StartVerification` persists a verification transaction but does not create a `flow_definition_id`-bound managed Flow instance. Define how the protocol transaction and managed Flow instance are correlated, advanced and completed.
4. **Service-to-service selection contract.** The current FlowService list/get definition operations are organization-authorized management calls. Auth needs a narrowly scoped workload-authenticated selection/start contract that resolves exactly one approved binding for a trusted organization and returns the existing pinned immutable definition/version binding. Reject zero or multiple matches, inactive definitions, stale versions and cross-organization references. It must not accept a caller-supplied arbitrary policy ID. Resolve and validate again at admission if configuration can change between lookup and start.
5. **Definition response is incomplete for execution.** `FlowDefinitionResponse` in `proto/v1/flow_service.proto` currently exposes basic definition fields but omits some domain data such as the extension graph and several dependency bindings. Decide which validated execution snapshot the Auth adapter needs; do not let Auth reconstruct a graph from UI-only fields.
6. **Typed result boundary.** The Flow result must carry verified credential evidence and the selected definition/version/digest. Auth validates that result and independently resolves account identity and membership before creating a session.
7. **Credential identity assurance.** The accompanying credential-login correction makes missing, null and wrong-type `email_verified` claims false. An explicit true value still requires the credential-specific trust/evidence rules; a signature alone does not prove mailbox ownership. Email equality alone must never link an Open Badge subject to a Supabase account.
8. **Authorization separation.** Credential claims must never grant organization ownership, administrator or arbitrary application roles. The baseline callback sets an applicant role and default organization; the managed design must preserve and strengthen the separation between authentication proof and application authorization.

## Implemented application binding contract

The first integration uses application ID `credential-login` and the fixed account-resolution policy `existing_principal_subject`. That policy requires the signed, verified `sub` to exactly identify an existing active organization member's `user_id`. For JWT/Open Badge credentials, the stable claim is `credentialSubject.sub`; for SD-JWT, it is `sub`. A holder DID, email address or unlinked credential subject is not converted into a principal. The organization/application binding is a separate configuration resource; it adds no fields or values to the public Flow schema. Database uniqueness permits one binding per organization/application. The selected immutable definition contains the organization ID, definition ID and exact positive version. The stored binding also freezes its execution definition and policy configuration digest.

The selected Presentation Policy must require cryptographic holder binding (`holder_binding_required: true`). An issuer's signature on a badge alone does not authenticate its presenter. Activation, start and later canonical checks enforce the requirement; the holder must present fresh proof bound to the verifier nonce and audience. An installation migrating the legacy login seed must retain its trusted issuer, status and credential constraints while qualifying this holder proof and exact issuer-signed principal-subject mapping. The management API returns `FLOW.APPLICATION_BINDING_HOLDER_PROOF_REQUIRED` when this prerequisite is absent.

The policy must also have exactly one primary required credential requirement and exactly one requested claim named `sub` with `required: true` and explicit `accept_derived: false`. The subject must directly disclose the issuer-signed local principal value; derived claims and predicates (`predicate_spec` other than null) cannot supply it. Missing or optional `sub`, duplicate subject claims, derived or predicate subject claims and multiple credential sources are rejected with `FLOW.APPLICATION_BINDING_SUBJECT_REQUIRED`. The explicit type-only JWT profiles do not project this subject and therefore cannot be selected for managed authentication until an owner-qualified projection exists. Standard Open Badge and SD-JWT requests remain eligible when they satisfy the saved policy's issuer, holder, subject and trust requirements.

The console route `/console/org/flows/authentication` is available from Flow
Definitions and the Design navigation. It shows the saved definition/version,
protocol configuration, enabled state and revision. Its credential selection
offers active canonical OID4VP verification definitions without custom
extensions, manual approvals, hooks, issuance references or definition-level
Deployment Profile references. Its OIDC selection offers the supported
authentication/membership definition and, in registry mode, the scoped
deployment catalog described below. Selection is an explicit version; a changed
catalog version never advances the saved pin automatically. Server validation
remains authoritative for the full execution graph, policy/trust dependencies
and signing identity. A separate top-level Trust Profile reference must match
the policy owner's typed authority snapshot. Open Badge policies remain
supported when their own saved policy owns the applicable trust requirements.
Legacy seeded login extensions remain ineligible until their semantics have an
approved adapter or migration.

All management requests use the existing browser API client through Gateway:

| Operation | Contract |
| --- | --- |
| Read binding | `GET /v1/flows/application-bindings/{application_id}?organization_id=...`; requires `flow-definition:view` |
| Create or replace | `PUT` to the same path with `organization_id`, `flow_definition_id`, `flow_definition_version`, protocol-specific `issuer_did`/`oidc`, `account_policy`, `enabled` and `expected_revision`; requires `flow-definition:activate` |
| Provider catalog | `GET /v1/flows/application-bindings/{application_id}/oidc-providers?organization_id=...`; requires `flow-definition:view`; returns only registered metadata authorized for that exact scope |
| Revision concurrency | Creation uses revision zero; updates must submit the saved revision; successful writes advance it by one; a mismatch returns conflict |
| Disable | Use the same `PUT` with `enabled: false`, preserving the saved definition/version, protocol configuration and account policy; a paused/stale Flow or obsolete registration pin can still be disabled |
| Read result | Organization/application identity, nested `definition` binding, issuer DID or OIDC configuration (including registration reference and optional assurance), policy configuration digest, account policy, enabled flag, revision and update timestamp |
| Missing configuration | Only an explicit `FLOW.APPLICATION_BINDING_NOT_FOUND` response means unconfigured; permission, transport and malformed responses remain errors |

The UI validates response scope and the saved revision/pin before reporting success. Organization or browser-entry changes invalidate pending continuations. A revision conflict or unconfirmed write requires a reload; neither a cached selection nor a late response may overwrite the next organization's form. There is no deletion operation or public selector for overriding a binding with an arbitrary presentation policy.

The workload-only start resolves the application binding and uses the existing canonical defined-verification adapter. Admission rechecks its binding, active definition, version and frozen snapshot, validates the callback destination, and persists the binding identity/revision/digest in private instance context. Human authentication results remain separate from delegated authorization evidence and do not replace its grant, audience, action or session checks.

For credential login, disabling or replacing a binding gates new starts,
including a concurrently preparing start whose saved revision no longer
matches. It does not retroactively revoke an already admitted credential
instance. That instance retains its frozen selection and still passes the
canonical lifecycle's current policy/template/signer checks and Auth's
active-membership check. Auth validates the signed completion receipt against
the pending instance, organization, policy and policy digest; it does not select
the newest application binding during credential callback processing. OIDC
attempts and sessions additionally recheck the current binding as described
below; the credential admission rule must not be generalized to them.

### Auth selection and rollout

Credential login always resolves the managed application binding. `CREDENTIAL_LOGIN_APPLICATION_ID` defaults to `credential-login`; the trusted organization comes from `CREDENTIAL_LOGIN_ORGANIZATION_ID` or the installation's `MARTY_ORG_ID`. Application identifiers are at most 64 characters, start with a lowercase ASCII letter or digit, and otherwise allow lowercase letters, digits, `.`, `_` and `-`. The console configures `credential-login`, `oidc-login` and explicitly selected application IDs; trusted Auth configuration determines which organization's binding the public login entry point uses.

There is no static login mode or direct policy/issuer selector. Missing, disabled, stale or unsupported bindings fail closed. Flow's private workload call receives only the trusted organization/application, callback destination and fresh login nonce. The pending login requires its frozen application binding, and completion requires the matching signed durable Flow receipt. Callback HMAC verification continues to use `FLOW_WEBHOOK_SECRET`. Auth resolves the exact current member through the Organization service; missing, inactive or mismatched subjects fail closed. Credential claims cannot supply account email, application roles, membership creation or an OIDC session handoff.

Both OIDC and credential sessions recheck current active membership on the shared
HTTP/gRPC validation path. Credential sessions are pinned to the configured
credential-login tenant, which may differ from the OIDC tenant. An absent,
inactive or mismatched member invalidates the session. Organization unavailability
denies validation without deleting the session; successful validation refreshes
cached email, roles and user type from the current member. This does not change
the frozen admission rule for an already-started credential instance above.

This is a deliberate configuration migration. Remove `CREDENTIAL_LOGIN_MODE`, `CREDENTIAL_LOGIN_POLICY_ID`, `CREDENTIAL_LOGIN_TRUST_PROFILE_ID`, the historical `CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID`, `CREDENTIAL_LOGIN_ISSUER_DID`, `CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER` and `CREDENTIAL_LOGIN_CREATE_USERS`. Auth rejects their explicit presence, including empty strings and false values, with an actionable configuration error. Installer inputs also reject the retired keys. `OID4VP_ISSUER_DID` may still configure the protocol owner, but Auth never uses it to select a login Flow.

Before upgrading an installation that uses credential login, use the authenticated organization console to qualify an active canonical Flow, its holder-bound issuer-signed principal mapping and the exact application binding. The legacy seeded extension graph is not automatically rewritten or selected. Qualify the browser/wallet journey against the new binding before production cutover. No environment setting can restore the static path, and previously pending static attempts cannot complete through the managed callback. OIDC now uses the managed binding described below. A qualified Supabase Auth or SAML integration remains separate acceptance work.

### Standalone verification cutover

Gateway returns HTTP 410 (`managed_flow_required`) for new requests to `POST /v1/flows/verify`, `POST /v1/flows/siop` and `POST /v1/verify`. The vendor console, CLI and interoperability drivers can no longer start a transaction by supplying an issuer and presentation policy. Generic Flow instance creation also rejects built-in and extended OID4VP, mDL presentation, SIOPv2 and combined issuance/verification definitions. The Auth workload can still start credential login through the configured organization and application binding.

Wallets can finish a transaction issued before the cutover using its original request and submission URLs, subject to its normal expiry. The vendor console continues to show pending QR codes, history and results. Generic verification clients need a trusted registration that selects their application and Flow before they can resume creating transactions.

## Gateway is the public protocol ingress

All externally reachable ElevenID-owned protocol endpoints must enter through the Rust Gateway. Public edge/TLS infrastructure forwards those requests to Gateway, which dispatches to the owning private service. Auth, Flow, Issuance and the selected federation provider retain protocol semantics; Gateway must not become a second verifier or identity store.

The pre-integration audit found direct `/oid4vp/did.json` to Flow and
`/realms/` plus `/resources/` to Keycloak routes. The maintained Gateway and
installer ingress contract must carry those required public routes through the
same bounded Gateway boundary. Legacy/development templates follow that
boundary where those services are selected. Preserve the configured
external-auth mode: an unselected managed issuer must not acquire an enabled
upstream. Historical renderer results are recorded separately and do not
qualify the new lifecycle routes or registry projection.

Use bounded, method-aware route families with fixed configured upstreams. Organization Flow configuration must not create arbitrary reverse-proxy destinations or expose provider administration/management interfaces. An unrecognized protocol path returns a protocol-appropriate error rather than the application HTML shell.

| Public surface | Admission and owning service |
| --- | --- |
| OIDC discovery and JWKS | Public read, bounded caching; issuer owns truthful metadata and signing keys |
| OIDC authorization | Auth/federation owner validates the registered client and starts user authentication |
| OIDC token exchange | Issuer validates grants, client authentication where applicable, PKCE and replay |
| OIDC UserInfo | Issuer validates the OIDC access token |
| OID4VP request/submission | Flow validates its bound transaction, request, state/nonce, holder and presentation |
| OID4VCI endpoints | Issuance validates the protocol's grants, access tokens and proofs |
| SAML endpoints, when qualified | Selected adapter owns metadata, signatures, audiences and replay checks |
| Flow configuration/activation | Existing organization membership, management permissions and delegated-command authorization |

These routes cannot all require an existing Marty console session: discovery and authentication initiation precede that session, and wallet clients use protocol proofs. Conversely, a public protocol route classification does not remove its service's validation.

The selection/start contract and signed Flow-to-Auth callback remain private, with their existing service/workload/callback proofs. Gateway-only public ingress does not require internal service calls to loop through public HTTP, nor does it proxy third-party relying-party callback URLs or external identity providers.

Preserve upstream redirects, individual `Set-Cookie` headers, body bytes and content types. Generate discovery, issuer, signed request, response and callback URLs from validated public configuration, with trusted proxy headers set by the ingress. Public metadata must not publish container addresses. The selected issuer URL must equal discovery's issuer and the `iss` claim in its ID tokens.

Gateway already advertises issuance endpoints from its root `/.well-known/openid-configuration`. That response is not evidence of a completed federation-login issuer. Assign an explicit issuer namespace for the selected federation binding and qualify its actual endpoints without silently repurposing the existing issuance metadata.

## OIDC registration, managed Flow and provider adapters

The historical managed-Keycloak baseline used one fixed deployment issuer.
Keycloak remains an upstream broker/downstream issuer adapter, owning its
discovery, protocol validation, remote-key signing, refresh/logout,
credential/passkey authentication and already-linked external identities.
The existing single-provider `OIDC_PROVIDER_MODE=managed_external` path also
remains available for the explicit Supabase password/TOTP adapter. The current
source adds registry mode for multiple configured Keycloak and Supabase
adapters. Marty Auth remains a relying-party client in every mode. Provider
issuance and refresh control require independent evidence.

### Deployment registry and trusted selection

[`TrustedOidcProviderRegistry`](../rust/crates/service-contracts/src/oidc_provider_registry.rs)
loads a `schema_version: 1` public snapshot from
`OIDC_PROVIDER_REGISTRY_FILE`, shared by Flow and Auth. A registration owns a
bounded ID, positive revision, exact HTTPS issuer/client/callback,
`keycloak` or `supabase_totp` adapter, client authentication method, logical
credential reference, scopes, algorithms, clock/JWKS limits, capability
declaration and exact authorized organization/application scopes. No browser
input supplies a discovery URL or wildcard scope. An immutable process
snapshot avoids silently changing a selected provider during a login.

A binding stores `{id, revision, configuration_digest}`; the digest is
`sha256:` followed by the domain-separated canonical registration hash.
`OIDC_PROVIDER_MODE=registry` rejects legacy issuer/client/secret overrides.
Every registered callback must equal the configured HTTPS
`AUTH_PUBLIC_API_ORIGIN/v1/auth/callback`. Ordinary login takes its organization
and application from trusted `AUTH_ORGANIZATION_ID` and
`AUTH_APPLICATION_ID`, then uses the Auth-workload-only
`ResolveBoundOidcProvider` RPC. Missing, disabled, mismatched or unknown
registrations fail closed. No legacy-provider fallback runs in registry mode.

Auth alone reads `OIDC_PROVIDER_CREDENTIALS_FILE`. Its versioned entries bind
each logical reference to the exact registration ID/revision/issuer/client and
absolute `client_secret_file` or `native_publishable_key_file` paths. Public
clients cannot supply a client secret; confidential methods require one. The
loader rejects unowned/ambiguous references and non-private, non-regular or
oversized secret inputs. Flow and the console receive no provider credentials.
The installer projection mounts the public snapshot at
`/etc/marty/oidc-provider-registry.json` for both services and the Auth-only
mapping at `/etc/marty/oidc-provider-credentials.json`. Its private credential
files are prepared in UID-10001 tmpfs before the normal Auth entrypoint.

The permission-checked provider catalog returns `schema_version`,
`registry_configured`, the organization/application, and `providers`. Each
provider contains its immutable reference, display name, adapter, issuer,
client, optional external issuer and qualified-capability declaration. The
console selects those entries; credentials and their references/paths are
absent. These declared capabilities constrain the implementation but are not
a substitute for installed qualification.

### Binding, admission and frozen provider state

The existing organization/application binding pins the canonical
`urn:marty:flow:oidc-authentication:v1` definition. Its `oidc` configuration has
`client_id`, optional `identity_provider` or mutually exclusive
`external_issuer`, optional `provider_registration`, optional `assurance`, and
optional `composition = {flow_definition_id, flow_definition_version}`.
Registry mode requires the exact registration reference and scope/client/issuer
match. Legacy no-registry bindings retain their existing compatible path.
For Keycloak, a null identity provider selects local authentication and an
external alias must start `org-{organizationUUID}-`. The registered Keycloak
client's `marty.organization_id` and `marty.application_id` select its binding.
Browser query parameters cannot override the selected organization, application,
provider or Flow.

Keycloak's existing Authenticator SPI bridge admits the Flow before browser
authentication and completes the same instance afterward. The mandatory
post-broker execution and final required-action gate retain their existing
roles. First broker login denies unlinked users; email auto-linking and
self-registration are disabled. Auth consumes the completed result once over
its authenticated gRPC transport before creating its session. These bridge
hooks do not by themselves qualify every issuer-side or refresh path.

For the managed external adapter, Auth instead calls
`StartBoundExternalOidcAuthentication` before redirect, verifies the provider
proof, resolves the explicit Organization issuer/subject link and calls
`CompleteBoundExternalOidcAuthentication`. Flow checks and atomically completes
and consumes the same admitted instance. It never interprets an email match as
membership or provider migration.

In registry mode Auth resolves the enabled Flow binding before reporting OIDC
readiness and before each login. PKCE state freezes the registration reference,
Flow revision, client/callback, nonce and assurance requirement. External
admission and both adapters' final receipts must match that frozen revision.
Existing private completion/consumption/live-session calls also carry the
registration pin for comparison under Flow's binding lock. A stale or changed
provider, digest, policy, disabled binding or mismatched receipt rejects the
attempt. Shared session validation checks the current binding and link/member;
an old ID token cannot be forwarded to a replacement provider's logout URL.
Credential admission retains its separately described semantics.

The console continues to create, validate and activate an OIDC definition,
then bind its exact version to `oidc-login` or another trusted application.
Deployment owns client/provider registration and secrets. Keycloak's
subject-bound passkey action requires its explicitly supported capability and
current session/binding pin. Supabase cannot advertise that action or a
provider logout redirect; its native bootstrap grants are revoked before the
Marty session exists. See the
[portability source contract](managed-authentication-provider-portability.md#current-source-contracts)
for exact public and credential shapes, and
[managed OIDC migration](managed-oidc-migration.md) for the retained Keycloak
installation/broker contract and its acceptance limits.

### Supported relying-party assurance and shared protocol proof

Optional `oidc.assurance` has `schema_version: 1`,
`fresh_authentication: true`, `native_password_totp: boolean` and
`maximum_clock_skew_seconds` in `0..=30`. It requires a pinned registration
with the corresponding capabilities and participates in the existing binding
digest/revision. Missing policy preserves the legacy adapter behavior; it
cannot turn off the Supabase adapter's native-proof requirement.

Login and the separate ownership journey reuse
[`verify_oidc_protocol_proof`](../rust/services/auth/src/oidc_proof.rs).
It performs code exchange, calls the existing canonical signature/issuer/
client/nonce verifier, checks coherent identity and requires the requested
freshness. It does not introduce a second JWT parser or replace the existing
`oauth2`/Marty Core owners. Fresh policy applies `max_age=0` with bounded clock
skew. The shared result carries validated identity and transient tokens;
native assurance, replay/revocation, account resolution and session creation
remain explicit owner operations.

The supported Supabase companion uses the existing Gateway callback and
`native_mfa_post` transport for this managed path. GET cannot substitute for
the required native POST. Auth verifies the original ID token and signed
AAL2/password/TOTP evidence, exact origin and actual authentication event
times, claims the native provider session once and revokes its bootstrap
grants/session before completing Flow. The old unmanaged parallel
account/session path remains unavailable.

Auth derives typed assurance only after those checks. Flow receives exact
issuer/subject/nonce digest, signed `auth_time`, challenge/verification times
and, where required, the native provider session and password/TOTP event
times. It validates the evidence on the private Auth channel inside the
completion/consumption transaction and retains it with the consumed admission.
Browser verification flags or unbound receipt JSON cannot supply this proof.

The provider admission graph retains only authentication and
existing-membership verification. Additional credential and approval stages
now have a separate executable source adapter, described next. They are never
silently skipped by the provider bridge. Separate source adapters implement
[managed Keycloak issuance/refresh](managed-authentication-issuer-enforcement.md)
and its [Open Badge credential method](managed-keycloak-credential-method.md).
The latter pins `oidc.credential_method` to a distinct application's current
canonical credential binding revision, is exclusive with broker/external issuer
selection and requires the registered Keycloak adapter. Its native challenge
consumes evidence in the exact parent authentication session before resolving
an existing Keycloak user. A Marty pre-session credential check does not
establish the installed behavior of either provider-side adapter.
Generic MFA, custom hooks and SAML remain separate adapter work.

### Separate versioned credential and approval composition

The [composition source contract](managed-authentication-composition.md) adds
an explicit second definition through `oidc.composition`, while the approved
v1 provider definition remains unchanged. The active composition uses
`urn:marty:flow:oidc-authentication-composition:v1`, with exact ordered stages:
authentication, existing membership, optional credential verification and
optional human approval. At least one additional stage is required. The server
stores its exact snapshot with the application binding and includes that
snapshot in the dependency digest; changed or inactive definitions invalidate
the selection.

Auth consumes the original provider result and then starts this separate
parent through exact workload-authenticated RPCs. Flow binds the parent to the
consumed result, registered provider, nonce, canonical principal and current
application/definition revisions. It executes the existing-member check before
starting the additional stages. No browser-supplied success value can advance
the parent.

`verify_credential` pins an existing same-organization credential application
binding by `{application_id, binding_revision}`. The adapter reuses canonical
OID4VP request preparation and its frozen holder-bound subject policy. It
creates no ordinary Auth credential-login callback. After wallet completion,
the parent recovers the canonical `CommittedVerificationFinalization` from
owner-held rows and the matching durable nonce consumption. It requires the
exact signed principal, parent scope, definition/policy/query/signer and
receipt digest, then consumes the child once. A generic instance mutation
cannot manufacture this receipt or replace the parent's private context.

`approve_authentication` pins `schema_version: 1`, sorted canonical
`approver_principal_ids` and `expires_after_seconds` in the versioned step.
The dedicated reviewer route requires live `flow-instance:advance` authority,
membership in that allowlist and a principal different from the subject.
The durable decision binds the parent and preceding credential evidence;
revision CAS and immutable one-way transitions preserve waiting, approval,
rejection, expiry and consumption. Final parent consumption rechecks the
reviewer's current authority. Existing applicant issuance approval remains a
different owner contract. Generic manual outcomes and cancellation cannot
modify composition parents.

The pre-session page `/auth/continue` uses a private continuation cookie and
the canonical QR/deep link returned by Flow. GET `/v1/auth/continuation` is
read-only; `/advance`, `/finish` and `/cancel` are explicit POST operations.
Auth retains the pending proof server-side and creates the session only after
the final one-use receipt, active membership, external identity link where
applicable and current binding checks agree. The pending lifetime is capped
by the signed ID token, parent deadline, 15 minutes and shorter actual
credential/approval evidence deadlines. Flow carries the effective deadline
through the final owner reads and database write, and progress advertises
that shorter lifetime.

The final managed receipt includes composition instance and definition/version.
Live session validation requires its exact consumed parent whenever the binding
requires composition. A consumed parent is historical evidence, so its former
challenge expiry does not itself end an established session. Current binding,
definition, member and link checks remain authoritative. All these source
paths await runtime qualification; the guide does not report a qualified wallet,
reviewer or installed provider journey.

## Ownership proof and explicit identity lifecycle

The new source journey is **start → normal callback → same-site finalize →
review → explicit lifecycle mutation**. It is separate from ordinary login:
proving a provider account does not create a Marty session, membership or link.

`POST /v1/auth/identity-ownership/start` requires an allowed origin, the current
management session and a live Organization permission check for the selected
organization. The actor needs owner or `team:manage` authority; permission is
not inferred from the organization where that session originally signed in.
The requested target registration must be authorized for the exact selected
scope. Auth retains the immutable registration, member/principal, purpose,
expected existing-link digest, original session digest, PKCE and nonce in a
bounded one-use `owner_` state namespace.

The existing registered `/v1/auth/callback` dispatches that namespace to
[`identity_enrollment.rs`](../rust/services/auth/src/identity_enrollment.rs),
which uses the shared proof helper with fresh authentication. Native callbacks
apply the frozen target provider's origin, signed assurance, one-use claim and
revocation requirements. Ownership dispatch precedes the ordinary login-scope
native origin guard so the target provider's own scoped guard decides it.
There is no arbitrary browser callback URL or fallback registration.

The callback stores a short-lived verified continuation and redirects to
`GET /v1/auth/identity-ownership/finalize/{verification_id}`. This same-site
step restores the existing Lax cookie boundary. Finalization requires the
original management-session digest and a fresh Organization permission check,
then records one-use ownership evidence through the exact Auth-workload and
service-token-only `RecordExternalOidcOwnershipEvidence` RPC. The
session-bound results endpoint provides review data to the organization team
page. No lifecycle mutation happens merely because proof completed.

The Gateway/Organization routes under
`/v1/organizations/{organization_id}/members/{member_id}/identity-links`
implement list/read/register/revoke/migrate/recover. Register/migrate/recover
consume the exact evidence and bind the selected purpose and expected old
identity where applicable. Organization's transaction rechecks the actor's
live permission, active organization/member, canonical principal, proof scope,
expiry, session binding and one-use state. Only an owner can change the owner's
identity links; `team:manage` alone cannot. Revocation leaves tombstones,
replacement cannot silently resurrect or reassign retired tuples, and audit
events commit with the owner mutation. Email equality and browser `verified`
claims grant no authority. These are source contracts awaiting qualification.

## Signed bootstrap and ordered rollback source

The source in
[`installer_managed_auth.rs`](../rust/crates/deployment-catalog/src/installer_managed_auth.rs)
and its runtime adapter derives the initial Compose closure from Organization
and Flow. Preparation emits an immutable unsigned review bound to the admitted
release/source/inventory, installation/request, operator/session, provider
selection and registry hash. The protected promotion path authorizes that exact
request. Apply authenticates the signature/provenance and original release
before invoking the fixed owner setup job.

The job first invokes Organization's local `installer-auth-bootstrap`, then Flow's
local [`installer-auth-bootstrap`](../rust/services/flow/src/installer_auth_bootstrap.rs)
adapter. Flow reuses validation, activation, definition persistence and binding
CAS within its own transaction, retaining exact durable ownership. Organization
reuses its canonical first-administrator writer and commits principal, link and
installation/request receipt together. Its owner rejects existing unowned tuples
and compares exact saved and current state before returning an old receipt or
performing rollback. The
installer aggregates owner receipts as
`elevenid.installer-managed-auth-result/v2` and starts the remaining public
roles from the retained Compose inventory only after both owner results exist.
This ordering establishes the binding that registry-mode Auth readiness needs.

Rollback first disables the exact owned Flow binding, then tombstones the
owned Organization identity tuple and commits its rollback receipt in that same
transaction. Historical `/v1` aggregates remain readable but their text
acknowledgements cannot authorize native rollback. Applied/public/rolled-back session evidence
is cumulative; partial or unknown outcomes remain blocked and are not
automatically replayed. Explicit `resume-bootstrap` can continue after an already
successful native apply, or finish its missing handoff after a complete public
session. It requires the original grant, exact native receipts and requests,
fresh matching owners and the complete retained resource census; an unpaired
setup/public operation or any rollback evidence is refused. Inspect reads stored evidence. This is unexecuted
source, and the external installation and apply/rollback gates remain
unconditionally closed. It does not establish fresh installation, restart,
recovery, renewal or public cutover acceptance.

## SAML status: do not overstate support

Gateway already proxies the selected Keycloak realm's SAML protocol, descriptor,
client and resolution routes through its existing public protocol transport;
Redirect-binding query bytes are preserved. The repository does not add a
Marty SAML parser/server or managed SAML console workflow. Current managed
client and broker gates require OIDC, so those proxy routes do not establish a
first-class organization-managed SAML product. See
[`public_protocol.rs`](../rust/services/gateway/src/public_protocol.rs).

Before exposing SAML in the console, qualify whether the intended role is service provider, identity provider, or broker; define metadata ownership, signing/encryption certificates, entity IDs, ACS URLs, audience/recipient/destination checks, assertion replay prevention, clock skew, NameID/attribute mapping, logout and tenant isolation. Reuse managed Keycloak where it satisfies the contract; otherwise implement a reusable adapter. Until that audit is complete, label SAML as an investigation/capability gap, not a supported managed Flow.

## Managed model and remaining adapter boundaries

The organization/application binding selects a Flow. The current source and
remaining protocol work associate:

- Application purpose: authentication, outside the public Flow schema.
- Protocol binding: OID4VP Open Badge or the supported OIDC adapter; SAML remains future work.
- Organization and version.
- Trust Profile and Presentation Policy for credential-based methods.
- Issuer/verifier identity and optional Deployment Profile.
- Account-resolution policy: existing-account only for login; explicit ownership-proved identity lifecycle remains a separate management operation.
- Accepted credential types/claims and holder-binding requirements.
- Authentication assurance evidence and freshness policy; the current source supports fresh/native proof and separately executed canonical credential/approval composition, not arbitrary graph nodes.
- Session handoff policy.
- Failure, cancellation, replay and timeout behavior.

Activation validates every reference and freezes a versioned execution snapshot
using the existing binding/digest mechanisms. Auth resolves the selected binding
from trusted organization and application/client context, including before the
user has a session. A Flow start records the definition ID/version and unique
authentication transaction. Each supported adapter retains its own callback,
nonce, evidence and completion contract. Auth accepts only a completed,
matching, non-replayed result and independently checks membership before
creating the application session. A future compound graph needs an executed,
durable adapter for every step; it cannot flatten or skip unsupported nodes.

## Remaining implementation and qualification sequence

The integration checkpoint does not close the roadmap. The
[portability milestone table](managed-authentication-provider-portability.md#target-architecture-and-staged-delivery)
is the shared M1–M7 record. The [local qualification record](managed-authentication-qualification.md)
scopes the resumed compilation and focused tests. The remaining installed
acceptance checkpoints are:

1. **M1 packaged runtime.** Canonical generation and selected production builds
   are recorded in the integration checkpoint. Execute the existing bounded
   [packaged Auth fixture](packaged-auth-startup.md) using the actual service image, normal entrypoint and service
   UID, real Flow and a trusted HTTPS issuer. Preserve the historical
   private-listener and packaged Organization evidence; it does not qualify
   full Auth startup or the remaining M1 regressions.
2. **M2 owner-first bootstrap and recovery.** Qualify signed-review provenance,
   exact registry snapshot/selection, Organization bootstrap followed by Flow
   activation/binding CAS, startup order, interruption, inspect, restart and
   ordered rollback. Keep activation gated until the installed result exists.
3. **M3 and M4 provider/registration journeys.** Exercise both Keycloak and
   Supabase-only deployments, registered-client isolation, exact scope/digest
   and revision changes, callback/PKCE/nonce/state, JWKS rotation, membership,
   actual native MFA/revocation, consent and the supported logout behavior.
   A Supabase consumer or relying-party success must not be relabeled as an
   issuer-side Flow gate.
4. **M5 and M6/M7 regressions.** Qualify the original-session-bound
   ownership journey, live cross-organization management permission, owner-only
   owner target, evidence expiry/replay, explicit lifecycle mutation and audit.
   Verify fresh/native assurance, canonical child receipt consumption, live
   reviewer authority, short evidence deadlines and final one-use parent
   consumption under the frozen registration/binding policy. Cover stale-session
   refusal and shared proof parity. Retain ordinary credential-login and
   delegated-operation authority as separate boundaries.
5. **Issuer enforcement and remaining provider adapters.** Qualify the new
   [Keycloak client-policy gate](managed-authentication-issuer-enforcement.md)
   and durable issuer grant independently of the credential child and approval.
   Cover prior consent/SSO, current membership/binding, nonce isolation and
   refresh after challenge expiry under the configured policy. Realm-admin
   policy removal remains a trusted deployment boundary. Qualify the separate
   [issuer credential method](managed-keycloak-credential-method.md), including
   exact child revision/context, explicit wallet continuation and cancellation,
   existing-subject resolution and the v2 wrapper migration. Other providers'
   enforcement still needs its own adapter contract and source where absent;
   no Supabase gate is implied.
   Complete the
   SAML role/metadata/signature/replay audit before adding a product adapter.

This list records remaining acceptance work. Current local test results are
recorded separately; no packaged service startup, signed installer operation or
CI run was performed in the qualification follow-up. The
implemented relying-party composition does not imply every upstream issuer
feature or graph is implemented.

## Non-goals and safeguards

- Do not create a standalone Supabase-only identity bridge.
- Do not replace Supabase account/session ownership.
- Do not turn Flow claims into application roles.
- Do not modify the public Marty Flow schema to encode an application purpose.
- Do not bypass delegated admission or replace it with successful authentication.
- Do not expose private services, provider administration or the resolver through a public route.
- Do not change production provider configuration during development.
- Do not restore static login as an installer fallback. Qualify migration and fresh-install binding setup before production cutover.
- Do not claim SAML support solely because Keycloak has generic SAML capabilities.

## Acceptance and remaining qualification

The current generation and production-build evidence is recorded in
[the integration checkpoint](managed-authentication-integration.md). Runtime
tests and installed acceptance remain pending. The historical `72ad1920`
Organization image contract passed exactly one test, with zero failed or
ignored, through its normal entrypoint and UID `10001`; the portability record
retains its run/job references and the preceding failed policy attempt. That
evidence does not qualify later source or full Auth process startup.

When test execution resumes, the source must pass focused Auth, Flow,
Organization, Gateway, renderer and console qualification before production
cutover. Cover retired-setting rejection, registry/credential ownership,
mandatory binding and exact receipt scope, existing-member resolution,
concurrent revision updates, frozen assurance, ownership-session proof,
unsupported graph/dependency rejection and public protocol forwarding. Real
browser/wallet journeys, initial installation, recovery/rollback and migration
remain separate deployment gates. No signed installer activation, production
deployment or provider-administration change follows from this document.

The earlier coordinated Core, SSI and SD-JWT migration addressed
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) in its
candidate dependency graph. Its
[service workspace lockfile](../rust/Cargo.lock) and
[feature-regression probe lockfile](../.github/feature-regression/rust-probe/Cargo.lock)
recorded `curve25519-dalek` 5.1.0, `ed25519-dalek` 3.0.0 and
`x25519-dalek` 3.0.0. The [workspace manifest](../rust/Cargo.toml) records exact
Core/SSI revisions and `kms-only` for Core signing; DIDComm interoperability
continues through the existing Affinidi Messaging owner. The current registry
and shared proof/authorization source does not change those protocol/signing library pins.
Its shared crate dependency list was updated manually using existing workspace
versions. No fresh dependency/security qualification ran in this checkpoint.
The broader certificate and RSA work remains tracked in
[Marty Core #361](https://github.com/ElevenID/marty-core/issues/361). Release
qualification still requires reviewed upstream landing pins and passing
security/integration checks for the exact candidate.
