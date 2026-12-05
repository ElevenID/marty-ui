# Managed authentication flows and federation

Status: implementation contract; acceptance is recorded separately for each completed stage

Scope: Marty Gateway, Flow, Auth, organization console, OIDC federation, SAML federation, and the Supabase authorization companion.

## Product intent

Authentication is an organization-managed use case, not a collection of installation-specific protocol switches. An organization should be able to configure an Authentication Flow in the console, bind it to existing Marty primitives, validate and activate a versioned definition, and have Auth execute that definition when an application starts authentication.

An organization/application binding selects an approved Flow for an authentication use case. The public Marty Flow schema and its protocol-oriented `FlowType` remain unchanged. Flow owns orchestration; protocol adapters perform the protocol-specific exchanges. Auth remains the session boundary and must not allow a Flow result to assign application roles or bypass organization membership.

Implemented bindings cover Open Badge authentication through OID4VP and OIDC authentication through managed Keycloak. SAML remains a separate future adapter. These share organization application bindings with distinct protocol contracts.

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

The console route `/console/org/flows/authentication` is available from Flow Definitions and the Design navigation. It shows the saved definition/version, verifier DID, enabled state and revision. It offers only active canonical OID4VP verification definitions without custom extensions, manual approvals, hooks, issuance references or definition-level Deployment Profile references. Selection is an explicit version; a changed catalog version never advances the saved pin automatically. Server validation remains authoritative for the full execution graph, policy/trust dependencies and signing identity. A separate top-level Trust Profile reference must match the policy owner's typed authority snapshot. Open Badge policies remain supported when their own saved policy owns the applicable trust requirements. Legacy seeded login extensions remain ineligible until their semantics have an approved adapter or migration.

All management requests use the existing browser API client through Gateway:

| Operation | Contract |
| --- | --- |
| Read binding | `GET /v1/flows/application-bindings/{application_id}?organization_id=...`; requires `flow-definition:view` |
| Create or replace | `PUT` to the same path with `organization_id`, `flow_definition_id`, `flow_definition_version`, `issuer_did`, `account_policy`, `enabled` and `expected_revision`; requires `flow-definition:activate` |
| Revision concurrency | Creation uses revision zero; updates must submit the saved revision; successful writes advance it by one; a mismatch returns conflict |
| Disable | Use the same `PUT` with `enabled: false`, preserving the saved definition/version, issuer DID and account policy; a paused or stale Flow can still be disabled |
| Read result | Organization/application identity, nested `definition` binding, issuer DID, policy configuration digest, account policy, enabled flag, revision and update timestamp |
| Missing configuration | Only an explicit `FLOW.APPLICATION_BINDING_NOT_FOUND` response means unconfigured; permission, transport and malformed responses remain errors |

The UI validates response scope and the saved revision/pin before reporting success. Organization or browser-entry changes invalidate pending continuations. A revision conflict or unconfirmed write requires a reload; neither a cached selection nor a late response may overwrite the next organization's form. There is no deletion operation or public selector for overriding a binding with an arbitrary presentation policy.

The workload-only start resolves the application binding and uses the existing canonical defined-verification adapter. Admission rechecks its binding, active definition, version and frozen snapshot, validates the callback destination, and persists the binding identity/revision/digest in private instance context. Human authentication results remain separate from delegated authorization evidence and do not replace its grant, audience, action or session checks.

Disabling or replacing a binding gates new starts, including a concurrently preparing start whose saved revision no longer matches. It does not retroactively revoke an already admitted instance. That instance retains its frozen selection and still passes the canonical lifecycle's current policy/template/signer checks and Auth's active-membership check. Auth validates the signed completion receipt against the pending instance, organization, policy and policy digest; it does not select the newest application binding during callback processing.

### Auth selection and rollout

Credential login always resolves the managed application binding. `CREDENTIAL_LOGIN_APPLICATION_ID` defaults to `credential-login`; the trusted organization comes from `CREDENTIAL_LOGIN_ORGANIZATION_ID` or the installation's `MARTY_ORG_ID`. Application identifiers are at most 64 characters, start with a lowercase ASCII letter or digit, and otherwise allow lowercase letters, digits, `.`, `_` and `-`. The console configures `credential-login`, `oidc-login` and explicitly selected application IDs; trusted Auth configuration determines which organization's binding the public login entry point uses.

There is no static login mode or direct policy/issuer selector. Missing, disabled, stale or unsupported bindings fail closed. Flow's private workload call receives only the trusted organization/application, callback destination and fresh login nonce. The pending login requires its frozen application binding, and completion requires the matching signed durable Flow receipt. Callback HMAC verification continues to use `FLOW_WEBHOOK_SECRET`. Auth resolves the exact current member through the Organization service; missing, inactive or mismatched subjects fail closed. Credential claims cannot supply account email, application roles, membership creation or an OIDC session handoff.

This is a deliberate configuration migration. Remove `CREDENTIAL_LOGIN_MODE`, `CREDENTIAL_LOGIN_POLICY_ID`, `CREDENTIAL_LOGIN_TRUST_PROFILE_ID`, the historical `CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID`, `CREDENTIAL_LOGIN_ISSUER_DID`, `CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER` and `CREDENTIAL_LOGIN_CREATE_USERS`. Auth rejects their explicit presence, including empty strings and false values, with an actionable configuration error. Installer inputs also reject the retired keys. `OID4VP_ISSUER_DID` may still configure the protocol owner, but Auth never uses it to select a login Flow.

Before upgrading an installation that uses credential login, use the authenticated organization console to qualify an active canonical Flow, its holder-bound issuer-signed principal mapping and the exact application binding. The legacy seeded extension graph is not automatically rewritten or selected. Qualify the browser/wallet journey against the new binding before production cutover. No environment setting can restore the static path, and previously pending static attempts cannot complete through the managed callback. OIDC now uses the managed binding described below. A qualified Supabase Auth or SAML integration remains separate acceptance work.

### Standalone verification cutover

Gateway returns HTTP 410 (`managed_flow_required`) for new requests to `POST /v1/flows/verify`, `POST /v1/flows/siop` and `POST /v1/verify`. The vendor console, CLI and interoperability drivers can no longer start a transaction by supplying an issuer and presentation policy. Generic Flow instance creation also rejects built-in and extended OID4VP, mDL presentation, SIOPv2 and combined issuance/verification definitions. The Auth workload can still start credential login through the configured organization and application binding.

Wallets can finish a transaction issued before the cutover using its original request and submission URLs, subject to its normal expiry. The vendor console continues to show pending QR codes, history and results. Generic verification clients need a trusted registration that selects their application and Flow before they can resume creating transactions.

## Gateway is the public protocol ingress

All externally reachable ElevenID-owned protocol endpoints must enter through the Rust Gateway. Public edge/TLS infrastructure forwards those requests to Gateway, which dispatches to the owning private service. Auth, Flow, Issuance and the selected federation provider retain protocol semantics; Gateway must not become a second verifier or identity store.

The baseline managed production ingress has direct `/oid4vp/did.json` to Flow and `/realms/` plus `/resources/` to Keycloak routes. Move the required public routes through Gateway in both the maintained ingress template and its installer renderer contract. Legacy/development templates must follow the same boundary where those services are selected. Preserve the configured external-auth mode: an unselected managed issuer must not acquire an enabled upstream.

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

## OIDC provider and consumer use the same managed Flow

Keycloak is the upstream OIDC broker and downstream OIDC issuer. It owns discovery, protocol validation, remote-key signing, refresh/logout, credential/passkey authentication, provider credentials and already-linked external identities. Marty Auth is a narrow OAuth2 client of that fixed managed issuer. Direct installation-selected external OIDC and Supabase-native callbacks are retired.

The existing organization application binding pins the canonical `urn:marty:flow:oidc-authentication:v1` definition and `{client_id, identity_provider}`. A null provider selects local Keycloak authentication; an external alias must start `org-{organizationUUID}-`. The registered Keycloak client's `marty.organization_id` and `marty.application_id` select the binding. Browser query parameters cannot select a different organization, application, provider or Flow. Credentials do not enter the binding API.

Keycloak's small Authenticator SPI bridge admits the Flow before its existing browser authentication and completes the same instance after authentication. A mandatory post-broker execution covers Keycloak's broker return path. A final required-action gate rechecks completion after password/email/passkey actions. First broker login denies unlinked users; email auto-linking and self-registration are disabled. The Flow requires the exact existing active organization member and a durable nonce/session/client/definition binding. Auth consumes that completed result once over its existing authenticated gRPC transport before creating its session.

OIDC completion revalidates the binding's current enabled revision, immutable definition, provider selection and existing membership. An expired, disabled, changed, replayed or mismatched attempt fails closed. Credential-login admission retains its previously described lifecycle semantics. Neither path provisions membership from token claims.

Use the existing **Flows → Authentication** page to create an OIDC draft, review and activate it, then bind the approved version to `oidc-login` or another registered application. The issuer supports external relying parties through separately registered managed clients and bindings; the console does not store protocol secrets or duplicate Keycloak's client/provider administration. Full account-console access also needs its own managed client registration/binding. Marty uses the same managed client for its subject-bound passkey enrollment action.

See [managed OIDC migration](managed-oidc-migration.md) for installation wiring, owner bootstrap before console login, broker registration, and acceptance limits. Supabase can be an upstream broker or an external relying party using standard OIDC. The standalone companion's old `native_mfa_post` handoff to Auth is retired; it is not an alternative sign-in path.

## SAML status: do not overstate support

The current repository tree contains no dedicated SAML integration, protocol adapter, metadata endpoint, assertion-consumer implementation or SAML console workflow. Managed Keycloak may provide SAML capabilities as an upstream identity platform, but that is not yet evidence of a first-class Marty organization-managed SAML product.

Before exposing SAML in the console, qualify whether the intended role is service provider, identity provider, or broker; define metadata ownership, signing/encryption certificates, entity IDs, ACS URLs, audience/recipient/destination checks, assertion replay prevention, clock skew, NameID/attribute mapping, logout and tenant isolation. Reuse managed Keycloak where it satisfies the contract; otherwise implement a reusable adapter. Until that audit is complete, label SAML as an investigation/capability gap, not a supported managed Flow.

## Target managed model

An organization/application authentication binding should select a Flow and associate:

- Application purpose: authentication, outside the public Flow schema.
- Protocol binding: initially OID4VP Open Badge; later OIDC federation and SAML federation.
- Organization and version.
- Trust Profile and Presentation Policy for credential-based methods.
- Issuer/verifier identity and optional Deployment Profile.
- Account-resolution policy: existing-account only, explicit enrollment, or a separately approved mapping.
- Accepted credential types/claims and holder-binding requirements.
- Authentication assurance evidence and freshness policy.
- Session handoff policy.
- Failure, cancellation, replay and timeout behavior.

Activation validates every reference and freezes a versioned execution snapshot using the existing binding/digest mechanisms. Auth resolves the selected binding from trusted organization and application/client context, including before the user has a session. A flow start records the definition ID/version and a unique authentication transaction ID. The OID4VP request carries a callback binding to that transaction. A verified presentation advances/completes the managed Flow. Auth accepts only a completed, matching, non-replayed result and then creates the application session.

## Implementation sequence

### Phase 1 — Contract and call graph

- Keep the source audit above current.
- Define typed organization/application selection and protocol binding without changing the public Flow schema or overloading FlowType.
- Define the workload-only selection/start contract by composing existing immutable binding, reference validation and instance admission owners.
- Define the managed Flow ↔ OID4VP transaction correlation and callback lifecycle.
- Define a typed authentication result contract.
- Preserve delegated-command and delegated-execution admission as explicit independent requirements.
- Extend Gateway's bounded protocol routing and installer ingress contract; qualify managed-provider and external-provider modes.

### Phase 2 — Open Badge integration

- Add console creation/configuration/validation/activation of organization/application authentication bindings to existing OID4VP Flow definitions.
- Add Flow-side resolver and instance correlation.
- Require Auth to resolve and execute the managed definition for every credential-login attempt.
- Remove static policy/trust/issuer selectors and legacy credential account-provisioning paths. Reject retired configuration explicitly; no migration or bootstrap fallback may bypass the binding.
- Add local tests for wrong organization, no active flow, multiple active flows, paused/version-changed flow, mismatched callback, replay, cancellation and dependency changes.
- Test unsupported graph rejection so seeded/custom steps cannot be silently skipped.
- Run HTTP acceptance through Gateway, including public discovery/wallet routes, protected management routes, disabled-provider routes, private-route rejection and preserved redirects/cookies.
- Prove a real browser wallet journey on a disposable environment before enabling for existing installations.

### Phase 3 — OIDC federation and Supabase acceptance

- Managed Keycloak broker/issuer reuse is implemented; qualify the installed consumer-specific journey against Supabase Custom OIDC requirements.
- Qualify each registered OIDC application and its exact existing-subject mapping through the same Authentication Flow model.
- Add Open Badge as an upstream method to the selected issuer/broker.
- Ensure one stable Supabase user identity and explicit identity linking; no email-only auto-linking.
- Qualify authorization-code/PKCE, signed ID token, JWKS rotation, nonce/state, logout, revocation and account-linking cases.

### Phase 4 — SAML

- Complete the protocol-role and Keycloak reuse audit.
- Only then add a SAML protocol binding and console configuration, with independent acceptance tests.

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

The implemented vertical slice must pass focused Auth, Flow, Gateway, ingress-renderer and console tests before production cutover. This includes retired-setting rejection, mandatory managed binding and receipt scope, existing-member resolution, concurrent revision updates, unsupported graph/dependency rejection, and public protocol forwarding. A real browser/wallet journey and migration of an existing installation remain deployment qualification steps. Keep local development and focused tests as the default; use protected CI for the required merge/release gate.

The coordinated Core, SSI, and SD-JWT migration resolves [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) in the candidate dependency graph. The [service workspace lockfile](../rust/Cargo.lock) and [feature-regression probe lockfile](../.github/feature-regression/rust-probe/Cargo.lock) both resolve `curve25519-dalek` 5.1.0, `ed25519-dalek` 3.0.0, and `x25519-dalek` 3.0.0. The [workspace manifest](../rust/Cargo.toml) records the exact Core and SSI revisions and selects `kms-only` for the Core signing surfaces. The workspace continues to use Affinidi Messaging DIDComm 0.15.11 for DIDComm interoperability. The broader certificate and RSA work remains tracked in [Marty Core #361](https://github.com/ElevenID/marty-core/issues/361). Release qualification requires reviewed upstream landing pins and passing security and integration checks for the exact UI candidate.
