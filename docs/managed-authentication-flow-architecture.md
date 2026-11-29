# Managed authentication flows and federation

Status: architecture investigation and implementation contract  
Scope: Marty Flow, Auth, organization console, OIDC federation, SAML federation, and the Supabase authorization companion.

## Product intent

Authentication is an organization-managed use case, not a collection of installation-specific protocol switches. An organization should be able to configure an Authentication Flow in the console, bind it to existing Marty primitives, validate and activate a versioned definition, and have Auth execute that definition when an application starts authentication.

The Flow defines the business purpose and orchestration. Protocol adapters perform the protocol-specific exchanges. Auth remains the session boundary and must not allow a Flow result to assign application roles or bypass organization membership.

Initial target: Open Badge authentication through OID4VP. Subsequent bindings may include external OIDC federation and SAML federation. They share the Authentication Flow purpose but have distinct protocol contracts.

## Source audit: current Open Badge path

The current code path is:

1. `rust/services/auth/src/main.rs` constructs `CredentialLoginHttpApplication`.
2. Its `CredentialLoginStartConfig` is populated from static `AuthServiceConfig` values: `credential_login_policy_id`, `credential_login_trust_profile_id`, `credential_login_organization_id`, and `credential_login_issuer_did`.
3. `CredentialLoginHttpApplication::start` calls its `CredentialVerificationStarter` port.
4. `rust/services/auth/src/service_transports.rs` implements that port as `GrpcCredentialVerificationStarter`. It calls FlowService `StartVerification`, passing the policy, trust profile, organization, issuer DID and callback URL.
5. `rust/services/flow/src/grpc_service.rs::start_verification` calls `prepare_profiled_verification_start`, creates and persists a verification transaction, and returns its OID4VP request URI.
6. The wallet presents the credential. The Flow verification callback is delivered to Auth, where `CredentialCallbackApplication` validates the callback proof, builds the user and creates the Marty session.

This is a Flow-service-owned OID4VP verification transaction, but it is **not currently the same thing as executing an organization-managed `flow_definition` instance**. The Auth caller uses the dedicated `StartVerification` RPC and does not supply a `flow_definition_id`.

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

## Specific gaps to resolve

1. **No explicit Flow purpose.** The current FlowType is protocol/execution oriented. An OID4VP presentation may be for login, age verification, membership verification or another business purpose. Authentication needs a typed purpose or a typed purpose binding, not a name convention.
2. **Auth has static login dependencies.** The request-time OID4VP start is configured from environment values rather than resolving the selected organization's active Authentication Flow.
3. **Dedicated verification RPC vs managed instance.** `StartVerification` persists a verification transaction but does not create a `flow_definition_id`-bound managed Flow instance. Define how the protocol transaction and managed Flow instance are correlated, advanced and completed.
4. **Service-to-service selection contract.** The current FlowService list/get definition operations are organization-authorized management calls. Auth needs a narrowly scoped workload-authenticated resolver that selects exactly one active Authentication Flow for a trusted organization and returns a pinned immutable definition/version. It must not accept a caller-supplied arbitrary policy ID.
5. **Definition response is incomplete for execution.** `FlowDefinitionResponse` in `proto/v1/flow_service.proto` currently exposes basic definition fields but omits some domain data such as the extension graph and several dependency bindings. Decide which validated execution snapshot the Auth adapter needs; do not let Auth reconstruct a graph from UI-only fields.
6. **Typed result boundary.** The Flow result must carry verified credential evidence and the selected definition/version/digest. Auth validates that result and independently resolves account identity and membership before creating a session.
7. **Credential identity assurance.** `rust/services/auth/src/credential_login.rs` currently defaults a missing `email_verified` claim to true in its fallback identity. This must be reviewed and made fail-closed or derived from an explicitly trusted evidence rule. Email equality alone must never link an Open Badge subject to a Supabase account.
8. **Authorization separation.** Credential claims must never grant organization ownership, administrator or arbitrary application roles. The current callback sets an applicant role and default organization; the managed design must preserve and strengthen the separation between authentication proof and application authorization.

## OIDC roles: distinguish client, broker and issuer

Marty Auth already implements an OIDC relying-party/client role for authenticating against an external OIDC provider. Managed Keycloak is also deployed as an OIDC issuer for the application login realm. Those facts do not establish that the organization console currently offers a configurable, tenant-isolated OIDC identity-provider service for arbitrary external relying parties.

For Supabase Custom OIDC, first evaluate whether the existing managed Keycloak issuer can safely broker the Authentication Flow result and issue the required identity to Supabase. If it can, prefer that reuse. If not, implement a reusable OIDC issuer adapter behind the managed Authentication Flow. Do not create a Supabase-only issuer.

A standards-compliant issuer must own discovery, authorization, token exchange, JWKS, stable subjects, client registration, exact redirect URIs, PKCE, state, nonce, code replay prevention, signing-key rotation, claims policy, logout/session semantics and client isolation.

Supabase Third-Party Auth is not a substitute for Custom OIDC when the product requirement is a Supabase Auth session: it trusts external JWTs for API authorization but does not itself create the same Supabase Auth user session.

## SAML status: do not overstate support

The current repository tree contains no dedicated SAML integration, protocol adapter, metadata endpoint, assertion-consumer implementation or SAML console workflow. Managed Keycloak may provide SAML capabilities as an upstream identity platform, but that is not yet evidence of a first-class Marty organization-managed SAML product.

Before exposing SAML in the console, qualify whether the intended role is service provider, identity provider, or broker; define metadata ownership, signing/encryption certificates, entity IDs, ACS URLs, audience/recipient/destination checks, assertion replay prevention, clock skew, NameID/attribute mapping, logout and tenant isolation. Reuse managed Keycloak where it satisfies the contract; otherwise implement a reusable adapter. Until that audit is complete, label SAML as an investigation/capability gap, not a supported managed Flow.

## Target managed model

An Authentication Flow should bind:

- Purpose: authentication.
- Protocol binding: initially OID4VP Open Badge; later OIDC federation and SAML federation.
- Organization and version.
- Trust Profile and Presentation Policy for credential-based methods.
- Issuer/verifier identity and optional Deployment Profile.
- Account-resolution policy: existing-account only, explicit enrollment, or a separately approved mapping.
- Accepted credential types/claims and holder-binding requirements.
- Authentication assurance evidence and freshness policy.
- Session handoff policy.
- Failure, cancellation, replay and timeout behavior.

Activation validates every reference and freezes a versioned execution snapshot. Auth resolves the active flow from authenticated organization context. A flow start records the definition ID/version and a unique authentication transaction ID. The OID4VP request carries a callback binding to that transaction. A verified presentation advances/completes the managed Flow. Auth accepts only a completed, matching, non-replayed result and then creates the application session.

## Implementation sequence

### Phase 1 — Contract and call graph

- Keep the source audit above current.
- Define typed Flow purpose and protocol binding without overloading FlowType.
- Define a workload-only `ResolveActiveAuthenticationFlow` contract returning one immutable, validated execution snapshot.
- Define the managed Flow ↔ OID4VP transaction correlation and callback lifecycle.
- Define a typed authentication result contract.

### Phase 2 — Open Badge integration

- Add console creation/configuration/validation/activation for Authentication purpose with OID4VP binding.
- Add Flow-side resolver and instance correlation.
- Change Auth to resolve and execute the managed definition rather than using static policy/trust/issuer IDs at request time.
- Keep existing environment settings only as an explicit migration/bootstrap fallback, with telemetry and a removal plan; never silently mix static and managed selections.
- Add local tests for wrong organization, no active flow, multiple active flows, paused/version-changed flow, mismatched callback, replay, cancellation and dependency changes.
- Prove a real browser wallet journey on a disposable environment before enabling for existing installations.

### Phase 3 — OIDC federation and Supabase

- Evaluate managed Keycloak broker/issuer reuse against Supabase Custom OIDC requirements.
- Add organization-owned OIDC client registration and claims/session mapping through the same Authentication Flow model.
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
- Do not change production provider configuration during development.
- Do not remove static installer fallback until migration, rollback and fresh-install compatibility are qualified.
- Do not claim SAML support solely because Keycloak has generic SAML capabilities.

## Immediate engineering task

Implement Phase 1's contracts and tests first. Then implement the smallest end-to-end Open Badge managed-Flow vertical slice. Keep local development and focused tests as the default; use protected CI only for the required merge/release gate.
