# Managed authentication composition: source contract

**Status: UNBUILT / UNTESTED source checkpoint.** This document records the M6
credential and approval composition implementation. No build, formatter, test,
service startup, browser journey or CI execution has qualified this source
checkpoint. Historical acceptance evidence remains scoped to its exact revision
in [the portability checkpoint](managed-authentication-provider-portability.md).

This is relying-party authentication orchestration. It does not establish
issuer-side credential issuance, refresh enforcement, installed-provider
qualification or permission to open the external installer gate. Those acceptance
boundaries remain separate. Proto source has changed; generated Rust bindings,
`config/envoy/proto_descriptor.pb`, descriptor digest/parity updates and their
validation are deferred to an authorized generation/build step.

## Selection and canonical definitions

The existing `urn:marty:flow:oidc-authentication:v1` definition remains the exact
two-step OIDC bridge: `authenticate / oidc_authenticate`, followed by
`verify_membership / verify_existing_membership`. An application binding keeps
that approved base definition and may additionally select:

```text
oidc.composition = { flow_definition_id, flow_definition_version }
```

The extra reference pins a separate active, same-organization definition using
`urn:marty:flow:oidc-authentication-composition:v1`, extension version `1`,
`extends_flow_type: custom`, and entry step `authenticate`. A composition requires
an exact registered provider reference. Saving the binding uses the existing
expected-revision check and freezes the composition/dependency snapshot; a later
catalog version is never selected automatically.

The composition's ordered steps are:

| Order | Step ID / action | Configuration |
| --- | --- | --- |
| 1 | `authenticate` / `oidc_authenticate` | Empty; bound to the already consumed provider result |
| 2 | `verify_membership` / `verify_existing_membership` | Empty; exact existing organization principal |
| 3, optional | `verify_credential` / `verify_authentication_credential` | `application_id` and positive `binding_revision` of an enabled canonical credential binding in the same organization |
| Last, optional | `approve_authentication` / `approve_authentication` | `schema_version: 1`, sorted unique `approver_principal_ids`, and `expires_after_seconds` |

At least one optional stage is required. Credential verification precedes
approval when both are configured. Every preceding edge is `SUCCESS`; approval
is final and completes only through the typed `ApprovalGranted` outcome. There
are no conditional edges or per-step timeouts. The extension-level configuration
is empty. Admission requires `AUTO`, no hooks, trigger or preconditions, and no
issuance/application/presentation/deployment references on the composition
itself. The bounded definition timeout remains an owner-validated requirement.

Approval pins contain 1–32 existing canonical member principal IDs, each 1–255
ASCII graphic characters and excluding `api_key:` principals. IDs use ordinary
ASCII lexicographic order without duplicates. Approval lifetime is an integer
from 30 through 900 seconds, further capped by the parent deadline. The credential
application must differ from the parent application and its selected revision
must still match; the console defaults to `credential-login` but can load another
valid credential application ID.

Sources: [composition admission and graph](../rust/services/flow/src/authentication_composition.rs),
[OIDC binding configuration](../rust/services/flow/src/oidc_authentication.rs),
[approval policy](../rust/services/flow/src/authentication_approval.rs), and
[console builder and eligibility hints](../ui/src/services/applicationFlowBindingsApi.js).
Server admission remains authoritative beyond the UI hints.

## Auth continuation and browser contract

Auth first verifies the provider protocol proof, consumes the base Flow result,
and resolves the exact existing member. When a composition is selected, this
base receipt is preliminary: it cannot establish a Marty session. Auth invokes
the workload-only composition Start and retains the provider proof, nonce,
canonical principal, registration, base receipt and exact parent reference in
its private cache.

**Start may atomically create the parent and its first credential child.** The
initial status GET can therefore expose that child's canonical QR/deep link. The
user's initial sign-in requested the configured Flow; this does not consume a
credential or create a session. GET remains read-only. Explicit advance consumes
verified progress and enters the next stage.

The callback sets a short-lived HTTP-only continuation cookie and redirects to
`/auth/continue` without query or fragment secrets. The cookie name is the session
cookie name plus `_continuation`, path `/`; Secure and SameSite follow the
existing deployment cookie policy. The cache key hashes the random cookie
secret. The pending lifetime is capped by 15 minutes, the Flow deadline and the
verified ID token's expiry. Reads do not extend it. JavaScript receives no
provider tokens, identity claims, nonce or continuation secret.

| Browser operation | Contract |
| --- | --- |
| `GET /v1/auth/continuation` | Read current progress; no stage advancement or consumption |
| `POST /v1/auth/continuation/advance` | Empty JSON `{}`; explicit, server-owned progression of this pending parent |
| `POST /v1/auth/continuation/finish` | Empty JSON `{}`; requires completed composition, consumes once, sets the normal session cookie and returns `{ "redirect_uri": "..." }` |
| `POST /v1/auth/continuation/cancel` | Empty JSON `{}`; removes the browser continuation and requests cancellation; success is `204` |
| `POST /v1/auth/logout` | Attempts ordinary session revocation and pending continuation cancellation; clears each confirmed cookie and retains an unconfirmed capability for an explicit retry |

Progress contains only `schema_version: 1`, `status`, `expires_at_unix_ms`, nullable
`authorization_url`, and nullable `verification_session_id`. Status is one of
`credential_required`, `awaiting_approval`, `ready`, `denied`, or `expired`.
The browser sends credentials, uses no-store requests, polls GET only within a
bound, and does not replay uncertain mutations automatically. Finish is explicit
when ready and uses the server-returned destination through existing safe
navigation. Cancel claims the cache capability before downstream cancellation;
after that removal, a Flow failure cannot restore the capability and remaining
unusable records retain their original expiry. The browser keeps its cookie
when cancellation is unconfirmed so an explicit retry can finish. A confirmed
removal or definitive missing/expired result clears it.
Logout also cancels a pending continuation when no ordinary session exists.
An allowed Origin remains required for that mutation. A malformed continuation
cookie does not prevent ordinary session revocation. A session deletion already
confirmed by its owner is reflected in cookie clearing even if continuation
cancellation fails. Provider navigation or event-publication failure after local
session deletion is logged without reversing or hiding that deletion; both logout
events and the audit record are still attempted.

Writes require an allowed browser Origin. Reads accept the allowed Origin or
the existing same-origin Fetch Metadata/allowlisted Referer rule. Auth responses
are no-store with no-referrer policy; Gateway exposes only the fixed continuation
routes and existing credentialed CORS policy.

Sources: [Auth pending state and lifecycle](../rust/services/auth/src/authentication_continuation.rs),
[HTTP contract](../rust/services/auth/src/http_continuation.rs),
[Gateway routes](../rust/services/gateway/src/authentication_approval.rs), and
[continuation UI](../ui/src/components/AuthContinuationPage.jsx).

## Credential child proof and ownership

Flow resolves the pinned credential application binding and reuses the canonical
OID4VP defined-verification path, signed request, frozen policy/trust selection,
holder binding, nonce consumption and committed verification receipt. Child
selection accepts no browser-supplied policy, issuer URL, claims or receipt JSON.
Its directly disclosed issuer-signed `sub` must equal the parent's already
resolved canonical principal; an email, holder identifier or different subject
does not become that principal.

The durable child link binds the parent, organization, application revision,
binding/dependency digest and parent scope. The child is created with **no
ordinary credential-login callback**. Its result is consumed by the composition
owner and cannot itself issue the Marty session. Generic instance advance and
cancellation are unavailable for the managed parent; the browser uses Auth's
continuation and reviewers use the dedicated decision route.

The existing `VerificationRequestResponse` transport is preserved:
`request_uri` and `qr_code_data` both contain the complete canonical
`openid4vp://authorize?...` URI. Auth validates the nested `request_uri` query
parameter as the signed HTTPS request endpoint for the exact child instance
(with the existing local-development loopback allowance), then projects only the
wallet URI and child ID to the UI.

Sources: [credential adapter](../rust/services/flow/src/authentication_credential.rs),
[durable child receipt consumption](../rust/services/flow/src/postgres_authentication_credential.rs),
[canonical request construction](../rust/services/flow/src/verification_start.rs), and
[Auth transport projection](../rust/services/auth/src/service_transports.rs).

## Human approval

Review occurs through the existing Flow instance operation view:

| Route | Authority and behavior |
| --- | --- |
| `GET /v1/flows/instances/{instance_id}/authentication-approval` | Current user session and `flow-instance:view` in the parent organization; returns the durable review view and projects expiry without changing revision |
| `POST /v1/flows/instances/{instance_id}/authentication-approval/decision` | Current session, live `flow-instance:advance`, exact tenant, listed approver, and reviewer different from the signing-in principal |

The strict decision body is `{ decision, expected_revision, reason }`, with
`decision` equal to `approve` or `reject`. Both decisions require a nonblank
reason of at most 512 UTF-8 bytes without control characters. The decision must
match the current pending revision and immutable parent/binding/policy scope.
API-key actors cannot perform human review. Conflicts require reload and review;
the UI does not retry an uncertain decision as another write.

The view includes schema version, instance/organization/application/subject IDs,
revision, pinned approvers, timestamps and nullable decision details. Its status
is `pending`, `approved`, `rejected`, `expired`, `cancelled`, or `consumed`.
Approval records a decision only. Auth must explicitly resume the parent, where
Flow rechecks reviewer authority and consumes its typed evidence before final
completion. It creates no applicant issuance artifact or session.

Sources: [review HTTP authority](../rust/services/flow/src/http_authentication_approval.rs),
[durable decision and evidence](../rust/services/flow/src/postgres_authentication_approval.rs),
and [reviewer UI](../ui/src/components/console/flows/AuthenticationApprovalPanel.jsx).

## Final receipt and existing sessions

The workload RPCs in [the canonical proto](../proto/v1/flow_service.proto) are
Start/Get/Advance/Consume/CancelBoundOidcComposition. Requests retain the original
base authentication receipt, trusted client, issuer, nonce and principal; the
parent ID is empty only for Start. Ordinary callers cannot substitute a parent
or manufacture trusted outcomes.

Final consumption atomically marks the completed parent consumed and returns the
unchanged base receipt plus its composition instance and exact definition/version.
Auth checks both parts against its cached admission. It claims the browser cache
capability once, rechecks canonical membership and identity linkage, validates
the final live binding, then captures a fresh issuance time **after the awaited
binding check** and rejects an expired pending proof before creating the session.
The effective deadline is the earliest retained Auth deadline and current Flow
progress deadline, including a shorter credential or approval deadline; waiting
and downstream reads cannot extend it.
An uncertain final result requires a new sign-in; it cannot mint another session
through automatic retry.

Current-session validation requires the consumed composition receipt whenever
the binding selects a composition, alongside the existing provider, binding,
member and identity-link checks. A consumed stage is historical authentication
evidence: its challenge deadline is not the resulting session's lifetime. The
normal session TTL remains in force, with current configuration and receipt
validation. OIDC session use resolves the exact active member again and refreshes
its cached email, roles and user type. Missing membership invalidates the session;
an unavailable membership owner returns an error without treating it as a deletion.
These Marty-session checks do not introduce an issuer refresh guarantee; the
separate [Keycloak issuer gate](managed-authentication-issuer-enforcement.md)
describes that source contract.

Sources: [transactional consumption and session receipt checks](../rust/services/flow/src/postgres_authentication_composition.rs),
[Auth finalization](../rust/services/auth/src/authentication_continuation.rs), and
[current session validation](../rust/services/auth/src/application.rs).
