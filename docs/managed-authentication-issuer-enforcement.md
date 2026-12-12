# Managed Keycloak issuer enforcement

**Status: production integration; installed issuer qualification pending.**
The Java extension compiled and packaged against pinned Keycloak 26.8.0;
[the integration record](managed-authentication-integration.md) tracks the
combined Rust production build and corrections. Tests, setup, services and CI
remain pending. Compilation does not qualify an installed issuer, change an
image pin, open the signed external-installation gate or alter the historical
evidence in [the portability record](managed-authentication-provider-portability.md).

The Keycloak 26.8.0 adapter adds a Flow decision at authorization-code exchange
and refresh-token issuance. Keycloak continues to validate authorization codes,
refresh tokens, clients, sessions and protocol constraints, and to issue/sign
its tokens. Flow owns the exact approved application selection, completed base
authentication and current canonical membership. Auth independently owns the
Marty application session and any subsequent relying-party credential or human
approval composition.

## Enforcement boundaries

| Boundary | Required source behavior |
| --- | --- |
| Browser admission and completion | Existing `marty-flow-admission`, `marty-flow-completion` and final `marty-flow-required` gates retain the canonical two-step OIDC definition and exact subject/context checks. |
| Initial token response | `marty-flow-issuer` handles Keycloak's `TOKEN_RESPONSE` event after its one-use code validation and before the token response is issued. It matches the code nonce to the admitted client-session evidence and requests an issuer grant from Flow. |
| Refresh token response | `TOKEN_REFRESH_RESPONSE` requires the exact recorded grant and original scope, plus the nonce from Keycloak's already-verified refresh context. Flow revalidates current authority before issuance proceeds. |
| Machine grants | Only actual `SERVICE_ACCOUNT_TOKEN_*` events use the separate machine path. A client with service accounts enabled receives no exemption for human code or refresh requests. |
| Other human grants | Unsupported password, implicit, device, CIBA, JWT bearer, token-exchange, broker-token and SAML event paths are denied. Offline human grants are refused. Logout and token revocation remain available. |

The Java adapter checks the installed policy and trusted client scope at the
admission/request boundaries, rechecks the admitted scope after each awaited
Flow call, and refuses a mismatched instance or grant response. Flow channel
failure does not fall back to successful issuance. Existing or pre-cutover
refresh sessions without the exact managed grant cannot acquire one through
the refresh operation. Native protocol parsing and signing stay in Keycloak;
the adapter does not add a refresh-token parser or browser-held grant secret.
A fresh browser login replaces the authenticated client's admission/grant notes.
An older refresh nonce cannot adopt those new notes or the new grant; that
previous refresh family is refused.

## Private owner API and durable grant

Both operations are POSTs on the existing dedicated Keycloak-to-Flow HTTPS
router, protected by its dedicated service token and workload trust root. There
is no public Gateway route, new gRPC/proto message or new service.

| Operation | Input | Decision |
| --- | --- | --- |
| `/internal/v1/authentication/oidc/issuer/authorize` | `instance_id`, `organization_id`, `application_id`, `client_id`, `authentication_session_id`, `subject`, `authenticated_client_session_id`, `user_session_id` | Requires the exact completed, still-unexpired base OIDC instance, current binding/definition/registry selection and active canonical member. Creates or reads the immutable matching issuer grant. |
| `/internal/v1/authentication/oidc/issuer/refresh` | The same immutable fields plus `grant_id` | Requires the already recorded exact grant and current binding/definition/registry/member. Its original challenge expiry is historical evidence; Keycloak's refresh/session validity still applies. |

Each successful response is `{ "grant_id": "...", "instance_id": "..." }`.
The request schemas reject unknown fields and bound the canonical identifiers.
The grant binds the base instance and original nonce to the exact organization,
application, client, subject and issuer client/user-session scope. Session
identifiers are persisted through domain-separated digests. Unique instance and
nonce ownership prevent assigning the same authentication to another grant;
retries must match the original immutable scope. The new grants remain
historical records. This source makes no automatic cleanup, logout deletion or
blanket grant-revocation claim.

The existing `ux_flow_oidc_nonce` constraint in
[`0009_managed_oidc_authentication.sql`](../rust/services/flow/migrations/0009_managed_oidc_authentication.sql)
already makes `(org_id, application_id, client_id, nonce_digest)` unique for all
base admissions, before either authorization code is exchanged. Together with
the verified code/refresh nonce check, this prevents two same-scoped pending
logins from sharing mutable client-session evidence. The new
[`0013_oidc_issuer_grants.sql`](../rust/services/flow/migrations/0013_oidc_issuer_grants.sql)
retains the additional immutable grant/session pins.

Initial authorization deliberately permits a completed base receipt that Auth
has not yet consumed: the RP receives its authorization-code token response
before Auth can finish that consumption. Neither issuer operation consumes the
RP receipt or attests completion of later credential/approval stages. Current
assurance and composition configuration pins are still part of the selected
binding and must match. Replacing/disabling the binding, changing its selected
definition/registration or losing membership denies the next owner decision.

## Installation and policy preservation

The managed application realm uses this fixed realm-local configuration:

```json
{
  "profiles": [{
    "name": "marty-managed-issuer",
    "executors": [{"executor": "marty-flow-issuer", "configuration": {}}]
  }],
  "policies": [{
    "name": "marty-managed-issuer",
    "enabled": true,
    "mode": "STRICT",
    "conditions": [{"condition": "any-client", "configuration": {}}],
    "profiles": ["marty-managed-issuer"]
  }]
}
```

The two collections above go to their respective `client-policies/profiles`
and `client-policies/policies` Admin API resources. This is the required managed
entry, not a replacement for all entries already in those resources. The
unconditional native `any-client` condition covers every client in the managed
realm. Additional human relying parties, including account-console clients,
need the exact trusted organization/application attributes and an approved
binding. The setup refuses the operator `master` realm.

[`setup-keycloak.sh`](../scripts/setup-keycloak.sh) checks the pinned 26.8.0
version, reads only realm-local collections, appends an absent managed entry
and refuses conflicting or duplicate entries. The bounded offline
[`ManagedIssuerPolicyConfiguration`](../keycloak/openbao-provider/src/main/java/dev/marty/keycloak/flow/ManagedIssuerPolicyConfiguration.java)
helper uses the image's existing Java/Jackson dependencies; kcadm remains the
only Admin API client. It preserves every unrelated entry, limits input to
1 MiB and 512 named entries per collection, rejects ambiguous JSON and keeps
payloads in private temporary files without logging them. The existing exit
cleanup removes those files.

Setup checks for intervening changes before each write, then reads back both
collections and compares every named entry, including the exact enabled gate.
The pinned API provides no collection compare-and-swap operation. Run one
configurator with no concurrent administrator policy edits; these checks do not
claim an atomic cross-resource update. A conflicting entry or readback stops
setup. No automatic repair removes an operator's policy.

Installation/readback precedes the required-action, wrapper-graph and client
configuration work; selecting `marty-managed-browser-v2` is the final step of
that managed configuration. Its conditional native subflow retains the
built-in browser for native/broker authentication and skips it only for the
consumed binding-selected credential method. Setup creates the new versioned
wrapper and preserves the previous wrapper and built-in browser; it does not
delete an execution to rewrite the old graph. See the
[credential-method migration](managed-keycloak-credential-method.md#versioned-setup-migration)
for the exact graph and staged-prefix behavior. Fresh imports retain their
existing deny flow until this succeeds. The Helm copy of the setup script is
kept identical.
The runtime also requires the native client-policies feature and exact installed
profile/policy. A source edit or successful Admin API response does not prove
that the SPI is present in a shipped image.

Realm administration is a trusted deployment boundary. Removing or disabling
the whole client policy also removes its refresh-event invocation: the adapter
cannot reject a refresh when Keycloak no longer calls it. Browser and
required-action gates detect the missing policy and refuse new login. This is
enforcement under the configured policy, not a guarantee against removal by a
realm administrator. Preserve and review the policy through normal deployment
and administrator controls.

## Separate session and provider scopes

[RP composition](managed-authentication-composition.md) can require a canonical
wallet credential and/or an authorized human decision before Auth creates a
Marty session. The issuer grant does not implement those later stages at
Keycloak, and the RP continuation does not enforce Keycloak issuance. The
existing Open Badge sign-in link also does not turn the credential into a
Keycloak upstream authentication method. The separate
[issuer credential-method source](managed-keycloak-credential-method.md) now
provides that method through `oidc.credential_method`, a private parent-bound
canonical credential child and Keycloak's native QR/continue/cancel challenge.
The selected saved Presentation Policy owns credential acceptance and trust;
the method returns only an existing exact account subject. It remains
pending runtime qualification and does not satisfy later RP composition.

Auth's OIDC session-validation source independently re-resolves the exact live member
and current roles/email/user type. Missing or cross-organization membership
invalidates the session; an unavailable owner returns an error without deleting
the unconfirmed session. Logout separately attempts session and continuation
revocation, clears confirmed cookies and retains an unconfirmed capability for
retry. Provider-logout or event-publication failure after confirmed local
deletion does not undo that deletion. These contracts do not prove Keycloak
session or issuer-grant cleanup.

This adapter is specific to managed Keycloak. No generic Supabase issuance or
refresh gate is added. SAML remains deferred: Gateway already proxies selected
Keycloak SAML protocol/descriptor routes, but the managed client and broker
adapters accept OIDC only. A future SAML scope must reuse Keycloak's native
SP/IdP/broker implementation after role, metadata, certificate/key-custody,
linking, replay and tenant-isolation review; a proxy route is not a managed
SAML acceptance result.

## Source and deferred acceptance

- Java ownership: [`ManagedIssuerExecutor`](../keycloak/openbao-provider/src/main/java/dev/marty/keycloak/flow/ManagedIssuerExecutor.java), the managed issuer policy/session helpers and [`FlowBridge`](../keycloak/openbao-provider/src/main/java/dev/marty/keycloak/flow/FlowBridge.java).
- Flow wire contract: [`oidc_issuer.rs`](../rust/services/flow/src/oidc_issuer.rs), the private owner router and durable PostgreSQL grant operations.
- Migration and transport: [managed OIDC migration](managed-oidc-migration.md); the existing image's independent [KMS qualification record](../keycloak/openbao-provider/README.md).
- Pinned upstream interfaces: [client-policy event dispatch](https://github.com/keycloak/keycloak/blob/26.8.0/services/src/main/java/org/keycloak/services/clientpolicy/DefaultClientPolicyManager.java), [unconditional native condition](https://github.com/keycloak/keycloak/blob/26.8.0/services/src/main/java/org/keycloak/services/clientpolicy/condition/AnyClientCondition.java), [profiles resource](https://github.com/keycloak/keycloak/blob/26.8.0/services/src/main/java/org/keycloak/services/resources/admin/ClientProfilesResource.java) and [policies resource](https://github.com/keycloak/keycloak/blob/26.8.0/services/src/main/java/org/keycloak/services/resources/admin/ClientPoliciesResource.java).

Qualification must exercise the exact compiled image and real Flow/Organization
stack: prior consent and SSO, initial code exchange before RP consumption,
matching retries and cross-session/nonce refusal, refresh after the original
challenge expires, changed binding/member/provider, policy-removal and disabled
feature behavior, unsupported grants, owner failure, logout and existing remote signing. Existing
generation, full packaged Auth startup, signed installation and installed
provider gates remain open work. No such execution occurred in this checkpoint.
