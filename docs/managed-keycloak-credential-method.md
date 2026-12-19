# Managed Keycloak Open Badge credential method

**Status: production integration; installed credential journey pending.**
The console and Keycloak Java extension production builds passed. Canonical
artifacts are regenerated; [the integration record](managed-authentication-integration.md)
tracks the combined Flow/Auth build and corrections. Tests, services, setup
and CI remain pending. These results do not qualify an installed image or
change the signed installer activation gates.

An approved OIDC application binding can select a credential presentation as
the authentication method of its deployment-registered Keycloak issuer. The
method reuses the canonical OID4VP verification Flow and its saved Presentation
Policy. Select a policy for the Open Badge credentials the organization intends
to accept: the label does not recognize a badge type, add a parser or establish
issuer trust. Accepted credential types, trusted issuers, status checks, holder
proof and requested signed claims remain policy decisions.

## Select and pin the method

First use the existing member-only credential-verification policy builder to
create, review and activate a canonical credential Flow. Bind it to a different
credential application in the same organization. The canonical policy requires
holder binding and a directly disclosed, issuer-signed principal subject; it
does not accept an email address, a browser-supplied identifier or a derived
claim as account authority. The existing active organization member must also
have an existing enabled non-machine Keycloak account with the exact subject.
This method neither provisions an account nor links one by email.

In **Flows → Managed sign-in**, select the parent OIDC application's approved
Flow and registered Keycloak provider. Set **Keycloak authentication method** to
**Open Badge / credential presentation**, load the credential application's
binding and choose **Use this binding revision**. Saving the parent binds that
exact revision. The console shows the saved revision and requires another
explicit selection when it changes; reloading never upgrades the pin.

The new optional field in the existing OIDC binding is:

```json
{
  "credential_method": {
    "application_id": "credential-login",
    "binding_revision": 4
  }
}
```

This is an excerpt from `oidc`, not a complete binding request. The parent
retains its exact `provider_registration`, client, approved definition and
compare-and-swap revision. Its ordinary `account_policy` remains the existing
principal-subject policy.

| Selection | Meaning |
| --- | --- |
| Registered Keycloak with no `credential_method` and no broker alias | Existing native Keycloak authentication |
| Registered Keycloak with `identity_provider` | Existing managed OIDC broker selection |
| Registered Keycloak with `credential_method` | Issuer authentication through the selected canonical credential Flow |
| `oidc.composition` | Independent later relying-party credential/approval checks before Auth creates a Marty session |

`credential_method` is mutually exclusive with `identity_provider` and
`external_issuer`. It requires the deployment registration's Keycloak adapter;
an arbitrary issuer URL or a Supabase registration cannot opt in. The child
application must differ from the parent and belong to the same organization.
Its saved revision must be the current enabled credential binding, and its
pinned definition must remain an active compatible canonical OID4VP version.
`native_password_totp: true` is incompatible with the credential method. The
existing registry reserves that native proof capability for the supported
Supabase adapter; a wallet proof does not establish password, TOTP or MFA.
Disabling the parent preserves the saved configuration, including an obsolete
pin, rather than substituting another authentication method.

## Private parent-bound presentation

The existing private Keycloak admission response includes
`authentication_method: "native"` or `"open_badge"`. Keycloak freezes that
selection in its normal authentication session. The credential-specific Flow
operations use the same private authenticated owner channel:

| Operation | Path | Result |
| --- | --- | --- |
| Start | `POST /internal/v1/authentication/oidc/credential/start` | Creates or resumes the credential child of this admitted parent |
| Read | `POST /internal/v1/authentication/oidc/credential/read` | Returns current progress without authorizing an account |
| Consume | `POST /internal/v1/authentication/oidc/credential/consume` | Consumes verified evidence for this exact parent/context and returns the canonical subject |
| Cancel | `POST /internal/v1/authentication/oidc/credential/cancel` | Cancels the child owned by this parent/context |

Every request has the same strict body:

```json
{
  "instance_id": "PARENT_INSTANCE_UUID",
  "authentication_session_id": "KEYCLOAK_AUTHENTICATION_SESSION_ID"
}
```

The response contains `instance_id`, `credential_instance_id`, `status`,
`authorization_url`, `expires_at` and `subject`. Status is one of `pending`,
`ready`, `consumed`, `rejected`, `cancelled` or `expired`; `expires_at` is an
RFC3339 timestamp. URL and subject are nullable. Only consume can disclose the
subject, after the canonical sealed receipt and live membership checks. A
retry of an already consumed result is accepted only in the original bound
context. Neither a browser progress response nor a wallet redirect asserts an
authenticated account.

The child uses the existing signed wallet authorization request, policy and
receipt authority. This method uses canonical signed `request_uri` retrieval;
the alternate Digital Credentials API submission route is unavailable for these
private children. It is bound to the admitted parent and exact authentication
session; it cannot independently complete ordinary credential login or another
OIDC attempt. There is one immutable child for the original OIDC session.
Cancellation is terminal and cannot start a replacement challenge. The child
deadline is capped by the admitted parent and credential policy; consumption,
base completion and initial issuer authorization must precede the actual proof
deadline. Reading, reloading or retrying cannot mint a later deadline or select
a newer binding.
Changed or disabled parent/child selection, a mismatched session or unavailable
owner does not yield a native-login fallback.

## Native Keycloak challenge and completion

`marty-open-badge.ftl` renders the signed wallet link and a QR image generated
with Keycloak's existing QR utility. A person presents the credential in their
wallet, then uses **Check / Continue**. That button posts
`marty_credential_action=continue` to Keycloak's normal `url.loginAction`.
Keycloak reads current progress and consumes only a ready or same-context
already-consumed result. Pending work renders the challenge again. This source
does not add polling JavaScript, a second browser controller or an Auth callback.

**Cancel** uses the same native form action. It requests owner cancellation,
clears the owned admission/evidence and invokes Keycloak's normal cancel-login
behavior. If the owner is unavailable, the child still expires; cancellation
does not create a success path. The wallet link and QR are shown only for
pending presentations. A ready presentation offers Continue without requiring
another presentation. Rejected, cancelled or expired attempts cannot continue.

After consumption, admission resolves the exact existing enabled non-machine
Keycloak user by ID. The native-method condition skips the built-in browser
only when its frozen credential selection matches consumed child and subject
evidence. Native and broker methods keep using the built-in browser. Unknown
or changed context aborts. Keycloak's normal authentication manager supplies
the authentication event time after required actions; the credential proof
does not invent password or authenticator-code evidence.

The completion, final required-action and issuer client-policy gates retain
their existing ownership. Code exchange still requires Flow authorization;
refresh still checks the durable issuer grant, current selection/member and
exact credential binding/policy pin while retaining the immutable proof as
historical evidence.
The initial presentation is authentication evidence, not a replacement token
implementation. The historical child challenge deadline is not a new issuer
session lifetime. See [issuer enforcement](managed-authentication-issuer-enforcement.md)
for grant semantics and the trusted realm-policy administration boundary.

## Versioned setup migration

Setup source prepares a new wrapper, `marty-managed-browser-v2`, and selects it
only after all required managed configuration has succeeded:

| Flow | Ordered execution |
| --- | --- |
| `marty-managed-browser-v2` | `marty-flow-admission` REQUIRED; `marty-managed-native` CONDITIONAL; `marty-flow-completion` REQUIRED |
| `marty-managed-native` | `marty-flow-native-method` REQUIRED; existing built-in `browser` REQUIRED |

The previous `marty-managed-browser` and built-in `browser` are preserved. The
pinned Keycloak API cannot safely convert the old execution reference in place,
and deleting a referenced execution can delete its child flow. The configurator
therefore creates the versioned graph instead of deleting or rewriting the old
one. Known exact staged prefixes can resume; unexpected edits or conflicting
graphs are refused. The runtime requires the completed v2 graph. This is source
migration behavior, not a report that setup has run or that an image contains
the new condition/template.

Keep the registered client configuration, issuer profile/policy, deny-first
fresh realm selection and operator bootstrap boundary described in
[managed OIDC migration](managed-oidc-migration.md). A client browser-flow
override cannot select this method or bypass admission.

## Independent paths and deferred qualification

The existing **Present Open Badge Credential** link in `auth-options.ftl`
continues to use ordinary credential login. Its default Auth path creates a
Marty session through that path's own authority; it does not authenticate this
Keycloak issuer session. Likewise, `oidc.composition` can require another
credential or an authorized approval after provider authentication. Selecting
an issuer credential method does not remove, satisfy or consume those later
RP requirements.

Installed qualification remains pending for the full wallet challenge,
explicit continue/cancel, refresh and required-action journeys; resumed and
duplicate requests; changed or disabled policy/binding/member; expiry, subject
mismatch and concurrent attempts; and migration from the previous wrapper.
No such work ran in this source-only checkpoint. Other provider issuer gates,
generic MFA and a managed SAML adapter remain separate work. The existing
Gateway SAML transport does not establish those adapters.
