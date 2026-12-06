# Provider-neutral managed authentication: staged implementation

This branch must not ship as Keycloak-only. The first checkpoint separates an
OIDC relying-party client from the identity-server implementation. It keeps
the existing managed Keycloak runtime behavior and adds the same client with
immutable, validated external discovery endpoints. It does not activate a new
runtime mode or claim hosted Supabase qualification.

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
