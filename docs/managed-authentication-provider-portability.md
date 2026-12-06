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

Ordinary Auth startup still rejects the retired external mode. A successful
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

Runtime sign-in remains disabled for external mode. The production identity
link resolver and provider assurance verifier are not yet implemented; their
ports default to denial. The new RPC is not an identity-link management API
and never infers links from email or raw subjects. Existing workload
credentials are required; there is no public Gateway route.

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
