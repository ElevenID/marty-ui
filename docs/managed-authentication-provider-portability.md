# Provider-neutral managed authentication: staged implementation

This branch must not ship as Keycloak-only. The first checkpoint separates an
OIDC relying-party client from the identity-server implementation. It keeps
the existing managed Keycloak runtime behavior and adds the same client with
immutable, validated external discovery endpoints. It does not activate a new
runtime mode or claim hosted Supabase qualification.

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
