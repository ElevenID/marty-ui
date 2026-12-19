# Organization-managed OIDC migration

**Current issuer-gate and credential-method additions are UNBUILT / UNTESTED
source.** This runbook describes the intended installed contract, not execution
in this checkpoint.
See [issuer enforcement](managed-authentication-issuer-enforcement.md) for the
private API, policy ownership and deferred acceptance boundary.

OIDC authentication uses an approved organization Flow for both Marty sign-in and registered external relying parties. This runbook covers the managed Keycloak migration: Keycloak owns its upstream broker and downstream issuer, while Marty owns application selection, the immutable Flow, existing organization membership and session admission.

The current branch also implements `managed_external` authentication for the registered Supabase adapter under the same Marty authorities. Follow the [provider-portability implementation and qualification plan](managed-authentication-provider-portability.md) for that path. Signed first-administrator/bootstrap activation and installed provider browser journeys remain separate M2/M3 gates. The retired unmanaged external mode and automatic member-provisioning fallback remain unavailable.

## Before upgrading

Keep the existing organization's owner API access and the Keycloak `master` administrator available. Export the current client/provider configuration and retain the exact existing user IDs and federation links. A matching email address does not establish an identity mapping. Every authenticating Keycloak user must resolve by its exact subject to an existing active Marty organization member.

The console cannot configure its first binding while its own sign-in is disabled. Use the existing organization owner API key or authenticated CLI against Gateway to create, review, activate and bind the first Flow **before** the browser cutover. An owner key needs `flow-definition:view`, `flow-definition:create` and `flow-definition:activate` for the exact organization. This reuses the existing API authorization boundary; no setup script creates an organization, membership, Flow or approved binding on its behalf. Existing deployment bootstrap organization IDs remain unchanged.

An existing installation with only direct-external Auth or external-foundation selection must make this an explicit migration. The installer refuses new `--external-oidc-file`/`--foundation-file` selections and retired `installer oidc` preflight/rotation operations. New or resumed Kubernetes renewal activation for an old direct-external runtime is refused until the runtime is migrated; historical records remain available. Retained configuration and recovery evidence remain readable. Do not erase them to make an incompatible upgrade appear managed, and do not treat switching an issuer URL as a subject migration.

## Install the managed transport and gates

Use the pinned Keycloak 26.8.0 image containing `marty-flow-admission`,
`marty-flow-completion`, `marty-flow-native-method`, `marty-flow-required`, the
native credential challenge and the `marty-flow-issuer` client-policy executor.
Fresh imports initially select a required deny flow.
The normal configurator installs and reads back the realm-local issuer
profile/policy before changing the managed browser selection, while preserving
Keycloak's built-in required actions, native browser graph and unrelated
client profiles/policies:

| Path | Required behavior |
| --- | --- |
| `marty-managed-browser-v2` | Admission REQUIRED → `marty-managed-native` CONDITIONAL → completion REQUIRED |
| `marty-managed-native` | `marty-flow-native-method` REQUIRED → existing native `browser` REQUIRED; skip only for consumed credential-method evidence in the exact authentication session |
| `marty-managed-first-broker` | One REQUIRED `deny-access-authenticator`; unlinked upstream users are denied |
| `marty-managed-post-broker` | One REQUIRED `marty-flow-completion` |
| `marty-flow-required` | Enabled, not a default action, priority `2000000000`; revalidates completed Flow immediately before issuance, after other required actions |
| `marty-managed-issuer` profile | Exactly one `marty-flow-issuer` executor with empty configuration |
| `marty-managed-issuer` policy | Enabled, mode `STRICT`, exactly one native `any-client` condition with empty configuration, and exactly the managed issuer profile |
| Realm direct grant | Uses the required deny flow; no human password-grant bypass |

The setup script builds the new versioned wrapper and leaves the previous
`marty-managed-browser` and built-in `browser` intact. It selects v2 only after
all managed configuration succeeds. Known exact staged prefixes can resume;
altered managed graphs or conflicting managed policy entries are refused.
The pinned API cannot safely retarget the old execution reference in place,
and deleting it can delete the referenced child flow. This source therefore
does not delete or rewrite the old wrapper to migrate it. Runtime policy
requires the complete v2 graph. Its bounded helper preserves every unrelated
entry and compares the full collections on readback; it does not overwrite them with a one-entry
policy file. The pinned Admin API has no collection CAS, so use one configurator
and avoid concurrent administrator policy edits. The native
password/passkey/OTP implementation is retained, and the `master` realm is
refused by managed setup to preserve the separate operator bootstrap path.

The realm-wide policy covers human code exchange and refresh, including
clients that also enable service accounts. Actual machine grant events remain
separate. Initial authorization can precede Auth's base-receipt consumption;
refresh requires its immutable exact issuer grant plus current binding/member,
without reusing the old challenge expiry as a session TTL. It does not attest
RP credential/approval composition. Realm-administrator policy removal is a
trusted configuration boundary: it stops the refresh SPI from being called,
although browser gates still reject new login without the policy.

The bridge uses a dedicated HTTPS channel to the existing Flow authority:

| Consumer | Configuration |
| --- | --- |
| Keycloak | `KEYCLOAK_FLOW_URL=https://flow:8443`, `KEYCLOAK_FLOW_CA_CERT_FILE`, `KEYCLOAK_FLOW_SERVICE_TOKEN_FILE` |
| Flow | The same `KEYCLOAK_FLOW_SERVICE_TOKEN`, optionally loaded from `_FILE`; existing `MANAGED_AUTHORITY_HTTPS_ADDR` and keyless TLS certificate/OpenBao configuration |
| Auth | Existing authenticated `FLOW_GRPC_TARGET` and workload TLS/service-token transport; `AUTH_ORGANIZATION_ID` and `AUTH_APPLICATION_ID=oidc-login` |

Self-host production, beta Compose and Helm wire this channel using Flow's existing workload certificate, public workload CA and non-exportable OpenBao TLS key. The dedicated bridge token is generated through the existing installer secret mechanism. Kubernetes bootstrap projects the same token into `marty-secrets/KEYCLOAK_FLOW_SERVICE_TOKEN` and `keycloak-kms/keycloak_flow_service_token`, and the public workload CA into `keycloak-kms/workload_identity_ca_cert`. Rotate both token consumers together. Do not expose this authority or token to browsers or downgrade the bridge to plaintext.

Base Compose alone does not provision a qualified Flow workload identity; use its maintained beta or production TLS overlay. The legacy `k8s/oracle` manifests are not the maintained Helm installer and require explicit equivalent wiring before use. Service health does not prove an active application binding or a successful sign-in journey.

## Register the application and optional upstream provider

The managed `marty-ui` client is assigned the trusted deployment organization and `oidc-login` application by setup. For each additional relying party, register its ordinary OIDC client in Keycloak and explicitly set:

```json
{
  "clientId": "customer-application",
  "standardFlowEnabled": true,
  "directAccessGrantsEnabled": false,
  "implicitFlowEnabled": false,
  "authenticationFlowBindingOverrides": {},
  "attributes": {
    "marty.organization_id": "YOUR_ORGANIZATION_UUID",
    "marty.application_id": "customer-application",
    "pkce.code.challenge.method": "S256",
    "oauth2.device.authorization.grant.enabled": "false",
    "oauth2.jwt.authorization.grant.enabled": "false",
    "oidc.ciba.grant.enabled": "false",
    "standard.token.exchange.enabled": "false"
  }
}
```

Use exact registered redirect/logout URLs and the appropriate Keycloak client authentication for that relying party. Human authentication requires authorization code, PKCE and a nonce. No browser-flow override or client grant may bypass the managed authentication gate. Machine service-account `client_credentials` remains separate; do not use a machine client to delegate a human session. The issuer and JWKS continue to be served by Keycloak through Gateway.

For native Keycloak authentication, bind `identity_provider: null` and omit
`credential_method`. To authenticate through a wallet credential at the issuer,
select the registered Keycloak adapter and explicitly pin
`credential_method: {"application_id": "credential-login", "binding_revision": 4}`
to a different current credential application's binding in the same
organization. The saved Presentation Policy must accept the intended Open
Badge credentials. That method cannot also select a broker alias or external
issuer; ordinary credential login and later RP composition remain independent.
See the [credential-method source guide](managed-keycloak-credential-method.md)
for the console selection, native challenge and account requirements.

For an upstream provider, use Keycloak's **OpenID Connect v1.0** identity-provider implementation (`providerId: "oidc"`) with an alias `org-YOUR_ORGANIZATION_UUID-provider-name`. Configure its discovery/authorization/token/JWKS endpoints and client credentials using Keycloak's supported provider/vault configuration. Set `firstBrokerLoginFlowAlias: "marty-managed-first-broker"`, `postBrokerLoginFlowAlias: "marty-managed-post-broker"`, and hide it on the ordinary login page. Keep email trust and automatic linking disabled. Provision the exact federation link through a trusted administrative migration before sign-in; unlinked users cannot self-enroll.

The upstream broker must explicitly use the following Keycloak configuration. The managed gate rejects absent or weaker settings before brokering and rechecks them at completion and final issuance:

| Broker setting | Required value |
| --- | --- |
| `validateSignature` | `true`; Keycloak verifies upstream ID-token signatures |
| `issuer` | One exact HTTPS issuer; no comma-separated alternatives, query, fragment or embedded credentials |
| `useJwksUrl`, `jwksUrl` | `true` and the provider's HTTPS JWKS endpoint; Keycloak owns key retrieval, caching and rotation |
| `pkceEnabled`, `pkceMethod` | `true`, `S256` |
| `disableNonce` | Absent or `false` |
| `clientId` | The registered nonempty upstream client ID |
| `authorizationUrl`, `tokenUrl` | Explicit HTTPS endpoints; the authorization URL has no query |
| `forwardParameters` | Absent, empty, or exactly `acr_values`; arbitrary forwarding can duplicate broker-generated OAuth parameters |
| `jwtAuthorizationGrantEnabled` | Absent or `false`; sessionless JWT grants cannot substitute for the managed browser Flow |
| Optional UserInfo, logout and introspection URLs | HTTPS when configured; fragments and embedded credentials are rejected |

These are mandatory broker policy settings, not a second token implementation. Keycloak 26.8's generic OIDC broker defaults signature validation and upstream PKCE to disabled; an absent issuer skips its issuer comparison, and a comma-separated issuer value allows alternatives. The gate uses Keycloak's `OIDCIdentityProviderConfig` to require the stronger configuration while retaining Keycloak's signature, audience, issuer and nonce validation. See the [pinned broker implementation](https://github.com/keycloak/keycloak/blob/26.8.0/services/src/main/java/org/keycloak/broker/oidc/OIDCIdentityProvider.java) and [typed configuration](https://www.keycloak.org/docs-api/26.8.0/javadocs/org/keycloak/broker/oidc/OIDCIdentityProviderConfig.html). The relying-party client must also keep `oauth2.jwt.authorization.grant.enabled=false`, as shown above; a browser admission check does not intercept an independently enabled token-endpoint grant. No insecure compatibility option is provided; migrate each upstream registration before enabling its binding.

The bridge forces the provider selected by the organization binding and checks its exact configuration across the callback. A `kc_idp_hint` cannot change that selection. Provider credentials never enter Marty Flow JSON, the console, Auth configuration or the bridge request.

Built-in account/account-console clients are not exempt. If the organization wants the full Keycloak account portal, register/bind it as an additional managed application. Marty does not advertise an unbound portal URL; its subject-bound passkey enrollment uses the already bound Marty client.

## Create and bind the canonical Flow

The console's **Flows → Authentication** page creates this draft through the existing definition API. For the initial owner API bootstrap, send the same body to `POST /v1/flows/definitions`, authenticated through Gateway for the organization:

```json
{
  "organization_id": "YOUR_ORGANIZATION_UUID",
  "name": "Organization OIDC sign-in",
  "flow_type": "custom",
  "approval_strategy": "AUTO",
  "extension": {
    "extension_uri": "urn:marty:flow:oidc-authentication:v1",
    "extension_version": "1",
    "extends_flow_type": "custom",
    "entry_step_id": "authenticate",
    "steps": [
      {"step_id": "authenticate", "action": "oidc_authenticate"},
      {"step_id": "verify_membership", "action": "verify_existing_membership"}
    ],
    "transitions": [
      {"from_step_id": "authenticate", "to_step_id": "verify_membership", "outcome": "SUCCESS"}
    ]
  }
}
```

Review the returned definition and its version. Use the existing `POST /v1/flows/definitions/{id}/validate` and `POST /v1/flows/definitions/{id}/activate` endpoints (or their console actions). Confirm the returned organization, ID, version and ACTIVE status; drafting does not activate a Flow.

Read `GET /v1/flows/application-bindings/oidc-login?organization_id=YOUR_ORGANIZATION_UUID`. Only an explicit `FLOW.APPLICATION_BINDING_NOT_FOUND` means there is no existing binding. Preserve the current revision when updating. Put the approved version at `PUT /v1/flows/application-bindings/oidc-login`:

```json
{
  "organization_id": "YOUR_ORGANIZATION_UUID",
  "flow_definition_id": "APPROVED_FLOW_UUID",
  "flow_definition_version": 1,
  "issuer_did": "",
  "oidc": {"client_id": "marty-ui", "identity_provider": null},
  "account_policy": "existing_principal_subject",
  "enabled": true,
  "expected_revision": 0
}
```

Use `expected_revision: 0` only for the first binding; use the current returned revision for a replacement. For brokered authentication, replace null with the exact registered organization-scoped alias. For another relying party, use its application ID in the path and its registered client ID in `oidc.client_id`. The immutable version and configuration digest are returned by Flow. The UI verifies the saved scope, revision and selection before reporting success.

`AUTH_ORGANIZATION_ID` is trusted server configuration (with existing `CREDENTIAL_LOGIN_ORGANIZATION_ID`/`MARTY_ORG_ID` compatibility fallbacks); `AUTH_APPLICATION_ID` defaults to `oidc-login`. Wallet sign-in remains bound to `credential-login`. An absent, disabled or unsupported OIDC binding cannot fall back to a static provider.

## Remove retired selection and qualify the cutover

After the organization, client, existing-subject mappings and active binding are prepared, invalidate pre-cutover Keycloak human sessions and refresh tokens during the planned activation. Those grants predate the Flow gate and must not remain an alternate issuance path. This is an explicit operator cutover step; this PR does not deploy or perform destructive session revocation. Auth independently rejects legacy sessions/attempts without a completed managed Flow.

Remove Auth's direct external/native provider inputs, provider display/account/recovery overrides, `KEYCLOAK_ADMIN_URL`, and Auth-only `MARTY_API_CLIENT_ID`/`MARTY_API_CLIENT_SECRET`. Keycloak's setup machine client may still need its API secret; that separate purpose is retained. Remove global Google credential projections and enabled self-registration/social/identity-first flags. Migrate upstream provider secrets into Keycloak; a Flow stores only the client/provider references. The standalone Supabase companion may remain a standard OIDC upstream, but its old `native_mfa_post` callback to Auth is retired.

Verify an installed local and/or already-linked upstream login using the real browser, Gateway, issuer, Flow authority, Organization membership service and Auth gRPC consumer. The existing [browser acceptance runner](external-oidc-browser-acceptance.md) checks the managed Marty login, application session and logout path. Confirm rejection for an unbound application, foreign provider, unknown/inactive subject, changed/disabled binding, changed provider configuration, expired attempt and replayed completion. Confirm reset/password/passkey actions still reach the final gate; do not infer this from endpoint liveness. A disabled or replaced OIDC binding also prevents completion of the stale attempt; admitted credential-login attempts retain their distinct documented lifecycle rules.

Unit tests, Admin API stubs, chart renders and compile checks establish their respective contracts. They do not establish live installed sign-in, Supabase session creation, a SAML adapter, upstream provider compatibility or the unshipped remote-KMS image's remaining qualification. See the [Keycloak KMS qualification record](../keycloak/openbao-provider/README.md) before promoting that image.

## Upstream interfaces reused

- [Keycloak 26.8 server development: authentication SPI](https://www.keycloak.org/docs/26.8.0/server_development/)
- [Keycloak 26.8 administration: identity brokering and vaults](https://www.keycloak.org/docs/26.8.0/server_admin/)
- [Pinned broker return and required-action lifecycle](https://github.com/keycloak/keycloak/blob/26.8.0/services/src/main/java/org/keycloak/services/resources/IdentityBrokerService.java)
- [Pinned import ordering and default required actions](https://github.com/keycloak/keycloak/blob/26.8.0/model/storage-private/src/main/java/org/keycloak/storage/datastore/DefaultExportImportManager.java)
