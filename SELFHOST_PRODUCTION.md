# Self-Hosted Production Stack

This stack is for running a production-like Marty deployment on the same machine as the dev stack and the integration-test containers without port, network, or volume collisions.

## What is isolated

- Compose project name: `marty-selfhost-prod`
- Local edge/UI port: `19080` by default, bound to `127.0.0.1`
- Local gateway port: `18000` by default, bound to `127.0.0.1`
- Local Keycloak admin port: `18180` by default, bound to `127.0.0.1`
- Persistent host bind mounts under `SELFHOST_STATE_DIR` for Postgres, Redis, and applicant storage
- Standalone OpenBao state and exports under `SELFHOST_OPENBAO_STATE_DIR` and `SELFHOST_OPENBAO_EXPORT_DIR`
- Optional Cloudflare tunnel integration selected independently from the core stack
- Optional same-stack beta tunnel sidecars for the rare case where `beta.elevenidllc.com` should intentionally route to this same self-host edge and Keycloak

## Config boundary map

To avoid cross-domain redirect and OIDC drift between environments, use the scoped layout in [deploy-config/README.md](deploy-config/README.md).

- Selfhost production guidance: [deploy-config/env/selfhost-production/README.md](deploy-config/env/selfhost-production/README.md)
- Tunnel beta guidance: [deploy-config/env/tunnel-beta/README.md](deploy-config/env/tunnel-beta/README.md)

## What is production-specific

- `MARTY_MIGRATION_PROFILE=selfhost-production` skips demo/beta seed data and keeps the shipped applicant catalog limited to the Open Badge login credential
- The Marty default org migrations still run
- Persistent self-host databases should treat released migrations as immutable; if a seeded system artifact is wrong, ship a forward repair migration instead of editing historical revisions. See [docs/MIGRATION_GOVERNANCE.md](docs/MIGRATION_GOVERNANCE.md).
- The Marty admin seed still runs, but you must change `MARTY_ORG_ADMIN_EMAIL` to a customer-controlled address before the first migration run
- Keycloak cleanup removes the demo human users after realm import
- Keycloak client redirect/web origins are replaced from `UI_BASE_URL` plus `UI_ADDITIONAL_BASE_URLS` by default, which prevents stale beta/staging callbacks from lingering after a hostname is moved to another stack
- Trust-profile and issuance use an operator-managed external Vault/OpenBao endpoint instead of an in-stack bootstrap vault
- Docker Compose secrets mount files into `/run/secrets/*`, and the self-host wrappers load them into the exact processes that need them
- Docker Compose bind-mounts the runtime state from `SELFHOST_STATE_DIR`, so the database, Redis append-only data, and applicant storage stay portable on the host filesystem
- The standalone OpenBao compose project bind-mounts its Raft state, KMS-owned TLS identity and recovery material from `SELFHOST_OPENBAO_STATE_DIR`, so they survive reboot and ordinary Docker cleanup
- The self-host startup scripts fail fast if required secret files still contain placeholder `change-me` values
- The self-host application and migration containers validate the signed license before startup and default to requiring `plan_tier=system`
- Only the scoped vault service token is mounted into application containers; bootstrap or root credentials stay outside the stack
- The gateway rate limiter defaults to `300` requests per minute unless you explicitly override it

## How secrets work

This self-host stack now uses Docker Compose `secrets:` for sensitive values. On local Docker Compose, that means the secret files are mounted read-only into the container instead of being stored in the tracked env file.

- Non-secret settings stay in `.env.selfhost.production.local`
- Secret values live in files under `SELFHOST_SECRET_DIR`
- Docker mounts those files at `/run/secrets/*`
- The self-host wrapper scripts export the final environment variables before the target process starts
- Runtime state lives under `SELFHOST_STATE_DIR`, which should also live outside the repo so Docker bind-mounts survive reboot and `docker system prune`
- Standalone OpenBao state lives under `SELFHOST_OPENBAO_STATE_DIR`, and OpenBao export archives go under `SELFHOST_OPENBAO_EXPORT_DIR`

This is better than a plaintext `.env.production`, but it is still file-backed local secret handling. It is not the same thing as a remote secret manager or Swarm/Kubernetes encrypted-at-rest secret store.

It also does not protect secrets from an AI agent if the real secret directory lives inside the agent-visible workspace. If the agent can read the workspace, and the real secret files are in that workspace, the agent can read them too.

For agent-safe use, keep the real `SELFHOST_SECRET_DIR` outside the repo and outside any folder exposed to the agent session. The tracked directory under `docker/secrets/selfhost.example` is only a placeholder template.

For prune-safe persistence and future cloud transfer, keep `SELFHOST_STATE_DIR` and `SELFHOST_OPENBAO_STATE_DIR` outside the repo as well. Because Postgres, Redis, applicant storage, and the standalone OpenBao backend are bind-mounted from host directories, they survive reboots and ordinary Docker cleanup, and you can later copy or synchronize that directory tree to another host or managed storage service.

## Self-host bundle export

To stage the image-based open-source bundle from this repo:

```bash
python scripts/package-selfhost-bundle.py
```

That writes `dist/selfhost-bundle` with the runtime assets, secret templates, Keycloak import files, and a generated `docker-compose.yml` that already targets the published images. Use the `README.md` inside that staged bundle for pull and startup commands.

## First run

1. Copy `.env.selfhost.production.example` to `.env.selfhost.production.local`
2. Create external host directories for `SELFHOST_SECRET_DIR`, `SELFHOST_STATE_DIR`, `SELFHOST_BACKUP_DIR`, `SELFHOST_OPENBAO_STATE_DIR`, and `SELFHOST_OPENBAO_EXPORT_DIR`
3. Copy `docker/secrets/selfhost.example` to `SELFHOST_SECRET_DIR`
4. Replace the required secret file contents in that external directory
5. Start the standalone OpenBao stack described in [SELFHOST_OPENBAO.md](SELFHOST_OPENBAO.md), or set `BAO_ADDR` to another container-reachable external Vault/OpenBao address if you already run one elsewhere
6. If you are not using the standalone OpenBao compose project, use `scripts/bootstrap-selfhost-vault.sh` with a bootstrap token to configure the external vault and write `openbao_service_token` into `SELFHOST_SECRET_DIR`, or place an equivalent least-privilege token there yourself:

```bash
BAO_ADDR=https://vault.example.com \
BAO_CACERT=/path/to/public-vault-ca.crt \
BAO_TOKEN_FILE=/path/to/bootstrap.token \
SELFHOST_SECRET_DIR=/path/to/selfhost-secrets \
./scripts/bootstrap-selfhost-vault.sh
```

8. Set the non-secret production settings such as hostname, ports, host state directories, optional integrations, `MARTY_ORG_ADMIN_EMAIL`, and any license policy overrides
9. Configure the trusted `MARTY_ORG_ID` (or explicit `CREDENTIAL_LOGIN_ORGANIZATION_ID`) and `CREDENTIAL_LOGIN_APPLICATION_ID` (default `credential-login`). Use the authenticated console at `/console/org/flows/authentication` to bind a qualified canonical Flow before enabling credential sign-in for users. Follow the [authentication migration contract](docs/managed-authentication-flow-architecture.md#auth-selection-and-rollout); the old seeded extension graph is not automatically selected.
10. Build the UI bundle on the host:

```bash
cd ui
npm ci
npm run build:selfhost
cd ..
```

11. Start the stack:

```bash
python scripts/check-selfhost-production.py --env-file .env.selfhost.production.local --required-secrets-only
docker compose --env-file .env.selfhost.production.local -f docker-compose.selfhost.prod.yml up -d --build
```

## Make targets

If you prefer a shorter operator surface, [Makefile](Makefile) now includes self-host production targets. These require GNU make.

```bash
make selfhost-prod-license-init-keypair
make selfhost-prod-license-issue
make selfhost-prod-openbao-up
make selfhost-prod-ui-build
make selfhost-prod-up
make selfhost-prod-check
make selfhost-prod-ps
make selfhost-prod-logs
make selfhost-prod-down
```

For a fresh image-locked installation, follow the ordered OpenBao, database
migration, and one-time `kms-initialize` steps in [SELFHOST_BUNDLE.md](SELFHOST_BUNDLE.md).
The ordinary `make selfhost-prod-up` target is for a previously initialized
installation; it does not provision KMS/DID keys.

## Required secret files

Create these files under `SELFHOST_SECRET_DIR`:

- `postgres_password`
- `keycloak_db_password`
- `marty_db_password`
- `keycloak_admin_password`
- `marty_api_client_secret`
- `issuance_api_key`
- `grpc_service_token`
- `device_registration_gateway_key` (distinct random value, at least 32 characters)
- `device_registration_signing_keys_key` (separate random value, at least 32 characters)
- `workload_identity_ca_cert`
- `org_workload_server_cert`
- `org_tls_kms_token` (scoped to metadata and sign on the Organization TLS Transit key)
- `rp_workload_server_cert`
- `rp_tls_kms_token` (scoped to metadata and sign on the Revocation Profile TLS Transit key)
- `ct_workload_server_cert`
- `ct_tls_kms_token` (scoped to metadata and sign on the Credential Template TLS Transit key)
- `openbao_tls_ca_cert` (public CA for the HTTPS OpenBao TLS signer endpoint)
- `signing_keys_tls_kms_token` (scoped to metadata and sign on the Signing Keys TLS Transit key)
- `pp_workload_server_cert`
- `pp_tls_kms_token` (scoped to metadata and sign on the Presentation Policy TLS Transit key)
- `flow_workload_client_cert`
- `flow_client_tls_kms_token` (scoped to metadata and sign on the Flow client TLS Transit key)
- `flow_workload_server_cert`
- `flow_server_tls_kms_token` (scoped to metadata and sign on the Flow server TLS Transit key)
- `auth_workload_client_cert`
- `auth_tls_kms_token` (scoped to metadata and sign on the Auth TLS Transit key)
- `verification_workload_client_cert`
- `verification_tls_kms_token` (scoped to metadata and sign on the Verification TLS Transit key)
- `deployment_profile_workload_client_cert` and `deployment_profile_tls_kms_token` (scoped signer)
- `compliance_profile_workload_client_cert` and `compliance_profile_tls_kms_token` (scoped signer)
- `openbao_service_token`
- `cloudflare_tunnel_token` only when explicitly selecting the Cloudflare connector
- `cloudflare_beta_tunnel_token` when you enable the optional `beta-tunnel` compose profile

The stack will refuse to start if any required secret file still contains a placeholder value such as `change-me-postgres`.

The Signing Keys integration-secret TLS listener requires a public certificate
whose P-256 key matches `SIGNING_KEYS_TLS_KMS_KEY_NAME` at the pinned
`SIGNING_KEYS_TLS_KMS_KEY_VERSION`. Set `SIGNING_KEYS_TLS_KMS_ADDR` to a trusted
HTTPS OpenBao origin; the standalone self-host OpenBao endpoint now serves
HTTPS with a public CA distributed to application containers. The TLS signing
key must be non-exportable and disallow
plaintext backup. Organization, Revocation Profile, and Credential Template
gRPC listeners use the same non-exportable signer model with separate scoped
Transit keys and public server certificates. Supply no TLS private-key files.

The workload certificates secure the verification-to-policy boundary. Their
required SANs, key usages, and rotation constraints are documented in
[`docs/VERIFICATION_WORKLOAD_IDENTITY.md`](docs/VERIFICATION_WORKLOAD_IDENTITY.md).

Credential login always executes the enabled organization/application binding configured at `/console/org/flows/authentication`. Its pinned canonical Flow owns the Presentation Policy, trusted issuer and verifier identity. The policy must require holder proof and a directly disclosed issuer-signed `sub` that exactly identifies an existing active organization member. An absent, disabled or invalid binding makes credential login unavailable; no static policy is substituted.

Remove the retired static login mode, policy/trust/issuer selectors and credential account-provisioning flags before upgrading. Their presence, even with empty or false values, is rejected. See the [complete migration contract](docs/managed-authentication-flow-architecture.md#auth-selection-and-rollout). `scripts/check-selfhost-production.py` validates the managed selector configuration and the live Flow bootstrap through the public Gateway; it no longer qualifies login by checking a fixed seeded policy.

These can be blank if you are not using the integration:

- `google_client_id`
- `google_client_secret`
- `google_analytics_measurement_id`
- `google_site_verification`
- `smtp_password`

`google_client_id` and `google_client_secret` are the OAuth web client credentials used by Keycloak's Google identity provider. When `KEYCLOAK_SOCIAL_LOGIN_ENABLED=true`, both files must contain real values and the Google Cloud OAuth web client must allow this redirect URI:

```text
https://<PUBLIC_DOMAIN>/realms/<KEYCLOAK_REALM>/broker/google/endpoint
```

For the ElevenID self-host deployment, that callback is:

```text
https://elevenidllc.com/realms/11id/broker/google/endpoint
```

`google_analytics_measurement_id` is the GA4 `G-...` measurement ID. It is public by nature, but the self-host UI startup wrapper can read it from `SELFHOST_SECRET_DIR` and expose it to the SPA at container start.

`google_site_verification` is the Google Search Console verification token. It is also public by nature, but the self-host UI startup wrapper can inject it into the served `index.html` at container start.

## Persistent host state

The self-host compose file now stores runtime state in host bind mounts under `SELFHOST_STATE_DIR`:

- `postgres/` for the PostgreSQL data directory
- `redis/` for Redis append-only persistence
- `applicant/` for applicant-side file data

This is the state you should preserve for reboot recovery, host migration, and future cloud transfer. Keep that directory tree on durable storage and treat `SELFHOST_BACKUP_DIR` as the place to stage database dumps or file archives before copying them to cloud storage.

## Persistent OpenBao state

The standalone OpenBao deployment keeps its Raft state, KMS-owned TLS identity and recovery material in `SELFHOST_OPENBAO_STATE_DIR`.

- Keep that directory on durable storage
- Treat it as production-secret material because the Raft snapshot contains the complete KMS custody state; hold unseal material separately
- Provision the separate snapshot-read-only AppRole once as described in `SELFHOST_OPENBAO.md`, then use `SELFHOST_OPENBAO_EXPORT_DIR` to stage archives created with `python scripts/export-selfhost-openbao.py --env-file .env.selfhost.production.local`

See [SELFHOST_OPENBAO.md](SELFHOST_OPENBAO.md) for the compose file and recovery flow.

## Cloudflare tunnel routing

New signed installations use the separately authenticated [Cloudflare hosting add-on](docs/hosting-cloudflare-addon.md) and its private keyless HTTPS route. The remaining instructions in this section preserve the separately operated legacy HTTP edge deployment: add `docker-compose.selfhost.cloudflare-legacy.yml` explicitly, or use `make selfhost-prod-cloudflare-up`.

Configure the production Cloudflare tunnel hostname to target `http://edge:80` inside this compose project. Keep the existing beta/dev hostname pointed at the beta/dev tunnel stack when beta has its own Keycloak.

If `beta.elevenidllc.com` should point at the same self-host production edge, keep the primary tunnel on `http://edge:80` and start the optional beta tunnel profile. The beta Cloudflare tunnel should target `http://tunnel-nginx-proxy:80`; the proxy preserves the incoming `Host` header and forwards traffic to the self-host `edge` service.

Do **not** start the optional self-host beta tunnel profile when beta is a separate environment with its own Keycloak. In that case, beta traffic must use the normal beta tunnel stack, and production `UI_ADDITIONAL_BASE_URLS`/`CORS_ORIGINS` must not include the beta origin.

1. Put the beta Cloudflare tunnel token in `SELFHOST_SECRET_DIR/cloudflare_beta_tunnel_token`.
2. Set `UI_ADDITIONAL_BASE_URLS=https://beta.elevenidllc.com` and include beta in `CORS_ORIGINS`.
3. Start the sidecars:

```bash
make selfhost-prod-beta-tunnel-up
```

The default `selfhost-prod-up` target starts the core stack without either Cloudflare connector. Select the primary or beta connector explicitly.

The auth service intentionally trusts only configured UI origins when it builds the OIDC callback URL. If beta is omitted from both `UI_ADDITIONAL_BASE_URLS` and `CORS_ORIGINS`, `/v1/auth/login` will fall back to `UI_BASE_URL` and Google sign-in will return users to the primary production hostname.

The host-published edge, gateway, and Keycloak ports in this reference stack are loopback-only by default. Keep them that way unless you have a separate reason to expose them directly and have already put host firewall and TLS controls in place.

The external issuer for auth should be the same public hostname served by the edge proxy, for example:

```text
PUBLIC_DOMAIN=prod.example.com
OIDC_ISSUER_URL_EXTERNAL=https://prod.example.com/realms/11id
```

## Useful commands

```bash
make selfhost-prod-config
make selfhost-prod-check
make selfhost-prod-openbao-ps
make selfhost-prod-openbao-export
docker compose --env-file .env.selfhost.production.local -f docker-compose.selfhost.prod.yml ps
docker compose --env-file .env.selfhost.production.local -f docker-compose.selfhost.prod.yml logs -f edge gateway keycloak
docker compose --env-file .env.selfhost.production.local -f docker-compose.selfhost.prod.yml down
```

## Operational note for OpenBao

This stack no longer runs an in-cluster bootstrap vault. The operator-managed Vault/OpenBao endpoint at `BAO_ADDR` must already be initialized, unsealed, and reachable from the Docker network before trust-profile and issuance start.

For the same-machine production scaffold, the recommended path is the standalone compose project in [SELFHOST_OPENBAO.md](SELFHOST_OPENBAO.md), which publishes HTTPS OpenBao on `127.0.0.1:${SELFHOST_OPENBAO_HOST_PORT}` and uses `BAO_ADDR=https://host.docker.internal:${SELFHOST_OPENBAO_HOST_PORT}` for the application containers. Bootstrap publishes the public OpenBao CA to `SELFHOST_SECRET_DIR/openbao_tls_ca_cert`.

Use `scripts/bootstrap-selfhost-vault.sh` when you want the repo to configure the required transit, PKI, KV, and `credential-service` policy against another existing external Vault/OpenBao instance and mint the scoped runtime token into `SELFHOST_SECRET_DIR/openbao_service_token`. The bootstrap credential used for that helper should stay outside the stack and outside the tracked secret directory.
