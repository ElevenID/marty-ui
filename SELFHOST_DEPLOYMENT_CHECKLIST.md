# Self-Host Production Checklist

Use this checklist for the workstation-local production self-host setup and for future customer handoff.

## Host Paths

- [ ] `SELFHOST_SECRET_DIR` is outside the workspace
- [ ] `SELFHOST_STATE_DIR` is outside the workspace
- [ ] `SELFHOST_BACKUP_DIR` exists for staged backups and export archives
- [ ] `SELFHOST_OPENBAO_STATE_DIR` is outside the workspace
- [ ] `SELFHOST_OPENBAO_EXPORT_DIR` exists with mode 0700 for OpenBao export archives
- [ ] `SELFHOST_OPENBAO_SNAPSHOT_IDENTITY_DIR` exists with mode 0700 and holds only the separately scoped snapshot AppRole credentials
- [ ] `SELFHOST_STATE_DIR/postgres` exists
- [ ] `SELFHOST_STATE_DIR/redis` exists
- [ ] `SELFHOST_STATE_DIR/applicant` exists
- [ ] `SELFHOST_OPENBAO_STATE_DIR` exists

## Secret Material

- [ ] `postgres_password` exists and is non-placeholder
- [ ] `keycloak_db_password` exists and is non-placeholder
- [ ] `marty_db_password` exists and is non-placeholder
- [ ] `keycloak_admin_password` exists and is non-placeholder
- [ ] `marty_api_client_secret` exists and is non-placeholder
- [ ] `issuance_api_key` exists and is non-placeholder
- [ ] `openbao_service_token` exists and came from the external Vault/OpenBao bootstrap helper or an equivalent operator flow
- [ ] `cloudflare_tunnel_token` exists and came from Cloudflare Zero Trust
- [ ] If Google sign-in is enabled, `google_client_id` and `google_client_secret` exist for this deployment and the Google OAuth client allows `https://<PUBLIC_DOMAIN>/realms/<KEYCLOAK_REALM>/broker/google/endpoint`

## Non-Secret Config

- [ ] `.env.selfhost.production.local` points `SELFHOST_SECRET_DIR` at the external secret directory
- [ ] `.env.selfhost.production.local` points `SELFHOST_STATE_DIR` at the external host state directory
- [ ] `.env.selfhost.production.local` points `SELFHOST_BACKUP_DIR` at the backup/export directory
- [ ] `.env.selfhost.production.local` points `SELFHOST_OPENBAO_STATE_DIR` at the external OpenBao state directory
- [ ] `.env.selfhost.production.local` points `SELFHOST_OPENBAO_EXPORT_DIR` at the external OpenBao export directory
- [ ] `.env.selfhost.production.local` points `SELFHOST_OPENBAO_SNAPSHOT_IDENTITY_DIR` at the external snapshot identity directory
- [ ] `PUBLIC_DOMAIN`, `PUBLIC_API_URL`, and `UI_BASE_URL` are set for the production hostname
- [ ] The trusted organization and `CREDENTIAL_LOGIN_APPLICATION_ID` (default `credential-login`) select an enabled application binding configured at `/console/org/flows/authentication`; its canonical Flow requires holder proof and an issuer-signed `sub` matching an existing active member
- [ ] Retired static credential-login selectors, mode and account-provisioning flags are removed as described in [the authentication migration contract](docs/managed-authentication-flow-architecture.md#auth-selection-and-rollout)
- [ ] `BAO_ADDR` points at the operator-managed external Vault/OpenBao endpoint
- [ ] `MARTY_ORG_ADMIN_EMAIL` is set to a customer-controlled address

## Build And Launch

- [ ] The exact release's image-locked bundle and OpenBao image digest are verified as described in [SELFHOST_BUNDLE.md](SELFHOST_BUNDLE.md)
- [ ] For a fresh standalone OpenBao state, start the server, run the opt-in `openbao-bootstrap` once, and then start `openbao-unseal`
- [ ] The image-locked application Compose model has no source builds or private-key mounts
- [ ] The ordinary `db-migrate` role exits zero before the explicit one-time `kms-initialize` role exits zero
- [ ] Ordinary `up -d` starts healthy application services without rerunning either privileged initializer

## Recovery And Transfer

- [ ] The operator understands that Docker restarts the containers with `restart: unless-stopped`
- [ ] The operator understands that bind-mounted state under `SELFHOST_STATE_DIR` survives reboot and ordinary Docker cleanup
- [ ] The operator understands that bind-mounted OpenBao state under `SELFHOST_OPENBAO_STATE_DIR` survives reboot and ordinary Docker cleanup
- [ ] A backup procedure exists for copying `SELFHOST_STATE_DIR` into `SELFHOST_BACKUP_DIR`
- [ ] The separate snapshot-read-only AppRole is provisioned, `python scripts/export-selfhost-openbao.py --env-file .env.selfhost.production.local` succeeds, and the resulting archive is protected like production secrets without root or unseal files
- [ ] A future cloud migration plan exists for transferring `SELFHOST_STATE_DIR`, `SELFHOST_OPENBAO_STATE_DIR`, `.env.selfhost.production.local`, and the secret directory through a secure channel
