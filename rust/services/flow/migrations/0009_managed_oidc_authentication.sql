-- The existing application selector owns OIDC as well as credential login.
ALTER TABLE flow_service.application_flow_bindings
    ADD COLUMN IF NOT EXISTS oidc_configuration jsonb;

-- A nonce identifies exactly one managed result for the admitted org/app/client.
-- Hashes and a private Flow context keep browser correlation out of projections.
CREATE UNIQUE INDEX IF NOT EXISTS ux_flow_oidc_nonce
ON flow_service.flow_instances (
    organization_id,
    ((context::jsonb->'_marty_oidc_authentication_v1')->>'application_id'),
    ((context::jsonb->'_marty_oidc_authentication_v1')->>'client_id'),
    ((context::jsonb->'_marty_oidc_authentication_v1')->>'nonce_digest')
) WHERE context::jsonb ? '_marty_oidc_authentication_v1';

CREATE UNIQUE INDEX IF NOT EXISTS ux_flow_oidc_session
ON flow_service.flow_instances (
    organization_id,
    ((context::jsonb->'_marty_oidc_authentication_v1')->>'client_id'),
    ((context::jsonb->'_marty_oidc_authentication_v1')->>'session_digest')
) WHERE context::jsonb ? '_marty_oidc_authentication_v1';

INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_managed_oidc_0009') ON CONFLICT DO NOTHING;
