-- An installation may create its approved initial OIDC binding once. Durable
-- ownership survives rollback; the old authorization can never reactivate it.
CREATE TABLE IF NOT EXISTS flow_service.installer_auth_bootstrap_receipts (
    installation_id uuid NOT NULL,
    request_id uuid NOT NULL,
    organization_id text NOT NULL,
    application_id text NOT NULL CHECK (application_id = 'oidc-login'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    flow_definition_id text NOT NULL REFERENCES flow_service.flow_definitions(id),
    binding_snapshot jsonb NOT NULL,
    receipt jsonb NOT NULL,
    rolled_back boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (installation_id, request_id),
    UNIQUE (organization_id, application_id),
    UNIQUE (flow_definition_id)
);

REVOKE ALL ON flow_service.installer_auth_bootstrap_receipts FROM PUBLIC;

INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_installer_auth_bootstrap_0010') ON CONFLICT DO NOTHING;
