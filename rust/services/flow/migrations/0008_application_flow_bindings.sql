-- Application purpose belongs to this configuration binding, not FlowDefinition.
-- A single row selects exactly one pinned definition for an organization/app.
CREATE TABLE IF NOT EXISTS flow_service.application_flow_bindings (
    organization_id text NOT NULL,
    application_id varchar(64) NOT NULL,
    definition_id text NOT NULL,
    definition_version integer NOT NULL CHECK (definition_version > 0),
    definition_snapshot jsonb NOT NULL CHECK (jsonb_typeof(definition_snapshot) = 'object'),
    issuer_did text NOT NULL,
    policy_configuration_digest text NOT NULL CHECK (policy_configuration_digest ~ '^sha256:[0-9a-f]{64}$'),
    dependency_configuration_digest text NOT NULL CHECK (dependency_configuration_digest ~ '^sha256:[0-9a-f]{64}$'),
    account_policy text NOT NULL CHECK (account_policy = 'existing_principal_subject'),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, application_id),
    CHECK (application_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$')
);

INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_application_bindings_0008') ON CONFLICT DO NOTHING;
