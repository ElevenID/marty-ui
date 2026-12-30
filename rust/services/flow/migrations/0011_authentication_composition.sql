-- Provider admission and relying-party composition have distinct durable owners.
ALTER TABLE flow_service.application_flow_bindings
    ADD COLUMN IF NOT EXISTS composition_definition_snapshot jsonb;

CREATE TABLE IF NOT EXISTS flow_service.authentication_compositions (
    parent_instance_id text PRIMARY KEY REFERENCES flow_service.flow_instances(id),
    authentication_instance_id text NOT NULL UNIQUE REFERENCES flow_service.flow_instances(id),
    organization_id text NOT NULL,
    definition_snapshot jsonb NOT NULL CHECK (jsonb_typeof(definition_snapshot) = 'object'),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);

CREATE TABLE IF NOT EXISTS flow_service.authentication_credential_children (
    parent_instance_id text PRIMARY KEY REFERENCES flow_service.authentication_compositions(parent_instance_id),
    child_instance_id text NOT NULL UNIQUE REFERENCES flow_service.flow_instances(id),
    organization_id text NOT NULL,
    application_id text NOT NULL,
    binding_revision bigint NOT NULL CHECK (binding_revision > 0),
    binding_digest text NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    parent_scope_digest text NOT NULL CHECK (parent_scope_digest ~ '^sha256:[0-9a-f]{64}$'),
    request_projection jsonb NOT NULL CHECK (jsonb_typeof(request_projection) = 'object'),
    receipt_digest text CHECK (receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
    consumed_at timestamptz,
    valid_until timestamptz,
    CHECK ((receipt_digest IS NULL) = (consumed_at IS NULL)),
    CHECK ((valid_until IS NULL) = (consumed_at IS NULL)),
    CHECK (consumed_at IS NULL OR consumed_at < valid_until)
);

REVOKE ALL ON flow_service.authentication_compositions FROM PUBLIC;
REVOKE ALL ON flow_service.authentication_credential_children FROM PUBLIC;
INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_authentication_composition_0011') ON CONFLICT DO NOTHING;
