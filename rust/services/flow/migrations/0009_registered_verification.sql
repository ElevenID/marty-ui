CREATE TABLE IF NOT EXISTS flow_service.registered_verification (
    organization_id text NOT NULL,
    registration_id varchar(64) NOT NULL CHECK (registration_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    definition_id text NOT NULL,
    definition_snapshot jsonb NOT NULL CHECK (jsonb_typeof(definition_snapshot) = 'object'),
    issuer_did text NOT NULL CHECK (issuer_did LIKE 'did:%'),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'),
    protocol jsonb NOT NULL CHECK (jsonb_typeof(protocol) = 'string'),
    expiry_minutes smallint CHECK (expiry_minutes BETWEEN 1 AND 60),
    disabled boolean NOT NULL DEFAULT false,
    PRIMARY KEY (organization_id, registration_id)
);

INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_registered_verification_0009') ON CONFLICT DO NOTHING;
