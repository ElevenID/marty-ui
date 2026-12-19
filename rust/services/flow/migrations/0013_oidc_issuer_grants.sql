-- An issuer grant records the exact base Flow and Keycloak server sessions.
-- Its original challenge lifetime is historical after initial authorization;
-- the issuer remains responsible for live client/user session and token expiry.
CREATE TABLE IF NOT EXISTS flow_service.oidc_issuer_grants (
    grant_id uuid PRIMARY KEY,
    instance_id text NOT NULL REFERENCES flow_service.flow_instances(id),
    organization_id text NOT NULL,
    application_id text NOT NULL,
    client_id text COLLATE "C" NOT NULL CHECK (octet_length(client_id) BETWEEN 1 AND 128),
    subject_id text COLLATE "C" NOT NULL CHECK (octet_length(subject_id) BETWEEN 1 AND 255),
    authentication_session_digest text COLLATE "C" NOT NULL CHECK (authentication_session_digest ~ '^sha256:[0-9a-f]{64}$'),
    authenticated_client_session_digest text COLLATE "C" NOT NULL CHECK (authenticated_client_session_digest ~ '^sha256:[0-9a-f]{64}$'),
    user_session_digest text COLLATE "C" NOT NULL CHECK (user_session_digest ~ '^sha256:[0-9a-f]{64}$'),
    nonce_digest text COLLATE "C" NOT NULL CHECK (nonce_digest ~ '^sha256:[0-9a-f]{64}$'),
    definition_id text NOT NULL,
    definition_version bigint NOT NULL CHECK (definition_version > 0),
    binding_revision bigint NOT NULL CHECK (binding_revision > 0),
    configuration_digest text COLLATE "C" NOT NULL CHECK (configuration_digest ~ '^sha256:[0-9a-f]{64}$'),
    dependency_configuration_digest text COLLATE "C" NOT NULL CHECK (dependency_configuration_digest ~ '^sha256:[0-9a-f]{64}$'),
    base_completion_digest text COLLATE "C" NOT NULL CHECK (base_completion_digest ~ '^sha256:[0-9a-f]{64}$'),
    scope_digest text COLLATE "C" NOT NULL CHECK (scope_digest ~ '^sha256:[0-9a-f]{64}$'),
    provider_registration jsonb,
    base_completed_at timestamptz NOT NULL,
    challenge_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT oidc_issuer_grant_instance_key UNIQUE (instance_id),
    CONSTRAINT oidc_issuer_grant_scope_key UNIQUE (scope_digest),
    CONSTRAINT oidc_issuer_grant_nonce_session_key UNIQUE (
        organization_id,application_id,client_id,authenticated_client_session_digest,user_session_digest,nonce_digest),
    CONSTRAINT oidc_issuer_grant_initial_lifetime CHECK (
        created_at >= base_completed_at AND created_at < challenge_expires_at),
    CONSTRAINT oidc_issuer_grant_provider_shape CHECK (
        provider_registration IS NULL OR jsonb_typeof(provider_registration)='object')
);

CREATE INDEX IF NOT EXISTS oidc_issuer_grants_organization_idx
    ON flow_service.oidc_issuer_grants(organization_id,application_id,created_at);

CREATE OR REPLACE FUNCTION flow_service.reject_oidc_issuer_grant_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'OIDC issuer grants are immutable';
END;
$$;

DROP TRIGGER IF EXISTS oidc_issuer_grants_immutable ON flow_service.oidc_issuer_grants;
CREATE TRIGGER oidc_issuer_grants_immutable
    BEFORE UPDATE OR DELETE ON flow_service.oidc_issuer_grants
    FOR EACH ROW EXECUTE FUNCTION flow_service.reject_oidc_issuer_grant_mutation();
DROP TRIGGER IF EXISTS oidc_issuer_grants_no_truncate ON flow_service.oidc_issuer_grants;
CREATE TRIGGER oidc_issuer_grants_no_truncate
    BEFORE TRUNCATE ON flow_service.oidc_issuer_grants
    FOR EACH STATEMENT EXECUTE FUNCTION flow_service.reject_oidc_issuer_grant_mutation();

REVOKE ALL ON flow_service.oidc_issuer_grants FROM PUBLIC;
REVOKE ALL ON FUNCTION flow_service.reject_oidc_issuer_grant_mutation() FROM PUBLIC;

INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_oidc_issuer_grants_0013') ON CONFLICT DO NOTHING;
