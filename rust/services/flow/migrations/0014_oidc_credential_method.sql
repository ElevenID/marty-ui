-- One canonical verifier child for one admitted Keycloak authentication
-- session. Consumed evidence survives its short challenge as issuer history.
CREATE TABLE IF NOT EXISTS flow_service.oidc_credential_children (
    parent_instance_id text PRIMARY KEY REFERENCES flow_service.flow_instances(id),
    child_instance_id text NOT NULL REFERENCES flow_service.flow_instances(id),
    organization_id text NOT NULL,
    application_id text NOT NULL,
    binding_revision bigint NOT NULL CHECK (binding_revision > 0),
    binding_digest text COLLATE "C" NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    parent_scope_digest text COLLATE "C" NOT NULL CHECK (parent_scope_digest ~ '^sha256:[0-9a-f]{64}$'),
    request_projection jsonb NOT NULL CHECK (jsonb_typeof(request_projection)='object'),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    subject_id text COLLATE "C" CHECK (octet_length(subject_id) BETWEEN 1 AND 255 AND subject_id ~ '^[!-~]+$' AND subject_id NOT LIKE 'api_key:%'),
    receipt_digest text COLLATE "C" CHECK (receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
    consumed_at timestamptz,
    valid_until timestamptz,
    nonce_consumed_at timestamptz,
    nonce_retained_until timestamptz,
    cancelled_at timestamptz,
    CONSTRAINT oidc_credential_child_instance_key UNIQUE (child_instance_id),
    CONSTRAINT oidc_credential_child_distinct CHECK (parent_instance_id <> child_instance_id),
    CONSTRAINT oidc_credential_child_lifetime CHECK (created_at < expires_at),
    CONSTRAINT oidc_credential_child_consumption CHECK (
        (consumed_at IS NULL AND subject_id IS NULL AND receipt_digest IS NULL AND valid_until IS NULL
            AND nonce_consumed_at IS NULL AND nonce_retained_until IS NULL)
        OR (consumed_at IS NOT NULL AND subject_id IS NOT NULL AND receipt_digest IS NOT NULL
            AND valid_until IS NOT NULL AND nonce_consumed_at IS NOT NULL AND nonce_retained_until IS NOT NULL
            AND cancelled_at IS NULL AND created_at <= nonce_consumed_at AND nonce_consumed_at <= consumed_at
            AND consumed_at < valid_until AND valid_until <= expires_at AND valid_until <= nonce_retained_until)),
    CONSTRAINT oidc_credential_child_cancellation CHECK (
        cancelled_at IS NULL OR (consumed_at IS NULL AND cancelled_at >= created_at))
);

CREATE OR REPLACE FUNCTION flow_service.guard_oidc_credential_child_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'OIDC credential child history cannot be removed';
    END IF;
    IF (NEW.parent_instance_id,NEW.child_instance_id,NEW.organization_id,NEW.application_id,
        NEW.binding_revision,NEW.binding_digest,NEW.parent_scope_digest,NEW.request_projection,NEW.created_at,NEW.expires_at)
        IS DISTINCT FROM
       (OLD.parent_instance_id,OLD.child_instance_id,OLD.organization_id,OLD.application_id,
        OLD.binding_revision,OLD.binding_digest,OLD.parent_scope_digest,OLD.request_projection,OLD.created_at,OLD.expires_at)
        OR OLD.consumed_at IS NOT NULL OR OLD.cancelled_at IS NOT NULL
        OR (NEW.consumed_at IS NULL AND NEW.cancelled_at IS NULL)
    THEN
        RAISE EXCEPTION 'OIDC credential child scope and consumed evidence are immutable';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS oidc_credential_child_mutation_guard ON flow_service.oidc_credential_children;
CREATE TRIGGER oidc_credential_child_mutation_guard
    BEFORE UPDATE OR DELETE ON flow_service.oidc_credential_children
    FOR EACH ROW EXECUTE FUNCTION flow_service.guard_oidc_credential_child_mutation();
DROP TRIGGER IF EXISTS oidc_credential_child_no_truncate ON flow_service.oidc_credential_children;
CREATE TRIGGER oidc_credential_child_no_truncate
    BEFORE TRUNCATE ON flow_service.oidc_credential_children
    FOR EACH STATEMENT EXECUTE FUNCTION flow_service.guard_oidc_credential_child_mutation();

REVOKE ALL ON flow_service.oidc_credential_children FROM PUBLIC;
REVOKE ALL ON FUNCTION flow_service.guard_oidc_credential_child_mutation() FROM PUBLIC;
INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_oidc_credential_method_0014') ON CONFLICT DO NOTHING;
