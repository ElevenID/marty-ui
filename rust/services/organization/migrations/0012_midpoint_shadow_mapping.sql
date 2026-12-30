-- Explicit, retained midPoint object mappings; no membership or login grants.
-- 0009-0011 belong to the independent managed-authentication migration.
CREATE TABLE IF NOT EXISTS organization_service.midpoint_object_mappings (
    instance_id UUID NOT NULL CHECK (instance_id <> '00000000-0000-0000-0000-000000000000'),
    remote_oid UUID NOT NULL CHECK (remote_oid <> '00000000-0000-0000-0000-000000000000'),
    organization_id UUID CHECK (organization_id <> '00000000-0000-0000-0000-000000000000'),
    principal_id UUID CHECK (principal_id <> '00000000-0000-0000-0000-000000000000'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (instance_id, remote_oid),
    UNIQUE (instance_id, organization_id),
    UNIQUE (instance_id, principal_id),
    CHECK ((organization_id IS NOT NULL) <> (principal_id IS NOT NULL))
);

-- No FK cascading deletes: reserve the association even when a local member
-- or organization disappears. Lookup separately requires a live local row.
CREATE OR REPLACE FUNCTION organization_service.reject_midpoint_mapping_mutation()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'MIDPOINT_MAPPING_IMMUTABLE';
END;
$$;

DROP TRIGGER IF EXISTS midpoint_mapping_immutable ON organization_service.midpoint_object_mappings;
CREATE TRIGGER midpoint_mapping_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON organization_service.midpoint_object_mappings
FOR EACH STATEMENT EXECUTE FUNCTION organization_service.reject_midpoint_mapping_mutation();

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_midpoint_shadow_mapping_0012') ON CONFLICT DO NOTHING;
