-- Only explicit activation pins a tenant. Shadow mappings alone do not.
-- Retain the binding even if a future startup loses its observer configuration.
CREATE TABLE IF NOT EXISTS organization_service.midpoint_directory_bindings (
    organization_id uuid PRIMARY KEY,
    instance_id uuid NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT midpoint_directory_scope FOREIGN KEY (instance_id, organization_id)
        REFERENCES organization_service.midpoint_object_mappings(instance_id, organization_id)
);

DROP TRIGGER IF EXISTS midpoint_directory_immutable ON organization_service.midpoint_directory_bindings;
CREATE TRIGGER midpoint_directory_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON organization_service.midpoint_directory_bindings
FOR EACH STATEMENT EXECUTE FUNCTION organization_service.reject_midpoint_mapping_mutation();

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_midpoint_directory_bindings_0017') ON CONFLICT DO NOTHING;
