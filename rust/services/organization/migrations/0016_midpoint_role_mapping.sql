-- Reserve role OIDs in the same instance namespace as people and organizations.
-- Keep the binding when a local role is deleted. Lookups require the live role.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='organization_service.midpoint_object_mappings'::regclass
          AND conname='midpoint_object_kind'
    ) THEN
        ALTER TABLE organization_service.midpoint_object_mappings
            ADD COLUMN role_id uuid,
            ADD COLUMN role_organization_id uuid,
            DROP CONSTRAINT midpoint_object_mappings_check,
            ADD CONSTRAINT midpoint_object_kind CHECK (
                num_nonnulls(organization_id, principal_id, role_id)=1
                AND (role_id IS NULL)=(role_organization_id IS NULL)
                AND role_id IS DISTINCT FROM '00000000-0000-0000-0000-000000000000'::uuid
            ),
            ADD CONSTRAINT midpoint_unique_role UNIQUE (instance_id, role_id),
            ADD CONSTRAINT midpoint_role_scope FOREIGN KEY (instance_id, role_organization_id)
                REFERENCES organization_service.midpoint_object_mappings(instance_id, organization_id);
    END IF;
END;
$$;

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_midpoint_role_mapping_0016') ON CONFLICT DO NOTHING;
