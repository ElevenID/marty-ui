-- NULL preserves existing keys. An empty array permits no service permissions.
-- Keep this restriction on the key through usage updates and revocation.
ALTER TABLE organization_service.api_keys
    ADD COLUMN IF NOT EXISTS service_permission_limit text[]
    CHECK (service_permission_limit IS NULL OR
           (key_prefix = 'mk_test_' AND scope_type = 'ORGANIZATION'
            AND deployment_profile_id IS NULL AND expires_at IS NOT NULL));
