-- Native work items own decisions. Do not create the retired staging
-- schema on fresh installs, or discard any earlier evidence or member fence.
DO $$
BEGIN
    IF to_regclass('organization_service.midpoint_revocation_intents') IS NULL THEN
        RETURN;
    END IF;

    LOCK TABLE organization_service.midpoint_revocation_intents,
               organization_service.midpoint_revocation_plans,
               organization_service.midpoint_revocation_readbacks,
               organization_service.midpoint_native_case_bindings IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT FROM organization_service.midpoint_revocation_intents)
       OR EXISTS (SELECT FROM organization_service.midpoint_revocation_plans)
       OR EXISTS (SELECT FROM organization_service.midpoint_revocation_readbacks)
       OR EXISTS (SELECT FROM organization_service.midpoint_native_case_bindings) THEN
        INSERT INTO organization_service.rust_schema_versions(version)
        VALUES ('rust_organization_midpoint_retained_fences_0019') ON CONFLICT DO NOTHING;
        RETURN;
    END IF;

    DROP TRIGGER midpoint_fenced_member_role ON organization_service.member_roles;
    DROP TABLE organization_service.midpoint_native_case_bindings,
               organization_service.midpoint_revocation_readbacks,
               organization_service.midpoint_revocation_plans,
               organization_service.midpoint_revocation_intents;
    DROP FUNCTION organization_service.guard_midpoint_fenced_member_role(),
                  organization_service.guard_midpoint_revocation_intent(),
                  organization_service.guard_midpoint_native_case_binding();
    DROP INDEX organization_service.midpoint_member_fence_key;
END;
$$;
