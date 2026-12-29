-- An observed case is evidence associated with an already committed local
-- fence, not approval authority. No dispatch or fence release is provided.
CREATE TABLE IF NOT EXISTS organization_service.midpoint_native_case_bindings (
    operation_id UUID PRIMARY KEY REFERENCES organization_service.midpoint_revocation_plans(operation_id),
    instance_id UUID NOT NULL,
    case_oid UUID NOT NULL CHECK (case_oid <> '00000000-0000-0000-0000-000000000000'),
    work_item_id BIGINT NOT NULL CHECK (work_item_id > 0),
    requester_oid UUID NOT NULL,
    gate_oid UUID NOT NULL CHECK (gate_oid <> '00000000-0000-0000-0000-000000000000'),
    case_version TEXT NOT NULL CHECK (octet_length(case_version) BETWEEN 1 AND 128),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (instance_id, case_oid),
    CHECK (requester_oid <> gate_oid),
    FOREIGN KEY (instance_id, requester_oid)
        REFERENCES organization_service.midpoint_object_mappings(instance_id, remote_oid)
);

CREATE OR REPLACE FUNCTION organization_service.guard_midpoint_native_case_binding()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM organization_service.midpoint_revocation_intents i
        JOIN organization_service.midpoint_object_mappings m
          ON m.instance_id=i.instance_id AND m.principal_id::text=i.actor_key
        WHERE i.operation_id=NEW.operation_id AND i.instance_id=NEW.instance_id
          AND m.remote_oid=NEW.requester_oid AND i.remote_person<>NEW.gate_oid
    ) THEN
        RAISE EXCEPTION 'MIDPOINT_NATIVE_CASE_SCOPE_INVALID';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS midpoint_native_case_binding_guard ON organization_service.midpoint_native_case_bindings;
CREATE TRIGGER midpoint_native_case_binding_guard
BEFORE INSERT ON organization_service.midpoint_native_case_bindings
FOR EACH ROW EXECUTE FUNCTION organization_service.guard_midpoint_native_case_binding();

DROP TRIGGER IF EXISTS midpoint_native_case_binding_immutable ON organization_service.midpoint_native_case_bindings;
CREATE TRIGGER midpoint_native_case_binding_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON organization_service.midpoint_native_case_bindings
FOR EACH STATEMENT EXECUTE FUNCTION organization_service.reject_midpoint_mapping_mutation();

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_midpoint_native_case_binding_0015') ON CONFLICT DO NOTHING;
