-- The existing membership row is the revocation fence. The composite FK
-- prevents changing its identity/status or deleting it while an intent is held.
CREATE UNIQUE INDEX IF NOT EXISTS midpoint_member_fence_key
    ON organization_service.members (id, organization_id, user_id, status);

CREATE TABLE IF NOT EXISTS organization_service.midpoint_revocation_intents (
    operation_id UUID PRIMARY KEY,
    instance_id UUID NOT NULL,
    remote_org UUID NOT NULL,
    remote_person UUID NOT NULL,
    organization_id UUID NOT NULL,
    member_id UUID NOT NULL UNIQUE,
    principal_key VARCHAR(255) NOT NULL,
    actor_key VARCHAR(255) NOT NULL,
    local_status VARCHAR(50) NOT NULL DEFAULT 'deactivated' CHECK (local_status='deactivated'),
    staged_at TIMESTAMPTZ NOT NULL,
    CHECK (remote_org <> remote_person),
    CHECK (principal_key <> actor_key),
    FOREIGN KEY (instance_id,remote_org)
        REFERENCES organization_service.midpoint_object_mappings(instance_id,remote_oid),
    FOREIGN KEY (instance_id,remote_person)
        REFERENCES organization_service.midpoint_object_mappings(instance_id,remote_oid),
    CONSTRAINT midpoint_revocation_member_fence
        FOREIGN KEY (member_id,organization_id,principal_key,local_status)
        REFERENCES organization_service.members(id,organization_id,user_id,status)
);

-- Serialize direct role insertion with staging, as legacy repository writers
-- can otherwise add roles to an inactive member without changing its status.
CREATE OR REPLACE FUNCTION organization_service.guard_midpoint_fenced_member_role()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM id FROM organization_service.members WHERE id=NEW.member_id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM organization_service.midpoint_revocation_intents
               WHERE member_id=NEW.member_id) THEN
        RAISE EXCEPTION 'MIDPOINT_MEMBER_FENCED';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS midpoint_fenced_member_role ON organization_service.member_roles;
CREATE TRIGGER midpoint_fenced_member_role
BEFORE INSERT OR UPDATE ON organization_service.member_roles
FOR EACH ROW EXECUTE FUNCTION organization_service.guard_midpoint_fenced_member_role();

CREATE OR REPLACE FUNCTION organization_service.guard_midpoint_revocation_intent()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM id FROM organization_service.members WHERE id=NEW.member_id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM organization_service.member_roles WHERE member_id=NEW.member_id)
       OR NOT EXISTS (SELECT 1 FROM organization_service.midpoint_object_mappings
                      WHERE instance_id=NEW.instance_id AND remote_oid=NEW.remote_org
                        AND organization_id=NEW.organization_id)
       OR NOT EXISTS (SELECT 1 FROM organization_service.midpoint_object_mappings
                      WHERE instance_id=NEW.instance_id AND remote_oid=NEW.remote_person
                        AND principal_id::text=NEW.principal_key) THEN
        RAISE EXCEPTION 'MIDPOINT_REVOCATION_SCOPE_INVALID';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS midpoint_revocation_intent_guard ON organization_service.midpoint_revocation_intents;
CREATE TRIGGER midpoint_revocation_intent_guard
BEFORE INSERT ON organization_service.midpoint_revocation_intents
FOR EACH ROW EXECUTE FUNCTION organization_service.guard_midpoint_revocation_intent();

-- No release/completion operation is admitted in this migration. A future
-- reconciliation checkpoint must explicitly qualify release; never clear on TTL.
DROP TRIGGER IF EXISTS midpoint_revocation_intent_immutable ON organization_service.midpoint_revocation_intents;
CREATE TRIGGER midpoint_revocation_intent_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON organization_service.midpoint_revocation_intents
FOR EACH STATEMENT EXECUTE FUNCTION organization_service.reject_midpoint_mapping_mutation();

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_midpoint_revocation_intent_0013') ON CONFLICT DO NOTHING;
