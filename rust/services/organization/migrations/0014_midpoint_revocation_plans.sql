-- Read-only qualification evidence. A retained plan is not permission to send
-- a PATCH, and a readback is not a completion receipt or authorization grant.
CREATE TABLE IF NOT EXISTS organization_service.midpoint_revocation_plans (
    operation_id UUID PRIMARY KEY
        REFERENCES organization_service.midpoint_revocation_intents(operation_id),
    assignment_id BIGINT NOT NULL CHECK (assignment_id > 0),
    observed_version TEXT NOT NULL CHECK (octet_length(observed_version) BETWEEN 1 AND 128),
    candidate_etag TEXT CHECK (octet_length(candidate_etag) BETWEEN 2 AND 256),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS organization_service.midpoint_revocation_readbacks (
    receipt_id UUID PRIMARY KEY,
    operation_id UUID NOT NULL
        REFERENCES organization_service.midpoint_revocation_plans(operation_id),
    observed_version TEXT NOT NULL CHECK (octet_length(observed_version) BETWEEN 1 AND 128),
    result TEXT NOT NULL CHECK (result IN ('unchanged','still_reported','changed','not_reported')),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

DROP TRIGGER IF EXISTS midpoint_revocation_plan_immutable ON organization_service.midpoint_revocation_plans;
CREATE TRIGGER midpoint_revocation_plan_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON organization_service.midpoint_revocation_plans
FOR EACH STATEMENT EXECUTE FUNCTION organization_service.reject_midpoint_mapping_mutation();

DROP TRIGGER IF EXISTS midpoint_revocation_readback_immutable ON organization_service.midpoint_revocation_readbacks;
CREATE TRIGGER midpoint_revocation_readback_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON organization_service.midpoint_revocation_readbacks
FOR EACH STATEMENT EXECUTE FUNCTION organization_service.reject_midpoint_mapping_mutation();

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_midpoint_revocation_plans_0014') ON CONFLICT DO NOTHING;
