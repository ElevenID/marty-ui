-- Authentication review belongs to its exact composition parent, independent
-- of applicant approval and credential issuance artifact creation.
CREATE TABLE IF NOT EXISTS flow_service.authentication_approvals (
    parent_instance_id text PRIMARY KEY REFERENCES flow_service.authentication_compositions(parent_instance_id),
    organization_id text NOT NULL,
    application_id text NOT NULL,
    subject_principal_id text COLLATE "C" NOT NULL CHECK (octet_length(subject_principal_id) BETWEEN 1 AND 255),
    parent_scope_digest text COLLATE "C" NOT NULL CHECK (parent_scope_digest ~ '^sha256:[0-9a-f]{64}$'),
    policy_digest text COLLATE "C" NOT NULL CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'),
    policy jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','approved','rejected','expired','cancelled','consumed')),
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    decided_by text COLLATE "C",
    decided_at timestamptz,
    reason text CHECK (reason IS NULL OR octet_length(reason) BETWEEN 1 AND 512),
    consumed_at timestamptz,
    terminal_reason text,
    CONSTRAINT authentication_approval_lifetime CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '15 minutes'),
    CONSTRAINT authentication_approval_decision CHECK (
        (decided_by IS NULL AND decided_at IS NULL AND reason IS NULL)
        OR (decided_by IS NOT NULL AND decided_at IS NOT NULL AND reason IS NOT NULL
            AND octet_length(decided_by) BETWEEN 1 AND 255 AND decided_by <> subject_principal_id
            AND decided_at >= created_at AND decided_at < expires_at)),
    CONSTRAINT authentication_approval_state CHECK (
        (status='pending' AND decided_by IS NULL AND consumed_at IS NULL AND terminal_reason IS NULL)
        OR (status IN ('approved','rejected') AND decided_by IS NOT NULL AND consumed_at IS NULL AND terminal_reason IS NULL)
        OR (status IN ('expired','cancelled') AND consumed_at IS NULL AND terminal_reason IS NOT NULL)
        OR (status='consumed' AND decided_by IS NOT NULL AND consumed_at IS NOT NULL AND terminal_reason IS NULL
            AND consumed_at >= decided_at AND consumed_at < expires_at))
);

-- An adapter update can change only the one-way decision state. In particular,
-- approval cannot be repointed at another subject, parent, policy or deadline.
CREATE OR REPLACE FUNCTION flow_service.guard_authentication_approval_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.parent_instance_id,NEW.organization_id,NEW.application_id,NEW.subject_principal_id,
           NEW.parent_scope_digest,NEW.policy_digest,NEW.policy,NEW.created_at,NEW.expires_at)
       IS DISTINCT FROM
       ROW(OLD.parent_instance_id,OLD.organization_id,OLD.application_id,OLD.subject_principal_id,
           OLD.parent_scope_digest,OLD.policy_digest,OLD.policy,OLD.created_at,OLD.expires_at)
       OR NEW.revision <> OLD.revision + 1
       OR NOT ((OLD.status='pending' AND NEW.status IN ('approved','rejected','expired','cancelled'))
           OR (OLD.status='approved' AND NEW.status IN ('consumed','expired','cancelled')))
    THEN
        RAISE EXCEPTION 'authentication approval immutable scope or transition changed';
    END IF;
    IF (OLD.decided_by IS NOT NULL
        OR (OLD.status='pending' AND NEW.status IN ('expired','cancelled')))
       AND ROW(NEW.decided_by,NEW.decided_at,NEW.reason)
           IS DISTINCT FROM ROW(OLD.decided_by,OLD.decided_at,OLD.reason)
    THEN
        RAISE EXCEPTION 'authentication approval decision is immutable';
    END IF;
    IF NEW.decided_by IS NOT NULL
       AND NOT ((NEW.policy->'approver_principal_ids') ? NEW.decided_by)
    THEN
        RAISE EXCEPTION 'authentication approval reviewer is outside the pinned policy';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS authentication_approval_mutation_guard ON flow_service.authentication_approvals;
CREATE TRIGGER authentication_approval_mutation_guard
    BEFORE UPDATE ON flow_service.authentication_approvals
    FOR EACH ROW EXECUTE FUNCTION flow_service.guard_authentication_approval_mutation();

CREATE INDEX IF NOT EXISTS authentication_approvals_organization_status_idx
    ON flow_service.authentication_approvals(organization_id, status, expires_at);

REVOKE ALL ON flow_service.authentication_approvals FROM PUBLIC;

INSERT INTO flow_service.rust_schema_versions(version)
VALUES ('rust_flow_authentication_approval_0012') ON CONFLICT DO NOTHING;
