-- A proof is attested by the authenticated Auth workload, scoped to one existing
-- member and administrator, and consumed in the identity mutation transaction.
-- Do not retain provider tokens or raw provider subjects in Organization.
CREATE TABLE IF NOT EXISTS organization_service.oidc_ownership_evidence (
    id uuid PRIMARY KEY,
    verification_id uuid NOT NULL UNIQUE,
    organization_id uuid NOT NULL REFERENCES organization_service.organizations(id) ON DELETE CASCADE,
    member_id uuid NOT NULL,
    principal_id text COLLATE "C" NOT NULL CHECK (octet_length(principal_id) BETWEEN 1 AND 255),
    actor_principal_id text COLLATE "C" NOT NULL CHECK (octet_length(actor_principal_id) BETWEEN 1 AND 255),
    identity_digest text COLLATE "C" NOT NULL CHECK (identity_digest ~ '^[0-9a-f]{64}$'),
    issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 2048),
    purpose text COLLATE "C" NOT NULL CHECK (purpose IN ('register', 'migrate', 'recover')),
    expected_identity_digest text COLLATE "C",
    verified_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    consumed_at timestamptz,
    CONSTRAINT oidc_ownership_evidence_lifetime CHECK (
        expires_at > verified_at AND expires_at <= verified_at + INTERVAL '5 minutes'),
    CONSTRAINT oidc_ownership_evidence_source CHECK (
        (purpose = 'migrate' AND expected_identity_digest IS NOT NULL
            AND expected_identity_digest ~ '^[0-9a-f]{64}$'
            AND expected_identity_digest <> identity_digest)
        OR (purpose <> 'migrate' AND expected_identity_digest IS NULL)),
    CONSTRAINT oidc_ownership_evidence_consumption CHECK (
        consumed_at IS NULL OR (consumed_at >= recorded_at AND consumed_at < expires_at))
);

ALTER TABLE organization_service.oidc_identity_links
    ADD COLUMN IF NOT EXISTS issuer text COLLATE "C",
    ADD COLUMN IF NOT EXISTS ownership_evidence_id uuid
        REFERENCES organization_service.oidc_ownership_evidence(id);

CREATE INDEX IF NOT EXISTS oidc_identity_links_member_idx
    ON organization_service.oidc_identity_links (organization_id, member_id, identity_digest);

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_identity_lifecycle_0010') ON CONFLICT DO NOTHING;
