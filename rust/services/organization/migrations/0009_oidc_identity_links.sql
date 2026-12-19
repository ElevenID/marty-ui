-- Organization owns explicit identity links; provider subjects never replace
-- canonical Marty member IDs. Keep retired links reserved until the organization
-- is deleted, even if the original member has been removed.
CREATE TABLE IF NOT EXISTS organization_service.oidc_identity_links (
    organization_id uuid NOT NULL REFERENCES organization_service.organizations(id) ON DELETE CASCADE,
    identity_digest text COLLATE "C" NOT NULL CHECK (identity_digest ~ '^[0-9a-f]{64}$'),
    member_id uuid NOT NULL,
    principal_id text COLLATE "C" NOT NULL CHECK (octet_length(principal_id) BETWEEN 1 AND 255),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (organization_id, identity_digest),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_oidc_identity_links_0009') ON CONFLICT DO NOTHING;
