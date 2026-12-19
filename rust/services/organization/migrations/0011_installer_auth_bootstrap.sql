-- A signed installer's first administrator is attributed to one exact request.
-- No raw provider subject, token, or provider credential is retained here.
-- Ownership survives rollback and member removal; no old request can rebind it.
CREATE TABLE IF NOT EXISTS organization_service.installer_auth_bootstrap_receipts (
    installation_id uuid NOT NULL,
    request_id uuid NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization_service.organizations(id) ON DELETE CASCADE,
    member_id uuid NOT NULL,
    principal_id text COLLATE "C" NOT NULL CHECK (octet_length(principal_id) BETWEEN 1 AND 255),
    issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 2048),
    identity_digest text COLLATE "C" NOT NULL CHECK (identity_digest ~ '^[0-9a-f]{64}$'),
    authorization_sha256 text COLLATE "C" NOT NULL CHECK (authorization_sha256 ~ '^[0-9a-f]{64}$'),
    request_digest text COLLATE "C" NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    link_snapshot jsonb NOT NULL CHECK (jsonb_typeof(link_snapshot) = 'object'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    rolled_back boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (installation_id, request_id),
    UNIQUE (organization_id),
    CONSTRAINT installer_auth_bootstrap_time_order CHECK (updated_at >= created_at)
);

REVOKE ALL ON organization_service.installer_auth_bootstrap_receipts FROM PUBLIC;

INSERT INTO organization_service.rust_schema_versions(version)
VALUES ('rust_organization_installer_auth_bootstrap_0011') ON CONFLICT DO NOTHING;
