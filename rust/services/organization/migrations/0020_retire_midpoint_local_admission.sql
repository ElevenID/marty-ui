-- Native governance owns discovery and admission. Keep tenant and member
-- history intact and let unexpected dependent views block the transaction.
ALTER TABLE organization_service.organizations
    DROP COLUMN IF EXISTS join_mechanism,
    DROP COLUMN IF EXISTS requires_approval,
    DROP COLUMN IF EXISTS is_discoverable;
