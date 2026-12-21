-- Public, version-bound signing authority, reserved atomically with the offer.
-- NULL preserves existing offers and formats outside the managed ES256 cutover.
ALTER TABLE issuance_service.issuance_transactions
    ADD COLUMN IF NOT EXISTS issuer_key_binding jsonb;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'issuance_service.issuance_transactions'::regclass
          AND conname = 'ck_issuance_transaction_issuer_key_binding'
    ) THEN
        ALTER TABLE issuance_service.issuance_transactions
            ADD CONSTRAINT ck_issuance_transaction_issuer_key_binding
                CHECK (issuer_key_binding IS NULL OR jsonb_typeof(issuer_key_binding) = 'object');
    END IF;
END;
$$;
