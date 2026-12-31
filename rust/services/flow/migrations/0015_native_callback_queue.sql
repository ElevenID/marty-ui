-- Applied only with legacy writers stopped (see migrate_flow_schema).
-- Domain data remains here; Apalis owns claiming, attempts and run_at.
LOCK TABLE flow_service.flow_callback_outbox IN ACCESS EXCLUSIVE MODE;
ALTER TABLE flow_service.flow_callback_outbox
    ADD COLUMN IF NOT EXISTS native_job_id text;
UPDATE flow_service.flow_callback_outbox
SET status='expired', destination_url='', payload='{}'::json,
    last_error_code='retention_expired'
WHERE expires_at <= clock_timestamp()
  AND status IN ('pending','retry','delivering','dead_letter');
UPDATE flow_service.flow_callback_outbox
SET status='dead_letter', last_error_code='attempts_exhausted'
WHERE native_job_id IS NULL AND status IN ('pending','retry','delivering')
  AND attempt_count >= current_setting('marty.flow_callback_max_attempts')::integer;
-- Preserve consumed attempts and due times. In-flight legacy callbacks may
-- have reached a receiver; never reset their counter or event identity.
WITH migrated AS (
    UPDATE flow_service.flow_callback_outbox
    SET native_job_id=apalis.generate_ulid(),
        status=CASE WHEN status='delivering' THEN 'retry' ELSE status END
    WHERE native_job_id IS NULL AND status IN ('pending','retry','delivering')
    RETURNING native_job_id,attempt_count,next_attempt_at,expires_at
)
INSERT INTO apalis.jobs (id,job_type,job,status,attempts,max_attempts,run_at,priority,expires_at)
SELECT native_job_id,'flow.callbacks',convert_to('null','UTF8'),'Pending',
    attempt_count,current_setting('marty.flow_callback_max_attempts')::integer,
    next_attempt_at,0,expires_at
FROM migrated;
CREATE UNIQUE INDEX IF NOT EXISTS ux_flow_callback_native_job
    ON flow_service.flow_callback_outbox(native_job_id);
ALTER TABLE flow_service.flow_callback_outbox DROP CONSTRAINT IF EXISTS ck_flow_callback_native_job;
ALTER TABLE flow_service.flow_callback_outbox ADD CONSTRAINT ck_flow_callback_native_job CHECK (
    status NOT IN ('pending','retry','delivering') OR native_job_id IS NOT NULL
);
-- Old binaries must fail closed, not silently start an independent scheduler.
ALTER TABLE flow_service.flow_callback_outbox
    DROP COLUMN IF EXISTS lease_token,
    DROP COLUMN IF EXISTS lease_expires_at;
DROP INDEX IF EXISTS flow_service.ix_flow_callback_outbox_due;
