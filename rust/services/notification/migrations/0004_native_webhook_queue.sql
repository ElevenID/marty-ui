-- Stop legacy writers and workers before applying this migration.
LOCK TABLE notification_service.webhook_outbox IN ACCESS EXCLUSIVE MODE;
ALTER TABLE notification_service.webhook_outbox ADD COLUMN IF NOT EXISTS native_job_id text;
UPDATE notification_service.webhook_outbox SET status='expired',payload='{}'::json,
    last_error_code='retention_expired'
WHERE expires_at<=clock_timestamp() AND status IN ('pending','retry','delivering');
-- Circuit-open deferrals in the historical scheduler counted as logical
-- attempts but did not exhaust the delivery. Always retain one native attempt
-- for a previously admitted active record, retaining its logical count.
WITH moved AS (
    UPDATE notification_service.webhook_outbox SET native_job_id=apalis.generate_ulid(),
        status=CASE WHEN status='delivering' THEN 'retry' ELSE status END
    WHERE native_job_id IS NULL AND status IN ('pending','retry','delivering')
    RETURNING native_job_id,attempt_count,max_attempts,next_attempt_at,expires_at
)
INSERT INTO apalis.jobs (id,job_type,job,status,attempts,max_attempts,run_at,priority,expires_at)
SELECT native_job_id,'notification.webhooks',convert_to('null','UTF8'),'Pending',
    least(attempt_count,max_attempts-1),max_attempts,next_attempt_at,0,expires_at FROM moved;
CREATE UNIQUE INDEX IF NOT EXISTS ux_webhook_outbox_native_job ON notification_service.webhook_outbox(native_job_id);
ALTER TABLE notification_service.webhook_outbox DROP CONSTRAINT IF EXISTS ck_webhook_outbox_native_job;
ALTER TABLE notification_service.webhook_outbox ADD CONSTRAINT ck_webhook_outbox_native_job CHECK (
    status NOT IN ('pending','retry','delivering') OR native_job_id IS NOT NULL
);
ALTER TABLE notification_service.webhook_outbox DROP COLUMN IF EXISTS lease_token,
    DROP COLUMN IF EXISTS lease_expires_at;
DROP INDEX IF EXISTS notification_service.ix_webhook_outbox_due;
DELETE FROM notification_service.alembic_version;
INSERT INTO notification_service.alembic_version(version_num) VALUES ('20261231_0004');
