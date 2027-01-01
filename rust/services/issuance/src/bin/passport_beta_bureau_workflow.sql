-- Run in the schema transaction after retiring legacy writers and reconciling
-- any in-flight HTTP callbacks. Old binaries require the columns removed here.
LOCK TABLE issuance_service.passport_beta_bureau_jobs IN ACCESS EXCLUSIVE MODE;
ALTER TABLE issuance_service.passport_beta_bureau_jobs ADD COLUMN IF NOT EXISTS workflow_job_id text;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='issuance_service'
        AND table_name='passport_beta_bureau_jobs' AND column_name='next_transition_at') THEN
        IF EXISTS (SELECT FROM issuance_service.passport_beta_bureau_jobs
                   WHERE status <> 'SHIPPED' AND next_transition_at IS NULL) THEN
            RAISE EXCEPTION 'Reconcile unscheduled bureau jobs before workflow cutover';
        END IF;
        WITH moved AS (
            UPDATE issuance_service.passport_beta_bureau_jobs
            SET workflow_job_id=apalis.generate_ulid()
            WHERE status <> 'SHIPPED' AND workflow_job_id IS NULL
            RETURNING workflow_job_id, status, next_transition_at, callback_lease_until
        )
        INSERT INTO apalis.jobs (id,job_type,job,status,attempts,max_attempts,run_at,priority,metadata)
        SELECT workflow_job_id, 'passport.beta.callbacks', convert_to('null','UTF8'),
            'Pending',0,2147483647,greatest(next_transition_at,callback_lease_until),0,
            jsonb_build_object('apalis_workflow.context.step_index',
                CASE status WHEN 'QUEUED' THEN '0' WHEN 'PRINTING' THEN '1'
                WHEN 'ENCODING' THEN '2' WHEN 'QUALITY_CHECK' THEN '3' END)
        FROM moved;
        ALTER TABLE issuance_service.passport_beta_bureau_jobs
            DROP COLUMN next_transition_at, DROP COLUMN callback_lease_token, DROP COLUMN callback_lease_until;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS ix_passport_beta_workflow
    ON issuance_service.passport_beta_bureau_jobs(workflow_job_id);
