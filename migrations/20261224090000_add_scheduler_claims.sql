-- Persistent scheduler claims.
--
-- A row is the durable coordination record for one task instance. The
-- fencing token increases whenever an expired or terminal claim is replaced;
-- workers must present the current token for every renewal or completion write.

CREATE TABLE IF NOT EXISTS scheduler_claims (
    task_id          TEXT PRIMARY KEY,
    worker_id        TEXT NOT NULL,
    fencing_token    BIGINT NOT NULL DEFAULT 1,
    lease_expires_at TIMESTAMP NOT NULL,
    state            TEXT NOT NULL DEFAULT 'claimed',
    attempt          INTEGER NOT NULL DEFAULT 1,
    last_error       TEXT,
    created_at       TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMP NOT NULL DEFAULT NOW(),
    completed_at     TIMESTAMP,
    CONSTRAINT scheduler_claims_token_positive CHECK (fencing_token > 0),
    CONSTRAINT scheduler_claims_attempt_positive CHECK (attempt > 0),
    CONSTRAINT scheduler_claims_state_check
        CHECK (state IN ('claimed', 'succeeded', 'failed', 'cancelled')),
    CONSTRAINT scheduler_claims_completion_state CHECK (
        (state = 'claimed' AND completed_at IS NULL)
        OR (state IN ('succeeded', 'failed', 'cancelled') AND completed_at IS NOT NULL)
    )
);

-- Repair a deployment that stopped after CREATE TABLE but before all guards.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_claims'::regclass
          AND conname = 'scheduler_claims_token_positive'
    ) THEN
        ALTER TABLE public.scheduler_claims
            ADD CONSTRAINT scheduler_claims_token_positive CHECK (fencing_token > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_claims'::regclass
          AND conname = 'scheduler_claims_attempt_positive'
    ) THEN
        ALTER TABLE public.scheduler_claims
            ADD CONSTRAINT scheduler_claims_attempt_positive CHECK (attempt > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_claims'::regclass
          AND conname = 'scheduler_claims_state_check'
    ) THEN
        ALTER TABLE public.scheduler_claims
            ADD CONSTRAINT scheduler_claims_state_check
            CHECK (state IN ('claimed', 'succeeded', 'failed', 'cancelled'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_claims'::regclass
          AND conname = 'scheduler_claims_completion_state'
    ) THEN
        ALTER TABLE public.scheduler_claims
            ADD CONSTRAINT scheduler_claims_completion_state CHECK (
                (state = 'claimed' AND completed_at IS NULL)
                OR (state IN ('succeeded', 'failed', 'cancelled') AND completed_at IS NOT NULL)
            );
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_scheduler_claims_lease
    ON scheduler_claims (state, lease_expires_at, task_id);
CREATE INDEX IF NOT EXISTS idx_scheduler_claims_worker
    ON scheduler_claims (worker_id, state, updated_at DESC);

ALTER TABLE public.scheduler_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scheduler_claims FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'scheduler_claims'
          AND policy.polname = 'keylo_scheduler_global_scope'
    ) THEN
        CREATE POLICY keylo_scheduler_global_scope ON public.scheduler_claims
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
END
$migration$;
