-- Persistent idempotency records for scheduler side effects.
-- A worker records an effect key before an externally visible operation.

CREATE TABLE IF NOT EXISTS scheduler_task_effects (
    task_id       TEXT NOT NULL,
    effect_key    TEXT NOT NULL,
    created_at    TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (task_id, effect_key),
    CONSTRAINT scheduler_task_effects_task_fkey
        FOREIGN KEY (task_id) REFERENCES scheduler_tasks(id) ON DELETE CASCADE,
    CONSTRAINT scheduler_task_effects_key_check
        CHECK (char_length(btrim(effect_key)) BETWEEN 1 AND 255)
);

CREATE INDEX IF NOT EXISTS idx_scheduler_task_effects_created
    ON scheduler_task_effects (created_at, task_id);

ALTER TABLE public.scheduler_task_effects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scheduler_task_effects FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'scheduler_task_effects'
          AND policy.polname = 'keylo_scheduler_global_scope'
    ) THEN
        CREATE POLICY keylo_scheduler_global_scope ON public.scheduler_task_effects
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
END
$migration$;
