-- Persistent scheduler task catalog and durable task state.
-- Claiming, fencing, and supervisor transitions are added by later scheduler slices.

CREATE TABLE IF NOT EXISTS scheduler_task_catalog (
    task_type             TEXT PRIMARY KEY,
    version               INTEGER NOT NULL DEFAULT 1,
    enabled               BOOLEAN NOT NULL DEFAULT TRUE,
    input_schema          JSONB NOT NULL DEFAULT '{}'::jsonb,
    retry_limit           INTEGER NOT NULL DEFAULT 3,
    timeout_seconds       INTEGER NOT NULL DEFAULT 3600,
    cancellation_policy   TEXT NOT NULL DEFAULT 'cooperative',
    idempotency_policy    TEXT NOT NULL DEFAULT 'required',
    description           TEXT,
    created_at            TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT scheduler_task_catalog_type_check
        CHECK (task_type ~ '^[a-z0-9][a-z0-9._-]{0,119}$'),
    CONSTRAINT scheduler_task_catalog_version_check CHECK (version > 0),
    CONSTRAINT scheduler_task_catalog_retry_check CHECK (retry_limit BETWEEN 0 AND 100),
    CONSTRAINT scheduler_task_catalog_timeout_check CHECK (timeout_seconds BETWEEN 1 AND 86400),
    CONSTRAINT scheduler_task_catalog_schema_check CHECK (jsonb_typeof(input_schema) = 'object'),
    CONSTRAINT scheduler_task_catalog_cancel_policy_check
        CHECK (cancellation_policy IN ('cooperative', 'force')),
    CONSTRAINT scheduler_task_catalog_idempotency_policy_check
        CHECK (idempotency_policy IN ('required', 'optional'))
);

CREATE TABLE IF NOT EXISTS scheduler_tasks (
    id                TEXT PRIMARY KEY,
    task_type         TEXT NOT NULL,
    task_version      INTEGER NOT NULL,
    idempotency_key   TEXT,
    input             JSONB NOT NULL,
    status            TEXT NOT NULL DEFAULT 'queued',
    attempts          INTEGER NOT NULL DEFAULT 0,
    result            JSONB,
    error_code        TEXT,
    error_message     TEXT,
    created_by        TEXT,
    created_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    cancelled_at      TIMESTAMP,
    CONSTRAINT scheduler_tasks_catalog_fkey
        FOREIGN KEY (task_type) REFERENCES scheduler_task_catalog(task_type),
    CONSTRAINT scheduler_tasks_version_check CHECK (task_version > 0),
    CONSTRAINT scheduler_tasks_input_check CHECK (jsonb_typeof(input) = 'object'),
    CONSTRAINT scheduler_tasks_status_check
        CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    CONSTRAINT scheduler_tasks_attempts_check CHECK (attempts >= 0),
    CONSTRAINT scheduler_tasks_cancelled_state_check
        CHECK ((status = 'cancelled' AND cancelled_at IS NOT NULL)
            OR (status <> 'cancelled' AND cancelled_at IS NULL)),
    CONSTRAINT scheduler_tasks_idempotency_length_check
        CHECK (idempotency_key IS NULL OR length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    CONSTRAINT scheduler_tasks_error_length_check
        CHECK (error_message IS NULL OR length(error_message) <= 2000)
);

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_task_catalog'::regclass
          AND conname = 'scheduler_task_catalog_type_check'
    ) THEN
        ALTER TABLE public.scheduler_task_catalog ADD CONSTRAINT scheduler_task_catalog_type_check
            CHECK (task_type ~ '^[a-z0-9][a-z0-9._-]{0,119}$');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_task_catalog'::regclass
          AND conname = 'scheduler_task_catalog_version_check'
    ) THEN
        ALTER TABLE public.scheduler_task_catalog ADD CONSTRAINT scheduler_task_catalog_version_check CHECK (version > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_task_catalog'::regclass
          AND conname = 'scheduler_task_catalog_retry_check'
    ) THEN
        ALTER TABLE public.scheduler_task_catalog ADD CONSTRAINT scheduler_task_catalog_retry_check CHECK (retry_limit BETWEEN 0 AND 100);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_task_catalog'::regclass
          AND conname = 'scheduler_task_catalog_timeout_check'
    ) THEN
        ALTER TABLE public.scheduler_task_catalog ADD CONSTRAINT scheduler_task_catalog_timeout_check CHECK (timeout_seconds BETWEEN 1 AND 86400);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_task_catalog'::regclass
          AND conname = 'scheduler_task_catalog_schema_check'
    ) THEN
        ALTER TABLE public.scheduler_task_catalog ADD CONSTRAINT scheduler_task_catalog_schema_check CHECK (jsonb_typeof(input_schema) = 'object');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_task_catalog'::regclass
          AND conname = 'scheduler_task_catalog_cancel_policy_check'
    ) THEN
        ALTER TABLE public.scheduler_task_catalog ADD CONSTRAINT scheduler_task_catalog_cancel_policy_check CHECK (cancellation_policy IN ('cooperative', 'force'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_task_catalog'::regclass
          AND conname = 'scheduler_task_catalog_idempotency_policy_check'
    ) THEN
        ALTER TABLE public.scheduler_task_catalog ADD CONSTRAINT scheduler_task_catalog_idempotency_policy_check CHECK (idempotency_policy IN ('required', 'optional'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_catalog_fkey'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_catalog_fkey FOREIGN KEY (task_type) REFERENCES scheduler_task_catalog(task_type);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_version_check'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_version_check CHECK (task_version > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_input_check'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_input_check CHECK (jsonb_typeof(input) = 'object');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_status_check'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_status_check CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_attempts_check'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_attempts_check CHECK (attempts >= 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_cancelled_state_check'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_cancelled_state_check CHECK ((status = 'cancelled' AND cancelled_at IS NOT NULL) OR (status <> 'cancelled' AND cancelled_at IS NULL));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_idempotency_length_check'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_idempotency_length_check CHECK (idempotency_key IS NULL OR length(btrim(idempotency_key)) BETWEEN 1 AND 255);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.scheduler_tasks'::regclass
          AND conname = 'scheduler_tasks_error_length_check'
    ) THEN
        ALTER TABLE public.scheduler_tasks ADD CONSTRAINT scheduler_tasks_error_length_check CHECK (error_message IS NULL OR length(error_message) <= 2000);
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_scheduler_task_catalog_enabled ON scheduler_task_catalog (enabled, task_type);
CREATE INDEX IF NOT EXISTS idx_scheduler_tasks_status_created ON scheduler_tasks (status, created_at, id);
CREATE INDEX IF NOT EXISTS idx_scheduler_tasks_type_status ON scheduler_tasks (task_type, status, created_at, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_scheduler_tasks_idempotency ON scheduler_tasks (task_type, idempotency_key) WHERE idempotency_key IS NOT NULL;

INSERT INTO scheduler_task_catalog (
    task_type, version, enabled, input_schema, retry_limit, timeout_seconds,
    cancellation_policy, idempotency_policy, description
)
VALUES (
    'third-party-user-import', 1, TRUE,
    '{"type":"object","required":["provider","users"]}'::jsonb,
    3, 3600, 'cooperative', 'required',
    'Import users from an approved third-party identity provider'
)
ON CONFLICT (task_type) DO NOTHING;

ALTER TABLE public.scheduler_task_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scheduler_task_catalog FORCE ROW LEVEL SECURITY;
ALTER TABLE public.scheduler_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scheduler_tasks FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public' AND class.relname = 'scheduler_task_catalog'
          AND policy.polname = 'keylo_scheduler_global_scope'
    ) THEN
        CREATE POLICY keylo_scheduler_global_scope ON public.scheduler_task_catalog
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public' AND class.relname = 'scheduler_tasks'
          AND policy.polname = 'keylo_scheduler_global_scope'
    ) THEN
        CREATE POLICY keylo_scheduler_global_scope ON public.scheduler_tasks
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
END
$migration$;
