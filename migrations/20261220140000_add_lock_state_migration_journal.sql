-- K1.5 explicit Redis fail/lock migration journal.
-- Only rows recorded as newly inserted by a batch may be rolled back.
-- Redis keys remain untouched by apply and rollback.

CREATE TABLE IF NOT EXISTS public.security_lock_state_migration_batches (
    batch_id TEXT PRIMARY KEY,
    key_namespace TEXT NOT NULL,
    source_plan JSONB NOT NULL,
    applied_plan JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('applied', 'rolled_back')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rolled_back_at TIMESTAMPTZ,
    CHECK (length(batch_id) = 36)
);

CREATE TABLE IF NOT EXISTS public.security_lock_state_migration_items (
    batch_id TEXT NOT NULL
        REFERENCES public.security_lock_state_migration_batches(batch_id) ON DELETE CASCADE,
    key_digest BYTEA NOT NULL,
    failed_count BIGINT NOT NULL CHECK (failed_count >= 0),
    failure_expires_at TIMESTAMPTZ,
    locked_until TIMESTAMPTZ,
    key_version SMALLINT NOT NULL CHECK (key_version = 1),
    key_family SMALLINT NOT NULL CHECK (key_family = 2),
    key_namespace TEXT NOT NULL,
    key_logical_key TEXT NOT NULL,
    observed_at_ms BIGINT NOT NULL,
    failure_ttl_ms BIGINT,
    lock_ttl_ms BIGINT,
    PRIMARY KEY (batch_id, key_digest),
    CHECK (octet_length(key_digest) = 32),
    CHECK (failure_ttl_ms IS NOT NULL OR lock_ttl_ms IS NOT NULL),
    CHECK (failure_ttl_ms IS NULL OR failure_ttl_ms > 0),
    CHECK (lock_ttl_ms IS NULL OR lock_ttl_ms > 0)
);

CREATE INDEX IF NOT EXISTS security_lock_state_migration_batches_status_idx
    ON public.security_lock_state_migration_batches (status, created_at);
