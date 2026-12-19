-- K1.5 explicit Redis rate-state migration journal.
-- Only rows recorded as newly inserted by a batch may be considered for rollback.
-- Redis keys remain untouched by apply and rollback.

CREATE TABLE IF NOT EXISTS public.security_rate_state_migration_batches (
    batch_id TEXT PRIMARY KEY,
    key_namespace TEXT NOT NULL,
    rate_window_seconds BIGINT NOT NULL CHECK (rate_window_seconds BETWEEN 1 AND 31536000),
    source_plan JSONB NOT NULL,
    applied_plan JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('applied', 'rolled_back')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rolled_back_at TIMESTAMPTZ,
    CHECK (length(batch_id) = 36)
);

CREATE TABLE IF NOT EXISTS public.security_rate_state_migration_items (
    batch_id TEXT NOT NULL
        REFERENCES public.security_rate_state_migration_batches(batch_id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope IN ('source', 'principal', 'service', 'machine')),
    key_digest BYTEA NOT NULL,
    bucket_start TIMESTAMPTZ NOT NULL,
    "count" BIGINT NOT NULL CHECK ("count" >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    key_version SMALLINT NOT NULL CHECK (key_version = 1),
    key_family SMALLINT NOT NULL CHECK (key_family = 1),
    key_namespace TEXT NOT NULL,
    key_logical_key TEXT NOT NULL,
    PRIMARY KEY (batch_id, scope, key_digest, bucket_start),
    CHECK (octet_length(key_digest) = 32),
    CHECK (expires_at > bucket_start)
);

CREATE INDEX IF NOT EXISTS security_rate_state_migration_batches_status_idx
    ON public.security_rate_state_migration_batches (status, created_at);
