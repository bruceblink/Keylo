-- K1.5 explicit Redis to PostgreSQL migration journal.
-- Only rows inserted by a recorded batch may be considered for rollback.
-- Redis keys remain untouched by both apply and rollback operations.

CREATE TABLE IF NOT EXISTS public.security_state_migration_batches (
    batch_id TEXT PRIMARY KEY,
    family TEXT NOT NULL CHECK (family = 'oauth:state'),
    key_namespace TEXT NOT NULL,
    rate_window_seconds BIGINT NOT NULL CHECK (rate_window_seconds BETWEEN 1 AND 31536000),
    source_plan JSONB NOT NULL,
    applied_plan JSONB,
    status TEXT NOT NULL CHECK (status IN ('applied', 'rolled_back')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rolled_back_at TIMESTAMPTZ,
    CHECK (length(batch_id) = 36)
);

CREATE TABLE IF NOT EXISTS public.security_state_migration_items (
    batch_id TEXT NOT NULL
        REFERENCES public.security_state_migration_batches(batch_id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    state_digest BYTEA NOT NULL,
    payload JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (batch_id, state),
    UNIQUE (batch_id, state_digest),
    CHECK (length(state) = 36),
    CHECK (octet_length(state_digest) = 32),
    CHECK (jsonb_typeof(payload) = 'object')
);

CREATE INDEX IF NOT EXISTS security_state_migration_batches_status_idx
    ON public.security_state_migration_batches (status, created_at);
