-- K1.2 PostgreSQL security-state storage boundary.
-- This migration is additive. It does not read, migrate or delete Redis state.
-- Runtime entry points remain unchanged until the adapter has passed its
-- fixed-vector and failure-injection acceptance.

CREATE TABLE public.security_rate_buckets (
    scope TEXT NOT NULL,
    key_digest BYTEA NOT NULL,
    bucket_start TIMESTAMPTZ NOT NULL,
    "count" BIGINT NOT NULL CHECK ("count" >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scope, key_digest, bucket_start),
    CHECK (scope IN ('source', 'principal', 'service', 'machine')),
    CHECK (octet_length(key_digest) = 32),
    CHECK (expires_at > bucket_start)
);

CREATE INDEX security_rate_buckets_expiry_idx
    ON public.security_rate_buckets (expires_at, scope, bucket_start);

CREATE TABLE public.security_login_states (
    key_digest BYTEA PRIMARY KEY,
    failed_count BIGINT NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
    failure_expires_at TIMESTAMPTZ,
    locked_until TIMESTAMPTZ,
    credential_version BIGINT NOT NULL DEFAULT 0 CHECK (credential_version >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (octet_length(key_digest) = 32),
    CHECK (failure_expires_at IS NULL OR failure_expires_at > created_at),
    CHECK (locked_until IS NULL OR locked_until > created_at)
);

CREATE INDEX security_login_states_failure_expiry_idx
    ON public.security_login_states (failure_expires_at)
    WHERE failure_expires_at IS NOT NULL;

CREATE INDEX security_login_states_lock_expiry_idx
    ON public.security_login_states (locked_until)
    WHERE locked_until IS NOT NULL;
