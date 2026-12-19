-- K1.3 isolated PostgreSQL OAuth transaction storage.
-- Runtime OAuth state selection remains unchanged until this adapter passes
-- its fixed-vector and failure acceptance.

CREATE TABLE IF NOT EXISTS public.oauth_authorization_transactions (
    state TEXT PRIMARY KEY,
    transaction JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(state) = 36),
    CHECK (jsonb_typeof(transaction) = 'object'),
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS oauth_authorization_transactions_expiry_idx
    ON public.oauth_authorization_transactions (expires_at);
