-- K1.5 typed OAuth security-state key metadata.
-- Existing rows remain text-only and are never inferred or rewritten.
-- 旧的 text-only 行保持所有 metadata 字段为 NULL，不根据 state 猜测映射。
-- typed 路径必须同时写入完整的 v1 metadata；不完整记录不能被 typed 消费。

ALTER TABLE public.oauth_authorization_transactions
    ADD COLUMN IF NOT EXISTS state_digest BYTEA,
    ADD COLUMN IF NOT EXISTS state_key_version SMALLINT,
    ADD COLUMN IF NOT EXISTS state_key_family SMALLINT,
    ADD COLUMN IF NOT EXISTS state_key_namespace TEXT,
    ADD COLUMN IF NOT EXISTS state_key_logical_key TEXT;

DO $$
BEGIN
    ALTER TABLE public.oauth_authorization_transactions
        ADD CONSTRAINT oauth_authorization_transactions_state_key_metadata_chk
        CHECK (
            (
                state_digest IS NULL
                AND state_key_version IS NULL
                AND state_key_family IS NULL
                AND state_key_namespace IS NULL
                AND state_key_logical_key IS NULL
            )
            OR (
                state_digest IS NOT NULL
                AND state_key_version IS NOT NULL
                AND state_key_family IS NOT NULL
                AND state_key_namespace IS NOT NULL
                AND state_key_logical_key IS NOT NULL
                AND octet_length(state_digest) = 32
                AND state_key_version = 1
                AND state_key_family = 3
                AND octet_length(state_key_logical_key) = 36
                AND state_key_logical_key = state
            )
        );
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS oauth_authorization_transactions_state_digest_idx
    ON public.oauth_authorization_transactions (state_digest)
    WHERE state_digest IS NOT NULL;
