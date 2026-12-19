-- K1.5 typed rate security-state key metadata。
-- 旧 digest 行保持 metadata 全 NULL，不根据 digest 反推来源字段。
-- typed 路径必须同时写入完整 v1/family=1 metadata；不完整记录拒绝更新。

ALTER TABLE public.security_rate_buckets
    ADD COLUMN IF NOT EXISTS key_version SMALLINT,
    ADD COLUMN IF NOT EXISTS key_family SMALLINT,
    ADD COLUMN IF NOT EXISTS key_namespace TEXT,
    ADD COLUMN IF NOT EXISTS key_logical_key TEXT;

DO $$
BEGIN
    ALTER TABLE public.security_rate_buckets
        ADD CONSTRAINT security_rate_buckets_key_metadata_chk
        CHECK (
            (
                key_version IS NULL
                AND key_family IS NULL
                AND key_namespace IS NULL
                AND key_logical_key IS NULL
            )
            OR (
                key_version IS NOT NULL
                AND key_family IS NOT NULL
                AND key_namespace IS NOT NULL
                AND key_logical_key IS NOT NULL
                AND key_version = 1
                AND key_family = 1
            )
        );
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$;
