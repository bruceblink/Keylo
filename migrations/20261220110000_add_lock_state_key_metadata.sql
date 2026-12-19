-- K1.5 typed lock security-state key metadata。
-- 旧失败计数和锁定行保持 metadata 全 NULL，不根据 digest 反推身份字段。
-- typed 路径必须同时写入完整 v1/family=2 metadata；不完整记录拒绝更新。

ALTER TABLE public.security_login_states
    ADD COLUMN IF NOT EXISTS key_version SMALLINT,
    ADD COLUMN IF NOT EXISTS key_family SMALLINT,
    ADD COLUMN IF NOT EXISTS key_namespace TEXT,
    ADD COLUMN IF NOT EXISTS key_logical_key TEXT;

DO $$
BEGIN
    ALTER TABLE public.security_login_states
        ADD CONSTRAINT security_login_states_key_metadata_chk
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
                AND key_family = 2
            )
        );
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$;
