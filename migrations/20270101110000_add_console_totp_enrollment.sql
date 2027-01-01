-- 待绑定密钥加密存于当前 Console 会话，退出或会话撤销时随行删除。
SET LOCAL lock_timeout = '5s';
ALTER TABLE public.console_browser_sessions
    ADD COLUMN IF NOT EXISTS totp_enrollment_id_hash TEXT,
    ADD COLUMN IF NOT EXISTS totp_enrollment_seed TEXT,
    ADD COLUMN IF NOT EXISTS totp_enrollment_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS totp_enrollment_attempts INTEGER NOT NULL DEFAULT 0;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.console_browser_sessions'::regclass
          AND conname = 'console_totp_enrollment_check') THEN
        ALTER TABLE public.console_browser_sessions ADD CONSTRAINT console_totp_enrollment_check CHECK (
            totp_enrollment_attempts BETWEEN 0 AND 5 AND
            ((totp_enrollment_id_hash IS NULL AND totp_enrollment_seed IS NULL
              AND totp_enrollment_expires_at IS NULL AND totp_enrollment_attempts = 0)
             OR (totp_enrollment_id_hash IS NOT NULL AND length(totp_enrollment_id_hash) = 64 AND totp_enrollment_seed IS NOT NULL
                 AND totp_enrollment_expires_at IS NOT NULL))
        );
    END IF;
END;
$$;
