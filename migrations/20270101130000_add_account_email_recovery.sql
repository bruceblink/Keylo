-- 先检查规范化冲突。升级不合并账号，也不推断历史邮件验证证据。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.users GROUP BY lower(btrim(email)) HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'normalized user email collision; resolve accounts before migration'
            USING ERRCODE = '23505';
    END IF;
END;
$$;
CREATE UNIQUE INDEX IF NOT EXISTS users_normalized_email_unique ON public.users (lower(btrim(email)));

ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS email_version BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS recovery_email_verified_version BIGINT,
    ADD COLUMN IF NOT EXISTS recovery_email_verified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS recovery_email_verification_method TEXT;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.users'::regclass
                   AND conname = 'users_recovery_email_evidence_check') THEN
        ALTER TABLE public.users ADD CONSTRAINT users_recovery_email_evidence_check CHECK (
            email_version >= 0 AND (
                (recovery_email_verified_version IS NULL AND recovery_email_verified_at IS NULL
                 AND recovery_email_verification_method IS NULL)
                OR (recovery_email_verified_version IS NOT NULL AND recovery_email_verified_at IS NOT NULL
                    AND recovery_email_verification_method IS NOT NULL
                    AND recovery_email_verified_version = email_version
                    AND recovery_email_verification_method = 'email_link')
            )
        );
    END IF;
END;
$$;

CREATE TABLE IF NOT EXISTS public.account_email_requests (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    email_version BIGINT NOT NULL CHECK (email_version >= 0),
    credential_version BIGINT NOT NULL CHECK (credential_version >= 0),
    session_id TEXT REFERENCES public.console_browser_sessions(id) ON DELETE SET NULL,
    reauth_expires_at TIMESTAMPTZ NOT NULL,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'replaced', 'cancelled', 'completed')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    UNIQUE (id, user_id),
    CHECK ((status = 'pending' AND completed_at IS NULL) OR (status <> 'pending' AND completed_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS account_email_one_pending ON public.account_email_requests(user_id)
    WHERE status = 'pending';
ALTER TABLE public.email_verification_tokens
    ADD COLUMN IF NOT EXISTS email_version BIGINT,
    ADD COLUMN IF NOT EXISTS request_id TEXT,
    ADD COLUMN IF NOT EXISTS request_version BIGINT;
ALTER TABLE public.password_reset_tokens ADD COLUMN IF NOT EXISTS email_version BIGINT;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.email_verification_tokens'::regclass
                   AND conname = 'email_verification_request_fk') THEN
        ALTER TABLE public.email_verification_tokens ADD CONSTRAINT email_verification_request_fk
            FOREIGN KEY (request_id, user_id) REFERENCES public.account_email_requests(id, user_id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.email_verification_tokens'::regclass
                   AND conname = 'email_verification_request_version_check') THEN
        ALTER TABLE public.email_verification_tokens ADD CONSTRAINT email_verification_request_version_check
            CHECK ((request_id IS NULL AND request_version IS NULL)
                OR (request_id IS NOT NULL AND request_version > 0 AND email_version IS NOT NULL));
    END IF;
END;
$$;

-- 邮件凭据按本人或全局服务范围访问，组织管理员无法查询其他人的恢复数据。
ALTER TABLE public.account_email_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.account_email_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE public.email_verification_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.email_verification_tokens FORCE ROW LEVEL SECURITY;
ALTER TABLE public.password_reset_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.password_reset_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS account_email_scope ON public.account_email_requests;
CREATE POLICY account_email_scope ON public.account_email_requests
    USING (current_setting('keylo.scope', true) = 'global' OR
        (current_setting('keylo.scope', true) = 'self' AND user_id = NULLIF(current_setting('keylo.user_id', true), '')))
    WITH CHECK (current_setting('keylo.scope', true) = 'global' OR
        (current_setting('keylo.scope', true) = 'self' AND user_id = NULLIF(current_setting('keylo.user_id', true), '')));
DROP POLICY IF EXISTS email_verification_scope ON public.email_verification_tokens;
CREATE POLICY email_verification_scope ON public.email_verification_tokens
    USING (current_setting('keylo.scope', true) = 'global' OR
        (current_setting('keylo.scope', true) = 'self' AND user_id = NULLIF(current_setting('keylo.user_id', true), '')))
    WITH CHECK (current_setting('keylo.scope', true) = 'global' OR
        (current_setting('keylo.scope', true) = 'self' AND user_id = NULLIF(current_setting('keylo.user_id', true), '')));
DROP POLICY IF EXISTS password_reset_scope ON public.password_reset_tokens;
CREATE POLICY password_reset_scope ON public.password_reset_tokens
    USING (current_setting('keylo.scope', true) = 'global' OR
        (current_setting('keylo.scope', true) = 'self' AND user_id = NULLIF(current_setting('keylo.user_id', true), '')))
    WITH CHECK (current_setting('keylo.scope', true) = 'global' OR
        (current_setting('keylo.scope', true) = 'self' AND user_id = NULLIF(current_setting('keylo.user_id', true), '')));

-- 所有写入入口均遵守地址与密码版本规则，包括旧管理接口和批量导入。
CREATE OR REPLACE FUNCTION public.keylo_account_credential_versions()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.email IS DISTINCT FROM OLD.email THEN
        NEW.email_version := OLD.email_version + 1;
        NEW.email_verified := FALSE;
        NEW.recovery_email_verified_version := NULL;
        NEW.recovery_email_verified_at := NULL;
        NEW.recovery_email_verification_method := NULL;
    ELSE
        NEW.email_version := OLD.email_version;
        IF OLD.email_verified AND NOT NEW.email_verified THEN
            NEW.recovery_email_verified_version := NULL;
            NEW.recovery_email_verified_at := NULL;
            NEW.recovery_email_verification_method := NULL;
        END IF;
    END IF;
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        NEW.credential_version := OLD.credential_version + 1;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_keylo_account_credential_versions ON public.users;
CREATE TRIGGER trg_keylo_account_credential_versions BEFORE UPDATE OF email, email_verified, password_hash ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.keylo_account_credential_versions();

CREATE OR REPLACE FUNCTION public.keylo_invalidate_account_email_proofs()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE previous_scope TEXT;
BEGIN
    IF NEW.email IS NOT DISTINCT FROM OLD.email AND NEW.password_hash IS NOT DISTINCT FROM OLD.password_hash
       AND NOT (OLD.email_verified AND NOT NEW.email_verified)
       AND NOT (OLD.active AND NOT NEW.active) THEN
        RETURN NEW;
    END IF;
    -- 旧管理入口可能处于租户范围。仅在本触发器内使用全局范围撤销本人凭据，随后恢复。
    previous_scope := current_setting('keylo.scope', true);
    PERFORM set_config('keylo.scope', 'global', true);
    UPDATE public.email_verification_tokens SET revoked_at = NOW()
        WHERE user_id = NEW.id AND consumed_at IS NULL AND revoked_at IS NULL;
    UPDATE public.password_reset_tokens SET revoked_at = NOW()
        WHERE user_id = NEW.id AND consumed_at IS NULL AND revoked_at IS NULL;
    UPDATE public.account_email_requests SET status = 'replaced', completed_at = NOW()
        WHERE user_id = NEW.id AND status = 'pending';
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        DELETE FROM public.mfa_recent_verifications WHERE user_id = NEW.id;
        DELETE FROM public.console_totp_rebindings WHERE user_id = NEW.id;
        DELETE FROM public.console_step_up_proofs WHERE user_id = NEW.id;
        DELETE FROM public.console_browser_verifications WHERE user_id = NEW.id;
        DELETE FROM public.oidc_authorization_codes WHERE user_id = NEW.id AND consumed_at IS NULL;
        DELETE FROM public.console_browser_sessions WHERE user_id = NEW.id;
    END IF;
    PERFORM set_config('keylo.scope', COALESCE(previous_scope, ''), true);
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_keylo_invalidate_account_email_proofs ON public.users;
CREATE TRIGGER trg_keylo_invalidate_account_email_proofs AFTER UPDATE OF email, email_verified, password_hash, active ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.keylo_invalidate_account_email_proofs();
