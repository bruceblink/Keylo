-- 用户凭据版本使已签发的原生访问令牌在因子变更后立即失效。
ALTER TABLE public.users ADD COLUMN IF NOT EXISTS credential_version BIGINT NOT NULL DEFAULT 0;
-- 已绑定验证器的旧原生令牌无法证明登录时使用了第二因素。
UPDATE public.users SET credential_version = 1
WHERE credential_version = 0 AND EXISTS (
    SELECT 1 FROM public.mfa_totp_credentials c WHERE c.user_id = users.id AND c.enabled_at IS NOT NULL
);
UPDATE public.refresh_sessions s SET revoked_at = NOW(), revoke_reason = 'totp_credential_upgrade'
WHERE s.revoked_at IS NULL AND s.principal_id IN (
    SELECT p.id FROM public.principals p JOIN public.mfa_totp_credentials c ON c.user_id = p.ref_id
    WHERE p.principal_type = 'user' AND c.enabled_at IS NOT NULL
);

CREATE TABLE IF NOT EXISTS public.console_totp_rebindings (
    user_id TEXT PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
    enrollment_hash TEXT NOT NULL UNIQUE,
    browser_hash TEXT NOT NULL,
    credential_version BIGINT NOT NULL,
    encrypted_seed TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0 AND attempts <= 5)
);

-- 换绑属于账号自身的操作，仅允许全局服务上下文访问。
ALTER TABLE public.console_totp_rebindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.console_totp_rebindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS keylo_scope_isolation ON public.console_totp_rebindings;
CREATE POLICY keylo_scope_isolation ON public.console_totp_rebindings
    USING (current_setting('keylo.scope', true) = 'global')
    WITH CHECK (current_setting('keylo.scope', true) = 'global');

CREATE TABLE IF NOT EXISTS public.console_account_security_notifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'totp_enabled', 'totp_disabled', 'totp_rebound', 'recovery_codes_replaced'
    )),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_console_account_security_notifications_user
    ON public.console_account_security_notifications (user_id, created_at DESC, id);
ALTER TABLE public.console_account_security_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.console_account_security_notifications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS account_security_read ON public.console_account_security_notifications;
CREATE POLICY account_security_read ON public.console_account_security_notifications FOR SELECT
    USING (current_setting('keylo.scope', true) = 'global'
        OR (current_setting('keylo.scope', true) = 'self'
            AND user_id = NULLIF(current_setting('keylo.user_id', true), '')));
DROP POLICY IF EXISTS account_security_insert ON public.console_account_security_notifications;
CREATE POLICY account_security_insert ON public.console_account_security_notifications FOR INSERT
    WITH CHECK (current_setting('keylo.scope', true) = 'global');

CREATE OR REPLACE FUNCTION public.keylo_increment_totp_credential_version()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    affected_user TEXT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.enabled_at IS NULL THEN RETURN NEW; END IF;
        affected_user := NEW.user_id;
    ELSIF TG_OP = 'DELETE' THEN
        IF OLD.enabled_at IS NULL THEN RETURN OLD; END IF;
        affected_user := OLD.user_id;
    ELSE
        IF NEW.enabled_at IS NOT DISTINCT FROM OLD.enabled_at
           AND NEW.encrypted_seed IS NOT DISTINCT FROM OLD.encrypted_seed THEN RETURN NEW; END IF;
        IF NEW.enabled_at IS NULL AND OLD.enabled_at IS NULL THEN RETURN NEW; END IF;
        affected_user := NEW.user_id;
    END IF;
    UPDATE public.users SET credential_version = credential_version + 1 WHERE id = affected_user;
    UPDATE public.refresh_sessions s SET revoked_at = NOW(), revoke_reason = 'totp_changed'
    WHERE s.revoked_at IS NULL AND s.principal_id IN (
        SELECT id FROM public.principals WHERE principal_type = 'user' AND ref_id = affected_user
    );
    UPDATE public.oidc_browser_sessions SET revoked_at = NOW()
    WHERE user_id = affected_user AND revoked_at IS NULL;
    DELETE FROM public.oidc_authorization_codes WHERE user_id = affected_user AND consumed_at IS NULL;
    DELETE FROM public.mfa_recent_verifications WHERE user_id = affected_user;
    DELETE FROM public.console_totp_rebindings WHERE user_id = affected_user;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_totp_credential_version ON public.mfa_totp_credentials;
CREATE TRIGGER trg_totp_credential_version
AFTER INSERT OR DELETE OR UPDATE OF enabled_at, encrypted_seed ON public.mfa_totp_credentials
FOR EACH ROW EXECUTE FUNCTION public.keylo_increment_totp_credential_version();

-- 登录属于账号级事件。多租户账号的全局登录审计保留 actor，不能归入任一租户。
CREATE OR REPLACE FUNCTION public.set_audit_actor_tenant_scope()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    expected_tenant_id TEXT;
    tenant_count INTEGER;
    current_tenant_id TEXT;
BEGIN
    IF NEW.actor IS NULL THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'audit without an actor cannot carry a Tenant scope' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    SELECT COUNT(DISTINCT organization.tenant_id)::INTEGER, MIN(organization.tenant_id)
    INTO tenant_count, expected_tenant_id
    FROM principals AS principal
    INNER JOIN organization_memberships AS membership
        ON membership.principal_id = principal.id AND membership.status = 'active'
    INNER JOIN organizations AS organization
        ON organization.id = membership.organization_id AND organization.status = 'active'
    WHERE principal.id = NEW.actor OR principal.subject = NEW.actor OR principal.ref_id = NEW.actor;
    IF tenant_count > 1 THEN
        IF NEW.event_type IN ('auth.login.recheck', 'auth.token.success')
           AND current_setting('keylo.scope', true) = 'global'
           AND NEW.tenant_id IS NULL THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'audit actor has ambiguous active Tenant membership' USING ERRCODE = '23514';
    END IF;
    IF tenant_count = 0 THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'unknown or platform audit actor cannot carry a Tenant scope' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    current_tenant_id := NULLIF(current_setting('keylo.tenant_id', true), '');
    IF current_tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'audit write requires the verified Tenant context' USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'audit actor and Tenant scopes do not match' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
