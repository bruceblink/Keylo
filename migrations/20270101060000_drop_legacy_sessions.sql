-- 旧会话表仅供历史接口使用。未过期的记录须先等待到期并核查旧实例。
DO $$
DECLARE
    active_count BIGINT;
BEGIN
    IF to_regclass('public.sessions') IS NULL THEN
        RETURN;
    END IF;
    PERFORM set_config('keylo.scope', 'global', true);
    PERFORM set_config('keylo.tenant_id', '', true);
    PERFORM set_config('lock_timeout', '5s', true);
    LOCK TABLE public.sessions IN ACCESS EXCLUSIVE MODE;
    SELECT count(*) INTO active_count FROM public.sessions WHERE expires_at > clock_timestamp();
    IF active_count > 0 THEN
        RAISE EXCEPTION 'unexpired legacy sessions: %; stop old instances and wait for expiry before retrying', active_count;
    END IF;
    -- 共享的 set_user_tenant_scope 仍由 OIDC 浏览器会话使用。
    DROP TABLE public.sessions;
END;
$$;
