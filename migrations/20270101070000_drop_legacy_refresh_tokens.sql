-- 仅退役已过期或已由完整刷新会话链接管的旧记录。禁止从旧记录重建会话。
DO $$
DECLARE
    unmatched_count BIGINT;
    conflicting_count BIGINT;
BEGIN
    IF to_regclass('public.refresh_tokens') IS NULL THEN
        RETURN;
    END IF;
    PERFORM set_config('keylo.scope', 'global', true);
    PERFORM set_config('keylo.tenant_id', '', true);
    PERFORM set_config('lock_timeout', '5s', true);
    LOCK TABLE public.refresh_tokens IN ACCESS EXCLUSIVE MODE;
    -- 避免检查期间令牌轮换、撤销或创建会话改变核对结果。
    LOCK TABLE public.refresh_sessions, public.refresh_session_tokens IN SHARE MODE;

    SELECT count(*) INTO unmatched_count
    FROM public.refresh_tokens old
    WHERE NOT old.revoked AND old.revoked_at IS NULL AND old.expires_at > clock_timestamp()
      AND NOT EXISTS (
          SELECT 1 FROM public.refresh_session_tokens token
          JOIN public.refresh_sessions session ON session.id = token.session_id
          JOIN public.principals principal ON principal.id = session.principal_id
          WHERE token.token_id = old.id AND token.token_hash = old.token_hash
            AND session.client_id = old.client_id AND session.organization_id IS NULL
            AND session.tenant_id IS NULL AND principal.principal_type = 'client'
            AND principal.ref_id = old.client_id
      );
    IF unmatched_count > 0 THEN
        RAISE EXCEPTION 'unmatched active legacy refresh tokens: %; stop old instances and wait for expiry before retrying', unmatched_count;
    END IF;

    -- 旧副本已撤销或过期而新链仍可消费时，先由管理员核查并撤销对应新会话。
    SELECT count(*) INTO conflicting_count
    FROM public.refresh_tokens old
    JOIN public.refresh_session_tokens token ON token.token_hash = old.token_hash
    JOIN public.refresh_sessions session ON session.id = token.session_id
    WHERE (old.revoked OR old.revoked_at IS NOT NULL OR old.expires_at <= clock_timestamp())
      AND session.revoked_at IS NULL AND session.expires_at > clock_timestamp();
    IF conflicting_count > 0 THEN
        RAISE EXCEPTION 'revoked legacy refresh tokens still active in current sessions: %; revoke matching current sessions before retrying', conflicting_count;
    END IF;
    DROP TABLE public.refresh_tokens;
END;
$$;
