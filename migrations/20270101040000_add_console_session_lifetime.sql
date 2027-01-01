-- 会话时限在登录时固定，组织切换保留原时限和登录标识。
INSERT INTO system_settings (key, value) VALUES (
    'console.session.security_policy',
    '{"admin_idle_minutes":15,"admin_absolute_minutes":480,"user_idle_minutes":30,"user_absolute_minutes":1440,"version":1}'::jsonb
) ON CONFLICT (key) DO NOTHING;

ALTER TABLE console_browser_sessions
    ADD COLUMN IF NOT EXISTS idle_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS idle_timeout_seconds BIGINT,
    ADD COLUMN IF NOT EXISTS login_session_id TEXT;

-- 旧会话以前只有绝对截止时间。保留该上界，从升级时开始计算空闲时限。
-- 已过期的会话仍然过期，管理员判定与登录时的平台角色继承规则一致。
WITH RECURSIVE platform_roles(user_id, id) AS (
    SELECT user_id, role_id FROM user_roles
    UNION
    SELECT p.user_id, i.parent_role_id FROM platform_roles p
    JOIN role_inheritances i ON i.child_role_id = p.id WHERE i.scope = 'platform'
), limits AS (
    SELECT s.id, CASE WHEN (u.user_class = 'internal_employee' AND EXISTS (
        SELECT 1 FROM platform_roles p JOIN roles r ON r.id = p.id
        WHERE p.user_id = u.id AND r.scope = 'platform'
          AND r.name IN ('super_admin', 'admin', 'keylo_console_platform_admin')
    )) OR EXISTS (
        SELECT 1 FROM organization_role_bindings b
        JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
        JOIN organization_memberships m ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
        JOIN organizations o ON o.id = b.organization_id JOIN tenants t ON t.id = o.tenant_id
        JOIN principals p ON p.id = b.principal_id AND p.principal_type = 'user' AND p.active
        WHERE p.ref_id = u.id AND u.active AND b.scope = 'organization'
          AND r.id = 'keylo-console-org-admin' AND r.name = 'organization_admin' AND r.system
          AND r.owner_organization_id IS NULL AND r.assignable_to = 'user'
          AND r.organization_role_status = 'active' AND m.status = 'active'
          AND o.status = 'active' AND t.status = 'active'
          AND (u.user_class = 'internal_employee' OR (u.user_class = 'external_customer' AND o.kind = 'customer'))
    ) THEN 900::bigint ELSE 1800::bigint END AS seconds
    FROM console_browser_sessions s JOIN users u ON u.id = s.user_id
    WHERE s.idle_timeout_seconds IS NULL
)
UPDATE console_browser_sessions s SET idle_timeout_seconds = limits.seconds
FROM limits WHERE s.id = limits.id AND s.idle_timeout_seconds IS NULL;

UPDATE console_browser_sessions SET
    idle_expires_at = LEAST(expires_at, statement_timestamp() + idle_timeout_seconds * INTERVAL '1 second')
WHERE idle_expires_at IS NULL;
UPDATE console_browser_sessions SET login_session_id = id WHERE login_session_id IS NULL;

ALTER TABLE console_browser_sessions
    ALTER COLUMN idle_expires_at SET NOT NULL,
    ALTER COLUMN idle_timeout_seconds SET NOT NULL,
    ALTER COLUMN login_session_id SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_browser_sessions'::regclass
                   AND conname = 'console_browser_session_lifetime_check') THEN
        ALTER TABLE console_browser_sessions ADD CONSTRAINT console_browser_session_lifetime_check
            CHECK (idle_timeout_seconds BETWEEN 300 AND 7200 AND idle_expires_at <= expires_at
                   AND length(login_session_id) > 0);
    END IF;
END;
$$;
