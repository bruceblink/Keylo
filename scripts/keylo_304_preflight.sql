-- 仅供已安装平台管理员的 v3.0.3 数据库执行。连接前设置 keylo.preflight_expected_role。
-- 只读事务只输出聚合计数。失败时停止，不修改业务数据。
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '60s';
SET LOCAL keylo.scope = 'global';
SET LOCAL keylo.tenant_id = '';

DO $preflight$
BEGIN
    IF NULLIF(current_setting('keylo.preflight_expected_role', true), '') IS NULL
       OR current_user <> current_setting('keylo.preflight_expected_role', true)
       OR current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
        RAISE EXCEPTION 'preflight requires the expected migration role and global scope';
    END IF;
    IF EXISTS (
        SELECT 1 FROM unnest(ARRAY[
            'public._sqlx_migrations', 'public.sessions', 'public.refresh_tokens',
            'public.refresh_sessions', 'public.refresh_session_tokens', 'public.console_browser_sessions',
            'public.console_platform_audit_events', 'public.system_settings', 'public.user_roles',
            'public.principal_roles', 'public.principals', 'public.users', 'public.roles',
            'public.console_installation_platform_grants', 'public.role_change_history',
            'public.permission_change_history', 'public.resource_change_history',
            'public.console_platform_dictionaries', 'public.console_platform_dictionary_items',
            'public.console_organization_dictionaries', 'public.console_organization_dictionary_items'
        ]) AS required(name)
        LEFT JOIN pg_class c ON c.oid = to_regclass(required.name)
        WHERE c.oid IS NULL OR NOT pg_has_role(current_user, c.relowner, 'USAGE')
    ) OR NOT has_schema_privilege(current_user, 'public', 'CREATE') THEN
        RAISE EXCEPTION 'preflight requires the complete legacy schema and migration ownership';
    END IF;
    IF to_regclass('public.object_change_history') IS NOT NULL
       OR to_regclass('public.console_dictionaries') IS NOT NULL
       OR to_regclass('public.console_dictionary_items') IS NOT NULL THEN
        RAISE EXCEPTION 'preflight requires the unconverted legacy schema';
    END IF;
    IF (SELECT count(*) <> 157 OR max(version) IS DISTINCT FROM 20270101030000::bigint
               OR NOT coalesce(bool_and(success), false) FROM public._sqlx_migrations) THEN
        RAISE EXCEPTION 'preflight requires the successful v3.0.3 migration ledger';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.system_settings
        WHERE key = 'console.installation.completed' AND value = 'true'::jsonb) THEN
        RAISE EXCEPTION 'preflight requires an installed database';
    END IF;
END;
$preflight$;

DO $counts$
DECLARE
    totals jsonb;
BEGIN
WITH RECURSIVE effective(user_id, role_id) AS (
    SELECT user_id, role_id FROM public.user_roles
    UNION
    SELECT p.ref_id, pr.role_id FROM public.principal_roles pr
    JOIN public.principals p ON p.id = pr.principal_id AND p.principal_type = 'user'
    UNION
    SELECT e.user_id, i.parent_role_id FROM effective e
    JOIN public.role_inheritances i ON i.child_role_id = e.role_id AND i.scope = 'platform'
), usable_users AS (
    SELECT u.id FROM public.users u
    JOIN public.principals p ON p.principal_type = 'user' AND p.ref_id = u.id AND p.active
    WHERE u.active AND NOT u.password_change_required
      AND u.password_hash ~ '^[$]2[abxy][$](0[4-9]|[12][0-9]|3[01])[$][./A-Za-z0-9]{53}$'
      AND EXISTS (SELECT 1 FROM public.mfa_totp_credentials m WHERE m.user_id = u.id AND m.enabled_at IS NOT NULL)
), platform_admins AS (
    SELECT DISTINCT u.id FROM usable_users u JOIN public.users a ON a.id = u.id
    JOIN effective e ON e.user_id = u.id JOIN public.roles r ON r.id = e.role_id
    WHERE a.user_class = 'internal_employee' AND r.scope = 'platform'
      AND r.name IN ('super_admin', 'admin', 'keylo_console_platform_admin')
), organization_admins AS (
    SELECT DISTINCT u.id FROM usable_users u JOIN public.principals p ON p.ref_id = u.id AND p.principal_type = 'user'
    JOIN public.organization_memberships m ON m.principal_id = p.id AND m.status = 'active'
    JOIN public.organizations o ON o.id = m.organization_id AND o.status = 'active'
    JOIN public.tenants t ON t.id = o.tenant_id AND t.status = 'active'
    JOIN public.organization_role_bindings b ON b.principal_id = p.id AND b.organization_id = o.id
    JOIN public.roles r ON r.id = b.role_id AND r.scope = b.scope
    JOIN public.users a ON a.id = u.id
    WHERE r.id = 'keylo-console-org-admin' AND r.system AND r.organization_role_status = 'active'
      AND (a.user_class = 'internal_employee' OR (a.user_class = 'external_customer' AND o.kind = 'customer'))
), counts AS (
    SELECT
      (SELECT count(*) FROM public.sessions WHERE expires_at > clock_timestamp()) AS active_legacy_sessions,
      (SELECT count(*) FROM public.refresh_tokens old WHERE NOT old.revoked AND old.revoked_at IS NULL
       AND old.expires_at > clock_timestamp() AND NOT EXISTS (
         SELECT 1 FROM public.refresh_session_tokens token JOIN public.refresh_sessions s ON s.id = token.session_id
         JOIN public.principals p ON p.id = s.principal_id WHERE token.token_id = old.id
           AND token.token_hash = old.token_hash AND s.client_id = old.client_id AND s.organization_id IS NULL
           AND s.tenant_id IS NULL AND p.principal_type = 'client' AND p.ref_id = old.client_id
       )) AS unmatched_refresh_tokens,
      (SELECT count(*) FROM public.refresh_tokens old JOIN public.refresh_session_tokens token ON token.token_hash = old.token_hash
       JOIN public.refresh_sessions s ON s.id = token.session_id
       WHERE (old.revoked OR old.revoked_at IS NOT NULL OR old.expires_at <= clock_timestamp())
         AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp()) AS conflicting_refresh_tokens,
      (SELECT count(*) FROM public.user_roles ur LEFT JOIN public.users u ON u.id = ur.user_id
       LEFT JOIN public.principals p ON p.principal_type = 'user' AND p.ref_id = ur.user_id
       LEFT JOIN public.roles r ON r.id = ur.role_id WHERE u.id IS NULL OR p.id IS NULL OR r.id IS NULL
         OR r.scope <> 'platform' OR r.assignable_to NOT IN ('user', 'all')
         OR (u.user_class <> 'internal_employee' AND r.name <> 'ordinary_user')) AS invalid_user_roles,
      (SELECT count(*) FROM public.principal_roles pr JOIN public.principals p ON p.id = pr.principal_id
       LEFT JOIN public.roles r ON r.id = pr.role_id LEFT JOIN public.users u ON p.principal_type = 'user' AND u.id = p.ref_id
       WHERE r.id IS NULL OR r.scope <> 'platform' OR r.assignable_to NOT IN ('all', p.principal_type)
         OR (p.principal_type = 'user' AND (u.id IS NULL OR (u.user_class <> 'internal_employee' AND r.name <> 'ordinary_user')
           OR NOT EXISTS (SELECT 1 FROM public.user_roles ur WHERE ur.user_id = p.ref_id AND ur.role_id = pr.role_id)))) AS conflicting_principal_roles,
      (SELECT count(*) FROM public.user_roles ur JOIN public.users u ON u.id = ur.user_id
       JOIN public.principals p ON p.principal_type = 'user' AND p.ref_id = u.id
       WHERE u.user_class <> 'internal_employee' AND NOT EXISTS (
         SELECT 1 FROM public.principal_roles pr WHERE pr.principal_id = p.id AND pr.role_id = ur.role_id
       )) AS unverified_external_roles,
      (SELECT count(*) FROM public.console_installation_platform_grants g JOIN public.users u ON u.id = g.user_id
       JOIN public.permissions p ON p.id = g.permission_id WHERE u.user_class <> 'internal_employee'
         OR p.name NOT IN ('platform.identity_sources.write', 'platform.private_ca.trust_domains.write',
            'platform.private_ca.profiles.write', 'platform.workload_identities.write')
         OR NOT EXISTS (SELECT 1 FROM public.user_roles ur WHERE ur.user_id = u.id AND ur.role_id = 'keylo-console-platform-admin')) AS invalid_installation_grants,
      (SELECT count(*) FROM public.user_roles ur WHERE NOT EXISTS (
         SELECT 1 FROM public.principals p JOIN public.principal_roles pr ON pr.principal_id = p.id
         WHERE p.principal_type = 'user' AND p.ref_id = ur.user_id AND pr.role_id = ur.role_id
       )) AS legacy_roles_to_copy,
      (SELECT count(*) FROM platform_admins) AS platform_admins_with_totp,
      (SELECT count(*) FROM organization_admins) AS organization_admins_with_totp,
      (SELECT count(*) FROM public._sqlx_migrations) AS applied_migrations
)
SELECT jsonb_build_object(
    'active_legacy_sessions', active_legacy_sessions, 'unmatched_refresh_tokens', unmatched_refresh_tokens,
    'conflicting_refresh_tokens', conflicting_refresh_tokens, 'invalid_user_roles', invalid_user_roles,
    'conflicting_principal_roles', conflicting_principal_roles, 'unverified_external_roles', unverified_external_roles,
    'invalid_installation_grants', invalid_installation_grants, 'legacy_roles_to_copy', legacy_roles_to_copy,
    'platform_admins_with_totp', platform_admins_with_totp, 'organization_admins_with_totp', organization_admins_with_totp,
    'applied_migrations', applied_migrations
) INTO totals FROM counts;
    IF (totals->>'active_legacy_sessions')::bigint > 0
       OR (totals->>'unmatched_refresh_tokens')::bigint > 0
       OR (totals->>'conflicting_refresh_tokens')::bigint > 0
       OR (totals->>'invalid_user_roles')::bigint > 0
       OR (totals->>'conflicting_principal_roles')::bigint > 0
       OR (totals->>'unverified_external_roles')::bigint > 0
       OR (totals->>'invalid_installation_grants')::bigint > 0
       OR (totals->>'platform_admins_with_totp')::bigint = 0 THEN
        RAISE EXCEPTION 'preflight blocked; aggregate counts: %', totals;
    END IF;
    PERFORM set_config('keylo.preflight_counts', totals::text, true);
END;
$counts$;

SELECT current_setting('keylo.preflight_counts')::jsonb AS aggregate_counts;

ROLLBACK;
