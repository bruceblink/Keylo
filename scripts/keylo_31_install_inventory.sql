-- 仅在显式只读事务运行。调用方设置 keylo.preflight_expected_role，结束后回滚。
-- 只列当前管理角色与客户组织的重叠，不用于自动授权或撤权。
DO $guard$
BEGIN
    IF current_setting('transaction_read_only') <> 'on'
       OR current_user IS DISTINCT FROM current_setting('keylo.preflight_expected_role', true)
       OR NOT pg_has_role(current_user, (SELECT relowner FROM pg_class
                                        WHERE oid = 'public.principals'::regclass), 'USAGE') THEN
        RAISE EXCEPTION 'inventory requires a read-only transaction and expected schema owner';
    END IF;
END;
$guard$;
SET LOCAL statement_timeout = '60s';
SET LOCAL lock_timeout = '3s';
SET LOCAL keylo.scope = 'global';
SET LOCAL keylo.tenant_id = '';

-- 保留直接绑定的来源角色。UNION 去重并终止多路径和回环。
WITH RECURSIVE effective(principal_id, source_id, role_id) AS (
    SELECT b.principal_id, b.role_id, b.role_id
    FROM public.principal_roles b JOIN public.roles r ON r.id = b.role_id
    WHERE r.scope = 'platform'
    UNION
    SELECT e.principal_id, e.source_id, i.parent_role_id
    FROM effective e JOIN public.role_inheritances i ON i.child_role_id = e.role_id
    WHERE i.scope = 'platform'
), admins AS (
    SELECT e.principal_id,
           array_agg(DISTINCT e.source_id ORDER BY e.source_id) AS platform_sources,
           array_agg(DISTINCT r.name ORDER BY r.name) AS effective_admin_roles
    FROM effective e JOIN public.roles r ON r.id = e.role_id
    WHERE r.scope = 'platform' AND r.name IN ('super_admin', 'admin', 'keylo_console_platform_admin')
    GROUP BY e.principal_id
), accounts AS (
    SELECT p.id AS principal_id, u.id AS user_id, u.user_class,
           coalesce(p.active AND u.active AND NOT u.password_change_required
               AND u.password_hash ~ '^[$]2[abxy][$](0[4-9]|[12][0-9]|3[01])[$][./A-Za-z0-9]{53}$'
               AND EXISTS (SELECT 1 FROM public.mfa_totp_credentials c
                           WHERE c.user_id = u.id AND c.enabled_at IS NOT NULL), false) AS login_candidate
    FROM public.principals p JOIN public.users u ON u.id = p.ref_id
    WHERE p.principal_type = 'user'
), customers AS (
    SELECT m.principal_id, o.tenant_id, m.organization_id, m.status AS membership_status,
           m.management_role, o.status AS organization_status, t.status AS tenant_status,
           EXISTS (SELECT 1 FROM public.organization_role_bindings b
                   JOIN public.roles r ON r.id = b.role_id AND r.scope = b.scope
                   WHERE b.organization_id = m.organization_id AND b.principal_id = m.principal_id
                     AND r.id = 'keylo-console-org-admin' AND r.system
                     AND r.organization_role_status = 'active' AND r.assignable_to = 'user') AS console_admin
    FROM public.organization_memberships m
    JOIN public.organizations o ON o.id = m.organization_id
    JOIN public.tenants t ON t.id = o.tenant_id
    WHERE o.kind = 'customer'
), candidates AS (
    SELECT c.organization_id, count(DISTINCT a.user_id) AS total
    FROM customers c JOIN accounts a USING (principal_id)
    WHERE c.membership_status = 'active' AND c.organization_status = 'active'
      AND c.tenant_status = 'active' AND c.console_admin
      AND a.user_class = 'external_customer' AND a.login_candidate
      AND NOT EXISTS (SELECT 1 FROM admins d WHERE d.principal_id = a.principal_id)
      AND NOT EXISTS (SELECT 1 FROM public.platform_account_markers m WHERE m.user_id = a.user_id)
      AND NOT EXISTS (SELECT 1 FROM public.account_scope_claims scope_claim
                      WHERE scope_claim.user_id = a.user_id AND scope_claim.account_scope = 'platform')
    GROUP BY c.organization_id
)
SELECT to_jsonb(report) AS inventory
FROM (
    SELECT a.user_id, a.principal_id, d.platform_sources, d.effective_admin_roles,
           a.user_class = 'internal_employee' AND a.login_candidate AS platform_login_candidate,
           c.tenant_id, c.organization_id, c.membership_status, c.management_role,
           c.console_admin, c.organization_status, c.tenant_status,
           CASE WHEN c.organization_id IS NOT NULL THEN coalesce(n.total, 0) END AS independent_admin_candidates
    FROM admins d JOIN accounts a USING (principal_id)
    LEFT JOIN customers c USING (principal_id)
    LEFT JOIN candidates n ON n.organization_id = c.organization_id
) report
ORDER BY report.principal_id, report.organization_id;
