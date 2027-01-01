-- 将平台角色统一到主体绑定。迁移期间锁住相关写入，异常时整笔回滚。
DO $migration$
BEGIN
    IF to_regclass('public.user_roles') IS NULL THEN
        IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'public.principal_roles'::regclass
                   AND tgname = 'keylo_console_remove_installation_grants' AND NOT tgisinternal)
           AND EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'public.principals'::regclass
                   AND tgname = 'keylo_console_remove_principal_grants' AND NOT tgisinternal) THEN
            RETURN;
        END IF;
        RAISE EXCEPTION 'legacy role table missing before migration completed';
    END IF;
    PERFORM set_config('lock_timeout', '5s', true);
    LOCK TABLE user_roles, principal_roles, principals, users, roles,
        console_installation_platform_grants IN ACCESS EXCLUSIVE MODE;

    -- 用户绑定必须能映射到唯一的用户主体，并符合平台角色和账号类别要求。
    IF EXISTS (
        SELECT 1 FROM user_roles ur
        LEFT JOIN users u ON u.id = ur.user_id
        LEFT JOIN principals p ON p.principal_type = 'user' AND p.ref_id = ur.user_id
        LEFT JOIN roles r ON r.id = ur.role_id
        WHERE u.id IS NULL OR p.id IS NULL OR r.id IS NULL OR r.scope <> 'platform'
           OR r.assignable_to NOT IN ('user', 'all')
           OR (u.user_class <> 'internal_employee' AND r.name <> 'ordinary_user')
    ) THEN
        RAISE EXCEPTION 'invalid legacy user role mapping';
    END IF;

    -- 主体绑定不能扩大用户权限。仅旧表存在且符合上述规则的内部用户绑定可以回填。
    IF EXISTS (
        SELECT 1 FROM principal_roles pr JOIN principals p ON p.id = pr.principal_id
        LEFT JOIN roles r ON r.id = pr.role_id LEFT JOIN users u ON p.principal_type = 'user' AND u.id = p.ref_id
        WHERE r.id IS NULL OR r.scope <> 'platform' OR r.assignable_to NOT IN ('all', p.principal_type)
           OR (p.principal_type = 'user' AND (u.id IS NULL
               OR (u.user_class <> 'internal_employee' AND r.name <> 'ordinary_user')
               OR NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = p.ref_id AND ur.role_id = pr.role_id)))
    ) THEN
        RAISE EXCEPTION 'conflicting principal role bindings';
    END IF;

    IF EXISTS (
        SELECT 1 FROM user_roles ur JOIN users u ON u.id = ur.user_id
        JOIN principals p ON p.principal_type = 'user' AND p.ref_id = u.id
        WHERE u.user_class <> 'internal_employee' AND NOT EXISTS (
            SELECT 1 FROM principal_roles pr WHERE pr.principal_id = p.id AND pr.role_id = ur.role_id)
    ) THEN
        RAISE EXCEPTION 'unverified external user role binding';
    END IF;

    -- 已保存的安装授权由原写入触发器验证。审计可能已按保留策略清理。
    IF EXISTS (
        SELECT 1 FROM console_installation_platform_grants g
        JOIN users u ON u.id = g.user_id JOIN permissions perm ON perm.id = g.permission_id
        WHERE u.user_class <> 'internal_employee'
           OR perm.name NOT IN ('platform.identity_sources.write', 'platform.private_ca.trust_domains.write',
                'platform.private_ca.profiles.write', 'platform.workload_identities.write')
           OR NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = u.id AND ur.role_id = 'keylo-console-platform-admin')
    ) THEN
        RAISE EXCEPTION 'unverified installation grants';
    END IF;

INSERT INTO principal_roles (principal_id, role_id, assigned_at)
SELECT p.id, ur.role_id, ur.assigned_at FROM user_roles ur
JOIN principals p ON p.principal_type = 'user' AND p.ref_id = ur.user_id
ON CONFLICT (principal_id, role_id) DO NOTHING;

-- 平台主体绑定拒绝组织角色及不适用于该主体类型的角色。
CREATE OR REPLACE FUNCTION public.keylo_check_platform_role_owner()
RETURNS trigger LANGUAGE plpgsql AS $function$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.roles r JOIN public.principals p ON p.id = NEW.principal_id
        WHERE r.id = NEW.role_id AND (r.scope <> 'platform' OR r.owner_organization_id IS NOT NULL
            OR r.assignable_to NOT IN ('all', p.principal_type))
    ) THEN
        RAISE EXCEPTION 'role is incompatible with platform principal binding' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$function$;

-- 安装者授权仍要求唯一安装审计和当前直接绑定的内置平台角色。
CREATE OR REPLACE FUNCTION public.keylo_console_installation_platform_founder()
RETURNS TEXT LANGUAGE sql STABLE AS $function$
    SELECT u.id FROM public.audit_logs a
    JOIN public.principals p ON p.id = a.actor AND p.principal_type = 'user' AND p.active
    JOIN public.users u ON u.id = p.ref_id AND u.user_class = 'internal_employee' AND u.active
    JOIN public.principal_roles pr ON pr.principal_id = p.id AND pr.role_id = 'keylo-console-platform-admin'
    JOIN public.roles r ON r.id = pr.role_id AND r.name = 'keylo_console_platform_admin'
        AND r.scope = 'platform' AND r.assignable_to = 'user' AND r.system
    WHERE a.event_type = 'console.installation'
      AND (SELECT count(*) FROM public.audit_logs WHERE event_type = 'console.installation') = 1
      AND EXISTS (SELECT 1 FROM public.system_settings
                  WHERE key = 'console.installation.completed' AND value = 'true'::jsonb)
$function$;

DROP TRIGGER IF EXISTS keylo_console_remove_installation_grants ON user_roles;
DROP TRIGGER IF EXISTS keylo_console_remove_installation_grants ON principal_roles;
CREATE OR REPLACE FUNCTION public.keylo_console_remove_installation_grants()
RETURNS trigger LANGUAGE plpgsql AS $function$
BEGIN
    IF OLD.role_id = 'keylo-console-platform-admin' AND
       (TG_OP = 'DELETE' OR NEW.role_id IS DISTINCT FROM OLD.role_id OR NEW.principal_id IS DISTINCT FROM OLD.principal_id) THEN
        DELETE FROM public.console_installation_platform_grants g USING public.principals p
        WHERE p.id = OLD.principal_id AND p.principal_type = 'user' AND g.user_id = p.ref_id;
    END IF;
    RETURN OLD;
END;
$function$;
CREATE TRIGGER keylo_console_remove_installation_grants
    AFTER DELETE OR UPDATE OF principal_id, role_id ON public.principal_roles
    FOR EACH ROW EXECUTE FUNCTION public.keylo_console_remove_installation_grants();

-- 主体删除时，级联删除绑定之前先撤销安装授权。
CREATE OR REPLACE FUNCTION public.keylo_console_remove_principal_grants()
RETURNS trigger LANGUAGE plpgsql AS $function$
BEGIN
    IF OLD.principal_type = 'user' THEN
        DELETE FROM public.console_installation_platform_grants WHERE user_id = OLD.ref_id;
    END IF;
    RETURN OLD;
END;
$function$;
CREATE TRIGGER keylo_console_remove_principal_grants BEFORE DELETE ON public.principals
    FOR EACH ROW EXECUTE FUNCTION public.keylo_console_remove_principal_grants();

-- 主体角色的原外键、唯一约束和角色归属触发器继续生效。
DROP TABLE user_roles;
END;
$migration$;
