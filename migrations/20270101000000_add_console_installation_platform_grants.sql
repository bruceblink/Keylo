-- Installation grants belong to one proven user and never participate in role inheritance.
CREATE TABLE IF NOT EXISTS public.console_installation_platform_grants (
    user_id TEXT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    permission_id TEXT NOT NULL REFERENCES public.permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, permission_id)
);

-- The installation audit can have a tenant ID in SaaS mode. Count all events.
CREATE OR REPLACE FUNCTION public.keylo_console_installation_platform_founder()
RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT u.id
    FROM public.audit_logs a
    JOIN public.principals p ON p.id = a.actor AND p.principal_type = 'user' AND p.active
    JOIN public.users u ON u.id = p.ref_id AND u.user_class = 'internal_employee' AND u.active
    JOIN public.user_roles ur ON ur.user_id = u.id AND ur.role_id = 'keylo-console-platform-admin'
    JOIN public.roles r ON r.id = ur.role_id AND r.name = 'keylo_console_platform_admin'
        AND r.scope = 'platform' AND r.assignable_to = 'user' AND r.system
    WHERE a.event_type = 'console.installation'
      AND (SELECT count(*) FROM public.audit_logs WHERE event_type = 'console.installation') = 1
      AND EXISTS (SELECT 1 FROM public.system_settings
                  WHERE key = 'console.installation.completed' AND value = 'true'::jsonb)
$$;

-- Reject copies and changes to grants. Revocation uses DELETE.
CREATE OR REPLACE FUNCTION public.keylo_console_installation_grant_check()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'installation grants cannot be changed';
    END IF;
    IF NEW.user_id IS DISTINCT FROM public.keylo_console_installation_platform_founder()
       OR NOT EXISTS (
           SELECT 1 FROM public.permissions WHERE id = NEW.permission_id AND name IN (
               'platform.identity_sources.write', 'platform.private_ca.trust_domains.write',
               'platform.private_ca.profiles.write', 'platform.workload_identities.write'
           )
       ) THEN
        RAISE EXCEPTION 'invalid installation grant';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS keylo_console_installation_grant_check ON public.console_installation_platform_grants;
CREATE TRIGGER keylo_console_installation_grant_check
    BEFORE INSERT OR UPDATE ON public.console_installation_platform_grants
    FOR EACH ROW EXECUTE FUNCTION public.keylo_console_installation_grant_check();

-- Removing the original role permanently removes its installation grants.
CREATE OR REPLACE FUNCTION public.keylo_console_remove_installation_grants()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.role_id = 'keylo-console-platform-admin' AND
       (TG_OP = 'DELETE' OR NEW.role_id IS DISTINCT FROM OLD.role_id OR NEW.user_id IS DISTINCT FROM OLD.user_id) THEN
        DELETE FROM public.console_installation_platform_grants WHERE user_id = OLD.user_id;
    END IF;
    RETURN OLD;
END;
$$;
DROP TRIGGER IF EXISTS keylo_console_remove_installation_grants ON public.user_roles;
CREATE TRIGGER keylo_console_remove_installation_grants
    AFTER DELETE OR UPDATE OF user_id, role_id ON public.user_roles
    FOR EACH ROW EXECUTE FUNCTION public.keylo_console_remove_installation_grants();

-- Upgrade once. A recorded revocation prevents regranting even if the role was
-- subsequently reassigned. An uncertain installation identity receives nothing.
WITH RECURSIVE founder AS (
    SELECT public.keylo_console_installation_platform_founder() AS user_id
), effective_roles(id) AS (
    SELECT ur.role_id FROM public.user_roles ur JOIN founder f ON f.user_id = ur.user_id
    UNION
    SELECT i.parent_role_id FROM public.role_inheritances i
    JOIN effective_roles e ON e.id = i.child_role_id WHERE i.scope = 'platform'
)
INSERT INTO public.console_installation_platform_grants (user_id, permission_id)
SELECT founder.user_id, p.id
FROM founder
CROSS JOIN public.permissions p
WHERE founder.user_id IS NOT NULL
  AND p.name IN ('platform.identity_sources.write', 'platform.private_ca.trust_domains.write',
                 'platform.private_ca.profiles.write', 'platform.workload_identities.write')
  AND NOT EXISTS (SELECT 1 FROM public.system_settings
                  WHERE key = 'console.installation.platform_grants_migrated')
  AND NOT EXISTS (SELECT 1 FROM public.audit_logs a WHERE a.event_type = 'rbac.user.role_revoked'
      AND a.detail = 'target_user_id=' || founder.user_id || ', role_id=keylo-console-platform-admin')
  AND NOT EXISTS (SELECT 1 FROM public.audit_logs a WHERE a.event_type = 'rbac.role.permission_revoked'
      AND EXISTS (SELECT 1 FROM effective_roles r
          WHERE a.detail = 'role_id=' || r.id || ', permission_id=' || p.id))
ON CONFLICT DO NOTHING;

INSERT INTO public.system_settings (key, value)
SELECT 'console.installation.platform_grants_migrated', 'true'::jsonb
WHERE EXISTS (SELECT 1 FROM public.system_settings
              WHERE key = 'console.installation.completed' AND value = 'true'::jsonb)
ON CONFLICT (key) DO NOTHING;
