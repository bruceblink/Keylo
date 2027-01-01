-- K31-03: classify the Console platform administrator in the grant transaction.
-- Keep direct marker writes unavailable to the application role.
SET LOCAL lock_timeout = '5s';
SET LOCAL keylo.scope = 'global';
SET LOCAL keylo.tenant_id = '';

CREATE OR REPLACE FUNCTION public.keylo_mark_console_platform_administrator()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    target_user text;
BEGIN
    IF TG_RELID <> 'public.principal_roles'::regclass OR TG_WHEN <> 'AFTER'
       OR TG_OP NOT IN ('INSERT', 'UPDATE') THEN
        RAISE EXCEPTION 'unexpected platform classification trigger';
    END IF;
    SELECT p.ref_id INTO STRICT target_user
    FROM public.principals p
    JOIN public.roles r ON r.id = NEW.role_id
    WHERE p.id = NEW.principal_id AND p.principal_type = 'user'
      AND r.id = 'keylo-console-platform-admin'
      AND r.name = 'keylo_console_platform_admin' AND r.scope = 'platform'
      AND r.assignable_to = 'user' AND r.system;

    INSERT INTO public.platform_account_markers (user_id)
    VALUES (target_user) ON CONFLICT (user_id) DO NOTHING;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.keylo_mark_console_platform_administrator() FROM PUBLIC;
DROP TRIGGER IF EXISTS keylo_mark_console_administrator ON public.principal_roles;
CREATE TRIGGER keylo_mark_console_administrator
AFTER INSERT OR UPDATE OF principal_id, role_id ON public.principal_roles
FOR EACH ROW WHEN (NEW.role_id = 'keylo-console-platform-admin')
EXECUTE FUNCTION public.keylo_mark_console_platform_administrator();

-- Recheck grants made since the classification baseline under the trigger DDL lock.
INSERT INTO public.platform_account_markers (user_id)
SELECT p.ref_id
FROM public.principal_roles b
JOIN public.principals p ON p.id = b.principal_id
JOIN public.roles r ON r.id = b.role_id
WHERE p.principal_type = 'user' AND r.id = 'keylo-console-platform-admin'
  AND r.name = 'keylo_console_platform_admin' AND r.scope = 'platform'
  AND r.assignable_to = 'user' AND r.system
ON CONFLICT (user_id) DO NOTHING;
