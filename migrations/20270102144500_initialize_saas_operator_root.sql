-- New SaaS installs only. Never backfill a historical customer as an operator.
SET LOCAL lock_timeout = '5s';
CREATE OR REPLACE FUNCTION public.keylo_initialize_operator_root()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    operator_name text;
BEGIN
    IF TG_RELID <> 'public.system_settings'::regclass OR TG_WHEN <> 'AFTER'
       OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'unexpected operator initialization trigger';
    END IF;
    -- Both records must belong to this installation transaction, not a prior setup.
    IF NOT EXISTS (SELECT 1 FROM public.system_settings
        WHERE key = 'console.installation.completed' AND value = 'true'::jsonb
          AND xmin = pg_current_xact_id()::xid)
       OR public.keylo_console_installation_platform_founder() IS NULL
       OR NOT EXISTS (SELECT 1 FROM public.audit_logs
        WHERE event_type = 'console.installation' AND tenant_id IS NULL
          AND xmin = pg_current_xact_id()::xid) THEN
        RAISE EXCEPTION 'operator initialization requires a platform-only installation';
    END IF;
    SELECT value #>> '{}' INTO STRICT operator_name FROM public.system_settings
    WHERE key = 'console.installation.site_name' AND jsonb_typeof(value) = 'string';
    INSERT INTO public.platform_operator_root(id, name) VALUES (gen_random_uuid(), operator_name);
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.keylo_initialize_operator_root() FROM PUBLIC;
DROP TRIGGER IF EXISTS keylo_initialize_operator_root ON public.system_settings;
CREATE TRIGGER keylo_initialize_operator_root AFTER INSERT ON public.system_settings
FOR EACH ROW WHEN (NEW.key = 'console.installation.saas_operator' AND NEW.value = 'true'::jsonb)
EXECUTE FUNCTION public.keylo_initialize_operator_root();
