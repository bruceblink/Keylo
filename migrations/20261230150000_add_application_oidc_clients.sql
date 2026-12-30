-- Bind new clients to applications without changing existing independent clients.
ALTER TABLE public.oidc_clients
    ADD COLUMN IF NOT EXISTS application_id TEXT,
    ADD COLUMN IF NOT EXISTS console_version BIGINT NOT NULL DEFAULT 1;

CREATE UNIQUE INDEX IF NOT EXISTS applications_id_organization_tenant_unique
    ON public.applications (id, organization_id, tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS oidc_clients_application_unique
    ON public.oidc_clients (application_id) WHERE application_id IS NOT NULL;

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.oidc_clients'::regclass
        AND conname = 'oidc_clients_application_scope_check') THEN
        ALTER TABLE public.oidc_clients ADD CONSTRAINT oidc_clients_application_scope_check
            CHECK (application_id IS NULL OR
                (scope_kind = 'organization' AND organization_id IS NOT NULL AND tenant_id IS NOT NULL));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.oidc_clients'::regclass
        AND conname = 'oidc_clients_application_organization_tenant_fkey') THEN
        ALTER TABLE public.oidc_clients ADD CONSTRAINT oidc_clients_application_organization_tenant_fkey
            FOREIGN KEY (application_id, organization_id, tenant_id)
            REFERENCES public.applications (id, organization_id, tenant_id)
            ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.oidc_clients'::regclass
        AND conname = 'oidc_clients_console_version_check') THEN
        ALTER TABLE public.oidc_clients ADD CONSTRAINT oidc_clients_console_version_check
            CHECK (console_version > 0);
    END IF;
END
$migration$;

-- All writers, including the legacy API, advance the same version. A linked
-- client cannot be detached or moved to another application.
CREATE OR REPLACE FUNCTION public.keylo_oidc_client_version()
RETURNS trigger LANGUAGE plpgsql AS $function$
BEGIN
    IF NEW.application_id IS DISTINCT FROM OLD.application_id THEN
        RAISE EXCEPTION 'oidc_client_application_is_immutable';
    END IF;
    NEW.console_version := OLD.console_version + 1;
    RETURN NEW;
END
$function$;

DROP TRIGGER IF EXISTS trg_oidc_client_console_version ON public.oidc_clients;
CREATE TRIGGER trg_oidc_client_console_version BEFORE UPDATE ON public.oidc_clients
FOR EACH ROW EXECUTE FUNCTION public.keylo_oidc_client_version();

-- Invalidate pending grants even when an application is disabled through the
-- legacy API. Re-enabling the application cannot revive those grants.
CREATE OR REPLACE FUNCTION public.keylo_application_invalidate_oidc_codes()
RETURNS trigger LANGUAGE plpgsql AS $function$
BEGIN
    IF OLD.status = 'active' AND NEW.status <> 'active' THEN
        DELETE FROM public.oidc_authorization_codes AS code
        USING public.oidc_clients AS client
        WHERE client.application_id = NEW.id
          AND client.organization_id = NEW.organization_id
          AND code.client_id = client.client_id
          AND code.organization_id = NEW.organization_id
          AND code.consumed_at IS NULL;
    END IF;
    RETURN NEW;
END
$function$;

DROP TRIGGER IF EXISTS trg_application_invalidate_oidc_codes ON public.applications;
CREATE TRIGGER trg_application_invalidate_oidc_codes AFTER UPDATE OF status ON public.applications
FOR EACH ROW EXECUTE FUNCTION public.keylo_application_invalidate_oidc_codes();

INSERT INTO public.permissions (id, name, description) VALUES
    ('keylo-console-org-oidc-clients-read', 'organization.oidc_clients.read', 'Read organization OIDC clients'),
    ('keylo-console-org-oidc-clients-write', 'organization.oidc_clients.write', 'Manage organization OIDC clients')
ON CONFLICT (id) DO NOTHING;

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.permissions WHERE id = 'keylo-console-org-oidc-clients-read'
        AND name = 'organization.oidc_clients.read')
       OR NOT EXISTS (SELECT 1 FROM public.permissions WHERE id = 'keylo-console-org-oidc-clients-write'
        AND name = 'organization.oidc_clients.write')
       OR NOT EXISTS (SELECT 1 FROM public.roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization' AND system AND assignable_to = 'user') THEN
        RAISE EXCEPTION 'organization OIDC permission or administrator is incompatible';
    END IF;
END
$migration$;

INSERT INTO public.role_permissions (role_id, permission_id) VALUES
    ('keylo-console-org-admin', 'keylo-console-org-oidc-clients-read'),
    ('keylo-console-org-admin', 'keylo-console-org-oidc-clients-write')
ON CONFLICT DO NOTHING;
