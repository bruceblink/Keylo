-- Enable explicit Tenant/Global row policies for all K3 Tenant tables.
--
-- The application selects keylo.scope and keylo.tenant_id with SET LOCAL in
-- one transaction before it reads or writes a Tenant table. Global scope is an
-- explicit platform/support operation and is allowed to inspect all rows.
-- Missing and unknown scope values match no row. FORCE RLS also applies the
-- policy to the table owner, so future data migrations must select an explicit
-- scope before changing these tables.

CREATE OR REPLACE FUNCTION public.keylo_rls_scope_allows(row_tenant_id TEXT)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $function$
    SELECT NULLIF(current_setting('keylo.scope', true), '') = 'global'
        OR (
            NULLIF(current_setting('keylo.scope', true), '') = 'tenant'
            AND row_tenant_id IS NOT NULL
            AND row_tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
        )
$function$;

DO $migration$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'organizations',
        'resources',
        'oidc_clients',
        'service_clients',
        'device_principal_scopes',
        'machine_credentials',
        'refresh_sessions',
        'sessions',
        'oidc_browser_sessions',
        'audit_logs',
        'authorization_audit_logs',
        'customer_support_access_grants',
        'customer_support_access_grant_operations',
        'customer_support_audit_logs'
    ]
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', table_name);

        IF NOT EXISTS (
            SELECT 1
            FROM pg_policy AS policy
            INNER JOIN pg_class AS class ON class.oid = policy.polrelid
            INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
            WHERE namespace.nspname = 'public'
              AND class.relname = table_name
              AND policy.polname = 'keylo_scope_isolation'
        ) THEN
            EXECUTE format(
                'CREATE POLICY keylo_scope_isolation ON public.%I
                 USING (public.keylo_rls_scope_allows(tenant_id))
                 WITH CHECK (public.keylo_rls_scope_allows(tenant_id))',
                table_name
            );
        END IF;
    END LOOP;
END
$migration$;
