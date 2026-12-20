-- Tenant-scoped entitlement records. This table does not store payment data,
-- credentials, tokens, or quota counters.

CREATE TABLE IF NOT EXISTS tenant_entitlements (
    id                TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    entitlement_key   TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active',
    expires_at        TIMESTAMP,
    created_by        TEXT,
    created_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT tenant_entitlements_key_check
        CHECK (entitlement_key ~ '^[a-z0-9][a-z0-9._-]{0,119}$'),
    CONSTRAINT tenant_entitlements_status_check
        CHECK (status IN ('active', 'disabled', 'expired')),
    CONSTRAINT tenant_entitlements_unique_key
        UNIQUE (tenant_id, entitlement_key)
);

CREATE INDEX IF NOT EXISTS idx_tenant_entitlements_tenant_status
    ON tenant_entitlements (tenant_id, status, entitlement_key);

ALTER TABLE public.tenant_entitlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_entitlements FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'tenant_entitlements'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.tenant_entitlements
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
