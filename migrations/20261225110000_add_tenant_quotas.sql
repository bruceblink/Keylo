-- Tenant-scoped resource limits. This table does not store payment data,
-- credentials, tokens, or other sensitive payloads.

CREATE TABLE IF NOT EXISTS tenant_quotas (
    id                TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    quota_key         TEXT NOT NULL,
    limit_value       BIGINT NOT NULL,
    used_value        BIGINT NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'active',
    expires_at        TIMESTAMP,
    created_by        TEXT,
    created_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT tenant_quotas_key_check
        CHECK (quota_key ~ '^[a-z0-9][a-z0-9._-]{0,119}$'),
    CONSTRAINT tenant_quotas_limit_check
        CHECK (limit_value > 0),
    CONSTRAINT tenant_quotas_used_check
        CHECK (used_value >= 0 AND used_value <= limit_value),
    CONSTRAINT tenant_quotas_status_check
        CHECK (status IN ('active', 'disabled', 'expired')),
    CONSTRAINT tenant_quotas_unique_key
        UNIQUE (tenant_id, quota_key)
);

CREATE INDEX IF NOT EXISTS idx_tenant_quotas_tenant_status
    ON tenant_quotas (tenant_id, status, quota_key);

ALTER TABLE public.tenant_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_quotas FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'tenant_quotas'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.tenant_quotas
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
