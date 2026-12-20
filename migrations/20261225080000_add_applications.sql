-- Store tenant-owned application registrations without creating credentials.
-- OIDC and service credentials remain managed by their existing APIs.

CREATE TABLE IF NOT EXISTS applications (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL,
    slug           TEXT NOT NULL,
    name           TEXT NOT NULL,
    description    TEXT,
    kind           TEXT NOT NULL DEFAULT 'web',
    contact_email  TEXT,
    api_base_url   TEXT,
    status         TEXT NOT NULL DEFAULT 'active',
    created_by     TEXT,
    created_at     TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT applications_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations(id, tenant_id)
        ON DELETE CASCADE,
    CONSTRAINT applications_slug_check
        CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    CONSTRAINT applications_name_check
        CHECK (char_length(btrim(name)) BETWEEN 1 AND 120),
    CONSTRAINT applications_description_check
        CHECK (description IS NULL OR char_length(description) <= 2000),
    CONSTRAINT applications_kind_check
        CHECK (kind IN ('web', 'api', 'worker')),
    CONSTRAINT applications_contact_email_check
        CHECK (contact_email IS NULL OR char_length(btrim(contact_email)) BETWEEN 3 AND 254),
    CONSTRAINT applications_api_base_url_check
        CHECK (api_base_url IS NULL OR char_length(btrim(api_base_url)) BETWEEN 8 AND 2048),
    CONSTRAINT applications_status_check
        CHECK (status IN ('active', 'disabled', 'archived')),
    CONSTRAINT applications_organization_slug_unique UNIQUE (organization_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_applications_tenant_organization_status
    ON applications (tenant_id, organization_id, status, created_at DESC, id DESC);

ALTER TABLE public.applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.applications FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'applications'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.applications
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
