-- Establish the default Tenant boundary for a new 3.0 installation.
-- Existing production Organization-to-Tenant mapping is intentionally not
-- inferred. Any unmapped Organization makes this migration fail clearly.
CREATE TABLE IF NOT EXISTS tenants (
    id         TEXT PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled', 'archived')),
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenants_status
    ON tenants (status);

-- This identifier is stable for the 3.0 new-install profile. It is not a
-- migration rule for old production customer data.
INSERT INTO tenants (id, slug, name, status)
VALUES ('tenant-default', 'tenant-default', 'Default Tenant', 'active')
ON CONFLICT (id) DO UPDATE
SET slug = EXCLUDED.slug,
    name = EXCLUDED.name,
    status = EXCLUDED.status,
    updated_at = NOW();

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

-- The existing bootstrap organization is the only organization established by
-- the new-install migrations. Do not assign any other row without an approved
-- legacy mapping.
UPDATE organizations
SET tenant_id = 'tenant-default',
    updated_at = NOW()
WHERE id = 'org-internal';

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM organizations
        WHERE tenant_id IS NULL
    ) THEN
        RAISE EXCEPTION
            'tenant mapping is incomplete; approve Organization-to-Tenant mappings before applying K3 default tenant migration';
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'organizations_tenant_id_fkey'
          AND conrelid = 'organizations'::regclass
    ) THEN
        ALTER TABLE organizations
            ADD CONSTRAINT organizations_tenant_id_fkey
            FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT;
    END IF;
END
$$;

ALTER TABLE organizations
    ALTER COLUMN tenant_id SET DEFAULT 'tenant-default',
    ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_organizations_tenant_status
    ON organizations (tenant_id, status);
