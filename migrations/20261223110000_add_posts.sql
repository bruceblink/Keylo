-- Add the organization-scoped K7 Post administration slice.
--
-- A Post is owned by exactly one Organization and derives its Tenant from that
-- Organization. The composite key and trigger keep the two scopes aligned.

CREATE TABLE IF NOT EXISTS posts (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    code            TEXT NOT NULL,
    name            TEXT NOT NULL,
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    sort_order      INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT posts_code_nonempty_check CHECK (length(btrim(code)) > 0),
    CONSTRAINT posts_name_nonempty_check CHECK (length(btrim(name)) > 0),
    CONSTRAINT posts_sort_order_check CHECK (sort_order >= 0),
    CONSTRAINT posts_organization_code_unique UNIQUE (organization_id, code),
    CONSTRAINT posts_id_organization_tenant_unique
        UNIQUE (id, organization_id, tenant_id),
    CONSTRAINT posts_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id)
        ON DELETE CASCADE
);

-- Keep the migration safe if a deployment stopped after CREATE TABLE but
-- before all constraints were installed.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'posts_code_nonempty_check'
          AND conrelid = 'posts'::regclass
    ) THEN
        ALTER TABLE posts
            ADD CONSTRAINT posts_code_nonempty_check
            CHECK (length(btrim(code)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'posts_name_nonempty_check'
          AND conrelid = 'posts'::regclass
    ) THEN
        ALTER TABLE posts
            ADD CONSTRAINT posts_name_nonempty_check
            CHECK (length(btrim(name)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'posts_sort_order_check'
          AND conrelid = 'posts'::regclass
    ) THEN
        ALTER TABLE posts
            ADD CONSTRAINT posts_sort_order_check
            CHECK (sort_order >= 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'posts_organization_code_unique'
          AND conrelid = 'posts'::regclass
    ) THEN
        ALTER TABLE posts
            ADD CONSTRAINT posts_organization_code_unique
            UNIQUE (organization_id, code);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'posts_id_organization_tenant_unique'
          AND conrelid = 'posts'::regclass
    ) THEN
        ALTER TABLE posts
            ADD CONSTRAINT posts_id_organization_tenant_unique
            UNIQUE (id, organization_id, tenant_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'posts_organization_tenant_fkey'
          AND conrelid = 'posts'::regclass
    ) THEN
        ALTER TABLE posts
            ADD CONSTRAINT posts_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE CASCADE;
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_posts_tenant_organization_active_order
    ON posts (tenant_id, organization_id, active, sort_order, id);

-- Derive the Tenant from the Organization and reject a mismatched client value.
DROP TRIGGER IF EXISTS trg_posts_tenant_scope ON posts;
CREATE TRIGGER trg_posts_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON posts
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();

ALTER TABLE posts ENABLE ROW LEVEL SECURITY;
ALTER TABLE posts FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'posts'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON posts
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
