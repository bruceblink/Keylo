-- Add the first K7 Organization department slice.
--
-- Departments are Tenant rows owned by one Organization.  The composite
-- foreign keys make a parent from another Organization impossible, while the
-- trigger below rejects self references and longer hierarchy cycles.

CREATE TABLE IF NOT EXISTS departments (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    code            TEXT NOT NULL,
    name            TEXT NOT NULL,
    parent_id       TEXT,
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    sort_order      INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT departments_code_nonempty_check CHECK (length(btrim(code)) > 0),
    CONSTRAINT departments_name_nonempty_check CHECK (length(btrim(name)) > 0),
    CONSTRAINT departments_sort_order_check CHECK (sort_order >= 0),
    CONSTRAINT departments_organization_code_unique UNIQUE (organization_id, code),
    CONSTRAINT departments_id_organization_tenant_unique
        UNIQUE (id, organization_id, tenant_id),
    CONSTRAINT departments_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id)
        ON DELETE CASCADE,
    CONSTRAINT departments_parent_scope_fkey
        FOREIGN KEY (parent_id, organization_id, tenant_id)
        REFERENCES departments (id, organization_id, tenant_id)
        ON DELETE RESTRICT
);

-- Keep this migration safe if a deployment stopped after CREATE TABLE but
-- before all constraints were installed.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'departments_code_nonempty_check'
          AND conrelid = 'departments'::regclass
    ) THEN
        ALTER TABLE departments
            ADD CONSTRAINT departments_code_nonempty_check
            CHECK (length(btrim(code)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'departments_name_nonempty_check'
          AND conrelid = 'departments'::regclass
    ) THEN
        ALTER TABLE departments
            ADD CONSTRAINT departments_name_nonempty_check
            CHECK (length(btrim(name)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'departments_sort_order_check'
          AND conrelid = 'departments'::regclass
    ) THEN
        ALTER TABLE departments
            ADD CONSTRAINT departments_sort_order_check
            CHECK (sort_order >= 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'departments_organization_code_unique'
          AND conrelid = 'departments'::regclass
    ) THEN
        ALTER TABLE departments
            ADD CONSTRAINT departments_organization_code_unique
            UNIQUE (organization_id, code);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'departments_id_organization_tenant_unique'
          AND conrelid = 'departments'::regclass
    ) THEN
        ALTER TABLE departments
            ADD CONSTRAINT departments_id_organization_tenant_unique
            UNIQUE (id, organization_id, tenant_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'departments_organization_tenant_fkey'
          AND conrelid = 'departments'::regclass
    ) THEN
        ALTER TABLE departments
            ADD CONSTRAINT departments_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'departments_parent_scope_fkey'
          AND conrelid = 'departments'::regclass
    ) THEN
        ALTER TABLE departments
            ADD CONSTRAINT departments_parent_scope_fkey
            FOREIGN KEY (parent_id, organization_id, tenant_id)
            REFERENCES departments (id, organization_id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_departments_tenant_organization_active_order
    ON departments (tenant_id, organization_id, active, sort_order, id);

CREATE OR REPLACE FUNCTION prevent_department_hierarchy_cycle()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $function$
BEGIN
    IF NEW.parent_id IS NULL THEN
        RETURN NEW;
    END IF;

    IF NEW.id = NEW.parent_id THEN
        RAISE EXCEPTION 'department cannot be its own parent'
            USING ERRCODE = '23514';
    END IF;

    -- UNION (rather than UNION ALL) terminates even if legacy data already
    -- contains a cycle.  New writes still fail when the updated row is found.
    IF EXISTS (
        WITH RECURSIVE ancestors(id, parent_id) AS (
            SELECT department.id, department.parent_id
            FROM departments AS department
            WHERE department.id = NEW.parent_id
              AND department.organization_id = NEW.organization_id
            UNION
            SELECT department.id, department.parent_id
            FROM departments AS department
            INNER JOIN ancestors
                ON department.id = ancestors.parent_id
               AND department.organization_id = NEW.organization_id
        )
        SELECT 1 FROM ancestors WHERE id = NEW.id
    ) THEN
        RAISE EXCEPTION 'department hierarchy cycle is not allowed'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS trg_departments_hierarchy_cycle ON departments;
CREATE TRIGGER trg_departments_hierarchy_cycle
BEFORE INSERT OR UPDATE OF parent_id, organization_id ON departments
FOR EACH ROW EXECUTE FUNCTION prevent_department_hierarchy_cycle();

-- Derive the Tenant from the Organization and reject a mismatched client value.
DROP TRIGGER IF EXISTS trg_departments_tenant_scope ON departments;
CREATE TRIGGER trg_departments_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON departments
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();

ALTER TABLE departments ENABLE ROW LEVEL SECURITY;
ALTER TABLE departments FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'departments'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON departments
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
