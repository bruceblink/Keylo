-- Bind a machine certificate credential to an explicitly registered application.
--
-- A constraint is a separate relation so one certificate binding can serve
-- more than one application with independent scope and audience limits. The
-- relation is tenant-owned because applications are tenant-owned. Platform
-- certificate bindings therefore cannot be attached to an application.

CREATE TABLE IF NOT EXISTS machine_certificate_application_constraints (
    id                          TEXT PRIMARY KEY,
    machine_certificate_binding_id TEXT NOT NULL,
    application_id              TEXT NOT NULL,
    tenant_id                   TEXT NOT NULL,
    organization_id             TEXT NOT NULL,
    allowed_scopes              TEXT[] NOT NULL,
    allowed_audiences           TEXT[] NOT NULL,
    status                      TEXT NOT NULL DEFAULT 'active',
    revoked_at                  TIMESTAMP,
    revoke_reason               TEXT,
    disabled_at                 TIMESTAMP,
    created_at                  TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT machine_certificate_application_constraints_binding_fkey
        FOREIGN KEY (machine_certificate_binding_id)
        REFERENCES machine_certificate_bindings(id) ON DELETE RESTRICT,
    CONSTRAINT machine_certificate_application_constraints_application_fkey
        FOREIGN KEY (application_id)
        REFERENCES applications(id) ON DELETE RESTRICT,
    CONSTRAINT machine_certificate_application_constraints_scope_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations(id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT machine_certificate_application_constraints_status_check
        CHECK (status IN ('active', 'revoked', 'disabled')),
    CONSTRAINT machine_certificate_application_constraints_scopes_not_empty
        CHECK (cardinality(allowed_scopes) > 0),
    CONSTRAINT machine_certificate_application_constraints_audiences_not_empty
        CHECK (cardinality(allowed_audiences) > 0),
    CONSTRAINT machine_certificate_application_constraints_scope_values_check
        CHECK (array_position(allowed_scopes, NULL) IS NULL
               AND NOT ('' = ANY(allowed_scopes))
               AND NOT ('*' = ANY(allowed_scopes))),
    CONSTRAINT machine_certificate_application_constraints_audience_values_check
        CHECK (array_position(allowed_audiences, NULL) IS NULL
               AND NOT ('' = ANY(allowed_audiences))),
    CONSTRAINT machine_certificate_application_constraints_binding_application_unique
        UNIQUE (machine_certificate_binding_id, application_id)
);

-- A partially-created table must converge when this migration is rerun.
ALTER TABLE machine_certificate_application_constraints
    ADD COLUMN IF NOT EXISTS machine_certificate_binding_id TEXT,
    ADD COLUMN IF NOT EXISTS application_id TEXT,
    ADD COLUMN IF NOT EXISTS tenant_id TEXT,
    ADD COLUMN IF NOT EXISTS organization_id TEXT,
    ADD COLUMN IF NOT EXISTS allowed_scopes TEXT[],
    ADD COLUMN IF NOT EXISTS allowed_audiences TEXT[],
    ADD COLUMN IF NOT EXISTS status TEXT,
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS revoke_reason TEXT,
    ADD COLUMN IF NOT EXISTS disabled_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP;

ALTER TABLE machine_certificate_application_constraints
    ALTER COLUMN status SET DEFAULT 'active',
    ALTER COLUMN created_at SET DEFAULT NOW(),
    ALTER COLUMN updated_at SET DEFAULT NOW(),
    ALTER COLUMN machine_certificate_binding_id SET NOT NULL,
    ALTER COLUMN application_id SET NOT NULL,
    ALTER COLUMN tenant_id SET NOT NULL,
    ALTER COLUMN organization_id SET NOT NULL,
    ALTER COLUMN allowed_scopes SET NOT NULL,
    ALTER COLUMN allowed_audiences SET NOT NULL,
    ALTER COLUMN status SET NOT NULL,
    ALTER COLUMN created_at SET NOT NULL,
    ALTER COLUMN updated_at SET NOT NULL;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_binding_fkey'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_binding_fkey
            FOREIGN KEY (machine_certificate_binding_id)
            REFERENCES machine_certificate_bindings(id) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_application_fkey'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_application_fkey
            FOREIGN KEY (application_id)
            REFERENCES applications(id) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_scope_fkey'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_scope_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations(id, tenant_id) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_status_check'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_status_check
            CHECK (status IN ('active', 'revoked', 'disabled'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_scopes_not_empty'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_scopes_not_empty
            CHECK (cardinality(allowed_scopes) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_audiences_not_empty'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_audiences_not_empty
            CHECK (cardinality(allowed_audiences) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_scope_values_check'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_scope_values_check
            CHECK (array_position(allowed_scopes, NULL) IS NULL
                   AND NOT ('' = ANY(allowed_scopes))
                   AND NOT ('*' = ANY(allowed_scopes)));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_audience_values_check'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_audience_values_check
            CHECK (array_position(allowed_audiences, NULL) IS NULL
                   AND NOT ('' = ANY(allowed_audiences)));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_application_constraints_binding_application_unique'
          AND conrelid = 'machine_certificate_application_constraints'::regclass
    ) THEN
        ALTER TABLE machine_certificate_application_constraints
            ADD CONSTRAINT machine_certificate_application_constraints_binding_application_unique
            UNIQUE (machine_certificate_binding_id, application_id);
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_machine_certificate_application_constraints_binding_status
    ON machine_certificate_application_constraints
       (machine_certificate_binding_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_machine_certificate_application_constraints_application_status
    ON machine_certificate_application_constraints (application_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_machine_certificate_application_constraints_scope_status
    ON machine_certificate_application_constraints
       (tenant_id, organization_id, status, updated_at DESC);

CREATE OR REPLACE FUNCTION enforce_machine_certificate_application_constraint()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    binding_tenant_id TEXT;
    binding_organization_id TEXT;
    application_tenant_id TEXT;
    application_organization_id TEXT;
    application_status TEXT;
    organization_status TEXT;
    tenant_status TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'machine certificate application constraints are immutable and cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.machine_certificate_binding_id IS DISTINCT FROM OLD.machine_certificate_binding_id
           OR NEW.application_id IS DISTINCT FROM OLD.application_id
           OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
           OR NEW.allowed_scopes IS DISTINCT FROM OLD.allowed_scopes
           OR NEW.allowed_audiences IS DISTINCT FROM OLD.allowed_audiences
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'machine certificate application constraint identity is immutable'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.status <> 'active' AND NEW.status <> OLD.status THEN
            RAISE EXCEPTION 'machine certificate application constraint status is terminal'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.status = OLD.status THEN
            IF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
               OR NEW.revoke_reason IS DISTINCT FROM OLD.revoke_reason
               OR NEW.disabled_at IS DISTINCT FROM OLD.disabled_at THEN
                RAISE EXCEPTION 'machine certificate application constraint lifecycle metadata is managed by status transitions'
                    USING ERRCODE = '55000';
            END IF;
        ELSIF NEW.status = 'revoked' THEN
            NEW.revoked_at := COALESCE(OLD.revoked_at, NOW());
            NEW.disabled_at := OLD.disabled_at;
            NEW.revoke_reason := COALESCE(NEW.revoke_reason, OLD.revoke_reason);
        ELSIF NEW.status = 'disabled' THEN
            NEW.revoked_at := OLD.revoked_at;
            NEW.disabled_at := COALESCE(OLD.disabled_at, NOW());
            NEW.revoke_reason := COALESCE(NEW.revoke_reason, OLD.revoke_reason);
        END IF;
    ELSIF NEW.status <> 'active' THEN
        RAISE EXCEPTION 'new machine certificate application constraints must start active'
            USING ERRCODE = '23514';
    ELSIF NEW.revoked_at IS NOT NULL OR NEW.disabled_at IS NOT NULL
          OR NEW.revoke_reason IS NOT NULL THEN
        RAISE EXCEPTION 'active machine certificate application constraints cannot carry lifecycle metadata'
            USING ERRCODE = '23514';
    END IF;

    SELECT binding.tenant_id, binding.organization_id
    INTO binding_tenant_id, binding_organization_id
    FROM machine_certificate_bindings AS binding
    WHERE binding.id = NEW.machine_certificate_binding_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'machine certificate binding does not exist'
            USING ERRCODE = '23503';
    END IF;

    SELECT application.tenant_id, application.organization_id, application.status
    INTO application_tenant_id, application_organization_id, application_status
    FROM applications AS application
    WHERE application.id = NEW.application_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'application does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.status = 'active' AND application_status <> 'active' THEN
        RAISE EXCEPTION 'active machine certificate application constraint requires an active application'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.organization_id IS DISTINCT FROM application_organization_id
       OR NEW.tenant_id IS DISTINCT FROM application_tenant_id
       OR NEW.organization_id IS DISTINCT FROM binding_organization_id
       OR NEW.tenant_id IS DISTINCT FROM binding_tenant_id THEN
        RAISE EXCEPTION 'machine certificate binding, application and constraint scopes do not match'
            USING ERRCODE = '23514';
    END IF;

    SELECT organization.status, tenant.status
    INTO organization_status, tenant_status
    FROM organizations AS organization
    INNER JOIN tenants AS tenant ON tenant.id = organization.tenant_id
    WHERE organization.id = NEW.organization_id
      AND organization.tenant_id = NEW.tenant_id;
    IF NOT FOUND OR organization_status <> 'active' OR tenant_status <> 'active' THEN
        RAISE EXCEPTION 'machine certificate application constraint scope is not active'
            USING ERRCODE = '23514';
    END IF;
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_machine_certificate_application_constraint
    ON machine_certificate_application_constraints;
CREATE TRIGGER trg_machine_certificate_application_constraint
BEFORE INSERT OR UPDATE OR DELETE ON machine_certificate_application_constraints
FOR EACH ROW EXECUTE FUNCTION enforce_machine_certificate_application_constraint();

ALTER TABLE public.machine_certificate_application_constraints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.machine_certificate_application_constraints FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'machine_certificate_application_constraints'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation
            ON public.machine_certificate_application_constraints
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
