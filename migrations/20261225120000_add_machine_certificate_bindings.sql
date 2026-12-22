-- Persist certificate credentials for stable machine Principals.
--
-- A certificate fingerprint is a rotatable credential. It never becomes a
-- Principal ID. Platform rows use the explicit Global scope (NULL
-- organization_id/tenant_id); organization rows are pinned to one
-- Organization/Tenant pair and are protected by the same Tenant RLS policy as
-- the existing machine credential tables.

CREATE TABLE IF NOT EXISTS machine_certificate_bindings (
    id                  TEXT PRIMARY KEY,
    principal_id        TEXT NOT NULL,
    tenant_id           TEXT,
    organization_id     TEXT,
    trust_domain        TEXT NOT NULL,
    workload_path       TEXT NOT NULL,
    uri_san             TEXT NOT NULL,
    certificate_sha256  TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active',
    not_before          TIMESTAMP NOT NULL,
    not_after           TIMESTAMP NOT NULL,
    revoked_at          TIMESTAMP,
    revoke_reason       TEXT,
    disabled_at         TIMESTAMP,
    created_at          TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT machine_certificate_bindings_principal_fkey
        FOREIGN KEY (principal_id) REFERENCES principals(id) ON DELETE CASCADE,
    CONSTRAINT machine_certificate_bindings_status_check
        CHECK (status IN ('active', 'revoked', 'disabled')),
    CONSTRAINT machine_certificate_bindings_scope_check
        CHECK ((organization_id IS NULL) = (tenant_id IS NULL)),
    CONSTRAINT machine_certificate_bindings_trust_domain_check
        CHECK (trust_domain ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
    CONSTRAINT machine_certificate_bindings_workload_path_check
        CHECK (workload_path ~ '^/[^?#]+$'),
    CONSTRAINT machine_certificate_bindings_uri_san_check
        CHECK (uri_san = 'spiffe://' || trust_domain || workload_path),
    CONSTRAINT machine_certificate_bindings_fingerprint_check
        CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT machine_certificate_bindings_validity_check
        CHECK (not_after > not_before),
    CONSTRAINT machine_certificate_bindings_fingerprint_unique
        UNIQUE (certificate_sha256)
);

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_principal_fkey' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings
            ADD CONSTRAINT machine_certificate_bindings_principal_fkey
            FOREIGN KEY (principal_id) REFERENCES principals(id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_status_check' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_status_check
            CHECK (status IN ('active', 'revoked', 'disabled'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_scope_check' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_scope_check
            CHECK ((organization_id IS NULL) = (tenant_id IS NULL));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_trust_domain_check' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_trust_domain_check
            CHECK (trust_domain ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_workload_path_check' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_workload_path_check
            CHECK (workload_path ~ '^/[^?#]+$');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_uri_san_check' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_uri_san_check
            CHECK (uri_san = 'spiffe://' || trust_domain || workload_path);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_fingerprint_check' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_fingerprint_check
            CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_validity_check' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_validity_check
            CHECK (not_after > not_before);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'machine_certificate_bindings_fingerprint_unique' AND conrelid = 'machine_certificate_bindings'::regclass) THEN
        ALTER TABLE machine_certificate_bindings ADD CONSTRAINT machine_certificate_bindings_fingerprint_unique
            UNIQUE (certificate_sha256);
    END IF;
END
$migration$;

-- A partially applied copy of this migration must still converge to the same
-- final constraints after a rerun.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'machine_certificate_bindings_organization_tenant_fkey'
          AND conrelid = 'machine_certificate_bindings'::regclass
    ) THEN
        ALTER TABLE machine_certificate_bindings
            ADD CONSTRAINT machine_certificate_bindings_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_machine_certificate_bindings_principal_status
    ON machine_certificate_bindings (principal_id, status, not_after DESC);
CREATE INDEX IF NOT EXISTS idx_machine_certificate_bindings_tenant_organization
    ON machine_certificate_bindings (tenant_id, organization_id, status, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS machine_certificate_bindings_tenant_uri_unique
    ON machine_certificate_bindings (COALESCE(tenant_id, ''), uri_san);
CREATE INDEX IF NOT EXISTS idx_machine_certificate_bindings_live
    ON machine_certificate_bindings (certificate_sha256, not_before, not_after)
    WHERE status = 'active';

CREATE OR REPLACE FUNCTION enforce_machine_certificate_binding_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
    principal_kind TEXT;
    principal_active BOOLEAN;
    expected_organization_id TEXT;
    expected_scope_tenant_id TEXT;
    organization_status TEXT;
    tenant_status TEXT;
BEGIN
    IF NEW.organization_id IS NULL THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'platform certificate binding cannot carry Tenant scope'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        SELECT organization.tenant_id, organization.status, tenant.status
        INTO expected_tenant_id, organization_status, tenant_status
        FROM organizations AS organization
        INNER JOIN tenants AS tenant ON tenant.id = organization.tenant_id
        WHERE organization.id = NEW.organization_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'certificate binding organization does not exist'
                USING ERRCODE = '23503';
        END IF;
        IF organization_status <> 'active' OR tenant_status <> 'active' THEN
            RAISE EXCEPTION 'certificate binding organization or Tenant is not active'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.tenant_id IS NULL THEN
            NEW.tenant_id := expected_tenant_id;
        ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
            RAISE EXCEPTION 'certificate binding organization and Tenant scopes do not match'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    SELECT principal.principal_type, principal.active
    INTO principal_kind, principal_active
    FROM principals AS principal
    WHERE principal.id = NEW.principal_id;
    IF NOT FOUND OR principal_kind NOT IN ('device', 'service') THEN
        RAISE EXCEPTION 'certificate binding Principal must be a device or service'
            USING ERRCODE = '23514';
    END IF;
    IF NOT principal_active THEN
        RAISE EXCEPTION 'certificate binding Principal is inactive'
            USING ERRCODE = '23514';
    END IF;

    IF principal_kind = 'device' THEN
        SELECT device_scope.organization_id, device_scope.tenant_id
        INTO expected_organization_id, expected_scope_tenant_id
        FROM device_principal_scopes AS device_scope
        WHERE device_scope.principal_id = NEW.principal_id;
    ELSE
        SELECT service_client.organization_id, service_client.tenant_id
        INTO expected_organization_id, expected_scope_tenant_id
        FROM service_clients AS service_client
        INNER JOIN principals AS principal
            ON principal.principal_type = 'service'
           AND principal.ref_id = service_client.service_id
        WHERE principal.id = NEW.principal_id;
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'certificate binding machine scope is missing'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.organization_id IS DISTINCT FROM expected_organization_id
       OR NEW.tenant_id IS DISTINCT FROM expected_scope_tenant_id THEN
        RAISE EXCEPTION 'certificate binding machine scope does not match Principal scope'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_machine_certificate_bindings_scope
    ON machine_certificate_bindings;
CREATE TRIGGER trg_machine_certificate_bindings_scope
BEFORE INSERT OR UPDATE OF principal_id, organization_id, tenant_id
ON machine_certificate_bindings
FOR EACH ROW EXECUTE FUNCTION enforce_machine_certificate_binding_scope();

ALTER TABLE public.machine_certificate_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.machine_certificate_bindings FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'machine_certificate_bindings'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.machine_certificate_bindings
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
