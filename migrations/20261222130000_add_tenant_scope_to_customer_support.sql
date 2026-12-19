-- Customer-support grants are organization-targeted cross-Tenant records.
-- Their Tenant is derived from the target Organization. Platform support
-- principals remain global; no Organization is inferred from the actor.

ALTER TABLE customer_support_access_grants
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE customer_support_access_grant_operations
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE customer_support_audit_logs
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

UPDATE customer_support_access_grants AS grant_record
SET tenant_id = organization.tenant_id
FROM organizations AS organization
WHERE grant_record.organization_id = organization.id
  AND grant_record.tenant_id IS NULL;

UPDATE customer_support_access_grant_operations AS operation
SET tenant_id = grant_record.tenant_id
FROM customer_support_access_grants AS grant_record
WHERE operation.grant_id = grant_record.id
  AND operation.tenant_id IS NULL;

UPDATE customer_support_audit_logs AS audit
SET tenant_id = organization.tenant_id
FROM organizations AS organization
WHERE audit.organization_id = organization.id
  AND audit.tenant_id IS NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM customer_support_access_grants AS grant_record
        LEFT JOIN organizations AS organization
            ON organization.id = grant_record.organization_id
        WHERE grant_record.organization_id IS NULL
           OR organization.id IS NULL
           OR grant_record.tenant_id IS NULL
           OR grant_record.tenant_id IS DISTINCT FROM organization.tenant_id
    ) THEN
        RAISE EXCEPTION
            'customer_support_access_grants contain an unknown or mismatched Organization-to-Tenant mapping';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM customer_support_access_grant_operations AS operation
        LEFT JOIN customer_support_access_grants AS grant_record
            ON grant_record.id = operation.grant_id
        WHERE grant_record.id IS NULL
           OR operation.tenant_id IS NULL
           OR operation.tenant_id IS DISTINCT FROM grant_record.tenant_id
    ) THEN
        RAISE EXCEPTION
            'customer_support_access_grant_operations contain an unknown or mismatched Tenant mapping';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM customer_support_audit_logs AS audit
        LEFT JOIN organizations AS organization
            ON organization.id = audit.organization_id
        WHERE audit.organization_id IS NULL
           OR organization.id IS NULL
           OR audit.tenant_id IS NULL
           OR audit.tenant_id IS DISTINCT FROM organization.tenant_id
    ) THEN
        RAISE EXCEPTION
            'customer_support_audit_logs contain an unknown or mismatched Organization-to-Tenant mapping';
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'customer_support_access_grants_id_tenant_unique'
          AND conrelid = 'customer_support_access_grants'::regclass
    ) THEN
        ALTER TABLE customer_support_access_grants
            ADD CONSTRAINT customer_support_access_grants_id_tenant_unique
            UNIQUE (id, tenant_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'customer_support_access_grants_organization_tenant_fkey'
          AND conrelid = 'customer_support_access_grants'::regclass
    ) THEN
        ALTER TABLE customer_support_access_grants
            ADD CONSTRAINT customer_support_access_grants_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'customer_support_access_grant_operations_grant_tenant_fkey'
          AND conrelid = 'customer_support_access_grant_operations'::regclass
    ) THEN
        ALTER TABLE customer_support_access_grant_operations
            ADD CONSTRAINT customer_support_access_grant_operations_grant_tenant_fkey
            FOREIGN KEY (grant_id, tenant_id)
            REFERENCES customer_support_access_grants (id, tenant_id)
            ON DELETE CASCADE;
    END IF;
END
$$;

ALTER TABLE customer_support_access_grants
    DROP CONSTRAINT IF EXISTS customer_support_access_grants_tenant_scope_check;
ALTER TABLE customer_support_access_grants
    ADD CONSTRAINT customer_support_access_grants_tenant_scope_check
    CHECK (tenant_id IS NOT NULL);

ALTER TABLE customer_support_access_grant_operations
    DROP CONSTRAINT IF EXISTS customer_support_access_grant_operations_tenant_scope_check;
ALTER TABLE customer_support_access_grant_operations
    ADD CONSTRAINT customer_support_access_grant_operations_tenant_scope_check
    CHECK (tenant_id IS NOT NULL);

ALTER TABLE customer_support_audit_logs
    DROP CONSTRAINT IF EXISTS customer_support_audit_logs_organization_tenant_scope_check;
ALTER TABLE customer_support_audit_logs
    ADD CONSTRAINT customer_support_audit_logs_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

ALTER TABLE customer_support_access_grants
    ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE customer_support_access_grant_operations
    ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_customer_support_access_grants_tenant_organization
    ON customer_support_access_grants (tenant_id, organization_id, revoked_at, expires_at DESC);
CREATE INDEX IF NOT EXISTS idx_customer_support_access_grant_operations_tenant
    ON customer_support_access_grant_operations (tenant_id, operation, grant_id);
CREATE INDEX IF NOT EXISTS idx_customer_support_audit_logs_tenant_created
    ON customer_support_audit_logs (tenant_id, organization_id, created_at DESC);

CREATE OR REPLACE FUNCTION set_customer_support_grant_tenant_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
BEGIN
    SELECT organization.tenant_id
    INTO expected_tenant_id
    FROM organizations AS organization
    WHERE organization.id = NEW.organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'customer support grant Organization does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'customer support grant Organization and Tenant scopes do not match'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_customer_support_grants_tenant_scope
    ON customer_support_access_grants;
CREATE TRIGGER trg_customer_support_grants_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id
ON customer_support_access_grants
FOR EACH ROW EXECUTE FUNCTION set_customer_support_grant_tenant_scope();

CREATE OR REPLACE FUNCTION set_customer_support_operation_tenant_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
BEGIN
    SELECT grant_record.tenant_id
    INTO expected_tenant_id
    FROM customer_support_access_grants AS grant_record
    WHERE grant_record.id = NEW.grant_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'customer support grant does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'customer support operation and Tenant scopes do not match'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_customer_support_operations_tenant_scope
    ON customer_support_access_grant_operations;
CREATE TRIGGER trg_customer_support_operations_tenant_scope
BEFORE INSERT OR UPDATE OF grant_id, tenant_id
ON customer_support_access_grant_operations
FOR EACH ROW EXECUTE FUNCTION set_customer_support_operation_tenant_scope();

CREATE OR REPLACE FUNCTION set_customer_support_audit_tenant_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
BEGIN
    IF NEW.organization_id IS NULL THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'global customer support audit cannot carry a Tenant scope'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    SELECT organization.tenant_id
    INTO expected_tenant_id
    FROM organizations AS organization
    WHERE organization.id = NEW.organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'customer support audit Organization does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'customer support audit Organization and Tenant scopes do not match'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_customer_support_audit_tenant_scope
    ON customer_support_audit_logs;
CREATE TRIGGER trg_customer_support_audit_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id
ON customer_support_audit_logs
FOR EACH ROW EXECUTE FUNCTION set_customer_support_audit_tenant_scope();

CREATE OR REPLACE FUNCTION enforce_customer_support_scope_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR (
           OLD.tenant_id IS NOT NULL
           AND NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       ) THEN
        RAISE EXCEPTION 'customer support scope is immutable'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'customer_support_scope_immutable';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_customer_support_grants_scope_immutable
    ON customer_support_access_grants;
CREATE TRIGGER trg_customer_support_grants_scope_immutable
BEFORE UPDATE OF organization_id, tenant_id
ON customer_support_access_grants
FOR EACH ROW EXECUTE FUNCTION enforce_customer_support_scope_immutability();

DROP TRIGGER IF EXISTS trg_customer_support_audit_scope_immutable
    ON customer_support_audit_logs;
CREATE TRIGGER trg_customer_support_audit_scope_immutable
BEFORE UPDATE OF organization_id, tenant_id
ON customer_support_audit_logs
FOR EACH ROW EXECUTE FUNCTION enforce_customer_support_scope_immutability();
