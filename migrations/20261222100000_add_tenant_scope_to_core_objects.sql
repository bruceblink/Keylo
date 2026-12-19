-- Add the first Tenant fields to objects that already carry an
-- organization_id. Platform rows keep both scope fields NULL.
-- This migration does not add RLS or a request transaction context.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'organizations_id_tenant_id_unique'
          AND conrelid = 'organizations'::regclass
    ) THEN
        ALTER TABLE organizations
            ADD CONSTRAINT organizations_id_tenant_id_unique UNIQUE (id, tenant_id);
    END IF;
END
$$;

ALTER TABLE resources
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE oidc_clients
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE service_clients
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

DO $$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['resources', 'oidc_clients', 'service_clients'] LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_attribute
            WHERE attrelid = table_name::regclass
              AND attname = 'organization_id'
              AND NOT attisdropped
        ) THEN
            IF EXISTS (
                SELECT 1
                FROM pg_catalog.pg_attribute
                WHERE attrelid = table_name::regclass
                  AND attname = 'tenant_id'
                  AND NOT attisdropped
            ) THEN
                EXECUTE format(
                    'UPDATE %I AS object
                     SET tenant_id = organization.tenant_id
                     FROM organizations AS organization
                     WHERE object.organization_id = organization.id
                       AND object.tenant_id IS NULL',
                    table_name
                );
            END IF;
        END IF;
    END LOOP;
END
$$;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM resources AS object
        INNER JOIN organizations AS organization
            ON organization.id = object.organization_id
        WHERE object.tenant_id IS DISTINCT FROM organization.tenant_id
    ) THEN
        RAISE EXCEPTION 'resources contain an organization/Tenant mismatch';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM oidc_clients AS object
        INNER JOIN organizations AS organization
            ON organization.id = object.organization_id
        WHERE object.tenant_id IS DISTINCT FROM organization.tenant_id
    ) THEN
        RAISE EXCEPTION 'oidc_clients contain an organization/Tenant mismatch';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM service_clients AS object
        INNER JOIN organizations AS organization
            ON organization.id = object.organization_id
        WHERE object.tenant_id IS DISTINCT FROM organization.tenant_id
    ) THEN
        RAISE EXCEPTION 'service_clients contain an organization/Tenant mismatch';
    END IF;
    IF EXISTS (SELECT 1 FROM resources WHERE (organization_id IS NULL) <> (tenant_id IS NULL))
       OR EXISTS (SELECT 1 FROM oidc_clients WHERE (organization_id IS NULL) <> (tenant_id IS NULL))
       OR EXISTS (SELECT 1 FROM service_clients WHERE (organization_id IS NULL) <> (tenant_id IS NULL)) THEN
        RAISE EXCEPTION 'Tenant scope is incomplete for a platform or organization object';
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'resources_organization_tenant_fkey'
          AND conrelid = 'resources'::regclass
    ) THEN
        ALTER TABLE resources
            ADD CONSTRAINT resources_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'oidc_clients_organization_tenant_fkey'
          AND conrelid = 'oidc_clients'::regclass
    ) THEN
        ALTER TABLE oidc_clients
            ADD CONSTRAINT oidc_clients_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'service_clients_organization_tenant_fkey'
          AND conrelid = 'service_clients'::regclass
    ) THEN
        ALTER TABLE service_clients
            ADD CONSTRAINT service_clients_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
END
$$;

ALTER TABLE resources
    DROP CONSTRAINT IF EXISTS resources_organization_tenant_scope_check;
ALTER TABLE resources
    ADD CONSTRAINT resources_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

ALTER TABLE oidc_clients
    DROP CONSTRAINT IF EXISTS oidc_clients_organization_tenant_scope_check;
ALTER TABLE oidc_clients
    ADD CONSTRAINT oidc_clients_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

ALTER TABLE service_clients
    DROP CONSTRAINT IF EXISTS service_clients_organization_tenant_scope_check;
ALTER TABLE service_clients
    ADD CONSTRAINT service_clients_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

CREATE INDEX IF NOT EXISTS idx_resources_tenant_organization
    ON resources (tenant_id, organization_id, active);
CREATE INDEX IF NOT EXISTS idx_oidc_clients_tenant_organization
    ON oidc_clients (tenant_id, organization_id, active)
    WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_service_clients_tenant_organization
    ON service_clients (tenant_id, organization_id, active)
    WHERE tenant_id IS NOT NULL;

CREATE OR REPLACE FUNCTION set_organization_tenant_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
BEGIN
    IF NEW.organization_id IS NULL THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'platform object cannot carry a Tenant scope'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    SELECT organization.tenant_id
    INTO expected_tenant_id
    FROM organizations AS organization
    WHERE organization.id = NEW.organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'organization does not exist for Tenant scope'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'organization and Tenant scopes do not match'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_resources_tenant_scope ON resources;
CREATE TRIGGER trg_resources_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON resources
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();

DROP TRIGGER IF EXISTS trg_oidc_clients_tenant_scope ON oidc_clients;
CREATE TRIGGER trg_oidc_clients_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON oidc_clients
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();

DROP TRIGGER IF EXISTS trg_service_clients_tenant_scope ON service_clients;
CREATE TRIGGER trg_service_clients_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON service_clients
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();
