-- Extend the K3 Tenant boundary to devices, machine credentials, and refresh
-- sessions. Platform rows keep organization_id and tenant_id NULL.
-- Unknown organization mappings fail the migration instead of being assigned
-- to the default Tenant implicitly.

ALTER TABLE device_principal_scopes
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE machine_credentials
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE refresh_sessions
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

UPDATE device_principal_scopes AS device_scope
SET tenant_id = organization.tenant_id
FROM organizations AS organization
WHERE device_scope.organization_id = organization.id
  AND device_scope.tenant_id IS NULL;

UPDATE machine_credentials AS credential
SET tenant_id = organization.tenant_id
FROM organizations AS organization
WHERE credential.organization_id = organization.id
  AND credential.tenant_id IS NULL;

UPDATE refresh_sessions AS session
SET tenant_id = organization.tenant_id
FROM organizations AS organization
WHERE session.organization_id = organization.id
  AND session.tenant_id IS NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM device_principal_scopes AS device_scope
        LEFT JOIN organizations AS organization
            ON organization.id = device_scope.organization_id
        WHERE device_scope.organization_id IS NOT NULL
          AND (
              organization.id IS NULL
              OR device_scope.tenant_id IS NULL
              OR device_scope.tenant_id IS DISTINCT FROM organization.tenant_id
          )
    ) THEN
        RAISE EXCEPTION
            'device_principal_scopes contain an unknown or mismatched Organization-to-Tenant mapping';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM machine_credentials AS credential
        LEFT JOIN organizations AS organization
            ON organization.id = credential.organization_id
        WHERE credential.organization_id IS NOT NULL
          AND (
              organization.id IS NULL
              OR credential.tenant_id IS NULL
              OR credential.tenant_id IS DISTINCT FROM organization.tenant_id
          )
    ) THEN
        RAISE EXCEPTION
            'machine_credentials contain an unknown or mismatched Organization-to-Tenant mapping';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM refresh_sessions AS session
        LEFT JOIN organizations AS organization
            ON organization.id = session.organization_id
        WHERE session.organization_id IS NOT NULL
          AND (
              organization.id IS NULL
              OR session.tenant_id IS NULL
              OR session.tenant_id IS DISTINCT FROM organization.tenant_id
          )
    ) THEN
        RAISE EXCEPTION
            'refresh_sessions contain an unknown or mismatched Organization-to-Tenant mapping';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM device_principal_scopes
        WHERE (organization_id IS NULL) <> (tenant_id IS NULL)
    ) OR EXISTS (
        SELECT 1
        FROM machine_credentials
        WHERE (organization_id IS NULL) <> (tenant_id IS NULL)
    ) OR EXISTS (
        SELECT 1
        FROM refresh_sessions
        WHERE (organization_id IS NULL) <> (tenant_id IS NULL)
    ) THEN
        RAISE EXCEPTION
            'Tenant scope is incomplete for a device, machine credential, or refresh session';
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'device_principal_scopes_organization_tenant_fkey'
          AND conrelid = 'device_principal_scopes'::regclass
    ) THEN
        ALTER TABLE device_principal_scopes
            ADD CONSTRAINT device_principal_scopes_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'machine_credentials_organization_tenant_fkey'
          AND conrelid = 'machine_credentials'::regclass
    ) THEN
        ALTER TABLE machine_credentials
            ADD CONSTRAINT machine_credentials_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'refresh_sessions_organization_tenant_fkey'
          AND conrelid = 'refresh_sessions'::regclass
    ) THEN
        ALTER TABLE refresh_sessions
            ADD CONSTRAINT refresh_sessions_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
END
$$;

ALTER TABLE device_principal_scopes
    DROP CONSTRAINT IF EXISTS device_principal_scopes_organization_tenant_scope_check;
ALTER TABLE device_principal_scopes
    ADD CONSTRAINT device_principal_scopes_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

ALTER TABLE machine_credentials
    DROP CONSTRAINT IF EXISTS machine_credentials_organization_tenant_scope_check;
ALTER TABLE machine_credentials
    ADD CONSTRAINT machine_credentials_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

ALTER TABLE refresh_sessions
    DROP CONSTRAINT IF EXISTS refresh_sessions_organization_tenant_scope_check;
ALTER TABLE refresh_sessions
    ADD CONSTRAINT refresh_sessions_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

CREATE INDEX IF NOT EXISTS idx_device_principal_scopes_tenant_organization
    ON device_principal_scopes (tenant_id, organization_id, principal_id)
    WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_machine_credentials_tenant_organization
    ON machine_credentials (tenant_id, organization_id, principal_id, created_at DESC)
    WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_refresh_sessions_tenant_organization_active
    ON refresh_sessions (tenant_id, organization_id, issued_at DESC)
    WHERE tenant_id IS NOT NULL AND revoked_at IS NULL;

-- The shared trigger fills tenant_id only from the persisted Organization
-- mapping and rejects a client-supplied mismatch. It intentionally does not
-- accept a raw Tenant ID as an authorization input.
DROP TRIGGER IF EXISTS trg_device_principal_scopes_tenant_scope ON device_principal_scopes;
CREATE TRIGGER trg_device_principal_scopes_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON device_principal_scopes
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();

DROP TRIGGER IF EXISTS trg_machine_credentials_tenant_scope ON machine_credentials;
CREATE TRIGGER trg_machine_credentials_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON machine_credentials
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();

DROP TRIGGER IF EXISTS trg_refresh_sessions_tenant_scope ON refresh_sessions;
CREATE TRIGGER trg_refresh_sessions_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON refresh_sessions
FOR EACH ROW EXECUTE FUNCTION set_organization_tenant_scope();

-- A device or machine credential must keep its existing authorization
-- boundary. A replacement credential/device is required for a new scope.
CREATE OR REPLACE FUNCTION enforce_machine_scope_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR (
           OLD.tenant_id IS NOT NULL
           AND NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       ) THEN
        RAISE EXCEPTION 'machine authorization scope is immutable'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'machine_authorization_scope_immutable';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_machine_credentials_scope_immutable ON machine_credentials;
CREATE TRIGGER trg_machine_credentials_scope_immutable
BEFORE UPDATE OF organization_id, tenant_id ON machine_credentials
FOR EACH ROW EXECUTE FUNCTION enforce_machine_scope_immutability();

CREATE OR REPLACE FUNCTION enforce_refresh_session_scope_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR (
           OLD.tenant_id IS NOT NULL
           AND NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       ) THEN
        RAISE EXCEPTION 'refresh session authorization scope is immutable'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'refresh_session_scope_immutable';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_refresh_sessions_scope_immutable ON refresh_sessions;
CREATE TRIGGER trg_refresh_sessions_scope_immutable
BEFORE UPDATE OF organization_id, tenant_id ON refresh_sessions
FOR EACH ROW EXECUTE FUNCTION enforce_refresh_session_scope_immutability();
