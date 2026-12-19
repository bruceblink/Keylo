-- Extend the K3 Tenant boundary to browser sessions and audit evidence.
-- Sessions derive scope from a user's active Organization membership. Audit
-- evidence keeps platform/unknown actors NULL and only derives a Tenant when
-- the stored actor or Organization provides an unambiguous mapping.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE oidc_browser_sessions
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

ALTER TABLE authorization_audit_logs
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

-- A historical session can be mapped when all of the user's memberships point
-- to one Tenant. Multiple historical Tenants are ambiguous and fail below.
WITH session_tenant_candidates AS (
    SELECT session.id AS session_id,
           MIN(organization.tenant_id) AS tenant_id
    FROM sessions AS session
    INNER JOIN principals AS principal
        ON principal.principal_type = 'user'
       AND principal.ref_id = session.user_id
    INNER JOIN organization_memberships AS membership
        ON membership.principal_id = principal.id
    INNER JOIN organizations AS organization
        ON organization.id = membership.organization_id
    GROUP BY session.id
    HAVING COUNT(DISTINCT organization.tenant_id) = 1
)
UPDATE sessions AS session
SET tenant_id = candidate.tenant_id
FROM session_tenant_candidates AS candidate
WHERE candidate.session_id = session.id
  AND session.tenant_id IS NULL;

WITH browser_session_tenant_candidates AS (
    SELECT session.id AS session_id,
           MIN(organization.tenant_id) AS tenant_id
    FROM oidc_browser_sessions AS session
    INNER JOIN principals AS principal
        ON principal.principal_type = 'user'
       AND principal.ref_id = session.user_id
    INNER JOIN organization_memberships AS membership
        ON membership.principal_id = principal.id
    INNER JOIN organizations AS organization
        ON organization.id = membership.organization_id
    GROUP BY session.id
    HAVING COUNT(DISTINCT organization.tenant_id) = 1
)
UPDATE oidc_browser_sessions AS session
SET tenant_id = candidate.tenant_id
FROM browser_session_tenant_candidates AS candidate
WHERE candidate.session_id = session.id
  AND session.tenant_id IS NULL;

-- Audit actors are intentionally stored as text for compatibility. Resolve
-- only actors that match a known Principal with one historical Tenant. A
-- platform client or an unknown/public actor remains platform-scoped (NULL).
WITH audit_tenant_candidates AS (
    SELECT audit.id AS audit_id,
           MIN(organization.tenant_id) AS tenant_id
    FROM audit_logs AS audit
    INNER JOIN principals AS principal
        ON principal.id = audit.actor
        OR principal.subject = audit.actor
        OR principal.ref_id = audit.actor
    INNER JOIN organization_memberships AS membership
        ON membership.principal_id = principal.id
    INNER JOIN organizations AS organization
        ON organization.id = membership.organization_id
    WHERE audit.actor IS NOT NULL
    GROUP BY audit.id
    HAVING COUNT(DISTINCT organization.tenant_id) = 1
)
UPDATE audit_logs AS audit
SET tenant_id = candidate.tenant_id
FROM audit_tenant_candidates AS candidate
WHERE candidate.audit_id = audit.id
  AND audit.tenant_id IS NULL;

UPDATE authorization_audit_logs AS audit
SET tenant_id = organization.tenant_id
FROM organizations AS organization
WHERE audit.organization_id = organization.id
  AND audit.tenant_id IS NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT session.id
        FROM sessions AS session
        INNER JOIN principals AS principal
            ON principal.principal_type = 'user'
           AND principal.ref_id = session.user_id
        INNER JOIN organization_memberships AS membership
            ON membership.principal_id = principal.id
        INNER JOIN organizations AS organization
            ON organization.id = membership.organization_id
        GROUP BY session.id
        HAVING COUNT(DISTINCT organization.tenant_id) > 1
    ) THEN
        RAISE EXCEPTION 'sessions have ambiguous historical Tenant membership';
    END IF;
    IF EXISTS (
        SELECT session.id
        FROM oidc_browser_sessions AS session
        INNER JOIN principals AS principal
            ON principal.principal_type = 'user'
           AND principal.ref_id = session.user_id
        INNER JOIN organization_memberships AS membership
            ON membership.principal_id = principal.id
        INNER JOIN organizations AS organization
            ON organization.id = membership.organization_id
        GROUP BY session.id
        HAVING COUNT(DISTINCT organization.tenant_id) > 1
    ) THEN
        RAISE EXCEPTION 'oidc_browser_sessions have ambiguous historical Tenant membership';
    END IF;
    IF EXISTS (
        SELECT audit.id
        FROM audit_logs AS audit
        INNER JOIN principals AS principal
            ON principal.id = audit.actor
            OR principal.subject = audit.actor
            OR principal.ref_id = audit.actor
        INNER JOIN organization_memberships AS membership
            ON membership.principal_id = principal.id
        INNER JOIN organizations AS organization
            ON organization.id = membership.organization_id
        WHERE audit.actor IS NOT NULL
        GROUP BY audit.id
        HAVING COUNT(DISTINCT organization.tenant_id) > 1
    ) THEN
        RAISE EXCEPTION 'audit_logs have ambiguous historical actor Tenant membership';
    END IF;
    IF EXISTS (
        SELECT audit.id
        FROM authorization_audit_logs AS audit
        LEFT JOIN organizations AS organization
            ON organization.id = audit.organization_id
        WHERE audit.organization_id IS NOT NULL
          AND (
              organization.id IS NULL
              OR audit.tenant_id IS NULL
              OR audit.tenant_id IS DISTINCT FROM organization.tenant_id
          )
    ) THEN
        RAISE EXCEPTION
            'authorization_audit_logs contain an unknown or mismatched Organization-to-Tenant mapping';
    END IF;
    IF EXISTS (
        SELECT 1 FROM sessions WHERE tenant_id IS NOT NULL
          AND NOT EXISTS (
              SELECT 1
              FROM principals AS principal
              INNER JOIN organization_memberships AS membership
                  ON membership.principal_id = principal.id
              INNER JOIN organizations AS organization
                  ON organization.id = membership.organization_id
              WHERE principal.principal_type = 'user'
                AND principal.ref_id = sessions.user_id
                AND organization.tenant_id = sessions.tenant_id
          )
    ) OR EXISTS (
        SELECT 1 FROM oidc_browser_sessions WHERE tenant_id IS NOT NULL
          AND NOT EXISTS (
              SELECT 1
              FROM principals AS principal
              INNER JOIN organization_memberships AS membership
                  ON membership.principal_id = principal.id
              INNER JOIN organizations AS organization
                  ON organization.id = membership.organization_id
              WHERE principal.principal_type = 'user'
                AND principal.ref_id = oidc_browser_sessions.user_id
                AND organization.tenant_id = oidc_browser_sessions.tenant_id
          )
    ) THEN
        RAISE EXCEPTION 'session Tenant scope has no matching user membership';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM audit_logs AS audit
        WHERE audit.tenant_id IS NOT NULL
          AND NOT EXISTS (
              SELECT 1
              FROM principals AS principal
              INNER JOIN organization_memberships AS membership
                  ON membership.principal_id = principal.id
              INNER JOIN organizations AS organization
                  ON organization.id = membership.organization_id
              WHERE (principal.id = audit.actor
                     OR principal.subject = audit.actor
                     OR principal.ref_id = audit.actor)
                AND organization.tenant_id = audit.tenant_id
          )
    ) THEN
        RAISE EXCEPTION 'audit_logs Tenant scope has no matching actor membership';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM sessions
        WHERE tenant_id IS NOT NULL
          AND tenant_id = ''
    ) OR EXISTS (
        SELECT 1
        FROM oidc_browser_sessions
        WHERE tenant_id IS NOT NULL
          AND tenant_id = ''
    ) OR EXISTS (
        SELECT 1
        FROM audit_logs
        WHERE tenant_id IS NOT NULL
          AND tenant_id = ''
    ) OR EXISTS (
        SELECT 1
        FROM authorization_audit_logs
        WHERE tenant_id IS NOT NULL
          AND tenant_id = ''
    ) THEN
        RAISE EXCEPTION 'Tenant scope contains an empty identifier';
    END IF;
END
$$;

ALTER TABLE authorization_audit_logs
    DROP CONSTRAINT IF EXISTS authorization_audit_logs_organization_tenant_scope_check;
ALTER TABLE authorization_audit_logs
    ADD CONSTRAINT authorization_audit_logs_organization_tenant_scope_check
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL));

CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user_created
    ON sessions (tenant_id, user_id, created_at DESC)
    WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_oidc_browser_sessions_tenant_user_created
    ON oidc_browser_sessions (tenant_id, user_id, created_at DESC)
    WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_created
    ON audit_logs (tenant_id, created_at DESC)
    WHERE tenant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_authorization_audit_tenant_created
    ON authorization_audit_logs (tenant_id, created_at DESC)
    WHERE tenant_id IS NOT NULL;

CREATE OR REPLACE FUNCTION set_user_tenant_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
    tenant_count INTEGER;
    current_tenant_id TEXT;
BEGIN
    SELECT COUNT(DISTINCT organization.tenant_id)::INTEGER,
           MIN(organization.tenant_id)
    INTO tenant_count, expected_tenant_id
    FROM users AS user_account
    INNER JOIN principals AS principal
        ON principal.principal_type = 'user'
       AND principal.ref_id = user_account.id
       AND principal.active = TRUE
    INNER JOIN organization_memberships AS membership
        ON membership.principal_id = principal.id
       AND membership.status = 'active'
    INNER JOIN organizations AS organization
        ON organization.id = membership.organization_id
       AND organization.status = 'active'
    WHERE user_account.id = NEW.user_id
      AND user_account.active = TRUE;
    IF tenant_count > 1 THEN
        RAISE EXCEPTION 'user has ambiguous active Tenant membership'
            USING ERRCODE = '23514';
    END IF;
    IF tenant_count = 0 THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'platform session cannot carry a Tenant scope'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    current_tenant_id := NULLIF(current_setting('keylo.tenant_id', true), '');
    IF current_tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'session write requires the verified Tenant context'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'user and Tenant scopes do not match'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sessions_tenant_scope ON sessions;
CREATE TRIGGER trg_sessions_tenant_scope
BEFORE INSERT OR UPDATE OF user_id, tenant_id ON sessions
FOR EACH ROW EXECUTE FUNCTION set_user_tenant_scope();

DROP TRIGGER IF EXISTS trg_oidc_browser_sessions_tenant_scope ON oidc_browser_sessions;
CREATE TRIGGER trg_oidc_browser_sessions_tenant_scope
BEFORE INSERT OR UPDATE OF user_id, tenant_id ON oidc_browser_sessions
FOR EACH ROW EXECUTE FUNCTION set_user_tenant_scope();

CREATE OR REPLACE FUNCTION set_audit_actor_tenant_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
    tenant_count INTEGER;
    current_tenant_id TEXT;
BEGIN
    IF NEW.actor IS NULL THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'audit without an actor cannot carry a Tenant scope'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    SELECT COUNT(DISTINCT organization.tenant_id)::INTEGER,
           MIN(organization.tenant_id)
    INTO tenant_count, expected_tenant_id
    FROM principals AS principal
    INNER JOIN organization_memberships AS membership
        ON membership.principal_id = principal.id
       AND membership.status = 'active'
    INNER JOIN organizations AS organization
        ON organization.id = membership.organization_id
       AND organization.status = 'active'
    WHERE principal.id = NEW.actor
       OR principal.subject = NEW.actor
       OR principal.ref_id = NEW.actor;
    IF tenant_count > 1 THEN
        RAISE EXCEPTION 'audit actor has ambiguous active Tenant membership'
            USING ERRCODE = '23514';
    END IF;
    IF tenant_count = 0 THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'unknown or platform audit actor cannot carry a Tenant scope'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    current_tenant_id := NULLIF(current_setting('keylo.tenant_id', true), '');
    IF current_tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'audit write requires the verified Tenant context'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'audit actor and Tenant scopes do not match'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_tenant_scope ON audit_logs;
CREATE TRIGGER trg_audit_logs_tenant_scope
BEFORE INSERT OR UPDATE OF actor, tenant_id ON audit_logs
FOR EACH ROW EXECUTE FUNCTION set_audit_actor_tenant_scope();

CREATE OR REPLACE FUNCTION set_authorization_audit_tenant_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
BEGIN
    IF NEW.organization_id IS NULL THEN
        IF NEW.tenant_id IS NOT NULL THEN
            RAISE EXCEPTION 'platform authorization audit cannot carry a Tenant scope'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    SELECT organization.tenant_id
    INTO expected_tenant_id
    FROM organizations AS organization
    WHERE organization.id = NEW.organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'authorization audit Organization does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.tenant_id IS NULL THEN
        NEW.tenant_id := expected_tenant_id;
    ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
        RAISE EXCEPTION 'authorization audit Organization and Tenant scopes do not match'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_authorization_audit_logs_tenant_scope ON authorization_audit_logs;
CREATE TRIGGER trg_authorization_audit_logs_tenant_scope
BEFORE INSERT OR UPDATE OF organization_id, tenant_id ON authorization_audit_logs
FOR EACH ROW EXECUTE FUNCTION set_authorization_audit_tenant_scope();

CREATE OR REPLACE FUNCTION enforce_authorization_audit_scope_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR (
           OLD.tenant_id IS NOT NULL
           AND NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       ) THEN
        RAISE EXCEPTION 'authorization audit scope is immutable'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'authorization_audit_scope_immutable';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_authorization_audit_scope_immutable ON authorization_audit_logs;
CREATE TRIGGER trg_authorization_audit_scope_immutable
BEFORE UPDATE OF organization_id, tenant_id ON authorization_audit_logs
FOR EACH ROW EXECUTE FUNCTION enforce_authorization_audit_scope_immutability();
