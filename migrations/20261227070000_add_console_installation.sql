-- Product browser sessions share Keylo users, principals and organization roles.
-- A session may precede organization selection; selected organizations must
-- belong to the same tenant as the session.
ALTER TABLE users ADD COLUMN IF NOT EXISTS browser_auth_version BIGINT NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION keylo_increment_browser_auth_version()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.active IS DISTINCT FROM OLD.active
       OR NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        NEW.browser_auth_version := OLD.browser_auth_version + 1;
    ELSE
        NEW.browser_auth_version := OLD.browser_auth_version;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_keylo_browser_auth_version ON users;
CREATE TRIGGER trg_keylo_browser_auth_version
BEFORE UPDATE OF active, password_hash ON users
FOR EACH ROW EXECUTE FUNCTION keylo_increment_browser_auth_version();

CREATE TABLE IF NOT EXISTS console_browser_sessions (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    browser_auth_version BIGINT NOT NULL,
    organization_id TEXT,
    tenant_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations(id, tenant_id) ON DELETE CASCADE,
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_console_browser_sessions_user
    ON console_browser_sessions (user_id, expires_at);
ALTER TABLE console_browser_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_browser_sessions FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy
        WHERE polrelid = 'console_browser_sessions'::regclass
          AND polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON console_browser_sessions
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END;
$$;

-- Fixed organization roles are distinct from platform roles. Fail if a
-- pre-existing name or ID has a different meaning.
INSERT INTO roles (id, name, description, assignable_to, system, scope)
VALUES ('keylo-console-org-admin', 'organization_admin', 'Organization administrator', 'user', TRUE, 'organization'),
       ('keylo-console-org-member', 'organization_member', 'Ordinary organization member', 'user', TRUE, 'organization')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
                   AND name = 'organization_admin' AND scope = 'organization'
                   AND assignable_to = 'user' AND system)
       OR NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-member'
                      AND name = 'organization_member' AND scope = 'organization'
                      AND assignable_to = 'user' AND system) THEN
        RAISE EXCEPTION 'console organization roles have incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-invitations-create', 'organization.invitations.create', 'Invite organization members'),
       ('keylo-console-members-read', 'organization.members.read', 'Read organization members'),
       ('keylo-console-roles-read', 'organization.roles.read', 'Read organization roles'),
       ('keylo-console-member-roles-read', 'organization.members.roles.read', 'Read member roles'),
       ('keylo-console-member-roles-write', 'organization.members.roles.write', 'Change member roles'),
       ('keylo-console-audit-read', 'organization.audit.read', 'Read organization audit events')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions
WHERE name IN ('organization.invitations.create', 'organization.members.read',
               'organization.roles.read', 'organization.members.roles.read',
               'organization.members.roles.write', 'organization.audit.read')
ON CONFLICT DO NOTHING;
