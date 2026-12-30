-- Revoke or restore the synthetic administrator's application read permission.
-- psql -v organization_id=ID -v action=revoke|restore -f permission.sql
\set ON_ERROR_STOP on
BEGIN;
DO $$ BEGIN
    IF current_database() !~ '^keylo_console_applications_browser_[a-z0-9_]+$' THEN
        RAISE EXCEPTION 'refusing a database outside the browser acceptance prefix';
    END IF;
END $$;
SELECT set_config('keylo.scope', 'global', true);
CREATE TEMP TABLE browser_input (organization_id text NOT NULL, action text NOT NULL) ON COMMIT DROP;
INSERT INTO browser_input VALUES (:'organization_id', :'action');
DO $$ DECLARE requested_action text; BEGIN
    SELECT action INTO requested_action FROM browser_input;
    IF requested_action NOT IN ('revoke', 'restore')
       OR NOT EXISTS (
           SELECT 1 FROM organizations o JOIN browser_input i ON i.organization_id = o.id
           JOIN organization_memberships m ON m.organization_id = o.id AND m.status = 'active'
           JOIN principals p ON p.id = m.principal_id AND p.principal_type = 'user' AND p.active
           JOIN users u ON u.id = p.ref_id AND u.active AND u.user_class = 'external_customer'
           JOIN organization_role_bindings b ON b.organization_id = o.id AND b.principal_id = p.id
                AND b.role_id = 'keylo-console-org-admin'
           WHERE o.name = 'Browser applications primary' AND o.kind = 'customer'
             AND u.username = 'browser-applications-admin-acceptance-keylo-01'
       ) OR NOT EXISTS (
           SELECT 1 FROM applications a JOIN browser_input i ON i.organization_id = a.organization_id
           WHERE a.slug = 'browser-app-01' AND a.name = 'Browser application 01'
       ) OR NOT EXISTS (SELECT 1 FROM permissions WHERE name = 'organization.applications.read') THEN
        RAISE EXCEPTION 'synthetic browser acceptance records or action are invalid';
    END IF;
    IF requested_action = 'revoke' THEN
        DELETE FROM role_permissions WHERE role_id = 'keylo-console-org-admin'
        AND permission_id IN (SELECT id FROM permissions WHERE name = 'organization.applications.read');
    ELSE
        INSERT INTO role_permissions (role_id, permission_id)
        SELECT 'keylo-console-org-admin', id FROM permissions WHERE name = 'organization.applications.read'
        ON CONFLICT DO NOTHING;
    END IF;
END $$;
COMMIT;
