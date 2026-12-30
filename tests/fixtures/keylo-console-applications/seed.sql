-- Run only in a fresh, isolated local browser-acceptance database.
-- psql -v organization_id=ID -f seed.sql (or pass this file on stdin).
\set ON_ERROR_STOP on
BEGIN;
DO $$ BEGIN
    IF current_database() !~ '^keylo_console_applications_browser_[a-z0-9_]+$' THEN
        RAISE EXCEPTION 'refusing a database outside the browser acceptance prefix';
    END IF;
END $$;
SELECT set_config('keylo.scope', 'global', true);
CREATE TEMP TABLE browser_input (organization_id text NOT NULL) ON COMMIT DROP;
INSERT INTO browser_input VALUES (:'organization_id');
DO $$ BEGIN
    IF (SELECT count(*) FROM organizations WHERE kind = 'customer') <> 1
       OR NOT EXISTS (
           SELECT 1 FROM organizations o JOIN browser_input i ON i.organization_id = o.id
           WHERE o.name = 'Browser applications primary' AND o.kind = 'customer' AND o.status = 'active'
       ) OR (SELECT count(*) FROM organization_memberships m
             JOIN browser_input i ON i.organization_id = m.organization_id) <> 1
       OR (SELECT count(*) FROM organization_memberships m
             JOIN browser_input i ON i.organization_id = m.organization_id
             JOIN principals p ON p.id = m.principal_id AND p.principal_type = 'user' AND p.active
             JOIN users u ON u.id = p.ref_id AND u.active AND u.user_class = 'external_customer'
             JOIN organization_role_bindings b ON b.organization_id = m.organization_id
                  AND b.principal_id = m.principal_id AND b.role_id = 'keylo-console-org-admin'
             WHERE m.status = 'active' AND u.username = 'browser-applications-admin-acceptance-keylo-01') <> 1
       OR EXISTS (SELECT 1 FROM applications)
       OR EXISTS (SELECT 1 FROM organizations WHERE slug = 'browser-applications-secondary') THEN
        RAISE EXCEPTION 'expected a fresh synthetic installation with one administrator and no applications';
    END IF;
END $$;

CREATE TEMP TABLE browser_secondary (id text NOT NULL) ON COMMIT DROP;
INSERT INTO browser_secondary VALUES (gen_random_uuid()::text);
INSERT INTO organizations (id, tenant_id, slug, name, kind, status)
SELECT s.id, o.tenant_id, 'browser-applications-secondary', 'Browser applications secondary', 'customer', 'active'
FROM organizations o JOIN browser_input i ON i.organization_id = o.id CROSS JOIN browser_secondary s;
INSERT INTO organization_memberships (organization_id, principal_id, status)
SELECT s.id, m.principal_id, 'active'
FROM organization_memberships m JOIN browser_input i ON i.organization_id = m.organization_id
CROSS JOIN browser_secondary s;
INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
SELECT s.id, b.principal_id, b.role_id
FROM organization_role_bindings b JOIN browser_input i ON i.organization_id = b.organization_id
CROSS JOIN browser_secondary s WHERE b.role_id = 'keylo-console-org-admin';

INSERT INTO applications (id, tenant_id, organization_id, slug, name, kind, status,
                          description, contact_email, api_base_url)
SELECT gen_random_uuid()::text, o.tenant_id, o.id,
       'browser-app-' || lpad(n::text, 2, '0'), 'Browser application ' || lpad(n::text, 2, '0'),
       (ARRAY['web', 'api', 'worker'])[1 + (n - 1) % 3],
       (ARRAY['active', 'disabled', 'archived'])[1 + (n - 1) % 3],
       'synthetic-private-description', 'synthetic-private@example.test', 'https://private.example.test'
FROM organizations o JOIN browser_input i ON i.organization_id = o.id CROSS JOIN generate_series(1, 24) n;
INSERT INTO applications (id, tenant_id, organization_id, slug, name, kind, status)
SELECT gen_random_uuid()::text, o.tenant_id, o.id,
       'browser-secondary-' || lpad(n::text, 2, '0'), 'Browser secondary ' || lpad(n::text, 2, '0'),
       'web', 'active'
FROM organizations o JOIN browser_secondary s ON s.id = o.id CROSS JOIN generate_series(1, 2) n;
SELECT i.organization_id AS primary_organization_id, s.id AS secondary_organization_id
FROM browser_input i CROSS JOIN browser_secondary s;
COMMIT;
