-- Only the built-in administrators receive login statistics access.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-login-statistics-read', 'platform.login_statistics.read', 'Read platform login statistics'),
       ('keylo-console-org-login-statistics-read', 'organization.login_statistics.read', 'Read organization login statistics')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM permissions WHERE id = 'keylo-console-platform-login-statistics-read'
                   AND name = 'platform.login_statistics.read')
       OR NOT EXISTS (SELECT 1 FROM permissions WHERE id = 'keylo-console-org-login-statistics-read'
                      AND name = 'organization.login_statistics.read')
       OR NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-platform-admin'
                      AND name = 'keylo_console_platform_admin' AND scope = 'platform'
                      AND system AND assignable_to = 'user')
       OR NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
                      AND name = 'organization_admin' AND scope = 'organization'
                      AND system AND assignable_to = 'user') THEN
        RAISE EXCEPTION 'console login statistics permissions or roles are incompatible';
    END IF;
END;
$$;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('keylo-console-platform-admin', 'keylo-console-platform-login-statistics-read'),
       ('keylo-console-org-admin', 'keylo-console-org-login-statistics-read')
ON CONFLICT DO NOTHING;
