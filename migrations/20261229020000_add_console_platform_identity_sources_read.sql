-- Grant the identity-source directory permission to the built-in platform administrator.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-identity-sources-read', 'platform.identity_sources.read', 'Read platform identity sources')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM permissions
        WHERE id = 'keylo-console-platform-identity-sources-read' AND name = 'platform.identity_sources.read'
    ) OR NOT EXISTS (
        SELECT 1 FROM roles
        WHERE id = 'keylo-console-platform-admin' AND name = 'keylo_console_platform_admin'
          AND scope = 'platform' AND system AND assignable_to = 'user'
    ) THEN
        RAISE EXCEPTION 'console platform identity source permission or role is incompatible';
    END IF;
END;
$$;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('keylo-console-platform-admin', 'keylo-console-platform-identity-sources-read')
ON CONFLICT DO NOTHING;
