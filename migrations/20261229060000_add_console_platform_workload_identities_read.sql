-- Grant the workload binding directory to the built-in platform administrator.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-workload-identities-read', 'platform.workload_identities.read', 'Read platform workload identities')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM permissions
        WHERE id = 'keylo-console-platform-workload-identities-read' AND name = 'platform.workload_identities.read'
    ) OR NOT EXISTS (
        SELECT 1 FROM roles
        WHERE id = 'keylo-console-platform-admin' AND name = 'keylo_console_platform_admin'
          AND scope = 'platform' AND system AND assignable_to = 'user'
    ) THEN
        RAISE EXCEPTION 'console platform workload identity permission or role is incompatible';
    END IF;
END;
$$;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('keylo-console-platform-admin', 'keylo-console-platform-workload-identities-read')
ON CONFLICT DO NOTHING;
