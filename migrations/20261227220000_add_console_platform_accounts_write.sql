-- Grant account status changes only to the built-in platform administrator.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-accounts-write', 'platform.accounts.write', 'Change platform account status')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM permissions
        WHERE id = 'keylo-console-platform-accounts-write' AND name = 'platform.accounts.write'
    ) OR NOT EXISTS (
        SELECT 1 FROM roles
        WHERE id = 'keylo-console-platform-admin' AND name = 'keylo_console_platform_admin'
          AND scope = 'platform' AND system AND assignable_to = 'user'
    ) THEN
        RAISE EXCEPTION 'console platform account write permission or role is incompatible';
    END IF;
END;
$$;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('keylo-console-platform-admin', 'keylo-console-platform-accounts-write')
ON CONFLICT DO NOTHING;

-- Install the new audit constraint before removing the previous one.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_v4_check') THEN
        ALTER TABLE console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v4_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
                OR (action IN ('account.enable', 'account.disable') AND target_type = 'account'));
    END IF;
    ALTER TABLE console_platform_audit_events DROP CONSTRAINT IF EXISTS console_platform_audit_actions_v3_check;
END;
$$;
