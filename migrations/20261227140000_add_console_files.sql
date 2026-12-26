-- Organization files are available only in the selected tenant and organization.
-- The API validates UTF-8 text before storing bytes. Downloads recheck access.
SELECT set_config('keylo.scope', 'global', true);

CREATE TABLE IF NOT EXISTS console_files (
    id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255),
    media_type TEXT NOT NULL CHECK (media_type IN ('text/plain', 'text/csv')),
    size_bytes BIGINT NOT NULL CHECK (size_bytes BETWEEN 1 AND 1048576),
    content BYTEA NOT NULL CHECK (octet_length(content) = size_bytes),
    status TEXT NOT NULL DEFAULT 'ready' CHECK (status = 'ready'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_console_files_page
    ON console_files(tenant_id, organization_id, created_at DESC, id DESC);

ALTER TABLE console_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_files FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_files'::regclass
        AND polname = 'console_file_scope') THEN
        CREATE POLICY console_file_scope ON console_files
            USING (current_setting('keylo.scope', true) = 'tenant'
                AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
                AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), ''))
            WITH CHECK (current_setting('keylo.scope', true) = 'tenant'
                AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
                AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), ''));
    END IF;
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization'
        AND assignable_to = 'user' AND system) THEN
        RAISE EXCEPTION 'console organization administrator role has incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-files-read', 'organization.files.read', 'Read organization file metadata'),
       ('keylo-console-org-files-write', 'organization.files.write', 'Upload organization files'),
       ('keylo-console-org-files-download', 'organization.files.download', 'Download organization files')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions
WHERE name IN ('organization.files.read', 'organization.files.write', 'organization.files.download')
ON CONFLICT DO NOTHING;

-- Keep all previous actions and add the file creation outcome.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v6_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v6_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v6_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v6_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action = 'file.create' AND target_type = 'file' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v5_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v5_check;
END;
$$;
