-- Announcement content is plain text. Organization rows retain both scope keys.
CREATE TABLE IF NOT EXISTS console_platform_announcements (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 120),
    body TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 3000),
    audience TEXT NOT NULL CHECK (audience IN ('all', 'managers')),
    status TEXT NOT NULL CHECK (status IN ('draft', 'published', 'withdrawn', 'archived')),
    starts_at TIMESTAMPTZ,
    ends_at TIMESTAMPTZ,
    published_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    CHECK (starts_at IS NULL OR ends_at IS NULL OR ends_at > starts_at),
    CHECK (status <> 'published' OR published_at IS NOT NULL)
);
CREATE TABLE IF NOT EXISTS console_organization_announcements (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 120),
    body TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 3000),
    audience TEXT NOT NULL CHECK (audience IN ('all', 'managers')),
    status TEXT NOT NULL CHECK (status IN ('draft', 'published', 'withdrawn', 'archived')),
    starts_at TIMESTAMPTZ,
    ends_at TIMESTAMPTZ,
    published_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id),
    CHECK (starts_at IS NULL OR ends_at IS NULL OR ends_at > starts_at),
    CHECK (status <> 'published' OR published_at IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_console_platform_announcements_page
    ON console_platform_announcements(updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_console_org_announcements_page
    ON console_organization_announcements(tenant_id, organization_id, updated_at DESC, id DESC);
ALTER TABLE console_platform_announcements ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_platform_announcements FORCE ROW LEVEL SECURITY;
ALTER TABLE console_organization_announcements ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_organization_announcements FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_announcements'::regclass
        AND polname = 'console_announcement_read') THEN
        CREATE POLICY console_announcement_read ON console_platform_announcements FOR SELECT USING (
            current_setting('keylo.scope', true) = 'global' OR
            (current_setting('keylo.scope', true) = 'tenant' AND status = 'published'
             AND (audience = 'all' OR current_setting('keylo.console_platform_publisher', true) = 'true')
             AND (starts_at IS NULL OR starts_at <= CURRENT_TIMESTAMP)
             AND (ends_at IS NULL OR ends_at > CURRENT_TIMESTAMP)));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_announcements'::regclass
        AND polname = 'console_announcement_insert') THEN
        CREATE POLICY console_announcement_insert ON console_platform_announcements FOR INSERT
            WITH CHECK (current_setting('keylo.scope', true) = 'global');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_announcements'::regclass
        AND polname = 'console_announcement_update') THEN
        CREATE POLICY console_announcement_update ON console_platform_announcements FOR UPDATE
            USING (current_setting('keylo.scope', true) = 'global')
            WITH CHECK (current_setting('keylo.scope', true) = 'global');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_organization_announcements'::regclass
        AND polname = 'console_announcement_scope') THEN
        CREATE POLICY console_announcement_scope ON console_organization_announcements USING (
            public.keylo_rls_scope_allows(tenant_id) AND (current_setting('keylo.scope', true) = 'global'
                OR organization_id = NULLIF(current_setting('keylo.console_organization_id', true), '')))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id) AND (current_setting('keylo.scope', true) = 'global'
                OR organization_id = NULLIF(current_setting('keylo.console_organization_id', true), '')));
    END IF;
END;
$$;
INSERT INTO permissions (id, name, description)
SELECT 'keylo-console-' || replace(name, '.', '-'), name, 'Manage product announcements'
FROM unnest(ARRAY['platform.announcements.read', 'platform.announcements.write', 'platform.announcements.publish',
                  'organization.announcements.read', 'organization.announcements.write', 'organization.announcements.publish']) AS name
ON CONFLICT (name) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-platform-admin', id FROM permissions
WHERE name IN ('platform.announcements.read', 'platform.announcements.write', 'platform.announcements.publish')
ON CONFLICT DO NOTHING;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_v3_check') THEN
        ALTER TABLE console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v3_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement'));
    END IF;
    ALTER TABLE console_platform_audit_events DROP CONSTRAINT IF EXISTS console_platform_audit_actions_v2_check;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v5_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v5_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v5_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v5_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v4_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v4_check;
END;
$$;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions
WHERE name IN ('organization.announcements.read', 'organization.announcements.write', 'organization.announcements.publish')
ON CONFLICT DO NOTHING;
