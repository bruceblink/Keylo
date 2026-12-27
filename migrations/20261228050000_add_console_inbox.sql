-- A receipt belongs to the account that was eligible when the announcement was published.
-- Existing publications are intentionally not backfilled.
CREATE UNIQUE INDEX IF NOT EXISTS idx_console_org_announcement_inbox_reference
    ON public.console_organization_announcements(id, organization_id, tenant_id);

CREATE TABLE IF NOT EXISTS public.console_inbox_messages (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    platform_announcement_id TEXT REFERENCES public.console_platform_announcements(id) ON DELETE CASCADE,
    organization_announcement_id TEXT,
    organization_id TEXT,
    tenant_id TEXT,
    publication_version BIGINT NOT NULL CHECK (publication_version > 0),
    read_at TIMESTAMPTZ,
    starred BOOLEAN NOT NULL DEFAULT FALSE,
    state_version BIGINT NOT NULL DEFAULT 1 CHECK (state_version > 0),
    CONSTRAINT console_inbox_source_check CHECK (
        (platform_announcement_id IS NOT NULL AND organization_announcement_id IS NULL
            AND organization_id IS NULL AND tenant_id IS NULL)
        OR (platform_announcement_id IS NULL AND organization_announcement_id IS NOT NULL
            AND organization_id IS NOT NULL AND tenant_id IS NOT NULL)),
    CONSTRAINT console_inbox_organization_source_fk
        FOREIGN KEY (organization_announcement_id, organization_id, tenant_id)
        REFERENCES public.console_organization_announcements(id, organization_id, tenant_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_console_inbox_platform_recipient
    ON public.console_inbox_messages(user_id, platform_announcement_id, publication_version)
    WHERE platform_announcement_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_console_inbox_organization_recipient
    ON public.console_inbox_messages(user_id, organization_announcement_id, publication_version)
    WHERE organization_announcement_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_console_inbox_user_organization
    ON public.console_inbox_messages(user_id, organization_id);

ALTER TABLE public.console_inbox_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.console_inbox_messages FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'public.console_inbox_messages'::regclass
        AND polname = 'console_inbox_read') THEN
        CREATE POLICY console_inbox_read ON public.console_inbox_messages FOR SELECT
            USING (user_id = NULLIF(current_setting('keylo.inbox_user_id', true), ''));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'public.console_inbox_messages'::regclass
        AND polname = 'console_inbox_insert') THEN
        CREATE POLICY console_inbox_insert ON public.console_inbox_messages FOR INSERT WITH CHECK (
            (platform_announcement_id IS NOT NULL AND current_setting('keylo.scope', true) = 'global')
            OR (organization_announcement_id IS NOT NULL
                AND current_setting('keylo.scope', true) = 'tenant'
                AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
                AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), '')));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'public.console_inbox_messages'::regclass
        AND polname = 'console_inbox_update') THEN
        CREATE POLICY console_inbox_update ON public.console_inbox_messages FOR UPDATE
            USING (user_id = NULLIF(current_setting('keylo.inbox_user_id', true), ''))
            WITH CHECK (user_id = NULLIF(current_setting('keylo.inbox_user_id', true), ''));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_v6_check') THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v6_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
                OR (action IN ('account.enable', 'account.disable', 'account.profile.replace') AND target_type = 'account')
                OR (action = 'inbox.state.replace' AND target_type = 'inbox_message'));
    END IF;
    ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT IF EXISTS console_platform_audit_actions_v5_check;
END;
$$;
