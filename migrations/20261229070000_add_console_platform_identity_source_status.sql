-- Register the existing write permission without granting it to any role.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-identity-sources-write', 'platform.identity_sources.write', 'Change platform identity source status')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM permissions WHERE name = 'platform.identity_sources.write') THEN
        RAISE EXCEPTION 'platform identity source write permission is incompatible';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_platform_audit_events'::regclass
        AND conname IN ('console_platform_audit_actions_v8_check', 'console_platform_audit_actions_check')) THEN
        RAISE EXCEPTION 'previous platform audit constraint is missing';
    END IF;
END;
$$;

-- Increment on every update, including changes made by the legacy API.
ALTER TABLE public.identity_sources ADD COLUMN IF NOT EXISTS console_revision BIGINT NOT NULL DEFAULT 0;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute
        WHERE attrelid = 'public.identity_sources'::regclass AND attname = 'console_revision'
          AND atttypid = 'bigint'::regtype AND attnotnull AND NOT attisdropped) THEN
        RAISE EXCEPTION 'identity source revision column is incompatible';
    END IF;
END;
$$;
CREATE OR REPLACE FUNCTION public.keylo_identity_source_revision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.console_revision := OLD.console_revision + 1;
    RETURN NEW;
END;
$$;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'public.identity_sources'::regclass
        AND tgname = 'keylo_identity_source_revision') THEN
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'public.identity_sources'::regclass
            AND tgname = 'keylo_identity_source_revision' AND NOT tgisinternal AND tgenabled = 'O'
            AND tgtype = 19 AND tgattr = ''::int2vector
            AND tgfoid = 'public.keylo_identity_source_revision()'::regprocedure) THEN
            RAISE EXCEPTION 'identity source revision trigger is incompatible';
        END IF;
    ELSE
        CREATE TRIGGER keylo_identity_source_revision BEFORE UPDATE ON public.identity_sources
            FOR EACH ROW EXECUTE FUNCTION public.keylo_identity_source_revision();
    END IF;
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_check') THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
                OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
                    'account.workspace_tabs.replace') AND target_type = 'account')
                OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
                OR (action IN ('identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source'));
    END IF;
    ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT IF EXISTS console_platform_audit_actions_v8_check;
END;
$$;
