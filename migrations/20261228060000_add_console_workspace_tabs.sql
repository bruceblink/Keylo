-- Page tabs belong to the account and contain only product route identifiers.
ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS console_workspace_tabs JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS console_workspace_tabs_version BIGINT NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION public.keylo_console_workspace_tabs_version()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.console_workspace_tabs IS DISTINCT FROM OLD.console_workspace_tabs THEN
        NEW.console_workspace_tabs_version := OLD.console_workspace_tabs_version + 1;
    ELSE
        NEW.console_workspace_tabs_version := OLD.console_workspace_tabs_version;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_keylo_console_workspace_tabs_version ON public.users;
CREATE TRIGGER trg_keylo_console_workspace_tabs_version
BEFORE UPDATE OF console_workspace_tabs, console_workspace_tabs_version ON public.users
FOR EACH ROW EXECUTE FUNCTION public.keylo_console_workspace_tabs_version();

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_v7_check') THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v7_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
                OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
                    'account.workspace_tabs.replace') AND target_type = 'account')
                OR (action = 'inbox.state.replace' AND target_type = 'inbox_message'));
    END IF;
    ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT IF EXISTS console_platform_audit_actions_v6_check;
END;
$$;
