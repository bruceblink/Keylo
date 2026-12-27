-- Personal display preferences are independent of account names and principals.
ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS console_display_name TEXT,
    ADD COLUMN IF NOT EXISTS console_profile_version BIGINT NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION public.keylo_console_profile_version()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.console_display_name IS DISTINCT FROM OLD.console_display_name
       OR NEW.username IS DISTINCT FROM OLD.username
       OR NEW.email_verified IS DISTINCT FROM OLD.email_verified THEN
        NEW.console_profile_version := OLD.console_profile_version + 1;
    ELSE
        NEW.console_profile_version := OLD.console_profile_version;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_keylo_console_profile_version ON public.users;
CREATE TRIGGER trg_keylo_console_profile_version
BEFORE UPDATE OF console_display_name, username, email_verified, console_profile_version ON public.users
FOR EACH ROW EXECUTE FUNCTION public.keylo_console_profile_version();

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_v5_check') THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v5_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
                OR (action IN ('account.enable', 'account.disable', 'account.profile.replace') AND target_type = 'account'));
    END IF;
    ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT IF EXISTS console_platform_audit_actions_v4_check;
END;
$$;
