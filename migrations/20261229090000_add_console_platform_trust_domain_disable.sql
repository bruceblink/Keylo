-- Register the write permission without granting it by default.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-trust-domains-write', 'platform.private_ca.trust_domains.write', 'Disable platform trust domains')
ON CONFLICT DO NOTHING;

DO $$
DECLARE
    definition TEXT;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM permissions WHERE name = 'platform.private_ca.trust_domains.write') THEN
        RAISE EXCEPTION 'platform trust domain write permission is incompatible';
    END IF;
    SELECT pg_get_constraintdef(oid) INTO definition FROM pg_constraint
    WHERE conrelid = 'public.console_platform_audit_events'::regclass
      AND conname = 'console_platform_audit_actions_check';
    IF definition IS NULL THEN
        RAISE EXCEPTION 'platform audit constraint is missing';
    END IF;
    -- A later migration may have extended this constraint already.
    IF position('trust_domain.disable' IN definition) = 0 THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v11_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
                OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
                    'account.workspace_tabs.replace') AND target_type = 'account')
                OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
                OR (action IN ('identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source')
                OR (action = 'certificate.revoke' AND target_type = 'certificate')
                OR (action = 'trust_domain.disable' AND target_type = 'trust_domain'));
        ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT console_platform_audit_actions_check;
        ALTER TABLE public.console_platform_audit_events RENAME CONSTRAINT console_platform_audit_actions_v11_check
            TO console_platform_audit_actions_check;
    END IF;
END;
$$;
