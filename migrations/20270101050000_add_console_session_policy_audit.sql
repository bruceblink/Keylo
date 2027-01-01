-- Accept only the known previous or current audit definition on rerun.
DO $$
DECLARE
    current_expression TEXT;
    baseline_expression TEXT;
    updated_expression TEXT;
BEGIN
    CREATE TEMP TABLE keylo_session_policy_audit_check (action TEXT, target_type TEXT) ON COMMIT DROP;
    ALTER TABLE keylo_session_policy_audit_check ADD CONSTRAINT baseline CHECK (
        (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
        OR (action = 'parameter.replace' AND target_type = 'parameter')
        OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
            'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
        OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
            'account.workspace_tabs.replace') AND target_type = 'account')
        OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
        OR (action IN ('identity_source.create', 'identity_source.replace', 'identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source')
        OR (action IN ('certificate.revoke', 'certificate.renewal_recover') AND target_type = 'certificate')
        OR (action IN ('trust_domain.create', 'trust_domain.disable') AND target_type = 'trust_domain')
        OR (action IN ('certificate_profile.create', 'certificate_profile.activate') AND target_type = 'certificate_profile')
        OR (action IN ('workload_identity.create', 'workload_identity.disable', 'workload_identity.revoke') AND target_type = 'workload_identity')
    );
    ALTER TABLE keylo_session_policy_audit_check ADD CONSTRAINT updated CHECK (
        (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
        OR (action = 'parameter.replace' AND target_type = 'parameter')
        OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
            'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
        OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
            'account.workspace_tabs.replace') AND target_type = 'account')
        OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
        OR (action IN ('identity_source.create', 'identity_source.replace', 'identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source')
        OR (action IN ('certificate.revoke', 'certificate.renewal_recover') AND target_type = 'certificate')
        OR (action IN ('trust_domain.create', 'trust_domain.disable') AND target_type = 'trust_domain')
        OR (action IN ('certificate_profile.create', 'certificate_profile.activate') AND target_type = 'certificate_profile')
        OR (action IN ('workload_identity.create', 'workload_identity.disable', 'workload_identity.revoke') AND target_type = 'workload_identity')
        OR (action = 'session_policy.replace' AND target_type = 'session_policy')
    );
    SELECT pg_get_expr(conbin, conrelid) INTO baseline_expression FROM pg_constraint
        WHERE conrelid = 'pg_temp.keylo_session_policy_audit_check'::regclass AND conname = 'baseline';
    SELECT pg_get_expr(conbin, conrelid) INTO updated_expression FROM pg_constraint
        WHERE conrelid = 'pg_temp.keylo_session_policy_audit_check'::regclass AND conname = 'updated';
    SELECT pg_get_expr(conbin, conrelid) INTO current_expression FROM pg_constraint
        WHERE conrelid = 'public.console_platform_audit_events'::regclass
          AND conname = 'console_platform_audit_actions_check' AND contype = 'c' AND convalidated;
    IF current_expression IS NULL THEN
        RAISE EXCEPTION 'platform audit constraint is missing or unvalidated';
    ELSIF current_expression = baseline_expression THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v18_check CHECK (
            (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
            OR (action = 'parameter.replace' AND target_type = 'parameter')
            OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
            OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
                'account.workspace_tabs.replace') AND target_type = 'account')
            OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
            OR (action IN ('identity_source.create', 'identity_source.replace', 'identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source')
            OR (action IN ('certificate.revoke', 'certificate.renewal_recover') AND target_type = 'certificate')
            OR (action IN ('trust_domain.create', 'trust_domain.disable') AND target_type = 'trust_domain')
            OR (action IN ('certificate_profile.create', 'certificate_profile.activate') AND target_type = 'certificate_profile')
            OR (action IN ('workload_identity.create', 'workload_identity.disable', 'workload_identity.revoke') AND target_type = 'workload_identity')
            OR (action = 'session_policy.replace' AND target_type = 'session_policy')
        );
        ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT console_platform_audit_actions_check;
        ALTER TABLE public.console_platform_audit_events RENAME CONSTRAINT console_platform_audit_actions_v18_check
            TO console_platform_audit_actions_check;
    ELSIF current_expression <> updated_expression THEN
        RAISE EXCEPTION 'platform audit constraint has an incompatible definition';
    END IF;
    DROP TABLE keylo_session_policy_audit_check;
END;
$$;
