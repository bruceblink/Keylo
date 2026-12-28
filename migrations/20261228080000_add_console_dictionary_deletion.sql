-- Keep deleted definitions and reserve their codes for controlled recovery.
-- Reapplying this migration leaves existing definitions and audit records unchanged.
ALTER TABLE public.console_platform_dictionaries
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
ALTER TABLE public.console_organization_dictionaries
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_platform_dictionaries'::regclass
        AND conname = 'console_platform_dictionary_deleted_disabled_check') THEN
        ALTER TABLE public.console_platform_dictionaries ADD CONSTRAINT console_platform_dictionary_deleted_disabled_check
            CHECK (deleted_at IS NULL OR NOT enabled);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_dictionaries'::regclass
        AND conname = 'console_organization_dictionary_deleted_disabled_check') THEN
        ALTER TABLE public.console_organization_dictionaries ADD CONSTRAINT console_organization_dictionary_deleted_disabled_check
            CHECK (deleted_at IS NULL OR NOT enabled);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-platform-admin'
        AND name = 'keylo_console_platform_admin' AND scope = 'platform' AND assignable_to = 'user' AND system)
       OR NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization' AND assignable_to = 'user' AND system) THEN
        RAISE EXCEPTION 'console dictionary administrator roles have incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-dictionaries-delete', 'platform.dictionaries.delete', 'Delete disabled platform dictionaries'),
       ('keylo-console-org-dictionaries-delete', 'organization.dictionaries.delete', 'Delete disabled organization dictionaries')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-platform-admin', id FROM permissions WHERE name = 'platform.dictionaries.delete'
UNION ALL
SELECT 'keylo-console-org-admin', id FROM permissions WHERE name = 'organization.dictionaries.delete'
ON CONFLICT DO NOTHING;

-- Only active jobs block deletion. Completed and cancelled jobs keep their results.
CREATE INDEX IF NOT EXISTS idx_console_dictionary_jobs_active_code
    ON public.console_dictionary_jobs (tenant_id, organization_id, dictionary_code)
    WHERE status IN ('queued', 'running');

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_v8_check') THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v8_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter')
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                    'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
                OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
                    'account.workspace_tabs.replace') AND target_type = 'account')
                OR (action = 'inbox.state.replace' AND target_type = 'inbox_message'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v15_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v15_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'dictionary.delete', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'file.delete', 'job.create', 'job.cancel',
                'approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate',
                'approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire',
                'approval.execute', 'role.create', 'role.replace', 'role.disable', 'role.enable',
                'department.create', 'department.replace', 'department.disable', 'department.enable'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v15_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v15_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.import', 'dictionary.delete')
                    AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action IN ('file.create', 'file.delete') AND target_type = 'file' AND result IN ('success', 'failed'))
                OR (action IN ('job.create', 'job.cancel') AND target_type = 'job' AND result IN ('success', 'failed'))
                OR (action IN ('approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate')
                    AND target_type = 'approval_workflow' AND result IN ('success', 'failed'))
                OR (action IN ('approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire', 'approval.execute')
                    AND target_type = 'approval' AND result IN ('success', 'failed'))
                OR (action IN ('role.create', 'role.replace', 'role.disable', 'role.enable') AND target_type = 'role' AND result IN ('success', 'failed'))
                OR (action IN ('department.create', 'department.replace', 'department.disable', 'department.enable')
                    AND target_type = 'department' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT IF EXISTS console_platform_audit_actions_v7_check;
    ALTER TABLE public.console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v14_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v14_check;
END;
$$;
