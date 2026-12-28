-- File deletion is explicit. Existing job references remain protected in all states.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-files-delete', 'organization.files.delete', 'Delete unreferenced organization files')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM permissions WHERE id = 'keylo-console-org-files-delete'
        AND name = 'organization.files.delete') OR NOT EXISTS (
        SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin' AND name = 'organization_admin'
            AND scope = 'organization' AND assignable_to = 'user' AND system
    ) THEN
        RAISE EXCEPTION 'console file deletion permission or role is incompatible';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v14_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v14_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'file.delete', 'job.create', 'job.cancel',
                'approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate',
                'approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire',
                'approval.execute', 'role.create', 'role.replace', 'role.disable', 'role.enable',
                'department.create', 'department.replace', 'department.disable', 'department.enable'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v14_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v14_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.import')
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
    ALTER TABLE public.console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v13_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v13_check;
END;
$$;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('keylo-console-org-admin', 'keylo-console-org-files-delete') ON CONFLICT DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_console_dictionary_jobs_file
    ON console_dictionary_jobs (tenant_id, organization_id, file_id) WHERE file_id IS NOT NULL;
