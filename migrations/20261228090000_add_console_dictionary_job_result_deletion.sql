-- Keep job history while allowing explicit removal of an owned export's CSV.
ALTER TABLE public.console_dictionary_jobs ADD COLUMN IF NOT EXISTS result_deleted_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_dictionary_jobs'::regclass
        AND conname = 'console_dictionary_jobs_result_deletion_check') THEN
        ALTER TABLE public.console_dictionary_jobs ADD CONSTRAINT console_dictionary_jobs_result_deletion_check
            CHECK (result_deleted_at IS NULL OR
                (kind = 'dictionary_csv_export' AND status = 'succeeded' AND content IS NULL));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_dictionary_jobs'::regclass
        AND conname = 'console_dictionary_jobs_state_v2_check') THEN
        ALTER TABLE public.console_dictionary_jobs ADD CONSTRAINT console_dictionary_jobs_state_v2_check CHECK (
            (status = 'queued' AND attempt_count = 0 AND processing_until IS NULL
                AND content IS NULL AND error_code IS NULL AND applied_version IS NULL)
            OR (status = 'running' AND attempt_count > 0 AND processing_until IS NOT NULL
                AND content IS NULL AND error_code IS NULL AND applied_version IS NULL)
            OR (status = 'succeeded' AND attempt_count > 0 AND processing_until IS NULL
                AND error_code IS NULL
                AND ((kind = 'dictionary_csv_export' AND applied_version IS NULL
                    AND ((content IS NOT NULL AND octet_length(content) BETWEEN 1 AND 1048576 AND result_deleted_at IS NULL)
                        OR (content IS NULL AND result_deleted_at IS NOT NULL)))
                    OR (kind = 'dictionary_csv_import' AND content IS NULL
                        AND applied_version IS NOT NULL AND applied_version > source_version)))
            OR (status = 'failed' AND attempt_count > 0 AND processing_until IS NULL AND content IS NULL
                AND applied_version IS NULL AND error_code IS NOT NULL
                AND error_code IN ('source_changed', 'permission_denied', 'attempts_exhausted', 'invalid_import_file'))
            OR (status = 'cancelled' AND attempt_count = 0 AND processing_until IS NULL
                AND content IS NULL AND error_code IS NULL AND applied_version IS NULL));
    END IF;
    ALTER TABLE public.console_dictionary_jobs DROP CONSTRAINT IF EXISTS console_dictionary_jobs_state_check;
    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization' AND assignable_to = 'user' AND system) THEN
        RAISE EXCEPTION 'console organization administrator role has incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-dictionary-job-results-delete', 'organization.dictionary_job_results.delete',
        'Delete own organization dictionary export results')
ON CONFLICT (name) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions WHERE name = 'organization.dictionary_job_results.delete'
ON CONFLICT DO NOTHING;

-- Preserve all existing actions and target rules while adding the result deletion.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v16_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v16_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'dictionary.delete', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'file.delete', 'job.create', 'job.cancel',
                'job.result.delete', 'approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate',
                'approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire',
                'approval.execute', 'role.create', 'role.replace', 'role.disable', 'role.enable',
                'department.create', 'department.replace', 'department.disable', 'department.enable'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v16_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v16_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.import', 'dictionary.delete')
                    AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action IN ('file.create', 'file.delete') AND target_type = 'file' AND result IN ('success', 'failed'))
                OR (action IN ('job.create', 'job.cancel', 'job.result.delete') AND target_type = 'job' AND result IN ('success', 'failed'))
                OR (action IN ('approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate')
                    AND target_type = 'approval_workflow' AND result IN ('success', 'failed'))
                OR (action IN ('approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire', 'approval.execute')
                    AND target_type = 'approval' AND result IN ('success', 'failed'))
                OR (action IN ('role.create', 'role.replace', 'role.disable', 'role.enable') AND target_type = 'role' AND result IN ('success', 'failed'))
                OR (action IN ('department.create', 'department.replace', 'department.disable', 'department.enable')
                    AND target_type = 'department' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE public.console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v15_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v15_check;
END;
$$;
