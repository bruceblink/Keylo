-- Retain export jobs and results when introducing dictionary import jobs.
SELECT set_config('keylo.scope', 'global', true);

DO $$
BEGIN
    IF to_regclass('public.console_export_jobs') IS NOT NULL THEN
        IF to_regclass('public.console_dictionary_jobs') IS NOT NULL THEN
            RAISE EXCEPTION 'both export and dictionary job tables exist';
        END IF;
        ALTER TABLE console_export_jobs RENAME TO console_dictionary_jobs;
    ELSIF to_regclass('public.console_dictionary_jobs') IS NULL THEN
        RAISE EXCEPTION 'dictionary job migration requires the export job table';
    END IF;
END;
$$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_console_files_scope_id
    ON console_files(tenant_id, organization_id, id);

ALTER TABLE console_dictionary_jobs
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'dictionary_csv_export',
    ADD COLUMN IF NOT EXISTS file_id TEXT,
    ADD COLUMN IF NOT EXISTS applied_version BIGINT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_dictionary_jobs'::regclass
        AND conname = 'console_dictionary_jobs_kind_check') THEN
        ALTER TABLE console_dictionary_jobs ADD CONSTRAINT console_dictionary_jobs_kind_check
            CHECK ((kind = 'dictionary_csv_export' AND file_id IS NULL)
                OR (kind = 'dictionary_csv_import' AND file_id IS NOT NULL));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_dictionary_jobs'::regclass
        AND conname = 'console_dictionary_jobs_file_fk') THEN
        ALTER TABLE console_dictionary_jobs ADD CONSTRAINT console_dictionary_jobs_file_fk
            FOREIGN KEY (tenant_id, organization_id, file_id)
            REFERENCES console_files(tenant_id, organization_id, id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_dictionary_jobs'::regclass
        AND conname = 'console_dictionary_jobs_state_check') THEN
        ALTER TABLE console_dictionary_jobs ADD CONSTRAINT console_dictionary_jobs_state_check CHECK (
            (status = 'queued' AND attempt_count = 0 AND processing_until IS NULL
                AND content IS NULL AND error_code IS NULL AND applied_version IS NULL)
            OR (status = 'running' AND attempt_count > 0 AND processing_until IS NOT NULL
                AND content IS NULL AND error_code IS NULL AND applied_version IS NULL)
            OR (status = 'succeeded' AND attempt_count > 0 AND processing_until IS NULL
                AND error_code IS NULL
                AND ((kind = 'dictionary_csv_export' AND content IS NOT NULL
                    AND octet_length(content) BETWEEN 1 AND 1048576 AND applied_version IS NULL)
                    OR (kind = 'dictionary_csv_import' AND content IS NULL
                        AND applied_version IS NOT NULL AND applied_version > source_version)))
            OR (status = 'failed' AND attempt_count > 0 AND processing_until IS NULL AND content IS NULL
                AND applied_version IS NULL AND error_code IS NOT NULL
                AND error_code IN ('source_changed', 'permission_denied', 'attempts_exhausted', 'invalid_import_file'))
            OR (status = 'cancelled' AND attempt_count = 0 AND processing_until IS NULL
                AND content IS NULL AND error_code IS NULL AND applied_version IS NULL));
    END IF;
    ALTER TABLE console_dictionary_jobs DROP CONSTRAINT IF EXISTS console_export_jobs_state;

    -- Keep the transaction-local worker flag consistent for both kinds.
    DROP POLICY IF EXISTS console_export_job_worker ON console_dictionary_jobs;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_dictionary_jobs'::regclass
        AND polname = 'console_dictionary_job_worker') THEN
        CREATE POLICY console_dictionary_job_worker ON console_dictionary_jobs
            USING (current_setting('keylo.scope', true) = 'global'
                AND current_setting('keylo.console_dictionary_worker', true) = 'on')
            WITH CHECK (current_setting('keylo.scope', true) = 'global'
                AND current_setting('keylo.console_dictionary_worker', true) = 'on');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization'
        AND assignable_to = 'user' AND system) THEN
        RAISE EXCEPTION 'console organization administrator role has incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-dictionaries-import', 'organization.dictionaries.import', 'Import organization dictionaries')
ON CONFLICT (name) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions WHERE name = 'organization.dictionaries.import'
ON CONFLICT DO NOTHING;

-- Preserve all previous audit actions when adding dictionary import.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v8_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v8_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'job.create', 'job.cancel'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v8_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v8_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.import')
                    AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action = 'file.create' AND target_type = 'file' AND result IN ('success', 'failed'))
                OR (action IN ('job.create', 'job.cancel') AND target_type = 'job' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v7_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v7_check;
END;
$$;
