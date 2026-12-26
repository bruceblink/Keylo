-- Organization export results belong to the requester and stay outside console_files.
SELECT set_config('keylo.scope', 'global', true);

CREATE TABLE IF NOT EXISTS console_export_jobs (
    id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    dictionary_code TEXT NOT NULL CHECK (dictionary_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    source_version BIGINT NOT NULL CHECK (source_version > 0),
    status TEXT NOT NULL DEFAULT 'queued',
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 3),
    processing_until TIMESTAMPTZ,
    content BYTEA,
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id),
    CONSTRAINT console_export_jobs_state CHECK (
        (status = 'queued' AND attempt_count = 0 AND processing_until IS NULL AND content IS NULL AND error_code IS NULL)
        OR (status = 'running' AND attempt_count > 0 AND processing_until IS NOT NULL AND content IS NULL AND error_code IS NULL)
        OR (status = 'succeeded' AND attempt_count > 0 AND processing_until IS NULL
            AND content IS NOT NULL AND octet_length(content) BETWEEN 1 AND 1048576 AND error_code IS NULL)
        OR (status = 'failed' AND attempt_count > 0 AND processing_until IS NULL AND content IS NULL
            AND error_code IS NOT NULL AND error_code IN ('source_changed', 'permission_denied', 'attempts_exhausted'))
        OR (status = 'cancelled' AND attempt_count = 0 AND processing_until IS NULL AND content IS NULL AND error_code IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_console_export_jobs_owner
    ON console_export_jobs(tenant_id, organization_id, actor_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_console_export_jobs_claim
    ON console_export_jobs(status, processing_until, created_at, id);

ALTER TABLE console_export_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_export_jobs FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_export_jobs'::regclass
        AND polname = 'console_export_job_organization') THEN
        CREATE POLICY console_export_job_organization ON console_export_jobs
            USING (current_setting('keylo.scope', true) = 'tenant'
                AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
                AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), ''))
            WITH CHECK (current_setting('keylo.scope', true) = 'tenant'
                AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
                AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), ''));
    END IF;
    -- The worker uses a transaction-local flag only while claiming or recording a result.
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_export_jobs'::regclass
        AND polname = 'console_export_job_worker') THEN
        CREATE POLICY console_export_job_worker ON console_export_jobs
            USING (current_setting('keylo.scope', true) = 'global'
                AND current_setting('keylo.console_export_worker', true) = 'on')
            WITH CHECK (current_setting('keylo.scope', true) = 'global'
                AND current_setting('keylo.console_export_worker', true) = 'on');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization'
        AND assignable_to = 'user' AND system) THEN
        RAISE EXCEPTION 'console organization administrator role has incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-dictionaries-export', 'organization.dictionaries.export', 'Export organization dictionaries')
ON CONFLICT (name) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions WHERE name = 'organization.dictionaries.export'
ON CONFLICT DO NOTHING;

-- Preserve all earlier audit actions when adding job creation and cancellation.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v7_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v7_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'job.create', 'job.cancel'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v7_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v7_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action = 'file.create' AND target_type = 'file' AND result IN ('success', 'failed'))
                OR (action IN ('job.create', 'job.cancel') AND target_type = 'job' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v6_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v6_check;
END;
$$;
