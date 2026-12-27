-- Scope dictionary job health to an explicit organization permission.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-dictionary-job-statistics-read',
        'organization.dictionary_job_statistics.read',
        'Read organization dictionary job statistics')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM permissions
        WHERE id = 'keylo-console-org-dictionary-job-statistics-read'
          AND name = 'organization.dictionary_job_statistics.read'
    ) OR NOT EXISTS (
        SELECT 1 FROM roles
        WHERE id = 'keylo-console-org-admin'
          AND name = 'organization_admin'
          AND scope = 'organization'
          AND system
          AND assignable_to = 'user'
    ) THEN
        RAISE EXCEPTION 'dictionary job health permission or role is incompatible';
    END IF;
END;
$$;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('keylo-console-org-admin', 'keylo-console-org-dictionary-job-statistics-read')
ON CONFLICT DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_console_dictionary_jobs_health
    ON console_dictionary_jobs (tenant_id, organization_id, created_at DESC)
    INCLUDE (kind, status, error_code);
