-- Keep existing publication versions and requests attached to their original workflow.
ALTER TABLE console_approval_workflows
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'announcement_publish'
        CHECK (kind IN ('announcement_publish', 'announcement_archive'));
ALTER TABLE console_approval_workflow_versions
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'announcement_publish';
ALTER TABLE console_approval_requests
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'announcement_publish';

ALTER TABLE console_approval_workflows DROP CONSTRAINT console_approval_active_version_fk;
DO $$
DECLARE fk RECORD;
BEGIN
    FOR fk IN
        SELECT conrelid::regclass AS child, conname FROM pg_constraint
        WHERE contype = 'f' AND (
            (conrelid = 'console_approval_workflow_versions'::regclass
                AND confrelid = 'console_approval_workflows'::regclass) OR
            (conrelid = 'console_approval_requests'::regclass
                AND confrelid = 'console_approval_workflow_versions'::regclass)
        )
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', fk.child, fk.conname);
    END LOOP;
END
$$;

ALTER TABLE console_approval_workflows
    DROP CONSTRAINT console_approval_workflows_pkey,
    ADD PRIMARY KEY (tenant_id, organization_id, kind);
ALTER TABLE console_approval_workflow_versions
    DROP CONSTRAINT console_approval_workflow_versions_pkey,
    ADD PRIMARY KEY (tenant_id, organization_id, kind, version),
    ADD CONSTRAINT console_approval_version_workflow_fk FOREIGN KEY (tenant_id, organization_id, kind)
        REFERENCES console_approval_workflows (tenant_id, organization_id, kind);
ALTER TABLE console_approval_workflows
    ADD CONSTRAINT console_approval_active_version_fk FOREIGN KEY (tenant_id, organization_id, kind, active_version)
        REFERENCES console_approval_workflow_versions (tenant_id, organization_id, kind, version);
ALTER TABLE console_approval_requests
    ADD CONSTRAINT console_approval_request_workflow_fk FOREIGN KEY (tenant_id, organization_id, kind, workflow_version)
        REFERENCES console_approval_workflow_versions (tenant_id, organization_id, kind, version);
