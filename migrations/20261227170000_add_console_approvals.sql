-- Organization announcement approval workflows and immutable published versions.
SELECT set_config('keylo.scope', 'global', true);

CREATE TABLE IF NOT EXISTS console_approval_workflows (
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK (revision > 0),
    draft_reviewer TEXT,
    active_version BIGINT,
    PRIMARY KEY (tenant_id, organization_id),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS console_approval_workflow_versions (
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    version BIGINT NOT NULL CHECK (version > 0),
    reviewer_member_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, organization_id, version),
    FOREIGN KEY (tenant_id, organization_id)
        REFERENCES console_approval_workflows(tenant_id, organization_id)
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_approval_workflows'::regclass
        AND conname = 'console_approval_active_version_fk') THEN
        ALTER TABLE console_approval_workflows ADD CONSTRAINT console_approval_active_version_fk
            FOREIGN KEY (tenant_id, organization_id, active_version)
            REFERENCES console_approval_workflow_versions(tenant_id, organization_id, version);
    END IF;
END;
$$;

-- Actor identifiers are retained as audit snapshots when accounts are deleted.
CREATE UNIQUE INDEX IF NOT EXISTS idx_console_org_announcements_scope_id
    ON console_organization_announcements(tenant_id, organization_id, id);

CREATE TABLE IF NOT EXISTS console_approval_requests (
    id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    workflow_version BIGINT NOT NULL,
    reviewer_member_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    requester_member_id TEXT NOT NULL,
    announcement_id TEXT NOT NULL,
    announcement_version BIGINT NOT NULL CHECK (announcement_version > 0),
    snapshot JSONB NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'rejected', 'withdrawn', 'expired')),
    execution_status TEXT NOT NULL DEFAULT 'not_started' CHECK (execution_status IN ('not_started', 'succeeded', 'failed')),
    failure_code TEXT CHECK (failure_code IN ('source_changed', 'announcement_expired', 'approval_expired')),
    decision_comment TEXT CHECK (char_length(decision_comment) BETWEEN 1 AND 500),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, organization_id, workflow_version)
        REFERENCES console_approval_workflow_versions(tenant_id, organization_id, version),
    FOREIGN KEY (tenant_id, organization_id, announcement_id)
        REFERENCES console_organization_announcements(tenant_id, organization_id, id),
    CHECK (requester_member_id <> reviewer_member_id),
    CHECK (expires_at > created_at),
    CHECK ((state = 'pending' AND decided_at IS NULL) OR (state <> 'pending' AND decided_at IS NOT NULL)),
    CHECK ((state = 'rejected' AND decision_comment IS NOT NULL)
        OR state = 'approved' OR (state IN ('pending', 'withdrawn', 'expired') AND decision_comment IS NULL)),
    CHECK ((execution_status = 'not_started' AND failure_code IS NULL AND executed_at IS NULL)
        OR (state = 'approved' AND execution_status = 'succeeded' AND failure_code IS NULL AND executed_at IS NOT NULL)
        OR (state = 'approved' AND execution_status = 'failed' AND failure_code IS NOT NULL AND executed_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_console_approval_request_page
    ON console_approval_requests(tenant_id, organization_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_console_approval_expiry
    ON console_approval_requests(expires_at, id) WHERE state = 'pending';

DO $$
DECLARE table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['console_approval_workflows', 'console_approval_workflow_versions', 'console_approval_requests'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
        IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = to_regclass(table_name)
            AND polname = 'console_approval_scope') THEN
            EXECUTE format('CREATE POLICY console_approval_scope ON %I USING (
                current_setting(''keylo.scope'', true) = ''tenant''
                AND tenant_id = NULLIF(current_setting(''keylo.tenant_id'', true), '''')
                AND organization_id = NULLIF(current_setting(''keylo.console_organization_id'', true), ''''))
                WITH CHECK (current_setting(''keylo.scope'', true) = ''tenant''
                AND tenant_id = NULLIF(current_setting(''keylo.tenant_id'', true), '''')
                AND organization_id = NULLIF(current_setting(''keylo.console_organization_id'', true), ''''))', table_name);
        END IF;
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_approval_requests'::regclass
        AND polname = 'console_approval_expiry_worker') THEN
        CREATE POLICY console_approval_expiry_worker ON console_approval_requests
            USING (current_setting('keylo.scope', true) = 'global'
                AND current_setting('keylo.console_approval_worker', true) = 'on')
            WITH CHECK (current_setting('keylo.scope', true) = 'global'
                AND current_setting('keylo.console_approval_worker', true) = 'on');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization'
        AND assignable_to = 'user' AND system) THEN
        RAISE EXCEPTION 'console organization administrator role has incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-approvals-manage', 'organization.approvals.manage', 'Manage organization approval workflows'),
       ('keylo-console-org-approvals-review', 'organization.approvals.review', 'Review organization approval requests')
ON CONFLICT (name) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions
WHERE name IN ('organization.approvals.manage', 'organization.approvals.review')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v9_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v9_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'job.create', 'job.cancel',
                'approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate',
                'approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire', 'approval.execute'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v9_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v9_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.import')
                    AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action = 'file.create' AND target_type = 'file' AND result IN ('success', 'failed'))
                OR (action IN ('job.create', 'job.cancel') AND target_type = 'job' AND result IN ('success', 'failed'))
                OR (action IN ('approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate')
                    AND target_type = 'approval_workflow' AND result IN ('success', 'failed'))
                OR (action IN ('approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire', 'approval.execute')
                    AND target_type = 'approval' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v8_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v8_check;
END;
$$;
