-- Product operations retain their keys after expiry to prevent unsafe replay.
-- A globally unique key also detects reuse across tenant and organization scopes.
CREATE TABLE IF NOT EXISTS console_organization_operations (
    operation_id TEXT PRIMARY KEY
        CHECK (operation_id ~ '^[A-Za-z0-9_-]{16,64}$'),
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
    status TEXT NOT NULL DEFAULT 'processing'
        CHECK (status IN ('processing', 'completed', 'failed')),
    response_status SMALLINT,
    response_body JSONB,
    response_etag TEXT,
    resource_id TEXT,
    audit_event_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (statement_timestamp() + INTERVAL '24 hours'),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id),
    UNIQUE (operation_id, organization_id, tenant_id, actor_id),
    CHECK (expires_at >= created_at + INTERVAL '24 hours'),
    CHECK ((status = 'processing' AND response_status IS NULL AND response_body IS NULL
            AND response_etag IS NULL AND resource_id IS NULL AND audit_event_id IS NULL)
        OR (status = 'completed' AND response_status IS NOT NULL AND response_status BETWEEN 200 AND 299
            AND response_body IS NOT NULL AND resource_id IS NOT NULL AND audit_event_id IS NOT NULL)
        OR (status = 'failed' AND response_status IS NOT NULL AND response_status BETWEEN 400 AND 599
            AND response_body IS NOT NULL AND resource_id IS NULL AND audit_event_id IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS console_organization_audit_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL CONSTRAINT console_organization_audit_action_check
        CHECK (action IN ('member.roles.replace')),
    target_type TEXT NOT NULL CONSTRAINT console_organization_audit_target_type_check
        CHECK (target_type = 'member'),
    target_id TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('success', 'denied', 'failed')),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    request_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    roles_before TEXT[],
    roles_after TEXT[],
    CONSTRAINT console_organization_audit_roles_check
        CHECK ((result = 'success' AND roles_before IS NOT NULL AND roles_after IS NOT NULL)
            OR (result <> 'success' AND roles_before IS NULL AND roles_after IS NULL)),
    FOREIGN KEY (operation_id, organization_id, tenant_id, actor_id)
        REFERENCES console_organization_operations(operation_id, organization_id, tenant_id, actor_id),
    UNIQUE (operation_id),
    UNIQUE (id, operation_id, organization_id, tenant_id)
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'console_organization_operations'::regclass
          AND conname = 'console_organization_operations_event_fk') THEN
        ALTER TABLE console_organization_operations
            ADD CONSTRAINT console_organization_operations_event_fk
            FOREIGN KEY (audit_event_id, operation_id, organization_id, tenant_id)
            REFERENCES console_organization_audit_events(id, operation_id, organization_id, tenant_id)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS idx_console_org_audit_page
    ON console_organization_audit_events(tenant_id, organization_id, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_console_org_audit_operation
    ON console_organization_audit_events(tenant_id, organization_id, operation_id);
CREATE INDEX IF NOT EXISTS idx_console_org_audit_request
    ON console_organization_audit_events(tenant_id, organization_id, request_id);

ALTER TABLE console_organization_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_organization_operations FORCE ROW LEVEL SECURITY;
ALTER TABLE console_organization_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_organization_audit_events FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy
        WHERE polrelid = 'console_organization_operations'::regclass
          AND polname = 'keylo_scope_isolation') THEN
        CREATE POLICY keylo_scope_isolation ON console_organization_operations
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy
        WHERE polrelid = 'console_organization_audit_events'::regclass
          AND polname = 'keylo_scope_isolation') THEN
        CREATE POLICY keylo_scope_isolation ON console_organization_audit_events
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END;
$$;
