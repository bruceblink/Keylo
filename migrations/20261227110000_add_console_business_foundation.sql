-- Business operations share the existing global operation-key namespace.
-- Organization foreign keys remain enforced for organization rows.
ALTER TABLE console_organization_operations
    ALTER COLUMN tenant_id DROP NOT NULL,
    ALTER COLUMN organization_id DROP NOT NULL;

ALTER TABLE console_organization_operations
    ADD COLUMN IF NOT EXISTS scope_kind TEXT GENERATED ALWAYS AS
        (CASE WHEN organization_id IS NULL THEN 'platform' ELSE 'organization' END) STORED,
    ADD COLUMN IF NOT EXISTS platform_event_id TEXT GENERATED ALWAYS AS
        (CASE WHEN organization_id IS NULL THEN audit_event_id ELSE NULL END) STORED;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_operations'::regclass
        AND conname = 'console_operations_scope_check') THEN
        ALTER TABLE console_organization_operations ADD CONSTRAINT console_operations_scope_check
            CHECK ((organization_id IS NULL AND tenant_id IS NULL)
                OR (organization_id IS NOT NULL AND tenant_id IS NOT NULL));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_operations'::regclass
        AND conname = 'console_operations_actor_scope_unique') THEN
        ALTER TABLE console_organization_operations ADD CONSTRAINT console_operations_actor_scope_unique
            UNIQUE (operation_id, actor_id, scope_kind);
    END IF;
END;
$$;

CREATE TABLE IF NOT EXISTS console_platform_audit_events (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('dictionary.create', 'dictionary.replace')),
    target_type TEXT NOT NULL CHECK (target_type = 'dictionary'),
    target_id TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('success', 'failed')),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    request_id TEXT NOT NULL,
    operation_id TEXT NOT NULL UNIQUE,
    scope_kind TEXT NOT NULL DEFAULT 'platform' CHECK (scope_kind = 'platform'),
    FOREIGN KEY (operation_id, actor_id, scope_kind)
        REFERENCES console_organization_operations(operation_id, actor_id, scope_kind),
    UNIQUE (id, operation_id, actor_id, scope_kind)
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_operations'::regclass
        AND conname = 'console_operations_platform_event_fk') THEN
        ALTER TABLE console_organization_operations ADD CONSTRAINT console_operations_platform_event_fk
            FOREIGN KEY (platform_event_id, operation_id, actor_id, scope_kind)
            REFERENCES console_platform_audit_events(id, operation_id, actor_id, scope_kind)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v3_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v3_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                              'dictionary.create', 'dictionary.replace'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v3_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v3_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary'
                    AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v2_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v2_check;
END;
$$;

CREATE INDEX IF NOT EXISTS idx_console_platform_audit_page
    ON console_platform_audit_events(occurred_at DESC, id DESC);
ALTER TABLE console_platform_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_platform_audit_events FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_audit_events'::regclass
        AND polname = 'keylo_platform_only') THEN
        CREATE POLICY keylo_platform_only ON console_platform_audit_events
            USING (current_setting('keylo.scope', true) = 'global')
            WITH CHECK (current_setting('keylo.scope', true) = 'global');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_organization_operations'::regclass
        AND polname = 'keylo_console_organization_restriction') THEN
        CREATE POLICY keylo_console_organization_restriction ON console_organization_operations AS RESTRICTIVE
            USING (NULLIF(current_setting('keylo.console_organization_id', true), '') IS NULL
                OR organization_id = current_setting('keylo.console_organization_id', true))
            WITH CHECK (NULLIF(current_setting('keylo.console_organization_id', true), '') IS NULL
                OR organization_id = current_setting('keylo.console_organization_id', true));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_organization_audit_events'::regclass
        AND polname = 'keylo_console_organization_restriction') THEN
        CREATE POLICY keylo_console_organization_restriction ON console_organization_audit_events AS RESTRICTIVE
            USING (NULLIF(current_setting('keylo.console_organization_id', true), '') IS NULL
                OR organization_id = current_setting('keylo.console_organization_id', true))
            WITH CHECK (NULLIF(current_setting('keylo.console_organization_id', true), '') IS NULL
                OR organization_id = current_setting('keylo.console_organization_id', true));
    END IF;
END;
$$;

-- A platform session can have no organization or tenant. Its proof still
-- binds to the session, user and a separately encoded platform operation.
ALTER TABLE console_step_up_proofs ALTER COLUMN tenant_id DROP NOT NULL;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_browser_verifications'::regclass
        AND conname = 'console_browser_verifications_purpose_v2_check') THEN
        ALTER TABLE console_browser_verifications ADD CONSTRAINT console_browser_verifications_purpose_v2_check
            CHECK ((purpose = 'login' AND session_id IS NULL AND tenant_id IS NULL AND binding_hash IS NULL)
                OR (purpose = 'step_up' AND session_id IS NOT NULL AND binding_hash IS NOT NULL));
    END IF;
    ALTER TABLE console_browser_verifications DROP CONSTRAINT IF EXISTS console_browser_verifications_check;
END;
$$;

INSERT INTO roles (id, name, description, assignable_to, system, scope)
VALUES ('keylo-console-platform-admin', 'keylo_console_platform_admin', 'Keylo Console platform administrator',
        'user', TRUE, 'platform') ON CONFLICT (id) DO NOTHING;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-platform-admin'
        AND name = 'keylo_console_platform_admin' AND assignable_to = 'user' AND system AND scope = 'platform') THEN
        RAISE EXCEPTION 'console platform administrator role has incompatible configuration';
    END IF;
END;
$$;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-audit-read', 'platform.audit.read', 'Read platform audit events'),
       ('keylo-console-platform-dictionaries-read', 'platform.dictionaries.read', 'Read platform dictionaries'),
       ('keylo-console-platform-dictionaries-write', 'platform.dictionaries.write', 'Manage platform dictionaries'),
       ('keylo-console-org-dictionaries-read', 'organization.dictionaries.read', 'Read organization dictionaries'),
       ('keylo-console-org-dictionaries-write', 'organization.dictionaries.write', 'Manage organization dictionaries')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-platform-admin', id FROM permissions
WHERE name IN ('platform.audit.read', 'platform.dictionaries.read', 'platform.dictionaries.write')
ON CONFLICT DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions
WHERE name IN ('organization.dictionaries.read', 'organization.dictionaries.write')
ON CONFLICT DO NOTHING;
