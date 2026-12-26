-- Product parameters are a fixed, non-sensitive catalog. They do not reference
-- deployment configuration or secret storage.
SELECT set_config('keylo.scope', 'global', true);

CREATE OR REPLACE FUNCTION public.console_valid_parameter_value(parameter_key TEXT, parameter_value JSONB)
RETURNS BOOLEAN LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT CASE parameter_key
        WHEN 'workbench.welcome_message' THEN
            jsonb_typeof(parameter_value) = 'string'
            AND char_length(parameter_value #>> '{}') <= 120
            AND (parameter_value #>> '{}') = btrim(parameter_value #>> '{}',
                U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')
            AND (parameter_value #>> '{}') !~ U&'[\0001-\001F\007F-\009F]'
        WHEN 'workbench.announcement_limit' THEN
            jsonb_typeof(parameter_value) = 'number' AND parameter_value::text ~ '^([1-9]|10)$'
        WHEN 'workbench.show_activity' THEN jsonb_typeof(parameter_value) = 'boolean'
        ELSE FALSE END
$$;

CREATE TABLE IF NOT EXISTS console_platform_parameters (
    key TEXT PRIMARY KEY,
    value_type TEXT NOT NULL,
    value JSONB NOT NULL,
    overridable BOOLEAN NOT NULL,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    CHECK ((key = 'workbench.welcome_message' AND value_type = 'string')
        OR (key = 'workbench.announcement_limit' AND value_type = 'integer')
        OR (key = 'workbench.show_activity' AND value_type = 'boolean')),
    CHECK (public.console_valid_parameter_value(key, value))
);

CREATE TABLE IF NOT EXISTS console_organization_parameter_values (
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    key TEXT NOT NULL REFERENCES console_platform_parameters(key),
    value JSONB,
    version BIGINT NOT NULL CHECK (version > 0),
    PRIMARY KEY (organization_id, key),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id),
    CHECK (value IS NULL OR public.console_valid_parameter_value(key, value))
);

ALTER TABLE console_platform_parameters ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_platform_parameters FORCE ROW LEVEL SECURITY;
ALTER TABLE console_organization_parameter_values ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_organization_parameter_values FORCE ROW LEVEL SECURITY;

-- Tenant sessions may read the fixed product catalog and lock a row for an
-- override. The UPDATE check still requires global scope for any new row.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_parameters'::regclass
        AND polname = 'console_parameter_read') THEN
        CREATE POLICY console_parameter_read ON console_platform_parameters FOR SELECT
            USING (current_setting('keylo.scope', true) IN ('global', 'tenant'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_parameters'::regclass
        AND polname = 'console_parameter_insert') THEN
        CREATE POLICY console_parameter_insert ON console_platform_parameters FOR INSERT
            WITH CHECK (current_setting('keylo.scope', true) = 'global');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_parameters'::regclass
        AND polname = 'console_parameter_update') THEN
        CREATE POLICY console_parameter_update ON console_platform_parameters FOR UPDATE
            USING (current_setting('keylo.scope', true) IN ('global', 'tenant'))
            WITH CHECK (current_setting('keylo.scope', true) = 'global');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_platform_parameters'::regclass
        AND polname = 'console_parameter_delete') THEN
        CREATE POLICY console_parameter_delete ON console_platform_parameters FOR DELETE
            USING (current_setting('keylo.scope', true) = 'global');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_organization_parameter_values'::regclass
        AND polname = 'console_parameter_scope') THEN
        CREATE POLICY console_parameter_scope ON console_organization_parameter_values
            USING (public.keylo_rls_scope_allows(tenant_id) AND
                (current_setting('keylo.scope', true) = 'global' OR
                 organization_id = NULLIF(current_setting('keylo.console_organization_id', true), '')))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id) AND
                (current_setting('keylo.scope', true) = 'global' OR
                 organization_id = NULLIF(current_setting('keylo.console_organization_id', true), '')));
    END IF;
END;
$$;

INSERT INTO console_platform_parameters (key, value_type, value, overridable)
VALUES ('workbench.welcome_message', 'string', '""'::jsonb, TRUE),
       ('workbench.announcement_limit', 'integer', '5'::jsonb, TRUE),
       ('workbench.show_activity', 'boolean', 'true'::jsonb, TRUE)
ON CONFLICT (key) DO NOTHING;

INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-platform-parameters-read', 'platform.parameters.read', 'Read platform parameters'),
       ('keylo-console-platform-parameters-write', 'platform.parameters.write', 'Change platform parameters'),
       ('keylo-console-org-parameters-read', 'organization.parameters.read', 'Read organization parameters'),
       ('keylo-console-org-parameters-write', 'organization.parameters.write', 'Change organization parameters')
ON CONFLICT (name) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-platform-admin', id FROM permissions
WHERE name IN ('platform.parameters.read', 'platform.parameters.write') ON CONFLICT DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT 'keylo-console-org-admin', id FROM permissions
WHERE name IN ('organization.parameters.read', 'organization.parameters.write') ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_platform_audit_events'::regclass
        AND conname = 'console_platform_audit_actions_v2_check') THEN
        ALTER TABLE console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v2_check
            CHECK ((action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary')
                OR (action = 'parameter.replace' AND target_type = 'parameter'));
    END IF;
    ALTER TABLE console_platform_audit_events
        DROP CONSTRAINT IF EXISTS console_platform_audit_events_action_check,
        DROP CONSTRAINT IF EXISTS console_platform_audit_events_target_type_check;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v4_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v4_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                              'dictionary.create', 'dictionary.replace', 'parameter.replace', 'parameter.reset'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v4_check') THEN
        ALTER TABLE console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v4_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace') AND target_type = 'dictionary'
                    AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter'
                    AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v3_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v3_check;
END;
$$;
