-- Platform dictionaries and organization dictionaries have separate identities.
-- Organization items carry both scope keys and cannot reference another organization.
CREATE TABLE IF NOT EXISTS console_platform_dictionaries (
    code TEXT PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9_]{0,47}$'),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    enabled BOOLEAN NOT NULL,
    is_public BOOLEAN NOT NULL,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0)
);

CREATE TABLE IF NOT EXISTS console_platform_dictionary_items (
    code TEXT NOT NULL REFERENCES console_platform_dictionaries(code),
    position SMALLINT NOT NULL CHECK (position BETWEEN 0 AND 99),
    value TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 64),
    label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    enabled BOOLEAN NOT NULL,
    is_public BOOLEAN NOT NULL,
    PRIMARY KEY (code, position),
    UNIQUE (code, value)
);

CREATE TABLE IF NOT EXISTS console_organization_dictionaries (
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    code TEXT NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{0,47}$'),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    enabled BOOLEAN NOT NULL,
    is_public BOOLEAN NOT NULL,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    PRIMARY KEY (organization_id, code),
    UNIQUE (tenant_id, organization_id, code),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS console_organization_dictionary_items (
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    code TEXT NOT NULL,
    position SMALLINT NOT NULL CHECK (position BETWEEN 0 AND 99),
    value TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 64),
    label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    enabled BOOLEAN NOT NULL,
    is_public BOOLEAN NOT NULL,
    PRIMARY KEY (organization_id, code, position),
    UNIQUE (organization_id, code, value),
    FOREIGN KEY (tenant_id, organization_id, code)
        REFERENCES console_organization_dictionaries(tenant_id, organization_id, code)
);

-- Missing scope denies access. Platform rows require explicit global scope.
DO $$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'console_platform_dictionaries', 'console_platform_dictionary_items',
        'console_organization_dictionaries', 'console_organization_dictionary_items'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
        IF NOT EXISTS (SELECT 1 FROM pg_policy
            WHERE polrelid = to_regclass(table_name) AND polname = 'keylo_scope_isolation') THEN
            IF table_name IN ('console_platform_dictionaries', 'console_platform_dictionary_items') THEN
                EXECUTE format('CREATE POLICY keylo_scope_isolation ON %I
                    USING (public.keylo_rls_scope_allows(NULL))
                    WITH CHECK (public.keylo_rls_scope_allows(NULL))', table_name);
            ELSE
                EXECUTE format('CREATE POLICY keylo_scope_isolation ON %I
                    USING (public.keylo_rls_scope_allows(tenant_id) AND
                        (current_setting(''keylo.scope'', true) = ''global'' OR
                         organization_id = NULLIF(current_setting(''keylo.console_organization_id'', true), '''')))
                    WITH CHECK (public.keylo_rls_scope_allows(tenant_id) AND
                        (current_setting(''keylo.scope'', true) = ''global'' OR
                         organization_id = NULLIF(current_setting(''keylo.console_organization_id'', true), '''')))', table_name);
            END IF;
        END IF;
    END LOOP;
END;
$$;
