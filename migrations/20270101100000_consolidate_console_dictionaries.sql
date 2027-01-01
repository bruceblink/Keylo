-- Scope keys preserve platform codes and organization-local codes, including deleted definitions.
DO $preflight$
DECLARE
    legacy_count INTEGER;
    target_count INTEGER;
BEGIN
    PERFORM set_config('lock_timeout', '5s', true);
    PERFORM set_config('keylo.scope', 'global', true);
    IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
        RAISE EXCEPTION 'global migration scope required';
    END IF;
    SELECT count(*) INTO legacy_count FROM unnest(ARRAY[
        'public.console_platform_dictionaries', 'public.console_platform_dictionary_items',
        'public.console_organization_dictionaries', 'public.console_organization_dictionary_items'
    ]) AS names(name) WHERE to_regclass(name) IS NOT NULL;
    SELECT count(*) INTO target_count FROM unnest(ARRAY[
        'public.console_dictionaries', 'public.console_dictionary_items'
    ]) AS names(name) WHERE to_regclass(name) IS NOT NULL;
    IF legacy_count NOT IN (0, 4) OR target_count NOT IN (0, 2)
       OR (legacy_count = 0 AND target_count = 0) THEN
        RAISE EXCEPTION 'missing legacy or consolidated console dictionary tables';
    END IF;
END
$preflight$;

CREATE TABLE IF NOT EXISTS public.console_dictionaries (
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    tenant_id TEXT,
    code TEXT NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{0,47}$'),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    enabled BOOLEAN NOT NULL,
    is_public BOOLEAN NOT NULL,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    deleted_at TIMESTAMPTZ,
    PRIMARY KEY (scope_type, scope_id, code),
    CHECK ((scope_type = 'platform' AND scope_id = '' AND tenant_id IS NULL)
        OR (scope_type = 'organization' AND scope_id <> '' AND tenant_id IS NOT NULL)),
    CHECK (deleted_at IS NULL OR NOT enabled),
    FOREIGN KEY (scope_id, tenant_id) REFERENCES public.organizations(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS public.console_dictionary_items (
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    code TEXT NOT NULL,
    position SMALLINT NOT NULL CHECK (position BETWEEN 0 AND 99),
    value TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 64),
    label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    enabled BOOLEAN NOT NULL,
    is_public BOOLEAN NOT NULL,
    PRIMARY KEY (scope_type, scope_id, code, position),
    UNIQUE (scope_type, scope_id, code, value),
    FOREIGN KEY (scope_type, scope_id, code)
        REFERENCES public.console_dictionaries(scope_type, scope_id, code)
);

DO $migration$
DECLARE
    present INTEGER;
    differs BOOLEAN;
BEGIN
    SELECT count(*) INTO present FROM unnest(ARRAY[
        'public.console_platform_dictionaries', 'public.console_platform_dictionary_items',
        'public.console_organization_dictionaries', 'public.console_organization_dictionary_items'
    ]) AS names(name) WHERE to_regclass(name) IS NOT NULL;
    IF present = 0 THEN
        RETURN;
    END IF;
    IF present <> 4 THEN
        RAISE EXCEPTION 'incomplete legacy console dictionary tables';
    END IF;
    LOCK TABLE public.console_platform_dictionaries, public.console_platform_dictionary_items,
        public.console_organization_dictionaries, public.console_organization_dictionary_items,
        public.console_dictionaries, public.console_dictionary_items
        IN ACCESS EXCLUSIVE MODE;
    -- Exclusive locks and transactional DDL keep RLS changes invisible to other sessions.
    -- Copy and compare every row even when a restrictive policy would filter global scope.
    ALTER TABLE public.console_platform_dictionaries DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.console_platform_dictionary_items DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.console_organization_dictionaries DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.console_organization_dictionary_items DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.console_dictionaries DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.console_dictionary_items DISABLE ROW LEVEL SECURITY;

    INSERT INTO public.console_dictionaries
        (scope_type, scope_id, tenant_id, code, name, enabled, is_public, version, deleted_at)
    SELECT 'platform', '', NULL, code, name, enabled, is_public, version, deleted_at
        FROM public.console_platform_dictionaries
    UNION ALL
    SELECT 'organization', organization_id, tenant_id, code, name, enabled, is_public, version, deleted_at
        FROM public.console_organization_dictionaries
    ON CONFLICT (scope_type, scope_id, code) DO NOTHING;

    INSERT INTO public.console_dictionary_items
        (scope_type, scope_id, code, position, value, label, enabled, is_public)
    SELECT 'platform', '', code, position, value, label, enabled, is_public
        FROM public.console_platform_dictionary_items
    UNION ALL
    SELECT 'organization', organization_id, code, position, value, label, enabled, is_public
        FROM public.console_organization_dictionary_items
    ON CONFLICT (scope_type, scope_id, code, position) DO NOTHING;

    WITH legacy AS (
        SELECT 'platform'::text AS scope_type, ''::text AS scope_id, NULL::text AS tenant_id,
            code, name, enabled, is_public, version, deleted_at FROM public.console_platform_dictionaries
        UNION ALL
        SELECT 'organization', organization_id, tenant_id, code, name, enabled, is_public, version, deleted_at
            FROM public.console_organization_dictionaries
    ), copied AS (
        SELECT scope_type, scope_id, tenant_id, code, name, enabled, is_public, version, deleted_at
            FROM public.console_dictionaries
    )
    SELECT EXISTS (
        (SELECT * FROM legacy EXCEPT ALL SELECT * FROM copied)
        UNION ALL (SELECT * FROM copied EXCEPT ALL SELECT * FROM legacy)
    ) INTO differs;
    IF differs THEN
        RAISE EXCEPTION 'console dictionary definitions differ after copy';
    END IF;

    WITH legacy AS (
        SELECT 'platform'::text AS scope_type, ''::text AS scope_id, code, position, value, label,
            enabled, is_public FROM public.console_platform_dictionary_items
        UNION ALL
        SELECT 'organization', organization_id, code, position, value, label, enabled, is_public
            FROM public.console_organization_dictionary_items
    ), copied AS (
        SELECT scope_type, scope_id, code, position, value, label, enabled, is_public
            FROM public.console_dictionary_items
    )
    SELECT EXISTS (
        (SELECT * FROM legacy EXCEPT ALL SELECT * FROM copied)
        UNION ALL (SELECT * FROM copied EXCEPT ALL SELECT * FROM legacy)
    ) INTO differs;
    IF differs THEN
        RAISE EXCEPTION 'console dictionary items differ after copy';
    END IF;
    DROP TABLE public.console_platform_dictionary_items, public.console_organization_dictionary_items,
        public.console_platform_dictionaries, public.console_organization_dictionaries;
END
$migration$;

ALTER TABLE public.console_dictionaries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.console_dictionaries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS keylo_dictionary_scope ON public.console_dictionaries;
CREATE POLICY keylo_dictionary_scope ON public.console_dictionaries
    USING (
        (scope_type = 'platform' AND current_setting('keylo.scope', true) = 'global')
        OR (scope_type = 'organization' AND public.keylo_rls_scope_allows(tenant_id)
            AND (current_setting('keylo.scope', true) = 'global'
                OR scope_id = NULLIF(current_setting('keylo.console_organization_id', true), '')))
    )
    WITH CHECK (
        (scope_type = 'platform' AND current_setting('keylo.scope', true) = 'global')
        OR (scope_type = 'organization' AND public.keylo_rls_scope_allows(tenant_id)
            AND (current_setting('keylo.scope', true) = 'global'
                OR scope_id = NULLIF(current_setting('keylo.console_organization_id', true), '')))
    );

ALTER TABLE public.console_dictionary_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.console_dictionary_items FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS keylo_dictionary_item_scope ON public.console_dictionary_items;
-- Parent RLS applies to both reads and writes of each item.
CREATE POLICY keylo_dictionary_item_scope ON public.console_dictionary_items
    USING (EXISTS (
        SELECT 1 FROM public.console_dictionaries d WHERE d.scope_type = console_dictionary_items.scope_type
            AND d.scope_id = console_dictionary_items.scope_id AND d.code = console_dictionary_items.code
    ))
    WITH CHECK (EXISTS (
        SELECT 1 FROM public.console_dictionaries d WHERE d.scope_type = console_dictionary_items.scope_type
            AND d.scope_id = console_dictionary_items.scope_id AND d.code = console_dictionary_items.code
    ));
