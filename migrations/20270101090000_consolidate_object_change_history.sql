-- Preserve each legacy identity within its object type. SQLx runs this migration in a transaction.
DO $preflight$
DECLARE
    legacy_count INTEGER;
BEGIN
    PERFORM set_config('lock_timeout', '5s', true);
    PERFORM set_config('keylo.scope', 'global', true);
    IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
        RAISE EXCEPTION 'global migration scope required';
    END IF;
    SELECT count(*) INTO legacy_count FROM unnest(ARRAY[
        'public.role_change_history', 'public.permission_change_history', 'public.resource_change_history'
    ]) AS names(name) WHERE to_regclass(name) IS NOT NULL;
    IF legacy_count NOT IN (0, 3) OR
       (legacy_count = 0 AND to_regclass('public.object_change_history') IS NULL) THEN
        RAISE EXCEPTION 'missing legacy or consolidated object history tables';
    END IF;
END
$preflight$;

CREATE TABLE IF NOT EXISTS public.object_change_history (
    object_type TEXT NOT NULL CHECK (object_type IN ('role', 'permission', 'resource')),
    id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    actor TEXT,
    change_reason TEXT,
    before_state JSONB NOT NULL,
    after_state JSONB NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (object_type, id),
    UNIQUE (object_type, object_id, version)
);

DO $migration$
DECLARE
    present INTEGER;
    differs BOOLEAN;
BEGIN
    SELECT count(*) INTO present FROM unnest(ARRAY[
        'public.role_change_history', 'public.permission_change_history',
        'public.resource_change_history'
    ]) AS names(name) WHERE to_regclass(name) IS NOT NULL;
    IF present = 0 THEN
        RETURN;
    END IF;
    IF present <> 3 THEN
        RAISE EXCEPTION 'incomplete legacy object history tables';
    END IF;
    -- Exclude concurrent legacy writes until verification and retirement commit together.
    LOCK TABLE public.role_change_history, public.permission_change_history,
        public.resource_change_history, public.object_change_history IN ACCESS EXCLUSIVE MODE;
    -- The migration owns these locked tables. Disable RLS only inside this transaction
    -- so restrictive policies cannot hide rows from the copy or the comparison.
    ALTER TABLE public.role_change_history DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.permission_change_history DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.resource_change_history DISABLE ROW LEVEL SECURITY;
    ALTER TABLE public.object_change_history DISABLE ROW LEVEL SECURITY;
    INSERT INTO public.object_change_history
        (object_type, id, object_id, version, actor, change_reason, before_state, after_state, created_at)
    SELECT 'role', id, role_id, version, actor, change_reason, before_state, after_state, created_at
        FROM public.role_change_history
    UNION ALL
    SELECT 'permission', id, permission_id, version, actor, change_reason, before_state, after_state, created_at
        FROM public.permission_change_history
    UNION ALL
    SELECT 'resource', id, resource_id, version, actor, change_reason, before_state, after_state, created_at
        FROM public.resource_change_history
    ON CONFLICT (object_type, id) DO NOTHING;

    WITH legacy AS (
        SELECT 'role'::text AS object_type, id, role_id AS object_id, version, actor, change_reason,
            before_state, after_state, created_at FROM public.role_change_history
        UNION ALL
        SELECT 'permission', id, permission_id, version, actor, change_reason,
            before_state, after_state, created_at FROM public.permission_change_history
        UNION ALL
        SELECT 'resource', id, resource_id, version, actor, change_reason,
            before_state, after_state, created_at FROM public.resource_change_history
    ), copied AS (
        SELECT object_type, id, object_id, version, actor, change_reason, before_state,
            after_state, created_at FROM public.object_change_history
    )
    SELECT EXISTS (
        (SELECT * FROM legacy EXCEPT ALL SELECT * FROM copied)
        UNION ALL
        (SELECT * FROM copied EXCEPT ALL SELECT * FROM legacy)
    ) INTO differs;
    IF differs THEN
        RAISE EXCEPTION 'object history copy differs from legacy rows';
    END IF;
    DROP TABLE public.role_change_history, public.permission_change_history,
        public.resource_change_history;
END
$migration$;

ALTER TABLE public.object_change_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.object_change_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS keylo_object_history_scope ON public.object_change_history;
-- Role and permission history is platform-only. Resource history follows the resource's tenant.
CREATE POLICY keylo_object_history_scope ON public.object_change_history
    USING (
        current_setting('keylo.scope', true) = 'global'
        OR (object_type = 'resource' AND EXISTS (
            SELECT 1 FROM public.resources r WHERE r.id = object_id
                AND public.keylo_rls_scope_allows(r.tenant_id)
                AND r.organization_id = NULLIF(current_setting('keylo.resource_organization_id', true), '')
        ))
    )
    WITH CHECK (
        current_setting('keylo.scope', true) = 'global'
        OR (object_type = 'resource' AND EXISTS (
            SELECT 1 FROM public.resources r WHERE r.id = object_id
                AND public.keylo_rls_scope_allows(r.tenant_id)
                AND r.organization_id = NULLIF(current_setting('keylo.resource_organization_id', true), '')
        ))
    );
