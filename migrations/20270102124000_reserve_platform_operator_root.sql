-- The operator is not a tenant. Leave existing installations unclassified.
SET LOCAL lock_timeout = '5s';
CREATE TABLE IF NOT EXISTS public.platform_operator_root (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 200 AND name !~ '[[:cntrl:]]'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS one_platform_operator_root ON public.platform_operator_root ((true));

-- An installation-specific writer is added separately. Ordinary runtime grants
-- must not expose this record, including in global scope.
ALTER TABLE public.platform_operator_root ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_operator_root FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS operator_root_owner ON public.platform_operator_root;
CREATE POLICY operator_root_owner ON public.platform_operator_root
    TO CURRENT_USER USING (true) WITH CHECK (true);
