-- K31-03: retain classification independently of current role grants.
-- This baseline records existing administrators only. It grants no access and
-- does not detach any customer membership or change installation defaults.
SET LOCAL lock_timeout = '5s';
SET LOCAL keylo.scope = 'global';
SET LOCAL keylo.tenant_id = '';

CREATE TABLE IF NOT EXISTS public.platform_account_markers (
    user_id TEXT PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
    classified_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Runtime roles receive broad public-schema grants during setup. Restrict
-- access here, including after a later refresh of those grants.
ALTER TABLE public.platform_account_markers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_account_markers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS platform_marker_owner ON public.platform_account_markers;
CREATE POLICY platform_marker_owner ON public.platform_account_markers
    TO CURRENT_USER USING (true) WITH CHECK (true);

-- Use the same direct and inherited role set as the read-only inventory.
-- UNION removes duplicate paths and terminates on cyclic role graphs.
WITH RECURSIVE effective(principal_id, role_id) AS (
    SELECT b.principal_id, b.role_id
    FROM public.principal_roles b JOIN public.roles r ON r.id = b.role_id
    WHERE r.scope = 'platform'
    UNION
    SELECT e.principal_id, i.parent_role_id
    FROM effective e JOIN public.role_inheritances i ON i.child_role_id = e.role_id
    WHERE i.scope = 'platform'
)
INSERT INTO public.platform_account_markers (user_id)
SELECT DISTINCT p.ref_id
FROM effective e
JOIN public.roles r ON r.id = e.role_id
JOIN public.principals p ON p.id = e.principal_id
WHERE p.principal_type = 'user' AND r.scope = 'platform'
  AND r.name IN ('super_admin', 'admin', 'keylo_console_platform_admin')
ON CONFLICT (user_id) DO NOTHING;
