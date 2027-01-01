-- Empty, owner-only relations. No implicit membership from organization roles.
-- Runtime reads and writes stay closed until the controlled onboarding path exists.
CREATE TABLE IF NOT EXISTS public.tenant_memberships (
    tenant_id TEXT NOT NULL REFERENCES public.tenants(id),
    principal_id TEXT NOT NULL REFERENCES public.principals(id),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, principal_id)
);

-- This dedicated relation can represent tenant administrators only.
-- Keep past grants on revocation and allow just one current grant per member.
CREATE TABLE IF NOT EXISTS public.tenant_administrator_bindings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    granted_by TEXT NOT NULL REFERENCES public.principals(id),
    grant_source TEXT NOT NULL CHECK (btrim(grant_source) <> ''),
    granted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT REFERENCES public.principals(id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at),
    FOREIGN KEY (tenant_id, principal_id)
        REFERENCES public.tenant_memberships(tenant_id, principal_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS tenant_admin_current
    ON public.tenant_administrator_bindings (tenant_id, principal_id)
    WHERE revoked_at IS NULL;

ALTER TABLE public.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_membership_owner ON public.tenant_memberships;
CREATE POLICY tenant_membership_owner ON public.tenant_memberships
    TO CURRENT_USER USING (true) WITH CHECK (true);
ALTER TABLE public.tenant_administrator_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_administrator_bindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_binding_owner ON public.tenant_administrator_bindings;
CREATE POLICY tenant_binding_owner ON public.tenant_administrator_bindings
    TO CURRENT_USER USING (true) WITH CHECK (true);
