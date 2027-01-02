-- K31-03: reserve first-customer handover records only. No delivery or grant.
CREATE TABLE IF NOT EXISTS public.tenant_takeover_invitations (
    id TEXT PRIMARY KEY CHECK (btrim(id) <> ''),
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    recipient TEXT NOT NULL CHECK (recipient = lower(btrim(recipient)) AND length(recipient) BETWEEN 1 AND 254),
    credential_hash TEXT NOT NULL UNIQUE CHECK (credential_hash ~ '^[0-9a-f]{64}$'),
    issued_by TEXT NOT NULL REFERENCES public.principals(id),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT REFERENCES public.principals(id),
    accepted_at TIMESTAMPTZ,
    accepted_by TEXT,
    FOREIGN KEY (organization_id, tenant_id) REFERENCES public.organizations(id, tenant_id),
    FOREIGN KEY (tenant_id, accepted_by) REFERENCES public.tenant_memberships(tenant_id, principal_id),
    CHECK (isfinite(issued_at) AND isfinite(expires_at) AND expires_at > issued_at),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CHECK (revoked_at IS NULL OR (isfinite(revoked_at) AND revoked_at >= issued_at)),
    CHECK ((accepted_at IS NULL) = (accepted_by IS NULL)),
    CHECK (accepted_at IS NULL OR (accepted_at >= issued_at AND accepted_at < expires_at
        AND revoked_at IS NULL AND accepted_by <> issued_by))
);

-- Require explicit closure of the prior invitation before reissuing.
CREATE UNIQUE INDEX IF NOT EXISTS tenant_takeover_one_open
    ON public.tenant_takeover_invitations (tenant_id)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

ALTER TABLE public.tenant_takeover_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_takeover_invitations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_takeover_owner ON public.tenant_takeover_invitations;
CREATE POLICY tenant_takeover_owner ON public.tenant_takeover_invitations
    TO CURRENT_USER USING (true) WITH CHECK (true);
