-- Serialize both classifications on a unique account key, even when neither
-- side exists yet. Keep the claim after revocation; this is not authorization.
SET LOCAL lock_timeout = '5s';
SET LOCAL keylo.scope = 'global';
SET LOCAL keylo.tenant_id = '';
LOCK TABLE public.platform_account_markers, public.tenant_memberships IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE IF NOT EXISTS public.account_scope_claims (
    user_id TEXT PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
    account_scope TEXT NOT NULL CHECK (account_scope IN ('platform', 'customer'))
);
ALTER TABLE public.account_scope_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.account_scope_claims FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS account_scope_owner ON public.account_scope_claims;
CREATE POLICY account_scope_owner ON public.account_scope_claims
    TO CURRENT_USER USING (true) WITH CHECK (true);

-- Membership writes are still disabled. Never infer a tenant account at upgrade.
DO $$
BEGIN
    IF EXISTS (SELECT FROM public.tenant_memberships) THEN
        RAISE EXCEPTION 'tenant memberships require explicit reconciliation';
    END IF;
END;
$$;
INSERT INTO public.account_scope_claims (user_id, account_scope)
SELECT user_id, 'platform' FROM public.platform_account_markers
ON CONFLICT (user_id) DO NOTHING;

-- Preserve the exact user mapping for as long as a membership exists.
CREATE UNIQUE INDEX IF NOT EXISTS tenant_member_principal_identity
    ON public.principals (id, principal_type, ref_id);
ALTER TABLE public.tenant_memberships
    ADD COLUMN IF NOT EXISTS member_user_id TEXT NOT NULL REFERENCES public.users(id),
    ADD COLUMN IF NOT EXISTS member_type TEXT NOT NULL DEFAULT 'user' CHECK (member_type = 'user');
ALTER TABLE public.tenant_memberships DROP CONSTRAINT IF EXISTS tenant_member_identity;
ALTER TABLE public.tenant_memberships ADD CONSTRAINT tenant_member_identity
    FOREIGN KEY (principal_id, member_type, member_user_id)
    REFERENCES public.principals (id, principal_type, ref_id);

CREATE OR REPLACE FUNCTION public.keylo_claim_account_scope()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    target_user TEXT;
    requested TEXT;
BEGIN
    IF TG_RELID = 'public.tenant_memberships'::regclass THEN
        SELECT ref_id INTO STRICT target_user FROM public.principals
        WHERE id = NEW.principal_id AND principal_type = 'user' AND active FOR UPDATE;
        NEW.member_user_id := target_user;
        requested := 'customer';
    ELSIF TG_RELID = 'public.platform_account_markers'::regclass THEN
        target_user := NEW.user_id;
        requested := 'platform';
    ELSE
        RAISE EXCEPTION 'unexpected account scope target';
    END IF;
    INSERT INTO public.account_scope_claims AS claims (user_id, account_scope)
    VALUES (target_user, requested)
    ON CONFLICT (user_id) DO UPDATE SET account_scope = EXCLUDED.account_scope
    WHERE claims.account_scope = EXCLUDED.account_scope;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'account scope conflict' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.keylo_claim_account_scope() FROM PUBLIC;

CREATE OR REPLACE TRIGGER tenant_membership_scope
BEFORE INSERT OR UPDATE OF principal_id ON public.tenant_memberships
FOR EACH ROW EXECUTE FUNCTION public.keylo_claim_account_scope();
CREATE OR REPLACE TRIGGER platform_marker_scope
BEFORE INSERT OR UPDATE OF user_id ON public.platform_account_markers
FOR EACH ROW EXECUTE FUNCTION public.keylo_claim_account_scope();
