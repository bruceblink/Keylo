-- Reissue with a fresh invitation rather than reopening a completed handover.
CREATE OR REPLACE FUNCTION public.keep_takeover_terminal_state()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF (OLD.accepted_at IS NOT NULL OR OLD.revoked_at IS NOT NULL)
        AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'closed takeover invitation cannot be changed'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS keep_takeover_terminal_state ON public.tenant_takeover_invitations;
CREATE TRIGGER keep_takeover_terminal_state
    BEFORE UPDATE ON public.tenant_takeover_invitations
    FOR EACH ROW EXECUTE FUNCTION public.keep_takeover_terminal_state();
