-- Record certificate lifecycle changes in the same transaction as the binding.
-- Publishing is retried independently. The immutable row id is the event epoch.
CREATE TABLE IF NOT EXISTS public.machine_revocation_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    binding_id TEXT NOT NULL UNIQUE REFERENCES public.machine_certificate_bindings(id) ON DELETE RESTRICT,
    tenant_id TEXT,
    certificate_sha256 TEXT NOT NULL CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    published_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_machine_revocation_outbox_pending
    ON public.machine_revocation_outbox (id) WHERE published_at IS NULL;

ALTER TABLE public.machine_revocation_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.machine_revocation_outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS keylo_scope_isolation ON public.machine_revocation_outbox;
CREATE POLICY keylo_scope_isolation ON public.machine_revocation_outbox
    USING (public.keylo_rls_scope_allows(tenant_id))
    WITH CHECK (public.keylo_rls_scope_allows(tenant_id));

CREATE OR REPLACE FUNCTION public.record_machine_revocation_event()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    -- An existing fingerprint cannot be reused or reactivated after a terminal
    -- transition. Consumers retain revocation state for the process lifetime.
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.certificate_sha256 IS DISTINCT FROM OLD.certificate_sha256
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR (OLD.status <> 'active' AND NEW.status IS DISTINCT FROM OLD.status) THEN
        RAISE EXCEPTION 'machine certificate binding identity and terminal status are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'active' AND NEW.status IN ('revoked', 'disabled') THEN
        INSERT INTO public.machine_revocation_outbox (binding_id, tenant_id, certificate_sha256)
        VALUES (NEW.id, NEW.tenant_id, NEW.certificate_sha256);
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_machine_revocation_outbox ON public.machine_certificate_bindings;
CREATE TRIGGER trg_machine_revocation_outbox
    AFTER UPDATE ON public.machine_certificate_bindings
    FOR EACH ROW EXECUTE FUNCTION public.record_machine_revocation_event();
