-- A separate publication sequence avoids skipping outbox rows whose
-- transactions commit after rows with larger identity values.
CREATE TABLE IF NOT EXISTS public.machine_revocation_stream (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    outbox_id BIGINT NOT NULL UNIQUE REFERENCES public.machine_revocation_outbox(id)
);

ALTER TABLE public.machine_revocation_stream ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.machine_revocation_stream FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS keylo_global_scope ON public.machine_revocation_stream;
CREATE POLICY keylo_global_scope ON public.machine_revocation_stream
    USING (public.keylo_rls_scope_allows(NULL))
    WITH CHECK (public.keylo_rls_scope_allows(NULL));
