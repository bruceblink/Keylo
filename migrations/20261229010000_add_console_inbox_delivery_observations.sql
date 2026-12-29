-- One count per publication, written with the inbox references. Historical publications are not backfilled.
CREATE TABLE public.console_inbox_delivery_observations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id TEXT,
    tenant_id TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    recipient_records BIGINT NOT NULL CHECK (recipient_records >= 0),
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL)),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES public.organizations(id, tenant_id) ON DELETE CASCADE
);

CREATE INDEX idx_console_inbox_delivery_platform
    ON public.console_inbox_delivery_observations(recorded_at) WHERE organization_id IS NULL;
CREATE INDEX idx_console_inbox_delivery_organization
    ON public.console_inbox_delivery_observations(tenant_id, organization_id, recorded_at)
    WHERE organization_id IS NOT NULL;

ALTER TABLE public.console_inbox_delivery_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.console_inbox_delivery_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY console_inbox_delivery_read ON public.console_inbox_delivery_observations FOR SELECT
    USING (
        (organization_id IS NULL AND current_setting('keylo.scope', true) = 'global')
        OR (current_setting('keylo.scope', true) = 'tenant'
            AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
            AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), ''))
    );
CREATE POLICY console_inbox_delivery_insert ON public.console_inbox_delivery_observations FOR INSERT
    WITH CHECK (
        (organization_id IS NULL AND current_setting('keylo.scope', true) = 'global')
        OR (current_setting('keylo.scope', true) = 'tenant'
            AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), '')
            AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), ''))
    );
