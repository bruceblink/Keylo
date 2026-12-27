-- A selected organization is part of the verified inbox scope.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'public.console_inbox_messages'::regclass
        AND polname = 'console_inbox_selected_organization') THEN
        CREATE POLICY console_inbox_selected_organization ON public.console_inbox_messages
            AS RESTRICTIVE FOR ALL USING (
                organization_id IS NULL OR
                (organization_id = NULLIF(current_setting('keylo.inbox_organization_id', true), '')
                 AND tenant_id = NULLIF(current_setting('keylo.inbox_tenant_id', true), ''))
            ) WITH CHECK (
                organization_id IS NULL OR
                (organization_id = NULLIF(current_setting('keylo.inbox_organization_id', true), '')
                 AND tenant_id = NULLIF(current_setting('keylo.inbox_tenant_id', true), ''))
                OR (current_setting('keylo.scope', true) = 'tenant'
                    AND organization_id = NULLIF(current_setting('keylo.console_organization_id', true), '')
                    AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), ''))
            );
    END IF;
END;
$$;
