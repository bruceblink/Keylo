-- Store only permission names from successful role definition changes.
ALTER TABLE public.console_organization_audit_events
    ADD COLUMN IF NOT EXISTS role_definition_before TEXT[],
    ADD COLUMN IF NOT EXISTS role_definition_after TEXT[];

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.console_organization_audit_events'::regclass
          AND conname = 'console_organization_audit_role_definition_check') THEN
        ALTER TABLE public.console_organization_audit_events
            ADD CONSTRAINT console_organization_audit_role_definition_check CHECK (
                (role_definition_before IS NULL AND role_definition_after IS NULL)
                OR (action = 'role.replace' AND target_type = 'role' AND result = 'success'
                    AND role_definition_before IS NOT NULL AND role_definition_after IS NOT NULL));
    END IF;
END
$$;
