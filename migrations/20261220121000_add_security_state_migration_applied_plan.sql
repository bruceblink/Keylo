-- K1.5 journal completion for partially created batch tables.
-- This higher migration is safe when the applied plan column already exists.

ALTER TABLE public.security_state_migration_batches
    ADD COLUMN IF NOT EXISTS applied_plan JSONB;
