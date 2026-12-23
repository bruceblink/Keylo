-- Persist the next time a queued scheduler task may be claimed.
-- This migration is safe to replay on a fresh or partially migrated database.

ALTER TABLE public.scheduler_tasks
    ADD COLUMN IF NOT EXISTS available_at TIMESTAMP NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS idx_scheduler_tasks_status_available
    ON public.scheduler_tasks (status, available_at, created_at, id);
