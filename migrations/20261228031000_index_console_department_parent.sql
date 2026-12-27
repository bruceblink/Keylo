-- Support direct-child counts, filters and active-child checks.
CREATE INDEX IF NOT EXISTS idx_departments_organization_parent_active
    ON public.departments (organization_id, parent_id, active);
