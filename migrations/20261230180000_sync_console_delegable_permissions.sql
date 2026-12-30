-- Update the role guard after the department, dictionary, file, application,
-- and OIDC client permission migrations. The creation migration is immutable.
DO $migration$
BEGIN
    IF to_regprocedure('public.keylo_console_role_permission_allowed(text)') IS NULL THEN
        RAISE EXCEPTION 'organization role permission guard is missing';
    END IF;
    IF EXISTS (
        SELECT 1 FROM unnest(ARRAY[
            'organization.applications.read', 'organization.applications.write',
            'organization.departments.read', 'organization.departments.write',
            'organization.dictionaries.delete', 'organization.dictionary_job_results.delete',
            'organization.files.delete', 'organization.oidc_clients.read', 'organization.oidc_clients.write'
        ]) AS required(name)
        WHERE NOT EXISTS (SELECT 1 FROM public.permissions p WHERE p.name = required.name)
    ) THEN
        RAISE EXCEPTION 'organization role permission guard requires the product permission catalog';
    END IF;
END
$migration$;

-- Role administration remains restricted to the existing product policy.
CREATE OR REPLACE FUNCTION public.keylo_console_role_permission_allowed(permission_name TEXT)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT permission_name IN (
        'organization.applications.read', 'organization.applications.write',
        'organization.oidc_clients.read', 'organization.oidc_clients.write',
        'organization.departments.read', 'organization.departments.write',
        'organization.invitations.create', 'organization.members.read',
        'organization.roles.read', 'organization.members.roles.read', 'organization.audit.read',
        'organization.login_statistics.read', 'organization.dictionary_job_statistics.read',
        'organization.dictionary_job_results.delete',
        'organization.dictionaries.read', 'organization.dictionaries.write', 'organization.dictionaries.delete',
        'organization.dictionaries.export', 'organization.dictionaries.import',
        'organization.parameters.read', 'organization.parameters.write',
        'organization.announcements.read', 'organization.announcements.write', 'organization.announcements.publish',
        'organization.files.read', 'organization.files.write', 'organization.files.download', 'organization.files.delete',
        'organization.approvals.manage', 'organization.approvals.review'
    )
$$;
