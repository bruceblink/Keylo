-- Grant the catalog permission to the installed organization administrator only.
INSERT INTO public.permissions (id, name, description)
VALUES ('keylo-console-org-applications-read', 'organization.applications.read', 'Read organization applications')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.permissions
        WHERE id = 'keylo-console-org-applications-read' AND name = 'organization.applications.read')
       OR NOT EXISTS (SELECT 1 FROM public.roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization' AND system AND assignable_to = 'user') THEN
        RAISE EXCEPTION 'organization applications permission or administrator is incompatible';
    END IF;
END
$$;

INSERT INTO public.role_permissions (role_id, permission_id)
VALUES ('keylo-console-org-admin', 'keylo-console-org-applications-read')
ON CONFLICT DO NOTHING;
