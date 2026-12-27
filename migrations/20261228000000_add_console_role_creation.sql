-- Grant creation only to the built-in organization administrator.
INSERT INTO permissions (id, name, description)
VALUES ('keylo-console-org-roles-create', 'organization.roles.create', 'Create organization roles')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM permissions WHERE id = 'keylo-console-org-roles-create'
        AND name = 'organization.roles.create')
       OR NOT EXISTS (SELECT 1 FROM roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization' AND system AND assignable_to = 'user') THEN
        RAISE EXCEPTION 'organization role creation permission or administrator is incompatible';
    END IF;
END
$$;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('keylo-console-org-admin', 'keylo-console-org-roles-create')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v10_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v10_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'job.create', 'job.cancel',
                'approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate',
                'approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire',
                'approval.execute', 'role.create'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v10_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v10_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.import')
                    AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action = 'file.create' AND target_type = 'file' AND result IN ('success', 'failed'))
                OR (action IN ('job.create', 'job.cancel') AND target_type = 'job' AND result IN ('success', 'failed'))
                OR (action IN ('approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate')
                    AND target_type = 'approval_workflow' AND result IN ('success', 'failed'))
                OR (action IN ('approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire', 'approval.execute')
                    AND target_type = 'approval' AND result IN ('success', 'failed'))
                OR (action = 'role.create' AND target_type = 'role' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE public.console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v9_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v9_check;
END
$$;

-- A creation marker is usable only in the transaction that claimed the operation.
CREATE OR REPLACE FUNCTION public.keylo_console_role_creation_allowed(org_id TEXT, role_id TEXT)
RETURNS boolean LANGUAGE sql VOLATILE AS $$
    SELECT current_setting('keylo.scope', true) = 'tenant'
       AND current_setting('keylo.console_role_create_id', true) = role_id
       AND EXISTS (
           SELECT 1 FROM public.console_organization_operations op
           JOIN public.organizations org ON org.id = op.organization_id AND org.tenant_id = op.tenant_id
           WHERE op.operation_id = current_setting('keylo.console_role_create_operation', true)
             AND op.organization_id = org_id AND op.tenant_id = current_setting('keylo.tenant_id', true)
             AND op.permission = 'organization.roles.create' AND op.status = 'processing'
             AND op.xmin = pg_current_xact_id()::xid
       )
$$;

CREATE OR REPLACE FUNCTION public.keylo_guard_owned_role_definition()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT public.keylo_is_role_table_owner() THEN
        IF TG_OP = 'INSERT' AND NEW.owner_organization_id IS NOT NULL THEN
            IF NEW.id IS DISTINCT FROM NEW.name
                OR NEW.id !~ '^keylo-console-org-role-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
                OR public.keylo_console_role_creation_allowed(NEW.owner_organization_id, NEW.id) IS NOT TRUE THEN
                RAISE EXCEPTION 'owned role requires an authorized creation transaction' USING ERRCODE = '23514';
            END IF;
        ELSIF TG_OP <> 'INSERT' AND OLD.owner_organization_id IS NOT NULL THEN
            RAISE EXCEPTION 'owned role definitions require the roles table owner' USING ERRCODE = '23514';
        ELSIF TG_OP = 'UPDATE' AND NEW.owner_organization_id IS NOT NULL THEN
            RAISE EXCEPTION 'role ownership cannot change after creation' USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$$;

-- This list matches the product's delegable organization permissions.
CREATE OR REPLACE FUNCTION public.keylo_console_role_permission_allowed(permission_name TEXT)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT permission_name IN (
        'organization.invitations.create', 'organization.members.read',
        'organization.roles.read', 'organization.members.roles.read', 'organization.audit.read',
        'organization.login_statistics.read', 'organization.dictionary_job_statistics.read',
        'organization.dictionaries.read', 'organization.dictionaries.write',
        'organization.dictionaries.export', 'organization.dictionaries.import',
        'organization.parameters.read', 'organization.parameters.write',
        'organization.announcements.read', 'organization.announcements.write', 'organization.announcements.publish',
        'organization.files.read', 'organization.files.write', 'organization.files.download',
        'organization.approvals.manage', 'organization.approvals.review'
    )
$$;

CREATE OR REPLACE FUNCTION public.keylo_guard_owned_role_permissions()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    owner_id TEXT;
    role_xmin xid;
    permitted boolean;
BEGIN
    IF NOT public.keylo_is_role_table_owner() THEN
        IF TG_OP <> 'INSERT' AND EXISTS (
            SELECT 1 FROM public.roles WHERE id = OLD.role_id AND owner_organization_id IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'owned role permissions require the roles table owner' USING ERRCODE = '23514';
        END IF;
        IF TG_OP <> 'DELETE' THEN
            SELECT owner_organization_id, xmin INTO owner_id, role_xmin
                FROM public.roles WHERE id = NEW.role_id;
            IF FOUND AND owner_id IS NOT NULL THEN
                SELECT public.keylo_console_role_permission_allowed(p.name) INTO permitted
                    FROM public.permissions p WHERE p.id = NEW.permission_id;
                IF TG_OP <> 'INSERT' OR role_xmin IS DISTINCT FROM pg_current_xact_id()::xid
                    OR public.keylo_console_role_creation_allowed(owner_id, NEW.role_id) IS NOT TRUE
                    OR permitted IS NOT TRUE THEN
                    RAISE EXCEPTION 'owned role permission requires an authorized creation transaction'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$$;
