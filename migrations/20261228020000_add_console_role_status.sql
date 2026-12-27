-- Role lifecycle preserves assignments and permission definitions.
ALTER TABLE public.roles ADD COLUMN IF NOT EXISTS organization_role_status TEXT NOT NULL DEFAULT 'active';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.roles'::regclass
        AND conname = 'roles_organization_status_check') THEN
        ALTER TABLE public.roles ADD CONSTRAINT roles_organization_status_check CHECK (
            organization_role_status IN ('active', 'disabled')
            AND (organization_role_status = 'active' OR
                 (owner_organization_id IS NOT NULL AND scope = 'organization' AND NOT system AND assignable_to = 'user'))
        );
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v12_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v12_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'job.create', 'job.cancel',
                'approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate',
                'approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire',
                'approval.execute', 'role.create', 'role.replace', 'role.disable', 'role.enable'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v12_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v12_check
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
                OR (action IN ('role.create', 'role.replace', 'role.disable', 'role.enable') AND target_type = 'role' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE public.console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v11_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v11_check;
END
$$;

-- A status change requires a matching operation claimed in this transaction.
CREATE OR REPLACE FUNCTION public.keylo_console_role_status_allowed(org_id TEXT, role_id TEXT)
RETURNS boolean LANGUAGE sql VOLATILE AS $$
    SELECT current_setting('keylo.scope', true) = 'tenant'
       AND current_setting('keylo.console_role_status_id', true) = role_id
       AND EXISTS (
           SELECT 1 FROM public.console_organization_operations op
           JOIN public.organizations org ON org.id = op.organization_id AND org.tenant_id = op.tenant_id
           WHERE op.operation_id = current_setting('keylo.console_role_status_operation', true)
             AND op.organization_id = org_id AND op.tenant_id = current_setting('keylo.tenant_id', true)
             AND op.permission = 'organization.roles.write' AND op.status = 'processing'
             AND op.xmin = pg_current_xact_id()::xid
       )
$$;

CREATE OR REPLACE FUNCTION public.keylo_guard_owned_role_definition()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT public.keylo_is_role_table_owner() THEN
        IF TG_OP = 'INSERT' AND NEW.owner_organization_id IS NOT NULL THEN
            IF NEW.organization_role_status <> 'active'
                OR NEW.id IS DISTINCT FROM NEW.name
                OR NEW.id !~ '^keylo-console-org-role-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
                OR public.keylo_console_role_creation_allowed(NEW.owner_organization_id, NEW.id) IS NOT TRUE THEN
                RAISE EXCEPTION 'owned role requires an authorized creation transaction' USING ERRCODE = '23514';
            END IF;
        ELSIF TG_OP = 'UPDATE' AND OLD.owner_organization_id IS NOT NULL
            AND NEW.organization_role_status IS DISTINCT FROM OLD.organization_role_status THEN
            IF public.keylo_console_role_status_allowed(OLD.owner_organization_id, OLD.id) IS NOT TRUE
                OR (to_jsonb(NEW) - ARRAY['organization_role_status', 'version', 'updated_at'])
                   IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['organization_role_status', 'version', 'updated_at'])
                OR NEW.version <> OLD.version + 1
                OR NEW.updated_at < OLD.updated_at THEN
                RAISE EXCEPTION 'owned role status requires an authorized transaction' USING ERRCODE = '23514';
            END IF;
        ELSIF TG_OP = 'UPDATE' AND OLD.owner_organization_id IS NOT NULL THEN
            IF OLD.organization_role_status <> 'active'
                OR public.keylo_console_role_edit_allowed(OLD.owner_organization_id, OLD.id) IS NOT TRUE
                OR (to_jsonb(NEW) - ARRAY['organization_role_name', 'version', 'updated_at'])
                   IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['organization_role_name', 'version', 'updated_at'])
                OR NEW.version <> OLD.version + 1
                OR NEW.updated_at < OLD.updated_at
                OR NOT EXISTS (SELECT 1 FROM public.role_permissions rp WHERE rp.role_id = OLD.id)
                OR EXISTS (SELECT 1 FROM public.role_permissions rp JOIN public.permissions p ON p.id = rp.permission_id
                    WHERE rp.role_id = OLD.id AND public.keylo_console_role_permission_allowed(p.name) IS NOT TRUE) THEN
                RAISE EXCEPTION 'owned role requires an authorized edit transaction' USING ERRCODE = '23514';
            END IF;
        ELSIF TG_OP <> 'INSERT' AND OLD.owner_organization_id IS NOT NULL THEN
            RAISE EXCEPTION 'owned role definitions require the roles table owner' USING ERRCODE = '23514';
        ELSIF TG_OP <> 'DELETE' AND NEW.owner_organization_id IS NOT NULL THEN
            RAISE EXCEPTION 'role ownership cannot change after creation' USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$$;

-- Serialize new bindings with status updates. Existing bindings may be removed.
CREATE OR REPLACE FUNCTION public.keylo_check_active_organization_role_binding()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    role_status TEXT;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.role_id = OLD.role_id
        AND NEW.organization_id = OLD.organization_id AND NEW.principal_id = OLD.principal_id THEN
        RETURN NEW;
    END IF;
    SELECT organization_role_status INTO role_status FROM public.roles WHERE id = NEW.role_id FOR SHARE;
    IF role_status = 'disabled' THEN
        RAISE EXCEPTION 'disabled organization role cannot be assigned' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS keylo_check_active_organization_role_binding ON public.organization_role_bindings;
CREATE TRIGGER keylo_check_active_organization_role_binding
    BEFORE INSERT OR UPDATE ON public.organization_role_bindings
    FOR EACH ROW EXECUTE FUNCTION public.keylo_check_active_organization_role_binding();
