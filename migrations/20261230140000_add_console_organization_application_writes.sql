-- Track writes through both the product and legacy application APIs.
ALTER TABLE public.applications ADD COLUMN IF NOT EXISTS console_version BIGINT NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION public.keylo_application_version()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.console_version := OLD.console_version + 1;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_applications_console_version ON public.applications;
CREATE TRIGGER trg_applications_console_version
BEFORE UPDATE ON public.applications
FOR EACH ROW EXECUTE FUNCTION public.keylo_application_version();

INSERT INTO public.permissions (id, name, description)
VALUES ('keylo-console-org-applications-write', 'organization.applications.write', 'Manage organization applications')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.permissions WHERE id = 'keylo-console-org-applications-write'
        AND name = 'organization.applications.write')
       OR NOT EXISTS (SELECT 1 FROM public.roles WHERE id = 'keylo-console-org-admin'
        AND name = 'organization_admin' AND scope = 'organization' AND system AND assignable_to = 'user') THEN
        RAISE EXCEPTION 'organization application permission or administrator is incompatible';
    END IF;
END
$$;

INSERT INTO public.role_permissions (role_id, permission_id)
VALUES ('keylo-console-org-admin', 'keylo-console-org-applications-write')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_actions_v17_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_actions_v17_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept',
                'dictionary.create', 'dictionary.replace', 'dictionary.import', 'dictionary.delete', 'parameter.replace', 'parameter.reset',
                'announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                'announcement.reopen', 'announcement.archive', 'file.create', 'file.delete', 'job.create', 'job.cancel',
                'job.result.delete', 'approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate',
                'approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire',
                'approval.execute', 'role.create', 'role.replace', 'role.disable', 'role.enable',
                'department.create', 'department.replace', 'department.disable', 'department.enable',
                'application.create', 'application.replace', 'application.disable', 'application.enable'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.console_organization_audit_events'::regclass
        AND conname = 'console_organization_audit_targets_v17_check') THEN
        ALTER TABLE public.console_organization_audit_events ADD CONSTRAINT console_organization_audit_targets_v17_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation' AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success')
                OR (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.import', 'dictionary.delete')
                    AND target_type = 'dictionary' AND result IN ('success', 'failed'))
                OR (action IN ('parameter.replace', 'parameter.reset') AND target_type = 'parameter' AND result IN ('success', 'failed'))
                OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish', 'announcement.withdraw',
                    'announcement.reopen', 'announcement.archive') AND target_type = 'announcement' AND result IN ('success', 'failed'))
                OR (action IN ('file.create', 'file.delete') AND target_type = 'file' AND result IN ('success', 'failed'))
                OR (action IN ('job.create', 'job.cancel', 'job.result.delete') AND target_type = 'job' AND result IN ('success', 'failed'))
                OR (action IN ('approval.workflow.draft', 'approval.workflow.publish', 'approval.workflow.deactivate')
                    AND target_type = 'approval_workflow' AND result IN ('success', 'failed'))
                OR (action IN ('approval.submit', 'approval.approve', 'approval.reject', 'approval.withdraw', 'approval.expire', 'approval.execute')
                    AND target_type = 'approval' AND result IN ('success', 'failed'))
                OR (action IN ('role.create', 'role.replace', 'role.disable', 'role.enable') AND target_type = 'role' AND result IN ('success', 'failed'))
                OR (action IN ('department.create', 'department.replace', 'department.disable', 'department.enable')
                    AND target_type = 'department' AND result IN ('success', 'failed'))
                OR (action IN ('application.create', 'application.replace', 'application.disable', 'application.enable')
                    AND target_type = 'application' AND result IN ('success', 'failed')));
    END IF;
    ALTER TABLE public.console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_actions_v16_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_targets_v16_check;
END
$$;
