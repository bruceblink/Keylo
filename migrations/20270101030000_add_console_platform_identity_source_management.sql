-- Protect managed OIDC identity bindings and add platform audit actions.
CREATE OR REPLACE FUNCTION public.keylo_managed_oidc_source_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.config ? 'keylo_credential_format' THEN
        IF NEW.id IS DISTINCT FROM OLD.id OR NEW.name IS DISTINCT FROM OLD.name
           OR NEW.source_type IS DISTINCT FROM OLD.source_type
           OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
           OR NEW.config - 'client_secret' IS DISTINCT FROM OLD.config - 'client_secret'
           OR NEW.claim_mapping IS DISTINCT FROM OLD.claim_mapping
           OR NEW.jit_enabled IS DISTINCT FROM OLD.jit_enabled
           OR NEW.auto_link_enabled IS DISTINCT FROM OLD.auto_link_enabled
           OR NEW.allowed_user_class IS DISTINCT FROM OLD.allowed_user_class
           OR NEW.organization_strategy IS DISTINCT FROM OLD.organization_strategy THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Managed OIDC source binding is immutable';
        END IF;
    END IF;
    IF NEW.config ? 'keylo_credential_format' THEN
        IF NEW.source_type <> 'oidc_upstream' OR NEW.organization_id IS NOT NULL
           OR NEW.config->>'keylo_credential_format' IS DISTINCT FROM 'provider-secret:v1'
           OR coalesce(NEW.config->>'client_secret', '') !~
              '^provider-secret:v1:[a-z0-9_-]{1,32}:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$' THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Managed OIDC credential format is invalid';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'public.identity_sources'::regclass
        AND tgname = 'keylo_managed_oidc_source_guard') THEN
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'public.identity_sources'::regclass
            AND tgname = 'keylo_managed_oidc_source_guard' AND NOT tgisinternal AND tgenabled = 'O'
            AND tgtype = 23 AND tgattr = ''::int2vector
            AND tgfoid = 'public.keylo_managed_oidc_source_guard()'::regprocedure) THEN
            RAISE EXCEPTION 'managed OIDC source guard is incompatible';
        END IF;
    ELSE
        CREATE TRIGGER keylo_managed_oidc_source_guard BEFORE INSERT OR UPDATE ON public.identity_sources
            FOR EACH ROW EXECUTE FUNCTION public.keylo_managed_oidc_source_guard();
    END IF;
END;
$$;

-- Accept only the known previous or current audit definition on rerun.
DO $$
DECLARE
    current_expression TEXT;
    baseline_expression TEXT;
    updated_expression TEXT;
BEGIN
    CREATE TEMP TABLE keylo_source_audit_check (action TEXT, target_type TEXT) ON COMMIT DROP;
    ALTER TABLE keylo_source_audit_check ADD CONSTRAINT baseline CHECK (
        (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
        OR (action = 'parameter.replace' AND target_type = 'parameter')
        OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
            'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
        OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
            'account.workspace_tabs.replace') AND target_type = 'account')
        OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
        OR (action IN ('identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source')
        OR (action IN ('certificate.revoke', 'certificate.renewal_recover') AND target_type = 'certificate')
        OR (action IN ('trust_domain.create', 'trust_domain.disable') AND target_type = 'trust_domain')
        OR (action IN ('certificate_profile.create', 'certificate_profile.activate') AND target_type = 'certificate_profile')
        OR (action IN ('workload_identity.create', 'workload_identity.disable', 'workload_identity.revoke') AND target_type = 'workload_identity')
    );
    ALTER TABLE keylo_source_audit_check ADD CONSTRAINT updated CHECK (
        (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
        OR (action = 'parameter.replace' AND target_type = 'parameter')
        OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
            'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
        OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
            'account.workspace_tabs.replace') AND target_type = 'account')
        OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
        OR (action IN ('identity_source.create', 'identity_source.replace', 'identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source')
        OR (action IN ('certificate.revoke', 'certificate.renewal_recover') AND target_type = 'certificate')
        OR (action IN ('trust_domain.create', 'trust_domain.disable') AND target_type = 'trust_domain')
        OR (action IN ('certificate_profile.create', 'certificate_profile.activate') AND target_type = 'certificate_profile')
        OR (action IN ('workload_identity.create', 'workload_identity.disable', 'workload_identity.revoke') AND target_type = 'workload_identity')
    );
    SELECT pg_get_expr(conbin, conrelid) INTO baseline_expression FROM pg_constraint
        WHERE conrelid = 'pg_temp.keylo_source_audit_check'::regclass AND conname = 'baseline';
    SELECT pg_get_expr(conbin, conrelid) INTO updated_expression FROM pg_constraint
        WHERE conrelid = 'pg_temp.keylo_source_audit_check'::regclass AND conname = 'updated';
    SELECT pg_get_expr(conbin, conrelid) INTO current_expression FROM pg_constraint
        WHERE conrelid = 'public.console_platform_audit_events'::regclass
          AND conname = 'console_platform_audit_actions_check' AND contype = 'c' AND convalidated;
    IF current_expression IS NULL THEN
        RAISE EXCEPTION 'platform audit constraint is missing or unvalidated';
    ELSIF current_expression = baseline_expression THEN
        ALTER TABLE public.console_platform_audit_events ADD CONSTRAINT console_platform_audit_actions_v17_check CHECK (
            (action IN ('dictionary.create', 'dictionary.replace', 'dictionary.delete') AND target_type = 'dictionary')
            OR (action = 'parameter.replace' AND target_type = 'parameter')
            OR (action IN ('announcement.create', 'announcement.replace', 'announcement.publish',
                'announcement.withdraw', 'announcement.reopen', 'announcement.archive') AND target_type = 'announcement')
            OR (action IN ('account.enable', 'account.disable', 'account.profile.replace',
                'account.workspace_tabs.replace') AND target_type = 'account')
            OR (action = 'inbox.state.replace' AND target_type = 'inbox_message')
            OR (action IN ('identity_source.create', 'identity_source.replace', 'identity_source.enable', 'identity_source.disable') AND target_type = 'identity_source')
            OR (action IN ('certificate.revoke', 'certificate.renewal_recover') AND target_type = 'certificate')
            OR (action IN ('trust_domain.create', 'trust_domain.disable') AND target_type = 'trust_domain')
            OR (action IN ('certificate_profile.create', 'certificate_profile.activate') AND target_type = 'certificate_profile')
            OR (action IN ('workload_identity.create', 'workload_identity.disable', 'workload_identity.revoke') AND target_type = 'workload_identity')
        );
        ALTER TABLE public.console_platform_audit_events DROP CONSTRAINT console_platform_audit_actions_check;
        ALTER TABLE public.console_platform_audit_events RENAME CONSTRAINT console_platform_audit_actions_v17_check
            TO console_platform_audit_actions_check;
    ELSIF current_expression <> updated_expression THEN
        RAISE EXCEPTION 'platform audit constraint has an incompatible definition';
    END IF;
    DROP TABLE keylo_source_audit_check;
END;
$$;
