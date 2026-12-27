-- Existing roles remain shared. Ownership is set only when a role is created.
ALTER TABLE roles ADD COLUMN IF NOT EXISTS owner_organization_id TEXT;
ALTER TABLE roles ADD COLUMN IF NOT EXISTS organization_role_name TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'roles'::regclass AND conname = 'roles_owner_organization_fk') THEN
        ALTER TABLE roles ADD CONSTRAINT roles_owner_organization_fk
            FOREIGN KEY (owner_organization_id) REFERENCES organizations(id) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'roles'::regclass AND conname = 'roles_owned_organization_check') THEN
        ALTER TABLE roles ADD CONSTRAINT roles_owned_organization_check CHECK (
            (owner_organization_id IS NULL AND organization_role_name IS NULL)
            OR (
                owner_organization_id IS NOT NULL AND organization_role_name IS NOT NULL
                AND scope = 'organization' AND NOT system AND assignable_to = 'user'
                AND lower(id) NOT IN ('keylo-console-org-admin', 'keylo-console-org-member')
                AND char_length(organization_role_name) BETWEEN 1 AND 80
                AND organization_role_name !~ '^[[:space:]]|[[:space:]]$|[[:cntrl:]]'
                AND lower(organization_role_name) NOT IN (
                    'keylo-console-org-admin', 'keylo-console-org-member',
                    'organization_admin', 'organization_member',
                    'organization administrator', 'standard member', '组织管理员', '普通成员'
                )
            )
        );
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_owned_organization_name
    ON roles (owner_organization_id, lower(organization_role_name))
    WHERE owner_organization_id IS NOT NULL;

-- Runtime roles have table DML grants. Only the roles table owner may change
-- owned definitions or their permissions during controlled offline setup.
CREATE OR REPLACE FUNCTION public.keylo_is_role_table_owner()
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT current_user = pg_get_userbyid(relowner)
    FROM pg_catalog.pg_class WHERE oid = 'public.roles'::regclass
$$;

CREATE OR REPLACE FUNCTION public.keylo_guard_owned_role_definition()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT public.keylo_is_role_table_owner() THEN
        IF TG_OP <> 'INSERT' AND OLD.owner_organization_id IS NOT NULL THEN
            RAISE EXCEPTION 'owned role definitions require the roles table owner'
                USING ERRCODE = '23514';
        END IF;
        IF TG_OP <> 'DELETE' AND NEW.owner_organization_id IS NOT NULL THEN
            RAISE EXCEPTION 'owned role definitions require the roles table owner'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS keylo_guard_owned_role_definition ON roles;
CREATE TRIGGER keylo_guard_owned_role_definition BEFORE INSERT OR UPDATE OR DELETE ON roles
    FOR EACH ROW EXECUTE FUNCTION public.keylo_guard_owned_role_definition();

CREATE OR REPLACE FUNCTION public.keylo_guard_owned_role_permissions()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT public.keylo_is_role_table_owner() THEN
        IF TG_OP <> 'INSERT' AND EXISTS (
            SELECT 1 FROM public.roles WHERE id = OLD.role_id AND owner_organization_id IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'owned role permissions require the roles table owner'
                USING ERRCODE = '23514';
        END IF;
        IF TG_OP <> 'DELETE' AND EXISTS (
            SELECT 1 FROM public.roles WHERE id = NEW.role_id AND owner_organization_id IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'owned role permissions require the roles table owner'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS keylo_guard_owned_role_permissions ON role_permissions;
CREATE TRIGGER keylo_guard_owned_role_permissions
    BEFORE INSERT OR UPDATE OR DELETE ON role_permissions
    FOR EACH ROW EXECUTE FUNCTION public.keylo_guard_owned_role_permissions();

CREATE OR REPLACE FUNCTION public.keylo_immutable_role_owner()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.owner_organization_id IS DISTINCT FROM OLD.owner_organization_id THEN
        RAISE EXCEPTION 'role ownership cannot change after creation'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS keylo_immutable_role_owner ON roles;
CREATE TRIGGER keylo_immutable_role_owner BEFORE UPDATE OF owner_organization_id ON roles
    FOR EACH ROW EXECUTE FUNCTION public.keylo_immutable_role_owner();

-- The Console sets its organization marker locally after authorization.
-- Legacy runtime paths cannot change owned bindings without that marker.
CREATE OR REPLACE FUNCTION public.keylo_check_owned_binding_write(org_id TEXT, role_id TEXT)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    owner_id TEXT;
BEGIN
    SELECT owner_organization_id INTO owner_id FROM public.roles WHERE id = role_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'organization role does not exist'
            USING ERRCODE = '23503';
    END IF;
    IF owner_id IS NULL THEN RETURN; END IF;
    IF owner_id <> org_id THEN
        RAISE EXCEPTION 'role belongs to another organization'
            USING ERRCODE = '23514';
    END IF;
    IF NOT public.keylo_is_role_table_owner() AND (
        current_setting('keylo.scope', true) IS DISTINCT FROM 'tenant'
        OR current_setting('keylo.console_role_organization', true) IS DISTINCT FROM owner_id
        OR NOT EXISTS (SELECT 1 FROM public.organizations
            WHERE id = org_id AND tenant_id = current_setting('keylo.tenant_id', true))
    ) THEN
        RAISE EXCEPTION 'owned role binding requires authorized organization context'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION public.keylo_check_organization_role_owner()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        -- Foreign-key cascades run after the parent row has disappeared.
        IF TG_OP = 'DELETE' AND (
            NOT EXISTS (SELECT 1 FROM public.roles WHERE id = OLD.role_id)
            OR NOT EXISTS (SELECT 1 FROM public.organization_memberships
                WHERE organization_id = OLD.organization_id AND principal_id = OLD.principal_id)
        ) THEN
            RETURN OLD;
        END IF;
        PERFORM public.keylo_check_owned_binding_write(OLD.organization_id, OLD.role_id);
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM public.keylo_check_owned_binding_write(NEW.organization_id, NEW.role_id);
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS keylo_check_organization_role_owner ON organization_role_bindings;
CREATE TRIGGER keylo_check_organization_role_owner
    BEFORE INSERT OR UPDATE OR DELETE ON organization_role_bindings
    FOR EACH ROW EXECUTE FUNCTION public.keylo_check_organization_role_owner();

-- Platform assignment tables must never contain organization-owned roles.
CREATE OR REPLACE FUNCTION public.keylo_check_platform_role_owner()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.roles WHERE id = NEW.role_id AND owner_organization_id IS NOT NULL) THEN
        RAISE EXCEPTION 'organization-owned role cannot be assigned as a platform role'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS keylo_check_platform_role_owner ON user_roles;
CREATE TRIGGER keylo_check_platform_role_owner BEFORE INSERT OR UPDATE OF role_id ON user_roles
    FOR EACH ROW EXECUTE FUNCTION public.keylo_check_platform_role_owner();
DROP TRIGGER IF EXISTS keylo_check_platform_role_owner ON principal_roles;
CREATE TRIGGER keylo_check_platform_role_owner BEFORE INSERT OR UPDATE OF role_id ON principal_roles
    FOR EACH ROW EXECUTE FUNCTION public.keylo_check_platform_role_owner();
