-- Seed the default ordinary user role and a small read-only menu set.
-- This migration is idempotent. Existing rows must have the expected stable
-- identity and scope; incompatible rows fail before any grant is written.

DO $$
DECLARE
    existing_id TEXT;
    existing_name TEXT;
    existing_scope TEXT;
    existing_assignable_to TEXT;
    existing_system BOOLEAN;
BEGIN
    SELECT id, scope, assignable_to, system
    INTO existing_id, existing_scope, existing_assignable_to, existing_system
    FROM roles
    WHERE name = 'ordinary_user'
    FOR UPDATE;

    IF FOUND THEN
        IF existing_id <> '3f0f6f62-24bb-4d39-8fcb-2c6d66a4a5b5'
           OR existing_scope <> 'platform'
           OR existing_assignable_to <> 'user'
           OR existing_system IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'ordinary_user role has incompatible stable identity or configuration';
        END IF;
    ELSE
        SELECT name INTO existing_name
        FROM roles
        WHERE id = '3f0f6f62-24bb-4d39-8fcb-2c6d66a4a5b5';
        IF FOUND AND existing_name <> 'ordinary_user' THEN
            RAISE EXCEPTION 'ordinary_user stable role id is already used by %', existing_name;
        END IF;

        INSERT INTO roles (id, name, description, assignable_to, system, scope)
        VALUES (
            '3f0f6f62-24bb-4d39-8fcb-2c6d66a4a5b5',
            'ordinary_user',
            'Default read-only role for ordinary users',
            'user',
            TRUE,
            'platform'
        );
    END IF;
END
$$;

DO $$
DECLARE
    seed RECORD;
    existing_id TEXT;
    existing_name TEXT;
BEGIN
    FOR seed IN
        SELECT *
        FROM (VALUES
            ('f1a5b2c3-d4e5-4678-9012-3456789abc01', 'keylo:menu:dashboard:read'),
            ('f1a5b2c3-d4e5-4678-9012-3456789abc02', 'keylo:menu:profile:read'),
            ('f1a5b2c3-d4e5-4678-9012-3456789abc03', 'keylo:menu:sessions:read')
        ) AS values_seed(id, name)
    LOOP
        SELECT id INTO existing_id FROM permissions WHERE name = seed.name;
        IF FOUND AND existing_id <> seed.id THEN
            RAISE EXCEPTION 'default menu permission % has incompatible stable id %',
                seed.name, existing_id;
        END IF;

        SELECT name INTO existing_name FROM permissions WHERE id = seed.id;
        IF FOUND AND existing_name <> seed.name THEN
            RAISE EXCEPTION 'default menu permission stable id % is already used by %',
                seed.id, existing_name;
        END IF;
    END LOOP;
END
$$;

INSERT INTO permissions (id, name, description)
VALUES
    ('f1a5b2c3-d4e5-4678-9012-3456789abc01', 'keylo:menu:dashboard:read', 'Read the default dashboard menu'),
    ('f1a5b2c3-d4e5-4678-9012-3456789abc02', 'keylo:menu:profile:read', 'Read the current user profile menu'),
    ('f1a5b2c3-d4e5-4678-9012-3456789abc03', 'keylo:menu:sessions:read', 'Read the current user sessions menu')
ON CONFLICT (name) DO UPDATE
SET description = EXCLUDED.description,
    updated_at = NOW();

DO $$
DECLARE
    seed RECORD;
    existing_id TEXT;
    existing_name TEXT;
    existing_organization_id TEXT;
    existing_display_order INTEGER;
    existing_description TEXT;
    existing_active BOOLEAN;
BEGIN
    FOR seed IN
        SELECT *
        FROM (VALUES
            ('e1a5b2c3-d4e5-4678-9012-3456789abc01', 'dashboard', 'Dashboard', 10, 'Default dashboard menu'),
            ('e1a5b2c3-d4e5-4678-9012-3456789abc02', 'profile', 'Profile', 20, 'Current user profile menu'),
            ('e1a5b2c3-d4e5-4678-9012-3456789abc03', 'sessions', 'Sessions', 30, 'Current user sessions menu')
        ) AS values_seed(id, code, name, display_order, description)
    LOOP
        SELECT id, organization_id, name, display_order, description, active
        INTO existing_id, existing_organization_id, existing_name,
             existing_display_order, existing_description, existing_active
        FROM resources
        WHERE app = 'keylo'
          AND resource_type = 'menu'
          AND code = seed.code;
        IF FOUND THEN
            IF existing_id <> seed.id
               OR existing_organization_id IS NOT NULL
               OR existing_name <> seed.name
               OR existing_display_order <> seed.display_order
               OR existing_description IS DISTINCT FROM seed.description
               OR existing_active IS DISTINCT FROM TRUE THEN
                RAISE EXCEPTION 'default menu resource % has incompatible fields', seed.code;
            END IF;
        ELSE
            SELECT app || ':' || resource_type || ':' || code
            INTO existing_name
            FROM resources
            WHERE id = seed.id;
            IF FOUND AND existing_name <> 'keylo:menu:' || seed.code THEN
                RAISE EXCEPTION 'default menu resource stable id % is already used by %',
                    seed.id, existing_name;
            END IF;
        END IF;
    END LOOP;
END
$$;

INSERT INTO resources (id, app, resource_type, code, name, display_order, description, active)
VALUES
    ('e1a5b2c3-d4e5-4678-9012-3456789abc01', 'keylo', 'menu', 'dashboard', 'Dashboard', 10, 'Default dashboard menu', TRUE),
    ('e1a5b2c3-d4e5-4678-9012-3456789abc02', 'keylo', 'menu', 'profile', 'Profile', 20, 'Current user profile menu', TRUE),
    ('e1a5b2c3-d4e5-4678-9012-3456789abc03', 'keylo', 'menu', 'sessions', 'Sessions', 30, 'Current user sessions menu', TRUE)
ON CONFLICT (app, resource_type, code) WHERE organization_id IS NULL DO UPDATE
SET name = EXCLUDED.name,
    display_order = EXCLUDED.display_order,
    description = EXCLUDED.description,
    active = TRUE,
    updated_at = NOW();

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM role_permissions rp
        INNER JOIN roles r ON r.id = rp.role_id
        INNER JOIN permissions p ON p.id = rp.permission_id
        WHERE r.name = 'ordinary_user'
          AND p.name NOT IN (
              'keylo:menu:dashboard:read',
              'keylo:menu:profile:read',
              'keylo:menu:sessions:read'
          )
    ) THEN
        RAISE EXCEPTION 'ordinary_user role already has a non-default permission';
    END IF;
END
$$;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE r.name = 'ordinary_user'
  AND p.name IN (
      'keylo:menu:dashboard:read',
      'keylo:menu:profile:read',
      'keylo:menu:sessions:read'
  )
ON CONFLICT DO NOTHING;

INSERT INTO resource_permissions (resource_id, permission_id)
SELECT resource.id, permission.id
FROM resources resource
INNER JOIN permissions permission ON permission.name = CASE resource.code
    WHEN 'dashboard' THEN 'keylo:menu:dashboard:read'
    WHEN 'profile' THEN 'keylo:menu:profile:read'
    WHEN 'sessions' THEN 'keylo:menu:sessions:read'
END
WHERE resource.app = 'keylo'
  AND resource.resource_type = 'menu'
  AND resource.organization_id IS NULL
  AND resource.code IN ('dashboard', 'profile', 'sessions')
ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION enforce_ordinary_user_role_invariants()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.name = 'ordinary_user' THEN
            RAISE EXCEPTION 'ordinary_user role is immutable';
        END IF;
        RETURN OLD;
    END IF;

    IF OLD.name = 'ordinary_user' OR NEW.name = 'ordinary_user' THEN
        IF NEW.name <> 'ordinary_user'
           OR NEW.scope <> 'platform'
           OR NEW.assignable_to <> 'user'
           OR NEW.system IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'ordinary_user role has incompatible configuration';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_ordinary_user_role_invariants ON roles;
CREATE TRIGGER trg_ordinary_user_role_invariants
BEFORE UPDATE OR DELETE ON roles
FOR EACH ROW
EXECUTE FUNCTION enforce_ordinary_user_role_invariants();

CREATE OR REPLACE FUNCTION enforce_ordinary_menu_permission_invariants()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.name IN (
            'keylo:menu:dashboard:read',
            'keylo:menu:profile:read',
            'keylo:menu:sessions:read'
        ) THEN
            RAISE EXCEPTION 'default menu permissions are immutable';
        END IF;
        RETURN OLD;
    END IF;

    IF (OLD.name IN (
            'keylo:menu:dashboard:read',
            'keylo:menu:profile:read',
            'keylo:menu:sessions:read'
        ) OR NEW.name IN (
            'keylo:menu:dashboard:read',
            'keylo:menu:profile:read',
            'keylo:menu:sessions:read'
        )) AND (OLD.id <> NEW.id OR OLD.name <> NEW.name) THEN
        RAISE EXCEPTION 'default menu permission identity is immutable';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_ordinary_menu_permission_invariants ON permissions;
CREATE TRIGGER trg_ordinary_menu_permission_invariants
BEFORE UPDATE OR DELETE ON permissions
FOR EACH ROW
EXECUTE FUNCTION enforce_ordinary_menu_permission_invariants();

CREATE OR REPLACE FUNCTION enforce_ordinary_user_role_permissions()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    old_role_name TEXT;
    new_role_name TEXT;
    permission_name TEXT;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        SELECT name INTO old_role_name FROM roles WHERE id = OLD.role_id;
        IF old_role_name = 'ordinary_user' AND OLD.role_id <> NEW.role_id THEN
            RAISE EXCEPTION 'ordinary_user role permissions are immutable';
        END IF;
    END IF;

    SELECT name INTO new_role_name FROM roles WHERE id = COALESCE(NEW.role_id, OLD.role_id);
    IF new_role_name <> 'ordinary_user' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'ordinary_user role permissions are immutable';
    END IF;

    SELECT name INTO permission_name FROM permissions WHERE id = NEW.permission_id;
    IF permission_name NOT IN (
        'keylo:menu:dashboard:read',
        'keylo:menu:profile:read',
        'keylo:menu:sessions:read'
    ) THEN
        RAISE EXCEPTION 'ordinary_user role only permits default read menus';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_ordinary_user_role_permissions ON role_permissions;
CREATE TRIGGER trg_ordinary_user_role_permissions
BEFORE INSERT OR UPDATE OR DELETE ON role_permissions
FOR EACH ROW
EXECUTE FUNCTION enforce_ordinary_user_role_permissions();
