-- Keep ordinary_user permissions immutable while allowing other role cascades.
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

    IF TG_OP = 'DELETE' THEN
        -- A role cascade may run after the parent role is no longer visible.
        IF new_role_name IS NULL OR new_role_name <> 'ordinary_user' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'ordinary_user role permissions are immutable';
    END IF;

    IF new_role_name IS NULL OR new_role_name <> 'ordinary_user' THEN
        RETURN NEW;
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
