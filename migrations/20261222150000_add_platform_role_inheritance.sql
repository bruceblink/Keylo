-- K4 platform role inheritance. The parent role's permissions flow to the child.
-- Organization roles never participate in this table.

CREATE TABLE IF NOT EXISTS role_inheritances (
    parent_role_id TEXT NOT NULL,
    child_role_id TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'platform' CHECK (scope = 'platform'),
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (parent_role_id, child_role_id),
    FOREIGN KEY (parent_role_id, scope) REFERENCES roles(id, scope) ON DELETE CASCADE,
    FOREIGN KEY (child_role_id, scope) REFERENCES roles(id, scope) ON DELETE CASCADE,
    CHECK (parent_role_id <> child_role_id)
);

CREATE INDEX IF NOT EXISTS idx_role_inheritances_child
    ON role_inheritances (child_role_id, scope);

CREATE OR REPLACE FUNCTION keylo_reject_role_inheritance_cycle()
RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    IF EXISTS (
        WITH RECURSIVE ancestors(role_id) AS (
            SELECT NEW.parent_role_id
            UNION
            SELECT inheritance.parent_role_id
            FROM role_inheritances inheritance
            INNER JOIN ancestors ON ancestors.role_id = inheritance.child_role_id
            WHERE inheritance.scope = NEW.scope
        )
        SELECT 1 FROM ancestors WHERE role_id = NEW.child_role_id
    ) THEN
        RAISE EXCEPTION 'role_inheritance_cycle';
    END IF;
    RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS role_inheritances_cycle_guard ON role_inheritances;
CREATE TRIGGER role_inheritances_cycle_guard
    BEFORE INSERT OR UPDATE OF parent_role_id, child_role_id, scope
    ON role_inheritances
    FOR EACH ROW EXECUTE FUNCTION keylo_reject_role_inheritance_cycle();
