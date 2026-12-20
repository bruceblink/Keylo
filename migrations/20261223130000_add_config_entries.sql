-- Add platform-global configuration entries for K7 administration.
--
-- Configuration rows are deliberately global.  FORCE RLS requires every
-- application transaction to select the explicit Global scope before reading
-- or writing this table.  Sensitive values are never stored in `value`; they
-- are referenced by an external secret provider through `secret_ref`.

CREATE TABLE IF NOT EXISTS config_entries (
    key             TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    value           TEXT,
    description     TEXT,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    mutable         BOOLEAN NOT NULL DEFAULT TRUE,
    sensitive       BOOLEAN NOT NULL DEFAULT FALSE,
    secret_ref      TEXT,
    allowed_values  JSONB NOT NULL DEFAULT '[]'::jsonb,
    version         BIGINT NOT NULL DEFAULT 1,
    created_by      TEXT,
    updated_by      TEXT,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    deleted_at      TIMESTAMP,
    CONSTRAINT config_entries_key_nonempty_check
        CHECK (length(btrim(key)) > 0),
    CONSTRAINT config_entries_name_nonempty_check
        CHECK (length(btrim(name)) > 0),
    CONSTRAINT config_entries_value_source_check
        CHECK (
            (sensitive = TRUE
                AND value IS NULL
                AND secret_ref IS NOT NULL
                AND length(btrim(secret_ref)) > 0)
            OR
            (sensitive = FALSE
                AND value IS NOT NULL
                AND length(btrim(value)) > 0
                AND secret_ref IS NULL)
        ),
    CONSTRAINT config_entries_allowed_values_array_check
        CHECK (jsonb_typeof(allowed_values) = 'array'),
    CONSTRAINT config_entries_version_check CHECK (version > 0),
    CONSTRAINT config_entries_deleted_state_check
        CHECK (deleted_at IS NULL OR enabled = FALSE)
);

-- Keep this migration safe if a deployment stopped after CREATE TABLE but
-- before all constraints were installed.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'config_entries_key_nonempty_check'
          AND conrelid = 'config_entries'::regclass
    ) THEN
        ALTER TABLE config_entries
            ADD CONSTRAINT config_entries_key_nonempty_check
            CHECK (length(btrim(key)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'config_entries_name_nonempty_check'
          AND conrelid = 'config_entries'::regclass
    ) THEN
        ALTER TABLE config_entries
            ADD CONSTRAINT config_entries_name_nonempty_check
            CHECK (length(btrim(name)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'config_entries_value_source_check'
          AND conrelid = 'config_entries'::regclass
    ) THEN
        ALTER TABLE config_entries
            ADD CONSTRAINT config_entries_value_source_check
            CHECK (
                (sensitive = TRUE AND value IS NULL
                    AND secret_ref IS NOT NULL AND length(btrim(secret_ref)) > 0)
                OR
                (sensitive = FALSE AND value IS NOT NULL
                    AND length(btrim(value)) > 0 AND secret_ref IS NULL)
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'config_entries_allowed_values_array_check'
          AND conrelid = 'config_entries'::regclass
    ) THEN
        ALTER TABLE config_entries
            ADD CONSTRAINT config_entries_allowed_values_array_check
            CHECK (jsonb_typeof(allowed_values) = 'array');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'config_entries_version_check'
          AND conrelid = 'config_entries'::regclass
    ) THEN
        ALTER TABLE config_entries
            ADD CONSTRAINT config_entries_version_check CHECK (version > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'config_entries_deleted_state_check'
          AND conrelid = 'config_entries'::regclass
    ) THEN
        ALTER TABLE config_entries
            ADD CONSTRAINT config_entries_deleted_state_check
            CHECK (deleted_at IS NULL OR enabled = FALSE);
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_config_entries_lifecycle
    ON config_entries (deleted_at, enabled, key);
CREATE INDEX IF NOT EXISTS idx_config_entries_updated_at
    ON config_entries (updated_at, key);

ALTER TABLE config_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_entries FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'config_entries'
          AND policy.polname = 'keylo_global_scope_only'
    ) THEN
        CREATE POLICY keylo_global_scope_only ON config_entries
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
END
$migration$;
