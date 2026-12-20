-- Add platform-global dictionary metadata and values for K7 administration.
--
-- Dictionary rows are deliberately global.  They do not carry a tenant or
-- organization id, and FORCE RLS requires every application transaction to
-- select the explicit Global scope before reading or writing them.

CREATE TABLE IF NOT EXISTS dictionary_types (
    id          TEXT PRIMARY KEY,
    code        TEXT NOT NULL,
    name        TEXT NOT NULL,
    label       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active',
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    remark      TEXT,
    deleted     BOOLEAN NOT NULL DEFAULT FALSE,
    version     BIGINT NOT NULL DEFAULT 1,
    created_at  TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT dictionary_types_code_nonempty_check CHECK (length(btrim(code)) > 0),
    CONSTRAINT dictionary_types_name_nonempty_check CHECK (length(btrim(name)) > 0),
    CONSTRAINT dictionary_types_label_nonempty_check CHECK (length(btrim(label)) > 0),
    CONSTRAINT dictionary_types_status_check
        CHECK (status IN ('active', 'disabled', 'archived', 'deleted')),
    CONSTRAINT dictionary_types_version_check CHECK (version > 0),
    CONSTRAINT dictionary_types_code_unique UNIQUE (code)
);

CREATE TABLE IF NOT EXISTS dictionary_data (
    id                  TEXT PRIMARY KEY,
    dictionary_type_id  TEXT NOT NULL,
    code                TEXT NOT NULL,
    name                TEXT NOT NULL,
    label               TEXT NOT NULL,
    value               TEXT NOT NULL,
    sort_order          INTEGER NOT NULL DEFAULT 0,
    is_default          BOOLEAN NOT NULL DEFAULT FALSE,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    status              TEXT NOT NULL DEFAULT 'active',
    remark              TEXT,
    deleted             BOOLEAN NOT NULL DEFAULT FALSE,
    version             BIGINT NOT NULL DEFAULT 1,
    created_at          TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT dictionary_data_type_fkey
        FOREIGN KEY (dictionary_type_id)
        REFERENCES dictionary_types (id)
        ON DELETE RESTRICT,
    CONSTRAINT dictionary_data_code_nonempty_check CHECK (length(btrim(code)) > 0),
    CONSTRAINT dictionary_data_name_nonempty_check CHECK (length(btrim(name)) > 0),
    CONSTRAINT dictionary_data_label_nonempty_check CHECK (length(btrim(label)) > 0),
    CONSTRAINT dictionary_data_value_nonempty_check CHECK (length(btrim(value)) > 0),
    CONSTRAINT dictionary_data_sort_order_check CHECK (sort_order >= 0),
    CONSTRAINT dictionary_data_status_check
        CHECK (status IN ('active', 'disabled', 'archived', 'deleted')),
    CONSTRAINT dictionary_data_version_check CHECK (version > 0),
    CONSTRAINT dictionary_data_type_code_unique UNIQUE (dictionary_type_id, code)
);

-- Re-run safety also covers a deployment that stopped after CREATE TABLE.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_types_code_nonempty_check'
          AND conrelid = 'dictionary_types'::regclass
    ) THEN
        ALTER TABLE dictionary_types
            ADD CONSTRAINT dictionary_types_code_nonempty_check
            CHECK (length(btrim(code)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_types_name_nonempty_check'
          AND conrelid = 'dictionary_types'::regclass
    ) THEN
        ALTER TABLE dictionary_types
            ADD CONSTRAINT dictionary_types_name_nonempty_check
            CHECK (length(btrim(name)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_types_label_nonempty_check'
          AND conrelid = 'dictionary_types'::regclass
    ) THEN
        ALTER TABLE dictionary_types
            ADD CONSTRAINT dictionary_types_label_nonempty_check
            CHECK (length(btrim(label)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_types_status_check'
          AND conrelid = 'dictionary_types'::regclass
    ) THEN
        ALTER TABLE dictionary_types
            ADD CONSTRAINT dictionary_types_status_check
            CHECK (status IN ('active', 'disabled', 'archived', 'deleted'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_types_version_check'
          AND conrelid = 'dictionary_types'::regclass
    ) THEN
        ALTER TABLE dictionary_types
            ADD CONSTRAINT dictionary_types_version_check CHECK (version > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_types_code_unique'
          AND conrelid = 'dictionary_types'::regclass
    ) THEN
        ALTER TABLE dictionary_types
            ADD CONSTRAINT dictionary_types_code_unique UNIQUE (code);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_type_fkey'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_type_fkey
            FOREIGN KEY (dictionary_type_id)
            REFERENCES dictionary_types (id)
            ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_code_nonempty_check'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_code_nonempty_check
            CHECK (length(btrim(code)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_name_nonempty_check'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_name_nonempty_check
            CHECK (length(btrim(name)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_label_nonempty_check'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_label_nonempty_check
            CHECK (length(btrim(label)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_value_nonempty_check'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_value_nonempty_check
            CHECK (length(btrim(value)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_sort_order_check'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_sort_order_check CHECK (sort_order >= 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_status_check'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_status_check
            CHECK (status IN ('active', 'disabled', 'archived', 'deleted'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_version_check'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_version_check CHECK (version > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'dictionary_data_type_code_unique'
          AND conrelid = 'dictionary_data'::regclass
    ) THEN
        ALTER TABLE dictionary_data
            ADD CONSTRAINT dictionary_data_type_code_unique
            UNIQUE (dictionary_type_id, code);
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_dictionary_types_status_enabled_order
    ON dictionary_types (deleted, enabled, status, code, id);
CREATE INDEX IF NOT EXISTS idx_dictionary_data_type_status_order
    ON dictionary_data (dictionary_type_id, deleted, enabled, status, sort_order, code, id);
CREATE INDEX IF NOT EXISTS idx_dictionary_data_value
    ON dictionary_data (dictionary_type_id, value);

ALTER TABLE dictionary_types ENABLE ROW LEVEL SECURITY;
ALTER TABLE dictionary_types FORCE ROW LEVEL SECURITY;
ALTER TABLE dictionary_data ENABLE ROW LEVEL SECURITY;
ALTER TABLE dictionary_data FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'dictionary_types'
          AND policy.polname = 'keylo_global_scope_only'
    ) THEN
        CREATE POLICY keylo_global_scope_only ON dictionary_types
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'dictionary_data'
          AND policy.polname = 'keylo_global_scope_only'
    ) THEN
        CREATE POLICY keylo_global_scope_only ON dictionary_data
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
END
$migration$;
