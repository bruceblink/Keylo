-- K7 file import/export metadata and content.
-- Content is stored in PostgreSQL so backup and restore preserve the complete
-- object.  This is a single shared store for the platform; external object
-- storage and multi-node replication remain a later deployment decision.

CREATE TABLE IF NOT EXISTS platform_files (
    id              TEXT PRIMARY KEY,
    file_name       TEXT NOT NULL,
    content_type    TEXT NOT NULL,
    size_bytes      BIGINT NOT NULL,
    sha256          TEXT NOT NULL,
    content         BYTEA NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active',
    created_by      TEXT,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    deleted_at      TIMESTAMP,
    CONSTRAINT platform_files_name_length CHECK (char_length(file_name) BETWEEN 1 AND 255),
    CONSTRAINT platform_files_content_type_length CHECK (char_length(content_type) BETWEEN 1 AND 255),
    CONSTRAINT platform_files_size_matches_content CHECK (size_bytes = octet_length(content)),
    CONSTRAINT platform_files_size_limit CHECK (size_bytes BETWEEN 1 AND 52428800),
    CONSTRAINT platform_files_sha256_format CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT platform_files_status CHECK (status IN ('active', 'deleted')),
    CONSTRAINT platform_files_deleted_state CHECK (
        (status = 'active' AND deleted_at IS NULL)
        OR (status = 'deleted' AND deleted_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_platform_files_active_created
    ON platform_files (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_platform_files_active_name
    ON platform_files (status, file_name);

-- A partially applied migration may have created the table without all of its
-- constraints.  Add each constraint by its stable name so a replay repairs
-- that state without replacing or deleting existing policy objects.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.platform_files'::regclass
          AND conname = 'platform_files_name_length'
    ) THEN
        ALTER TABLE public.platform_files
            ADD CONSTRAINT platform_files_name_length
            CHECK (char_length(file_name) BETWEEN 1 AND 255);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.platform_files'::regclass
          AND conname = 'platform_files_content_type_length'
    ) THEN
        ALTER TABLE public.platform_files
            ADD CONSTRAINT platform_files_content_type_length
            CHECK (char_length(content_type) BETWEEN 1 AND 255);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.platform_files'::regclass
          AND conname = 'platform_files_size_matches_content'
    ) THEN
        ALTER TABLE public.platform_files
            ADD CONSTRAINT platform_files_size_matches_content
            CHECK (size_bytes = octet_length(content));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.platform_files'::regclass
          AND conname = 'platform_files_size_limit'
    ) THEN
        ALTER TABLE public.platform_files
            ADD CONSTRAINT platform_files_size_limit
            CHECK (size_bytes BETWEEN 1 AND 52428800);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.platform_files'::regclass
          AND conname = 'platform_files_sha256_format'
    ) THEN
        ALTER TABLE public.platform_files
            ADD CONSTRAINT platform_files_sha256_format
            CHECK (sha256 ~ '^[0-9a-f]{64}$');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.platform_files'::regclass
          AND conname = 'platform_files_status'
    ) THEN
        ALTER TABLE public.platform_files
            ADD CONSTRAINT platform_files_status
            CHECK (status IN ('active', 'deleted'));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.platform_files'::regclass
          AND conname = 'platform_files_deleted_state'
    ) THEN
        ALTER TABLE public.platform_files
            ADD CONSTRAINT platform_files_deleted_state
            CHECK (
                (status = 'active' AND deleted_at IS NULL)
                OR (status = 'deleted' AND deleted_at IS NOT NULL)
            );
    END IF;
END
$migration$;

-- File contents are platform-global.  FORCE RLS ensures the runtime role must
-- explicitly choose `keylo.scope = 'global'` before it can read or write them.
ALTER TABLE public.platform_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_files FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'platform_files'
          AND policy.polname = 'keylo_global_file_scope'
    ) THEN
        CREATE POLICY keylo_global_file_scope ON public.platform_files
            USING (NULLIF(current_setting('keylo.scope', true), '') = 'global')
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
END
$migration$;
