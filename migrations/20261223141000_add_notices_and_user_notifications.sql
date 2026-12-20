-- Add K7 platform announcements and per-user notification inbox rows.
--
-- Notices are platform-global and require an explicit Global transaction
-- scope.  User notifications are owned by one user; Global scope is used by
-- the publish fan-out and SELF scope is used by user inbox operations.

CREATE TABLE IF NOT EXISTS notices (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    content     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'draft',
    publish_at  TIMESTAMP,
    created_by  TEXT,
    updated_by  TEXT,
    created_at  TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMP NOT NULL DEFAULT NOW(),
    version     BIGINT NOT NULL DEFAULT 1,
    deleted_at  TIMESTAMP,
    CONSTRAINT notices_title_nonempty_check CHECK (length(btrim(title)) > 0),
    CONSTRAINT notices_content_nonempty_check CHECK (length(btrim(content)) > 0),
    CONSTRAINT notices_status_check
        CHECK (status IN ('draft', 'published', 'archived')),
    CONSTRAINT notices_version_check CHECK (version > 0),
    CONSTRAINT notices_deleted_state_check
        CHECK (deleted_at IS NULL OR status = 'archived')
);

CREATE TABLE IF NOT EXISTS user_notifications (
    notice_id   TEXT NOT NULL REFERENCES notices(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    read_at     TIMESTAMP,
    created_at  TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT user_notifications_pkey PRIMARY KEY (notice_id, user_id)
);

-- Re-run safety also covers a deployment that stopped after CREATE TABLE.
DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'notices_title_nonempty_check'
          AND conrelid = 'notices'::regclass
    ) THEN
        ALTER TABLE notices
            ADD CONSTRAINT notices_title_nonempty_check
            CHECK (length(btrim(title)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'notices_content_nonempty_check'
          AND conrelid = 'notices'::regclass
    ) THEN
        ALTER TABLE notices
            ADD CONSTRAINT notices_content_nonempty_check
            CHECK (length(btrim(content)) > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'notices_status_check'
          AND conrelid = 'notices'::regclass
    ) THEN
        ALTER TABLE notices
            ADD CONSTRAINT notices_status_check
            CHECK (status IN ('draft', 'published', 'archived'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'notices_version_check'
          AND conrelid = 'notices'::regclass
    ) THEN
        ALTER TABLE notices
            ADD CONSTRAINT notices_version_check CHECK (version > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'notices_deleted_state_check'
          AND conrelid = 'notices'::regclass
    ) THEN
        ALTER TABLE notices
            ADD CONSTRAINT notices_deleted_state_check
            CHECK (deleted_at IS NULL OR status = 'archived');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'user_notifications_pkey'
          AND conrelid = 'user_notifications'::regclass
    ) THEN
        ALTER TABLE user_notifications
            ADD CONSTRAINT user_notifications_pkey PRIMARY KEY (notice_id, user_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'user_notifications_notice_id_fkey'
          AND conrelid = 'user_notifications'::regclass
    ) THEN
        ALTER TABLE user_notifications
            ADD CONSTRAINT user_notifications_notice_id_fkey
            FOREIGN KEY (notice_id) REFERENCES notices(id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'user_notifications_user_id_fkey'
          AND conrelid = 'user_notifications'::regclass
    ) THEN
        ALTER TABLE user_notifications
            ADD CONSTRAINT user_notifications_user_id_fkey
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_notices_lifecycle
    ON notices (deleted_at, status, publish_at DESC, created_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_notices_updated_at
    ON notices (updated_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_user_notifications_user_created
    ON user_notifications (user_id, created_at DESC, notice_id);
CREATE INDEX IF NOT EXISTS idx_user_notifications_user_unread
    ON user_notifications (user_id, read_at, created_at DESC, notice_id)
    WHERE read_at IS NULL;

CREATE OR REPLACE FUNCTION public.keylo_rls_user_scope_allows(row_user_id TEXT)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $function$
    SELECT NULLIF(current_setting('keylo.scope', true), '') = 'global'
        OR (
            NULLIF(current_setting('keylo.scope', true), '') = 'self'
            AND row_user_id = NULLIF(current_setting('keylo.user_id', true), '')
        )
$function$;

ALTER TABLE notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE notices FORCE ROW LEVEL SECURITY;
ALTER TABLE user_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_notifications FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    DROP POLICY IF EXISTS keylo_global_scope_only ON notices;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'notices'
          AND policy.polname = 'keylo_global_or_self_scope'
    ) THEN
        CREATE POLICY keylo_global_or_self_scope ON notices
            USING (
                NULLIF(current_setting('keylo.scope', true), '') = 'global'
                OR (
                    NULLIF(current_setting('keylo.scope', true), '') = 'self'
                    AND status = 'published'
                    AND deleted_at IS NULL
                )
            )
            WITH CHECK (NULLIF(current_setting('keylo.scope', true), '') = 'global');
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'user_notifications'
          AND policy.polname = 'keylo_global_or_self_scope'
    ) THEN
        CREATE POLICY keylo_global_or_self_scope ON user_notifications
            USING (public.keylo_rls_user_scope_allows(user_id))
            WITH CHECK (public.keylo_rls_user_scope_allows(user_id));
    END IF;
END
$migration$;
