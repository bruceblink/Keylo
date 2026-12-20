-- K7 Passkey credentials and one-time WebAuthn ceremony state.
--
-- The WebAuthn library verifies clientDataJSON, authenticatorData, origin,
-- RP ID, signatures, and counters.  These tables only persist the verified
-- library state and the server-side ceremony state.  The ceremony state is
-- consumed atomically and cannot be replayed.

CREATE TABLE IF NOT EXISTS passkey_credentials (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   TEXT NOT NULL UNIQUE,
    credential      JSONB NOT NULL,
    name            TEXT NOT NULL DEFAULT 'Passkey',
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMP NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMP,
    revoked_at      TIMESTAMP,
    CONSTRAINT passkey_credentials_name_nonempty CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    CONSTRAINT passkey_credentials_state CHECK (
        (enabled = TRUE AND revoked_at IS NULL)
        OR (enabled = FALSE AND revoked_at IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS passkey_challenges (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    state           JSONB NOT NULL,
    expires_at      TIMESTAMP NOT NULL,
    consumed_at     TIMESTAMP,
    created_at      TIMESTAMP NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    CONSTRAINT passkey_challenges_kind CHECK (kind IN ('registration', 'authentication')),
    CONSTRAINT passkey_challenges_expiry CHECK (expires_at > created_at)
);

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.passkey_credentials'::regclass
          AND conname = 'passkey_credentials_name_nonempty'
    ) THEN
        ALTER TABLE public.passkey_credentials
            ADD CONSTRAINT passkey_credentials_name_nonempty
            CHECK (length(btrim(name)) BETWEEN 1 AND 120);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.passkey_credentials'::regclass
          AND conname = 'passkey_credentials_state'
    ) THEN
        ALTER TABLE public.passkey_credentials
            ADD CONSTRAINT passkey_credentials_state CHECK (
                (enabled = TRUE AND revoked_at IS NULL)
                OR (enabled = FALSE AND revoked_at IS NOT NULL)
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.passkey_challenges'::regclass
          AND conname = 'passkey_challenges_kind'
    ) THEN
        ALTER TABLE public.passkey_challenges
            ADD CONSTRAINT passkey_challenges_kind
            CHECK (kind IN ('registration', 'authentication'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.passkey_challenges'::regclass
          AND conname = 'passkey_challenges_expiry'
    ) THEN
        ALTER TABLE public.passkey_challenges
            ADD CONSTRAINT passkey_challenges_expiry CHECK (expires_at > created_at);
    END IF;
END
$migration$;

CREATE INDEX IF NOT EXISTS idx_passkey_credentials_user_active
    ON passkey_credentials (user_id, enabled, revoked_at, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_passkey_challenges_user_live
    ON passkey_challenges (user_id, kind, consumed_at, expires_at);

ALTER TABLE public.passkey_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.passkey_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE public.passkey_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.passkey_challenges FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'passkey_credentials'
          AND policy.polname = 'keylo_passkey_user_scope'
    ) THEN
        CREATE POLICY keylo_passkey_user_scope ON public.passkey_credentials
            USING (
                NULLIF(current_setting('keylo.scope', true), '') = 'global'
                OR (
                    NULLIF(current_setting('keylo.scope', true), '') = 'self'
                    AND user_id = NULLIF(current_setting('keylo.user_id', true), '')
                )
            )
            WITH CHECK (
                NULLIF(current_setting('keylo.scope', true), '') = 'global'
                OR (
                    NULLIF(current_setting('keylo.scope', true), '') = 'self'
                    AND user_id = NULLIF(current_setting('keylo.user_id', true), '')
                )
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy policy
        INNER JOIN pg_class class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'passkey_challenges'
          AND policy.polname = 'keylo_passkey_user_scope'
    ) THEN
        CREATE POLICY keylo_passkey_user_scope ON public.passkey_challenges
            USING (
                NULLIF(current_setting('keylo.scope', true), '') = 'global'
                OR (
                    NULLIF(current_setting('keylo.scope', true), '') = 'self'
                    AND user_id = NULLIF(current_setting('keylo.user_id', true), '')
                )
            )
            WITH CHECK (
                NULLIF(current_setting('keylo.scope', true), '') = 'global'
                OR (
                    NULLIF(current_setting('keylo.scope', true), '') = 'self'
                    AND user_id = NULLIF(current_setting('keylo.user_id', true), '')
                )
            );
    END IF;
END
$migration$;
