-- Login attempts contain only the information needed for historical counts.
-- Old browser verification requests remain unlinked.
CREATE TABLE IF NOT EXISTS console_login_attempts (
    id UUID PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    organization_id TEXT,
    tenant_id TEXT,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    channel TEXT NOT NULL CHECK (channel = 'web'),
    device TEXT NOT NULL CHECK (device IN ('desktop', 'mobile', 'tablet', 'unknown')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'finalizing', 'success', 'failed', 'locked', 'unavailable')),
    mfa_failures INTEGER NOT NULL DEFAULT 0 CHECK (mfa_failures BETWEEN 0 AND 5),
    mfa_expires_at TIMESTAMPTZ,
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id) ON DELETE SET NULL,
    CHECK ((organization_id IS NULL) = (tenant_id IS NULL)),
    CHECK (status = 'success' OR organization_id IS NULL),
    CHECK ((status IN ('pending', 'finalizing') AND finished_at IS NULL AND mfa_expires_at IS NOT NULL)
        OR (status IN ('success', 'failed', 'locked', 'unavailable') AND finished_at IS NOT NULL)),
    CHECK (finished_at IS NULL OR finished_at >= started_at)
);

ALTER TABLE console_browser_verifications
    ADD COLUMN IF NOT EXISTS login_attempt_id UUID REFERENCES console_login_attempts(id);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'console_browser_verifications'::regclass
          AND conname = 'console_verification_login_attempt_check') THEN
        ALTER TABLE console_browser_verifications ADD CONSTRAINT console_verification_login_attempt_check
            CHECK (login_attempt_id IS NULL OR purpose = 'login');
    END IF;
END;
$$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_console_verification_login_attempt
    ON console_browser_verifications(login_attempt_id) WHERE login_attempt_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_console_login_attempts_finished
    ON console_login_attempts(finished_at DESC, id DESC)
    WHERE status IN ('success', 'failed', 'locked', 'unavailable');
CREATE INDEX IF NOT EXISTS idx_console_login_attempts_org_finished
    ON console_login_attempts(tenant_id, organization_id, finished_at DESC, id DESC)
    WHERE status IN ('success', 'failed', 'locked', 'unavailable');
CREATE INDEX IF NOT EXISTS idx_console_login_attempts_pending_expiry
    ON console_login_attempts(mfa_expires_at) WHERE status IN ('pending', 'finalizing');

ALTER TABLE console_login_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_login_attempts FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_login_attempts'::regclass
                   AND polname = 'console_login_global') THEN
        CREATE POLICY console_login_global ON console_login_attempts
            USING (current_setting('keylo.scope', true) = 'global')
            WITH CHECK (current_setting('keylo.scope', true) = 'global');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_login_attempts'::regclass
                   AND polname = 'console_login_tenant_read') THEN
        CREATE POLICY console_login_tenant_read ON console_login_attempts FOR SELECT
            USING (current_setting('keylo.scope', true) = 'tenant'
                   AND tenant_id = NULLIF(current_setting('keylo.tenant_id', true), ''));
    END IF;
END;
$$;
