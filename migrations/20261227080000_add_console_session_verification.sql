-- Short-lived browser verification requests and one-use operation proofs.
-- Deleting a browser session also revokes its pending requests and proofs.
CREATE TABLE IF NOT EXISTS console_browser_verifications (
    id_hash TEXT PRIMARY KEY CHECK (length(id_hash) = 64),
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'step_up')),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    browser_auth_version BIGINT NOT NULL,
    browser_hash TEXT NOT NULL CHECK (length(browser_hash) = 64),
    session_id TEXT REFERENCES console_browser_sessions(id) ON DELETE CASCADE,
    tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,
    binding_hash TEXT CHECK (length(binding_hash) = 64),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK ((purpose = 'login' AND session_id IS NULL AND tenant_id IS NULL AND binding_hash IS NULL)
        OR (purpose = 'step_up' AND session_id IS NOT NULL AND tenant_id IS NOT NULL AND binding_hash IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_console_browser_verifications_expiry
    ON console_browser_verifications(expires_at);
CREATE INDEX IF NOT EXISTS idx_console_browser_verifications_user_expiry
    ON console_browser_verifications(user_id, expires_at);

CREATE TABLE IF NOT EXISTS console_step_up_proofs (
    proof_hash TEXT PRIMARY KEY CHECK (length(proof_hash) = 64),
    session_id TEXT NOT NULL REFERENCES console_browser_sessions(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    binding_hash TEXT NOT NULL CHECK (length(binding_hash) = 64),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_console_step_up_proofs_expiry ON console_step_up_proofs(expires_at);
CREATE INDEX IF NOT EXISTS idx_console_step_up_proofs_session ON console_step_up_proofs(session_id);
CREATE INDEX IF NOT EXISTS idx_console_step_up_proofs_user_expiry ON console_step_up_proofs(user_id, expires_at);

ALTER TABLE console_browser_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_browser_verifications FORCE ROW LEVEL SECURITY;
ALTER TABLE console_step_up_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_step_up_proofs FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_browser_verifications'::regclass
                   AND polname = 'keylo_scope_isolation') THEN
        CREATE POLICY keylo_scope_isolation ON console_browser_verifications
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'console_step_up_proofs'::regclass
                   AND polname = 'keylo_scope_isolation') THEN
        CREATE POLICY keylo_scope_isolation ON console_step_up_proofs
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END;
$$;

-- A forced password change must invalidate existing sessions even if the flag
-- is subsequently cleared without changing the password.
CREATE OR REPLACE FUNCTION keylo_increment_browser_auth_version()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.active IS DISTINCT FROM OLD.active
       OR NEW.password_hash IS DISTINCT FROM OLD.password_hash
       OR NEW.password_change_required IS DISTINCT FROM OLD.password_change_required THEN
        NEW.browser_auth_version := OLD.browser_auth_version + 1;
    ELSE
        NEW.browser_auth_version := OLD.browser_auth_version;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_keylo_browser_auth_version ON users;
CREATE TRIGGER trg_keylo_browser_auth_version
BEFORE UPDATE OF active, password_hash, password_change_required ON users
FOR EACH ROW EXECUTE FUNCTION keylo_increment_browser_auth_version();

-- Changes to an enrolled factor invalidate browser sessions. Consuming a TOTP
-- step and updating passkey counters do not change the enrolled factor.
CREATE OR REPLACE FUNCTION keylo_invalidate_browser_factor_change()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    affected_user TEXT;
BEGIN
    IF TG_TABLE_NAME = 'mfa_totp_credentials' THEN
        IF TG_OP = 'INSERT' THEN
            IF NEW.enabled_at IS NULL THEN RETURN NEW; END IF;
            affected_user := NEW.user_id;
        ELSIF TG_OP = 'DELETE' THEN
            IF OLD.enabled_at IS NULL THEN RETURN OLD; END IF;
            affected_user := OLD.user_id;
        ELSE
            IF NEW.enabled_at IS NOT DISTINCT FROM OLD.enabled_at
               AND NEW.encrypted_seed IS NOT DISTINCT FROM OLD.encrypted_seed THEN RETURN NEW; END IF;
            IF NEW.enabled_at IS NULL AND OLD.enabled_at IS NULL THEN RETURN NEW; END IF;
            affected_user := NEW.user_id;
        END IF;
    ELSE
        IF TG_OP = 'INSERT' THEN
            IF NOT NEW.enabled THEN RETURN NEW; END IF;
            affected_user := NEW.user_id;
        ELSIF TG_OP = 'DELETE' THEN
            IF NOT OLD.enabled THEN RETURN OLD; END IF;
            affected_user := OLD.user_id;
        ELSE
            IF NEW.enabled IS NOT DISTINCT FROM OLD.enabled
               AND NEW.credential_id IS NOT DISTINCT FROM OLD.credential_id THEN RETURN NEW; END IF;
            affected_user := NEW.user_id;
        END IF;
    END IF;
    UPDATE users SET browser_auth_version = browser_auth_version + 1 WHERE id = affected_user;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_console_totp_change ON mfa_totp_credentials;
CREATE TRIGGER trg_console_totp_change AFTER INSERT OR DELETE OR UPDATE OF enabled_at, encrypted_seed
ON mfa_totp_credentials FOR EACH ROW EXECUTE FUNCTION keylo_invalidate_browser_factor_change();
DROP TRIGGER IF EXISTS trg_console_passkey_change ON passkey_credentials;
CREATE TRIGGER trg_console_passkey_change AFTER INSERT OR DELETE OR UPDATE OF enabled, credential_id
ON passkey_credentials FOR EACH ROW EXECUTE FUNCTION keylo_invalidate_browser_factor_change();
