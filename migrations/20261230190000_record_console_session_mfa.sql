-- Existing browser sessions have no recorded second-factor verification.
ALTER TABLE console_browser_sessions
    ADD COLUMN IF NOT EXISTS mfa_verified BOOLEAN NOT NULL DEFAULT FALSE;
