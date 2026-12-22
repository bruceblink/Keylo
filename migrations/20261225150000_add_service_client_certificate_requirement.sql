-- Certificate-bound service clients opt out of the legacy bearer fallback.
-- Existing clients remain compatible until an administrator enables the flag.
ALTER TABLE service_clients
    ADD COLUMN IF NOT EXISTS certificate_auth_required BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN service_clients.certificate_auth_required IS
    'Require verified machine mTLS binding for service token issuance';
