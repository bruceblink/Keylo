-- Bind a trusted root at issuer registration. Existing issuers remain unbound.
ALTER TABLE issuer_providers ADD COLUMN IF NOT EXISTS trusted_root_sha256 TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'issuer_providers'::regclass
        AND conname = 'issuer_providers_trusted_root_check') THEN
        ALTER TABLE issuer_providers ADD CONSTRAINT issuer_providers_trusted_root_check
            CHECK (trusted_root_sha256 IS NULL OR
                (provider_type = 'external' AND trusted_root_sha256 ~ '^[0-9a-f]{64}$'));
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION enforce_issuer_trusted_root_immutable()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.trusted_root_sha256 IS DISTINCT FROM OLD.trusted_root_sha256 THEN
        RAISE EXCEPTION 'issuer trusted root is immutable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_issuer_trusted_root_immutable ON issuer_providers;
CREATE TRIGGER trg_issuer_trusted_root_immutable BEFORE UPDATE ON issuer_providers
    FOR EACH ROW EXECUTE FUNCTION enforce_issuer_trusted_root_immutable();
