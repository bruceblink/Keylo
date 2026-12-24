-- Pin the issuing CA independently of the root. Existing rows remain unbound.
ALTER TABLE issuer_providers ADD COLUMN IF NOT EXISTS issuing_ca_sha256 TEXT
    CHECK (issuing_ca_sha256 IS NULL OR (provider_type = 'external' AND trusted_root_sha256 IS NOT NULL AND issuing_ca_sha256 ~ '^[0-9a-f]{64}$'));
ALTER TABLE issued_certificates ADD COLUMN IF NOT EXISTS issuing_ca_sha256 TEXT
    CHECK (issuing_ca_sha256 IS NULL OR issuing_ca_sha256 ~ '^[0-9a-f]{64}$');

-- Serial numbers are unique within an issuing CA. Unbound legacy records
-- retain their previous scope-level uniqueness.
DROP INDEX IF EXISTS issued_certificates_scope_serial_unique;
CREATE UNIQUE INDEX IF NOT EXISTS issued_certificates_legacy_scope_serial_unique
    ON issued_certificates (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), serial_number)
    WHERE issuing_ca_sha256 IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS issued_certificates_issuer_serial_unique
    ON issued_certificates (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), issuing_ca_sha256, serial_number)
    WHERE issuing_ca_sha256 IS NOT NULL;

CREATE OR REPLACE FUNCTION enforce_issuing_ca_immutable() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.issuing_ca_sha256 IS DISTINCT FROM OLD.issuing_ca_sha256 THEN
        RAISE EXCEPTION 'issuing CA identity is immutable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

-- Each publication task carries one issuer's snapshot fingerprint.
INSERT INTO scheduler_task_catalog (task_type, version, enabled, input_schema, retry_limit,
    timeout_seconds, cancellation_policy, idempotency_policy, description)
VALUES ('private-ca-crl-publish', 1, TRUE,
    '{"type":"object","additionalProperties":false,"required":["trust_domain_id","issuer_provider_id","snapshot_sha256"],
      "properties":{"trust_domain_id":{"type":"string","minLength":1},
      "issuer_provider_id":{"type":"string","minLength":1},
      "snapshot_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"}}}'::jsonb,
    3, 3600, 'cooperative', 'required', 'Publish a verified issuer CRL')
ON CONFLICT (task_type) DO UPDATE SET version = EXCLUDED.version, enabled = EXCLUDED.enabled,
    input_schema = EXCLUDED.input_schema, retry_limit = EXCLUDED.retry_limit,
    timeout_seconds = EXCLUDED.timeout_seconds, cancellation_policy = EXCLUDED.cancellation_policy,
    idempotency_policy = EXCLUDED.idempotency_policy, description = EXCLUDED.description,
    updated_at = NOW();
DROP TRIGGER IF EXISTS trg_issuer_issuing_ca_immutable ON issuer_providers;
CREATE TRIGGER trg_issuer_issuing_ca_immutable BEFORE UPDATE ON issuer_providers
    FOR EACH ROW EXECUTE FUNCTION enforce_issuing_ca_immutable();
DROP TRIGGER IF EXISTS trg_certificate_issuing_ca_immutable ON issued_certificates;
CREATE TRIGGER trg_certificate_issuing_ca_immutable BEFORE UPDATE ON issued_certificates
    FOR EACH ROW EXECUTE FUNCTION enforce_issuing_ca_immutable();

-- Public CRL material is stored only after validation against the registered CA.
CREATE TABLE IF NOT EXISTS private_ca_crl_publications (
    trust_domain_id TEXT NOT NULL REFERENCES trust_domains(id) ON DELETE RESTRICT,
    tenant_id TEXT,
    organization_id TEXT,
    issuer_provider_id TEXT NOT NULL REFERENCES issuer_providers(id) ON DELETE RESTRICT,
    root_sha256 TEXT NOT NULL CHECK (root_sha256 ~ '^[0-9a-f]{64}$'),
    snapshot_sha256 TEXT NOT NULL CHECK (snapshot_sha256 ~ '^[0-9a-f]{64}$'),
    artifact_sha256 TEXT NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    crl_der BYTEA NOT NULL CHECK (octet_length(crl_der) BETWEEN 1 AND 262144),
    issuer_der BYTEA NOT NULL CHECK (octet_length(issuer_der) BETWEEN 1 AND 262144),
    root_der BYTEA NOT NULL CHECK (octet_length(root_der) BETWEEN 1 AND 262144),
    this_update BIGINT NOT NULL,
    next_update BIGINT NOT NULL CHECK (next_update > this_update),
    published_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    PRIMARY KEY (trust_domain_id, issuer_provider_id)
);

ALTER TABLE private_ca_crl_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE private_ca_crl_publications FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy
        WHERE polrelid = 'private_ca_crl_publications'::regclass AND polname = 'keylo_scope_isolation') THEN
        CREATE POLICY keylo_scope_isolation ON private_ca_crl_publications
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END;
$$;
