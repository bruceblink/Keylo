-- One immutable claim per renewal order. An unresolved claim cannot be retried.
CREATE TABLE IF NOT EXISTS private_ca_renewal_signer_calls (
    order_id TEXT PRIMARY KEY REFERENCES certificate_orders(id) ON DELETE RESTRICT,
    source_certificate_id TEXT NOT NULL UNIQUE REFERENCES issued_certificates(id) ON DELETE RESTRICT,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL REFERENCES trust_domains(id) ON DELETE RESTRICT,
    profile_id TEXT NOT NULL REFERENCES certificate_profiles(id) ON DELETE RESTRICT,
    issuer_provider_id TEXT NOT NULL REFERENCES issuer_providers(id) ON DELETE RESTRICT,
    trusted_root_sha256 TEXT NOT NULL CHECK (trusted_root_sha256 ~ '^[0-9a-f]{64}$'),
    request_sha256 TEXT NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    policy_sha256 TEXT NOT NULL CHECK (policy_sha256 ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CHECK ((tenant_id IS NULL) = (organization_id IS NULL))
);

CREATE OR REPLACE FUNCTION enforce_renewal_signer_call_identity()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'renewal signer call identity is immutable' USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM certificate_orders AS target
        JOIN issued_certificates AS cert ON cert.id = NEW.source_certificate_id
        JOIN certificate_orders AS original ON original.id = cert.order_id
        JOIN issuer_providers AS provider ON provider.id = target.issuer_provider_id
        JOIN certificate_enrollments AS enrollment ON enrollment.id = target.enrollment_id
        WHERE target.id = NEW.order_id AND target.status = 'pending'
          AND target.idempotency_key = 'private-ca-renewal:' || cert.id || ':' ||
              to_char(cert.not_after, 'YYYY-MM-DD"T"HH24:MI:SS') ||
              CASE
                WHEN extract(microseconds FROM cert.not_after)::bigint % 1000000 = 0 THEN ''
                WHEN extract(microseconds FROM cert.not_after)::bigint % 1000 = 0
                  THEN '.' || to_char(cert.not_after, 'MS')
                ELSE '.' || to_char(cert.not_after, 'US')
              END
          AND cert.status = 'issued' AND original.status = 'issued'
          AND target.id <> original.id
          AND target.enrollment_id = original.enrollment_id
          AND target.trust_domain_id = NEW.trust_domain_id
          AND target.profile_id = NEW.profile_id
          AND target.issuer_provider_id = NEW.issuer_provider_id
          AND target.request_digest = NEW.request_sha256
          AND target.tenant_id IS NOT DISTINCT FROM NEW.tenant_id
          AND target.organization_id IS NOT DISTINCT FROM NEW.organization_id
          AND cert.trust_domain_id = target.trust_domain_id AND cert.profile_id = target.profile_id
          AND cert.tenant_id IS NOT DISTINCT FROM target.tenant_id
          AND cert.organization_id IS NOT DISTINCT FROM target.organization_id
          AND original.trust_domain_id = target.trust_domain_id
          AND original.profile_id = target.profile_id
          AND original.issuer_provider_id = target.issuer_provider_id
          AND enrollment.status IN ('pending', 'approved')
          AND enrollment.trust_domain_id = target.trust_domain_id
          AND enrollment.profile_id = target.profile_id AND enrollment.issuer_provider_id = provider.id
          AND enrollment.tenant_id IS NOT DISTINCT FROM target.tenant_id
          AND enrollment.organization_id IS NOT DISTINCT FROM target.organization_id
          AND original.tenant_id IS NOT DISTINCT FROM target.tenant_id
          AND original.organization_id IS NOT DISTINCT FROM target.organization_id
          AND provider.trust_domain_id = target.trust_domain_id
          AND provider.tenant_id IS NOT DISTINCT FROM target.tenant_id
          AND provider.organization_id IS NOT DISTINCT FROM target.organization_id
          AND provider.provider_type = 'external' AND provider.status IN ('registered', 'enabled')
          AND provider.trusted_root_sha256 = NEW.trusted_root_sha256
    ) THEN
        RAISE EXCEPTION 'renewal signer call binding is invalid' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_renewal_signer_call_identity ON private_ca_renewal_signer_calls;
CREATE TRIGGER trg_renewal_signer_call_identity
    BEFORE INSERT OR UPDATE OR DELETE ON private_ca_renewal_signer_calls
    FOR EACH ROW EXECUTE FUNCTION enforce_renewal_signer_call_identity();

ALTER TABLE private_ca_renewal_signer_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE private_ca_renewal_signer_calls FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = 'private_ca_renewal_signer_calls'::regclass
                   AND polname = 'keylo_scope_isolation') THEN
        CREATE POLICY keylo_scope_isolation ON private_ca_renewal_signer_calls
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END;
$$;
