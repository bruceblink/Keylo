-- Bind one immutable revocation record to each verified ACME certificate.

DO $migration$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM private_acme_certificates
        GROUP BY trust_domain_id, certificate_sha256
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'private_acme_certificate_digest_duplicate';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM private_acme_certificates
        GROUP BY issuer_provider_id, issuer_root_sha256, serial_number
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'private_acme_certificate_issuer_serial_duplicate';
    END IF;
END
$migration$;

CREATE UNIQUE INDEX IF NOT EXISTS private_acme_certificates_domain_digest_unique
    ON private_acme_certificates (trust_domain_id, certificate_sha256);
CREATE UNIQUE INDEX IF NOT EXISTS private_acme_certificates_issuer_serial_unique
    ON private_acme_certificates (issuer_provider_id, issuer_root_sha256, serial_number);

CREATE TABLE IF NOT EXISTS private_acme_certificate_revocations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    order_id TEXT NOT NULL UNIQUE,
    admission_id TEXT NOT NULL UNIQUE,
    issuer_provider_id TEXT NOT NULL,
    issuer_root_sha256 TEXT NOT NULL,
    certificate_sha256 TEXT NOT NULL,
    serial_number TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_certificate_revocations_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_certificate_revocations_root_digest_check
        CHECK (issuer_root_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT private_acme_certificate_revocations_certificate_digest_check
        CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT private_acme_certificate_revocations_serial_check
        CHECK (
            octet_length(serial_number) BETWEEN 1 AND 255
            AND serial_number = btrim(serial_number)
            AND serial_number !~ '[[:cntrl:]]'
        ),
    CONSTRAINT private_acme_certificate_revocations_reason_check CHECK (
        reason IN (
            'unspecified', 'keyCompromise', 'cACompromise', 'affiliationChanged',
            'superseded', 'cessationOfOperation', 'certificateHold',
            'privilegeWithdrawn', 'aACompromise'
        )
    ),
    CONSTRAINT private_acme_certificate_revocations_admission_fkey
        FOREIGN KEY (admission_id)
        REFERENCES private_acme_certificates (admission_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificate_revocations_order_fkey
        FOREIGN KEY (order_id)
        REFERENCES private_acme_certificates (order_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificate_revocations_account_fkey
        FOREIGN KEY (account_id) REFERENCES private_acme_accounts (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificate_revocations_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificate_revocations_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificate_revocations_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION enforce_private_acme_certificate_revocation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
    order_row private_acme_orders%ROWTYPE;
    certificate_row RECORD;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'private ACME certificate revocations are immutable'
            USING ERRCODE = '55000';
    END IF;

    SELECT order_record.* INTO order_row
    FROM private_acme_orders AS order_record
    WHERE order_record.id = NEW.order_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'private ACME certificate revocation order is missing'
            USING ERRCODE = '23514';
    END IF;

    SELECT certificate.tenant_id, certificate.organization_id,
           certificate.trust_domain_id, certificate.account_id,
           certificate.issuer_provider_id, certificate.issuer_root_sha256,
           certificate.certificate_sha256, certificate.serial_number
    INTO certificate_row
    FROM private_acme_certificates AS certificate
    WHERE certificate.order_id = NEW.order_id
      AND certificate.admission_id = NEW.admission_id FOR UPDATE;
    IF NOT FOUND
       OR order_row.status <> 'valid'
       OR NEW.tenant_id IS DISTINCT FROM certificate_row.tenant_id
       OR NEW.organization_id IS DISTINCT FROM certificate_row.organization_id
       OR NEW.trust_domain_id <> certificate_row.trust_domain_id
       OR NEW.account_id <> certificate_row.account_id
       OR NEW.issuer_provider_id <> certificate_row.issuer_provider_id
       OR NEW.issuer_root_sha256 <> certificate_row.issuer_root_sha256
       OR NEW.certificate_sha256 <> certificate_row.certificate_sha256
       OR NEW.serial_number <> certificate_row.serial_number
       OR order_row.tenant_id IS DISTINCT FROM certificate_row.tenant_id
       OR order_row.organization_id IS DISTINCT FROM certificate_row.organization_id
       OR order_row.trust_domain_id <> certificate_row.trust_domain_id
       OR order_row.account_id <> certificate_row.account_id
       OR order_row.issuer_provider_id <> certificate_row.issuer_provider_id
       OR NEW.created_at > observed_at
       OR NEW.revoked_at > observed_at THEN
        RAISE EXCEPTION 'private ACME certificate revocation binding is invalid'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_private_acme_certificate_revocation
    ON private_acme_certificate_revocations;
CREATE TRIGGER trg_private_acme_certificate_revocation
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_certificate_revocations
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_certificate_revocation();

DO $migration$
BEGIN
    ALTER TABLE public.private_acme_certificate_revocations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.private_acme_certificate_revocations FORCE ROW LEVEL SECURITY;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS relation ON relation.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = 'public'
          AND relation.relname = 'private_acme_certificate_revocations'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation
            ON public.private_acme_certificate_revocations
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
