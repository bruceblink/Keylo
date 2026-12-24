-- Persist only a chain that Keylo verified against the admission and signer receipt.

CREATE TABLE IF NOT EXISTS private_acme_certificates (
    admission_id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    order_id TEXT NOT NULL UNIQUE,
    issuer_provider_id TEXT NOT NULL,
    attempt BIGINT NOT NULL,
    request_sha256 TEXT NOT NULL,
    public_key_sha256 TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    issuer_root_sha256 TEXT NOT NULL,
    certificate_sha256 TEXT NOT NULL,
    serial_number TEXT NOT NULL,
    chain_pem TEXT NOT NULL,
    not_before TIMESTAMP NOT NULL,
    not_after TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_certificates_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_certificates_attempt_check CHECK (attempt > 0),
    CONSTRAINT private_acme_certificates_digest_check CHECK (
        request_sha256 ~ '^[0-9a-f]{64}$'
        AND public_key_sha256 ~ '^[0-9a-f]{64}$'
        AND policy_sha256 ~ '^[0-9a-f]{64}$'
        AND issuer_root_sha256 ~ '^[0-9a-f]{64}$'
        AND certificate_sha256 ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT private_acme_certificates_serial_check
        CHECK (length(btrim(serial_number)) BETWEEN 1 AND 255),
    CONSTRAINT private_acme_certificates_chain_check CHECK (
        octet_length(chain_pem) BETWEEN 1 AND 262144
        AND chain_pem LIKE '-----BEGIN CERTIFICATE-----%'
        AND position('PRIVATE KEY' IN chain_pem) = 0
    ),
    CONSTRAINT private_acme_certificates_validity_check CHECK (not_after > not_before),
    CONSTRAINT private_acme_certificates_admission_fkey
        FOREIGN KEY (admission_id) REFERENCES private_acme_finalize_admissions (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificates_call_fkey
        FOREIGN KEY (admission_id) REFERENCES private_acme_signer_calls (admission_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificates_order_fkey
        FOREIGN KEY (order_id) REFERENCES private_acme_orders (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_certificates_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION enforce_private_acme_certificate_artifact()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
    admission_row private_acme_finalize_admissions%ROWTYPE;
    call_row private_acme_signer_calls%ROWTYPE;
    order_row private_acme_orders%ROWTYPE;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'private ACME certificate artifacts are immutable'
            USING ERRCODE = '55000';
    END IF;
    SELECT * INTO admission_row
    FROM private_acme_finalize_admissions WHERE id = NEW.admission_id FOR SHARE;
    SELECT * INTO call_row
    FROM private_acme_signer_calls WHERE admission_id = NEW.admission_id FOR SHARE;
    SELECT * INTO order_row
    FROM private_acme_orders WHERE id = NEW.order_id FOR UPDATE;
    IF admission_row.id IS NULL OR call_row.admission_id IS NULL OR order_row.id IS NULL
       OR NOT FOUND
       OR admission_row.order_id <> NEW.order_id
       OR admission_row.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR admission_row.organization_id IS DISTINCT FROM NEW.organization_id
       OR admission_row.trust_domain_id <> NEW.trust_domain_id
       OR admission_row.account_id <> NEW.account_id
       OR admission_row.issuer_provider_id <> NEW.issuer_provider_id
       OR admission_row.request_sha256 <> NEW.request_sha256
       OR admission_row.public_key_sha256 <> NEW.public_key_sha256
       OR call_row.status <> 'completed'
       OR call_row.attempt <> NEW.attempt
       OR call_row.serial_number <> NEW.serial_number
       OR call_row.certificate_sha256 <> NEW.certificate_sha256
       OR call_row.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR call_row.organization_id IS DISTINCT FROM NEW.organization_id
       OR call_row.trust_domain_id <> NEW.trust_domain_id
       OR call_row.account_id <> NEW.account_id
       OR call_row.order_id <> NEW.order_id
       OR order_row.status <> 'ready'
       OR order_row.expires_at <= observed_at
       OR order_row.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR order_row.organization_id IS DISTINCT FROM NEW.organization_id
       OR order_row.trust_domain_id <> NEW.trust_domain_id
       OR order_row.account_id <> NEW.account_id
       OR order_row.issuer_provider_id <> NEW.issuer_provider_id
       OR NEW.created_at > observed_at THEN
        RAISE EXCEPTION 'private ACME certificate artifact binding is invalid'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_private_acme_certificate_artifact ON private_acme_certificates;
CREATE TRIGGER trg_private_acme_certificate_artifact
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_certificates
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_certificate_artifact();

DO $migration$
BEGIN
    ALTER TABLE public.private_acme_certificates ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.private_acme_certificates FORCE ROW LEVEL SECURITY;
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy AS policy
        INNER JOIN pg_class AS relation ON relation.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = 'public'
          AND relation.relname = 'private_acme_certificates'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.private_acme_certificates
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;

ALTER TABLE private_acme_orders
    DROP CONSTRAINT IF EXISTS private_acme_orders_status_check;
ALTER TABLE private_acme_orders
    ADD CONSTRAINT private_acme_orders_status_check
        CHECK (status IN ('pending', 'ready', 'invalid', 'valid'));

CREATE OR REPLACE FUNCTION enforce_private_acme_protocol_order_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
BEGIN
    IF (to_jsonb(NEW) - 'status' - 'updated_at')
       IS DISTINCT FROM (to_jsonb(OLD) - 'status' - 'updated_at') THEN
        RAISE EXCEPTION 'private ACME order snapshot fields are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'pending' AND NEW.status = 'ready' THEN
        IF NEW.expires_at <= observed_at OR EXISTS (
            SELECT 1 FROM private_acme_order_names AS order_name
            WHERE order_name.order_id = NEW.id
              AND order_name.authorization_status <> 'valid'
        ) THEN
            RAISE EXCEPTION 'private ACME order is not ready'
                USING ERRCODE = '55000';
        END IF;
    ELSIF OLD.status = 'ready' AND NEW.status = 'valid' THEN
        IF NEW.expires_at <= observed_at OR NOT EXISTS (
            SELECT 1 FROM private_acme_certificates AS certificate
            WHERE certificate.order_id = NEW.id
        ) THEN
            RAISE EXCEPTION 'private ACME order has no verified certificate artifact'
                USING ERRCODE = '55000';
        END IF;
    ELSIF OLD.status IN ('pending', 'ready') AND NEW.status = 'invalid' THEN
        IF NEW.expires_at > observed_at AND NOT EXISTS (
            SELECT 1 FROM private_acme_order_names AS order_name
            WHERE order_name.order_id = NEW.id
              AND order_name.authorization_status IN ('invalid', 'expired')
        ) THEN
            RAISE EXCEPTION 'private ACME order cannot become invalid'
                USING ERRCODE = '55000';
        END IF;
    ELSE
        RAISE EXCEPTION 'private ACME order transition is invalid'
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := observed_at;
    RETURN NEW;
END
$$;
