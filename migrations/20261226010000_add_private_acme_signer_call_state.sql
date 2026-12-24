-- Persist one narrow signer-call slot for each verified ACME finalize admission.
-- The table stores outcomes and public metadata only. It never stores a CSR or key.

CREATE TABLE IF NOT EXISTS private_acme_signer_calls (
    admission_id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    order_id TEXT NOT NULL,
    status TEXT NOT NULL,
    attempt BIGINT NOT NULL DEFAULT 1,
    error_code TEXT,
    serial_number TEXT,
    certificate_sha256 TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_signer_calls_admission_fkey
        FOREIGN KEY (admission_id) REFERENCES private_acme_finalize_admissions (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_signer_calls_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_signer_calls_status_check
        CHECK (status IN ('in_flight', 'not_sent', 'outcome_unknown', 'completed', 'rejected')),
    CONSTRAINT private_acme_signer_calls_attempt_check
        CHECK (attempt > 0),
    CONSTRAINT private_acme_signer_calls_error_code_check
        CHECK (error_code IS NULL OR error_code ~ '^[a-z0-9_-]{1,128}$'),
    CONSTRAINT private_acme_signer_calls_result_digest_check
        CHECK (certificate_sha256 IS NULL OR certificate_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT private_acme_signer_calls_serial_check
        CHECK (serial_number IS NULL OR (
            octet_length(serial_number) BETWEEN 1 AND 255
            AND serial_number = btrim(serial_number)
            AND serial_number !~ '[[:cntrl:]]'
        )),
    CONSTRAINT private_acme_signer_calls_result_state_check CHECK (
        (status = 'in_flight' AND error_code IS NULL AND serial_number IS NULL AND certificate_sha256 IS NULL)
        OR (status IN ('not_sent', 'outcome_unknown', 'rejected')
            AND error_code IS NOT NULL AND serial_number IS NULL AND certificate_sha256 IS NULL)
        OR (status = 'completed' AND error_code IS NULL
            AND serial_number IS NOT NULL AND certificate_sha256 IS NOT NULL)
    ),
    CONSTRAINT private_acme_signer_calls_time_check CHECK (updated_at >= created_at)
);

CREATE OR REPLACE FUNCTION enforce_private_acme_signer_call_state()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    admission_row private_acme_finalize_admissions%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'private ACME signer call state cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'in_flight' OR NEW.attempt <> 1 OR NEW.error_code IS NOT NULL
           OR NEW.serial_number IS NOT NULL OR NEW.certificate_sha256 IS NOT NULL THEN
            RAISE EXCEPTION 'private ACME signer call must start in flight'
                USING ERRCODE = '23514';
        END IF;
        SELECT admission.* INTO admission_row
        FROM private_acme_finalize_admissions AS admission
        WHERE admission.id = NEW.admission_id FOR SHARE;
        IF NOT FOUND
           OR admission_row.tenant_id IS DISTINCT FROM NEW.tenant_id
           OR admission_row.organization_id IS DISTINCT FROM NEW.organization_id
           OR admission_row.trust_domain_id <> NEW.trust_domain_id
           OR admission_row.account_id <> NEW.account_id
           OR admission_row.order_id <> NEW.order_id THEN
            RAISE EXCEPTION 'private ACME signer call admission binding is invalid'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.admission_id <> OLD.admission_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR NEW.trust_domain_id <> OLD.trust_domain_id
       OR NEW.account_id <> OLD.account_id
       OR NEW.order_id <> OLD.order_id
       OR NEW.created_at <> OLD.created_at
       OR NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION 'private ACME signer call binding is immutable'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.status = 'in_flight' AND NEW.status IN ('not_sent', 'outcome_unknown', 'completed', 'rejected')
       AND NEW.attempt = OLD.attempt THEN
        RETURN NEW;
    END IF;
    IF OLD.status = 'not_sent' AND NEW.status = 'in_flight'
       AND NEW.attempt = OLD.attempt + 1 THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'private ACME signer call state transition is invalid'
        USING ERRCODE = '55000';
END
$$;

DROP TRIGGER IF EXISTS trg_private_acme_signer_call_state
    ON private_acme_signer_calls;
CREATE TRIGGER trg_private_acme_signer_call_state
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_signer_calls
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_signer_call_state();

DO $migration$
BEGIN
    ALTER TABLE public.private_acme_signer_calls ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.private_acme_signer_calls FORCE ROW LEVEL SECURITY;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS relation ON relation.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = 'public'
          AND relation.relname = 'private_acme_signer_calls'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.private_acme_signer_calls
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
