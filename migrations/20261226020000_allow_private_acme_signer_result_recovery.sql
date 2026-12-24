-- Allow a verified signer lookup to resolve an unknown call. It cannot make
-- the call retryable or change its admission binding or attempt.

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
    IF OLD.status = 'outcome_unknown' AND NEW.status IN ('completed', 'rejected')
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
