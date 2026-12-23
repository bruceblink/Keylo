-- Add RFC-visible pending/ready/invalid and per-name authorization transitions.
-- Existing C snapshots and grant bindings remain immutable.

ALTER TABLE private_acme_orders
    ADD COLUMN IF NOT EXISTS protocol_request_digest TEXT;

ALTER TABLE private_acme_orders
    DROP CONSTRAINT IF EXISTS private_acme_orders_status_check;
ALTER TABLE private_acme_orders
    ADD CONSTRAINT private_acme_orders_status_check
        CHECK (status IN ('pending', 'ready', 'invalid'));
ALTER TABLE private_acme_orders
    DROP CONSTRAINT IF EXISTS private_acme_orders_protocol_request_digest_check;
ALTER TABLE private_acme_orders
    ADD CONSTRAINT private_acme_orders_protocol_request_digest_check
        CHECK (protocol_request_digest IS NULL OR protocol_request_digest ~ '^[0-9a-f]{64}$');

ALTER TABLE private_acme_order_names
    DROP CONSTRAINT IF EXISTS private_acme_order_names_status_check;
ALTER TABLE private_acme_order_names
    ADD CONSTRAINT private_acme_order_names_status_check
        CHECK (authorization_status IN ('pending', 'valid', 'invalid', 'expired'));

CREATE UNIQUE INDEX IF NOT EXISTS private_acme_orders_active_protocol_request_unique
    ON private_acme_orders (trust_domain_id, account_id, protocol_request_digest)
    WHERE protocol_request_digest IS NOT NULL AND status IN ('pending', 'ready');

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

CREATE OR REPLACE FUNCTION validate_private_acme_protocol_authorization_scope(
    name_row private_acme_order_names,
    observed_at TIMESTAMP
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    grant_row private_acme_dns_grants%ROWTYPE;
    parent_status TEXT;
    parent_tenant TEXT;
    parent_organization TEXT;
    account_status TEXT;
    account_tenant TEXT;
    account_organization TEXT;
    account_domain TEXT;
    profile_status TEXT;
    profile_type TEXT;
    profile_tenant TEXT;
    profile_organization TEXT;
    profile_domain TEXT;
    profile_version BIGINT;
    provider_status TEXT;
    provider_tenant TEXT;
    provider_organization TEXT;
    provider_domain TEXT;
BEGIN
    SELECT * INTO grant_row
    FROM private_acme_dns_grants AS grant_record
    WHERE grant_record.id = name_row.grant_id
    FOR SHARE;
    IF NOT FOUND OR grant_row.expires_at <= observed_at
       OR grant_row.tenant_id IS DISTINCT FROM name_row.tenant_id
       OR grant_row.organization_id IS DISTINCT FROM name_row.organization_id
       OR grant_row.trust_domain_id <> name_row.trust_domain_id
       OR grant_row.account_id <> name_row.account_id
       OR grant_row.profile_id <> name_row.profile_id
       OR grant_row.profile_version <> name_row.profile_version
       OR grant_row.issuer_provider_id <> name_row.issuer_provider_id
       OR grant_row.dns_name <> name_row.dns_name THEN
        RAISE EXCEPTION 'private ACME authorization grant is no longer active'
            USING ERRCODE = '23514';
    END IF;

    SELECT domain.status, domain.tenant_id, domain.organization_id
    INTO parent_status, parent_tenant, parent_organization
    FROM trust_domains AS domain
    WHERE domain.id = name_row.trust_domain_id FOR SHARE;
    IF NOT FOUND OR parent_status <> 'active'
       OR parent_tenant IS DISTINCT FROM name_row.tenant_id
       OR parent_organization IS DISTINCT FROM name_row.organization_id THEN
        RAISE EXCEPTION 'private ACME authorization trust domain is not active'
            USING ERRCODE = '23514';
    END IF;

    SELECT account.status, account.tenant_id, account.organization_id, account.trust_domain_id
    INTO account_status, account_tenant, account_organization, account_domain
    FROM private_acme_accounts AS account
    WHERE account.id = name_row.account_id FOR SHARE;
    IF NOT FOUND OR account_status <> 'valid'
       OR account_tenant IS DISTINCT FROM name_row.tenant_id
       OR account_organization IS DISTINCT FROM name_row.organization_id
       OR account_domain <> name_row.trust_domain_id THEN
        RAISE EXCEPTION 'private ACME authorization account is not active'
            USING ERRCODE = '23514';
    END IF;

    SELECT profile.status, profile.profile_type, profile.tenant_id,
           profile.organization_id, profile.trust_domain_id, profile.version
    INTO profile_status, profile_type, profile_tenant, profile_organization,
         profile_domain, profile_version
    FROM certificate_profiles AS profile
    WHERE profile.id = name_row.profile_id FOR SHARE;
    IF NOT FOUND OR profile_status <> 'active' OR profile_type <> 'server'
       OR profile_tenant IS DISTINCT FROM name_row.tenant_id
       OR profile_organization IS DISTINCT FROM name_row.organization_id
       OR profile_domain <> name_row.trust_domain_id
       OR profile_version <> name_row.profile_version THEN
        RAISE EXCEPTION 'private ACME authorization profile is not active'
            USING ERRCODE = '23514';
    END IF;

    SELECT provider.status, provider.tenant_id, provider.organization_id, provider.trust_domain_id
    INTO provider_status, provider_tenant, provider_organization, provider_domain
    FROM issuer_providers AS provider
    WHERE provider.id = name_row.issuer_provider_id FOR SHARE;
    IF NOT FOUND OR provider_status NOT IN ('registered', 'enabled')
       OR provider_tenant IS DISTINCT FROM name_row.tenant_id
       OR provider_organization IS DISTINCT FROM name_row.organization_id
       OR provider_domain <> name_row.trust_domain_id THEN
        RAISE EXCEPTION 'private ACME authorization issuer is not active'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION enforce_private_acme_protocol_authorization_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
    order_row private_acme_orders%ROWTYPE;
BEGIN
    IF (to_jsonb(NEW) - 'authorization_status')
       IS DISTINCT FROM (to_jsonb(OLD) - 'authorization_status') THEN
        RAISE EXCEPTION 'private ACME order-name snapshot fields are immutable'
            USING ERRCODE = '55000';
    END IF;
    SELECT * INTO order_row
    FROM private_acme_orders AS order_record
    WHERE order_record.id = NEW.order_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'private ACME order-name parent is missing'
            USING ERRCODE = '23503';
    END IF;

    IF OLD.authorization_status = 'pending' AND NEW.authorization_status = 'valid' THEN
        IF order_row.status <> 'pending' OR order_row.expires_at <= observed_at THEN
            RAISE EXCEPTION 'private ACME authorization cannot become valid'
                USING ERRCODE = '55000';
        END IF;
        PERFORM validate_private_acme_protocol_authorization_scope(NEW, observed_at);
    ELSIF OLD.authorization_status = 'pending'
          AND NEW.authorization_status = 'invalid' THEN
        IF order_row.status <> 'pending' OR order_row.expires_at <= observed_at THEN
            RAISE EXCEPTION 'private ACME authorization cannot become invalid'
                USING ERRCODE = '55000';
        END IF;
    ELSIF OLD.authorization_status IN ('pending', 'valid')
          AND NEW.authorization_status = 'expired' THEN
        IF order_row.expires_at > observed_at AND NEW.expires_at > observed_at THEN
            RAISE EXCEPTION 'private ACME authorization has not expired'
                USING ERRCODE = '55000';
        END IF;
    ELSE
        RAISE EXCEPTION 'private ACME authorization transition is invalid'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION advance_private_acme_order_after_authorization()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
    next_status TEXT;
BEGIN
    IF NEW.authorization_status IS NOT DISTINCT FROM OLD.authorization_status THEN
        RETURN NEW;
    END IF;

    SELECT CASE
        WHEN order_record.status IN ('pending', 'ready')
             AND (order_record.expires_at <= observed_at OR EXISTS (
                 SELECT 1 FROM private_acme_order_names AS sibling
                 WHERE sibling.order_id = order_record.id
                   AND sibling.authorization_status IN ('invalid', 'expired')
             )) THEN 'invalid'
        WHEN order_record.status = 'pending' AND NOT EXISTS (
            SELECT 1 FROM private_acme_order_names AS sibling
            WHERE sibling.order_id = order_record.id
              AND sibling.authorization_status <> 'valid'
        ) THEN 'ready'
        ELSE order_record.status
    END
    INTO next_status
    FROM private_acme_orders AS order_record
    WHERE order_record.id = NEW.order_id;

    IF next_status IN ('ready', 'invalid') THEN
        UPDATE private_acme_orders
        SET status = next_status
        WHERE id = NEW.order_id AND status IS DISTINCT FROM next_status;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_private_acme_orders_state ON private_acme_orders;
CREATE TRIGGER trg_private_acme_orders_state
BEFORE INSERT OR DELETE ON private_acme_orders
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_order_state_scope();
DROP TRIGGER IF EXISTS trg_private_acme_orders_transition ON private_acme_orders;
CREATE TRIGGER trg_private_acme_orders_transition
BEFORE UPDATE ON private_acme_orders
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_protocol_order_transition();

DROP TRIGGER IF EXISTS trg_private_acme_order_names_state ON private_acme_order_names;
CREATE TRIGGER trg_private_acme_order_names_state
BEFORE INSERT OR DELETE ON private_acme_order_names
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_order_state_scope();
DROP TRIGGER IF EXISTS trg_private_acme_order_names_transition ON private_acme_order_names;
CREATE TRIGGER trg_private_acme_order_names_transition
BEFORE UPDATE ON private_acme_order_names
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_protocol_authorization_transition();
DROP TRIGGER IF EXISTS trg_private_acme_order_names_advance_order ON private_acme_order_names;
CREATE TRIGGER trg_private_acme_order_names_advance_order
AFTER UPDATE OF authorization_status ON private_acme_order_names
FOR EACH ROW EXECUTE FUNCTION advance_private_acme_order_after_authorization();
