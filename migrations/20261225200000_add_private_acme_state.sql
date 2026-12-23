-- Persist only public ACME account data and single-use nonce state.
-- This migration does not store private keys, signed requests, or CSR bytes.

CREATE TABLE IF NOT EXISTS private_acme_accounts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    key_thumbprint TEXT NOT NULL,
    public_jwk JSONB NOT NULL,
    contacts JSONB NOT NULL DEFAULT '[]'::jsonb,
    terms_of_service_agreed BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'valid',
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_accounts_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_accounts_thumbprint_check
        CHECK (key_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT private_acme_accounts_jwk_check
        CHECK (jsonb_typeof(public_jwk) = 'object'),
    CONSTRAINT private_acme_accounts_contacts_check
        CHECK (jsonb_typeof(contacts) = 'array' AND jsonb_array_length(contacts) <= 10),
    CONSTRAINT private_acme_accounts_status_check
        CHECK (status IN ('valid', 'deactivated')),
    CONSTRAINT private_acme_accounts_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_accounts_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS private_acme_nonces (
    nonce TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    consumed_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_nonces_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_nonces_value_check
        CHECK (nonce ~ '^[A-Za-z0-9_-]{22}$'),
    CONSTRAINT private_acme_nonces_expiry_check
        CHECK (expires_at > created_at),
    CONSTRAINT private_acme_nonces_consumed_check
        CHECK (consumed_at IS NULL OR consumed_at <= expires_at),
    CONSTRAINT private_acme_nonces_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_nonces_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS private_acme_accounts_domain_thumbprint_unique
    ON private_acme_accounts (trust_domain_id, key_thumbprint);
CREATE INDEX IF NOT EXISTS private_acme_nonces_expiry_idx
    ON private_acme_nonces (expires_at, trust_domain_id);

CREATE OR REPLACE FUNCTION enforce_private_acme_state_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    parent_tenant TEXT;
    parent_organization TEXT;
    parent_status TEXT;
    now_utc TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF TG_TABLE_NAME = 'private_acme_nonces' AND OLD.expires_at <= now_utc THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'private ACME account or live nonce cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        SELECT tenant_id, organization_id, status
        INTO parent_tenant, parent_organization, parent_status
        FROM trust_domains
        WHERE id = NEW.trust_domain_id;
        IF NOT FOUND OR parent_status <> 'active'
           OR NEW.tenant_id IS DISTINCT FROM parent_tenant
           OR NEW.organization_id IS DISTINCT FROM parent_organization THEN
            RAISE EXCEPTION 'private ACME trust-domain scope is invalid'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF TG_TABLE_NAME = 'private_acme_accounts' THEN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
           OR NEW.trust_domain_id IS DISTINCT FROM OLD.trust_domain_id
           OR NEW.key_thumbprint IS DISTINCT FROM OLD.key_thumbprint
           OR NEW.public_jwk IS DISTINCT FROM OLD.public_jwk
           OR NEW.terms_of_service_agreed IS DISTINCT FROM OLD.terms_of_service_agreed
           OR OLD.status <> 'valid'
           OR NEW.status NOT IN ('valid', 'deactivated') THEN
            RAISE EXCEPTION 'private ACME account identity is immutable'
                USING ERRCODE = '55000';
        END IF;
        NEW.updated_at := now_utc;
    ELSIF TG_TABLE_NAME = 'private_acme_nonces' THEN
        IF NEW.nonce IS DISTINCT FROM OLD.nonce
           OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
           OR NEW.trust_domain_id IS DISTINCT FROM OLD.trust_domain_id
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR OLD.consumed_at IS NOT NULL
           OR NEW.consumed_at IS NULL
           OR NEW.consumed_at > OLD.expires_at THEN
            RAISE EXCEPTION 'private ACME nonce transition is invalid'
                USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_private_acme_accounts_state ON private_acme_accounts;
CREATE TRIGGER trg_private_acme_accounts_state
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_accounts
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_state_scope();
DROP TRIGGER IF EXISTS trg_private_acme_nonces_state ON private_acme_nonces;
CREATE TRIGGER trg_private_acme_nonces_state
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_nonces
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_state_scope();

DO $migration$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['private_acme_accounts', 'private_acme_nonces'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', table_name);
        IF NOT EXISTS (
            SELECT 1
            FROM pg_policy AS policy
            INNER JOIN pg_class AS class ON class.oid = policy.polrelid
            INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
            WHERE namespace.nspname = 'public' AND class.relname = table_name
              AND policy.polname = 'keylo_scope_isolation'
        ) THEN
            EXECUTE format(
                'CREATE POLICY keylo_scope_isolation ON public.%I
                 USING (public.keylo_rls_scope_allows(tenant_id))
                 WITH CHECK (public.keylo_rls_scope_allows(tenant_id))', table_name);
        END IF;
    END LOOP;
END
$migration$;
