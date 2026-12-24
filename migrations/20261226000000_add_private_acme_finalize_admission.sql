-- Persist one immutable, metadata-only admission for each ACME order.
-- This row does not record signer execution or certificate issuance.

CREATE TABLE IF NOT EXISTS private_acme_finalize_admissions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    order_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    profile_version BIGINT NOT NULL,
    issuer_provider_id TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    public_key_sha256 TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_finalize_admissions_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_finalize_admissions_version_check CHECK (profile_version > 0),
    CONSTRAINT private_acme_finalize_admissions_request_digest_check
        CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT private_acme_finalize_admissions_public_key_digest_check
        CHECK (public_key_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT private_acme_finalize_admissions_order_unique UNIQUE (order_id),
    CONSTRAINT private_acme_finalize_admissions_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_finalize_admissions_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_finalize_admissions_account_fkey
        FOREIGN KEY (account_id) REFERENCES private_acme_accounts (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_finalize_admissions_order_fkey
        FOREIGN KEY (order_id) REFERENCES private_acme_orders (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_finalize_admissions_profile_fkey
        FOREIGN KEY (profile_id) REFERENCES certificate_profiles (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_finalize_admissions_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION enforce_private_acme_finalize_admission()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
    order_row private_acme_orders%ROWTYPE;
    name_row private_acme_order_names%ROWTYPE;
    name_count BIGINT := 0;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'private ACME finalize admissions are immutable'
            USING ERRCODE = '55000';
    END IF;

    SELECT * INTO order_row
    FROM private_acme_orders AS order_record
    WHERE order_record.id = NEW.order_id FOR SHARE;
    IF NOT FOUND OR order_row.status <> 'ready'
       OR order_row.expires_at <= observed_at
       OR order_row.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR order_row.organization_id IS DISTINCT FROM NEW.organization_id
       OR order_row.trust_domain_id <> NEW.trust_domain_id
       OR order_row.account_id <> NEW.account_id
       OR order_row.profile_id <> NEW.profile_id
       OR order_row.profile_version <> NEW.profile_version
       OR order_row.issuer_provider_id <> NEW.issuer_provider_id
       OR NEW.created_at > observed_at THEN
        RAISE EXCEPTION 'private ACME finalize admission order binding is invalid'
            USING ERRCODE = '23514';
    END IF;

    FOR name_row IN
        SELECT order_name.*
        FROM private_acme_order_names AS order_name
        WHERE order_name.order_id = NEW.order_id
        ORDER BY order_name.dns_name FOR SHARE
    LOOP
        IF name_row.authorization_status <> 'valid'
           OR name_row.tenant_id IS DISTINCT FROM order_row.tenant_id
           OR name_row.organization_id IS DISTINCT FROM order_row.organization_id
           OR name_row.trust_domain_id <> order_row.trust_domain_id
           OR name_row.account_id <> order_row.account_id
           OR name_row.profile_id <> order_row.profile_id
           OR name_row.profile_version <> order_row.profile_version
           OR name_row.issuer_provider_id <> order_row.issuer_provider_id
           OR name_row.expires_at <> order_row.expires_at THEN
            RAISE EXCEPTION 'private ACME finalize admission authorization is invalid'
                USING ERRCODE = '23514';
        END IF;
        PERFORM validate_private_acme_protocol_authorization_scope(name_row, observed_at);
        name_count := name_count + 1;
    END LOOP;
    IF name_count NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'private ACME finalize admission name count is invalid'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_private_acme_finalize_admissions_immutable
    ON private_acme_finalize_admissions;
CREATE TRIGGER trg_private_acme_finalize_admissions_immutable
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_finalize_admissions
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_finalize_admission();

DO $migration$
BEGIN
    ALTER TABLE public.private_acme_finalize_admissions ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.private_acme_finalize_admissions FORCE ROW LEVEL SECURITY;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'private_acme_finalize_admissions'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.private_acme_finalize_admissions
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
