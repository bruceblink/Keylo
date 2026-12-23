-- Persist exact ACME DNS grants and immutable pending order snapshots.
-- The migration stores no CSR, certificate bytes or private key material.

CREATE OR REPLACE FUNCTION private_acme_dns_name_is_canonical(value TEXT)
RETURNS BOOLEAN
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT length(value) BETWEEN 3 AND 253
       AND value = lower(value)
       AND value !~ '[^a-z0-9.-]'
       AND position('.' IN value) > 1
       AND value !~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
       AND value !~ '(^\.|\.$|\.\.|^-|-$)'
       AND NOT EXISTS (
           SELECT 1
           FROM regexp_split_to_table(value, '\.') AS label
           WHERE length(label) NOT BETWEEN 1 AND 63
              OR label ~ '(^-|-$)'
       )
$$;

CREATE TABLE IF NOT EXISTS private_acme_dns_grants (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    profile_version BIGINT NOT NULL,
    issuer_provider_id TEXT NOT NULL,
    dns_name TEXT NOT NULL,
    approval_reference TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_dns_grants_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_dns_grants_version_check CHECK (profile_version > 0),
    CONSTRAINT private_acme_dns_grants_name_check
        CHECK (private_acme_dns_name_is_canonical(dns_name)),
    CONSTRAINT private_acme_dns_grants_approval_reference_check
        CHECK (length(btrim(approval_reference)) BETWEEN 1 AND 255),
    CONSTRAINT private_acme_dns_grants_approved_by_check
        CHECK (length(btrim(approved_by)) BETWEEN 1 AND 255),
    CONSTRAINT private_acme_dns_grants_expiry_check CHECK (expires_at > approved_at),
    CONSTRAINT private_acme_dns_grants_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_grants_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_grants_account_fkey
        FOREIGN KEY (account_id) REFERENCES private_acme_accounts (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_grants_profile_fkey
        FOREIGN KEY (profile_id) REFERENCES certificate_profiles (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_grants_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS private_acme_orders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    profile_version BIGINT NOT NULL,
    issuer_provider_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    names_snapshot JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_orders_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_orders_version_check CHECK (profile_version > 0),
    CONSTRAINT private_acme_orders_digest_check CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT private_acme_orders_idempotency_check
        CHECK (length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    CONSTRAINT private_acme_orders_names_check
        CHECK (CASE WHEN jsonb_typeof(names_snapshot) = 'array'
                    THEN jsonb_array_length(names_snapshot) BETWEEN 1 AND 100
                    ELSE FALSE END),
    CONSTRAINT private_acme_orders_status_check CHECK (status = 'pending'),
    CONSTRAINT private_acme_orders_expiry_check CHECK (expires_at > created_at),
    CONSTRAINT private_acme_orders_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_orders_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_orders_account_fkey
        FOREIGN KEY (account_id) REFERENCES private_acme_accounts (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_orders_profile_fkey
        FOREIGN KEY (profile_id) REFERENCES certificate_profiles (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_orders_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS private_acme_order_names (
    order_id TEXT NOT NULL,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    profile_version BIGINT NOT NULL,
    issuer_provider_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    dns_name TEXT NOT NULL,
    authorization_status TEXT NOT NULL DEFAULT 'pending',
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_order_names_pk PRIMARY KEY (order_id, dns_name),
    CONSTRAINT private_acme_order_names_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_order_names_version_check CHECK (profile_version > 0),
    CONSTRAINT private_acme_order_names_name_check
        CHECK (private_acme_dns_name_is_canonical(dns_name)),
    CONSTRAINT private_acme_order_names_status_check CHECK (authorization_status = 'pending'),
    CONSTRAINT private_acme_order_names_order_fkey
        FOREIGN KEY (order_id) REFERENCES private_acme_orders (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_order_names_grant_fkey
        FOREIGN KEY (grant_id) REFERENCES private_acme_dns_grants (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_order_names_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_order_names_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS private_acme_dns_grants_approval_unique
    ON private_acme_dns_grants
        (trust_domain_id, account_id, dns_name, approval_reference);
CREATE INDEX IF NOT EXISTS private_acme_dns_grants_lookup_idx
    ON private_acme_dns_grants
        (trust_domain_id, account_id, profile_id, issuer_provider_id, dns_name, expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS private_acme_orders_account_idempotency_unique
    ON private_acme_orders (trust_domain_id, account_id, idempotency_key);
CREATE INDEX IF NOT EXISTS private_acme_orders_expiry_idx
    ON private_acme_orders (expires_at, trust_domain_id);
CREATE INDEX IF NOT EXISTS private_acme_order_names_grant_idx
    ON private_acme_order_names (grant_id, order_id);

CREATE OR REPLACE FUNCTION enforce_private_acme_order_state_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
    domain_tenant TEXT;
    domain_organization TEXT;
    domain_status TEXT;
    account_tenant TEXT;
    account_organization TEXT;
    account_domain TEXT;
    account_status TEXT;
    profile_tenant TEXT;
    profile_organization TEXT;
    profile_domain TEXT;
    profile_version BIGINT;
    profile_type TEXT;
    profile_status TEXT;
    provider_tenant TEXT;
    provider_organization TEXT;
    provider_domain TEXT;
    provider_status TEXT;
    grant_row private_acme_dns_grants%ROWTYPE;
    order_row private_acme_orders%ROWTYPE;
    grant_expiry TIMESTAMP;
    snapshot_count BIGINT;
    grant_match_count BIGINT;
    unique_name_count BIGINT;
    unique_grant_count BIGINT;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'private ACME order snapshots are immutable'
            USING ERRCODE = '55000';
    END IF;

    IF TG_TABLE_NAME = 'private_acme_dns_grants' THEN
        SELECT domain.tenant_id, domain.organization_id, domain.status
        INTO domain_tenant, domain_organization, domain_status
        FROM trust_domains AS domain WHERE domain.id = NEW.trust_domain_id FOR SHARE;
        IF NOT FOUND OR domain_status <> 'active'
           OR NEW.tenant_id IS DISTINCT FROM domain_tenant
           OR NEW.organization_id IS DISTINCT FROM domain_organization THEN
            RAISE EXCEPTION 'private ACME DNS grant trust-domain scope is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT account.tenant_id, account.organization_id, account.trust_domain_id, account.status
        INTO account_tenant, account_organization, account_domain, account_status
        FROM private_acme_accounts AS account WHERE account.id = NEW.account_id FOR SHARE;
        IF NOT FOUND OR account_status <> 'valid'
           OR account_domain <> NEW.trust_domain_id
           OR account_tenant IS DISTINCT FROM NEW.tenant_id
           OR account_organization IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION 'private ACME DNS grant account scope is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT profile.tenant_id, profile.organization_id, profile.trust_domain_id,
               profile.version, profile.profile_type, profile.status
        INTO profile_tenant, profile_organization, profile_domain,
             profile_version, profile_type, profile_status
        FROM certificate_profiles AS profile WHERE profile.id = NEW.profile_id FOR SHARE;
        IF NOT FOUND OR profile_status <> 'active' OR profile_type <> 'server'
           OR profile_domain <> NEW.trust_domain_id OR profile_version <> NEW.profile_version
           OR profile_tenant IS DISTINCT FROM NEW.tenant_id
           OR profile_organization IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION 'private ACME DNS grant profile scope is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT provider.tenant_id, provider.organization_id, provider.trust_domain_id,
               provider.status
        INTO provider_tenant, provider_organization, provider_domain, provider_status
        FROM issuer_providers AS provider
        WHERE provider.id = NEW.issuer_provider_id FOR SHARE;
        IF NOT FOUND OR provider_status NOT IN ('registered', 'enabled')
           OR provider_domain <> NEW.trust_domain_id
           OR provider_tenant IS DISTINCT FROM NEW.tenant_id
           OR provider_organization IS DISTINCT FROM NEW.organization_id
           OR NEW.approved_at > observed_at
           OR NEW.expires_at <= observed_at THEN
            RAISE EXCEPTION 'private ACME DNS grant provider or expiry is invalid'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF TG_TABLE_NAME = 'private_acme_orders' THEN
        SELECT domain.tenant_id, domain.organization_id, domain.status
        INTO domain_tenant, domain_organization, domain_status
        FROM trust_domains AS domain WHERE domain.id = NEW.trust_domain_id FOR SHARE;
        IF NOT FOUND OR domain_status <> 'active'
           OR NEW.tenant_id IS DISTINCT FROM domain_tenant
           OR NEW.organization_id IS DISTINCT FROM domain_organization THEN
            RAISE EXCEPTION 'private ACME order trust-domain scope is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT account.tenant_id, account.organization_id, account.trust_domain_id, account.status
        INTO account_tenant, account_organization, account_domain, account_status
        FROM private_acme_accounts AS account WHERE account.id = NEW.account_id FOR SHARE;
        IF NOT FOUND OR account_status <> 'valid'
           OR account_domain <> NEW.trust_domain_id
           OR account_tenant IS DISTINCT FROM NEW.tenant_id
           OR account_organization IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION 'private ACME order account scope is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT profile.tenant_id, profile.organization_id, profile.trust_domain_id,
               profile.version, profile.profile_type, profile.status
        INTO profile_tenant, profile_organization, profile_domain,
             profile_version, profile_type, profile_status
        FROM certificate_profiles AS profile WHERE profile.id = NEW.profile_id FOR SHARE;
        IF NOT FOUND OR profile_status <> 'active' OR profile_type <> 'server'
           OR profile_domain <> NEW.trust_domain_id OR profile_version <> NEW.profile_version
           OR profile_tenant IS DISTINCT FROM NEW.tenant_id
           OR profile_organization IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION 'private ACME order profile scope is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT provider.tenant_id, provider.organization_id, provider.trust_domain_id,
               provider.status
        INTO provider_tenant, provider_organization, provider_domain, provider_status
        FROM issuer_providers AS provider
        WHERE provider.id = NEW.issuer_provider_id FOR SHARE;
        IF NOT FOUND OR provider_status NOT IN ('registered', 'enabled')
           OR provider_domain <> NEW.trust_domain_id
           OR provider_tenant IS DISTINCT FROM NEW.tenant_id
           OR provider_organization IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION 'private ACME order issuer scope is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT count(*), count(DISTINCT name_entry ->> 'dns_name'),
               count(DISTINCT name_entry ->> 'grant_id')
        INTO snapshot_count, unique_name_count, unique_grant_count
        FROM jsonb_array_elements(NEW.names_snapshot) AS name_entry;
        IF snapshot_count <> unique_name_count OR snapshot_count <> unique_grant_count THEN
            RAISE EXCEPTION 'private ACME order name snapshot contains duplicates'
                USING ERRCODE = '23514';
        END IF;
        IF EXISTS (
            SELECT 1
            FROM jsonb_array_elements(NEW.names_snapshot) AS name_entry
            WHERE CASE WHEN jsonb_typeof(name_entry) IS DISTINCT FROM 'object' THEN TRUE
                ELSE (SELECT count(*) FROM jsonb_object_keys(name_entry)) <> 2
                  OR jsonb_typeof(name_entry -> 'dns_name') IS DISTINCT FROM 'string'
                  OR jsonb_typeof(name_entry -> 'grant_id') IS DISTINCT FROM 'string'
                END
        ) THEN
            RAISE EXCEPTION 'private ACME order name snapshot shape is invalid'
                USING ERRCODE = '23514';
        END IF;

        SELECT min(grant_record.expires_at), count(*)
        INTO grant_expiry, grant_match_count
        FROM jsonb_array_elements(NEW.names_snapshot) AS name_entry
        INNER JOIN private_acme_dns_grants AS grant_record
            ON grant_record.id = name_entry ->> 'grant_id'
           AND grant_record.dns_name = name_entry ->> 'dns_name'
           AND grant_record.tenant_id IS NOT DISTINCT FROM NEW.tenant_id
           AND grant_record.organization_id IS NOT DISTINCT FROM NEW.organization_id
           AND grant_record.trust_domain_id = NEW.trust_domain_id
           AND grant_record.account_id = NEW.account_id
           AND grant_record.profile_id = NEW.profile_id
           AND grant_record.profile_version = NEW.profile_version
           AND grant_record.issuer_provider_id = NEW.issuer_provider_id
        WHERE grant_record.expires_at > observed_at;
        IF grant_match_count <> snapshot_count OR grant_expiry IS NULL
           OR NEW.expires_at <> grant_expiry THEN
            RAISE EXCEPTION 'private ACME order grant snapshot is invalid'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    SELECT * INTO order_row
    FROM private_acme_orders WHERE id = NEW.order_id FOR SHARE;
    IF NOT FOUND OR order_row.status <> 'pending'
       OR NEW.tenant_id IS DISTINCT FROM order_row.tenant_id
       OR NEW.organization_id IS DISTINCT FROM order_row.organization_id
       OR NEW.trust_domain_id <> order_row.trust_domain_id
       OR NEW.account_id <> order_row.account_id
       OR NEW.profile_id <> order_row.profile_id
       OR NEW.profile_version <> order_row.profile_version
       OR NEW.issuer_provider_id <> order_row.issuer_provider_id THEN
        RAISE EXCEPTION 'private ACME order-name scope is invalid'
            USING ERRCODE = '23514';
    END IF;

    SELECT * INTO grant_row
    FROM private_acme_dns_grants WHERE id = NEW.grant_id FOR SHARE;
    IF NOT FOUND OR grant_row.tenant_id IS DISTINCT FROM order_row.tenant_id
       OR grant_row.organization_id IS DISTINCT FROM order_row.organization_id
       OR grant_row.trust_domain_id <> order_row.trust_domain_id
       OR grant_row.account_id <> order_row.account_id
       OR grant_row.profile_id <> order_row.profile_id
       OR grant_row.profile_version <> order_row.profile_version
       OR grant_row.issuer_provider_id <> order_row.issuer_provider_id
       OR grant_row.dns_name <> NEW.dns_name
       OR grant_row.expires_at <= observed_at
       OR NEW.authorization_status <> 'pending'
       OR NEW.expires_at <> order_row.expires_at THEN
        RAISE EXCEPTION 'private ACME order-name grant binding is invalid'
            USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM jsonb_array_elements(order_row.names_snapshot) AS name_entry
        WHERE name_entry ->> 'dns_name' = NEW.dns_name
          AND name_entry ->> 'grant_id' = NEW.grant_id
    ) THEN
        RAISE EXCEPTION 'private ACME order-name is outside its frozen snapshot'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_private_acme_dns_grants_state ON private_acme_dns_grants;
CREATE TRIGGER trg_private_acme_dns_grants_state
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_dns_grants
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_order_state_scope();
DROP TRIGGER IF EXISTS trg_private_acme_orders_state ON private_acme_orders;
CREATE TRIGGER trg_private_acme_orders_state
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_orders
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_order_state_scope();
DROP TRIGGER IF EXISTS trg_private_acme_order_names_state ON private_acme_order_names;
CREATE TRIGGER trg_private_acme_order_names_state
BEFORE INSERT OR UPDATE OR DELETE ON private_acme_order_names
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_order_state_scope();

DO $migration$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'private_acme_dns_grants', 'private_acme_orders', 'private_acme_order_names'
    ] LOOP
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
