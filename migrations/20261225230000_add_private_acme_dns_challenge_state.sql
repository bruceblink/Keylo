-- Persist one DNS-01 token and a bounded, recoverable validation claim per order name.
-- No account private key, signed request, or DNS response body is stored.

CREATE TABLE IF NOT EXISTS private_acme_dns_challenges (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    order_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    profile_version BIGINT NOT NULL,
    issuer_provider_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    dns_name TEXT NOT NULL,
    token TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempt_count SMALLINT NOT NULL DEFAULT 0,
    claim_generation BIGINT NOT NULL DEFAULT 0,
    claim_expires_at TIMESTAMP,
    last_error_code TEXT,
    validated_at TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    CONSTRAINT private_acme_dns_challenges_scope_check
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT private_acme_dns_challenges_version_check CHECK (profile_version > 0),
    CONSTRAINT private_acme_dns_challenges_name_check
        CHECK (private_acme_dns_name_is_canonical(dns_name)),
    CONSTRAINT private_acme_dns_challenges_token_check
        CHECK (token ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT private_acme_dns_challenges_status_check
        CHECK (status IN ('pending', 'processing', 'valid', 'invalid')),
    CONSTRAINT private_acme_dns_challenges_attempts_check
        CHECK (attempt_count BETWEEN 0 AND 5 AND claim_generation >= 0),
    CONSTRAINT private_acme_dns_challenges_claim_check
        CHECK ((status = 'processing') = (claim_expires_at IS NOT NULL)),
    CONSTRAINT private_acme_dns_challenges_error_check
        CHECK (last_error_code IS NULL OR last_error_code IN (
            'resolver_unavailable', 'txt_mismatch', 'attempts_exhausted', 'expired'
        )),
    CONSTRAINT private_acme_dns_challenges_validated_check
        CHECK ((status = 'valid') = (validated_at IS NOT NULL)),
    CONSTRAINT private_acme_dns_challenges_expiry_check CHECK (expires_at > created_at),
    CONSTRAINT private_acme_dns_challenges_order_name_unique UNIQUE (order_id, dns_name),
    CONSTRAINT private_acme_dns_challenges_token_unique UNIQUE (token),
    CONSTRAINT private_acme_dns_challenges_order_name_fkey
        FOREIGN KEY (order_id, dns_name)
        REFERENCES private_acme_order_names (order_id, dns_name) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_challenges_grant_fkey
        FOREIGN KEY (grant_id) REFERENCES private_acme_dns_grants (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_challenges_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_challenges_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_challenges_account_fkey
        FOREIGN KEY (account_id) REFERENCES private_acme_accounts (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_challenges_profile_fkey
        FOREIGN KEY (profile_id) REFERENCES certificate_profiles (id) ON DELETE RESTRICT,
    CONSTRAINT private_acme_dns_challenges_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS private_acme_dns_challenges_claim_idx
    ON private_acme_dns_challenges (trust_domain_id, status, claim_expires_at, expires_at);
CREATE INDEX IF NOT EXISTS private_acme_dns_challenges_account_idx
    ON private_acme_dns_challenges (trust_domain_id, account_id, order_id);

CREATE OR REPLACE FUNCTION validate_private_acme_dns_challenge_binding(
    challenge_row private_acme_dns_challenges,
    observed_at TIMESTAMP
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    order_row private_acme_orders%ROWTYPE;
    name_row private_acme_order_names%ROWTYPE;
    grant_row private_acme_dns_grants%ROWTYPE;
    domain_status TEXT;
    account_status TEXT;
    profile_status TEXT;
    profile_type TEXT;
    profile_version BIGINT;
    provider_status TEXT;
BEGIN
    SELECT * INTO order_row FROM private_acme_orders AS order_record
    WHERE order_record.id = challenge_row.order_id FOR SHARE;
    SELECT * INTO name_row FROM private_acme_order_names AS order_name
    WHERE order_name.order_id = challenge_row.order_id
      AND order_name.dns_name = challenge_row.dns_name FOR SHARE;
    SELECT * INTO grant_row FROM private_acme_dns_grants AS grant_record
    WHERE grant_record.id = challenge_row.grant_id FOR SHARE;
    IF NOT FOUND OR order_row.id IS NULL OR name_row.order_id IS NULL
       OR grant_row.id IS NULL OR order_row.status <> 'pending'
       OR order_row.expires_at <= observed_at
       OR name_row.authorization_status <> 'pending'
       OR name_row.tenant_id IS DISTINCT FROM challenge_row.tenant_id
       OR name_row.organization_id IS DISTINCT FROM challenge_row.organization_id
       OR name_row.trust_domain_id <> challenge_row.trust_domain_id
       OR name_row.account_id <> challenge_row.account_id
       OR name_row.profile_id <> challenge_row.profile_id
       OR name_row.profile_version <> challenge_row.profile_version
       OR name_row.issuer_provider_id <> challenge_row.issuer_provider_id
       OR name_row.grant_id <> challenge_row.grant_id
       OR name_row.dns_name <> challenge_row.dns_name
       OR name_row.expires_at <> challenge_row.expires_at THEN
        RAISE EXCEPTION 'private ACME DNS challenge order binding is invalid'
            USING ERRCODE = '23514';
    END IF;
    IF order_row.tenant_id IS DISTINCT FROM challenge_row.tenant_id
       OR order_row.organization_id IS DISTINCT FROM challenge_row.organization_id
       OR order_row.trust_domain_id <> challenge_row.trust_domain_id
       OR order_row.account_id <> challenge_row.account_id
       OR order_row.profile_id <> challenge_row.profile_id
       OR order_row.profile_version <> challenge_row.profile_version
       OR order_row.issuer_provider_id <> challenge_row.issuer_provider_id
       OR order_row.expires_at <> challenge_row.expires_at THEN
        RAISE EXCEPTION 'private ACME DNS challenge order scope is invalid'
            USING ERRCODE = '23514';
    END IF;
    IF grant_row.tenant_id IS DISTINCT FROM challenge_row.tenant_id
       OR grant_row.organization_id IS DISTINCT FROM challenge_row.organization_id
       OR grant_row.trust_domain_id <> challenge_row.trust_domain_id
       OR grant_row.account_id <> challenge_row.account_id
       OR grant_row.profile_id <> challenge_row.profile_id
       OR grant_row.profile_version <> challenge_row.profile_version
       OR grant_row.issuer_provider_id <> challenge_row.issuer_provider_id
       OR grant_row.dns_name <> challenge_row.dns_name
       OR grant_row.expires_at <= observed_at THEN
        RAISE EXCEPTION 'private ACME DNS challenge grant is no longer active'
            USING ERRCODE = '23514';
    END IF;

    SELECT status INTO domain_status FROM trust_domains
    WHERE id = challenge_row.trust_domain_id FOR SHARE;
    SELECT status INTO account_status FROM private_acme_accounts
    WHERE id = challenge_row.account_id FOR SHARE;
    SELECT profile.status, profile.profile_type, profile.version
    INTO profile_status, profile_type, profile_version
    FROM certificate_profiles AS profile
    WHERE profile.id = challenge_row.profile_id FOR SHARE;
    SELECT status INTO provider_status FROM issuer_providers
    WHERE id = challenge_row.issuer_provider_id FOR SHARE;
    IF domain_status IS DISTINCT FROM 'active'
       OR account_status IS DISTINCT FROM 'valid'
       OR profile_status IS DISTINCT FROM 'active'
       OR profile_type IS DISTINCT FROM 'server'
       OR profile_version <> challenge_row.profile_version
       OR provider_status IS NULL
       OR provider_status NOT IN ('registered', 'enabled') THEN
        RAISE EXCEPTION 'private ACME DNS challenge parent is not active'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION enforce_private_acme_dns_challenge_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
BEGIN
    IF NEW.status <> 'pending' OR NEW.attempt_count <> 0
       OR NEW.claim_generation <> 0 OR NEW.claim_expires_at IS NOT NULL
       OR NEW.last_error_code IS NOT NULL OR NEW.validated_at IS NOT NULL
       OR NEW.created_at > observed_at OR NEW.expires_at <= observed_at THEN
        RAISE EXCEPTION 'private ACME DNS challenge initial state is invalid'
            USING ERRCODE = '23514';
    END IF;
    PERFORM validate_private_acme_dns_challenge_binding(NEW, observed_at);
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION enforce_private_acme_dns_challenge_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    observed_at TIMESTAMP := clock_timestamp() AT TIME ZONE 'UTC';
    claim_started BOOLEAN;
BEGIN
    IF (to_jsonb(NEW) - 'status' - 'attempt_count' - 'claim_generation'
        - 'claim_expires_at' - 'last_error_code' - 'validated_at' - 'updated_at')
       IS DISTINCT FROM
       (to_jsonb(OLD) - 'status' - 'attempt_count' - 'claim_generation'
        - 'claim_expires_at' - 'last_error_code' - 'validated_at' - 'updated_at') THEN
        RAISE EXCEPTION 'private ACME DNS challenge binding is immutable'
            USING ERRCODE = '55000';
    END IF;
    claim_started := NEW.status = 'processing'
        AND NEW.attempt_count = OLD.attempt_count + 1
        AND NEW.claim_generation = OLD.claim_generation + 1
        AND NEW.claim_expires_at > observed_at
        AND NEW.claim_expires_at <= observed_at + INTERVAL '60 seconds'
        AND NEW.last_error_code IS NULL AND NEW.validated_at IS NULL
        AND NEW.attempt_count <= 5
        AND ((OLD.status = 'pending') OR
             (OLD.status = 'processing' AND OLD.claim_expires_at <= observed_at));
    IF claim_started THEN
        PERFORM validate_private_acme_dns_challenge_binding(NEW, observed_at);
    ELSIF OLD.status = 'processing' AND NEW.status = 'pending'
          AND OLD.claim_expires_at > observed_at
          AND OLD.attempt_count < 5
          AND NEW.attempt_count = OLD.attempt_count
          AND NEW.claim_generation = OLD.claim_generation
          AND NEW.claim_expires_at IS NULL
          AND NEW.last_error_code = 'resolver_unavailable'
          AND NEW.validated_at IS NULL THEN
        NULL;
    ELSIF OLD.status = 'processing' AND NEW.status = 'valid'
          AND OLD.claim_expires_at > observed_at
          AND NEW.attempt_count = OLD.attempt_count
          AND NEW.claim_generation = OLD.claim_generation
          AND NEW.claim_expires_at IS NULL
          AND NEW.last_error_code IS NULL
          AND NEW.validated_at IS NOT NULL THEN
        PERFORM validate_private_acme_dns_challenge_binding(NEW, observed_at);
    ELSIF OLD.status = 'processing' AND NEW.status = 'invalid'
          AND NEW.attempt_count = OLD.attempt_count
          AND NEW.claim_generation = OLD.claim_generation
          AND NEW.claim_expires_at IS NULL AND NEW.validated_at IS NULL
          AND ((NEW.last_error_code = 'txt_mismatch'
                AND OLD.claim_expires_at > observed_at AND NEW.expires_at > observed_at)
            OR (NEW.last_error_code = 'attempts_exhausted'
                AND NEW.attempt_count = 5)
            OR (NEW.last_error_code = 'expired' AND NEW.expires_at <= observed_at)) THEN
        NULL;
    ELSIF OLD.status = 'pending' AND NEW.status = 'invalid'
          AND NEW.attempt_count = OLD.attempt_count
          AND NEW.claim_generation = OLD.claim_generation
          AND NEW.claim_expires_at IS NULL AND NEW.validated_at IS NULL
          AND ((NEW.last_error_code = 'expired' AND NEW.expires_at <= observed_at)
            OR (NEW.last_error_code = 'attempts_exhausted'
                AND NEW.attempt_count = 5 AND NEW.expires_at > observed_at)) THEN
        NULL;
    ELSE
        RAISE EXCEPTION 'private ACME DNS challenge transition is invalid'
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := observed_at;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_private_acme_dns_challenges_insert ON private_acme_dns_challenges;
CREATE TRIGGER trg_private_acme_dns_challenges_insert
BEFORE INSERT ON private_acme_dns_challenges
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_dns_challenge_insert();
DROP TRIGGER IF EXISTS trg_private_acme_dns_challenges_transition ON private_acme_dns_challenges;
CREATE TRIGGER trg_private_acme_dns_challenges_transition
BEFORE UPDATE ON private_acme_dns_challenges
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_dns_challenge_transition();
DROP TRIGGER IF EXISTS trg_private_acme_dns_challenges_delete ON private_acme_dns_challenges;
CREATE TRIGGER trg_private_acme_dns_challenges_delete
BEFORE DELETE ON private_acme_dns_challenges
FOR EACH ROW EXECUTE FUNCTION enforce_private_acme_order_state_scope();

DO $migration$
BEGIN
    ALTER TABLE public.private_acme_dns_challenges ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.private_acme_dns_challenges FORCE ROW LEVEL SECURITY;
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy AS policy
        JOIN pg_class AS class ON class.oid = policy.polrelid
        JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'private_acme_dns_challenges'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.private_acme_dns_challenges
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
