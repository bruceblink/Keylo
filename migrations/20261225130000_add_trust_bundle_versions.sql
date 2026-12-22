-- Persist versioned trust-bundle metadata without storing certificate material.
--
-- A row records a verified bundle publication candidate. It does not load a
-- RootCertStore, establish CA trust, or distribute revocation state. Platform
-- rows use the explicit Global scope (NULL organization_id/tenant_id); scoped
-- rows are pinned to one Organization/Tenant pair and protected by Tenant RLS.

CREATE TABLE IF NOT EXISTS trust_bundle_versions (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT,
    organization_id     TEXT,
    trust_domain        TEXT NOT NULL,
    version             BIGINT NOT NULL,
    bundle_sha256       TEXT NOT NULL,
    certificate_count   INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'staged',
    not_before          TIMESTAMP NOT NULL,
    not_after           TIMESTAMP NOT NULL,
    activated_at        TIMESTAMP,
    retired_at          TIMESTAMP,
    revoked_at          TIMESTAMP,
    revoke_reason       TEXT,
    created_at          TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT trust_bundle_versions_scope_check
        CHECK ((organization_id IS NULL) = (tenant_id IS NULL)),
    CONSTRAINT trust_bundle_versions_trust_domain_check
        CHECK (trust_domain ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
    CONSTRAINT trust_bundle_versions_version_check
        CHECK (version > 0),
    CONSTRAINT trust_bundle_versions_fingerprint_check
        CHECK (bundle_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT trust_bundle_versions_certificate_count_check
        CHECK (certificate_count >= 0),
    CONSTRAINT trust_bundle_versions_status_check
        CHECK (status IN ('staged', 'active', 'retired', 'revoked')),
    CONSTRAINT trust_bundle_versions_validity_check
        CHECK (not_after > not_before),
    CONSTRAINT trust_bundle_versions_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT
);

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_scope_check'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions ADD CONSTRAINT trust_bundle_versions_scope_check
            CHECK ((organization_id IS NULL) = (tenant_id IS NULL));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_trust_domain_check'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions ADD CONSTRAINT trust_bundle_versions_trust_domain_check
            CHECK (trust_domain ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_version_check'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions ADD CONSTRAINT trust_bundle_versions_version_check
            CHECK (version > 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_fingerprint_check'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions ADD CONSTRAINT trust_bundle_versions_fingerprint_check
            CHECK (bundle_sha256 ~ '^[0-9a-f]{64}$');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_certificate_count_check'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions ADD CONSTRAINT trust_bundle_versions_certificate_count_check
            CHECK (certificate_count >= 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_status_check'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions ADD CONSTRAINT trust_bundle_versions_status_check
            CHECK (status IN ('staged', 'active', 'retired', 'revoked'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_validity_check'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions ADD CONSTRAINT trust_bundle_versions_validity_check
            CHECK (not_after > not_before);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'trust_bundle_versions_organization_tenant_fkey'
          AND conrelid = 'trust_bundle_versions'::regclass
    ) THEN
        ALTER TABLE trust_bundle_versions
            ADD CONSTRAINT trust_bundle_versions_organization_tenant_fkey
            FOREIGN KEY (organization_id, tenant_id)
            REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT;
    END IF;
END
$migration$;

CREATE UNIQUE INDEX IF NOT EXISTS trust_bundle_versions_scope_version_unique
    ON trust_bundle_versions (
        COALESCE(tenant_id, ''), COALESCE(organization_id, ''), trust_domain, version
    );
CREATE UNIQUE INDEX IF NOT EXISTS trust_bundle_versions_scope_fingerprint_unique
    ON trust_bundle_versions (
        COALESCE(tenant_id, ''), COALESCE(organization_id, ''), trust_domain, bundle_sha256
    );
CREATE INDEX IF NOT EXISTS idx_trust_bundle_versions_scope_status
    ON trust_bundle_versions (tenant_id, organization_id, trust_domain, status, version DESC);

CREATE OR REPLACE FUNCTION enforce_trust_bundle_version_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    expected_tenant_id TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'trust bundle versions are immutable and cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.organization_id IS NULL THEN
            IF NEW.tenant_id IS NOT NULL THEN
                RAISE EXCEPTION 'platform trust bundle cannot carry Tenant scope'
                    USING ERRCODE = '23514';
            END IF;
        ELSE
            SELECT organization.tenant_id
            INTO expected_tenant_id
            FROM organizations AS organization
            WHERE organization.id = NEW.organization_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'trust bundle organization does not exist'
                    USING ERRCODE = '23503';
            END IF;
            IF NEW.tenant_id IS NULL THEN
                NEW.tenant_id := expected_tenant_id;
            ELSIF NEW.tenant_id IS DISTINCT FROM expected_tenant_id THEN
                RAISE EXCEPTION 'trust bundle organization and Tenant scopes do not match'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
        IF NEW.status <> 'staged' THEN
            RAISE EXCEPTION 'new trust bundle versions must start staged'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.activated_at IS NOT NULL OR NEW.retired_at IS NOT NULL
           OR NEW.revoked_at IS NOT NULL OR NEW.revoke_reason IS NOT NULL THEN
            RAISE EXCEPTION 'staged trust bundle cannot carry lifecycle timestamps'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR NEW.trust_domain IS DISTINCT FROM OLD.trust_domain
       OR NEW.version IS DISTINCT FROM OLD.version
       OR NEW.bundle_sha256 IS DISTINCT FROM OLD.bundle_sha256
       OR NEW.certificate_count IS DISTINCT FROM OLD.certificate_count
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.not_after IS DISTINCT FROM OLD.not_after THEN
        RAISE EXCEPTION 'trust bundle identity and validity are immutable'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.status = 'staged' AND NEW.status NOT IN ('staged', 'active', 'retired', 'revoked')
       OR OLD.status = 'active' AND NEW.status NOT IN ('active', 'retired', 'revoked')
       OR OLD.status = 'retired' AND NEW.status NOT IN ('retired', 'revoked')
       OR OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
        RAISE EXCEPTION 'invalid trust bundle status transition: % -> %', OLD.status, NEW.status
            USING ERRCODE = '23514';
    END IF;

    IF NEW.status <> OLD.status THEN
        IF NEW.status = 'active' THEN
            NEW.activated_at := COALESCE(OLD.activated_at, NOW());
            NEW.retired_at := OLD.retired_at;
            NEW.revoked_at := OLD.revoked_at;
            NEW.revoke_reason := OLD.revoke_reason;
        ELSIF NEW.status = 'retired' THEN
            NEW.activated_at := OLD.activated_at;
            NEW.retired_at := COALESCE(OLD.retired_at, NOW());
            NEW.revoked_at := OLD.revoked_at;
            NEW.revoke_reason := OLD.revoke_reason;
        ELSIF NEW.status = 'revoked' THEN
            NEW.activated_at := OLD.activated_at;
            NEW.retired_at := OLD.retired_at;
            NEW.revoked_at := COALESCE(OLD.revoked_at, NOW());
            NEW.revoke_reason := COALESCE(NEW.revoke_reason, OLD.revoke_reason);
        END IF;
    ELSE
        IF NEW.activated_at IS DISTINCT FROM OLD.activated_at
           OR NEW.retired_at IS DISTINCT FROM OLD.retired_at
           OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
           OR NEW.revoke_reason IS DISTINCT FROM OLD.revoke_reason THEN
            RAISE EXCEPTION 'trust bundle lifecycle metadata is managed by status transitions'
                USING ERRCODE = '55000';
        END IF;
    END IF;
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_trust_bundle_version_lifecycle ON trust_bundle_versions;
CREATE TRIGGER trg_trust_bundle_version_lifecycle
BEFORE INSERT OR UPDATE OR DELETE ON trust_bundle_versions
FOR EACH ROW EXECUTE FUNCTION enforce_trust_bundle_version_lifecycle();

ALTER TABLE public.trust_bundle_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.trust_bundle_versions FORCE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_policy AS policy
        INNER JOIN pg_class AS class ON class.oid = policy.polrelid
        INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
        WHERE namespace.nspname = 'public'
          AND class.relname = 'trust_bundle_versions'
          AND policy.polname = 'keylo_scope_isolation'
    ) THEN
        CREATE POLICY keylo_scope_isolation ON public.trust_bundle_versions
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END
$migration$;
