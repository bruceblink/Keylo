-- T4.1 private CA control-plane metadata.
-- This migration stores identity, policy, order and revocation records only.
-- It never stores PEM, private keys, CSR bodies or signer credentials.

CREATE TABLE IF NOT EXISTS trust_domains (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT trust_domains_scope_check CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT trust_domains_name_check CHECK (name ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
    CONSTRAINT trust_domains_status_check CHECK (status IN ('active', 'disabled', 'retired')),
    CONSTRAINT trust_domains_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS certificate_profiles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version BIGINT NOT NULL,
    profile_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT certificate_profiles_scope_check CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT certificate_profiles_version_check CHECK (version > 0),
    CONSTRAINT certificate_profiles_type_check CHECK (profile_type IN ('server', 'client', 'machine', 'intermediate')),
    CONSTRAINT certificate_profiles_status_check CHECK (status IN ('draft', 'active', 'retired', 'revoked')),
    CONSTRAINT certificate_profiles_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT certificate_profiles_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS issuer_providers (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    name TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'registered',
    endpoint TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT issuer_providers_scope_check CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT issuer_providers_type_check CHECK (provider_type IN ('external', 'synthetic')),
    CONSTRAINT issuer_providers_status_check CHECK (status IN ('registered', 'enabled', 'disabled', 'retired')),
    CONSTRAINT issuer_providers_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT issuer_providers_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS certificate_enrollments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    trust_domain_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    issuer_provider_id TEXT,
    subject TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT certificate_enrollments_scope_check CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT certificate_enrollments_subject_check CHECK (length(btrim(subject)) BETWEEN 1 AND 512),
    CONSTRAINT certificate_enrollments_idempotency_check CHECK (length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    CONSTRAINT certificate_enrollments_status_check
        CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled', 'completed')),
    CONSTRAINT certificate_enrollments_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT certificate_enrollments_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT certificate_enrollments_profile_fkey
        FOREIGN KEY (profile_id) REFERENCES certificate_profiles (id) ON DELETE RESTRICT,
    CONSTRAINT certificate_enrollments_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS certificate_orders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    enrollment_id TEXT NOT NULL,
    trust_domain_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    issuer_provider_id TEXT,
    request_digest TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT certificate_orders_scope_check CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT certificate_orders_digest_check CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT certificate_orders_idempotency_check CHECK (length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    CONSTRAINT certificate_orders_status_check
        CHECK (status IN ('pending', 'processing', 'issued', 'failed', 'cancelled')),
    CONSTRAINT certificate_orders_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT certificate_orders_enrollment_fkey
        FOREIGN KEY (enrollment_id) REFERENCES certificate_enrollments (id) ON DELETE RESTRICT,
    CONSTRAINT certificate_orders_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT certificate_orders_profile_fkey
        FOREIGN KEY (profile_id) REFERENCES certificate_profiles (id) ON DELETE RESTRICT,
    CONSTRAINT certificate_orders_provider_fkey
        FOREIGN KEY (issuer_provider_id) REFERENCES issuer_providers (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS issued_certificates (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    order_id TEXT NOT NULL,
    trust_domain_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    serial_number TEXT NOT NULL,
    certificate_sha256 TEXT NOT NULL,
    subject TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'issued',
    not_before TIMESTAMP NOT NULL,
    not_after TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT issued_certificates_scope_check CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT issued_certificates_serial_check CHECK (length(btrim(serial_number)) BETWEEN 1 AND 255),
    CONSTRAINT issued_certificates_fingerprint_check CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT issued_certificates_status_check
        CHECK (status IN ('issued', 'revoked', 'expired', 'superseded')),
    CONSTRAINT issued_certificates_validity_check CHECK (not_after > not_before),
    CONSTRAINT issued_certificates_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT issued_certificates_order_fkey
        FOREIGN KEY (order_id) REFERENCES certificate_orders (id) ON DELETE RESTRICT,
    CONSTRAINT issued_certificates_domain_fkey
        FOREIGN KEY (trust_domain_id) REFERENCES trust_domains (id) ON DELETE RESTRICT,
    CONSTRAINT issued_certificates_profile_fkey
        FOREIGN KEY (profile_id) REFERENCES certificate_profiles (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS certificate_revocations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    organization_id TEXT,
    certificate_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at TIMESTAMP NOT NULL DEFAULT NOW(),
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    CONSTRAINT certificate_revocations_scope_check CHECK ((tenant_id IS NULL) = (organization_id IS NULL)),
    CONSTRAINT certificate_revocations_reason_check CHECK (length(btrim(reason)) BETWEEN 1 AND 2048),
    CONSTRAINT certificate_revocations_organization_tenant_fkey
        FOREIGN KEY (organization_id, tenant_id)
        REFERENCES organizations (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT certificate_revocations_certificate_fkey
        FOREIGN KEY (certificate_id) REFERENCES issued_certificates (id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS trust_domains_scope_name_unique
    ON trust_domains (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), name);
CREATE UNIQUE INDEX IF NOT EXISTS certificate_profiles_scope_version_unique
    ON certificate_profiles (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), trust_domain_id, name, version);
CREATE UNIQUE INDEX IF NOT EXISTS issuer_providers_scope_name_unique
    ON issuer_providers (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), trust_domain_id, name);
CREATE UNIQUE INDEX IF NOT EXISTS certificate_enrollments_scope_idempotency_unique
    ON certificate_enrollments (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), idempotency_key);
CREATE UNIQUE INDEX IF NOT EXISTS certificate_orders_scope_idempotency_unique
    ON certificate_orders (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), idempotency_key);
CREATE UNIQUE INDEX IF NOT EXISTS issued_certificates_scope_serial_unique
    ON issued_certificates (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), serial_number);
CREATE UNIQUE INDEX IF NOT EXISTS issued_certificates_scope_fingerprint_unique
    ON issued_certificates (COALESCE(tenant_id, ''), COALESCE(organization_id, ''), certificate_sha256);
CREATE UNIQUE INDEX IF NOT EXISTS certificate_revocations_certificate_unique
    ON certificate_revocations (certificate_id);

CREATE OR REPLACE FUNCTION enforce_private_ca_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    parent_tenant TEXT;
    parent_organization TEXT;
    parent_status TEXT;
    tenant_status TEXT;
    old_values JSONB;
    new_values JSONB;
    old_status TEXT;
    new_status TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'private CA records are immutable and cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF TG_TABLE_NAME = 'trust_domains' AND NEW.organization_id IS NOT NULL THEN
            SELECT organization.tenant_id, organization.status, tenant.status
            INTO parent_tenant, parent_status, tenant_status
            FROM organizations AS organization
            INNER JOIN tenants AS tenant ON tenant.id = organization.tenant_id
            WHERE organization.id = NEW.organization_id;
            IF NOT FOUND OR parent_status <> 'active' OR tenant_status <> 'active'
               OR NEW.status <> 'active' THEN
                RAISE EXCEPTION 'private CA organization must be active'
                    USING ERRCODE = '23514';
            END IF;
            NEW.tenant_id := parent_tenant;
        ELSIF TG_TABLE_NAME = 'certificate_profiles' THEN
            SELECT tenant_id, organization_id, status
            INTO parent_tenant, parent_organization, parent_status
            FROM trust_domains WHERE id = NEW.trust_domain_id;
            IF NOT FOUND OR parent_status <> 'active'
               OR NEW.tenant_id IS DISTINCT FROM parent_tenant
               OR NEW.organization_id IS DISTINCT FROM parent_organization THEN
                RAISE EXCEPTION 'certificate profile trust-domain scope is invalid'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF TG_TABLE_NAME = 'issuer_providers' THEN
            SELECT tenant_id, organization_id, status
            INTO parent_tenant, parent_organization, parent_status
            FROM trust_domains WHERE id = NEW.trust_domain_id;
            IF NOT FOUND OR parent_status <> 'active'
               OR NEW.tenant_id IS DISTINCT FROM parent_tenant
               OR NEW.organization_id IS DISTINCT FROM parent_organization THEN
                RAISE EXCEPTION 'issuer provider trust-domain scope is invalid'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF TG_TABLE_NAME = 'certificate_enrollments' THEN
            SELECT profile.tenant_id, profile.organization_id, domain.status
            INTO parent_tenant, parent_organization, parent_status
            FROM certificate_profiles AS profile
            INNER JOIN trust_domains AS domain ON domain.id = profile.trust_domain_id
            WHERE profile.id = NEW.profile_id
              AND profile.trust_domain_id = NEW.trust_domain_id
              AND profile.status = 'active';
            IF NOT FOUND OR parent_status <> 'active'
               OR NEW.tenant_id IS DISTINCT FROM parent_tenant
               OR NEW.organization_id IS DISTINCT FROM parent_organization THEN
                RAISE EXCEPTION 'certificate enrollment scope or profile is invalid'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.issuer_provider_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM issuer_providers AS provider
                WHERE provider.id = NEW.issuer_provider_id
                  AND provider.trust_domain_id = NEW.trust_domain_id
                  AND provider.tenant_id IS NOT DISTINCT FROM NEW.tenant_id
                  AND provider.organization_id IS NOT DISTINCT FROM NEW.organization_id
                  AND provider.status IN ('registered', 'enabled')
            ) THEN
                RAISE EXCEPTION 'certificate enrollment issuer provider is invalid'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF TG_TABLE_NAME = 'certificate_orders' THEN
            SELECT enrollment.tenant_id, enrollment.organization_id, enrollment.status
            INTO parent_tenant, parent_organization, parent_status
            FROM certificate_enrollments AS enrollment
            WHERE enrollment.id = NEW.enrollment_id
              AND enrollment.trust_domain_id = NEW.trust_domain_id
              AND enrollment.profile_id = NEW.profile_id
              AND enrollment.status IN ('pending', 'approved');
            IF NOT FOUND OR NEW.tenant_id IS DISTINCT FROM parent_tenant
               OR NEW.organization_id IS DISTINCT FROM parent_organization THEN
                RAISE EXCEPTION 'certificate order enrollment scope is invalid'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF TG_TABLE_NAME = 'issued_certificates' THEN
            SELECT order_row.tenant_id, order_row.organization_id, order_row.status
            INTO parent_tenant, parent_organization, parent_status
            FROM certificate_orders AS order_row
            WHERE order_row.id = NEW.order_id
              AND order_row.trust_domain_id = NEW.trust_domain_id
              AND order_row.profile_id = NEW.profile_id
              AND order_row.status = 'issued';
            IF NOT FOUND OR NEW.tenant_id IS DISTINCT FROM parent_tenant
               OR NEW.organization_id IS DISTINCT FROM parent_organization THEN
                RAISE EXCEPTION 'issued certificate order scope is invalid'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF TG_TABLE_NAME = 'certificate_revocations' THEN
            SELECT certificate.tenant_id, certificate.organization_id
            INTO parent_tenant, parent_organization
            FROM issued_certificates AS certificate
            WHERE certificate.id = NEW.certificate_id;
            IF NOT FOUND OR NEW.tenant_id IS DISTINCT FROM parent_tenant
               OR NEW.organization_id IS DISTINCT FROM parent_organization THEN
                RAISE EXCEPTION 'certificate revocation scope is invalid'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
        IF TG_TABLE_NAME <> 'certificate_revocations' THEN
            NEW.updated_at := COALESCE(NEW.updated_at, NOW());
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        old_values := to_jsonb(OLD);
        new_values := to_jsonb(NEW);
        old_status := old_values ->> 'status';
        new_status := new_values ->> 'status';
        IF TG_TABLE_NAME = 'trust_domains' AND (
            new_values ->> 'id' IS DISTINCT FROM old_values ->> 'id'
            OR new_values ->> 'tenant_id' IS DISTINCT FROM old_values ->> 'tenant_id'
            OR new_values ->> 'organization_id' IS DISTINCT FROM old_values ->> 'organization_id'
            OR new_values ->> 'name' IS DISTINCT FROM old_values ->> 'name'
        ) THEN
            RAISE EXCEPTION 'trust-domain identity is immutable' USING ERRCODE = '55000';
        ELSIF TG_TABLE_NAME = 'certificate_profiles' AND (
            new_values ->> 'id' IS DISTINCT FROM old_values ->> 'id'
            OR new_values ->> 'tenant_id' IS DISTINCT FROM old_values ->> 'tenant_id'
            OR new_values ->> 'organization_id' IS DISTINCT FROM old_values ->> 'organization_id'
            OR new_values ->> 'trust_domain_id' IS DISTINCT FROM old_values ->> 'trust_domain_id'
            OR new_values ->> 'name' IS DISTINCT FROM old_values ->> 'name'
            OR new_values ->> 'version' IS DISTINCT FROM old_values ->> 'version'
            OR new_values ->> 'profile_type' IS DISTINCT FROM old_values ->> 'profile_type'
        ) THEN
            RAISE EXCEPTION 'certificate-profile identity is immutable' USING ERRCODE = '55000';
        ELSIF TG_TABLE_NAME = 'issuer_providers' AND (
            new_values ->> 'id' IS DISTINCT FROM old_values ->> 'id'
            OR new_values ->> 'tenant_id' IS DISTINCT FROM old_values ->> 'tenant_id'
            OR new_values ->> 'organization_id' IS DISTINCT FROM old_values ->> 'organization_id'
            OR new_values ->> 'trust_domain_id' IS DISTINCT FROM old_values ->> 'trust_domain_id'
            OR new_values ->> 'name' IS DISTINCT FROM old_values ->> 'name'
            OR new_values ->> 'provider_type' IS DISTINCT FROM old_values ->> 'provider_type'
        ) THEN
            RAISE EXCEPTION 'issuer-provider identity is immutable' USING ERRCODE = '55000';
        ELSIF TG_TABLE_NAME = 'certificate_enrollments' AND (
            new_values ->> 'id' IS DISTINCT FROM old_values ->> 'id'
            OR new_values ->> 'tenant_id' IS DISTINCT FROM old_values ->> 'tenant_id'
            OR new_values ->> 'organization_id' IS DISTINCT FROM old_values ->> 'organization_id'
            OR new_values ->> 'trust_domain_id' IS DISTINCT FROM old_values ->> 'trust_domain_id'
            OR new_values ->> 'profile_id' IS DISTINCT FROM old_values ->> 'profile_id'
            OR new_values ->> 'issuer_provider_id' IS DISTINCT FROM old_values ->> 'issuer_provider_id'
            OR new_values ->> 'subject' IS DISTINCT FROM old_values ->> 'subject'
            OR new_values ->> 'idempotency_key' IS DISTINCT FROM old_values ->> 'idempotency_key'
        ) THEN
            RAISE EXCEPTION 'certificate-enrollment identity is immutable' USING ERRCODE = '55000';
        ELSIF TG_TABLE_NAME = 'certificate_orders' AND (
            new_values ->> 'id' IS DISTINCT FROM old_values ->> 'id'
            OR new_values ->> 'tenant_id' IS DISTINCT FROM old_values ->> 'tenant_id'
            OR new_values ->> 'organization_id' IS DISTINCT FROM old_values ->> 'organization_id'
            OR new_values ->> 'enrollment_id' IS DISTINCT FROM old_values ->> 'enrollment_id'
            OR new_values ->> 'trust_domain_id' IS DISTINCT FROM old_values ->> 'trust_domain_id'
            OR new_values ->> 'profile_id' IS DISTINCT FROM old_values ->> 'profile_id'
            OR new_values ->> 'issuer_provider_id' IS DISTINCT FROM old_values ->> 'issuer_provider_id'
            OR new_values ->> 'request_digest' IS DISTINCT FROM old_values ->> 'request_digest'
            OR new_values ->> 'idempotency_key' IS DISTINCT FROM old_values ->> 'idempotency_key'
        ) THEN
            RAISE EXCEPTION 'certificate-order identity is immutable' USING ERRCODE = '55000';
        ELSIF TG_TABLE_NAME = 'issued_certificates' AND (
            new_values ->> 'id' IS DISTINCT FROM old_values ->> 'id'
            OR new_values ->> 'tenant_id' IS DISTINCT FROM old_values ->> 'tenant_id'
            OR new_values ->> 'organization_id' IS DISTINCT FROM old_values ->> 'organization_id'
            OR new_values ->> 'order_id' IS DISTINCT FROM old_values ->> 'order_id'
            OR new_values ->> 'trust_domain_id' IS DISTINCT FROM old_values ->> 'trust_domain_id'
            OR new_values ->> 'profile_id' IS DISTINCT FROM old_values ->> 'profile_id'
            OR new_values ->> 'serial_number' IS DISTINCT FROM old_values ->> 'serial_number'
            OR new_values ->> 'certificate_sha256' IS DISTINCT FROM old_values ->> 'certificate_sha256'
            OR new_values ->> 'subject' IS DISTINCT FROM old_values ->> 'subject'
            OR new_values ->> 'not_before' IS DISTINCT FROM old_values ->> 'not_before'
            OR new_values ->> 'not_after' IS DISTINCT FROM old_values ->> 'not_after'
        ) THEN
            RAISE EXCEPTION 'issued-certificate identity is immutable' USING ERRCODE = '55000';
        ELSIF TG_TABLE_NAME = 'certificate_revocations' THEN
            RAISE EXCEPTION 'certificate revocations are immutable' USING ERRCODE = '55000';
        END IF;
    END IF;

    IF TG_TABLE_NAME = 'trust_domains' AND (
        old_status = 'retired' OR (old_status = 'disabled' AND new_status = 'active')
        OR (old_status = 'active' AND new_status NOT IN ('active', 'disabled', 'retired'))
        OR (old_status = 'disabled' AND new_status NOT IN ('disabled', 'retired'))
        OR (old_status = 'retired' AND new_status <> 'retired')) THEN
        RAISE EXCEPTION 'invalid trust-domain lifecycle transition'
            USING ERRCODE = '23514';
    ELSIF TG_TABLE_NAME = 'certificate_profiles' AND (
        (old_status = 'draft' AND new_status NOT IN ('draft', 'active', 'retired', 'revoked'))
        OR (old_status = 'active' AND new_status NOT IN ('active', 'retired', 'revoked'))
        OR (old_status IN ('retired', 'revoked') AND new_status <> old_status)) THEN
        RAISE EXCEPTION 'invalid certificate-profile lifecycle transition'
            USING ERRCODE = '23514';
    ELSIF TG_TABLE_NAME = 'issuer_providers' AND (
        (old_status = 'registered' AND new_status NOT IN ('registered', 'enabled', 'disabled', 'retired'))
        OR (old_status = 'enabled' AND new_status NOT IN ('enabled', 'disabled', 'retired'))
        OR (old_status = 'disabled' AND new_status NOT IN ('disabled', 'enabled', 'retired'))
        OR (old_status = 'retired' AND new_status <> old_status)) THEN
        RAISE EXCEPTION 'invalid issuer-provider lifecycle transition'
            USING ERRCODE = '23514';
    ELSIF TG_TABLE_NAME = 'certificate_enrollments' AND old_status IN ('rejected', 'cancelled', 'completed')
          AND new_status <> old_status THEN
        RAISE EXCEPTION 'terminal enrollment cannot transition'
            USING ERRCODE = '23514';
    ELSIF TG_TABLE_NAME = 'certificate_orders' AND old_status IN ('issued', 'failed', 'cancelled')
          AND new_status <> old_status THEN
        RAISE EXCEPTION 'terminal certificate order cannot transition'
            USING ERRCODE = '23514';
    ELSIF TG_TABLE_NAME = 'issued_certificates' AND old_status IN ('revoked', 'superseded')
          AND new_status <> old_status THEN
        RAISE EXCEPTION 'terminal certificate cannot transition'
            USING ERRCODE = '23514';
    END IF;

    IF TG_TABLE_NAME <> 'certificate_revocations' THEN
        NEW.updated_at := NOW();
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_private_ca_trust_domains ON trust_domains;
CREATE TRIGGER trg_private_ca_trust_domains BEFORE INSERT OR UPDATE OR DELETE ON trust_domains
FOR EACH ROW EXECUTE FUNCTION enforce_private_ca_lifecycle();
DROP TRIGGER IF EXISTS trg_private_ca_certificate_profiles ON certificate_profiles;
CREATE TRIGGER trg_private_ca_certificate_profiles BEFORE INSERT OR UPDATE OR DELETE ON certificate_profiles
FOR EACH ROW EXECUTE FUNCTION enforce_private_ca_lifecycle();
DROP TRIGGER IF EXISTS trg_private_ca_issuer_providers ON issuer_providers;
CREATE TRIGGER trg_private_ca_issuer_providers BEFORE INSERT OR UPDATE OR DELETE ON issuer_providers
FOR EACH ROW EXECUTE FUNCTION enforce_private_ca_lifecycle();
DROP TRIGGER IF EXISTS trg_private_ca_enrollments ON certificate_enrollments;
CREATE TRIGGER trg_private_ca_enrollments BEFORE INSERT OR UPDATE OR DELETE ON certificate_enrollments
FOR EACH ROW EXECUTE FUNCTION enforce_private_ca_lifecycle();
DROP TRIGGER IF EXISTS trg_private_ca_orders ON certificate_orders;
CREATE TRIGGER trg_private_ca_orders BEFORE INSERT OR UPDATE OR DELETE ON certificate_orders
FOR EACH ROW EXECUTE FUNCTION enforce_private_ca_lifecycle();
DROP TRIGGER IF EXISTS trg_private_ca_certificates ON issued_certificates;
CREATE TRIGGER trg_private_ca_certificates BEFORE INSERT OR UPDATE OR DELETE ON issued_certificates
FOR EACH ROW EXECUTE FUNCTION enforce_private_ca_lifecycle();
DROP TRIGGER IF EXISTS trg_private_ca_revocations ON certificate_revocations;
CREATE TRIGGER trg_private_ca_revocations BEFORE INSERT OR UPDATE OR DELETE ON certificate_revocations
FOR EACH ROW EXECUTE FUNCTION enforce_private_ca_lifecycle();

DO $migration$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'trust_domains', 'certificate_profiles', 'issuer_providers',
        'certificate_enrollments', 'certificate_orders', 'issued_certificates',
        'certificate_revocations'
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
