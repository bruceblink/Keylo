-- 仅用于独立的本地浏览器验收库。先完成 saas-platform 安装，创建初始组织并为平台管理员设置 TOTP。
-- 在 keylo_console_renewal_recovery_browser_RUN 中使用 psql -X -f 此文件。
-- RUN 仅含小写字母、数字或下划线。重复执行保留已有记录和时间。
-- 只创建合成元数据，不包含证书、私钥、验证码或签名材料。
\set ON_ERROR_STOP on
\set VERBOSITY terse
BEGIN;
DO $$ BEGIN
    IF current_database() !~ '^keylo_console_renewal_recovery_browser_[a-z0-9_]+$' THEN
        RAISE EXCEPTION 'refusing a database outside the isolated browser acceptance prefix';
    END IF;
    IF (SELECT count(*) FROM organizations WHERE kind = 'customer' AND status = 'active') <> 1 THEN
        RAISE EXCEPTION 'expected the first installed synthetic customer organization';
    END IF;
END $$;
SELECT set_config('keylo.scope', 'global', true);
SET LOCAL TIME ZONE 'UTC';

DO $$
DECLARE
    item RECORD;
    tenant TEXT;
    org TEXT;
    domain_id TEXT;
    profile_id TEXT;
    provider_id TEXT;
    enrollment_id TEXT;
    original_id TEXT;
    target_id TEXT;
    task_id TEXT;
    expiry TIMESTAMP;
    metadata JSONB;
    expiry_text TEXT;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('renewal-recovery-ready', true, false, false),
        ('renewal-recovery-active', true, true, false),
        ('renewal-recovery-no-claim', false, false, false),
        ('renewal-recovery-org', true, false, true)
    ) AS cases(id, has_claim, active, organization)
    LOOP
        tenant := NULL;
        org := NULL;
        IF item.organization THEN
            SELECT tenant_id, id INTO tenant, org FROM organizations WHERE kind = 'customer' AND status = 'active';
        END IF;
        domain_id := item.id || '-domain';
        profile_id := item.id || '-profile';
        provider_id := item.id || '-provider';
        enrollment_id := item.id || '-enrollment';
        original_id := item.id || '-original';
        target_id := item.id || '-target';
        task_id := item.id || '-task';
        INSERT INTO trust_domains (id, tenant_id, organization_id, name, status)
        VALUES (domain_id, tenant, org, item.id || '.example.test', 'active') ON CONFLICT (id) DO NOTHING;
        INSERT INTO certificate_profiles (id, tenant_id, organization_id, trust_domain_id, name, version, profile_type, status)
        VALUES (profile_id, tenant, org, domain_id, 'recovery', 1, 'machine', 'active') ON CONFLICT (id) DO NOTHING;
        INSERT INTO issuer_providers (id, tenant_id, organization_id, trust_domain_id, name, provider_type, status, trusted_root_sha256)
        VALUES (provider_id, tenant, org, domain_id, 'recovery', 'external', 'registered', repeat('a', 64))
        ON CONFLICT (id) DO NOTHING;
        INSERT INTO certificate_enrollments (id, tenant_id, organization_id, trust_domain_id, profile_id, issuer_provider_id,
            subject, idempotency_key, status)
        VALUES (enrollment_id, tenant, org, domain_id, profile_id, provider_id, 'CN=' || item.id, item.id, 'pending')
        ON CONFLICT (id) DO NOTHING;
        INSERT INTO certificate_orders (id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id,
            issuer_provider_id, request_digest, idempotency_key, status)
        VALUES (original_id, tenant, org, enrollment_id, domain_id, profile_id, provider_id, repeat('b', 64),
            item.id || '-original', 'issued') ON CONFLICT (id) DO NOTHING;
        INSERT INTO issued_certificates (id, tenant_id, organization_id, order_id, trust_domain_id, profile_id,
            serial_number, certificate_sha256, subject, status, not_before, not_after)
        VALUES (item.id, tenant, org, original_id, domain_id, profile_id, item.id, md5(item.id) || md5(item.id),
            'CN=' || item.id, 'issued', date_trunc('second', now() AT TIME ZONE 'UTC') - interval '1 hour',
            date_trunc('second', now() AT TIME ZONE 'UTC') + interval '1 hour')
        ON CONFLICT (id) DO NOTHING;
        SELECT not_after INTO STRICT expiry FROM issued_certificates WHERE id = item.id;
        expiry_text := to_char(expiry, 'YYYY-MM-DD"T"HH24:MI:SS');
        INSERT INTO certificate_orders (id, tenant_id, organization_id, enrollment_id, trust_domain_id, profile_id,
            issuer_provider_id, request_digest, idempotency_key, status)
        VALUES (target_id, tenant, org, enrollment_id, domain_id, profile_id, provider_id, repeat('d', 64),
            'private-ca-renewal:' || item.id || ':' || expiry_text, 'pending') ON CONFLICT (id) DO NOTHING;
        IF item.has_claim AND NOT EXISTS (SELECT 1 FROM private_ca_renewal_signer_calls WHERE order_id = target_id) THEN
            INSERT INTO private_ca_renewal_signer_calls (order_id, source_certificate_id, tenant_id, organization_id,
                trust_domain_id, profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256)
            VALUES (target_id, item.id, tenant, org, domain_id, profile_id, provider_id, repeat('a', 64),
                repeat('d', 64), repeat('e', 64));
        END IF;
        metadata := jsonb_build_object('certificate_id', item.id, 'order_id', original_id, 'profile_id', profile_id,
            'trust_domain_id', domain_id, 'tenant_id', tenant, 'organization_id', org, 'subject', 'CN=' || item.id,
            'serial_number', item.id, 'certificate_sha256', md5(item.id) || md5(item.id), 'not_after', expiry_text);
        INSERT INTO scheduler_tasks (id, task_type, task_version, idempotency_key, input, status, error_code)
        VALUES (task_id, 'private-ca-certificate-renewal', 1, 'private-ca-renewal:' || item.id || ':' || expiry_text,
            metadata, 'failed', 'private_ca_renewal_issuer_outcome_unknown') ON CONFLICT (id) DO NOTHING;
        IF item.active THEN
            INSERT INTO scheduler_tasks (id, task_type, task_version, idempotency_key, input, status)
            VALUES (item.id || '-recovery', 'private-ca-certificate-renewal-recovery', 1,
                'synthetic-recovery-' || item.id, jsonb_build_object('original_task_id', task_id, 'renewal', metadata), 'queued')
            ON CONFLICT (id) DO NOTHING;
        END IF;
    END LOOP;
END $$;
COMMIT;
