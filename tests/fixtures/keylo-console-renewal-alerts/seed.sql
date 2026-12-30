-- 仅用于独立的本地浏览器验收库。先完成安装并登录平台管理员。
-- 在该隔离库运行
-- psql -X -v ON_ERROR_STOP=1 -d keylo_console_renewal_alerts_browser_RUN -f tests/fixtures/keylo-console-renewal-alerts/seed.sql
-- RUN 使用小写字母、数字或下划线。重复执行保留首次生成的时间和记录。
-- 如需组织管理员，在同一命令增加 -v source_admin=本次向导创建的合成平台用户名。
-- 仅创建合成元数据，不包含证书、私钥或签名材料。
\set ON_ERROR_STOP on
-- 写入失败时不输出可能包含账号散列的数据库错误详情。
\set VERBOSITY terse
BEGIN;
DO $$ BEGIN
    IF current_database() !~ '^keylo_console_renewal_alerts_browser_[a-z0-9_]+$' THEN
        RAISE EXCEPTION 'refusing a database outside the isolated browser acceptance prefix';
    END IF;
END $$;
SELECT set_config('keylo.scope', 'global', true);
SET LOCAL TIME ZONE 'UTC';

INSERT INTO trust_domains (id, name, status)
SELECT 'renewal-alerts-domain', 'renewal-alerts.example.test', 'active'
WHERE NOT EXISTS (SELECT 1 FROM trust_domains WHERE id = 'renewal-alerts-domain');
INSERT INTO certificate_profiles (id, trust_domain_id, name, version, profile_type, status)
SELECT 'renewal-alerts-profile', 'renewal-alerts-domain', 'renewal-alerts', 1, 'server', 'active'
WHERE NOT EXISTS (SELECT 1 FROM certificate_profiles WHERE id = 'renewal-alerts-profile');

CREATE TEMP TABLE renewal_seed ON COMMIT DROP AS
SELECT n, 'renewal-alerts-' || lpad(n::text, 2, '0') AS id,
       'Renewal alert ' || lpad(n::text, 2, '0') AS subject,
       (now() AT TIME ZONE 'UTC') AS utc_now
FROM (SELECT generate_series(0, 24) AS n UNION ALL SELECT generate_series(90, 93)) numbers;

INSERT INTO certificate_enrollments
    (id, trust_domain_id, profile_id, subject, idempotency_key, status)
SELECT id || '-enrollment', 'renewal-alerts-domain', 'renewal-alerts-profile', subject, id, 'pending'
FROM renewal_seed s
WHERE NOT EXISTS (SELECT 1 FROM certificate_enrollments e WHERE e.id = s.id || '-enrollment');
INSERT INTO certificate_orders
    (id, enrollment_id, trust_domain_id, profile_id, request_digest, idempotency_key, status)
SELECT id || '-order', id || '-enrollment', 'renewal-alerts-domain', 'renewal-alerts-profile',
       md5(id) || md5(id), id, 'issued'
FROM renewal_seed s
WHERE NOT EXISTS (SELECT 1 FROM certificate_orders o WHERE o.id = s.id || '-order');
INSERT INTO issued_certificates
    (id, order_id, trust_domain_id, profile_id, serial_number, certificate_sha256,
     subject, status, not_before, not_after)
SELECT id, id || '-order', 'renewal-alerts-domain', 'renewal-alerts-profile',
       id, md5(id) || md5(id), subject,
       CASE n WHEN 0 THEN 'expired' WHEN 91 THEN 'revoked' WHEN 92 THEN 'superseded' ELSE 'issued' END,
       CASE WHEN n = 93 THEN utc_now + interval '2 days' ELSE utc_now - interval '60 days' END,
       utc_now + (CASE WHEN n = 0 THEN -1 WHEN n = 93 THEN 3
                       WHEN n IN (91, 92) THEN 2 WHEN n = 90 THEN 90 ELSE n END) * interval '1 day'
FROM renewal_seed s
WHERE NOT EXISTS (SELECT 1 FROM issued_certificates c WHERE c.id = s.id);
INSERT INTO certificate_revocations (id, certificate_id, reason)
SELECT 'renewal-alerts-revocation', 'renewal-alerts-91', 'Synthetic browser acceptance'
WHERE NOT EXISTS (SELECT 1 FROM certificate_revocations WHERE id = 'renewal-alerts-revocation');

-- 00 的旧任务与新任务用于核验最新记录；恢复任务关联新任务。
INSERT INTO scheduler_tasks (id, task_type, task_version, input, status, error_code, created_at)
SELECT v.id, v.task_type, 1, v.input, v.status, v.error_code,
       (now() AT TIME ZONE 'UTC') - v.age
FROM (VALUES
    ('renewal-alerts-task-old', 'private-ca-certificate-renewal',
     '{"certificate_id":"renewal-alerts-00"}'::jsonb, 'failed', 'synthetic_old_failure', interval '3 hours'),
    ('renewal-alerts-task-00', 'private-ca-certificate-renewal',
     '{"certificate_id":"renewal-alerts-00"}'::jsonb, 'failed', 'synthetic_failure', interval '2 hours'),
    ('renewal-alerts-recovery-00', 'private-ca-certificate-renewal-recovery',
     '{"original_task_id":"renewal-alerts-task-00"}'::jsonb, 'succeeded', NULL, interval '1 hour'),
    ('renewal-alerts-task-01', 'private-ca-certificate-renewal',
     '{"certificate_id":"renewal-alerts-01"}'::jsonb, 'succeeded', NULL, interval '1 hour')
) AS v(id, task_type, input, status, error_code, age)
WHERE NOT EXISTS (SELECT 1 FROM scheduler_tasks t WHERE t.id = v.id);

\if :{?source_admin}
-- 仅复制本次隔离安装的合成账号散列。组织管理员不继承平台角色。
CREATE TEMP TABLE renewal_admin_input (username text NOT NULL) ON COMMIT DROP;
INSERT INTO renewal_admin_input VALUES (:'source_admin');
CREATE TEMP TABLE renewal_admin_source (user_id text NOT NULL, organization_id text NOT NULL)
    ON COMMIT DROP;
INSERT INTO renewal_admin_source
SELECT u.id, o.id
FROM renewal_admin_input i
JOIN users u ON u.username = i.username AND u.active AND u.user_class = 'internal_employee'
JOIN principals p ON p.ref_id = u.id AND p.principal_type = 'user' AND p.active
JOIN organization_memberships m ON m.principal_id = p.id AND m.status = 'active'
    AND m.management_role = 'admin'
JOIN organizations o ON o.id = m.organization_id AND o.kind = 'customer' AND o.status = 'active'
JOIN organization_role_bindings b ON b.organization_id = o.id AND b.principal_id = p.id
    AND b.role_id = 'keylo-console-org-admin'
JOIN user_roles r ON r.user_id = u.id AND r.role_id = 'keylo-console-platform-admin'
WHERE i.username ~ '^renewal-alert-admin-[a-z0-9_-]+$'
  AND u.password_hash ~ '^[$]2[aby][$][0-9]{2}[$][./A-Za-z0-9]{53}$'
  AND (SELECT count(*) FROM organizations WHERE kind = 'customer') = 1;
DO $$ BEGIN
    IF (SELECT count(*) FROM renewal_admin_source) <> 1 THEN
        RAISE EXCEPTION 'expected one synthetic installation platform and first organization administrator';
    END IF;
    IF EXISTS (SELECT 1 FROM users WHERE username = 'renewal-alerts-org-admin'
               AND id <> 'renewal-alerts-org-admin-user')
       OR EXISTS (SELECT 1 FROM users u WHERE u.id = 'renewal-alerts-org-admin-user'
                  AND (u.username <> 'renewal-alerts-org-admin' OR u.user_class <> 'internal_employee'
                       OR NOT u.active OR u.password_hash IS DISTINCT FROM
                           (SELECT source.password_hash FROM users source
                            JOIN renewal_admin_source s ON s.user_id = source.id)))
       OR EXISTS (SELECT 1 FROM principals WHERE id = 'user-renewal-alerts-org-admin-user'
                  AND (principal_type <> 'user' OR ref_id <> 'renewal-alerts-org-admin-user' OR NOT active))
       OR EXISTS (SELECT 1 FROM user_roles WHERE user_id = 'renewal-alerts-org-admin-user')
       OR EXISTS (SELECT 1 FROM principal_roles WHERE principal_id = 'user-renewal-alerts-org-admin-user')
       OR EXISTS (SELECT 1 FROM organization_role_bindings
                  WHERE principal_id = 'user-renewal-alerts-org-admin-user'
                    AND (organization_id <> (SELECT organization_id FROM renewal_admin_source)
                         OR role_id <> 'keylo-console-org-admin')) THEN
        RAISE EXCEPTION 'synthetic organization administrator conflicts with existing records';
    END IF;
END $$;
INSERT INTO users (id, username, email, email_verified, user_class, password_hash, active)
SELECT 'renewal-alerts-org-admin-user', 'renewal-alerts-org-admin',
       'renewal-alerts-org-admin-user@keylo.invalid', FALSE, 'internal_employee', u.password_hash, TRUE
FROM users u JOIN renewal_admin_source s ON s.user_id = u.id
WHERE NOT EXISTS (SELECT 1 FROM users WHERE id = 'renewal-alerts-org-admin-user');
INSERT INTO principals (id, principal_type, subject, ref_id, display_name, active)
SELECT 'user-renewal-alerts-org-admin-user', 'user', 'user:renewal-alerts-org-admin-user',
       'renewal-alerts-org-admin-user', 'renewal-alerts-org-admin', TRUE
WHERE NOT EXISTS (SELECT 1 FROM principals WHERE id = 'user-renewal-alerts-org-admin-user');
INSERT INTO organization_memberships (organization_id, principal_id, status, management_role)
SELECT organization_id, 'user-renewal-alerts-org-admin-user', 'active', 'admin'
FROM renewal_admin_source s
WHERE NOT EXISTS (SELECT 1 FROM organization_memberships m
    WHERE m.organization_id = s.organization_id AND m.principal_id = 'user-renewal-alerts-org-admin-user');
INSERT INTO organization_role_bindings (organization_id, principal_id, role_id, assigned_by)
SELECT organization_id, 'user-renewal-alerts-org-admin-user', 'keylo-console-org-admin',
       'user-renewal-alerts-org-admin-user'
FROM renewal_admin_source s
WHERE NOT EXISTS (SELECT 1 FROM organization_role_bindings b
    WHERE b.organization_id = s.organization_id AND b.principal_id = 'user-renewal-alerts-org-admin-user'
      AND b.role_id = 'keylo-console-org-admin');
\endif
COMMIT;
