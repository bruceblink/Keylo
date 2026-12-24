-- A separate task type can only query an existing signing claim.
-- Replaying this migration leaves an existing catalog entry unchanged.
INSERT INTO scheduler_task_catalog (
    task_type, version, enabled, input_schema, retry_limit, timeout_seconds,
    cancellation_policy, idempotency_policy, description
)
VALUES (
    'private-ca-certificate-renewal-recovery', 1, TRUE,
    '{
      "type": "object",
      "additionalProperties": false,
      "required": ["original_task_id", "renewal"],
      "properties": {
        "original_task_id": {"type": "string", "minLength": 1, "maxLength": 120},
        "renewal": {"type": "object"}
      }
    }'::jsonb,
    3, 60, 'cooperative', 'required',
    'Query the original private CA renewal result without signing'
)
ON CONFLICT (task_type) DO NOTHING;

-- Support bounded expiry pages and the latest task lookups used by alerts.
CREATE INDEX IF NOT EXISTS idx_private_ca_certificate_expiry_alert
    ON issued_certificates (not_after, id) WHERE status IN ('issued', 'expired');
CREATE INDEX IF NOT EXISTS idx_private_ca_renewal_alert_task
    ON scheduler_tasks ((input ->> 'certificate_id'), created_at DESC, id DESC)
    WHERE task_type = 'private-ca-certificate-renewal';
CREATE INDEX IF NOT EXISTS idx_private_ca_recovery_alert_task
    ON scheduler_tasks ((input ->> 'original_task_id'), created_at DESC, id DESC)
    WHERE task_type = 'private-ca-certificate-renewal-recovery';
