-- Register the metadata-only private CA certificate renewal task.
-- This migration is safe to replay after a successful or partial execution.

INSERT INTO scheduler_task_catalog (
    task_type, version, enabled, input_schema, retry_limit, timeout_seconds,
    cancellation_policy, idempotency_policy, description
)
VALUES (
    'private-ca-certificate-renewal',
    1,
    TRUE,
    '{
      "type": "object",
      "additionalProperties": false,
      "required": [
        "certificate_id", "order_id", "profile_id", "trust_domain_id",
        "tenant_id", "organization_id", "subject", "serial_number",
        "certificate_sha256", "not_after"
      ],
      "properties": {
        "certificate_id": {"type": "string", "minLength": 1},
        "order_id": {"type": "string", "minLength": 1},
        "profile_id": {"type": "string", "minLength": 1},
        "trust_domain_id": {"type": "string", "minLength": 1},
        "tenant_id": {"type": ["string", "null"]},
        "organization_id": {"type": ["string", "null"]},
        "subject": {"type": "string", "minLength": 1},
        "serial_number": {"type": "string", "minLength": 1},
        "certificate_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "not_after": {"type": "string", "minLength": 19}
      }
    }'::jsonb,
    3,
    3600,
    'cooperative',
    'required',
    'Renew an issued private CA certificate from metadata only'
)
ON CONFLICT (task_type) DO UPDATE SET
    version = EXCLUDED.version,
    enabled = EXCLUDED.enabled,
    input_schema = EXCLUDED.input_schema,
    retry_limit = EXCLUDED.retry_limit,
    timeout_seconds = EXCLUDED.timeout_seconds,
    cancellation_policy = EXCLUDED.cancellation_policy,
    idempotency_policy = EXCLUDED.idempotency_policy,
    description = EXCLUDED.description,
    updated_at = NOW();
