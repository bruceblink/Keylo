-- Register the metadata-only private CA CRL refresh task.
-- This migration is safe to replay after a successful or partial execution.

INSERT INTO scheduler_task_catalog (
    task_type, version, enabled, input_schema, retry_limit, timeout_seconds,
    cancellation_policy, idempotency_policy, description
)
VALUES (
    'private-ca-crl-refresh',
    1,
    TRUE,
    '{
      "type": "object",
      "additionalProperties": false,
      "required": [
        "trust_domain_id", "trust_domain", "tenant_id", "organization_id",
        "snapshot_sha256", "revoked_entry_count"
      ],
      "properties": {
        "trust_domain_id": {"type": "string", "minLength": 1},
        "trust_domain": {"type": "string", "minLength": 1},
        "tenant_id": {"type": ["string", "null"]},
        "organization_id": {"type": ["string", "null"]},
        "snapshot_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "revoked_entry_count": {"type": "integer", "minimum": 0}
      }
    }'::jsonb,
    3,
    3600,
    'cooperative',
    'required',
    'Refresh a private CA CRL from metadata-only revocation snapshot'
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
