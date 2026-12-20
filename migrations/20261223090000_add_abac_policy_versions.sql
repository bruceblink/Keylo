CREATE TABLE IF NOT EXISTS abac_policy_versions (
    policy_id TEXT NOT NULL,
    version BIGINT NOT NULL CHECK (version > 0),
    schema_version SMALLINT NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    policy JSONB NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('draft', 'published', 'rolled_back')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (policy_id, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_abac_policy_versions_published
    ON abac_policy_versions (policy_id)
    WHERE state = 'published';

CREATE INDEX IF NOT EXISTS idx_abac_policy_versions_policy_version
    ON abac_policy_versions (policy_id, version DESC);

CREATE OR REPLACE FUNCTION touch_abac_policy_version_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_abac_policy_versions_updated_at ON abac_policy_versions;
CREATE TRIGGER trg_abac_policy_versions_updated_at
    BEFORE UPDATE ON abac_policy_versions
    FOR EACH ROW EXECUTE FUNCTION touch_abac_policy_version_updated_at();
