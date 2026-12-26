-- Invitation credentials are stored only as SHA-256 digests. Pending delivery
-- never permits acceptance, including after a process stops during delivery.
CREATE TABLE IF NOT EXISTS console_organization_invitations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    recipient TEXT NOT NULL CHECK (recipient = lower(recipient) AND length(recipient) <= 254),
    credential_hash TEXT NOT NULL UNIQUE CHECK (credential_hash ~ '^[0-9a-f]{64}$'),
    delivery_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (delivery_status IN ('pending', 'sent', 'failed')),
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (statement_timestamp() + INTERVAL '24 hours'),
    revoked_at TIMESTAMPTZ,
    accepted_at TIMESTAMPTZ,
    FOREIGN KEY (organization_id, tenant_id) REFERENCES organizations(id, tenant_id),
    CHECK (expires_at = created_at + INTERVAL '24 hours'),
    CHECK (accepted_at IS NULL OR (delivery_status = 'sent' AND revoked_at IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_console_invitation_current_recipient
    ON console_organization_invitations(organization_id, recipient)
    WHERE revoked_at IS NULL AND accepted_at IS NULL;

ALTER TABLE console_organization_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_organization_invitations FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policy
        WHERE polrelid = 'console_organization_invitations'::regclass
          AND polname = 'keylo_scope_isolation') THEN
        CREATE POLICY keylo_scope_isolation ON console_organization_invitations
            USING (public.keylo_rls_scope_allows(tenant_id))
            WITH CHECK (public.keylo_rls_scope_allows(tenant_id));
    END IF;
END;
$$;

-- Replace the 03B checks together so only valid action/target pairs and
-- role-change details can be recorded. Reapplying the migration is safe.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'console_organization_audit_events'::regclass
          AND conname = 'console_organization_audit_actions_v2_check') THEN
        ALTER TABLE console_organization_audit_events
            ADD CONSTRAINT console_organization_audit_actions_v2_check
            CHECK (action IN ('member.roles.replace', 'invitation.create', 'invitation.accept'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'console_organization_audit_events'::regclass
          AND conname = 'console_organization_audit_targets_v2_check') THEN
        ALTER TABLE console_organization_audit_events
            ADD CONSTRAINT console_organization_audit_targets_v2_check
            CHECK ((action = 'member.roles.replace' AND target_type = 'member')
                OR (action = 'invitation.create' AND target_type = 'invitation'
                    AND result IN ('success', 'failed'))
                OR (action = 'invitation.accept' AND target_type = 'member' AND result = 'success'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'console_organization_audit_events'::regclass
          AND conname = 'console_organization_audit_roles_v2_check') THEN
        ALTER TABLE console_organization_audit_events
            ADD CONSTRAINT console_organization_audit_roles_v2_check
            CHECK ((action = 'member.roles.replace' AND result = 'success'
                    AND roles_before IS NOT NULL AND roles_after IS NOT NULL)
                OR ((action <> 'member.roles.replace' OR result <> 'success')
                    AND roles_before IS NULL AND roles_after IS NULL));
    END IF;
    ALTER TABLE console_organization_audit_events
        DROP CONSTRAINT IF EXISTS console_organization_audit_action_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_target_type_check,
        DROP CONSTRAINT IF EXISTS console_organization_audit_roles_check;
END;
$$;
