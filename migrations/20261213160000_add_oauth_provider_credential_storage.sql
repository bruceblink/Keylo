-- Expand the stored credential contract without reading or rewriting legacy
-- secret values. The column rename intentionally rejects old SQL readers and
-- writers rather than allowing ciphertext to be sent upstream as a secret.
ALTER TABLE public.oauth_providers RENAME COLUMN client_secret TO client_secret_value;
ALTER TABLE public.oauth_providers
    ADD COLUMN client_secret_format TEXT NOT NULL DEFAULT 'plaintext-v0';
ALTER TABLE public.oauth_providers ALTER COLUMN client_secret_format DROP DEFAULT;
ALTER TABLE public.oauth_providers ADD CONSTRAINT oauth_provider_credential_format_check
    CHECK (client_secret_format IN ('plaintext-v0', 'aes-256-gcm-v1'));

-- Once a new encrypted credential is committed, missing configuration cannot
-- permit new plaintext writes, even after deleting every encrypted provider.
CREATE TABLE public.oauth_provider_credential_policy (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    encryption_required BOOLEAN NOT NULL
);
INSERT INTO public.oauth_provider_credential_policy (singleton, encryption_required)
VALUES (TRUE, FALSE);

-- This is a one-way compatibility transition, not an administrative toggle.
-- A database owner can still alter schema/disable triggers and remains trusted.
CREATE FUNCTION public.guard_oauth_provider_policy_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'OAuth provider credential policy cannot be removed';
    END IF;
    IF OLD.encryption_required AND NOT NEW.encryption_required THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'OAuth provider credential policy cannot be downgraded';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER guard_oauth_provider_policy_change
    BEFORE UPDATE OR DELETE ON public.oauth_provider_credential_policy
    FOR EACH ROW EXECUTE FUNCTION public.guard_oauth_provider_policy_change();
CREATE TRIGGER guard_oauth_provider_policy_truncate
    BEFORE TRUNCATE ON public.oauth_provider_credential_policy
    FOR EACH STATEMENT EXECUTE FUNCTION public.guard_oauth_provider_policy_change();

CREATE FUNCTION public.guard_oauth_provider_credential_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    required BOOLEAN;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.id IS DISTINCT FROM OLD.id THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE = 'OAuth provider identifier is immutable';
        END IF;
        IF NEW.client_secret_format IS NOT DISTINCT FROM OLD.client_secret_format
            AND NEW.client_secret_value IS NOT DISTINCT FROM OLD.client_secret_value THEN
            RETURN NEW;
        END IF;
        IF OLD.client_secret_format = 'aes-256-gcm-v1'
            AND NEW.client_secret_format <> 'aes-256-gcm-v1' THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE = 'OAuth provider credential downgrade is forbidden';
        END IF;
    END IF;

    -- Serialize credential writes around the single monotonic policy marker.
    -- Marker updates participate in the same transaction as the row mutation.
    SELECT encryption_required INTO STRICT required
        FROM public.oauth_provider_credential_policy
        WHERE singleton = TRUE
        FOR UPDATE;
    IF NEW.client_secret_format = 'plaintext-v0' AND required THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'OAuth provider credential encryption is required';
    ELSIF NEW.client_secret_format = 'aes-256-gcm-v1' AND NOT required THEN
        UPDATE public.oauth_provider_credential_policy
        SET encryption_required = TRUE WHERE singleton = TRUE;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER guard_oauth_provider_credential_write
    BEFORE INSERT OR UPDATE ON public.oauth_providers
    FOR EACH ROW EXECUTE FUNCTION public.guard_oauth_provider_credential_write();
