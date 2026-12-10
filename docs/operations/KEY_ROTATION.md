# JWT signing-key rotation runbook

Keylo signs new JWTs with one active RSA key and keeps the previous key as a
passive verification key for a bounded overlap window. The public JWKS endpoint
publishes the active key and every live passive key; private key material stays
on the Keylo host and is never returned by an API.

## Configuration

The active key is loaded at startup from `JWT_PRIVATE_KEY_PATH` and
`JWT_PUBLIC_KEY_PATH` (or the corresponding PEM variables). Managed rotation
also persists the active key id to `JWT_KEY_ID_PATH`.

Optional passive startup files are controlled by:

- `JWT_PASSIVE_PRIVATE_KEY_PATH`
- `JWT_PASSIVE_PUBLIC_KEY_PATH`
- `JWT_PASSIVE_KEY_ID_PATH`
- `JWT_PASSIVE_KEY_EXPIRES_AT_PATH`
- `JWT_KEY_OVERLAP_SECONDS` (default `300`, allowed range `1..2592000`)

Configure the passive id, public key, and absolute expiry together. The expiry
file contains a Unix timestamp written during rotation. On restart Keylo loads
the passive key only while that timestamp is still in the future; a missing
expiry never falls back to the configured overlap. A passive private key is
only needed for rollback. Production deployments must provide persistent active
key files and should back up the active/passive files before maintenance.

## Rotate

Use a platform administrator access token with recent MFA when required by the
deployment policy:

```http
POST /v1/admin/security/jwt-keys/rotate
Authorization: Bearer <platform-admin-token>
Content-Type: application/json

{"key_id":"keylo-rs256-2","overlap_seconds":900}
```

`key_id` is optional; when omitted Keylo generates a unique id. The response
returns the active id, passive ids, and the effective overlap. New tokens use
only the active id. Existing tokens signed by the previous id remain valid
until the overlap expires or the key is retired.

After rotation, verify that `GET /.well-known/jwks.json` contains both ids and
that downstream verifiers refresh their JWKS cache when they see the new `kid`.
The operation writes a `jwt_signing_key.rotated` audit event without private
key material.

## Roll back

Rollback promotes a live passive key back to active and keeps the current
active key passive for the configured overlap:

```http
POST /v1/admin/security/jwt-keys/rollback
Authorization: Bearer <platform-admin-token>
Content-Type: application/json

{"key_id":"keylo-rs256-1"}
```

Rollback requires that the passive key still has private material. It writes a
`jwt_signing_key.rollback` audit event and is safe to repeat only while the
requested key remains in the live passive set.

## Retire

Retire a passive key early when all downstream systems have refreshed JWKS or
when the key must be invalidated immediately:

```http
POST /v1/admin/security/jwt-keys/retire
Authorization: Bearer <platform-admin-token>
Content-Type: application/json

{"key_id":"keylo-rs256-1"}
```

Retirement removes the passive key from runtime verification, deletes its
persistent passive files and expiry marker, and records `jwt_signing_key.retired`. Tokens signed
with the retired key are rejected even if their normal JWT expiry has not been
reached.

## Managed file persistence and interruption recovery

Managed rotate, rollback and retire operations use a single-process lifecycle
lock. The existing seven configured file paths remain the startup format.
Use distinct regular files in service-owned, writable directories. Managed
rotation requires file-based startup configuration. Nonempty overrides in
`JWT_PRIVATE_KEY_PEM`, `JWT_PUBLIC_KEY_PEM`, `JWT_KEY_ID`,
`JWT_PASSIVE_PRIVATE_KEY_PEM`, `JWT_PASSIVE_PUBLIC_KEY_PEM`,
`JWT_PASSIVE_KEY_ID`, or `JWT_PASSIVE_KEY_EXPIRES_AT` select fixed-key
configuration. Keylo still signs and verifies tokens with the configured
keys, but rotate, rollback, and retire return HTTP 409 (`conflict`) before
generating key material or modifying any file. The source mode is captured
at startup; changing the deployment configuration requires a restart.

When an explicit key file path is configured, Keylo reads that path only.
It does not fall back to a different conventional key file. An existing
empty or unreadable key file rejects startup; an absent active key id uses
the existing bootstrap default if no inline id is supplied.

To move from fixed to managed operation, stop the service, take a protected
backup, persist the actual active key pair and its existing kid to the
configured files, and preserve any live passive pair/id and absolute
expiry. Remove all seven inline overrides from both the environment and
.env configuration. Restart and verify JWKS and token continuity before
using the management endpoints. Do not change the current kid merely to
enable management, or copy an expired passive key as a new live key.

Before changing live files, Keylo validates the requested in-memory transition
and stages replacements in protected sibling directories. An interruption
marker at `<JWT_KEY_ID_PATH>.keylo-pending` records target paths, staging
directories and original/replacement presence, without embedding private keys.
The original files are moved to `old` within each staging directory before
replacement; on a normal write failure, Keylo restores the originals in
reverse order. The new signer is published only after persistence succeeds.

On Unix, staging directories are created with mode 0700 and newly staged
private keys and the marker with mode 0600; file and directory sync is used.
On non-Unix systems, protection depends on the parent directory ACL and
directory durability is not asserted. Keep the entire key directory private,
including original files, backups and temporary artifacts.

If a rollback fails or a process is interrupted during commit:

1. Stop the service and prevent concurrent writers. Do not remove the pending
   marker merely to make startup succeed. Keylo refuses startup before loading
   or generating keys while this marker exists.
2. Retain a protected backup of the affected key directory and the marker.
   Inspect its manifest and the referenced staging directories; an `old` file
   is retained original material, while `new` is a staged replacement.
3. Restore one verified coherent keyset from protected original material or a
   known-good backup. For an originally absent path, restore absence when
   rolling back. Never combine a private key with another public key or kid.
   Preserve the absolute passive expiry; do not extend an expired overlap.
   If the marker or backup is incomplete, use the known-good backup rather
   than infer state from missing files. Manual recovery is required.
4. Verify matching RSA pairs, distinct active/passive ids, valid key file
   permissions and coherent expiry before removing the marker. Restart Keylo,
   verify readiness, JWKS, signing and verification, and then clean protected
   abandoned staging directories. Do not expose key material in diagnostics.

This is a recoverable multi-file commit protocol, not an atomic multi-file
rename. The current implementation does not claim automatic crash recovery,
multi-instance storage coordination, or verified power-loss durability on every
filesystem. A conservative pending marker may remain after an interruption
even when the disk state is already coherent.

The audit write follows state commit. If the audit operation fails after a
successful commit, the management request returns HTTP 500 with
`database_error`; this does not mean the keyset was rolled back. The service
logs the lifecycle event type and the fixed diagnostic
`JWT key lifecycle committed; audit record not persisted`, without the
database error, actor, key material, or audit detail. Inspect JWKS and
persisted state before retrying a management operation. Investigate the
missing audit record and record the incident through the approved operational
process. Do not automatically replay a transition to repair an audit gap:
that could rotate or retire another key. This design does not provide an
atomic transaction with the database audit log or an automatic audit outbox.

## Recovery checklist

1. Confirm the active and passive ids from `/.well-known/jwks.json`.
2. Check the corresponding rotation/rollback/retire audit event.
3. Refresh downstream JWKS caches and retry a token signed with the active key.
4. If the new key is suspected to be invalid, roll back while the previous
   passive key is still live, then retire the problematic key after verification.

Never copy a private key into JWKS, logs, audit details, support tickets, or
third-party services. Consumers should use JWKS for local signature checks and
use `/v1/auth/introspect` or `/v1/service/introspect` only when real-time
revocation is required.
