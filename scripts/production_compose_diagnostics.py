"""Classify disposable Compose failures without returning log contents."""

from __future__ import annotations

from collections.abc import Iterable


_MARKERS: tuple[tuple[str, str], ...] = (
    ("glibc_", "runtime libc ABI mismatch"),
    ("not found (required by", "missing runtime library version"),
    ("error while loading shared libraries", "runtime shared library loading failed"),
    ("permission denied", "permission denied"),
    ("failed to initialize keylo", "application initialization failed"),
    ("migration failed", "database migration failed"),
    ("sqlx::migrate", "database migration failed"),
    ("_sqlx_migrations", "database migration failed"),
    ("database initialization failed", "database initialization failed"),
    ("redis not ready", "redis dependency not ready"),
    ("postgres not ready", "postgresql dependency not ready"),
    (
        "production requires explicitly configured persistent jwt rsa keys",
        "persistent JWT keys unavailable",
    ),
    ("oidc_public_issuer must be", "issuer validation failed"),
    ("mfa_secret_key must be", "MFA key validation failed"),
    ("failed to decrypt", "encrypted credential decryption failed"),
    ("wrongpass", "dependency authentication failed"),
    ("password authentication failed", "dependency authentication failed"),
    ("noauth", "dependency authentication required"),
    ("noperm", "dependency ACL denied an operation"),
    ("address already in use", "listener address already in use"),
    ("connection refused", "dependency connection refused"),
    ("connection timed out", "dependency connection timed out"),
)

_SERVICE_FALLBACKS = {
    "keylo-migrate": "database migration failed",
    "keylo": "application initialization failed",
    "postgres": "database initialization failed",
    "redis": "redis initialization failed",
}


def _unique(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def classify_service_output(
    service: str,
    stdout: str,
    stderr: str,
    *,
    exit_code: int | None = None,
    health: str | None = None,
) -> tuple[str, ...]:
    """Return fixed diagnostic categories without returning input text.

    The caller may pass arbitrary container output. The result contains only
    predefined categories, so credentials, paths, SQL values and tokens cannot
    be echoed through the diagnostic path.
    """

    haystack = f"{stdout}\n{stderr}".lower()
    detected = [description for marker, description in _MARKERS if marker in haystack]
    failed = exit_code not in (None, 0) or health == "unhealthy"
    if failed:
        fallback = _SERVICE_FALLBACKS.get(service, "service initialization failed")
        if fallback not in detected:
            detected.append(fallback)
    return _unique(detected)
