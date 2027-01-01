"""Production startup, signing, restart and PostgreSQL acceptance checks."""
import base64
import json
import os
import shlex
import subprocess
import time
import uuid
import secrets

from production_compose_http import (
    check, request, ready, keys, current_totp, next_totp, public_error_code,
    issue_oauth_state, oauth_callback_result, anonymous_browser,
)
from production_compose_state import check_shared_state
from production_oauth_contract import check_oauth_http_contract

ADMIN_ID = "compose-smoke-admin"


def start_production(cmd, base_url, compose, work, env):
    cmd(["up", "-d", "--no-build"], "Start production containers", 240)
    base = base_url()
    deadline = time.monotonic() + 180
    while True:
        try:
            request(base, "/healthz")
            break
        except (OSError, RuntimeError):
            check(time.monotonic() < deadline, "Process never became healthy")
            time.sleep(2)
    pending = request(base, "/readyz", status=503)
    check(pending["error_code"] == "setup_incomplete", "Fresh setup must not report ready")
    unhealthy = subprocess.run(
        compose + ["exec", "-T", "keylo", "/app/keylo", "healthcheck"],
        cwd=work, env=env, capture_output=True, text=True, timeout=15,
    )
    check(unhealthy.returncode != 0, "Built-in probe must reject incomplete setup")
    check(request(base, "/setup/initialize", payload={})["completed"], "Setup failed")
    ready(base)
    cmd(["exec", "-T", "keylo", "/app/keylo", "healthcheck"],
        "Verify built-in readiness probe", 15)
    version = cmd(["exec", "-T", "keylo", "/app/keylo", "--version"],
                  "Verify the running executable version", 15).strip()
    check(version.startswith("keylo "), "Unexpected executable version")
    cmd(["up", "-d", "--no-build", "--wait", "--wait-timeout", "180"],
        "Wait for production health checks", 210)
    print("Production startup, setup and readiness passed", flush=True)
    return base


def verify_signing(base, admin_fixture, human_admin_username, human_admin_password, user_fixture):
    before = keys(base)
    check(len(before) == 1, "Expected initial signing key")
    initial_kid = next(iter(before))
    admin = request(base, "/v1/admin/token", payload={
        "client_id": ADMIN_ID, "client_secret": admin_fixture,
    })["access_token"]

    next_kid = "compose-rotation-" + uuid.uuid4().hex[:12]
    request(base, "/v1/admin/security/jwt-keys/rotate", token=admin,
            payload={"key_id": next_kid, "overlap_seconds": 900}, status=403)
    check(keys(base) == before, "Machine admin token changed the signing key set")

    human = request(base, "/v1/auth/token", payload={
        "client_id": human_admin_username, "client_secret": human_admin_password,
    })["access_token"]
    human_denied = request(base, "/v1/admin/security/jwt-keys/rotate", token=human,
                           payload={"key_id": next_kid, "overlap_seconds": 900},
                           status=403)
    check(human_denied.get("error") == "mfa_enrollment_required",
          "Named platform admin without an MFA factor must be denied")
    check(keys(base) == before, "Unenrolled named admin changed the signing key set")

    human_enrollment = request(base, "/v1/user/mfa/totp/enroll", payload={},
                               token=human)["data"]
    human_step, human_code = current_totp(human_enrollment["manual_entry_key"])
    human_enabled = request(base, "/v1/user/mfa/totp/verify", token=human,
                            payload={"code": human_code})["data"]
    check(human_enabled["enabled"] is True and len(human_enabled["recovery_codes"]) == 10,
          "Named admin MFA enrollment failed")
    # Enrollment advances the credential version and invalidates the old token.
    request(base, "/v1/admin/security/jwt-keys/rotate", token=human,
            payload={"key_id": next_kid, "overlap_seconds": 900}, status=401)
    check(keys(base) == before, "Revoked named admin token changed the signing key set")
    missing_factor = request(base, "/v1/auth/token", payload={
        "client_id": human_admin_username, "client_secret": human_admin_password,
    }, status=403)
    check(public_error_code(missing_factor) == "mfa_required",
          "Enabled named admin must provide a current TOTP at login")
    login_step, login_code = next_totp(human_enrollment["manual_entry_key"], human_step)
    signed_in = request(base, "/v1/auth/token", payload={
        "client_id": human_admin_username, "client_secret": human_admin_password,
        "totp_code": login_code,
    })
    # Refresh creates a new access-token JTI without a recent MFA proof.
    refreshed = request(base, "/v1/auth/refresh", payload={"refresh_token": signed_in["refresh_token"]})
    human = refreshed["access_token"]
    separate = request(base, "/v1/auth/refresh", payload={"refresh_token": refreshed["refresh_token"]})
    other_human = separate["access_token"]
    pending_mfa_denied = request(base, "/v1/admin/security/jwt-keys/rotate", token=human,
                                 payload={"key_id": next_kid, "overlap_seconds": 900}, status=403)
    check(public_error_code(pending_mfa_denied) == "mfa_required",
          "Enabled but unverified named admin must be denied")
    check(keys(base) == before, "Unverified named admin changed the signing key set")
    _, fresh_human_code = next_totp(human_enrollment["manual_entry_key"], login_step)
    recent_mfa = request(base, "/v1/user/mfa/verify", token=human,
                         payload={"totp_code": fresh_human_code})["data"]
    check(recent_mfa["method"] == "totp", "Named admin recent MFA verification failed")

    unbound_denied = request(base, "/v1/admin/security/jwt-keys/rotate", token=other_human,
                             payload={"key_id": next_kid, "overlap_seconds": 900},
                             status=403)
    check(keys(base) == before, "Unbound MFA token changed the signing key set")

    username = "compose-fixture-" + uuid.uuid4().hex[:12]
    request(base, "/v1/auth/register", payload={
        "username": username, "email": username + "@example.test", "password": user_fixture,
    })
    user = request(base, "/v1/auth/token", payload={
        "client_id": username, "client_secret": user_fixture,
    })["access_token"]
    enrollment = request(base, "/v1/user/mfa/totp/enroll", payload={}, token=user)["data"]
    step, code = current_totp(enrollment["manual_entry_key"])
    enabled = request(base, "/v1/user/mfa/totp/verify", token=user,
                      payload={"code": code})["data"]
    check(enabled["enabled"] is True and len(enabled["recovery_codes"]) == 10,
          "MFA enrollment failed before restart")
    rotation_response = request(base, "/v1/admin/security/jwt-keys/rotate", token=human,
                                payload={"key_id": next_kid, "overlap_seconds": 900},
                                status=(200, 403))
    unbound_error = public_error_code(unbound_denied)
    rotation_error = public_error_code(rotation_response)
    check(unbound_error == "mfa_required" and "data" in rotation_response,
          "MFA-bound rotation failed: unbound token error=" + unbound_error
          + ", verified token error=" + rotation_error)
    rotation = rotation_response["data"]
    check(rotation["active_key_id"] == next_kid, "Signing key rotation failed")
    print("Production signing-key rotation rejects machine and unverified tokens, then accepts bound human MFA",
          flush=True)
    rotated = keys(base)
    check(set(rotated) == {initial_kid, next_kid}, "Wrong rotated JWKS")
    check(rotated[initial_kid] == before[initial_kid], "Passive public key changed")
    return {"admin": admin, "human": human, "username": username, "user": user,
            "user_password": user_fixture,
            "enrollment": enrollment, "step": step, "enabled": enabled,
            "next_kid": next_kid, "rotated": rotated}


def verify_restart(cmd, base_url, run, compose, work, env, base, admin_fixture, signing):
    admin = signing["admin"]
    user = signing["user"]
    enrollment = signing["enrollment"]
    step = signing["step"]
    enabled = signing["enabled"]
    next_kid = signing["next_kid"]
    rotated = signing["rotated"]
    container_id = cmd(["ps", "-q", "keylo"], "Identify Keylo").strip()
    started = run(["docker", "inspect", "--format", "{{.State.StartedAt}}", container_id],
                  "Read start time").strip()
    cmd(["stop"], "Stop isolated services")

    # Recreate the precise on-disk boundary of an interrupted commit
    # using only this disposable fixture. The Rust subprocess test
    # exercises the actual writer; this check uses the production
    # executable and real Compose restart, not a test-only switch.
    key_dir = work / "keys"
    active_private = key_dir / "private.pem"
    marker = key_dir / "key-id.keylo-pending"
    staging = key_dir / ".keylo-rotation-compose-fixture-0"
    backup = staging / "old"
    original_stat = active_private.stat()
    check(not marker.exists(), "Unexpected pending keyset after rotation")
    staging.mkdir(mode=0o700)
    manifest = json.dumps({"version": 1, "entries": [{
        "target": "/app/keys/private.pem",
        "staging": "/app/keys/.keylo-rotation-compose-fixture-0",
        "original_present": True, "replacement_present": True,
    }]}).encode()
    with os.fdopen(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as pending_file:
        pending_file.write(manifest)
        pending_file.flush()
        os.fsync(pending_file.fileno())
    active_private.rename(backup)
    try:
        replacement = b"synthetic interrupted replacement"
        with os.fdopen(os.open(active_private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as key_file:
            key_file.write(replacement)
            key_file.flush()
            os.fsync(key_file.fileno())
        rejected = subprocess.run(
            compose + ["run", "--rm", "--no-deps", "-T", "keylo"],
            cwd=work, env=env, capture_output=True, text=True, timeout=30,
        )
        check(rejected.returncode != 0, "Interrupted keyset must reject production startup")
        check("JWT key persistence requires operator recovery before startup" in
              (rejected.stdout + rejected.stderr), "Startup did not reject the pending marker")
        check(marker.read_bytes() == manifest, "Startup altered pending marker")
        check(active_private.read_bytes() == replacement, "Startup replaced interrupted key file")
        check(backup.stat().st_ino == original_stat.st_ino, "Startup altered original backup")
        print("Production process rejects interrupted JWT keyset", flush=True)
    finally:
        # Known fixture rollback: restore exactly the original inode.
        # Never read or print the root-owned private key material.
        active_private.unlink(missing_ok=True)
        backup.rename(active_private)
        staging.rmdir()
        marker.unlink()
    check(active_private.stat().st_ino == original_stat.st_ino, "Original signing key not restored")

    cmd(["up", "-d", "--no-build", "--wait", "--wait-timeout", "180"],
        "Restart isolated production services", 210)
    container_id = cmd(["ps", "-q", "keylo"], "Identify restarted Keylo").strip()
    restarted = run(["docker", "inspect", "--format", "{{.State.StartedAt}}", container_id],
                    "Read restart time").strip()
    check(restarted != started, "No actual restart occurred")
    base = base_url()
    ready(base)
    cmd(["exec", "-T", "keylo", "/app/keylo", "healthcheck"],
        "Verify restarted built-in readiness probe", 15)
    check(keys(base) == rotated, "Signing key set not restored after restart")
    request(base, "/protected", token=admin)
    recovered_admin = request(base, "/v1/admin/token", payload={
        "client_id": ADMIN_ID, "client_secret": admin_fixture,
    })["access_token"]
    header = recovered_admin.split(".", 1)[0]
    kid = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))["kid"]
    check(kid == next_kid, "Recovered signer did not issue with the active kid")
    request(base, "/protected", token=recovered_admin)
    print("Production process restarts after operator rollback with restored active and passive keys", flush=True)
    # The enrollment invalidated the old access token. Verify the persisted
    # seed with a fresh password+TOTP login after the process restart.
    request(base, "/v1/auth/me", token=user, status=401)
    fresh_step, fresh_code = next_totp(enrollment["manual_entry_key"], step)
    logged_in = request(base, "/v1/auth/token", payload={
        "client_id": signing["username"], "client_secret": signing["user_password"],
        "totp_code": fresh_code,
    })
    request(base, "/v1/auth/me", token=logged_in["access_token"])
    # Recovery codes are accepted only by the restricted rebind flow.
    origin = "http://127.0.0.1:5173"
    cookie, csrf = anonymous_browser(base, origin)
    rebind_input = {"username": signing["username"], "password": signing["user_password"],
                    "recovery_code": enabled["recovery_codes"][0]}
    pending = request(base, "/api/v1/account/totp/rebind", payload=rebind_input,
                      cookie=cookie, origin=origin, csrf=csrf)
    replay = request(base, "/api/v1/account/totp/rebind", payload=rebind_input,
                     cookie=cookie, origin=origin, csrf=csrf, status=403)
    check(replay.get("code") == "invalid_credentials", "Recovery code replay was not rejected")
    _, replacement_code = current_totp(pending["secret"])
    replacement = request(base, "/api/v1/account/totp/rebind/confirm", payload={
        "enrollment_id": pending["enrollment_id"], "code": replacement_code,
    }, cookie=cookie, origin=origin, csrf=csrf)
    check(replacement["enabled"] is True and len(replacement["recovery_codes"]) == 10,
          "Restricted recovery did not replace the factor")
    request(base, "/v1/auth/me", token=logged_in["access_token"], status=401)
    request(base, "/v1/auth/token", payload={
        "client_id": signing["username"], "client_secret": signing["user_password"],
    }, status=403)
    print("Restart, persisted MFA seed, recovery codes and restored JWT key set passed", flush=True)
    return base, recovered_admin


def verify_database_roles(run, compose, work, env):
    postgres_command = compose + [
        "exec", "-T", "postgres", "psql", "-X", "-qAt",
        "-U", "keylo_migrator", "-d", "keylo", "-v", "ON_ERROR_STOP=1",
    ]

    def postgres_query(sql, label):
        return run(postgres_command + ["-c", sql], label, timeout=10).strip()

    def runtime_postgres_query(sql, label):
        command = (
            'PGPASSWORD="$(cat /run/secrets/.database_runtime_password)" '
            "psql -h 127.0.0.1 -U keylo_runtime -d keylo -X -qAt "
            "-v ON_ERROR_STOP=1 -c " + shlex.quote(sql)
        )
        return run(compose + ["exec", "-T", "postgres", "sh", "-ec", command],
                   label, timeout=15).strip()

    runtime_role = runtime_postgres_query(
        "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolbypassrls "
        "FROM pg_roles WHERE rolname = current_user",
        "Verify runtime database role identity",
    )
    check(runtime_role == "keylo_runtime|f|f|f|f|f",
          "Runtime role must not have administrative PostgreSQL attributes")
    runtime_privileges = runtime_postgres_query(
        "SELECT has_schema_privilege(current_user, 'public', 'USAGE'), "
        "has_schema_privilege(current_user, 'public', 'CREATE'), "
        "has_table_privilege(current_user, 'public.users', 'SELECT'), "
        "has_table_privilege(current_user, 'public.users', 'INSERT'), "
        "has_table_privilege(current_user, 'public.users', 'UPDATE'), "
        "has_table_privilege(current_user, 'public.users', 'DELETE'), "
        "has_table_privilege(current_user, 'public.users', 'TRUNCATE'), "
        "has_table_privilege(current_user, 'public._sqlx_migrations', 'SELECT'), "
        "has_table_privilege(current_user, 'public._sqlx_migrations', 'INSERT')",
        "Verify runtime database role privileges",
    )
    check(runtime_privileges == "t|f|t|t|t|t|f|t|f",
          "Runtime role privileges exceed the deployment boundary")
    forbidden_table = "keylo_runtime_forbidden_" + uuid.uuid4().hex[:12]
    create_probe = subprocess.run(
        compose + [
            "exec", "-T", "postgres", "sh", "-ec",
            'PGPASSWORD="$(cat /run/secrets/.database_runtime_password)" '
            "psql -h 127.0.0.1 -U keylo_runtime -d keylo -X -qAt "
            "-v ON_ERROR_STOP=1 -c " + shlex.quote(
                f'CREATE TABLE public.{forbidden_table} (id integer)'
            ),
        ],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    check(create_probe.returncode != 0,
          "Runtime role must not create application tables")
    truncate_probe = subprocess.run(
        compose + [
            "exec", "-T", "postgres", "sh", "-ec",
            'PGPASSWORD="$(cat /run/secrets/.database_runtime_password)" '
            "psql -h 127.0.0.1 -U keylo_runtime -d keylo -X -qAt "
            "-v ON_ERROR_STOP=1 -c 'TRUNCATE TABLE public.users'",
        ],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    check(truncate_probe.returncode != 0,
          "Runtime role must not truncate application tables")
    print("Production migration and runtime PostgreSQL role boundaries passed", flush=True)
    return postgres_query


def verify_shared_state(cmd, base, recovered_admin, human, username, user_fixture, postgres_query):
    oauth_provider = "compose-state-" + uuid.uuid4().hex
    created = request(base, "/api/oauth/providers", token=recovered_admin, payload={
        "name": oauth_provider,
        "client_id": "fixture-oauth-client",
        "client_secret": secrets.token_urlsafe(24),
        "authorization_url": "https://127.0.0.1:1/authorize",
        "token_url": "https://127.0.0.1:1/token",
        "user_info_url": "https://127.0.0.1:1/user",
        "scope": "profile",
        "redirect_url": "http://127.0.0.1/callback",
    })
    check(created.get("success") is True, "Synthetic OAuth provider creation failed")
    cmd(["up", "-d", "--no-build", "--wait", "--wait-timeout", "180", "keylo-peer"],
        "Start second Keylo instance", 210)
    peer_address = cmd(["port", "keylo-peer", "2345"], "Resolve peer loopback port").strip()
    check(peer_address.startswith("127.0.0.1:"), "Peer port must be isolated")
    peer_base = "http://" + peer_address
    ready(peer_base)
    # The prior fixture has TOTP enabled. Use a separate password-only account
    # for the shared password-lockout contract.
    lockout_user = "compose-fixture-" + uuid.uuid4().hex[:12]
    request(base, "/v1/auth/register", payload={
        "username": lockout_user, "email": lockout_user + "@example.test",
        "password": user_fixture,
    })
    user_credentials = {"client_id": lockout_user, "client_secret": user_fixture}
    check_shared_state(base, peer_base, oauth_provider, postgres_query,
                       user_credentials=user_credentials)
    check_oauth_http_contract(base, postgres_query, recovered_admin, human)
    pending_state, pending_cookie = issue_oauth_state(base, oauth_provider)
    cmd(["stop", "keylo-peer"], "Stop isolated peer", 45)
    cmd(["stop", "postgres"], "Stop isolated PostgreSQL", 45)
    try:
        unavailable = request(base, "/readyz", status=503)
        check(unavailable["error_code"] == "database_not_ready", "Database outage not reported")
        request(base, "/healthz")
        denied = request(base, "/v1/auth/token", payload=user_credentials, status=429)
        check(public_error_code(denied) == "too_many_requests",
              "Unavailable rate-limit storage must deny token issuance")
        callback = oauth_callback_result(base, oauth_provider, pending_state, 503,
                                         pending_cookie, cancelled=True)
        check(callback.get("error") == "OAuth state storage unavailable",
              "OAuth callback must report unavailable state storage")
    finally:
        cmd(["start", "postgres"], "Restore isolated PostgreSQL", 45)
    deadline = time.monotonic() + 90
    while True:
        try:
            ready(base)
            break
        except (OSError, RuntimeError):
            check(time.monotonic() < deadline, "PostgreSQL readiness did not recover")
            time.sleep(2)
    request(base, "/v1/auth/token", payload=user_credentials)
    count = postgres_query(
        "SELECT count(*) FROM public.oauth_authorization_transactions "
        f"WHERE state = '{pending_state}'",
        "Verify pending OAuth state after PostgreSQL recovery",
    )
    check(count == "1", "Unavailable storage consumed the OAuth transaction")
    callback = oauth_callback_result(base, oauth_provider, pending_state, 400,
                                     pending_cookie, cancelled=True)
    check(callback.get("error") == "OAuth authorization cancelled",
          "Recovered OAuth transaction could not be consumed")
    print("Production PostgreSQL outage and recovery passed", flush=True)
