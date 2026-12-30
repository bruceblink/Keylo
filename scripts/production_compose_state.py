"""Check shared PostgreSQL security state through two isolated Keylo instances."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json

from production_compose_http import check, issue_oauth_state, oauth_callback_result, request


def check_shared_state(base, peer, provider, postgres_query, *, user_credentials):
    """Verify OAuth consumption and login lockout across independent processes."""
    state, cookie = issue_oauth_state(base, provider)
    record = postgres_query(
        "SELECT transaction::text FROM public.oauth_authorization_transactions "
        f"WHERE state = '{state}' AND state_key_namespace = 'keylo' "
        "AND state_key_family = 3 AND expires_at > CURRENT_TIMESTAMP",
        "Read typed OAuth transaction",
    )
    payload = json.loads(record)
    proof = cookie.split("=", 1)[1]
    check(payload.get("state") == state and payload.get("purpose") == {"kind": "login"}
          and payload.get("browser_digest") == hashlib.sha256(proof.encode()).hexdigest(),
          "OAuth transaction must bind its browser proof")
    def cancel(endpoint):
        return oauth_callback_result(endpoint, provider, state, 400, cookie, cancelled=True)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(cancel, (base, peer)))
    errors = sorted(result.get("error", "") for result in results)
    check(errors == sorted(("OAuth authorization cancelled", "Invalid or expired OAuth state")),
          "Exactly one process must consume the OAuth transaction")
    count = postgres_query(
        f"SELECT count(*) FROM public.oauth_authorization_transactions WHERE state = '{state}'",
        "Confirm OAuth transaction consumed",
    )
    check(count == "0", "Consumed OAuth transaction remains in PostgreSQL")

    # A missing browser proof consumes its transaction as a terminal rejection.
    missing_state, missing_cookie = issue_oauth_state(base, provider)
    missing = oauth_callback_result(peer, provider, missing_state, 400)
    check(missing.get("error") == "Invalid or expired OAuth state", "Missing browser proof accepted")
    replay = oauth_callback_result(base, provider, missing_state, 400, missing_cookie, cancelled=True)
    check(replay.get("error") == "Invalid or expired OAuth state", "Missing-proof transaction was replayed")

    principal = user_credentials["client_id"]
    check(principal.startswith("compose-fixture-") and principal.replace("-", "").isalnum(),
          "Unexpected synthetic principal")
    bad = {"client_id": principal, "client_secret": "synthetic-wrong-password"}
    request(base, "/v1/auth/token", payload=bad, status=401)
    count = postgres_query(
        "SELECT failed_count FROM public.security_login_states "
        f"WHERE key_namespace = 'keylo' AND key_logical_key = '{principal}'",
        "Read shared login failure",
    )
    check(count == "1", "Login failure was not persisted")
    for endpoint in (peer, base, peer, base):
        request(endpoint, "/v1/auth/token", payload=bad, status=401)
    for endpoint in (base, peer):
        result = request(endpoint, "/v1/auth/token", payload=user_credentials, status=429)
        check(result.get("error") == "too_many_requests", "Shared login lock was not enforced")
    locked = postgres_query(
        "SELECT count(*) FROM public.security_login_states "
        f"WHERE key_namespace = 'keylo' AND key_logical_key = '{principal}' "
        "AND locked_until > CURRENT_TIMESTAMP",
        "Confirm shared login lock",
    )
    check(locked == "1", "Shared login lock was not persisted")
    postgres_query(
        "DELETE FROM public.security_login_states "
        f"WHERE key_namespace = 'keylo' AND key_logical_key = '{principal}'",
        "Remove only the synthetic login lock",
    )
    request(peer, "/v1/auth/token", payload=user_credentials)
    print("Production OAuth consumption and login lock share PostgreSQL across instances", flush=True)
