"""Exercise OAuth HTTP contracts against the disposable PostgreSQL deployment."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
import json
import urllib.error
import urllib.parse
import urllib.request

from production_compose_http import check, request, NoRedirect, oauth_callback_result

def check_authorization_requests(
    base, name, redirect, prefix, issue, case, create_fixture, state_ttl
):
    def normal_redirect():
        state, pairs, _ = issue(name)
        query = dict(pairs)
        check(
            len(query) == len(pairs)
            and query.get("client_id") == "fixture-client"
            and (query.get("redirect_uri") == redirect)
            and (query.get("response_type") == "code")
            and (query.get("scope") == "profile")
            and (query.get("state") == state),
            "Ordinary authorization query is incorrect",
        )
        ttl = int(state_ttl(state))
        check(0 < ttl <= 600, "Authorization transaction must have a bounded TTL")
    case("ordinary redirect and transaction lifetime", normal_redirect)
    def encoded_redirect():
        client_id = "fixture+client"
        encoded_name, encoded_callback = create_fixture(
            "encoded", client_id, "?tenant=fixture%20tenant", "profile email"
        )
        _, pairs, _ = issue(
            encoded_name,
            {"prompt": "select_account", "login_hint": "fixture+browser@example.test"},
        )
        query = dict(pairs)
        check(
            len(query) == len(pairs)
            and query.get("tenant") == "fixture tenant"
            and (query.get("client_id") == client_id)
            and (query.get("redirect_uri") == encoded_callback)
            and (query.get("scope") == "profile email")
            and (query.get("prompt") == "select_account")
            and (query.get("login_hint") == "fixture+browser@example.test")
            and (query.get("response_type") == "code"),
            "Configured query and ordinary parameters did not round trip",
        )
    case("existing query and standard URL encoding", encoded_redirect)
    def invalid_authorization_request(
        provider_name, query, status=400, error="Invalid OAuth authorization parameters"
    ):
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()
        )
        url = base + "/v1/auth/oauth/login/" + provider_name
        if query is not None:
            url += "?" + query
        try:
            response = opener.open(url, timeout=15)
        except urllib.error.HTTPError as response_error:
            response = response_error
        with response:
            check(
                response.status == status,
                "Invalid authorization request must return its expected HTTP status",
            )
            check(
                not response.headers.get("Location")
                and (not response.headers.get_all("Set-Cookie", [])),
                "Invalid authorization request must not issue a redirect or transaction cookie",
            )
            result = json.loads(response.read())
            check(
                result.get("success") is False and result.get("error") == error,
                "Invalid authorization request omitted its stable error",
            )
            check(
                response.headers.get("Cache-Control") == "no-store"
                and response.headers.get("Referrer-Policy") == "no-referrer",
                "Authorization error omitted protective response headers",
            )
    case(
        "duplicate ordinary authorization option rejected",
        lambda: invalid_authorization_request(name, "prompt=login&prompt=login"),
    )
    case(
        "incomplete ordinary authorization encoding rejected",
        lambda: invalid_authorization_request(name, "prompt=%"),
    )
    case(
        "unknown provider authorization has protected error response",
        lambda: invalid_authorization_request(
            prefix + "-missing", None, 404, "OAuth provider not found"
        ),
    )
    def cookie_attributes():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing authorization transaction cookie")
        check(
            cookie["secure"]
            and cookie["httponly"]
            and (cookie["samesite"].lower() == "lax")
            and (cookie["path"] == "/")
            and (not cookie["domain"])
            and cookie["max-age"].isdecimal()
            and (0 < int(cookie["max-age"]) <= 600),
            "Authorization cookie attributes are incorrect",
        )
        check(
            len(cookie.value) >= 32 and cookie.value != state,
            "Authorization requires independent browser transaction material",
        )
    case("secure independent browser transaction cookie", cookie_attributes)
    def distinct_transactions():
        first_state, _, first = issue(name)
        second_state, _, second = issue(name)
        check(
            first_state != second_state and first is not None and (second is not None),
            "Independent authorization requests require separate transaction cookies",
        )
        check(
            first.key != second.key and first.value != second.value,
            "Concurrent browser authorization transactions must remain distinct",
        )
    case("separate authorization transactions", distinct_transactions)


def check_provider_lifecycle(base, name, issue, case, create_fixture, provider_ids,
                             human_admin_token, read_state, state_exists):
    check_provider_revision(base, name, issue, case, human_admin_token, read_state, state_exists, provider_ids)
    check_provider_activation(base, name, issue, case, create_fixture, provider_ids, human_admin_token, state_exists)
    check_provider_replacement(base, name, issue, case, create_fixture, provider_ids, human_admin_token, state_exists)


def check_provider_revision(base, name, issue, case, human_admin_token, read_state, state_exists, provider_ids):
    def bound_transaction_record():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing browser proof")
        key = state
        record = json.loads(read_state(key))
        check(
            record.get("version") == 1
            and record.get("state") == state
            and (record.get("purpose") == {"kind": "login"})
            and (record.get("provider_id") == provider_ids[name])
            and (
                record.get("browser_digest")
                == hashlib.sha256(cookie.value.encode()).hexdigest()
            ),
            "Issued transaction record is not bound to its browser and provider",
        )
        check(cookie.value not in json.dumps(record), "Raw browser proof was stored")
        browser = cookie.key + "=" + cookie.value
        result = oauth_callback_result(base, name, state, 400, browser)
        check(
            result.get("error", "").startswith("Failed to exchange code for token:"),
            "Bound transaction did not reach the controlled exchange boundary",
        )
        check(state_exists(key) == "0", "Bound transaction was not consumed")
        replay = oauth_callback_result(base, name, state, 400, browser)
        check(
            replay.get("error") == "Invalid or expired OAuth state",
            "Consumed transaction was not rejected",
        )

    case(
        "versioned transaction record and single consumption", bound_transaction_record
    )

    def missing_browser_context():
        state, _, _ = issue(name)
        result = oauth_callback_result(base, name, state, 400)
        check(
            result.get("error") == "Invalid or expired OAuth state",
            "Missing browser context must be rejected before exchange",
        )

    case("browser context required", missing_browser_context)

    def provider_revision_changed():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing browser proof")
        updated = request(
            base,
            "/api/oauth/providers/" + provider_ids[name],
            payload={"scope": "profile email"},
            token=human_admin_token,
            method="PUT",
        )
        check(
            updated.get("success") is True, "Synthetic provider revision update failed"
        )
        browser = cookie.key + "=" + cookie.value
        key = state
        for attempt in ("changed provider callback", "changed provider replay"):
            result = oauth_callback_result(base, name, state, 400, browser)
            check(
                result == {"success": False, "error": "Invalid or expired OAuth state"},
                attempt + " must return only the public error",
            )
            check(state_exists(key) == "0", attempt + " must leave the state absent")

    case("provider revision bound to issuance", provider_revision_changed)


def check_provider_activation(base, name, issue, case, create_fixture, provider_ids, human_admin_token, state_exists):
    def provider_disable_and_reenable():
        lifecycle_name, _ = create_fixture("lifecycle", "fixture-lifecycle")
        provider_path = "/api/oauth/providers/" + provider_ids[lifecycle_name]
        pending_state, _, pending_cookie = issue(lifecycle_name)
        disabled_state, _, disabled_cookie = issue(lifecycle_name)
        check(
            pending_cookie is not None and disabled_cookie is not None,
            "Missing lifecycle transaction cookies",
        )
        disabled = request(
            base,
            provider_path,
            payload={"active": False},
            token=human_admin_token,
            method="PUT",
        )
        check(disabled.get("success") is True, "Synthetic provider disable failed")
        result = oauth_callback_result(
            base,
            lifecycle_name,
            disabled_state,
            400,
            disabled_cookie.key + "=" + disabled_cookie.value,
        )
        check(
            result.get("error") == "Invalid or expired OAuth state",
            "Disabled provider must reject its pending transaction",
        )
        check(
            state_exists(disabled_state) == "0",
            "Disabled provider callback must consume its matched state",
        )
        reenabled = request(
            base,
            provider_path,
            payload={"active": True},
            token=human_admin_token,
            method="PUT",
        )
        check(reenabled.get("success") is True, "Synthetic provider reenable failed")
        result = oauth_callback_result(
            base,
            lifecycle_name,
            pending_state,
            400,
            pending_cookie.key + "=" + pending_cookie.value,
        )
        check(
            result.get("error") == "Invalid or expired OAuth state",
            "Reenabling a provider must not revive an earlier transaction",
        )
        check(
            state_exists(pending_state) == "0",
            "Stale provider transaction must be consumed",
        )
        fresh_state, _, fresh_cookie = issue(lifecycle_name)
        check(fresh_cookie is not None, "Missing fresh lifecycle cookie")
        fresh = oauth_callback_result(
            base,
            lifecycle_name,
            fresh_state,
            400,
            fresh_cookie.key + "=" + fresh_cookie.value,
            cancelled=True,
        )
        check(
            fresh.get("error") == "OAuth authorization cancelled",
            "Reenabled provider must accept newly issued transactions",
        )

    case(
        "provider disable and reenable invalidate pending transactions",
        provider_disable_and_reenable,
    )


def check_provider_replacement(base, name, issue, case, create_fixture, provider_ids, human_admin_token, state_exists):
    def provider_delete_and_recreate():
        lifecycle_name, _ = create_fixture("replacement", "fixture-replacement")
        old_id = provider_ids[lifecycle_name]
        state, _, cookie = issue(lifecycle_name)
        check(cookie is not None, "Missing replacement transaction cookie")
        deleted = request(
            base,
            "/api/oauth/providers/" + old_id,
            token=human_admin_token,
            method="DELETE",
        )
        check(deleted.get("success") is True, "Synthetic provider deletion failed")
        replacement_name, _ = create_fixture("replacement", "fixture-replacement")
        check(
            replacement_name == lifecycle_name
            and provider_ids[lifecycle_name] != old_id,
            "Replacement provider must have a new identity",
        )
        result = oauth_callback_result(
            base, lifecycle_name, state, 400, cookie.key + "=" + cookie.value
        )
        check(
            result.get("error") == "Invalid or expired OAuth state",
            "Recreating a provider name must not revive an earlier transaction",
        )
        check(
            state_exists(state) == "0", "Replaced provider transaction must be consumed"
        )
        fresh_state, _, fresh_cookie = issue(lifecycle_name)
        check(fresh_cookie is not None, "Missing replacement provider cookie")
        fresh = oauth_callback_result(
            base,
            lifecycle_name,
            fresh_state,
            400,
            fresh_cookie.key + "=" + fresh_cookie.value,
            cancelled=True,
        )
        check(
            fresh.get("error") == "OAuth authorization cancelled",
            "Replacement provider must accept newly issued transactions",
        )

    case(
        "provider deletion and same-name recreation invalidate pending transactions",
        provider_delete_and_recreate,
    )

    def cancelled_transaction():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing browser proof")
        browser = cookie.key + "=" + cookie.value
        result = oauth_callback_result(base, name, state, 400, browser, cancelled=True)
        check(
            result.get("error") == "OAuth authorization cancelled",
            "Authorization cancellation must terminate the matching transaction",
        )
        replay = oauth_callback_result(base, name, state, 400, browser)
        check(
            replay.get("error") == "Invalid or expired OAuth state",
            "Cancelled transaction was not consumed",
        )

    case("provider cancellation terminates transaction", cancelled_transaction)

    def independent_bound_transactions():
        first_state, _, first = issue(name)
        second_state, _, second = issue(name)
        check(first is not None and second is not None, "Missing browser proof")
        for state, proof in ((first_state, first), (second_state, second)):
            result = oauth_callback_result(
                base, name, state, 400, proof.key + "=" + proof.value
            )
            check(
                result.get("error", "").startswith(
                    "Failed to exchange code for token:"
                ),
                "Independent transaction did not reach its controlled exchange boundary",
            )

    case("independent bound transactions remain usable", independent_bound_transactions)


def check_browser_binding(base, name, issue, case, create_fixture, state_exists):
    def assert_rejected(provider, state, cookie):
        result = oauth_callback_result(base, provider, state, 400, cookie)
        check(
            result == {"success": False, "error": "Invalid or expired OAuth state"},
            "Mismatched authorization context must return only the public error",
        )
        check(state_exists(state) == "0", "Rejected transaction must be consumed")

    def mismatched_browser():
        first_state, _, first = issue(name)
        second_state, _, second = issue(name)
        check(first is not None and second is not None, "Missing browser proof")
        assert_rejected(name, first_state, first.key + "=" + second.value)
        replay = oauth_callback_result(
            base, name, first_state, 400, first.key + "=" + first.value
        )
        check(
            replay == {"success": False, "error": "Invalid or expired OAuth state"},
            "Consumed transaction replay must return only the public error",
        )
        check(
            state_exists(first_state) == "0",
            "Replay must leave the previously consumed transaction absent",
        )
        result = oauth_callback_result(
            base, name, second_state, 400, second.key + "=" + second.value
        )
        check(
            result.get("error", "").startswith("Failed to exchange code for token:"),
            "Mismatched browser invalidated an independent transaction",
        )

    case("browser proof bound to exact transaction", mismatched_browser)

    def duplicate_browser_proof():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing browser proof")
        browser = cookie.key + "=" + cookie.value
        assert_rejected(name, state, browser + "; " + browser)

    case("duplicate browser proof rejected", duplicate_browser_proof)

    def mismatched_provider():
        another, _ = create_fixture("other-provider", "fixture-client")
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing browser proof")
        assert_rejected(another, state, cookie.key + "=" + cookie.value)

    case("provider identity bound to exact transaction", mismatched_provider)

    def concurrent_consumption():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing browser proof")
        browser = cookie.key + "=" + cookie.value
        from threading import Barrier

        barrier = Barrier(4, timeout=10)

        def callback(_index):
            barrier.wait()
            return oauth_callback_result(base, name, state, 400, browser)

        with ThreadPoolExecutor(max_workers=4) as workers:
            replies = list(workers.map(callback, range(4)))
        reached = sum(
            (
                item.get("error", "").startswith("Failed to exchange code for token:")
                for item in replies
            )
        )
        rejected = sum(
            (item.get("error") == "Invalid or expired OAuth state" for item in replies)
        )
        check(
            reached == 1 and rejected == 3,
            "Exactly one concurrent callback must reach the controlled exchange boundary",
        )
        check(
            all((not item.get("access_token") for item in replies)),
            "Unreachable synthetic upstream unexpectedly returned token material",
        )
        check(
            state_exists(state) == "0",
            "Concurrent callback did not atomically consume state",
        )

    case("PostgreSQL concurrent callbacks consume exactly once", concurrent_consumption)
