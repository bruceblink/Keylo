#!/usr/bin/env python3
"""Run a production Compose regression in a disposable CI project.

Only the supplied test image, generated fixture credentials, temporary paths,
and isolated loopback ports are used. Never print response bodies or secrets.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from production_compose_diagnostics import classify_service_output

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://identity.example.test"
ADMIN_ID = "compose-smoke-admin"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def request(base, path, payload=None, token=None, status=200, cookie=None, method=None):
    headers = {"Accept": "application/json"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if cookie is not None:
        headers["Cookie"] = cookie
    req = urllib.request.Request(base + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            actual, response = res.status, res.read()
            content_type = res.headers.get_content_type()
    except urllib.error.HTTPError as res:
        actual, response = res.code, res.read()
        content_type = res.headers.get_content_type()
    # Never include OAuth state, codes, or other query values in diagnostics.
    public_path = urllib.parse.urlsplit(path).path
    allowed = status if isinstance(status, tuple) else (status,)
    check(actual in allowed, f"{req.get_method()} {public_path}: expected {status}, got {actual}")
    return json.loads(response) if response and (content_type == "application/json" or content_type.endswith("+json")) else {}


def public_error_code(body):
    error = body.get("error")
    return error if isinstance(error, str) and error.replace("_", "").isalnum() else "unknown"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def issue_oauth_state(base, provider, status=303):
    # Redirects are never followed. Explicit Cookie header transport models
    # a browser's return of the secure proof in this loopback HTTP harness;
    # actual browser HTTPS navigation is a separate acceptance requirement.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    url = base + "/v1/auth/oauth/login/" + provider
    try:
        response = opener.open(url, timeout=15)
    except urllib.error.HTTPError as response_error:
        response = response_error
    with response:
        actual, location, body = response.status, response.headers.get("Location"), response.read()
        cookies = response.headers.get_all("Set-Cookie", [])
    check(actual == status, f"OAuth login: expected {status}, got {actual}")
    if status == 503:
        check(location is None and not cookies, "Unavailable OAuth state storage must not issue a transaction")
        error = json.loads(body)
        check(error.get("success") is False
              and error.get("error") == "OAuth state storage unavailable",
              "OAuth state storage failure must use its stable public error")
        return None
    check(location is not None, "OAuth login omitted its redirect")
    parsed = urllib.parse.urlsplit(location)
    check((parsed.scheme, parsed.netloc, parsed.path) ==
          ("https", "127.0.0.1:1", "/authorize"),
          "Unexpected synthetic OAuth provider redirect")
    states = urllib.parse.parse_qs(parsed.query).get("state", [])
    check(len(states) == 1, "OAuth login must issue exactly one state")
    check(str(uuid.UUID(states[0])) == states[0], "Unexpected OAuth state format")
    jar = SimpleCookie()
    for value in cookies:
        jar.load(value)
    proof = jar.get("__Host-keylo_oauth_tx_" + uuid.UUID(states[0]).hex)
    check(proof is not None and len(proof.value) == 64, "OAuth login omitted the bound browser proof")
    return states[0], proof.key + "=" + proof.value


def oauth_callback_result(base, provider, state, status, cookie=None, *, cancelled=False):
    fields = {"state": state}
    if cancelled:
        fields["error"] = "access_denied"
    else:
        fields["code"] = "fixture-code"
    query = urllib.parse.urlencode(fields)
    return request(base, "/v1/auth/oauth/callback/" + provider + "?" + query,
                   status=status, cookie=cookie)


def check_oauth_authorization_contract(base, redis_command, machine_admin_token,
                                       human_admin_token):
    """Check ordinary authorization redirects in the disposable Compose fixture.

    Never follow the provider redirect. This is an issuance contract test, not
    a successful upstream OAuth exchange or an actual browser TLS test.
    """
    prefix = "compose-r15-" + uuid.uuid4().hex
    issued_states = set()
    provider_ids = {}
    failures = []

    def create_fixture(label, client_id, authorization_query="", scope="profile"):
        name = prefix + "-" + label
        redirect = "https://keylo.example.test/callback/" + name
        created = request(base, "/api/oauth/providers", token=machine_admin_token, payload={
            "name": name,
            "client_id": client_id,
            "client_secret": secrets.token_urlsafe(24),
            "authorization_url": "https://127.0.0.1:1/authorize" + authorization_query,
            "token_url": "https://127.0.0.1:1/token",
            "user_info_url": "https://127.0.0.1:1/user",
            "scope": scope,
            "redirect_url": redirect,
        })
        check(created.get("success") is True, "R15 synthetic provider creation failed")
        provider_ids[name] = created["data"]["id"]
        return name, redirect

    def issue(name, parameters=None):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        url = base + "/v1/auth/oauth/login/" + name
        if parameters:
            url += "?" + urllib.parse.urlencode(parameters)
        try:
            response = opener.open(url, timeout=15)
        except urllib.error.HTTPError as response_error:
            response = response_error
        with response:
            check(response.status == 303, "Ordinary authorization must redirect")
            location = response.headers.get("Location")
            check(location is not None, "Authorization redirect omitted Location")
            parsed = urllib.parse.urlsplit(location)
            check((parsed.scheme, parsed.netloc, parsed.path) ==
                  ("https", "127.0.0.1:1", "/authorize"),
                  "Unexpected synthetic provider redirect")
            pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            states = [value for key, value in pairs if key == "state"]
            for value in states:
                try:
                    canonical = str(uuid.UUID(value))
                except ValueError:
                    continue
                if canonical == value:
                    issued_states.add(value)
            check(len(states) == 1 and states[0] in issued_states,
                  "Authorization must issue one canonical transaction state")
            jar = SimpleCookie()
            try:
                for value in response.headers.get_all("Set-Cookie", []):
                    jar.load(value)
            except CookieError:
                raise RuntimeError("Invalid authorization cookie syntax") from None
            state = states[0]
            # Missing cookies remain a separate red-test assertion so the
            # ordinary URL tests can run on the unchanged implementation.
            cookie = jar.get("__Host-keylo_oauth_tx_" + uuid.UUID(state).hex)
            return state, pairs, cookie

    def case(label, operation):
        try:
            operation()
        except RuntimeError as error:
            failures.append(label)
            print(f"OAuth authorization contract FAILED: {label}: {error}", flush=True)
        else:
            print(f"OAuth authorization contract passed: {label}", flush=True)

    try:
        name, redirect = create_fixture("normal", "fixture-client")

        def normal_redirect():
            state, pairs, _ = issue(name)
            query = dict(pairs)
            check(len(query) == len(pairs)
                  and query.get("client_id") == "fixture-client"
                  and query.get("redirect_uri") == redirect
                  and query.get("response_type") == "code"
                  and query.get("scope") == "profile"
                  and query.get("state") == state, "Ordinary authorization query is incorrect")
            ttl = int(redis_command(["TTL", "keylo:oauth:state:" + state],
                                    "Check authorization fixture expiry"))
            check(0 < ttl <= 600, "Authorization transaction must have a bounded TTL")

        case("ordinary redirect and transaction lifetime", normal_redirect)

        def encoded_redirect():
            client_id = "fixture+client"
            encoded_name, encoded_callback = create_fixture(
                "encoded", client_id, "?tenant=fixture%20tenant", "profile email")
            _, pairs, _ = issue(encoded_name, {
                "prompt": "select_account", "login_hint": "fixture+browser@example.test",
            })
            query = dict(pairs)
            check(len(query) == len(pairs)
                  and query.get("tenant") == "fixture tenant"
                  and query.get("client_id") == client_id
                  and query.get("redirect_uri") == encoded_callback
                  and query.get("scope") == "profile email"
                  and query.get("prompt") == "select_account"
                  and query.get("login_hint") == "fixture+browser@example.test"
                  and query.get("response_type") == "code",
                  "Configured query and ordinary parameters did not round trip")

        case("existing query and standard URL encoding", encoded_redirect)

        def invalid_authorization_request(provider_name, query, status=400,
                                          error="Invalid OAuth authorization parameters"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
            url = base + "/v1/auth/oauth/login/" + provider_name
            if query is not None:
                url += "?" + query
            try:
                response = opener.open(url, timeout=15)
            except urllib.error.HTTPError as response_error:
                response = response_error
            with response:
                check(response.status == status,
                      "Invalid authorization request must return its expected HTTP status")
                check(not response.headers.get("Location")
                      and not response.headers.get_all("Set-Cookie", []),
                      "Invalid authorization request must not issue a redirect or transaction cookie")
                result = json.loads(response.read())
                check(result.get("success") is False and result.get("error") == error,
                      "Invalid authorization request omitted its stable error")
                check(response.headers.get("Cache-Control") == "no-store"
                      and response.headers.get("Referrer-Policy") == "no-referrer",
                      "Authorization error omitted protective response headers")

        case("duplicate ordinary authorization option rejected",
             lambda: invalid_authorization_request(name, "prompt=login&prompt=login"))
        case("incomplete ordinary authorization encoding rejected",
             lambda: invalid_authorization_request(name, "prompt=%"))
        case("unknown provider authorization has protected error response",
             lambda: invalid_authorization_request(prefix + "-missing", None, 404,
                                                   "OAuth provider not found"))

        def cookie_attributes():
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing authorization transaction cookie")
            check(cookie["secure"] and cookie["httponly"] and
                  cookie["samesite"].lower() == "lax" and cookie["path"] == "/" and
                  not cookie["domain"] and cookie["max-age"].isdecimal() and
                  0 < int(cookie["max-age"]) <= 600,
                  "Authorization cookie attributes are incorrect")
            check(len(cookie.value) >= 32 and cookie.value != state,
                  "Authorization requires independent browser transaction material")

        case("secure independent browser transaction cookie", cookie_attributes)

        def distinct_transactions():
            first_state, _, first = issue(name)
            second_state, _, second = issue(name)
            check(first_state != second_state and first is not None and second is not None,
                  "Independent authorization requests require separate transaction cookies")
            check(first.key != second.key and first.value != second.value,
                  "Concurrent browser authorization transactions must remain distinct")

        case("separate authorization transactions", distinct_transactions)

        def bound_transaction_record():
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing browser proof")
            key = "keylo:oauth:state:" + state
            record = json.loads(redis_command(["GET", key], "Read synthetic transaction record"))
            check(record.get("version") == 1 and record.get("state") == state
                  and record.get("purpose") == {"kind": "login"}
                  and record.get("provider_id") == provider_ids[name]
                  and record.get("browser_digest") == hashlib.sha256(cookie.value.encode()).hexdigest(),
                  "Issued transaction record is not bound to its browser and provider")
            check(cookie.value not in json.dumps(record), "Raw browser proof was stored")
            browser = cookie.key + "=" + cookie.value
            result = oauth_callback_result(base, name, state, 400, browser)
            check(result.get("error", "").startswith("Failed to exchange code for token:"),
                  "Bound transaction did not reach the controlled exchange boundary")
            check(redis_command(["EXISTS", key], "Confirm consumed synthetic transaction") == "0",
                  "Bound transaction was not consumed")
            replay = oauth_callback_result(base, name, state, 400, browser)
            check(replay.get("error") == "Invalid or expired OAuth state",
                  "Consumed transaction was not rejected")

        case("versioned transaction record and single consumption", bound_transaction_record)

        def missing_browser_context():
            state, _, _ = issue(name)
            result = oauth_callback_result(base, name, state, 400)
            check(result.get("error") == "Invalid or expired OAuth state",
                  "Missing browser context must be rejected before exchange")

        case("browser context required", missing_browser_context)

        def provider_revision_changed():
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing browser proof")
            updated = request(base, "/api/oauth/providers/" + provider_ids[name],
                              payload={"scope": "profile email"}, token=human_admin_token,
                              method="PUT")
            check(updated.get("success") is True, "Synthetic provider revision update failed")
            browser = cookie.key + "=" + cookie.value
            key = "keylo:oauth:state:" + state
            for attempt in ("changed provider callback", "changed provider replay"):
                result = oauth_callback_result(base, name, state, 400, browser)
                check(result == {"success": False, "error": "Invalid or expired OAuth state"},
                      attempt + " must return only the public error")
                check(redis_command(["EXISTS", key], "Check changed provider transaction") == "0",
                      attempt + " must leave the state absent")

        case("provider revision bound to issuance", provider_revision_changed)

        def provider_disable_and_reenable():
            lifecycle_name, _ = create_fixture("lifecycle", "fixture-lifecycle")
            provider_path = "/api/oauth/providers/" + provider_ids[lifecycle_name]
            pending_state, _, pending_cookie = issue(lifecycle_name)
            disabled_state, _, disabled_cookie = issue(lifecycle_name)
            check(pending_cookie is not None and disabled_cookie is not None,
                  "Missing lifecycle transaction cookies")

            disabled = request(base, provider_path, payload={"active": False},
                               token=human_admin_token, method="PUT")
            check(disabled.get("success") is True, "Synthetic provider disable failed")
            result = oauth_callback_result(
                base, lifecycle_name, disabled_state, 400,
                disabled_cookie.key + "=" + disabled_cookie.value)
            check(result.get("error") == "Invalid or expired OAuth state",
                  "Disabled provider must reject its pending transaction")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + disabled_state],
                                "Check disabled provider fixture") == "0",
                  "Disabled provider callback must consume its matched state")

            reenabled = request(base, provider_path, payload={"active": True},
                                token=human_admin_token, method="PUT")
            check(reenabled.get("success") is True, "Synthetic provider reenable failed")
            result = oauth_callback_result(
                base, lifecycle_name, pending_state, 400,
                pending_cookie.key + "=" + pending_cookie.value)
            check(result.get("error") == "Invalid or expired OAuth state",
                  "Reenabling a provider must not revive an earlier transaction")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + pending_state],
                                "Check reenabled provider fixture") == "0",
                  "Stale provider transaction must be consumed")
            fresh_state, _, fresh_cookie = issue(lifecycle_name)
            check(fresh_cookie is not None, "Missing fresh lifecycle cookie")
            fresh = oauth_callback_result(
                base, lifecycle_name, fresh_state, 400,
                fresh_cookie.key + "=" + fresh_cookie.value, cancelled=True)
            check(fresh.get("error") == "OAuth authorization cancelled",
                  "Reenabled provider must accept newly issued transactions")

        case("provider disable and reenable invalidate pending transactions",
             provider_disable_and_reenable)

        def provider_delete_and_recreate():
            lifecycle_name, _ = create_fixture("replacement", "fixture-replacement")
            old_id = provider_ids[lifecycle_name]
            state, _, cookie = issue(lifecycle_name)
            check(cookie is not None, "Missing replacement transaction cookie")
            deleted = request(base, "/api/oauth/providers/" + old_id,
                              token=human_admin_token, method="DELETE")
            check(deleted.get("success") is True, "Synthetic provider deletion failed")
            replacement_name, _ = create_fixture("replacement", "fixture-replacement")
            check(replacement_name == lifecycle_name and provider_ids[lifecycle_name] != old_id,
                  "Replacement provider must have a new identity")
            result = oauth_callback_result(
                base, lifecycle_name, state, 400, cookie.key + "=" + cookie.value)
            check(result.get("error") == "Invalid or expired OAuth state",
                  "Recreating a provider name must not revive an earlier transaction")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + state],
                                "Check replaced provider fixture") == "0",
                  "Replaced provider transaction must be consumed")
            fresh_state, _, fresh_cookie = issue(lifecycle_name)
            check(fresh_cookie is not None, "Missing replacement provider cookie")
            fresh = oauth_callback_result(
                base, lifecycle_name, fresh_state, 400,
                fresh_cookie.key + "=" + fresh_cookie.value, cancelled=True)
            check(fresh.get("error") == "OAuth authorization cancelled",
                  "Replacement provider must accept newly issued transactions")

        case("provider deletion and same-name recreation invalidate pending transactions",
             provider_delete_and_recreate)

        def cancelled_transaction():
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing browser proof")
            browser = cookie.key + "=" + cookie.value
            result = oauth_callback_result(base, name, state, 400, browser, cancelled=True)
            check(result.get("error") == "OAuth authorization cancelled",
                  "Authorization cancellation must terminate the matching transaction")
            replay = oauth_callback_result(base, name, state, 400, browser)
            check(replay.get("error") == "Invalid or expired OAuth state",
                  "Cancelled transaction was not consumed")

        case("provider cancellation terminates transaction", cancelled_transaction)

        def independent_bound_transactions():
            first_state, _, first = issue(name)
            second_state, _, second = issue(name)
            check(first is not None and second is not None, "Missing browser proof")
            for state, proof in ((first_state, first), (second_state, second)):
                result = oauth_callback_result(base, name, state, 400, proof.key + "=" + proof.value)
                check(result.get("error", "").startswith("Failed to exchange code for token:"),
                      "Independent transaction did not reach its controlled exchange boundary")

        case("independent bound transactions remain usable", independent_bound_transactions)


        def assert_rejected(provider, state, cookie):
            result = oauth_callback_result(base, provider, state, 400, cookie)
            check(result == {"success": False, "error": "Invalid or expired OAuth state"},
                  "Mismatched authorization context must return only the public error")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + state],
                                "Check terminal synthetic transaction") == "0",
                  "Rejected transaction must be consumed")

        def mismatched_browser():
            first_state, _, first = issue(name)
            second_state, _, second = issue(name)
            check(first is not None and second is not None, "Missing browser proof")
            assert_rejected(name, first_state, first.key + "=" + second.value)
            # Replay with the original, matching proof must still be rejected
            # after the first callback consumed the valid record.
            replay = oauth_callback_result(base, name, first_state, 400,
                                           first.key + "=" + first.value)
            check(replay == {"success": False, "error": "Invalid or expired OAuth state"},
                  "Consumed transaction replay must return only the public error")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + first_state],
                                "Check terminal replay transaction") == "0",
                  "Replay must leave the previously consumed transaction absent")
            # A rejected transaction must not consume the other transaction.
            result = oauth_callback_result(base, name, second_state, 400,
                                           second.key + "=" + second.value)
            check(result.get("error", "").startswith("Failed to exchange code for token:"),
                  "Mismatched browser invalidated an independent transaction")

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

        def mismatched_link_purpose():
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing browser proof")
            key = "keylo:oauth:state:" + state
            record = json.loads(redis_command(["GET", key], "Read owned synthetic login record"))
            check(record.get("version") == 1 and record.get("state") == state
                  and record.get("provider_id") == provider_ids[name]
                  and record.get("purpose") == {"kind": "login"}
                  and record.get("browser_digest") == hashlib.sha256(cookie.value.encode()).hexdigest(),
                  "Expected a valid bound login record")
            # Only this disposable record is changed. The existing proof,
            # provider revision and absolute deadline must stay identical.
            link_record = {**record, "purpose": {
                "kind": "link", "user_id": "synthetic-link-user",
                "principal_id": "synthetic-link-principal",
                "organization_id": "synthetic-link-organization",
                "token_id": "synthetic-link-token",
            }}
            value = json.dumps(link_record, separators=(",", ":"))
            check(redis_command(["SET", key, value, "XX", "EXAT", str(record["expires_at"])],
                                "Install owned synthetic Link purpose") == "OK",
                  "Could not prepare Link purpose fixture")
            check(json.loads(redis_command(["GET", key], "Confirm Link fixture")) == link_record
                  and int(redis_command(["TTL", key], "Confirm Link fixture is live")) > 0,
                  "Link purpose fixture was not live and unchanged")
            browser = cookie.key + "=" + cookie.value
            assert_rejected(name, state, browser)
            assert_rejected(name, state, browser)

        case("Link purpose cannot authorize login or replay", mismatched_link_purpose)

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
            reached = sum(item.get("error", "").startswith("Failed to exchange code for token:")
                          for item in replies)
            rejected = sum(item.get("error") == "Invalid or expired OAuth state"
                           for item in replies)
            check(reached == 1 and rejected == 3,
                  "Exactly one concurrent callback must reach the controlled exchange boundary")
            check(all(not item.get("access_token") for item in replies),
                  "Unreachable synthetic upstream unexpectedly returned token material")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + state],
                                "Check concurrently consumed synthetic transaction") == "0",
                  "Concurrent callback did not atomically consume state")

        case("Redis concurrent callbacks consume exactly once", concurrent_consumption)

        def reject_incompatible_record(transform, *, replay=False):
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing browser proof")
            key = "keylo:oauth:state:" + state
            record = json.loads(redis_command(["GET", key], "Read owned synthetic transaction"))
            check(record.get("version") == 1 and record.get("state") == state,
                  "Invalid current-version fixture")
            value = transform(record)
            # Only replace a state issued by this disposable test. Keep the
            # Redis key live so rejection tests the record, not a missing key.
            check(redis_command(["SET", key, value, "XX", "EX", "120"],
                                "Install incompatible synthetic transaction") == "OK",
                  "Could not prepare incompatible transaction fixture")
            check(0 < int(redis_command(["TTL", key],
                                        "Confirm incompatible fixture is live")) <= 120,
                  "Incompatible record fixture expired before callback")
            check(redis_command(["GET", key], "Read incompatible fixture bytes") == value,
                  "Incompatible record must match the installed fixture")
            browser = cookie.key + "=" + cookie.value
            assert_rejected(name, state, browser)
            if replay:
                assert_rejected(name, state, browser)

        def changed_record(field, value):
            def transform(record):
                return json.dumps({**record, field: value}, separators=(",", ":"))
            return transform

        # The released pre-R15 implementation stores exactly the string "1".
        # A legacy marker cannot be accepted as a bound transaction, even
        # when the caller otherwise has the correct new browser proof.
        case("legacy marker requires authorization restart",
             lambda: reject_incompatible_record(lambda _record: "1", replay=True))
        case("malformed versioned record rejected",
             lambda: reject_incompatible_record(lambda _record: "{"))
        case("unsupported transaction record version rejected",
             lambda: reject_incompatible_record(changed_record("version", 2)))
        case("version 99 transaction rejected and cannot replay",
             lambda: reject_incompatible_record(changed_record("version", 99), replay=True))
        case("transaction record must match its storage key",
             lambda: reject_incompatible_record(changed_record("state", str(uuid.uuid4()))))
        case("expired record rejected even before Redis key expiry",
             lambda: reject_incompatible_record(changed_record("expires_at", int(time.time()) - 1)))
        case("record lifetime cannot exceed issuance contract",
             lambda: reject_incompatible_record(changed_record("expires_at", int(time.time()) + 3600)))

        def fresh_transaction_after_incompatible_records():
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing browser proof after incompatible records")
            result = oauth_callback_result(base, name, state, 400, cookie.key + "=" + cookie.value)
            check(result.get("error", "").startswith("Failed to exchange code for token:"),
                  "Fresh versioned transaction failed after incompatible records")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + state],
                                "Confirm fresh fixture was consumed") == "0",
                  "Fresh transaction was not consumed")

        case("fresh versioned authorization remains usable", fresh_transaction_after_incompatible_records)

        def invalid_callback_outcome(extra_fields):
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing callback transaction cookie")
            query = urllib.parse.urlencode([("state", state), *extra_fields])
            result = request(base, "/v1/auth/oauth/callback/" + name + "?" + query,
                             status=400, cookie=cookie.key + "=" + cookie.value)
            check(result.get("error") == "Invalid OAuth callback parameters",
                  "Invalid callback outcome must use the stable parameter error")
            check(not result.get("access_token"), "Invalid outcome returned token material")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + state],
                                "Check terminal callback state") == "0",
                  "Unambiguous terminal callback must consume its transaction")

        case("callback outcome must be present",
             lambda: invalid_callback_outcome([]))
        case("callback outcome cannot contain an empty code",
             lambda: invalid_callback_outcome([("code", "")]))
        case("callback outcome cannot contain an empty error",
             lambda: invalid_callback_outcome([("error", "")]))
        case("callback code and error are mutually exclusive",
             lambda: invalid_callback_outcome([("code", "fixture-code"), ("error", "access_denied")]))
        case("callback outcome cannot be whitespace only",
             lambda: invalid_callback_outcome([("error", " ")]))

        def valid_extension_on_cancellation():
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing callback transaction cookie")
            query = urllib.parse.urlencode({"state": state, "error": "access_denied",
                                           "error_description": "Fixture cancelled",
                                           "provider_extension": "ordinary metadata"})
            result = request(base, "/v1/auth/oauth/callback/" + name + "?" + query,
                             status=400, cookie=cookie.key + "=" + cookie.value)
            check(result.get("error") == "OAuth authorization cancelled",
                  "Valid extension metadata must not prevent cancellation")
            check(redis_command(["EXISTS", "keylo:oauth:state:" + state],
                                "Check cancelled extension fixture") == "0",
                  "Valid cancellation must consume its transaction")

        case("ordinary callback extension metadata is accepted", valid_extension_on_cancellation)

        def reject_structural_callback(extra_query, *, duplicate_state=False):
            state, _, cookie = issue(name)
            check(cookie is not None, "Missing callback transaction cookie")
            key = "keylo:oauth:state:" + state
            browser = cookie.key + "=" + cookie.value
            original_record = redis_command(["GET", key], "Read structural callback record")
            initial_ttl = int(redis_command(["TTL", key], "Observe structural callback TTL"))
            check(bool(original_record) and initial_ttl > 0,
                  "Structural callback fixture must be live")
            if duplicate_state:
                extra_query = urllib.parse.urlencode({"state": state, "error": "access_denied"})
            query = urllib.parse.urlencode({"state": state}) + "&" + extra_query
            path = "/v1/auth/oauth/callback/" + name + "?" + query
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
            req = urllib.request.Request(base + path, headers={"Cookie": browser})
            try:
                response = opener.open(req, timeout=15)
            except urllib.error.HTTPError as response_error:
                response = response_error
            with response:
                check(response.status == 400, "Structurally invalid callback must fail")
                check(response.headers.get("Cache-Control") == "no-store"
                      and response.headers.get("Referrer-Policy") == "no-referrer",
                      "Invalid callback omitted protective response headers")
                check(not response.headers.get_all("Set-Cookie", []),
                      "Structural error must not retire an ambiguous transaction cookie")
                check(not response.headers.get("Location"),
                      "Structural error must not redirect")
                result = json.loads(response.read())
                check(result == {"success": False, "error": "Invalid OAuth callback parameters"},
                      "Invalid callback must return only its stable public error")
            check(redis_command(["EXISTS", key], "Check unconsumed callback fixture") == "1",
                  "Structural error must not consume a transaction")
            check(redis_command(["GET", key], "Read retained structural callback record") == original_record
                  and 0 < int(redis_command(["TTL", key], "Observe retained callback TTL")) <= initial_ttl,
                  "Structural error must preserve original live record and not extend TTL")
            cancelled = oauth_callback_result(base, name, state, 400, browser, cancelled=True)
            check(cancelled.get("error") == "OAuth authorization cancelled",
                  "Corrected callback could not finish the transaction")
            check(redis_command(["EXISTS", key], "Check corrected callback fixture") == "0",
                  "Corrected callback must consume its transaction")

        case("duplicate state rejected before consumption",
             lambda: reject_structural_callback("", duplicate_state=True))
        case("duplicate callback fields rejected before consumption",
             lambda: reject_structural_callback("error=access_denied&error=access_denied"))
        case("malformed callback form encoding rejected before consumption",
             lambda: reject_structural_callback("error=access_denied&provider_extension=%"))
    finally:
        # Only state keys issued to this disposable synthetic fixture are touched.
        for state in sorted(issued_states):
            redis_command(["DEL", "keylo:oauth:state:" + state], "Clean authorization fixture")
    check(not failures, f"{len(failures)} OAuth authorization contract cases failed")
    print("Production OAuth authorization issuance contract passed", flush=True)


def ready(base):
    result = request(base, "/readyz")
    check(result["status"] == "ok", "Readiness failed")
    check(result["checks"]["database"] == "ok", "PostgreSQL not ready")
    check(result["checks"]["redis"] == "ok", "Redis not ready")
    check(result["checks"]["setup"]["completed"] is True, "Setup not persisted")


def keys(base):
    return {item["kid"]: item for item in request(base, "/.well-known/jwks.json")["keys"]}


def current_totp(seed):
    step = int(time.time()) // 30
    raw = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    digest = hmac.new(raw, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return step, f"{number % 1000000:06d}"


def next_totp(seed, previous_step):
    deadline = time.monotonic() + 35
    while int(time.time()) // 30 <= previous_step:
        check(time.monotonic() < deadline, "Fresh TOTP step unavailable")
        time.sleep(1)
    step, code = current_totp(seed)
    check(step > previous_step, "TOTP replay")
    return step, code


def check_login_lockout(base, redis_command, postgres_query, session_gate, admin_token,
                        human_admin_credentials, human_admin_totp_seed,
                        human_admin_last_totp_step, user_credentials, admin_credentials):
    """Exercise the real lock store with only disposable Compose principals."""
    client_id = "compose-lockout-" + uuid.uuid4().hex
    redirect = "https://client.example.test/callback"
    created = request(base, "/v1/admin/oidc/clients", token=admin_token, payload={
        "client_id": client_id, "name": "Compose lockout regression",
        "client_type": "public", "redirect_uris": [redirect],
    })
    check(created.get("success") is True, "Synthetic OIDC client creation failed")
    service_id = "compose-service-lockout-" + uuid.uuid4().hex
    service_secret = secrets.token_urlsafe(32)
    service_payload = {
        "service_id": service_id,
        "service_secret": service_secret,
        "name": "Compose service lockout regression",
        "allowed_scopes": ["read"],
        "allowed_audiences": ["fixture-api"],
    }
    machine_denied = request(base, "/v1/admin/services", token=admin_token,
                             payload=service_payload, status=403)
    check(machine_denied.get("error") == "insufficient_role"
          and machine_denied.get("code") == 1014,
          "Machine service creation must return the stable insufficient-role error")
    human_admin_token = request(base, "/v1/auth/token", payload=human_admin_credentials)["access_token"]
    _, proof_code = next_totp(human_admin_totp_seed, human_admin_last_totp_step)
    proof = request(base, "/v1/user/mfa/verify", token=human_admin_token,
                    payload={"totp_code": proof_code})["data"]
    check(proof["method"] == "totp", "Named admin MFA proof failed before service fixture")
    registered = request(base, "/v1/admin/services", token=human_admin_token,
                         payload=service_payload)
    check(registered.get("service_id") == service_id, "Synthetic service registration failed")
    service_credentials = {"client_id": service_id, "client_secret": service_secret}
    wrong_secret = secrets.token_urlsafe(32)
    failures = []

    def login(endpoint, credentials, correct, status, error=None):
        password = credentials["client_secret"] if correct else wrong_secret
        if endpoint != "/v1/oidc/login":
            if endpoint == "/v1/service/token":
                payload = {
                    "service_id": credentials["client_id"], "service_secret": password,
                    "scope": "read", "audience": "fixture-api",
                }
            else:
                payload = {"client_id": credentials["client_id"], "client_secret": password}
            response = request(base, endpoint, payload=payload, status=status)
            if status == 200:
                check(bool(response.get("access_token")), "Expected an access token")
            if error:
                check(response.get("error") == error, "Unexpected login error contract")
            return

        form = urllib.parse.urlencode({
            "response_type": "code", "client_id": client_id,
            "redirect_uri": redirect, "scope": "openid profile",
            "state": "lockout-fixture", "nonce": "lockout-fixture",
            "code_challenge": "a" * 43, "code_challenge_method": "S256",
            "username": credentials["client_id"], "password": password,
        }).encode()
        req = urllib.request.Request(base + endpoint, data=form, headers={
            "Content-Type": "application/x-www-form-urlencoded",
        })
        opener = urllib.request.build_opener(NoRedirect())
        try:
            response = opener.open(req, timeout=15)
        except urllib.error.HTTPError as response_error:
            response = response_error
        with response:
            check(response.status == status,
                  f"OIDC login: expected {status}, got {response.status}")
            check(bool(response.headers.get("Set-Cookie")) == (correct and status == 200),
                  "OIDC login returned an unexpected session cookie")
            body = response.read()
            if error:
                check(json.loads(body).get("error") == error,
                      "Unexpected OIDC login error contract")

    def case(label, callback, lock_key, fail_key):
        # Isolate cases so the old implementation's first failure cannot
        # conceal the other defects. Never include credentials or bodies.
        redis_command(["DEL", lock_key, fail_key], "Reset synthetic lockout fixture")
        try:
            callback()
        except RuntimeError as error:
            failures.append(label)
            print(f"Lockout regression FAILED: {label}: {error}", flush=True)
        else:
            print(f"Lockout regression passed: {label}", flush=True)
        finally:
            redis_command(["DEL", lock_key, fail_key], "Clean synthetic lockout fixture")

    for endpoint, credentials in (
        ("/v1/auth/token", user_credentials),
        ("/v1/admin/token", admin_credentials),
        ("/v1/oidc/login", user_credentials),
        ("/v1/service/token", service_credentials),
    ):
        principal = credentials["client_id"]
        if endpoint == "/v1/service/token":
            principal = "service-token:failure:" + hashlib.sha256(principal.encode()).hexdigest()
        lock_key = "keylo:auth:lock:" + principal
        fail_key = "keylo:auth:fail:" + principal
        # All password entry points now return the backend JSON error contract.
        wrong_status = 401
        wrong_error = "wrong_credentials"

        def control():
            login(endpoint, credentials, False, wrong_status, wrong_error)
            check(redis_command(["GET", fail_key], "Read failure fixture") == "1",
                  "A credential failure must increment the shared counter")
            ttl = int(redis_command(["TTL", fail_key], "Read failure fixture expiry"))
            check(0 < ttl <= 300, "Failure counter must expire")
            login(endpoint, credentials, True, 200)
            check(redis_command(["EXISTS", lock_key, fail_key],
                                "Check cleared lockout fixture") == "0",
                  "Successful login must clear the failure counter")

        def active_lock():
            redis_command(["SET", lock_key, str(int(time.time()) + 60), "EX", "60"],
                          "Install active synthetic lock")
            login(endpoint, credentials, True, 429, "too_many_requests")

        def malformed_lock():
            redis_command(["SET", lock_key, "fixture-not-an-integer", "EX", "120"],
                          "Install malformed lock fixture")
            login(endpoint, credentials, True, 503, "login_lockout_unavailable")

        def invalid_counter(value):
            redis_command(["SET", fail_key, value, "EX", "120"],
                          "Install synthetic failure counter")
            login(endpoint, credentials, False, 503, "login_lockout_unavailable")

        def wide_counter():
            redis_command(["SET", fail_key, "4294967296", "EX", "120"],
                          "Install wide failure counter")
            login(endpoint, credentials, False, wrong_status, wrong_error)
            marker = redis_command(["GET", lock_key], "Read synthetic lock marker")
            check(marker.isdecimal() and int(marker) > int(time.time()),
                  "A large count must cross the threshold without narrowing")
            ttl = int(redis_command(["TTL", lock_key], "Read lock expiry"))
            check(0 < ttl <= 300, "Account lock must expire")
            login(endpoint, credentials, True, 429, "too_many_requests")

        def repair_expiry():
            redis_command(["SET", fail_key, "1"], "Install counter without TTL")
            login(endpoint, credentials, False, wrong_status, wrong_error)
            check(redis_command(["GET", fail_key], "Read repaired counter") == "2",
                  "Counter increment was not confirmed")
            ttl = int(redis_command(["TTL", fail_key], "Read repaired expiry"))
            check(0 < ttl <= 300, "Counter expiry was not repaired")
            login(endpoint, credentials, True, 200)
            check(redis_command(["EXISTS", lock_key, fail_key],
                                "Read cleared fixture") == "0",
                  "Successful login must clear both keys")

        for label, callback in (
            ("control", control),
            ("active lock", active_lock),
            ("malformed lock", malformed_lock),
            ("non-integer counter", lambda: invalid_counter("fixture-not-an-integer")),
            ("overflow counter", lambda: invalid_counter("9223372036854775807")),
            ("wide counter", wide_counter),
            ("expiry repair and clear", repair_expiry),
        ):
            case(f"{endpoint} {label}", callback, lock_key, fail_key)

    principal = user_credentials["client_id"]
    lock_key = "keylo:auth:lock:" + principal
    fail_key = "keylo:auth:fail:" + principal

    def shared_lock():
        # Default threshold is five. Two different password entry points
        # must contribute to the same principal's failure count.
        for _ in range(3):
            login("/v1/auth/token", user_credentials, False, 401, "wrong_credentials")
        for _ in range(2):
            login("/v1/oidc/login", user_credentials, False, 401, "wrong_credentials")
        login("/v1/auth/token", user_credentials, True, 429, "too_many_requests")
        login("/v1/oidc/login", user_credentials, True, 429, "too_many_requests")
        # Shorten only this synthetic lock's TTL to exercise actual expiry
        # without sleeping for the full production lockout duration.
        check(redis_command(["EXPIRE", lock_key, "1"], "Shorten synthetic lock TTL") == "1",
              "Expected an existing shared lock")
        deadline = time.monotonic() + 5
        while redis_command(["EXISTS", lock_key], "Wait for fixture expiry") != "0":
            check(time.monotonic() < deadline, "Synthetic lock did not expire")
            time.sleep(0.2)
        login("/v1/auth/token", user_credentials, True, 200)
        login("/v1/oidc/login", user_credentials, True, 200)

    case("API/OIDC shared lock and expiry", shared_lock, lock_key, fail_key)
    # A distinct disposable user keeps the concurrency cases independent
    # of the existing scoped rate-limit counters.
    race_principal = "compose-lockout-race-" + uuid.uuid4().hex
    race_password = secrets.token_urlsafe(24) + "Aa1!"
    request(base, "/v1/auth/register", payload={
        "username": race_principal, "email": race_principal + "@example.test",
        "password": race_password,
    })
    race_credentials = {"client_id": race_principal, "client_secret": race_password}
    race_lock = "keylo:auth:lock:" + race_principal
    race_fail = "keylo:auth:fail:" + race_principal

    def wait_for_expiry(key):
        check(redis_command(["EXPIRE", key, "1"], "Shorten synthetic expiry") == "1",
              "Expected an existing synthetic key")
        deadline = time.monotonic() + 5
        while redis_command(["EXISTS", key], "Wait for synthetic expiry") != "0":
            check(time.monotonic() < deadline, "Synthetic key did not expire")
            time.sleep(0.2)

    def concurrent_failures():
        # All requests exercise the actual server, including its shared
        # per-principal guard. Requests that reach the initial lock check
        # after the threshold may receive 429 rather than 401.
        def wrong(_):
            response = request(base, "/v1/auth/token", payload={
                "client_id": race_principal, "client_secret": wrong_secret,
            }, status=(401, 429))
            check(response.get("error") in ("wrong_credentials", "too_many_requests")
                  and not response.get("access_token"), "Unexpected concurrent response")
            return response["error"]
        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(wrong, range(8)))
        check(results.count("wrong_credentials") >= 5, "Threshold was not exercised")
        marker = redis_command(["GET", race_lock], "Read concurrent lock")
        check(marker.isdecimal() and int(marker) > int(time.time()),
              "Concurrent failures must establish a lock")
        check(redis_command(["EXISTS", race_fail], "Check retired counter") == "0",
              "Threshold transition must retire the failure counter")
        login("/v1/auth/token", race_credentials, False, 429, "too_many_requests")
        login("/v1/oidc/login", race_credentials, True, 429, "too_many_requests")
        check(redis_command(["GET", race_lock], "Check preserved deadline") == marker,
              "Later requests must not extend or remove the active lock")
        wait_for_expiry(race_lock)
        login("/v1/auth/token", race_credentials, True, 200)

    def inflight_oidc_clear():
        # Observe a real PostgreSQL insert waiting behind a test-owned lock.
        # Correct credentials already passed the initial Redis check. Install
        # the lock through actual failed API logins before allowing the
        # browser session insert to complete.
        with ThreadPoolExecutor(max_workers=1) as workers:
            with session_gate() as blocker:
                pending = workers.submit(login, "/v1/oidc/login", race_credentials,
                                         True, 429, "too_many_requests")
                deadline = time.monotonic() + 10
                while postgres_query(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation = "
                    "'oidc_browser_sessions'::regclass AND mode = 'RowExclusiveLock' "
                    f"AND NOT granted AND {blocker} = ANY(pg_blocking_pids(pid)))",
                    "Observe blocked OIDC insert",
                ) != "t":
                    check(not pending.done() and time.monotonic() < deadline,
                          "OIDC request did not reach the gated insert")
                    time.sleep(0.1)
                for _ in range(5):
                    login("/v1/auth/token", race_credentials, False, 401, "wrong_credentials")
                marker = redis_command(["GET", race_lock], "Read intervening lock")
                check(marker.isdecimal() and int(marker) > int(time.time()),
                      "Concurrent failure did not establish a lock")
            pending.result(timeout=15)
        check(redis_command(["GET", race_lock], "Read retained lock") == marker,
              "Denied OIDC clear must retain the new active lock")
        # The generated username consists only of a fixed prefix and a UUID.
        check(race_principal.isascii() and race_principal.replace("-", "").isalnum(),
              "Unexpected synthetic principal format")
        active = postgres_query(
            "SELECT COUNT(*) FROM oidc_browser_sessions s JOIN users u ON u.id = s.user_id "
            f"WHERE u.username = '{race_principal}' AND s.revoked_at IS NULL",
            "Check unissued browser session was revoked",
        )
        check(active == "0", "An unissued browser session remained active")

    def incomplete_transition():
        # An already exhausted counter can survive a failed lock write.
        # A valid credential must not clear it and obtain a token.
        redis_command(["SET", race_fail, "5", "EX", "120"],
                      "Install incomplete threshold fixture")
        login("/v1/auth/token", race_credentials, True, 429, "too_many_requests")
        check(redis_command(["EXISTS", race_lock], "Check recovered lock") == "1",
              "Threshold recovery must install a lock")
        check(redis_command(["EXISTS", race_fail], "Check retired counter") == "0",
              "Recovered transition must retire the counter")

    def stale_marker():
        # Existing keys are never overwritten or deleted by a successful
        # login. An inconsistent stale marker must not let a threshold
        # crossing grant access; physical expiry permits recovery.
        redis_command(["SET", race_lock, str(int(time.time()) - 1), "EX", "120"],
                      "Install stale marker with inconsistent TTL")
        login("/v1/auth/token", race_credentials, True, 200)
        redis_command(["SET", race_fail, "4", "EX", "120"],
                      "Install near-threshold fixture")
        login("/v1/auth/token", race_credentials, False, 503, "login_lockout_unavailable")
        login("/v1/auth/token", race_credentials, True, 503, "login_lockout_unavailable")
        check(redis_command(["GET", race_fail], "Check retained exhausted count") == "5",
              "Failed lock installation must retain the exhausted counter")
        wait_for_expiry(race_lock)
        login("/v1/auth/token", race_credentials, True, 429, "too_many_requests")
        wait_for_expiry(race_lock)
        login("/v1/auth/token", race_credentials, True, 200)

    case("Redis concurrent HTTP threshold transition", concurrent_failures, race_lock, race_fail)
    case("Redis in-flight OIDC clear preserves new lock", inflight_oidc_clear, race_lock, race_fail)
    case("Redis incomplete threshold recovery", incomplete_transition, race_lock, race_fail)
    case("Redis inconsistent stale marker recovery", stale_marker, race_lock, race_fail)
    check(not failures, f"{len(failures)} lockout regression cases failed")
    return human_admin_token


def verify(image):
    project = "keylo-ci-" + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix=project + "-") as directory:
        work = Path(directory)
        shutil.copyfile(ROOT / "docker-compose.yml", work / "docker-compose.yml")
        shutil.copytree(ROOT / "docker/postgres-init", work / "docker/postgres-init")
        env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
        admin_fixture = secrets.token_urlsafe(24) + "Aa1!"
        user_fixture = secrets.token_urlsafe(24) + "Aa1!"
        human_admin_username = "compose-human-" + uuid.uuid4().hex[:12]
        human_admin_email = human_admin_username + "@example.test"
        human_admin_password = secrets.token_urlsafe(24) + "Aa1!"
        # Supply a generated credential to the existing fixture generator.
        # Keep it only in memory after the generator consumes the input.
        redis_fixture = secrets.token_urlsafe(32)
        fixture_secrets = work / ".secrets"
        fixture_secrets.mkdir(mode=0o700)
        with os.fdopen(os.open(fixture_secrets / ".redis_password",
                               os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as fixture_file:
            fixture_file.write(redis_fixture)
        env.update(
            ENVIRONMENT="production",
            OIDC_PUBLIC_ISSUER=ISSUER,
            MFA_SECRET_KEY=secrets.token_hex(16),
            ADMIN_CLIENT_ID=ADMIN_ID,
            ADMIN_CLIENT_SECRET=admin_fixture,
            ENABLE_SETUP_WIZARD="true",
            SERVER_PORT="18435",
            POSTGRES_PORT="18432",
            JWT_KEYS_DIR="./keys",
            LOG_TO_FILE="false",
            KEYLO_RUST_LOG="keylo=info",
        )

        def run(args, label, timeout=180, **kwargs):
            result = subprocess.run(
                args, cwd=work, env=kwargs.get("env", env),
                capture_output=True, text=True, timeout=timeout,
            )
            check(result.returncode == 0, f"{label} failed (exit {result.returncode})")
            return result.stdout

        fixture_tool = [sys.executable, str(ROOT / "scripts/secret_tool.py")]
        run(fixture_tool + ["generate-deployment", "--keep-database-plain"], "Generate CI fixtures")
        check(not (fixture_secrets / ".redis_password").exists(),
              "Fixture generator must remove its plaintext input")
        check((fixture_secrets / ".database_runtime_password").exists(),
              "Fixture generator must retain the runtime role password for PostgreSQL init")
        run(fixture_tool + ["generate-rsa"], "Generate CI signing keys")
        (work / "logs").mkdir()
        compose = [
            "docker", "compose", "--project-name", project, "--project-directory",
            str(work), "--env-file", "/dev/null", "-f", str(work / "docker-compose.yml"),
        ]
        config = json.loads(run(compose + ["config", "--format", "json"], "Render Compose"))
        services = config["services"]
        service = services["keylo"]
        migration_service = services["keylo-migrate"]
        postgres_healthcheck = services["postgres"]["healthcheck"]["test"]
        postgres_healthcheck_command = " ".join(postgres_healthcheck)
        postgres_entrypoint = services["postgres"].get("entrypoint")
        postgres_volume_targets = {
            volume["target"] for volume in services["postgres"].get("volumes", [])
        }
        check(services["postgres"]["environment"]["POSTGRES_USER"] == "keylo_migrator",
              "PostgreSQL migration role mapping")
        check(postgres_entrypoint == ["/usr/local/bin/keylo-postgres-entrypoint.sh"],
              "PostgreSQL secret entrypoint mapping")
        check("/docker-entrypoint-initdb.d/01-create-runtime-role.sh" in postgres_volume_targets
              and "/usr/local/bin/keylo-postgres-entrypoint.sh" in postgres_volume_targets,
              "PostgreSQL initialization wrapper mounts")
        check("PGPASSWORD=" in postgres_healthcheck_command
              and "/run/postgresql/.keylo-migrator-password" in postgres_healthcheck_command
              and "pg_isready -h 127.0.0.1" in postgres_healthcheck_command
              and "psql -h 127.0.0.1" in postgres_healthcheck_command
              and "pg_roles" in postgres_healthcheck_command
              and "POSTGRES_RUNTIME_USER" in postgres_healthcheck_command,
              "PostgreSQL healthcheck must verify the runtime role over TCP")
        check(service["environment"]["DATABASE_URL"].startswith("postgres://keylo_runtime@"),
              "Runtime database role mapping")
        check(service["environment"]["RUN_DATABASE_MIGRATIONS"] == "false",
              "Runtime must not run migrations")
        check(migration_service["command"] == ["migrate"]
              and migration_service["environment"]["RUN_DATABASE_MIGRATIONS"] == "true",
              "Migration service command mapping")
        check(migration_service["environment"]["DATABASE_URL"].startswith("postgres://keylo_migrator@"),
              "Migration database role mapping")
        check(service["environment"]["OIDC_PUBLIC_ISSUER"] == ISSUER, "Issuer mapping")
        check(service["environment"]["MFA_SECRET_KEY"] == env["MFA_SECRET_KEY"], "MFA key mapping")
        check(str(service["environment"]["SERVER_PORT"]) == "2345", "Container listener port")
        check(any(str(p["published"]) == "18435" and p["target"] == 2345 for p in service["ports"]),
              "Host port mapping")
        mount = next(v for v in service["volumes"] if v["target"] == "/app/keys")
        check(mount.get("read_only") is not True, "Managed signing keys must be writable")
        check(service["healthcheck"]["test"] == ["CMD", "/app/keylo", "healthcheck"],
              "Shell-free readiness probe")
        for required in ("OIDC_PUBLIC_ISSUER", "MFA_SECRET_KEY"):
            incomplete = env.copy()
            del incomplete[required]
            result = subprocess.run(
                compose + ["config", "--quiet"], cwd=work, env=incomplete,
                capture_output=True, text=True, timeout=30,
            )
            check(result.returncode != 0 and required in result.stderr,
                  f"Missing {required} must fail")
        # A scratch image must execute without a dynamic loader or an OS
        # command. This also distinguishes a built image from a usable one.
        version = run(["docker", "run", "--rm", image, "--version"],
                      "Run the scratch image's standalone binary", 30).strip()
        check(version.startswith("keylo "), "Unexpected executable version")
        print("Scratch executable and production template checks passed", flush=True)

        # Keep the resolved production configuration, changing only names,
        # host port exposure and selection of the prebuilt runtime image.
        for name, definition in services.items():
            definition["container_name"] = project + "-" + name
        services["postgres"].pop("ports", None)
        service.pop("build", None)
        service["image"] = image
        migration_service.pop("build", None)
        migration_service["image"] = image
        service["ports"] = [{"target": 2345, "published": "0",
                             "host_ip": "127.0.0.1", "protocol": "tcp"}]
        runtime = work / "compose.runtime.json"
        human_admin_environment = {
            "ENABLE_SUPER_ADMIN_BOOTSTRAP": "true",
            "SUPER_ADMIN_USERNAME": human_admin_username,
            "SUPER_ADMIN_EMAIL": human_admin_email,
            "SUPER_ADMIN_PASSWORD": human_admin_password,
        }
        service["environment"].update(human_admin_environment)
        service["environment"]["MFA_REQUIRE_FOR_ADMINS"] = "true"
        migration_service["environment"].update(human_admin_environment)
        migration_service["environment"]["MFA_REQUIRE_FOR_ADMINS"] = "true"
        runtime.write_text(json.dumps(config), encoding="utf-8")
        runtime.chmod(0o600)
        compose[-1] = str(runtime)

        def cmd(args, label, timeout=180):
            return run(compose + args, label, timeout)

        def base_url():
            address = cmd(["port", "keylo", "2345"], "Resolve loopback port").strip()
            check(address.startswith("127.0.0.1:"), "Test port must be isolated")
            return "http://" + address

        def report_failure():
            # Do not print raw container logs, inspect output, or resolved
            # environment variables. Report only fixed diagnostic categories.
            for name in services:
                try:
                    container = cmd(["ps", "-a", "-q", name], f"Inspect {name}").strip()
                    if not container:
                        print(f"Diagnostic {name}: no container", flush=True)
                        continue
                    state = json.loads(run(
                        ["docker", "inspect", "--format", "{{json .State}}", container],
                        f"Read {name} state", 20,
                    ))
                    print(
                        f"Diagnostic {name}: running={state.get('Running') is True}, "
                        f"exit={int(state.get('ExitCode', -1))}, "
                        f"health={state.get('Health', {}).get('Status', 'none')}",
                        flush=True,
                    )
                    logs = subprocess.run(
                        ["docker", "logs", "--tail", "150", container],
                        cwd=work, env=env, capture_output=True, text=True, timeout=20,
                    )
                    detected = classify_service_output(
                        name,
                        logs.stdout,
                        logs.stderr,
                        exit_code=int(state.get("ExitCode", -1)),
                        health=state.get("Health", {}).get("Status", "none"),
                    )
                    print(
                        f"Diagnostic {name}: " + (", ".join(detected) or "no classified error"),
                        flush=True,
                    )
                except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired):
                    print(f"Diagnostic {name}: unavailable", flush=True)

        try:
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
            cmd(["up", "-d", "--no-build", "--wait", "--wait-timeout", "180"],
                "Wait for production health checks", 210)
            print("Production startup, setup and readiness passed", flush=True)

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
            pending_mfa_denied = request(base, "/v1/admin/security/jwt-keys/rotate", token=human,
                                         payload={"key_id": next_kid, "overlap_seconds": 900},
                                         status=403)
            check(pending_mfa_denied.get("error") == "mfa_required",
                  "Enabled but unverified named admin must be denied")
            check(keys(base) == before, "Unverified named admin changed the signing key set")
            human_proof_step, fresh_human_code = next_totp(
                human_enrollment["manual_entry_key"], human_step)
            recent_mfa = request(base, "/v1/user/mfa/verify", token=human,
                                 payload={"totp_code": fresh_human_code})["data"]
            check(recent_mfa["method"] == "totp", "Named admin recent MFA verification failed")

            other_human = request(base, "/v1/auth/token", payload={
                "client_id": human_admin_username, "client_secret": human_admin_password,
            })["access_token"]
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
            # Verify the enabled factor from its persisted encrypted seed,
            # without replaying the enrollment's TOTP time step.
            fresh_step, fresh_code = next_totp(enrollment["manual_entry_key"], step)
            proof = request(base, "/v1/user/mfa/verify", token=user,
                            payload={"totp_code": fresh_code})["data"]
            check(proof["method"] == "totp", "Persisted MFA seed verification failed")
            proof = request(base, "/v1/user/mfa/verify", token=user,
                            payload={"recovery_code": enabled["recovery_codes"][0]})["data"]
            check(proof["method"] == "recovery_code", "Recovery verification failed")
            print("Restart, persisted MFA seed, recovery codes and restored JWT key set passed", flush=True)


            # This check affects only the temporary Compose project created
            # above; it never accesses a deployed Keylo or external Redis.
            admin_credentials = {"client_id": ADMIN_ID, "client_secret": admin_fixture}
            user_credentials = {"client_id": username, "client_secret": user_fixture}
            for endpoint, credentials in (
                ("/v1/admin/token", admin_credentials),
                ("/v1/auth/token", user_credentials),
            ):
                request(base, endpoint, payload=credentials)
            serving_id = cmd(["ps", "-q", "keylo"], "Identify serving Keylo").strip()
            serving_started = run(["docker", "inspect", "--format", "{{.State.StartedAt}}", serving_id],
                                  "Read serving Keylo start time").strip()
            # A synthetic provider lives only in this disposable database.
            # All provider endpoints must meet Keylo's existing HTTPS policy.
            # The unused loopback port is not a real provider or TLS test.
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
            pending_oauth_state, pending_oauth_cookie = issue_oauth_state(base, oauth_provider)
            cmd(["stop", "redis"], "Stop disposable Redis fixture", 45)
            try:
                unavailable = request(base, "/readyz", status=503)
                check(unavailable["error_code"] == "redis_not_ready",
                      "Readiness did not report the Redis outage")
                request(base, "/healthz")
                for endpoint, credentials in (
                    ("/v1/admin/token", admin_credentials),
                    ("/v1/auth/token", user_credentials),
                ):
                    denied = request(base, endpoint, payload=credentials, status=429)
                    check(denied.get("error") == "too_many_requests",
                          f"{endpoint} did not preserve the rate limit error contract")
                print("Production Redis outage denies password and admin authentication", flush=True)
                issue_oauth_state(base, oauth_provider, status=503)
                callback = oauth_callback_result(base, oauth_provider, pending_oauth_state, 503, pending_oauth_cookie)
                check(callback.get("success") is False
                      and callback.get("error") == "OAuth state storage unavailable",
                      "OAuth callback must fail closed when Redis is unavailable")
                print("Production OAuth state issuance and consumption fail closed during Redis outage",
                      flush=True)
            finally:
                cmd(["start", "redis"], "Restore disposable Redis fixture", 45)
            deadline = time.monotonic() + 40
            while True:
                try:
                    ready(base)
                    break
                except (OSError, RuntimeError):
                    check(time.monotonic() < deadline, "Redis readiness did not recover")
                    time.sleep(1)
            for endpoint, credentials in (
                ("/v1/admin/token", admin_credentials),
                ("/v1/auth/token", user_credentials),
            ):
                request(base, endpoint, payload=credentials)
            recovered_id = cmd(["ps", "-q", "keylo"], "Identify recovered Keylo").strip()
            recovered_started = run(["docker", "inspect", "--format", "{{.State.StartedAt}}", recovered_id],
                                    "Read recovered Keylo start time").strip()
            check(recovered_id == serving_id and recovered_started == serving_started,
                  "Redis recovery unexpectedly restarted Keylo")
            print("Production authentication recovers after Redis outage without Keylo restart", flush=True)

            # Redis is still running and its original generated ACL remains
            # unchanged. Use only scoped counters created by this project's
            # synthetic principals. No global counters or external keys.
            redis_env = {**env, "REDISCLI_AUTH": redis_fixture}
            redis_command = compose + ["exec", "-T", "-e", "REDISCLI_AUTH", "redis",
                                       "redis-cli", "--user", "keylo", "--raw", "-e"]

            def redis_fixture_command(args, label):
                return run(redis_command + args, label, timeout=15, env=redis_env).strip()

            # Verify the actual generated ACL, not a handcrafted superset.
            # The harmless command must be denied by the production user.
            scripting_probe = subprocess.run(
                redis_command + ["EVAL", "return 1", "0"], cwd=work,
                env=redis_env, capture_output=True, text=True, timeout=15,
            )
            check(scripting_probe.returncode != 0
                  and "NOPERM" in (scripting_probe.stdout + scripting_probe.stderr).upper(),
                  "The production Redis ACL must reject EVAL")
            print("Production generated Redis ACL denies EVAL; unchanged permissions", flush=True)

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
                return run(
                    compose + ["exec", "-T", "postgres", "sh", "-ec", command],
                    label,
                    timeout=15,
                ).strip()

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

            @contextmanager
            def session_gate():
                # This connection is scoped to the disposable Compose DB.
                # Keep stdin open while the transaction holds the SHARE lock.
                with subprocess.Popen(
                    postgres_command, cwd=work, env=env, stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
                ) as gate:
                    try:
                        gate.stdin.write(
                            "SET application_name = 'keylo-r14-session-gate';\n"
                            "BEGIN;\nLOCK TABLE oidc_browser_sessions IN SHARE MODE;\n"
                        )
                        gate.stdin.flush()
                        deadline = time.monotonic() + 10
                        while True:
                            pid = postgres_query(
                                "SELECT a.pid FROM pg_stat_activity a JOIN pg_locks l ON l.pid = a.pid "
                                "WHERE a.application_name = 'keylo-r14-session-gate' "
                                "AND l.relation = 'oidc_browser_sessions'::regclass "
                                "AND l.mode = 'ShareLock' AND l.granted",
                                "Observe fixture transaction gate",
                            )
                            if pid.isdecimal():
                                break
                            check(gate.poll() is None and time.monotonic() < deadline,
                                  "Could not acquire disposable session gate")
                            time.sleep(0.1)
                        yield int(pid)
                    finally:
                        if gate.poll() is None:
                            try:
                                gate.stdin.write("ROLLBACK;\n\\q\n")
                                gate.stdin.flush()
                                gate.stdin.close()
                                gate.wait(timeout=10)
                            except (OSError, subprocess.TimeoutExpired):
                                gate.kill()
                                gate.wait(timeout=5)

            pending_key = "keylo:oauth:state:" + pending_oauth_state
            pending_record = json.loads(redis_fixture_command(["GET", pending_key],
                                                               "Check pending OAuth fixture record"))
            expected_digest = hashlib.sha256(pending_oauth_cookie.split("=", 1)[1].encode()).hexdigest()
            check(pending_record.get("version") == 1
                  and pending_record.get("state") == pending_oauth_state
                  and pending_record.get("browser_digest") == expected_digest
                  and pending_record.get("purpose") == {"kind": "login"},
                  "Redis outage must not replace or silently consume the issued transaction")
            ttl = int(redis_fixture_command(["TTL", pending_key], "Check OAuth state TTL"))
            check(0 < ttl <= 600, "OAuth state must have a bounded lifetime")

            # Reaching the synthetic loopback exchange failure proves the
            # state gate passed, not that a real provider authenticated anyone.
            callback = oauth_callback_result(base, oauth_provider, pending_oauth_state, 400, pending_oauth_cookie)
            check(callback.get("error", "").startswith("Failed to exchange code for token:"),
                  "Restored state did not reach the controlled exchange boundary")
            check(redis_fixture_command(["EXISTS", pending_key], "Check consumed OAuth state") == "0",
                  "OAuth state was not atomically consumed")
            replay = oauth_callback_result(base, oauth_provider, pending_oauth_state, 400, pending_oauth_cookie)
            check(replay.get("error") == "Invalid or expired OAuth state",
                  "Consumed OAuth state must not be reusable")
            fresh_state, fresh_cookie = issue_oauth_state(base, oauth_provider)
            fresh_key = "keylo:oauth:state:" + fresh_state
            check(redis_fixture_command(["EXPIRE", fresh_key, "1"],
                                        "Set synthetic state expiry fixture") == "1",
                  "OAuth expiry fixture could not be prepared")
            expiry_deadline = time.monotonic() + 5
            while redis_fixture_command(["EXISTS", fresh_key], "Wait for fixture expiry") != "0":
                check(time.monotonic() < expiry_deadline, "OAuth state fixture did not expire")
                time.sleep(0.2)
            expired = oauth_callback_result(base, oauth_provider, fresh_state, 400, fresh_cookie)
            check(expired.get("error") == "Invalid or expired OAuth state",
                  "Expired OAuth state must be rejected")
            print("Production OAuth state recovers, consumes once, rejects replay and expiry",
                  flush=True)

            # Inject one wrong-type value into a state just issued for this
            # fixture. Redis stays healthy; the real GETDEL command must
            # report an error, not trigger an in-memory fallback.
            malformed_state, malformed_cookie = issue_oauth_state(base, oauth_provider)
            malformed_key = "keylo:oauth:state:" + malformed_state
            try:
                check(redis_fixture_command(["DEL", malformed_key],
                                            "Prepare synthetic OAuth state type fixture") == "1",
                      "Expected one newly issued state")
                check(redis_fixture_command(["LPUSH", malformed_key, "fixture-value"],
                                            "Create synthetic state with wrong data type") == "1",
                      "Unexpected synthetic state list size")
                check(redis_fixture_command(["EXPIRE", malformed_key, "60"],
                                            "Bound synthetic state fixture lifetime") == "1",
                      "Synthetic state fixture must expire")
                ready(base)
                rejected = oauth_callback_result(base, oauth_provider, malformed_state, 503, malformed_cookie)
                check(rejected.get("success") is False
                      and rejected.get("error") == "OAuth state storage unavailable",
                      "Real Redis command error must fail closed")
                check(redis_fixture_command(["TYPE", malformed_key],
                                            "Check synthetic state type") == "list",
                      "Failed GETDEL unexpectedly changed the fixture")
                print("Production OAuth state rejects a real Redis command error", flush=True)
            finally:
                redis_fixture_command(["DEL", malformed_key], "Remove synthetic state type fixture")
            ready(base)

            def scoped_fixture_counter(principal):
                prefix = "keylo:auth:rate:"
                suffix = ":" + principal
                found = redis_fixture_command(
                    ["--scan", "--pattern", prefix + "*" + suffix + ":*"],
                    "Locate synthetic principal counters",
                ).splitlines()
                bases = set()
                for key in found:
                    base_key, separator, bucket = key.rpartition(":")
                    check(separator and bucket.isdecimal()
                          and base_key.startswith(prefix) and base_key.endswith(suffix),
                          "Unexpected scoped fixture counter")
                    address = base_key[len(prefix):-len(suffix)]
                    ipaddress.ip_address(address)
                    bases.add(base_key)
                check(len(bases) == 1, "Expected one synthetic principal counter scope")
                return next(iter(bases))

            # Both HTTP entry points exercise the real Redis pipeline.
            # Touch current and next fixed time buckets to tolerate rollover
            # during a request. These keys belong exclusively to this test.
            for endpoint, credentials in (
                ("/v1/auth/token", user_credentials),
                ("/v1/admin/token", admin_credentials),
            ):
                principal = credentials["client_id"]
                request(base, endpoint, payload=credentials)
                counter_base = scoped_fixture_counter(principal)
                touched = set()
                try:
                    for label, value in (
                        ("non-integer", "fixture-not-an-integer"),
                        ("integer-overflow", "9223372036854775807"),
                        ("exhausted-large-count", "4294967296"),
                    ):
                        bucket = int(time.time()) // 60
                        fixture_keys = [f"{counter_base}:{bucket + offset}" for offset in (0, 1)]
                        for fixture_key in fixture_keys:
                            touched.add(fixture_key)
                            check(redis_fixture_command(
                                ["SET", fixture_key, value, "EX", "120"],
                                "Create scoped synthetic counter case",
                            ) == "OK", "Fixture counter setup failed")
                            if label != "exhausted-large-count":
                                outcome = subprocess.run(
                                    redis_command + ["INCR", fixture_key],
                                    cwd=work, env=redis_env, capture_output=True, text=True, timeout=15,
                                )
                                check(outcome.returncode != 0
                                      and ("integer" in outcome.stdout.lower()
                                           or "overflow" in outcome.stdout.lower()
                                           or "integer" in outcome.stderr.lower()
                                           or "overflow" in outcome.stderr.lower()),
                                      "Fixture must produce a real Redis integer command error")
                        ready(base)
                        denied = request(base, endpoint, payload=credentials, status=429)
                        check(denied.get("error") == "too_many_requests",
                              "Counter failure changed the public error contract")
                        print(f"Production {endpoint} rejects Redis {label} counter case", flush=True)
                finally:
                    if touched:
                        redis_fixture_command(["DEL", *sorted(touched)],
                                              "Remove only synthetic scoped counters")

                # A successful update must restore a missing expiry, not
                # silently retain an unbounded rate counter.
                bucket = int(time.time()) // 60
                repair_keys = [f"{counter_base}:{bucket + offset}" for offset in (0, 1)]
                try:
                    for fixture_key in repair_keys:
                        check(redis_fixture_command(["SET", fixture_key, "1"],
                                                    "Create synthetic counter without expiry") == "OK",
                              "Expiry fixture setup failed")
                    request(base, endpoint, payload=credentials)
                    repaired = []
                    for fixture_key in repair_keys:
                        ttl = int(redis_fixture_command(["TTL", fixture_key],
                                                        "Check repaired counter expiry"))
                        count = redis_fixture_command(["GET", fixture_key],
                                                      "Check repaired counter value")
                        if 0 < ttl <= 60 and count == "2":
                            repaired.append(fixture_key)
                    check(len(repaired) == 1,
                          "A successful Redis update must increment and repair one active bucket")
                    print(f"Production {endpoint} recovers and repairs Redis counter expiry", flush=True)
                finally:
                    redis_fixture_command(["DEL", *repair_keys],
                                          "Remove only synthetic expiry fixtures")
            ready(base)
            print("Production Redis command failure and counter recovery matrix passed", flush=True)
            human_admin_credentials = {
                "client_id": human_admin_username,
                "client_secret": human_admin_password,
            }
            lockout_human_admin_token = check_login_lockout(
                base, redis_fixture_command, postgres_query, session_gate, recovered_admin,
                human_admin_credentials, human_enrollment["manual_entry_key"], human_proof_step,
                user_credentials, admin_credentials,
            )
            ready(base)
            print("Production Redis login lockout matrix passed", flush=True)
            check_oauth_authorization_contract(
                base, redis_fixture_command, recovered_admin, lockout_human_admin_token)
            ready(base)
        except Exception:
            report_failure()
            raise
        finally:
            cmd(["down", "--volumes", "--remove-orphans"], "Clean only the isolated project", 120)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    try:
        verify(args.image)
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        message = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        print("Production Compose check failed: " + message, file=sys.stderr)
        raise SystemExit(1) from None
