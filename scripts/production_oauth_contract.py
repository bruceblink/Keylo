"""Exercise OAuth HTTP contracts against the disposable PostgreSQL deployment."""

from http.cookies import CookieError, SimpleCookie
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
import uuid

from production_compose_http import check, request, NoRedirect, oauth_callback_result

from functools import partial
from production_oauth_provider_cases import (
    check_authorization_requests, check_provider_lifecycle, check_browser_binding,
)

def check_oauth_http_contract(
    base, postgres_query, machine_admin_token, human_admin_token
):
    """Check ordinary authorization redirects in the disposable Compose fixture.

    Never follow the provider redirect. This is an issuance contract test, not
    a successful upstream OAuth exchange or an actual browser TLS test.
    """

    def state_id(key):
        state = key
        check(str(uuid.UUID(state)) == state, "Invalid synthetic state")
        return state

    def read_state(key):
        return postgres_query(
            "SELECT transaction::text FROM public.oauth_authorization_transactions "
            f"WHERE state = '{state_id(key)}'",
            "Read synthetic OAuth transaction",
        )

    def state_exists(key):
        return postgres_query(
            "SELECT count(*) FROM public.oauth_authorization_transactions "
            f"WHERE state = '{state_id(key)}'",
            "Check synthetic OAuth transaction",
        )

    def state_ttl(key):
        return postgres_query(
            "SELECT floor(extract(epoch FROM expires_at - CURRENT_TIMESTAMP))::bigint "
            "FROM public.oauth_authorization_transactions "
            f"WHERE state = '{state_id(key)}'",
            "Check synthetic OAuth expiry",
        )

    prefix = "compose-r15-" + uuid.uuid4().hex
    issued_states = set()
    provider_ids = {}
    failures = []

    def create_fixture(label, client_id, authorization_query="", scope="profile"):
        name = prefix + "-" + label
        redirect = "https://keylo.example.test/callback/" + name
        created = request(
            base,
            "/api/oauth/providers",
            token=machine_admin_token,
            payload={
                "name": name,
                "client_id": client_id,
                "client_secret": secrets.token_urlsafe(24),
                "authorization_url": "https://127.0.0.1:1/authorize"
                + authorization_query,
                "token_url": "https://127.0.0.1:1/token",
                "user_info_url": "https://127.0.0.1:1/user",
                "scope": scope,
                "redirect_url": redirect,
            },
        )
        check(created.get("success") is True, "R15 synthetic provider creation failed")
        provider_ids[name] = created["data"]["id"]
        return (name, redirect)

    issue = partial(issue_authorization, base, issued_states)
    def case(label, operation):
        try:
            operation()
        except RuntimeError as error:
            failures.append(label)
            print(f"OAuth authorization contract FAILED: {label}: {error}", flush=True)
        else:
            print(f"OAuth authorization contract passed: {label}", flush=True)

    name, redirect = create_fixture("normal", "fixture-client")
    check_authorization_requests(
        base, name, redirect, prefix, issue, case, create_fixture, state_ttl
    )
    check_provider_lifecycle(
        base,
        name,
        issue,
        case,
        create_fixture,
        provider_ids,
        human_admin_token,
        read_state,
        state_exists,
    )
    check_browser_binding(base, name, issue, case, create_fixture, state_exists)
    check_callback_parameters(
        base, name, issue, case, read_state, state_exists, state_ttl
    )
    check(not failures, f"{len(failures)} OAuth authorization contract cases failed")
    print("Production OAuth authorization issuance contract passed", flush=True)


def issue_authorization(base, issued_states, name, parameters=None):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect()
    )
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
        check(
            (parsed.scheme, parsed.netloc, parsed.path)
            == ("https", "127.0.0.1:1", "/authorize"),
            "Unexpected synthetic provider redirect",
        )
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        states = [value for key, value in pairs if key == "state"]
        for value in states:
            try:
                canonical = str(uuid.UUID(value))
            except ValueError:
                continue
            if canonical == value:
                issued_states.add(value)
        check(
            len(states) == 1 and states[0] in issued_states,
            "Authorization must issue one canonical transaction state",
        )
        jar = SimpleCookie()
        try:
            for value in response.headers.get_all("Set-Cookie", []):
                jar.load(value)
        except CookieError:
            raise RuntimeError("Invalid authorization cookie syntax") from None
        state = states[0]
        cookie = jar.get("__Host-keylo_oauth_tx_" + uuid.UUID(state).hex)
        return (state, pairs, cookie)


def check_callback_parameters(
    base, name, issue, case, read_state, state_exists, state_ttl
):
    check_callback_outcomes(base, name, issue, case, state_exists)
    check_callback_structure(base, name, issue, case, read_state, state_exists, state_ttl)


def check_callback_outcomes(base, name, issue, case, state_exists):
    def changed_record(field, value):

        def transform(record):
            return json.dumps({**record, field: value}, separators=(",", ":"))

        return transform

    def fresh_transaction_after_incompatible_records():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing browser proof after incompatible records")
        result = oauth_callback_result(
            base, name, state, 400, cookie.key + "=" + cookie.value
        )
        check(
            result.get("error", "").startswith("Failed to exchange code for token:"),
            "Fresh versioned transaction failed after incompatible records",
        )
        check(state_exists(state) == "0", "Fresh transaction was not consumed")

    case(
        "fresh versioned authorization remains usable",
        fresh_transaction_after_incompatible_records,
    )

    def invalid_callback_outcome(extra_fields):
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing callback transaction cookie")
        query = urllib.parse.urlencode([("state", state), *extra_fields])
        result = request(
            base,
            "/v1/auth/oauth/callback/" + name + "?" + query,
            status=400,
            cookie=cookie.key + "=" + cookie.value,
        )
        check(
            result.get("error") == "Invalid OAuth callback parameters",
            "Invalid callback outcome must use the stable parameter error",
        )
        check(not result.get("access_token"), "Invalid outcome returned token material")
        check(
            state_exists(state) == "0",
            "Unambiguous terminal callback must consume its transaction",
        )

    case("callback outcome must be present", lambda: invalid_callback_outcome([]))
    case(
        "callback outcome cannot contain an empty code",
        lambda: invalid_callback_outcome([("code", "")]),
    )
    case(
        "callback outcome cannot contain an empty error",
        lambda: invalid_callback_outcome([("error", "")]),
    )
    case(
        "callback code and error are mutually exclusive",
        lambda: invalid_callback_outcome(
            [("code", "fixture-code"), ("error", "access_denied")]
        ),
    )
    case(
        "callback outcome cannot be whitespace only",
        lambda: invalid_callback_outcome([("error", " ")]),
    )

    def valid_extension_on_cancellation():
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing callback transaction cookie")
        query = urllib.parse.urlencode(
            {
                "state": state,
                "error": "access_denied",
                "error_description": "Fixture cancelled",
                "provider_extension": "ordinary metadata",
            }
        )
        result = request(
            base,
            "/v1/auth/oauth/callback/" + name + "?" + query,
            status=400,
            cookie=cookie.key + "=" + cookie.value,
        )
        check(
            result.get("error") == "OAuth authorization cancelled",
            "Valid extension metadata must not prevent cancellation",
        )
        check(
            state_exists(state) == "0",
            "Valid cancellation must consume its transaction",
        )

    case(
        "ordinary callback extension metadata is accepted",
        valid_extension_on_cancellation,
    )


def check_callback_structure(base, name, issue, case, read_state, state_exists, state_ttl):
    def reject_structural_callback(extra_query, *, duplicate_state=False):
        state, _, cookie = issue(name)
        check(cookie is not None, "Missing callback transaction cookie")
        key = state
        browser = cookie.key + "=" + cookie.value
        original_record = read_state(key)
        initial_ttl = int(state_ttl(key))
        check(
            bool(original_record) and initial_ttl > 0,
            "Structural callback fixture must be live",
        )
        if duplicate_state:
            extra_query = urllib.parse.urlencode(
                {"state": state, "error": "access_denied"}
            )
        query = urllib.parse.urlencode({"state": state}) + "&" + extra_query
        path = "/v1/auth/oauth/callback/" + name + "?" + query
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()
        )
        req = urllib.request.Request(base + path, headers={"Cookie": browser})
        try:
            response = opener.open(req, timeout=15)
        except urllib.error.HTTPError as response_error:
            response = response_error
        with response:
            check(response.status == 400, "Structurally invalid callback must fail")
            check(
                response.headers.get("Cache-Control") == "no-store"
                and response.headers.get("Referrer-Policy") == "no-referrer",
                "Invalid callback omitted protective response headers",
            )
            check(
                not response.headers.get_all("Set-Cookie", []),
                "Structural error must not retire an ambiguous transaction cookie",
            )
            check(
                not response.headers.get("Location"),
                "Structural error must not redirect",
            )
            result = json.loads(response.read())
            check(
                result
                == {"success": False, "error": "Invalid OAuth callback parameters"},
                "Invalid callback must return only its stable public error",
            )
        check(
            state_exists(key) == "1", "Structural error must not consume a transaction"
        )
        check(
            read_state(key) == original_record
            and 0 < int(state_ttl(key)) <= initial_ttl,
            "Structural error must preserve original live record and not extend TTL",
        )
        cancelled = oauth_callback_result(
            base, name, state, 400, browser, cancelled=True
        )
        check(
            cancelled.get("error") == "OAuth authorization cancelled",
            "Corrected callback could not finish the transaction",
        )
        check(
            state_exists(key) == "0", "Corrected callback must consume its transaction"
        )

    case(
        "duplicate state rejected before consumption",
        lambda: reject_structural_callback("", duplicate_state=True),
    )
    case(
        "duplicate callback fields rejected before consumption",
        lambda: reject_structural_callback("error=access_denied&error=access_denied"),
    )
    case(
        "malformed callback form encoding rejected before consumption",
        lambda: reject_structural_callback("error=access_denied&provider_extension=%"),
    )
