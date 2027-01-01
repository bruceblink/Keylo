"""HTTP helpers for isolated production Compose acceptance."""
import base64
import hashlib
import hmac
import json
from http.cookies import SimpleCookie
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def request(base, path, payload=None, token=None, status=200, cookie=None, method=None,
            origin=None, csrf=None):
    headers = {"Accept": "application/json"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if cookie is not None:
        headers["Cookie"] = cookie
    if origin is not None:
        headers["Origin"] = origin
    if csrf is not None:
        headers["X-CSRF-Token"] = csrf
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


def anonymous_browser(base, origin):
    """Return the browser cookie and CSRF value in memory for a protected console write."""
    req = urllib.request.Request(base + "/api/v1/bootstrap", headers={"Origin": origin})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=15) as response:
        check(response.status == 200, "Console bootstrap failed")
        body = json.load(response)
        jar = SimpleCookie()
        for value in response.headers.get_all("Set-Cookie", []):
            jar.load(value)
    session = jar.get("__Host-keylo-session")
    check(session is not None and bool(body.get("csrf_token")), "Console browser state missing")
    return session.key + "=" + session.value, body["csrf_token"]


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


def ready(base):
    result = request(base, "/readyz")
    check(result["status"] == "ok", "Readiness failed")
    check(result["checks"]["database"] == "ok", "PostgreSQL not ready")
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
