#!/usr/bin/env python3
"""Ephemeral HTTPS provider for the legacy OAuth transport regression.

Only a loopback listener and synthetic credentials are used. The test process
owns this fixture and supplies the private temporary directory. No external
network, trust-store change, or disabled certificate verification is needed.
"""
import json
from html import escape
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
from threading import Lock, Thread
from urllib.parse import parse_qs, urlencode, urlsplit


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20)


def main():
    directory = Path(sys.argv[1])
    browser_mode = len(sys.argv) == 4 and sys.argv[3] == 'browser'
    os.umask(0o077)
    ca_key = directory / "ca.key"
    ca_cert = directory / "ca.pem"
    leaf_key = directory / "server.key"
    leaf_csr = directory / "server.csr"
    leaf_cert = directory / "server.pem"
    extensions = directory / "server.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,DNS:keylo-r15.test,DNS:provider-r15.test\n",
        encoding="ascii",
    )
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "1", "-subj", "/CN=Keylo isolated OAuth test CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(ca_key), "-out", str(ca_cert))
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-subj", "/CN=localhost", "-keyout", str(leaf_key), "-out", str(leaf_csr))
    openssl("x509", "-req", "-in", str(leaf_csr), "-CA", str(ca_cert),
            "-CAkey", str(ca_key), "-CAcreateserial", "-days", "1",
            "-sha256", "-extfile", str(extensions), "-out", str(leaf_cert))

    client_id = "fixture+client"
    secret = secrets.token_urlsafe(24)
    code = secrets.token_urlsafe(24)
    token = secrets.token_urlsafe(32)
    redirect_uri = "https://keylo.example.test/callback"
    suffix = "-" + sys.argv[2] if len(sys.argv) >= 3 else ""
    username = "fixture-user" + suffix
    profile = {"id": "isolated-fixture-subject" + suffix, "login": username,
               "email": username + "@example.test", "name": "Fixture User"}
    counters = {"exchange": 0, "userinfo": 0}
    lock = Lock()
    issued = False
    backend = None
    keylo_origin = None
    provider_origin = None
    callback_path = None

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def reply(self, status, payload):
            body = json.dumps(payload, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            nonlocal issued
            if self.path != "/token":
                self.reply(404, {"error": "not_found"})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 4096:
                    raise ValueError()
                form = parse_qs(self.rfile.read(size).decode("utf-8"),
                                strict_parsing=True, keep_blank_values=True)
            except (ValueError, UnicodeError):
                self.reply(400, {"error": "invalid_request"})
                return
            expected = {"client_id": [client_id], "client_secret": [secret],
                        "code": [code], "grant_type": ["authorization_code"],
                        "redirect_uri": [redirect_uri]}
            with lock:
                counters["exchange"] += 1
                valid = not issued and form == expected
                if valid:
                    issued = True
            if valid:
                self.reply(200, {"access_token": token, "token_type": "Bearer",
                                 "refresh_token": "synthetic-fixture-refresh",
                                 "scope": "profile email", "expires_in": 60})
            else:
                self.reply(400, {"error": "invalid_grant"})

        def browser_get(self):
            host = self.headers.get("Host")
            incoming = urlsplit(self.path)
            if host == urlsplit(keylo_origin).netloc:
                # Only the two actual Keylo OAuth routes are proxied. The
                # target is a test-owned HTTP listener on loopback.
                if incoming.path not in (callback_path, callback_path.replace("/callback/", "/login/")):
                    self.reply(404, {"error": "not_found"})
                    return
                if backend is None:
                    self.reply(503, {"error": "fixture_not_ready"})
                    return
                cookie = self.headers.get("Cookie", "")
                if incoming.path == callback_path and "__Host-keylo_oauth_tx_" in cookie:
                    if self.headers.get("Sec-Fetch-Site") != "cross-site":
                        self.reply(400, {"error": "expected_cross_site_navigation"})
                        return
                    with lock:
                        counters["browser_cross_site_cookie_returns"] += 1
                forwarded = {}
                for name in ("Cookie", "Accept", "User-Agent", "Sec-Fetch-Site"):
                    if name in self.headers:
                        forwarded[name] = self.headers[name]
                conn = http.client.HTTPConnection("127.0.0.1", backend, timeout=10)
                try:
                    conn.request("GET", self.path, headers=forwarded)
                    response = conn.getresponse()
                    body = response.read(65537)
                    if len(body) > 65536:
                        self.reply(502, {"error": "fixture_response_too_large"})
                        return
                    self.send_response(response.status)
                    for name, value in response.getheaders():
                        if name.lower() in ("location", "set-cookie", "content-type",
                                            "cache-control", "referrer-policy"):
                            self.send_header(name, value)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                finally:
                    conn.close()
                return
            if host == urlsplit(provider_origin).netloc and incoming.path == "/authorize":
                # A host-only Keylo Cookie must never reach the upstream site.
                if "__Host-keylo_oauth_tx_" in self.headers.get("Cookie", ""):
                    self.reply(400, {"error": "browser_cookie_leak"})
                    return
                query = parse_qs(incoming.query, keep_blank_values=True)
                if (query.get("client_id") != [client_id]
                        or query.get("redirect_uri") != [redirect_uri]
                        or query.get("response_type") != ["code"]
                        or len(query.get("state", [])) != 1):
                    self.reply(400, {"error": "invalid_authorization_request"})
                    return
                state = query["state"][0]
                links = []
                for label, fields in (
                    ("Continue", {"state": state, "code": code}),
                    ("Cancel", {"state": state, "error": "access_denied"}),
                ):
                    target = redirect_uri + "?" + urlencode(fields)
                    links.append('<a href="' + escape(target, quote=True) + '">' + label + '</a>')
                with lock:
                    counters["browser_authorizations"] += 1
                body = ("<!doctype html><title>Isolated provider</title>" + " ".join(links)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.reply(404, {"error": "not_found"})

        def do_GET(self):
            if browser_mode and self.headers.get("Host") in (
                urlsplit(keylo_origin).netloc, urlsplit(provider_origin).netloc
            ):
                self.browser_get()
                return
            if self.path != "/userinfo":
                self.reply(404, {"error": "not_found"})
                return
            with lock:
                counters["userinfo"] += 1
                valid = issued and self.headers.get("Authorization") == "Bearer " + token
            self.reply(200, profile) if valid else self.reply(401, {"error": "invalid_token"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    if browser_mode:
        keylo_origin = f"https://keylo-r15.test:{server.server_port}"
        provider_origin = f"https://provider-r15.test:{server.server_port}"
        callback_path = "/v1/auth/oauth/callback/oauth-browser-fixture" + suffix
        redirect_uri = keylo_origin + callback_path
        counters.update({"browser_cross_site_cookie_returns": 0, "browser_authorizations": 0})
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(leaf_cert, leaf_key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # This pipe belongs exclusively to the Rust test, not application logs.
        manifest = {"port": server.server_port, "client_id": client_id,
                    "client_secret": secret, "code": code, "redirect_uri": redirect_uri}
        if browser_mode:
            manifest.update({"keylo_origin": keylo_origin, "provider_origin": provider_origin})
        print(json.dumps(manifest), flush=True)
        if browser_mode:
            target = urlsplit(sys.stdin.readline().strip())
            if target.scheme != "http" or target.hostname != "127.0.0.1" or not target.port:
                raise ValueError("Browser fixture requires a loopback HTTP target")
            backend = target.port
            print("browser-ready", flush=True)
        sys.stdin.read()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    print(json.dumps(counters), flush=True)


if __name__ == "__main__":
    main()
