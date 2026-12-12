#!/usr/bin/env python3
"""Ephemeral HTTPS provider for the legacy OAuth transport regression.

Only a loopback listener and synthetic credentials are used. The test process
owns this fixture and supplies the private temporary directory. No external
network, trust-store change, or disabled certificate verification is needed.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
from threading import Lock, Thread
from urllib.parse import parse_qs


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20)


def main():
    directory = Path(sys.argv[1])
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
        "subjectAltName=DNS:localhost\n",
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
    suffix = "-" + sys.argv[2] if len(sys.argv) == 3 else ""
    username = "fixture-user" + suffix
    profile = {"id": "isolated-fixture-subject" + suffix, "login": username,
               "email": username + "@example.test", "name": "Fixture User"}
    counters = {"exchange": 0, "userinfo": 0}
    lock = Lock()
    issued = False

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
                                 "scope": "profile email", "expires_in": 60})
            else:
                self.reply(400, {"error": "invalid_grant"})

        def do_GET(self):
            if self.path != "/userinfo":
                self.reply(404, {"error": "not_found"})
                return
            with lock:
                counters["userinfo"] += 1
                valid = issued and self.headers.get("Authorization") == "Bearer " + token
            self.reply(200, profile) if valid else self.reply(401, {"error": "invalid_token"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(leaf_cert, leaf_key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # This pipe belongs exclusively to the Rust test, not application logs.
        print(json.dumps({"port": server.server_port, "client_id": client_id,
                          "client_secret": secret, "code": code,
                          "redirect_uri": redirect_uri}), flush=True)
        sys.stdin.read()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    print(json.dumps(counters), flush=True)


if __name__ == "__main__":
    main()
