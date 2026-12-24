"""Local TLS-terminating reverse proxy for the RFC 9440 acceptance test."""

import base64
import http.client
import http.server
import pathlib
import ssl
import sys

directory = pathlib.Path(sys.argv[1])
origin_port = int(sys.argv[2])
upstream = ssl.create_default_context(cafile=str(directory / "server-ca.pem"))
upstream.minimum_version = ssl.TLSVersion.TLSv1_3
upstream.load_cert_chain(directory / "proxy.pem", directory / "proxy.key")
incoming = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
incoming.minimum_version = ssl.TLSVersion.TLSv1_3
incoming.load_cert_chain(directory / "server.pem", directory / "server.key")
incoming.load_verify_locations(directory / "client-ca.pem")
incoming.verify_mode = ssl.CERT_REQUIRED


class Proxy(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        leaf = self.connection.getpeercert(binary_form=True)
        encoded = base64.b64encode(leaf).decode("ascii")
        # Construct headers from the authenticated TLS peer. Incoming
        # Client-Cert and Client-Cert-Chain are never forwarded.
        connection = http.client.HTTPSConnection("localhost", origin_port, context=upstream, timeout=5)
        try:
            connection.request("GET", self.path, headers={"Client-Cert": f":{encoded}:"})
            response = connection.getresponse()
            body = response.read()
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        finally:
            connection.close()

    def log_message(self, *_args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
server.socket = incoming.wrap_socket(server.socket, server_side=True)
(directory / "proxy-port").write_text(str(server.server_port), encoding="ascii")
server.serve_forever()
