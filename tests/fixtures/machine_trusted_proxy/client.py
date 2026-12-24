"""TLS 1.3 client for the local proxy acceptance test."""

import http.client
import json
import pathlib
import ssl
import sys
import time

request = json.load(sys.stdin)
directory = pathlib.Path(sys.argv[1])
context = ssl.create_default_context(cafile=str(directory / "server-ca.pem"))
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.maximum_version = ssl.TLSVersion.TLSv1_3
if request["client"]:
    name = request["client"]
    context.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
connection = http.client.HTTPSConnection("localhost", request["port"], context=context, timeout=8)
try:
    connection.putrequest("GET", request["path"])
    for name, value in request["headers"]:
        connection.putheader(name, value)
    connection.endheaders()
    response = connection.getresponse()
    first_status = response.status
    response.read()
    if request.get("pause"):
        (directory / "client-ready").write_text("ready", encoding="ascii")
        deadline = time.monotonic() + 20
        while not (directory / "client-continue").exists():
            if time.monotonic() >= deadline:
                sys.exit(3)
            time.sleep(0.01)
        connection.putrequest("GET", request["path"])
        for name, value in request["headers"]:
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        print(first_status, response.status)
        response.read()
    else:
        print(first_status)
except (OSError, http.client.HTTPException):
    sys.exit(2)
finally:
    connection.close()
