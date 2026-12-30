"""Exercise the local HAProxy and Keylo TLS boundaries with synthetic identities."""

import http.client
import json
import pathlib
import ssl
import sys
import time


def request(directory, port, client, path, supplied_headers=False):
    context = ssl.create_default_context(cafile=directory / "front-ca.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    if client:
        context.load_cert_chain(directory / f"{client}.pem", directory / f"{client}.key")
    connection = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
    try:
        connection.putrequest("GET", path)
        if supplied_headers:
            connection.putheader("Client-Cert", "external-marker")
            connection.putheader("Client-Cert", "second-external-marker")
            connection.putheader("Client-Cert-Chain", "external-chain-marker")
        connection.endheaders()
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def wait_for_status(directory, port, path, expected, client="client"):
    deadline = time.monotonic() + 90
    last_status = None
    while time.monotonic() < deadline:
        try:
            status, body = request(directory, port, client, path)
            last_status = status
            if status == expected:
                return body
        except (ConnectionRefusedError, ConnectionResetError, http.client.RemoteDisconnected):
            pass
        time.sleep(1)
    raise AssertionError(f"expected HTTP {expected}; last status was {last_status}")


def expect_status(directory, port, client, path, expected, supplied_headers=False):
    status, body = request(directory, port, client, path, supplied_headers)
    if status != expected:
        raise AssertionError(f"expected HTTP {expected}, received {status}")
    return body


def expect_tls_denied(directory, port, client, path):
    try:
        request(directory, port, client, path, True)
    except ssl.SSLCertVerificationError:
        raise
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
        return
    raise AssertionError("client without a trusted certificate reached HTTP")


def check_identity(body, identities):
    payload = json.loads(body)
    expected = {
        "principal_id": identities["principal"],
        "principal_type": "device",
        "tenant_id": identities["tenant"],
        "organization_id": identities["organization"],
        "application_id": identities["application"],
        "scope": "machine.probe.read",
        "audience": "keylo-machine-probe",
    }
    if payload.get("success") is not True:
        raise AssertionError("missing success response")
    for field, value in expected.items():
        if payload.get("data", {}).get(field) != value:
            raise AssertionError(f"unexpected identity field: {field}")


def machine_path(identities):
    return (
        f"/v1/machine/organizations/{identities['organization']}"
        f"/applications/{identities['application']}/probe"
    )


def main():
    directory = pathlib.Path(sys.argv[1])
    port = int(sys.argv[2])
    stage = sys.argv[3]
    identities = json.loads((directory.parent / "identities.json").read_text())
    path = machine_path(identities)
    intermediate = identities["intermediate"]
    intermediate_path = machine_path(intermediate)
    if stage == "baseline":
        check_identity(wait_for_status(directory, port, path, 200), identities)
        check_identity(expect_status(directory, port, "client", path, 200, True), identities)
        expect_status(directory, port, "unregistered", path, 403, True)
        expect_tls_denied(directory, port, None, path)
        expect_tls_denied(directory, port, "wrong-ca", path)
        print("pass: verified identity, replaced supplied headers, and rejected untrusted clients")
    elif stage == "intermediate":
        check_identity(wait_for_status(directory, port, intermediate_path, 200, "intermediate-client"), intermediate)
        check_identity(expect_status(directory, port, "intermediate-client", intermediate_path, 200, True), intermediate)
        expect_tls_denied(directory, port, "incomplete-client", intermediate_path)
        print("pass: verified two intermediate certificates and rejected a client chain missing the upper CA")
    elif stage == "chain-missing":
        check_identity(wait_for_status(directory, port, path, 200), identities)
        body = expect_status(directory, port, "intermediate-client", intermediate_path, 403)
        if body != b"machine_proxy_certificate_rejected":
            raise AssertionError("missing-chain response did not come from Keylo's proxy verifier")
        print("pass: Keylo rejected the missing intermediate chain while the direct-root client still worked")
    elif stage == "pin-rejected":
        if wait_for_status(directory, port, path, 403) != b"machine_proxy_certificate_rejected":
            raise AssertionError("wrong-pin response did not come from Keylo's proxy verifier")
        print("pass: Keylo rejected the HAProxy certificate with an incorrect pin")
    elif stage == "backend-trust-rejected":
        wait_for_status(directory, port, path, 503)
        print("pass: HAProxy rejected the untrusted Keylo server certificate")
    elif stage == "restored":
        check_identity(wait_for_status(directory, port, path, 200), identities)
        print("pass: restored TLS configuration and verified the original identity")
    elif stage == "revoked":
        wait_for_status(directory, port, path, 403)
        print("pass: revoked client binding denied through HAProxy")
    else:
        raise ValueError("unknown acceptance stage")


if __name__ == "__main__":
    main()
