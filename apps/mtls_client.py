# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
"""mTLS client that authenticates the server by SPIFFE ID.

Every 10 s: presents its own SVID, verifies the server chains to the trust
bundle AND that the server's SPIFFE ID equals EXPECTED_SERVER_ID, then logs
one RESULT line that the test script checks.
"""
import json
import os
import socket
import ssl
import time

CERT, KEY, BUNDLE = "/certs/svid.0.pem", "/certs/svid.0.key", "/certs/bundle.0.pem"
HOST = os.environ["SERVER_ADDR"]
PORT = int(os.environ.get("SERVER_PORT", "8443"))
EXPECTED = os.environ["EXPECTED_SERVER_ID"]


def spiffe_id(cert: dict) -> str:
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "URI" and value.startswith("spiffe://"):
            return value
    return ""


def call_once() -> str:
    if not all(os.path.exists(p) for p in (CERT, KEY, BUNDLE)):
        return "RESULT NO_SVID (this workload has no SPIFFE identity, so it cannot do mTLS)"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False  # SPIFFE authenticates by SPIFFE ID, not DNS name
    ctx.load_cert_chain(CERT, KEY)
    ctx.load_verify_locations(BUNDLE)
    with socket.create_connection((HOST, PORT), timeout=5) as raw, ctx.wrap_socket(raw) as tls:
        version, cipher = tls.version(), tls.cipher()[0]  # read right after the handshake
        server = spiffe_id(tls.getpeercert())
        if server != EXPECTED:
            return f"RESULT SERVER_ID_MISMATCH got={server} expected={EXPECTED}"
        tls.sendall(f"GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
        data = b""
        while chunk := tls.recv(4096):
            data += chunk
        body = json.loads(data.split(b"\r\n\r\n", 1)[1])
        return (f"RESULT status={body['status']} client={body['client_id']} server={server} "
                f"tls={version} cipher={cipher}")


while True:
    try:
        print(call_once(), flush=True)
    except Exception as exc:  # noqa: BLE001 - lab client logs every failure
        print(f"RESULT ERROR {type(exc).__name__}: {exc}", flush=True)
    time.sleep(10)
