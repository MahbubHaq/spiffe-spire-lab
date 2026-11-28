# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
"""mTLS server that authenticates clients by SPIFFE ID (X.509-SVID URI SAN).

- Presents its own SVID (written to /certs by the svid-fetcher sidecar)
- Requires a client certificate that chains to the trust bundle
- Authorizes ONLY the SPIFFE IDs in ALLOWED_CLIENT_IDS (others get 403)
- Reloads certificates automatically when the SVID rotates
"""
import json
import os
import socket
import ssl
import time

CERT, KEY, BUNDLE = "/certs/svid.0.pem", "/certs/svid.0.key", "/certs/bundle.0.pem"
ALLOWED = {x.strip() for x in os.environ["ALLOWED_CLIENT_IDS"].split(",") if x.strip()}
PORT = int(os.environ.get("LISTEN_PORT", "8443"))


def spiffe_id(cert: dict) -> str:
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "URI" and value.startswith("spiffe://"):
            return value
    return ""


def wait_for_svid() -> None:
    while not all(os.path.exists(p) for p in (CERT, KEY, BUNDLE)):
        print("NO_SVID waiting for SVID from SPIRE agent", flush=True)
        time.sleep(5)


def build_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # TLS 1.3 negotiated when both sides support it
    ctx.load_cert_chain(CERT, KEY)
    ctx.load_verify_locations(BUNDLE)
    ctx.verify_mode = ssl.CERT_REQUIRED  # mutual TLS
    return ctx


def main() -> None:
    wait_for_svid()
    ctx, loaded_at = build_context(), os.path.getmtime(CERT)
    print(f"LISTENING port={PORT} allowed={sorted(ALLOWED)}", flush=True)
    with socket.create_server(("0.0.0.0", PORT)) as srv:
        while True:
            conn, addr = srv.accept()
            if os.path.getmtime(CERT) != loaded_at:  # SVID rotated -> reload
                ctx, loaded_at = build_context(), os.path.getmtime(CERT)
                print("ROTATED reloaded server SVID", flush=True)
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    peer = spiffe_id(tls.getpeercert())
                    tls.recv(4096)
                    allowed = peer in ALLOWED
                    status = 200 if allowed else 403
                    body = json.dumps({"status": status, "client_id": peer, "tls_version": tls.version(),
                                       "cipher": tls.cipher()[0], "message": "hello" if allowed else "forbidden"})
                    tls.sendall(f"HTTP/1.1 {status} {'OK' if allowed else 'Forbidden'}\r\nContent-Type: application/json"
                                f"\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
                    print(f"{'ALLOW' if allowed else 'DENY'} client={peer} tls={tls.version()}", flush=True)
            except (ssl.SSLError, OSError) as exc:
                print(f"REJECT_HANDSHAKE from={addr[0]} reason={exc}", flush=True)


if __name__ == "__main__":
    main()
