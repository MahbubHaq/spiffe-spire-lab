# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
"""Certificate files: generation, validation, HTTPS integration and API-token testing.

Runs entirely on Windows (no Kubernetes needed), using the root CA created by
"Validate & Generate":

  generate_cert_files()  server private key, CSR, server certificate signed by the
                         root CA, full chain, API bearer token (+ SHA-256 hash), manifest
  validate_cert_files()  13 checks: key/CSR/cert match, chain signature, SAN, EKU,
                         key strength, validity, SHA-2, manifest integrity
  WebServer              HTTPS site (TLS 1.2+) that shows a "TLS encryption successful"
                         page and a token-protected JSON API at /api/status
  run_web_tests()        verified TLS handshake, page content, API with valid / missing /
                         wrong token, untrusted-client and TLS 1.1 rejection
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
import http.client
import ipaddress
import re
import json
import secrets
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

GEN = Path(__file__).resolve().parent.parent / "generated"
CA_DIR = GEN / "ca"  # protected folder (owner + SYSTEM ACL): imported subordinate CA + external root bundle
ROOT_CRT = CA_DIR / "trust-bundle.pem"  # EXTERNAL root CA (imported trust anchor - never generated here)
CHAIN_PEM = CA_DIR / "ca-chain.pem"      # subordinate CA + any intermediates
SUB_CRT, SUB_KEY = CA_DIR / "sub-ca.crt", CA_DIR / "sub-ca.key"
CERTS_ROOT = GEN / "certificates"  # one new sub-folder per issued leaf certificate: <CN>_<YYYYmmdd-HHMMSS>
CURRENT_PTR = CERTS_ROOT / "CURRENT"  # name of the active leaf folder (used by steps 5-7)
FILE_NAMES = {"key": "server.key", "csr": "server.csr", "crt": "server.crt", "chain": "server-chain.pem",
              "token": "api-token.txt", "token_hash": "api-token.sha256", "manifest": "manifest.sha256"}
FILES: dict[str, Path] = {}  # paths inside the ACTIVE leaf folder (kept as the same dict object)
HOST, PORT = "localhost", 9443  # HOST = common name of the active certificate
SUCCESS_TEXT = "TLS encryption successful"
DNS_RE = re.compile(r"^(?=.{1,64}$)(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
Result = tuple[str, bool, str]  # (check name, passed, detail)


def set_active(folder: Path | None) -> None:
    """Make a leaf-certificate folder the active one for validate / HTTPS server / tests."""
    global HOST
    folder = folder or (CERTS_ROOT / "_none_")
    FILES.clear()
    FILES.update({k: folder / v for k, v in FILE_NAMES.items()})
    if FILES["crt"].exists():
        cn = x509.load_pem_x509_certificate(FILES["crt"].read_bytes()).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        HOST = cn[0].value if cn else "localhost"
    else:
        HOST = "localhost"
    if folder.exists():
        CERTS_ROOT.mkdir(parents=True, exist_ok=True)
        CURRENT_PTR.write_text(folder.name + "\n", newline="\n")


def leaf_folders() -> list[Path]:
    """All issued leaf-certificate folders, newest first."""
    if not CERTS_ROOT.exists():
        return []
    return sorted((p for p in CERTS_ROOT.iterdir() if p.is_dir() and (p / "server.crt").exists()),
                  key=lambda p: p.stat().st_mtime, reverse=True)


def active_folder() -> Path | None:
    return FILES["crt"].parent if FILES and FILES["crt"].parent.exists() else None


def _load_initial() -> None:
    name = CURRENT_PTR.read_text().strip() if CURRENT_PTR.exists() else ""
    folder = CERTS_ROOT / name if name and (CERTS_ROOT / name).exists() else (leaf_folders() or [None])[0]
    set_active(folder)


def _load_issuer():
    """Subordinate (issuing) CA cert + key, and the root CA cert."""
    if not (ROOT_CRT.exists() and SUB_CRT.exists() and SUB_KEY.exists() and CHAIN_PEM.exists()):
        raise FileNotFoundError("No imported subordinate CA - run '1a. Create CA Key + CSR', have an external CA sign it, "
                                "then '1b. Import Signed CA'. (Self-signed certificates are not allowed.)")
    root_cert = x509.load_pem_x509_certificate(ROOT_CRT.read_bytes())
    sub_cert = x509.load_pem_x509_certificate(SUB_CRT.read_bytes())
    sub_key = serialization.load_pem_private_key(SUB_KEY.read_bytes(), password=None)
    return root_cert, sub_cert, sub_key


# --------------------------------------------------------------------------- generate
def generate_cert_files(common_name: str = "localhost", key_type: str = "ec-p256", validity_days: int = 397) -> list[str]:
    """Issue a NEW leaf certificate in its own folder generated/certificates/<CN>_<timestamp>/.

    Server key + CSR -> certificate signed by the subordinate CA -> chain (leaf + sub CA) + API token.
    SAN always includes the CN plus localhost / 127.0.0.1 so the local HTTPS server can use it.
    """
    common_name = common_name.strip().lower()
    if not DNS_RE.match(common_name):
        raise ValueError("Common name must be a DNS host name, e.g. web01.lab.example.org (letters, digits, '-', '.'; max 64).")
    if not 1 <= validity_days <= 397:
        raise ValueError("Server certificate validity must be 1-397 days (CA/Browser Forum limit).")
    root_cert, sub_cert, sub_key = _load_issuer()

    folder = CERTS_ROOT / f"{common_name.replace('*', 'wildcard')}_{dt.datetime.now():%Y%m%d-%H%M%S}"
    folder.mkdir(parents=True, exist_ok=False)  # never overwrite an existing certificate
    paths = {k: folder / v for k, v in FILE_NAMES.items()}

    key = rsa.generate_private_key(65537, 2048) if key_type == "rsa-2048" else ec.generate_private_key(ec.SECP256R1())
    sig_hash = sub_cert.signature_hash_algorithm or hashes.SHA256()
    org = root_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)] +
                        ([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org[0].value)] if org else []))
    dns = list(dict.fromkeys([common_name, "localhost"]))
    san = x509.SubjectAlternativeName([x509.DNSName(n) for n in dns] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])

    csr = (x509.CertificateSigningRequestBuilder().subject_name(subject)
           .add_extension(san, critical=False).sign(key, type(sig_hash)()))

    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject).issuer_name(sub_cert.subject)
        .public_key(csr.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(min(now + dt.timedelta(days=validity_days), sub_cert.not_valid_after_utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=key_type == "rsa-2048",
                                     content_commitment=False, data_encipherment=False, key_agreement=False,
                                     key_cert_sign=False, crl_sign=False, encipher_only=False,
                                     decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(san, critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(sub_cert.public_key()), critical=False)
        .sign(sub_key, type(sig_hash)())
    )

    pem = serialization.Encoding.PEM
    paths["key"].write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    paths["csr"].write_bytes(csr.public_bytes(pem))
    paths["crt"].write_bytes(cert.public_bytes(pem))
    paths["chain"].write_bytes(cert.public_bytes(pem) + CHAIN_PEM.read_bytes())  # leaf + sub CA + intermediates

    token = secrets.token_urlsafe(32)  # 256 bits of randomness
    paths["token"].write_text(token + "\n", newline="\n")
    paths["token_hash"].write_text(hashlib.sha256(token.encode()).hexdigest() + "\n", newline="\n")
    lines = [f"{hashlib.sha256(paths[k].read_bytes()).hexdigest()}  {paths[k].name}"
             for k in ("key", "csr", "crt", "chain", "token_hash")]
    paths["manifest"].write_text("\n".join(lines) + "\n", newline="\n")
    set_active(folder)

    return [f"Created {paths[k].name}" for k in ("key", "csr", "crt", "chain", "token", "token_hash", "manifest")] + [
        f"Leaf certificate: CN={common_name}, SAN={', '.join(dns)}, 127.0.0.1, {key_type}, {validity_days} days",
        f"Chain: {common_name}  <-  {sub_cert.subject.rfc4514_string()}  <-  {root_cert.subject.rfc4514_string()}",
        f"New folder (now active): {folder}"]


def read_token() -> str:
    return FILES["token"].read_text().strip() if FILES and FILES["token"].exists() else ""


# --------------------------------------------------------------------------- validate
def validate_cert_files() -> list[Result]:
    r: list[Result] = []
    missing = [p.name for p in FILES.values() if not p.exists()]
    r.append(("All certificate files exist", not missing,
              f"missing: {', '.join(missing)}" if missing else f"{len(FILES)} files in {FILES['crt'].parent.name}"))
    if missing:
        return r
    root_cert = x509.load_pem_x509_certificates(ROOT_CRT.read_bytes())[0]
    chain = x509.load_pem_x509_certificates(CHAIN_PEM.read_bytes())  # sub CA first, then intermediates
    sub_cert = chain[0]
    key = serialization.load_pem_private_key(FILES["key"].read_bytes(), password=None)
    csr = x509.load_pem_x509_csr(FILES["csr"].read_bytes())
    cert = x509.load_pem_x509_certificate(FILES["crt"].read_bytes())
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731

    r.append(("CSR self-signature is valid", csr.is_signature_valid, "proof of private-key possession"))
    r.append(("CSR public key matches private key", pub(csr.public_key()) == pub(key.public_key()), ""))
    r.append(("Certificate public key matches private key", pub(cert.public_key()) == pub(key.public_key()), ""))
    r.append(("Certificate issuer = subordinate CA subject", cert.issuer == sub_cert.subject, cert.issuer.rfc4514_string()))
    try:
        links = [cert, *chain, root_cert]
        for child, parent in zip(links, links[1:]):
            child.verify_directly_issued_by(parent)
        r.append(("Chain verifies: leaf <- subordinate CA <- external root", True, f"{len(links)} certificates"))
    except Exception as exc:  # noqa: BLE001
        r.append(("Chain verifies: leaf <- subordinate CA <- external root", False, str(exc)))
    r.append(("Leaf certificate is NOT self-signed (policy)", cert.issuer != cert.subject, cert.issuer.rfc4514_string()))
    sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns_names = sans.get_values_for_type(x509.DNSName)
    ok_san = HOST in dns_names and "localhost" in dns_names and ipaddress.ip_address("127.0.0.1") in sans.get_values_for_type(x509.IPAddress)
    r.append((f"SAN contains DNS:{HOST}, DNS:localhost, IP:127.0.0.1 (RFC 6125)", ok_san, ", ".join(dns_names)))
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    r.append(("Extended Key Usage = serverAuth", ExtendedKeyUsageOID.SERVER_AUTH in eku, ""))
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    r.append(("Leaf certificate is not a CA (basicConstraints CA=FALSE)", not bc.ca, ""))
    pk = cert.public_key()
    strength = f"RSA {pk.key_size}" if isinstance(pk, rsa.RSAPublicKey) else f"EC {pk.curve.name}"
    strong = (pk.key_size >= 2048) if isinstance(pk, rsa.RSAPublicKey) else pk.curve.key_size >= 256
    r.append(("Key strength meets NIST SP 800-131A", strong, strength))
    now = dt.datetime.now(dt.timezone.utc)
    days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    r.append(("Currently valid and lifetime <= 398 days", cert.not_valid_before_utc <= now <= cert.not_valid_after_utc and days <= 398,
              f"{days} days, expires {cert.not_valid_after_utc:%Y-%m-%d}"))
    alg = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "none"
    r.append(("SHA-2 signature (no SHA-1)", alg in ("sha256", "sha384", "sha512"), alg))
    bad = []
    for line in FILES["manifest"].read_text().splitlines():
        digest, name = line.split("  ", 1)
        if hashlib.sha256((FILES["crt"].parent / name).read_bytes()).hexdigest() != digest:
            bad.append(name)
    r.append(("SHA-256 manifest integrity", not bad, f"changed: {', '.join(bad)}" if bad else "all files unchanged"))
    r.append(("CA keys are not in the leaf folder", not any(FILES["crt"].parent.glob("*ca*.key")), "CA files stay in generated\\ca"))
    return r


# --------------------------------------------------------------------------- web server
class _Handler(BaseHTTPRequestHandler):
    server_version = "SpireLabHTTPS"
    sys_version = ""
    log_sink = None  # set by WebServer

    def log_message(self, fmt, *args):  # noqa: N802 - stdlib name
        if self.log_sink:
            self.log_sink(f"[web] {self.client_address[0]} {fmt % args}\n")

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Strict-Transport-Security", "max-age=300")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - stdlib name
        tls = self.connection
        info = {"tls_version": tls.version(), "cipher": tls.cipher()[0]}
        if self.path.split("?")[0] == "/api/status":
            auth = self.headers.get("Authorization", "")
            supplied = auth[7:].strip() if auth.startswith("Bearer ") else ""
            expected = FILES["token_hash"].read_text().strip()
            if supplied and hmac.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(), expected):
                body = {"status": "ok", "message": "Authenticated API call over TLS", **info,
                        "time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
                self._send(200, json.dumps(body).encode(), "application/json")
            else:
                self._send(401, json.dumps({"status": "unauthorized", "message": "Missing or invalid bearer token"}).encode(),
                           "application/json", {"WWW-Authenticate": 'Bearer realm="spire-lab"'})
            return
        if self.path != "/":
            self._send(404, b"Not found", "text/plain")
            return
        cert = x509.load_pem_x509_certificate(FILES["crt"].read_bytes())
        rows = {
            "Status": f"&#9989; {SUCCESS_TEXT} &ndash; certificate files integrated successfully",
            "TLS version": info["tls_version"], "Cipher suite": info["cipher"],
            "Server certificate": cert.subject.rfc4514_string(), "Issued by": cert.issuer.rfc4514_string(),
            "Valid until": f"{cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC",
            "SHA-256 fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
            "API test": "GET /api/status with header <code>Authorization: Bearer &lt;token&gt;</code>",
        }
        trs = "".join(f"<tr><th>{k}</th><td>{v if k in ('Status', 'API test') else html.escape(v)}</td></tr>" for k, v in rows.items())
        page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>SPIRE Lab - TLS OK</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#f4f7f4;margin:40px}}
.card{{max-width:860px;margin:auto;background:#fff;border-radius:10px;padding:28px;box-shadow:0 2px 10px #0002}}
h1{{color:#1b7f3b;margin-top:0}}th{{text-align:left;padding:6px 14px 6px 0;color:#444;vertical-align:top;white-space:nowrap}}
td{{padding:6px 0;word-break:break-all}}.note{{color:#888;font-size:12px;margin-top:20px}}</style></head>
<body><div class="card"><h1>&#128274; {SUCCESS_TEXT}</h1>
<p>This page was delivered over an encrypted HTTPS connection using the certificate files generated by the SPIFFE/SPIRE Lab.</p>
<table>{trs}</table><p class="note">Educational use only &ndash; not for redistribution. &copy; 2026 Mohammad Haq.</p></div></body></html>"""
        self._send(200, page.encode(), "text/html; charset=utf-8")


class WebServer:
    def __init__(self, log_sink=None) -> None:
        self.httpd: ThreadingHTTPServer | None = None
        self.log_sink = log_sink

    @property
    def running(self) -> bool:
        return self.httpd is not None

    def start(self, port: int = PORT) -> str:
        if self.running:
            return f"Already running at https://{HOST}:{port}/"
        if not FILES["chain"].exists():
            raise FileNotFoundError("Certificate files not found - click '4. Issue Server Certificate' first.")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(FILES["chain"], FILES["key"])
        _Handler.log_sink = self.log_sink
        httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)  # local only
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        self.httpd = httpd
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return f"HTTPS server running at https://{HOST}:{port}/ (TLS 1.2+, local only)"

    def stop(self) -> str:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
            return "HTTPS server stopped"
        return "HTTPS server was not running"


# --------------------------------------------------------------------------- tests
def _get(path: str, ctx: ssl.SSLContext, headers: dict | None = None, port: int = PORT):
    conn = http.client.HTTPSConnection(HOST, port, context=ctx, timeout=5)
    # Connect straight to 127.0.0.1 (the server listens on IPv4 only, and trying ::1 first costs ~2 s
    # on Windows) while TLS still sends SNI and verifies the certificate for "localhost".
    conn._create_connection = lambda addr, timeout=None, source_address=None: socket.create_connection(
        ("127.0.0.1", addr[1]), timeout)
    try:
        conn.request("GET", path, headers=headers or {})
        version = conn.sock.version()  # read before the response closes the socket
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace"), version
    finally:
        conn.close()


def run_web_tests(port: int = PORT, keylog: Path | None = None) -> list[Result]:
    r: list[Result] = []
    token = read_token()
    trusted = ssl.create_default_context(cafile=str(ROOT_CRT))  # trusts ONLY our root CA, checks hostname
    if keylog:  # NSS key log so Wireshark can decrypt the captured TLS (lab/troubleshooting only)
        trusted.keylog_filename = str(keylog)
    try:
        status, body, ver = _get("/", trusted, port=port)
        r.append((f"HTTPS handshake verified: chain to root CA, hostname {HOST}", True, ver))
        r.append(("HTTPS page returns 200 with success message", status == 200 and SUCCESS_TEXT in body, f"HTTPS {status}"))
        r.append(("TLS 1.2 or 1.3 negotiated", ver in ("TLSv1.2", "TLSv1.3"), ver))
    except Exception as exc:  # noqa: BLE001
        r.append((f"HTTPS handshake verified: chain to root CA, hostname {HOST}", False,
                  f"{exc} - is the server running? (click '6. Start HTTPS Web Server')"))
        return r

    status, body, _ = _get("/api/status", trusted, {"Authorization": f"Bearer {token}"}, port)
    ok = status == 200 and json.loads(body).get("status") == "ok"
    r.append(("HTTPS API call with valid token -> 200", ok, body if not ok else json.loads(body)["message"]))
    status, _, _ = _get("/api/status", trusted, port=port)
    r.append(("HTTPS API call with NO token -> 401", status == 401, f"HTTPS {status}"))
    status, _, _ = _get("/api/status", trusted, {"Authorization": "Bearer wrong-token-123"}, port)
    r.append(("HTTPS API call with WRONG token -> 401", status == 401, f"HTTPS {status}"))

    untrusted = ssl.create_default_context()
    if keylog:
        untrusted.keylog_filename = str(keylog)
    try:  # a client that does NOT trust our private root must refuse the certificate
        _get("/", untrusted, port=port)
        r.append(("Client without the root CA refuses the certificate", False, "connection unexpectedly trusted"))
    except ssl.SSLCertVerificationError:
        r.append(("Client without the root CA refuses the certificate", True, "certificate verify failed (expected)"))

    # Plain, unencrypted HTTP to the same port must never get an HTTP answer
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            raw.sendall(f"GET /api/status HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
            reply = raw.recv(64)
        refused = not reply.startswith(b"HTTP/")
        detail = "no HTTP response - TLS required" if refused else reply[:20].decode("latin-1")
    except OSError:
        refused, detail = True, "connection closed - TLS required"
    r.append(("Plain HTTP (unencrypted) refused - HTTPS only", refused, detail))

    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
    old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
    try:
        _get("/", old, port=port)
        r.append(("TLS 1.1 connection refused", False, "TLS 1.1 was accepted"))
    except (ssl.SSLError, OSError):
        r.append(("TLS 1.1 connection refused", True, "handshake rejected (expected)"))
    return r


# --------------------------------------------------------------------------- calltrace
WIRESHARK_DIR = Path(r"C:\Program Files\Wireshark")
LOOPBACK_IF = r"\Device\NPF_Loopback"
TRACE_ROOT = GEN / "calltrace"


def wireshark_available() -> str:
    """Return '' if dumpcap/tshark/Wireshark and Npcap loopback are usable, else a reason."""
    for exe in ("dumpcap.exe", "tshark.exe", "Wireshark.exe"):
        if not (WIRESHARK_DIR / exe).exists():
            return f"{exe} not found in {WIRESHARK_DIR} - install Wireshark with Npcap (loopback support)."
    return ""


def _tshark(args: list[str]) -> list[str]:
    import subprocess
    p = subprocess.run([str(WIRESHARK_DIR / "tshark.exe"), *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return [ln for ln in p.stdout.splitlines() if ln.strip()]


def calltrace(port: int = PORT, capture_seconds: int = 7) -> dict:
    """Capture the HTTPS + API tests on the loopback adapter with TLS keys, then summarise with tshark.

    Returns {'results', 'pcap', 'keylog', 'trace', 'http', 'stats'}.
    """
    import subprocess
    import time

    reason = wireshark_available()
    if reason:
        raise FileNotFoundError(reason)
    out = TRACE_ROOT / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    pcap, keylog = out / "calltrace.pcapng", out / "tls-keys.log"

    # dumpcap buffers its output until it stops, so give it 3 s to open the adapter, then run the tests
    cap = subprocess.Popen(
        [str(WIRESHARK_DIR / "dumpcap.exe"), "-i", LOOPBACK_IF, "-f", f"tcp port {port}",
         "-a", f"duration:{capture_seconds}", "-q", "-w", str(pcap)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    time.sleep(3)
    if cap.poll() is not None:
        raise RuntimeError("Packet capture failed to start: " + (cap.stdout.read().strip() if cap.stdout else ""))
    results = run_web_tests(port, keylog=keylog)
    summary = cap.communicate(timeout=capture_seconds + 15)[0] or ""
    if "Packets captured: 0" in summary or not pcap.exists():
        raise RuntimeError(
            "Wireshark captured 0 packets on the loopback adapter, although the tests ran "
            f"({sum(ok for _, ok, _ in results)}/{len(results)} passed). Security software that filters local "
            "traffic (for example Norton web protection / HTTPS scanning) can hide loopback traffic from Npcap. "
            "Turn it off briefly, click Calltrace again, then turn it back on.")

    tls_opt = ["-o", f"tls.keylog_file:{keylog}"]
    trace = _tshark(["-r", str(pcap), *tls_opt, "-Y", "tls.handshake.type or tls.alert_message or http",
                     "-T", "fields", "-E", "separator=\t",
                     "-e", "frame.number", "-e", "frame.time_relative", "-e", "tcp.srcport", "-e", "tcp.dstport",
                     "-e", "_ws.col.Protocol", "-e", "_ws.col.Info"])
    # Decrypted HTTP exchanges (method/URI/status only - the bearer token is never printed)
    http = _tshark(["-r", str(pcap), *tls_opt, "-Y", "http", "-T", "fields", "-E", "separator=\t",
                    "-e", "frame.number", "-e", "http.request.method", "-e", "http.request.uri",
                    "-e", "http.response.code", "-e", "http.response.phrase"])
    stats = {
        "packets": len(_tshark(["-r", str(pcap), "-T", "fields", "-e", "frame.number"])),
        "tls_sessions": len(_tshark(["-r", str(pcap), "-Y", "tls.handshake.type == 1", "-T", "fields", "-e", "frame.number"])),
        "decrypted_http": len(http),
    }
    return {"results": results, "pcap": pcap, "keylog": keylog, "trace": trace, "http": http, "stats": stats}


TRACE_FILTER = "tls.handshake.type or tls.alert_message or http"


def wireshark_running() -> bool:
    """True if a Wireshark window is open (elevated processes are visible to tasklist)."""
    import subprocess
    p = subprocess.run(["tasklist", "/FI", "IMAGENAME eq Wireshark.exe", "/NH"], capture_output=True, text=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return "Wireshark.exe" in p.stdout


def start_wireshark_live(port: int = PORT) -> tuple[Path, bool]:
    """Open Wireshark capturing live on the loopback adapter (tcp port <port>) with TLS decryption.

    Npcap on this laptop is restricted to administrators, so Wireshark is started elevated
    (Windows shows a UAC prompt). Returns (keylog path, elevated?).
    """
    import ctypes
    import subprocess

    out = TRACE_ROOT / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    keylog = out / "tls-keys.log"
    keylog.touch()  # Wireshark re-reads this file as new TLS session keys are appended
    args = ["-i", LOOPBACK_IF, "-k", "-f", f"tcp port {port}",
            "-o", f"tls.keylog_file:{keylog}", "-Y", TRACE_FILTER]
    exe = str(WIRESHARK_DIR / "Wireshark.exe")
    params = subprocess.list2cmdline(args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(out), 1)
    if rc > 32:
        return keylog, True
    subprocess.Popen([exe, *args], cwd=str(out))  # UAC declined: try without elevation
    return keylog, False


def open_in_wireshark(pcap: Path, keylog: Path) -> None:
    import subprocess
    subprocess.Popen([str(WIRESHARK_DIR / "Wireshark.exe"), "-o", f"tls.keylog_file:{keylog}",
                      "-Y", "tls.handshake.type or tls.alert_message or http", "-r", str(pcap)])


_load_initial()