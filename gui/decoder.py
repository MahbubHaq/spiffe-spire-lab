# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
"""Certificate / CSR decoder: shows every parameter of an X.509 certificate or PKCS#10 CSR,
checks it against the lab standards, and (if available) shows the `openssl -text` view."""
from __future__ import annotations

import datetime as dt
import hashlib
import shutil
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

OPENSSL_CANDIDATES = [r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe"]


def find_openssl() -> str | None:
    return shutil.which("openssl") or next((p for p in OPENSSL_CANDIDATES if Path(p).exists()), None)


def load(path: Path):
    """Return ('certificate'|'csr', object) for a PEM or DER file."""
    data = Path(path).read_bytes()
    pem = b"-----BEGIN" in data
    if b"CERTIFICATE REQUEST" in data or (not pem and data[:1] == b"0" and b"CERT" not in data):
        try:
            return "csr", (x509.load_pem_x509_csr(data) if pem else x509.load_der_x509_csr(data))
        except ValueError:
            pass
    try:
        return "certificate", (x509.load_pem_x509_certificate(data) if pem else x509.load_der_x509_certificate(data))
    except ValueError:
        return "csr", (x509.load_pem_x509_csr(data) if pem else x509.load_der_x509_csr(data))


def _key_desc(pk) -> tuple[str, bool, str]:
    if isinstance(pk, rsa.RSAPublicKey):
        n = pk.public_numbers()
        return (f"RSA {pk.key_size}-bit (exponent {n.e})", pk.key_size >= 2048,
                "RSA >= 2048 required (NIST SP 800-131A); 3072+ recommended after 2030")
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return (f"ECDSA {pk.curve.name} ({pk.curve.key_size}-bit)", pk.curve.key_size >= 256,
                "P-256 or stronger (FIPS 186-5)")
    if isinstance(pk, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return (type(pk).__name__.replace("PublicKey", ""), True, "EdDSA (FIPS 186-5)")
    if isinstance(pk, dsa.DSAPublicKey):
        return (f"DSA {pk.key_size}-bit", False, "DSA signature generation is no longer approved (FIPS 186-5)")
    return (type(pk).__name__, False, "unknown key type")


def _ext_value(ext: x509.Extension) -> str:
    v = ext.value
    if isinstance(v, x509.BasicConstraints):
        return f"CA={v.ca}" + (f", pathlen={v.path_length}" if v.path_length is not None else "")
    if isinstance(v, x509.KeyUsage):
        names = ["digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                 "key_agreement", "key_cert_sign", "crl_sign"]
        on = [n for n in names if getattr(v, n)]
        if v.key_agreement:
            on += [n for n in ("encipher_only", "decipher_only") if getattr(v, n)]
        return ", ".join(on)
    if isinstance(v, x509.ExtendedKeyUsage):
        return ", ".join(o._name for o in v)
    if isinstance(v, x509.SubjectAlternativeName):
        return ", ".join(f"{type(n).__name__.replace('Name', '').replace('UniformResourceIdentifier', 'URI')}:{n.value}" for n in v)
    if isinstance(v, x509.SubjectKeyIdentifier):
        return v.digest.hex(":").upper()
    if isinstance(v, x509.AuthorityKeyIdentifier):
        return v.key_identifier.hex(":").upper() if v.key_identifier else str(v)
    return str(v)


def decode(path: Path) -> tuple[str, list[tuple[str, bool, str]]]:
    """Return (human-readable report, [(check, passed, detail)])."""
    kind, obj = load(path)
    out: list[str] = [f"File      : {path}", f"Type      : {'X.509 certificate' if kind == 'certificate' else 'PKCS#10 certificate signing request (CSR)'}"]
    checks: list[tuple[str, bool, str]] = []

    def section(title: str) -> None:
        out.append("")
        out.append(f"--- {title} " + "-" * max(0, 60 - len(title)))

    section("Subject")
    for a in obj.subject:
        out.append(f"  {a.oid._name:<24}: {a.value}")
    cn = obj.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    checks.append(("Common Name present and <= 64 chars (RFC 5280)", bool(cn) and len(cn[0].value) <= 64,
                   cn[0].value if cn else "missing"))

    if kind == "certificate":
        section("Issuer")
        for a in obj.issuer:
            out.append(f"  {a.oid._name:<24}: {a.value}")
        section("Validity")
        nb, na = obj.not_valid_before_utc, obj.not_valid_after_utc
        days = (na - nb).days
        now = dt.datetime.now(dt.timezone.utc)
        out += [f"  Not before              : {nb:%Y-%m-%d %H:%M:%S} UTC", f"  Not after               : {na:%Y-%m-%d %H:%M:%S} UTC",
                f"  Lifetime                : {days} days ({(na - now).days} days remaining)"]
        checks.append(("Currently valid", nb <= now <= na, f"expires {na:%Y-%m-%d}"))
        section("Identifiers")
        out += [f"  Version                 : v{obj.version.value + 1}",
                f"  Serial number           : {obj.serial_number:X} ({obj.serial_number.bit_length()} bits)",
                f"  SHA-256 fingerprint     : {obj.fingerprint(hashes.SHA256()).hex(':').upper()}",
                f"  SHA-1 fingerprint       : {obj.fingerprint(hashes.SHA1()).hex(':').upper()}  (display only)"]
        checks.append(("Serial number >= 64 bits of entropy (CA/B Forum)", obj.serial_number.bit_length() >= 63,
                       f"{obj.serial_number.bit_length()} bits"))
        self_signed = obj.issuer == obj.subject
        out.append(f"  Self-signed             : {'YES' if self_signed else 'no'}")
        if not self_signed:
            checks.append(("Not self-signed (policy)", True, "issued by " + obj.issuer.rfc4514_string()))
        elif "trust-bundle" in Path(path).name:
            checks.append(("Self-signed root is the IMPORTED external trust anchor (not generated here)", True, ""))
        else:
            checks.append(("Not self-signed (policy: self-signed certificates are a violation)", False,
                           "issuer = subject"))

    section("Public key")
    desc, strong, rule = _key_desc(obj.public_key())
    out.append(f"  Algorithm / size        : {desc}")
    der = obj.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    out.append(f"  SPKI SHA-256            : {hashlib.sha256(der).hexdigest()}")
    checks.append(("Key algorithm and size", strong, f"{desc} - {rule}"))

    section("Signature")
    alg = obj.signature_hash_algorithm.name if obj.signature_hash_algorithm else "n/a (EdDSA)"
    out.append(f"  Signature algorithm     : {obj.signature_algorithm_oid._name}")
    out.append(f"  Hash                    : {alg}")
    checks.append(("SHA-2 signature hash (no SHA-1/MD5)", alg in ("sha256", "sha384", "sha512", "n/a (EdDSA)"), alg))
    if kind == "csr":
        out.append(f"  Self-signature valid    : {obj.is_signature_valid}")
        checks.append(("CSR self-signature valid (proof of possession)", obj.is_signature_valid, ""))

    section("Extensions" if kind == "certificate" else "Requested extensions")
    exts = obj.extensions
    if not len(exts):
        out.append("  (none)")
    for e in exts:
        out.append(f"  {e.oid._name:<24}{' [critical]' if e.critical else ''}: {_ext_value(e)}")

    if kind == "certificate":
        try:
            bc = exts.get_extension_for_class(x509.BasicConstraints).value
            is_ca = bc.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if is_ca:
            ku = exts.get_extension_for_class(x509.KeyUsage).value if any(isinstance(e.value, x509.KeyUsage) for e in exts) else None
            checks.append(("CA certificate has keyCertSign (RFC 5280)", bool(ku and ku.key_cert_sign), ""))
            checks.append(("CA lifetime <= 10 years (lab policy)", days <= 3651, f"{days} days"))
        else:
            checks.append(("Leaf lifetime <= 398 days (CA/B Forum)", days <= 398, f"{days} days"))
            has_san = any(isinstance(e.value, x509.SubjectAlternativeName) for e in exts)
            checks.append(("Leaf has Subject Alternative Name (RFC 6125)", has_san, ""))
    return "\n".join(out) + "\n", checks


def openssl_text(path: Path) -> str:
    exe = find_openssl()
    if not exe:
        return "OpenSSL not found (install Git for Windows or OpenSSL to see this view)."
    kind, _ = load(path)
    data = Path(path).read_bytes()
    cmd = [exe, "req" if kind == "csr" else "x509", "-noout", "-text", "-in", str(path)]
    if b"-----BEGIN" not in data:
        cmd += ["-inform", "DER"]
    if kind == "csr":
        cmd.insert(3, "-verify")
    p = subprocess.run(cmd, capture_output=True, text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return f"$ {' '.join(Path(c).name if i == 0 else c for i, c in enumerate(cmd))}\n\n{p.stdout}{p.stderr}"
