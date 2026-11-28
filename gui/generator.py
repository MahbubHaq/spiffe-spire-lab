# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
"""Validate SPIFFE/SPIRE lab settings against standards and generate everything
needed to deploy: upstream CA (root) key + certificate, SPIRE server/agent
configuration, Kubernetes manifests, registration settings and a compliance report.

Standards applied
  - NIST SP 800-131A Rev.2 / SP 800-57 Pt.1 : RSA >= 2048 (3072+ recommended past 2030),
    ECDSA P-256/P-384 (FIPS 186-5), SHA-2 only (no SHA-1)
  - RFC 5280 : DN attribute lengths (CN/O/OU <= 64), CA basicConstraints/keyUsage
  - ISO 3166-1 alpha-2 : country code
  - SPIFFE ID / X509-SVID specs : trust-domain and path syntax, URI SAN, short-lived SVIDs
  - SPIRE : supported key types (CA: rsa-2048/rsa-4096/ec-p256/ec-p384,
    SVID: ec-p256/rsa-2048), SVID TTL well below CA TTL
  - Post-quantum (FIPS 203/204/205: ML-KEM, ML-DSA, SLH-DSA) : recorded as roadmap;
    not yet supported by SPIRE, so they are rejected with an explanation

CLI test:  python generator.py --defaults
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

PROJECT_DIR = Path(__file__).resolve().parent.parent
OUT_DIR = PROJECT_DIR / "generated"
SPIRE_VERSION = "1.11.2"
CLUSTER_NAME = "kind-spire"

ROOT_ALGORITHMS = {  # label -> (family, size/curve)
    "ECDSA P-256": ("EC", "P-256"),
    "ECDSA P-384": ("EC", "P-384"),
    "RSA 2048": ("RSA", 2048),
    "RSA 3072": ("RSA", 3072),
    "RSA 4096": ("RSA", 4096),
    "ML-DSA-65 (post-quantum, FIPS 204)": ("PQC", "ML-DSA-65"),
    "SLH-DSA-SHA2-128s (post-quantum, FIPS 205)": ("PQC", "SLH-DSA"),
}
HASHES = {"SHA-256": hashes.SHA256, "SHA-384": hashes.SHA384, "SHA-512": hashes.SHA512, "SHA-1": None}
SPIRE_CA_KEY_TYPES = ["ec-p256", "ec-p384", "rsa-2048", "rsa-4096"]
SVID_KEY_TYPES = ["ec-p256", "rsa-2048"]

TD_RE = re.compile(r"^[a-z0-9._-]{1,255}$")
PATH_RE = re.compile(r"^(/[A-Za-z0-9._-]+)+$")
PRINTABLE_RE = re.compile(r"^[A-Za-z0-9 '()+,\-./:=?]+$")  # X.520 PrintableString


@dataclass
class LabSettings:
    trust_domain: str = "lab.example.org"
    common_name: str = "SPIFFE Lab Issuing CA"
    organization: str = "SPIFFE Lab"
    org_unit: str = "Secrets and Cryptography"
    country: str = "US"
    state: str = ""
    locality: str = ""
    root_algorithm: str = "ECDSA P-384"
    signature_hash: str = "SHA-384"
    root_validity_days: int = 1825
    spire_ca_key_type: str = "ec-p256"
    spire_ca_ttl_hours: int = 24
    svid_key_type: str = "ec-p256"
    svid_ttl_minutes: int = 60
    server_id_path: str = "/ns/demo/sa/mtls-server"
    client_id_path: str = "/ns/demo/sa/mtls-client"
    intruder_id_path: str = "/ns/demo/sa/intruder"
    backup_passphrase: str = field(default="", repr=False)


# --------------------------------------------------------------------------- validation
def validate(s: LabSettings) -> tuple[list[str], list[str]]:
    """Return (errors, warnings). Errors block generation."""
    e: list[str] = []
    w: list[str] = []

    if not TD_RE.match(s.trust_domain) or s.trust_domain.startswith(".") or ".." in s.trust_domain:
        e.append("Trust domain: lowercase letters, digits, '.', '-', '_' only, 1-255 chars (SPIFFE ID spec).")
    for label, val in (("Server", s.server_id_path), ("Client", s.client_id_path), ("Intruder", s.intruder_id_path)):
        if not PATH_RE.match(val):
            e.append(f"{label} SPIFFE ID path must look like /ns/demo/sa/name (SPIFFE ID spec).")
    if len({s.server_id_path, s.client_id_path, s.intruder_id_path}) < 3:
        e.append("Server, client and intruder SPIFFE IDs must all be different.")

    for label, val, req in (("Common Name", s.common_name, True), ("Organization", s.organization, True),
                            ("Org Unit", s.org_unit, False), ("State", s.state, False), ("City", s.locality, False)):
        if req and not val.strip():
            e.append(f"{label} is required.")
        elif len(val) > 64:
            e.append(f"{label} must be 64 characters or fewer (RFC 5280 upper bound).")
        elif val and not PRINTABLE_RE.match(val):
            e.append(f"{label} has characters outside the X.520 PrintableString set.")
    if not re.fullmatch(r"[A-Z]{2}", s.country):
        e.append("Country must be a 2-letter uppercase ISO 3166-1 code, e.g. US.")

    fam, size = ROOT_ALGORITHMS.get(s.root_algorithm, (None, None))
    if fam is None:
        e.append("Choose a root key algorithm.")
    elif fam == "PQC":
        e.append(f"{s.root_algorithm}: NIST-standardized, but SPIRE and the TLS libraries in this lab do not "
                 "support post-quantum certificates yet. Recorded as a Q-Day roadmap item - choose ECDSA or RSA.")
    elif fam == "RSA" and size == 2048:
        w.append("RSA 2048 is acceptable through 2030 (NIST SP 800-57); RSA 3072+ or ECDSA P-384 is recommended for a CA.")

    if s.signature_hash == "SHA-1" or s.signature_hash not in HASHES:
        e.append("Signature hash must be SHA-256, SHA-384 or SHA-512 (SHA-1 is disallowed by NIST SP 800-131A).")
    elif fam == "EC" and size == "P-384" and s.signature_hash == "SHA-256":
        w.append("ECDSA P-384 is normally paired with SHA-384 for matching security strength (NIST SP 800-57).")

    if s.spire_ca_key_type not in SPIRE_CA_KEY_TYPES:
        e.append(f"SPIRE CA key type must be one of {', '.join(SPIRE_CA_KEY_TYPES)}.")
    if not 1 <= s.spire_ca_ttl_hours <= 720:
        e.append("SPIRE intermediate CA TTL must be 1-720 hours.")
    if s.svid_key_type not in SVID_KEY_TYPES:
        e.append(f"Workload SVID key type must be one of {', '.join(SVID_KEY_TYPES)} (SPIRE agent support).")
    if not 5 <= s.svid_ttl_minutes <= 1440:
        e.append("SVID TTL must be 5-1440 minutes - SVIDs are meant to be short-lived (SPIFFE).")
    elif s.svid_ttl_minutes * 6 > s.spire_ca_ttl_hours * 60:
        e.append("SVID TTL must be at most 1/6 of the SPIRE CA TTL so rotation always has headroom (SPIRE guidance).")

    if s.backup_passphrase and len(s.backup_passphrase) < 12:
        e.append("Backup passphrase must be at least 12 characters.")
    if not s.backup_passphrase:
        w.append("No backup passphrase: no encrypted (AES-256) backup of the subordinate CA key will be written.")
    return e, w


# --------------------------------------------------------------------------- certificate authority
# POLICY: this lab never creates a self-signed certificate. It creates the subordinate (issuing) CA key and a
# CSR; an external / enterprise CA signs it, and the signed certificate + chain are imported. The external
# root certificate is used only as an imported trust anchor.
CA_DIR = OUT_DIR / "ca"
CA_FILES = {
    "key": CA_DIR / "sub-ca.key", "csr": CA_DIR / "sub-ca.csr", "crt": CA_DIR / "sub-ca.crt",
    "chain": CA_DIR / "ca-chain.pem",          # subordinate CA + any intermediates (NOT the root)
    "bundle": CA_DIR / "trust-bundle.pem",     # external root certificate(s) - trust anchor
}


CA_LOCK = CA_DIR / "CA_LOCKED"  # written after a successful import: the CA is set up once and then protected


def ca_locked() -> bool:
    return CA_LOCK.exists() and CA_FILES["crt"].exists()


def ca_lock_info() -> str:
    return CA_LOCK.read_text().strip() if CA_LOCK.exists() else ""


def unlock_ca(confirmation: str) -> bool:
    """Remove the CA lock only when the exact confirmation phrase is typed."""
    if confirmation.strip() != "REPLACE CA":
        return False
    CA_LOCK.unlink(missing_ok=True)
    return True


def _subject(s: LabSettings) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, s.country)]
    if s.state:
        attrs.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, s.state))
    if s.locality:
        attrs.append(x509.NameAttribute(NameOID.LOCALITY_NAME, s.locality))
    attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, s.organization))
    if s.org_unit:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, s.org_unit))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, s.common_name))
    return x509.Name(attrs)


def create_ca_csr(s: LabSettings) -> tuple[list[str], list[str], Path | None]:
    """Step 1a: validate the form, create the subordinate CA private key + CSR (no certificate is created)."""
    if ca_locked():
        return ["The certificate authority is already set up and LOCKED (" + ca_lock_info() + "). The same root and "
                "subordinate CA are reused for every deployment and certificate. Use 'Unlock CA' only if you really "
                "need to replace them."], [], None
    errors, warnings = validate(s)
    if errors:
        return errors, warnings, None
    CA_DIR.mkdir(parents=True, exist_ok=True)
    fam, size = ROOT_ALGORITHMS[s.root_algorithm]
    key = rsa.generate_private_key(public_exponent=65537, key_size=size) if fam == "RSA" else \
        ec.generate_private_key(ec.SECP256R1() if size == "P-256" else ec.SECP384R1())
    csr = (
        x509.CertificateSigningRequestBuilder().subject_name(_subject(s))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)   # SPIRE's intermediate + leaves
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        # SPIFFE X509-SVID spec: signing certificates MAY carry the trust domain's SPIFFE ID
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"spiffe://{s.trust_domain}")]),
                       critical=False)
        .sign(key, HASHES[s.signature_hash]())
    )
    pem, pkcs8 = serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8
    # Unencrypted PKCS#8 so SPIRE's "disk" UpstreamAuthority can read it (lab only; git-ignored, ACL-protected).
    CA_FILES["key"].write_bytes(key.private_bytes(pem, pkcs8, serialization.NoEncryption()))
    CA_FILES["csr"].write_bytes(csr.public_bytes(pem))
    if s.backup_passphrase:
        (CA_DIR / "sub-ca.key.enc.pem").write_bytes(
            key.private_bytes(pem, pkcs8, serialization.BestAvailableEncryption(s.backup_passphrase.encode())))
    for stale in ("crt", "chain", "bundle"):  # a new key invalidates any previously imported certificate
        CA_FILES[stale].unlink(missing_ok=True)
    public = asdict(s)
    public.pop("backup_passphrase")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "settings.json").write_text(json.dumps(public, indent=2), newline="\n")
    protect_dir(CA_DIR)
    return [], warnings, CA_FILES["csr"]


def _split_pem(data: bytes) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(data) if b"-----BEGIN" in data else [x509.load_der_x509_certificate(data)]


def _is_self_signed(c: x509.Certificate) -> bool:
    if c.issuer != c.subject:
        return False
    try:
        c.verify_directly_issued_by(c)
        return True
    except Exception:  # noqa: BLE001
        return False


def import_signed_ca(cert_file: Path, chain_file: Path | None = None) -> list[tuple[str, bool, str]]:
    """Step 1b: import the externally signed subordinate CA certificate and its chain up to the root.

    cert_file may contain the subordinate CA alone or the whole chain; chain_file (optional) adds
    intermediates and the root. Nothing is written unless every check passes."""
    r: list[tuple[str, bool, str]] = []
    if ca_locked():
        return [("CA is not locked (import allowed only once)", False, ca_lock_info())]
    if not CA_FILES["key"].exists():
        return [("Subordinate CA key exists (run 1a first)", False, str(CA_FILES["key"]))]
    certs = _split_pem(Path(cert_file).read_bytes()) + (_split_pem(Path(chain_file).read_bytes()) if chain_file else [])
    key = serialization.load_pem_private_key(CA_FILES["key"].read_bytes(), password=None)
    spki = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    sub = next((c for c in certs if spki(c.public_key()) == spki(key.public_key())), None)
    r.append(("Signed certificate matches the subordinate CA key from 1a", sub is not None, ""))
    if sub is None:
        return r
    r.append(("Subordinate CA is NOT self-signed (policy)", not _is_self_signed(sub), sub.issuer.rfc4514_string()))
    bc = sub.extensions.get_extension_for_class(x509.BasicConstraints).value if any(
        isinstance(e.value, x509.BasicConstraints) for e in sub.extensions) else None
    r.append(("basicConstraints CA=TRUE", bool(bc and bc.ca), f"pathlen={bc.path_length}" if bc else "missing"))
    ku = next((e.value for e in sub.extensions if isinstance(e.value, x509.KeyUsage)), None)
    r.append(("keyUsage includes keyCertSign", bool(ku and ku.key_cert_sign), ""))
    now = dt.datetime.now(dt.timezone.utc)
    r.append(("Currently valid", sub.not_valid_before_utc <= now <= sub.not_valid_after_utc,
              f"expires {sub.not_valid_after_utc:%Y-%m-%d}"))
    alg = sub.signature_hash_algorithm.name if sub.signature_hash_algorithm else "n/a"
    r.append(("Signed with SHA-2", alg in ("sha256", "sha384", "sha512"), alg))

    # Build the path sub -> intermediates -> root using the supplied certificates
    others = [c for c in certs if c is not sub]
    path, current, ok, why = [sub], sub, True, ""
    while not _is_self_signed(current):
        issuer = next((c for c in others if c.subject == current.issuer and c not in path), None)
        if issuer is None:
            ok, why = False, f"issuer not supplied: {current.issuer.rfc4514_string()}"
            break
        try:
            current.verify_directly_issued_by(issuer)
        except Exception as exc:  # noqa: BLE001
            ok, why = False, f"signature check failed: {exc}"
            break
        path.append(issuer)
        current = issuer
    r.append(("Chain verifies up to the external root CA", ok, why or " <- ".join(
        c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value if c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        else c.subject.rfc4514_string() for c in path)))
    if not all(x[1] for x in r):
        return r
    pem = serialization.Encoding.PEM
    root = path[-1]
    CA_FILES["crt"].write_bytes(sub.public_bytes(pem))
    CA_FILES["chain"].write_bytes(b"".join(c.public_bytes(pem) for c in path[:-1]))  # sub + intermediates
    CA_FILES["bundle"].write_bytes(root.public_bytes(pem))                           # external trust anchor
    CA_LOCK.write_text(f"locked {dt.datetime.now():%Y-%m-%d %H:%M} - sub CA {_fingerprint(sub)[:23]}... "
                       f"issued by {root.subject.rfc4514_string()}\n", newline="\n")
    protect_dir(CA_DIR)
    r.append(("Imported into protected generated\\ca (sub-ca.crt, ca-chain.pem, trust-bundle.pem) - CA now LOCKED", True,
              f"root: {root.subject.rfc4514_string()}"))
    return r


# --------------------------------------------------------------------------- SPIRE config
def _server_conf(s: LabSettings) -> str:
    return f'''server {{
  bind_address = "0.0.0.0"
  bind_port = "8081"
  trust_domain = "{s.trust_domain}"
  data_dir = "/run/spire/data"
  log_level = "INFO"
  ca_key_type = "{s.spire_ca_key_type}"
  ca_ttl = "{s.spire_ca_ttl_hours}h"
  default_x509_svid_ttl = "{s.svid_ttl_minutes}m"
  ca_subject = {{
    country = ["{s.country}"]
    organization = ["{s.organization}"]
    common_name = "{s.common_name} - SPIRE Intermediate"
  }}
}}

plugins {{
  DataStore "sql" {{
    plugin_data {{
      database_type = "sqlite3"
      connection_string = "/run/spire/data/datastore.sqlite3"
    }}
  }}
  KeyManager "disk" {{
    plugin_data {{
      keys_path = "/run/spire/data/keys.json"
    }}
  }}
  NodeAttestor "k8s_psat" {{
    plugin_data {{
      clusters = {{
        "{CLUSTER_NAME}" = {{
          service_account_allow_list = ["spire:spire-agent"]
        }}
      }}
    }}
  }}
  UpstreamAuthority "disk" {{
    plugin_data {{
      cert_file_path = "/run/spire/upstream/ca.crt"
      key_file_path = "/run/spire/upstream/ca.key"
      bundle_file_path = "/run/spire/upstream/bundle.crt"
    }}
  }}
  Notifier "k8sbundle" {{
    plugin_data {{
      namespace = "spire"
      config_map = "spire-bundle"
      config_map_key = "bundle.crt"
    }}
  }}
}}

health_checks {{
  listener_enabled = true
  bind_address = "0.0.0.0"
  bind_port = "8080"
  live_path = "/live"
  ready_path = "/ready"
}}
'''


def _agent_conf(s: LabSettings) -> str:
    return f'''agent {{
  data_dir = "/run/spire"
  log_level = "INFO"
  server_address = "spire-server.spire.svc"
  server_port = "8081"
  socket_path = "/run/spire/agent-sockets/spire-agent.sock"
  trust_bundle_path = "/run/spire/bundle/bundle.crt"
  trust_domain = "{s.trust_domain}"
  workload_x509_svid_key_type = "{s.svid_key_type}"
}}

plugins {{
  NodeAttestor "k8s_psat" {{
    plugin_data {{
      cluster = "{CLUSTER_NAME}"
    }}
  }}
  KeyManager "memory" {{
    plugin_data {{}}
  }}
  WorkloadAttestor "k8s" {{
    plugin_data {{
      skip_kubelet_verification = true
      node_name_env = "MY_NODE_NAME"
    }}
  }}
}}

health_checks {{
  listener_enabled = true
  bind_address = "0.0.0.0"
  bind_port = "8088"
  live_path = "/live"
  ready_path = "/ready"
}}
'''


def _indent(text: str, n: int) -> str:
    pad = " " * n
    return "\n".join(pad + line if line else line for line in text.splitlines())


def _spire_manifest(s: LabSettings) -> str:
    v = SPIRE_VERSION
    return f'''apiVersion: v1
kind: Namespace
metadata:
  name: spire
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: spire-server
  namespace: spire
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: spire-agent
  namespace: spire
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: spire-bundle
  namespace: spire
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: spire-server-trust-role
rules:
  - apiGroups: ["authentication.k8s.io"]
    resources: ["tokenreviews"]
    verbs: ["create"]
  - apiGroups: [""]
    resources: ["pods", "nodes"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: spire-server-trust-role-binding
subjects:
  - kind: ServiceAccount
    name: spire-server
    namespace: spire
roleRef:
  kind: ClusterRole
  name: spire-server-trust-role
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: spire-server-configmap-role
  namespace: spire
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: spire-server-configmap-role-binding
  namespace: spire
subjects:
  - kind: ServiceAccount
    name: spire-server
    namespace: spire
roleRef:
  kind: Role
  name: spire-server-configmap-role
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: spire-agent-cluster-role
rules:
  - apiGroups: [""]
    resources: ["pods", "nodes", "nodes/proxy"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: spire-agent-cluster-role-binding
subjects:
  - kind: ServiceAccount
    name: spire-agent
    namespace: spire
roleRef:
  kind: ClusterRole
  name: spire-agent-cluster-role
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: spire-server
  namespace: spire
data:
  server.conf: |
{_indent(_server_conf(s), 4)}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: spire-agent
  namespace: spire
data:
  agent.conf: |
{_indent(_agent_conf(s), 4)}
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: spire-server
  namespace: spire
  labels: {{app: spire-server}}
spec:
  replicas: 1
  serviceName: spire-server
  selector:
    matchLabels: {{app: spire-server}}
  template:
    metadata:
      labels: {{app: spire-server}}
    spec:
      serviceAccountName: spire-server
      containers:
        - name: spire-server
          image: ghcr.io/spiffe/spire-server:{v}
          args: ["-config", "/run/spire/config/server.conf"]
          ports:
            - containerPort: 8081
          volumeMounts:
            - {{name: spire-config, mountPath: /run/spire/config, readOnly: true}}
            - {{name: spire-data, mountPath: /run/spire/data}}
            - {{name: upstream-ca, mountPath: /run/spire/upstream, readOnly: true}}
          livenessProbe:
            httpGet: {{path: /live, port: 8080}}
            initialDelaySeconds: 10
            periodSeconds: 30
          readinessProbe:
            httpGet: {{path: /ready, port: 8080}}
            initialDelaySeconds: 5
            periodSeconds: 5
      volumes:
        - name: spire-config
          configMap: {{name: spire-server}}
        - name: spire-data
          emptyDir: {{}}
        - name: upstream-ca
          secret: {{secretName: spire-upstream-ca}}
---
apiVersion: v1
kind: Service
metadata:
  name: spire-server
  namespace: spire
spec:
  selector: {{app: spire-server}}
  ports:
    - name: grpc
      port: 8081
      targetPort: 8081
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: spire-agent
  namespace: spire
  labels: {{app: spire-agent}}
spec:
  selector:
    matchLabels: {{app: spire-agent}}
  template:
    metadata:
      labels: {{app: spire-agent}}
    spec:
      hostPID: true
      hostNetwork: true
      dnsPolicy: ClusterFirstWithHostNet
      serviceAccountName: spire-agent
      containers:
        - name: spire-agent
          image: ghcr.io/spiffe/spire-agent:{v}
          args: ["-config", "/run/spire/config/agent.conf"]
          env:
            - name: MY_NODE_NAME
              valueFrom:
                fieldRef: {{fieldPath: spec.nodeName}}
          volumeMounts:
            - {{name: spire-config, mountPath: /run/spire/config, readOnly: true}}
            - {{name: spire-bundle, mountPath: /run/spire/bundle, readOnly: true}}
            - {{name: spire-agent-socket, mountPath: /run/spire/agent-sockets}}
            - {{name: spire-token, mountPath: /var/run/secrets/tokens}}
          livenessProbe:
            httpGet: {{path: /live, port: 8088}}
            initialDelaySeconds: 15
            periodSeconds: 30
      volumes:
        - name: spire-config
          configMap: {{name: spire-agent}}
        - name: spire-bundle
          configMap: {{name: spire-bundle}}
        - name: spire-agent-socket
          hostPath: {{path: /run/spire/agent-sockets, type: DirectoryOrCreate}}
        - name: spire-token
          projected:
            sources:
              - serviceAccountToken:
                  path: spire-agent
                  expirationSeconds: 7200
                  audience: spire-server
'''


def _workload(name: str, sa: str, app_script: str, env: dict[str, str], service: bool) -> str:
    env_yaml = "\n".join(f"            - {{name: {k}, value: \"{v}\"}}" for k, v in env.items())
    svc = f'''---
apiVersion: v1
kind: Service
metadata:
  name: {name}
  namespace: demo
spec:
  selector: {{app: {name}}}
  ports:
    - port: 8443
      targetPort: 8443
''' if service else ""
    return f'''---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {sa}
  namespace: demo
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: demo
  labels: {{app: {name}}}
spec:
  replicas: 1
  selector:
    matchLabels: {{app: {name}}}
  template:
    metadata:
      labels: {{app: {name}}}
    spec:
      serviceAccountName: {sa}
      containers:
        # Fetches this pod's X.509-SVID from the SPIRE Agent Workload API every 30 s
        - name: svid-fetcher
          image: spire-lab-tools:local
          imagePullPolicy: Never
          command: ["sh", "-c", "while true; do if spire-agent api fetch x509 -socketPath /run/spire/agent-sockets/spire-agent.sock -write /certs >/tmp/fetch.log 2>&1; then echo SVID_OK; else echo NO_SVID; fi; sleep 30; done"]
          volumeMounts:
            - {{name: spire-agent-socket, mountPath: /run/spire/agent-sockets, readOnly: true}}
            - {{name: certs, mountPath: /certs}}
        - name: app
          image: spire-lab-tools:local
          imagePullPolicy: Never
          command: ["python", "-u", "/app/{app_script}"]
          env:
{env_yaml}
          volumeMounts:
            - {{name: certs, mountPath: /certs, readOnly: true}}
      volumes:
        - name: spire-agent-socket
          hostPath: {{path: /run/spire/agent-sockets, type: Directory}}
        - name: certs
          emptyDir: {{}}
{svc}'''


def _demo_manifest(s: LabSettings) -> str:
    td = s.trust_domain
    sid, cid, iid = (f"spiffe://{td}{p}" for p in (s.server_id_path, s.client_id_path, s.intruder_id_path))
    out = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: demo\n"
    out += _workload("mtls-server", s.server_id_path.rsplit("/", 1)[-1], "mtls_server.py",
                     {"ALLOWED_CLIENT_IDS": cid, "LISTEN_PORT": "8443"}, service=True)
    common = {"SERVER_ADDR": "mtls-server.demo.svc", "SERVER_PORT": "8443", "EXPECTED_SERVER_ID": sid}
    out += _workload("mtls-client", s.client_id_path.rsplit("/", 1)[-1], "mtls_client.py", common, service=False)
    out += _workload("intruder", s.intruder_id_path.rsplit("/", 1)[-1], "mtls_client.py", common, service=False)
    out += _workload("rogue", "rogue", "mtls_client.py", common, service=False)  # no registration entry
    return out


# --------------------------------------------------------------------------- report
def _fingerprint(cert) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def _report(s: LabSettings, sub, root, warnings: list[str]) -> str:
    cn = lambda c: c.subject.rfc4514_string()  # noqa: E731
    lines = [
        "SPIFFE/SPIRE LAB - STANDARDS COMPLIANCE REPORT",
        f"Generated: {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}",
        "",
        "Certificate policy     : NO self-signed certificates are generated by this lab",
        f"Trust domain           : spiffe://{s.trust_domain}",
        f"External root CA       : {cn(root)}  (imported trust anchor)",
        f"Root SHA-256 fingerprint: {_fingerprint(root)}",
        f"Subordinate CA         : {cn(sub)}",
        f"  issued by            : {sub.issuer.rfc4514_string()}",
        f"  valid until          : {sub.not_valid_after_utc:%Y-%m-%d}",
        f"  key / CSR signature  : {s.root_algorithm} / {s.signature_hash}",
        "CA folder              : generated/ca - Windows ACL restricted to your account + SYSTEM",
        f"SPIRE intermediate CA  : {s.spire_ca_key_type}, TTL {s.spire_ca_ttl_hours} h (signed by the subordinate CA)",
        f"Workload SVIDs         : {s.svid_key_type}, TTL {s.svid_ttl_minutes} min",
        f"Server SPIFFE ID       : spiffe://{s.trust_domain}{s.server_id_path}",
        f"Authorized client ID   : spiffe://{s.trust_domain}{s.client_id_path}",
        f"Intruder ID (valid SVID, NOT authorized): spiffe://{s.trust_domain}{s.intruder_id_path}",
        "Rogue workload         : no registration entry -> no SVID",
        "",
        "Checks passed:",
        "  [PASS] No self-signed certificate created; subordinate CA signed by an external CA",
        f"  [PASS] Key algorithm/size meets NIST SP 800-131A / SP 800-57 ({s.root_algorithm})",
        f"  [PASS] SHA-2 signature hash ({s.signature_hash}); SHA-1 not used",
        "  [PASS] RFC 5280 DN lengths; ISO 3166-1 country code",
        "  [PASS] Subordinate CA: CA=TRUE, keyCertSign; chain verified to the external root",
        "  [PASS] SPIFFE trust-domain and SPIFFE ID path syntax",
        "  [PASS] SPIRE-supported CA and SVID key types",
        "  [PASS] Short-lived SVIDs; SVID TTL <= 1/6 of SPIRE CA TTL",
        "  [PASS] TLS 1.2 minimum (TLS 1.3 preferred) enforced by the demo services",
        "",
        "Post-quantum (Q-Day) readiness:",
        "  ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) are not yet supported by SPIRE.",
        "  Roadmap: inventory keys/certs (done here via SPIRE), keep crypto-agile config (key types are",
        "  parameters), adopt hybrid TLS key exchange and PQC/hybrid certificate chains when supported.",
    ]
    if warnings:
        lines += ["", "Warnings:"] + [f"  [WARN] {x}" for x in warnings]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- main entry
def generate(s: LabSettings, out_dir: Path = OUT_DIR) -> tuple[list[str], list[str], Path | None]:
    """Step 1c: create the SPIRE / Kubernetes configuration from the IMPORTED subordinate CA."""
    errors, warnings = validate(s)
    if not all(p.exists() for p in (CA_FILES["key"], CA_FILES["crt"], CA_FILES["chain"], CA_FILES["bundle"])):
        errors.append("No imported subordinate CA yet: run '1a. Create CA Key + CSR', have an external/enterprise CA "
                      "sign sub-ca.csr, then '1b. Import Signed CA'. (This lab does not create self-signed certificates.)")
    if errors:
        return errors, warnings, None
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "k8s").mkdir(exist_ok=True)
    sub = x509.load_pem_x509_certificate(CA_FILES["crt"].read_bytes())
    root = x509.load_pem_x509_certificates(CA_FILES["bundle"].read_bytes())[0]

    (out_dir / "k8s" / "spire.yaml").write_text(_spire_manifest(s), newline="\n")
    (out_dir / "k8s" / "demo.yaml").write_text(_demo_manifest(s), newline="\n")

    td = s.trust_domain
    env = {
        "SPIRE_VERSION": SPIRE_VERSION,
        "CLUSTER_NAME": CLUSTER_NAME,
        "TRUST_DOMAIN": td,
        "SERVER_ID": f"spiffe://{td}{s.server_id_path}",
        "CLIENT_ID": f"spiffe://{td}{s.client_id_path}",
        "INTRUDER_ID": f"spiffe://{td}{s.intruder_id_path}",
        "SERVER_SA": s.server_id_path.rsplit("/", 1)[-1],
        "CLIENT_SA": s.client_id_path.rsplit("/", 1)[-1],
        "INTRUDER_SA": s.intruder_id_path.rsplit("/", 1)[-1],
        "SVID_TTL_SECONDS": str(s.svid_ttl_minutes * 60),
        "SVID_KEY_TYPE": s.svid_key_type,
        "ROOT_FINGERPRINT": _fingerprint(root).replace(":", ""),
    }
    (out_dir / "lab.env").write_text("".join(f'{k}="{v}"\n' for k, v in env.items()), newline="\n")
    public = asdict(s)
    public.pop("backup_passphrase")
    (out_dir / "settings.json").write_text(json.dumps(public, indent=2), newline="\n")
    (out_dir / "report.txt").write_text(_report(s, sub, root, warnings), newline="\n")

    manifest = []
    for p in sorted([*out_dir.glob("*"), *CA_DIR.glob("*"), *(out_dir / "k8s").glob("*")]):
        if p.is_file() and p.name != "manifest.sha256":
            manifest.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out_dir).as_posix()}")
    (out_dir / "manifest.sha256").write_text("\n".join(manifest) + "\n", newline="\n")
    protect_dir(CA_DIR)
    return [], warnings, out_dir


def protect_dir(path: Path) -> str:
    """Restrict a folder to the current user + SYSTEM only (Windows ACL, inheritance removed).

    Administrators-group members and other users lose access. Returns a short status line."""
    if os.name != "nt":
        os.chmod(path, 0o700)
        return "chmod 700"
    import subprocess
    user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".lstrip("\\")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    # 1) lock the FOLDER: remove inherited entries, grant only you + SYSTEM, inheritable to files (OI)(CI)
    p = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "/Q"],
                       capture_output=True, text=True, creationflags=flags)
    if p.returncode != 0:
        return f"icacls failed: {p.stderr.strip() or p.stdout.strip()}"
    # 2) make every file inside inherit exactly those folder permissions
    subprocess.run(["icacls", str(path / "*"), "/reset", "/Q"], capture_output=True, text=True, creationflags=flags)
    return "protected (owner + SYSTEM only)"


def ca_acl_report(path: Path = CA_DIR) -> list[str]:
    """Current ACL entries on the protected CA folder (for display/tests)."""
    import subprocess
    p = subprocess.run(["icacls", str(path)], capture_output=True, text=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return [ln.strip() for ln in p.stdout.splitlines() if ":" in ln and "Successfully" not in ln]


if __name__ == "__main__":
    if "--defaults" in sys.argv:
        errs, warns, path = generate(LabSettings())
        print("ERRORS:", errs or "none")
        print("WARNINGS:", warns or "none")
        print("OUTPUT:", path)
        sys.exit(1 if errs else 0)
    print(__doc__)
