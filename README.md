# SPIFFE/SPIRE Workload Identity Lab

> ⚠️ **EDUCATIONAL USE ONLY – NOT FOR REDISTRIBUTION.** © 2026 Mohammad Haq. All rights reserved.
> No license is granted to redistribute, republish or reuse this code. Not for production use; provided as-is
> with no warranty. Read [DISCLAIMER.md](DISCLAIMER.md) and [COPYRIGHT.md](COPYRIGHT.md) before using.

A local, free lab that issues cryptographic workload identities with **SPIRE** and uses them for
**mutual TLS (mTLS)** between services, with a desktop form that validates every PKI setting
against standards before anything is generated.

## What it demonstrates
| Capability | Where |
|---|---|
| **No self-signed certificates**: subordinate CA key + CSR with standards validation (NIST SP 800-131A / 800-57, FIPS 186-5, RFC 5280), signed by an external/enterprise CA and imported with chain verification | GUI + `gui/generator.py` |
| SPIRE Server as an intermediate CA under the imported subordinate CA (`UpstreamAuthority "disk"` + external root bundle) | `generated/k8s/spire.yaml` |
| Node attestation (`k8s_psat`) and workload attestation (`k8s` namespace + service account) | SPIRE server/agent config |
| Short-lived, auto-rotated X.509-SVIDs (configurable key type and TTL) | SPIRE agent + `svid-fetcher` sidecars |
| mTLS with SPIFFE-ID authentication on both sides; authorization allow-list | `apps/mtls_server.py`, `apps/mtls_client.py` |
| Negative tests: valid-but-unauthorized workload (403) and unregistered workload (no SVID) | `intruder`, `rogue` |
| Post-quantum (ML-KEM / ML-DSA / SLH-DSA) readiness noted as roadmap | GUI options + `generated/report.txt` |

## Architecture
```
 Windows                                   WSL Ubuntu -> Docker -> kind cluster "spire"
 ┌──────────────────────┐   generates   ┌──────────────────────────────────────────────────┐
 │ GUI form (Tkinter)   │──────────────>│ ns spire:  SPIRE Server (intermediate CA)          │
 │ - validates inputs   │               │              ▲ signed by imported sub CA (Secret) │
 │ - CA key + CSR/import│  deploy/test  │            SPIRE Agent (DaemonSet, Workload API)   │
 │ - SPIRE + k8s files  │──────────────>│ ns demo:   mtls-server  <── mTLS ──  mtls-client   │
 └──────────────────────┘    (wsl.exe)  │            intruder (SVID, denied 403)             │
                                        │            rogue    (no SVID, cannot connect)      │
                                        └──────────────────────────────────────────────────┘
```

## One-time setup
1. Install Ubuntu for WSL (PowerShell): `wsl --install -d Ubuntu`, then open Ubuntu and create your Linux user.
2. **Turn Norton HTTPS scanning OFF** (it breaks downloads inside Linux/Docker).
3. In Ubuntu: `bash /mnt/c/Spiffe_Spire/scripts/setup-tools.sh` (asks for your Linux password).
4. In PowerShell: `wsl --shutdown`, then reopen Ubuntu once.

## HTTPS only
Every test connection is encrypted: the web page and API use **HTTPS (TLS 1.3)** verified against the external root, the SPIRE demo uses **mutual TLS**, a test proves **plain HTTP is refused**, and SPIRE health checks run as CLI exec probes over a local socket (**no plain-HTTP health ports**). "HTTP 200/401" in results and Wireshark refers to the HTTP messages carried *inside* the encrypted TLS connection.

## Folder layout
| Folder | Contents | Protection |
|---|---|---|
| `generated\ca\` | Subordinate CA key + CSR, imported subordinate CA certificate, chain, external root trust bundle | Windows ACL: only your account + SYSTEM (inheritance removed) |
| `generated\certificates\<CN>_<date-time>\` | One folder per issued leaf certificate: key, CSR, certificate, chain, API token, manifest | Never overwritten; pick the active one in the GUI |
| `generated\k8s\` | SPIRE + demo Kubernetes manifests | |

**Certificate policy: this lab never creates a self-signed certificate.** Step 1a creates the subordinate (issuing) CA key and CSR; an **external / enterprise CA** signs it; step 1b imports the signed certificate and verifies the chain to the external root (rejecting self-signed or mismatched certificates). The subordinate CA is issued with **pathlen 1** (SPIRE adds its own intermediate CA below it). Leaf certificates are signed by that subordinate CA, and SPIRE uses it as its upstream authority with the external root as the trust bundle.

## Use
The GUI has three panels: **A. Certificate authority + SPIRE workload identity (steps 1a-3)** - 1a CSR, 1b import the externally signed CA, 1c SPIRE config; SPIRE issues automatic 1-hour identities; **B. Web-server certificate on Windows (steps 4-7)** - the imported subordinate CA issues server certificates (one new folder per common name) that is installed on an HTTPS server and tested; **Tools** - Calltrace, decoder, browser, token. Hover over any button for an explanation.

1. Run `C:\Spiffe_Spire\run_gui.bat`.
2. Fill in the form → **1a. Create CA Key + CSR** (errors explain which standard failed) → send `generated\ca\sub-ca.csr` to your external/enterprise CA - or click **Sign with ADCS-Sandbox CA** (an isolated AD CS-style offline root CA in WSL Ubuntu, `~/adcs-sandbox`, outside this project) - → **1b. Import Signed CA** (automatic after ADCS-Sandbox signing) → **1c. Create SPIRE Config**. After the first successful import the CA is **LOCKED**: 1a / Sign / 1b are greyed out and the same root and subordinate CA are reused for every deployment and certificate. **Unlock CA (replace)** requires typing `REPLACE CA`.
3. **2. Deploy SPIRE (Kubernetes)** (first run downloads images; about 3–5 minutes).
4. Wait ~40 seconds → **3. Test SPIRE + mTLS** (16 PASS/FAIL checks).
5. **Delete Kubernetes Cluster** when finished. **Turn Norton HTTPS scanning back ON.**

### Certificate files, HTTPS integration and API token (Windows only, no Kubernetes)
6. **4. Issue Server Certificate** – server private key, CSR, server certificate signed by the imported subordinate CA
   (SAN `localhost` / `127.0.0.1`, serverAuth, ≤397 days), full chain, a 256-bit API bearer token and a SHA-256 manifest
   in a NEW folder `generated\certificates\<common-name>_<date-time>\` (never overwritten).
7. **5. Check Server Certificate** – 13 checks: CSR signature, key/CSR/certificate match, chain leaf ← subordinate CA ← external root, not self-signed,
   SAN, EKU, CA=FALSE, key strength (NIST SP 800-131A), lifetime, SHA-2, manifest integrity.
8. **6. Start HTTPS Web Server** – `https://localhost:9443/` (TLS 1.2+, local only) shows a
   **"TLS encryption successful – certificate files integrated successfully"** page with the negotiated TLS
   version, cipher and certificate details. `/api/status` requires `Authorization: Bearer <token>`.
9. **7. Test HTTPS + API Token (Wireshark)** – shows the traffic in **Wireshark** (opens a live capture first, like Calltrace,
   if one is not already open) and runs 8 checks: verified handshake (trusting only the external root), page content,
   API with valid token (200), no token (401), wrong token (401), untrusted client rejected, TLS 1.1 refused.
10. **Copy API Token** / **Open Web Page in Browser** – try it yourself:
    `curl.exe --ssl-no-revoke --cacert C:\Spiffe_Spire\generated\ca\trust-bundle.pem -H "Authorization: Bearer <token>" https://localhost:9443/api/status`
    (the browser warns about the certificate because the external root CA is not in the Windows trust store and not in the Windows trust store).
11. **Calltrace (Wireshark)** – opens **Wireshark** (as administrator – approve the UAC prompt, because Npcap is restricted
    to administrators) capturing live on the Npcap loopback adapter (`tcp port 9443`) with a TLS key log, then runs
    the HTTPS + API tests. Wireshark shows the decrypted TLS 1.3 handshakes, `GET /` and `GET /api/status`
    → 200 / 401 / 401, the untrusted-client alert and the refused TLS 1.1 attempt. Requires Wireshark + Npcap
    with loopback support. The key log is lab-only (it can decrypt the captured traffic).
12. **Decode Cert/CSR** – viewer for the external root, subordinate CA, CSRs, server certificates or any PEM/DER file: every parameter
    (subject, issuer, validity, serial, key, signature, extensions with critical flags, fingerprints), a
    PASS/FAIL standards check, and the `openssl x509|req -text` view (OpenSSL from Git for Windows).

Command-line equivalent (Ubuntu): `bash scripts/deploy.sh`, `bash scripts/test.sh`, `bash scripts/destroy.sh`.

## Troubleshooting
- **Everything fails / "connection refused" / pods restarted:** WSL stops Ubuntu (and Docker + the cluster)
  a few seconds after the last command exits. The GUI keeps Ubuntu running while it is open; from the command
  line, keep an Ubuntu window open. `test.sh` restarts a stopped cluster node automatically.
- `bash scripts/check-tools.sh` – are docker/kind/kubectl installed and is Docker running?
- `bash scripts/cluster-status.sh` – is the kind node container running and the API reachable?
- `bash scripts/diagnose.sh` – pods, SPIRE health, agent attestation, entries and workload logs.

## Production notes (what differs from the lab)
- The subordinate CA key would live in an **HSM** (e.g. Entrust nShield / Thales Luna via PKCS#11) or a cloud
  KMS, never on disk. The lab writes it unencrypted only so SPIRE's `disk` UpstreamAuthority can read it;
  `generated/` is git-ignored.
- SPIRE Server would run with a persistent datastore (PostgreSQL) and multiple replicas.
- Kubelet verification would stay enabled (`skip_kubelet_verification = false`).
