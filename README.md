# SPIFFE/SPIRE Workload Identity Lab: Short-Lived X.509 Identities and mTLS on Kubernetes

> **Project showcase.** The source code is kept private. Reviewers can get a live walkthrough during an interview.
>
> Copyright (c) 2026 Mohammad Haq. All rights reserved. Viewing and evaluation only; no license granted.

I built this lab to show how services can prove who they are to each other without passwords or long-lived certificates. **SPIRE** issues each workload a short-lived **X.509-SVID** (a certificate that carries a SPIFFE ID). Services then use those identities for **mutual TLS (mTLS)** and allow or deny callers by SPIFFE ID.

The lab runs free on a Windows laptop: a desktop form on Windows, and a **kind** Kubernetes cluster in Docker inside WSL Ubuntu.

---

## Architecture

```mermaid
flowchart LR
    subgraph Win["Windows"]
        GUI["Desktop form<br/>validates every PKI setting<br/>CA key + CSR, import, SPIRE config"]
    end
    subgraph PKI["External PKI"]
        ROOT["Offline root CA<br/>(enterprise CA or AD CS-style sandbox)"]
    end
    subgraph K8s["kind Kubernetes cluster (WSL Ubuntu + Docker)"]
        SRV["SPIRE Server<br/>intermediate CA"]
        AGT["SPIRE Agent (DaemonSet)<br/>node + workload attestation"]
        S["mtls-server"]
        C["mtls-client"]
        I["intruder<br/>valid SVID, not authorized"]
        R["rogue<br/>no SVID"]
    end

    GUI -- "subordinate CA CSR" --> ROOT
    ROOT -- "signed subordinate CA" --> GUI
    GUI -- "UpstreamAuthority + trust bundle" --> SRV
    SRV --> AGT
    AGT -- "X.509-SVIDs (1 h, auto-rotated)" --> S
    AGT -- "X.509-SVIDs" --> C
    AGT -- "X.509-SVID" --> I
    C -- "mTLS, SPIFFE-ID allowed: 200" --> S
    I -- "mTLS, SPIFFE-ID denied: 403" --> S
    R -. "no identity: cannot connect" .-> S
```

**Trust chain:** offline root CA → subordinate CA (pathlen 1, imported after chain verification) → SPIRE intermediate CA → short-lived workload SVIDs. The lab never creates a self-signed certificate.

---

## What this project demonstrates

| Area | Highlights |
|---|---|
| **Workload identity** | SPIRE Server as an intermediate CA under an imported subordinate CA. Node attestation (`k8s_psat`) and workload attestation by namespace and service account. |
| **Short-lived certificates** | X.509-SVIDs with configurable key type and TTL (1 hour by default), rotated automatically by the agent and sidecars. |
| **mTLS + authorization** | Both sides authenticate with SPIFFE IDs over TLS 1.3. The server allows callers by SPIFFE-ID allow-list. |
| **Negative tests** | A workload with a valid identity but no permission gets **403**. An unregistered workload gets **no identity** and cannot connect. |
| **PKI governance** | The form checks every setting against NIST SP 800-131A / 800-57, FIPS 186-5 and RFC 5280 before generating anything. The CA locks after first import; replacing it requires an explicit confirmation. |
| **HTTPS only** | Plain HTTP is refused (tested). SPIRE health checks run as exec probes over a local socket, so there are no plain-HTTP health ports. |
| **Certificate issuance on Windows** | Server certificates from the subordinate CA (SAN, serverAuth EKU, ≤397 days), a 256-bit API bearer token and a SHA-256 manifest, each in its own never-overwritten folder. |
| **Verification** | 16 automated SPIRE + mTLS checks, 13 certificate checks (chain, key match, EKU, key strength, lifetime, SHA-2, manifest) and 8 HTTPS/API checks (200 / 401 / 401, untrusted client rejected, TLS 1.1 refused). |
| **Troubleshooting** | Wireshark capture of the TLS 1.3 handshakes and API calls; certificate/CSR decoder with a PASS/FAIL standards check. |

---

## Test results at a glance

| Suite | Checks | What is proven |
|---|---|---|
| SPIRE + mTLS (Kubernetes) | 16 | Agents attest, workloads receive SVIDs, authorized mTLS succeeds, unauthorized and unregistered workloads are blocked |
| Server certificate | 13 | CSR signature, key/CSR/certificate match, chain to the external root, not self-signed, SAN, EKU, CA=FALSE, key strength, lifetime, SHA-2, manifest integrity |
| HTTPS + API token | 8 | Verified handshake, page content, valid token 200, missing/wrong token 401, untrusted client rejected, TLS 1.1 refused |

---

## Production design notes

What would change outside the lab:

- The subordinate CA key would live in an **HSM** (Entrust nShield or Thales Luna through PKCS#11) or a cloud KMS, never on disk.
- SPIRE Server would run with a persistent datastore (PostgreSQL) and multiple replicas.
- Kubelet verification would stay enabled.
- Roadmap: post-quantum readiness (ML-KEM, ML-DSA, SLH-DSA) for the CA hierarchy and workload identities.

---

## Technology stack

`SPIFFE` · `SPIRE` · `Kubernetes (kind)` · `Docker` · `WSL Ubuntu` · `X.509 / RFC 5280` · `mTLS` · `TLS 1.3` · `OpenSSL` · `Python` · `Tkinter` · `Bash` · `Wireshark`

---

📫 **Interested in the code or a walkthrough?** Contact details are on my [GitHub profile](https://github.com/MahbubHaq).
