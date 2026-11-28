# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
"""SPIFFE/SPIRE Lab - desktop form.

Collects the PKI and SPIFFE settings, validates them against standards
(NIST SP 800-131A/800-57, FIPS 186-5, RFC 5280, SPIFFE, SPIRE), generates the
root CA and all SPIRE/Kubernetes files, and runs deploy / test / destroy in WSL.

Run:  C:\\Spiffe_Spire\\run_gui.bat
"""
from __future__ import annotations

import queue
import ssl
import subprocess
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

import decoder as dc
import generator as g
import webtest as wt

WSL_DISTRO = "Ubuntu"
WSL_PROJECT = "/mnt/c/Spiffe_Spire"


class Tooltip:
    """Small hover tooltip explaining what a button does."""

    def __init__(self, widget, text: str) -> None:
        self.widget, self.text, self.tip = widget, text, None
        widget.bind("<Enter>", self.show)
        widget.bind("<Leave>", self.hide)

    def show(self, _=None) -> None:
        if self.tip:
            return
        x = self.widget.winfo_rootx() + 10
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry(f"+{x}+{y}")
        tk.Label(self.tip, text=self.text, background="#ffffe0", relief="solid", borderwidth=1,
                 wraplength=380, justify="left", font=("Segoe UI", 9), padx=6, pady=4).pack()

    def hide(self, _=None) -> None:
        if self.tip:
            self.tip.destroy()
            self.tip = None


class LabGui(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("SPIFFE/SPIRE Workload Identity Lab")
        self.geometry("1080x840")
        self.minsize(900, 700)
        self.vars: dict[str, tk.Variable] = {}
        self.out_q: queue.Queue[str] = queue.Queue()
        self.running = False
        self._build()
        self.after(100, self._drain_output)
        self.after(200, self._require_disclaimer)

    def _require_disclaimer(self) -> None:
        """Every run: the user must accept the educational-use terms or the app closes."""
        accepted = messagebox.askokcancel(
            "Educational Use Only",
            "Copyright (c) 2026 Mohammad Haq. All rights reserved.\n\n"
            "This lab is provided for EDUCATIONAL PURPOSES ONLY.\n"
            "It is NOT for redistribution, republication or sale, and NOT for production use.\n"
            "No license is granted. Provided AS IS, without warranty.\n\n"
            "See DISCLAIMER.md and COPYRIGHT.md.\n\n"
            "Click OK to accept these terms, or Cancel to exit.",
            icon="warning")
        if not accepted:
            self.destroy()
            return
        self.write("Educational use only - not for redistribution. Terms accepted.\n", "warn")

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        d = g.LabSettings()
        root = ttk.Frame(self, padding=10)
        root.pack(fill="both", expand=True)

        form = ttk.Frame(root)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        form.columnconfigure(3, weight=1)

        def section(row: int, text: str) -> None:
            ttk.Label(form, text=text, font=("Segoe UI", 10, "bold")).grid(
                row=row, column=0, columnspan=4, sticky="w", pady=(10, 2))

        def entry(row, col, label, key, value, width=30, show=None, tip=""):
            ttk.Label(form, text=label).grid(row=row, column=col, sticky="w", padx=(0, 6), pady=2)
            var = tk.StringVar(value=str(value))
            ttk.Entry(form, textvariable=var, width=width, show=show).grid(row=row, column=col + 1, sticky="we", pady=2)
            self.vars[key] = var
            if tip:
                ttk.Label(form, text=tip, foreground="gray").grid(row=row + 1, column=col + 1, sticky="w")

        def combo(row, col, label, key, values, value):
            ttk.Label(form, text=label).grid(row=row, column=col, sticky="w", padx=(0, 6), pady=2)
            var = tk.StringVar(value=value)
            ttk.Combobox(form, textvariable=var, values=values, state="readonly", width=34).grid(
                row=row, column=col + 1, sticky="we", pady=2)
            self.vars[key] = var

        section(0, "Subordinate (issuing) CA subject - goes into the CSR (RFC 5280)")
        entry(1, 0, "Common Name (CN)*", "common_name", d.common_name)
        entry(1, 2, "Organization (O)*", "organization", d.organization)
        entry(2, 0, "Org Unit (OU)", "org_unit", d.org_unit)
        entry(2, 2, "Country (C, ISO 3166)*", "country", d.country, width=6)
        entry(3, 0, "State (ST)", "state", d.state)
        entry(3, 2, "City (L)", "locality", d.locality)

        section(4, "Subordinate CA key + CSR signature (NIST SP 800-131A / 800-57, FIPS 186-5) - validity is set by the signing CA")
        combo(5, 0, "Algorithm / key size*", "root_algorithm", list(g.ROOT_ALGORITHMS), d.root_algorithm)
        combo(5, 2, "Signature hash*", "signature_hash", list(g.HASHES), d.signature_hash)
        entry(6, 2, "Key backup passphrase", "backup_passphrase", "", show="*")
        ttk.Label(form, text="min 12 chars; writes an AES-256 encrypted backup", foreground="gray").grid(
            row=7, column=3, sticky="w")

        section(8, "SPIRE intermediate CA and workload SVIDs (SPIFFE / SPIRE)")
        combo(9, 0, "SPIRE CA key type*", "spire_ca_key_type", g.SPIRE_CA_KEY_TYPES, d.spire_ca_key_type)
        entry(9, 2, "SPIRE CA TTL (hours)*", "spire_ca_ttl_hours", d.spire_ca_ttl_hours, width=8)
        combo(10, 0, "SVID key type*", "svid_key_type", g.SVID_KEY_TYPES, d.svid_key_type)
        entry(10, 2, "SVID TTL (minutes)*", "svid_ttl_minutes", d.svid_ttl_minutes, width=8)

        section(11, "SPIFFE identities")
        entry(12, 0, "Trust domain*", "trust_domain", d.trust_domain)
        entry(12, 2, "Server ID path*", "server_id_path", d.server_id_path)
        entry(13, 0, "Authorized client path*", "client_id_path", d.client_id_path)
        entry(13, 2, "Intruder path (denied)*", "intruder_id_path", d.intruder_id_path)

        self.btns = []
        self.web = wt.WebServer(log_sink=self.out_q.put)

        def panel(title: str, description: str, color: str, buttons) -> ttk.Frame:
            frame = tk.LabelFrame(root, text=title, font=("Segoe UI", 10, "bold"), fg=color, padx=8, pady=4)
            frame.pack(fill="x", pady=(6, 0))
            ttk.Label(frame, text=description, foreground="#555", wraplength=1000, justify="left").pack(anchor="w")
            row = ttk.Frame(frame)
            row.pack(fill="x", pady=(4, 2))
            for text, cmd, tip in buttons:
                b = ttk.Button(row, text=text, command=cmd)
                b.pack(side="left", padx=4)
                Tooltip(b, tip)
                self.btns.append(b)
                if text.startswith("6."):
                    self.web_btn = b
            return row

        panel("A.  Certificate authority + SPIRE workload identity on Kubernetes  (steps 1-3)",
              "NO SELF-SIGNED CERTIFICATES: step 1a creates the subordinate (issuing) CA key + CSR; an external / enterprise "
              "CA signs it; 1b imports the signed CA and its chain; 1c builds the SPIRE settings. SPIRE then gives each "
              "service an automatic, 1-hour certificate (SVID) inside Kubernetes, and services talk over mTLS.",
              "#1F3864",
              (("1a. Create CA Key + CSR", self.on_create_csr,
                "Checks the form against the standards and creates the subordinate CA private key + CSR in the protected "
                "generated\\ca folder. Send generated\\ca\\sub-ca.csr to your external/enterprise CA for signing."),
               ("Sign with ADCS-Sandbox CA", self.on_adcs_sandbox_sign,
                "Lab stand-in for your enterprise CA: an isolated AD CS-style offline root CA in WSL Ubuntu "
                "(~/adcs-sandbox, outside this project) signs sub-ca.csr as a subordinate CA (pathlen 1), exports the "
                "signed certificate + root to %USERPROFILE%\\ADCS-Sandbox\\export, then runs 1b Import automatically."),
               ("1b. Import Signed CA", self.on_import_ca,
                "Import the signed subordinate CA certificate and its chain up to the external root. Rejected if it is "
                "self-signed, does not match the 1a key, is not a CA, or the chain does not verify."),
               ("1c. Create SPIRE Config", self.on_generate,
                "Builds the SPIRE/Kubernetes files using the imported subordinate CA as SPIRE's upstream authority and the "
                "external root as the trust bundle. Steps 4-7 also issue from this subordinate CA."),
               ("2. Deploy SPIRE (Kubernetes)", lambda: self.run_wsl("scripts/deploy.sh"),
                "Starts the local Kubernetes cluster in Ubuntu/WSL, deploys SPIRE Server + Agent chained to the imported CA, "
                "registers the workloads and starts the mTLS demo services."),
               ("3. Test SPIRE + mTLS", lambda: self.run_wsl("scripts/test.sh"),
                "16 checks: SPIRE healthy, automatic 1-hour SVIDs issued and chained to your root, mTLS OK, "
                "intruder denied (403), rogue workload gets no identity."),
               ("Unlock CA (replace)", self.on_unlock_ca,
                "The CA is set up ONCE and then locked so the same root and subordinate CA are reused. Unlock only to "
                "deliberately replace them (you must type REPLACE CA)."),
               ("Delete Kubernetes Cluster", lambda: self.run_wsl("scripts/destroy.sh"),
                "Deletes the Kubernetes cluster and all SPIRE identities. Your CA files are kept.")))

        b_row = panel("B.  Web-server certificate on Windows  (steps 4-7)",
              "Uses the SUBORDINATE (issuing) CA imported in step 1b - signed by your external root CA - to issue a server "
              "certificate, the way you request a TLS certificate at work: private key + CSR  ->  certificate (<= 397 days)  "
              "->  installed on an HTTPS web server  ->  tested. Every certificate gets its own new folder named after its "
              "common name; the root and subordinate CA stay in the protected generated\\ca folder.",
              "#1b7f3b",
              (("4. Issue Server Certificate", self.on_cert_generate,
                "Creates a NEW folder generated\\certificates\\<common name>_<date-time> with the server private key, CSR, "
                "certificate signed by the subordinate CA, chain and API token. Existing certificates are never overwritten."),
               ("5. Check Server Certificate", self.on_cert_validate,
                "14 checks on the ACTIVE certificate: key/CSR/certificate match, chain leaf <- subordinate CA <- root, "
                "SAN, EKU, key strength, lifetime, file integrity, no CA keys in the leaf folder."),
               ("6. Start HTTPS Web Server", self.on_web_toggle,
                "Installs the step-4 certificate in a web server at https://localhost:9443 that shows "
                "'TLS encryption successful' and protects /api/status with the API token."),
               ("7. Test HTTPS + API Token (Wireshark)", self.on_web_test,
                "8 checks (TLS handshake, page, API with valid / missing / wrong token, untrusted client, TLS 1.1) "
                "and shows the decrypted traffic live in Wireshark (approve the UAC prompt).")))

        # Leaf certificate settings + which issued certificate is active (shown above the step 4-7 buttons)
        leaf = ttk.Frame(b_row.master)
        leaf.pack(fill="x", pady=(4, 0), before=b_row)
        ttk.Label(leaf, text="New certificate common name*").pack(side="left")
        self.vars["leaf_cn"] = tk.StringVar(value="web01.lab.example.org")
        ttk.Entry(leaf, textvariable=self.vars["leaf_cn"], width=28).pack(side="left", padx=(6, 14))
        ttk.Label(leaf, text="Validity (days, max 397)*").pack(side="left")
        self.vars["leaf_days"] = tk.StringVar(value="397")
        ttk.Entry(leaf, textvariable=self.vars["leaf_days"], width=6).pack(side="left", padx=(6, 14))
        ttk.Label(leaf, text="Active certificate (used by 5-7):").pack(side="left")
        self.active_var = tk.StringVar()
        self.active_combo = ttk.Combobox(leaf, textvariable=self.active_var, state="readonly", width=44)
        self.active_combo.pack(side="left", padx=6)
        self.active_combo.bind("<<ComboboxSelected>>", self.on_select_active)
        Tooltip(self.active_combo, "Pick any previously issued certificate folder to check, serve and test it.")
        self.refresh_active()

        tools = panel("Tools", "Inspect and troubleshoot - work with the files and server from the steps above.", "#555",
                      (("Calltrace (Wireshark)", self.on_calltrace,
                        "Opens Wireshark capturing live (as administrator) and runs the step-7 tests so you can see every "
                        "TLS handshake and HTTP request/response decrypted."),
                       ("Decode Cert/CSR", self.on_decode,
                        "Shows every parameter of the root CA, server certificate, CSR or any certificate file, "
                        "with a PASS/FAIL standards check and the OpenSSL text view."),
                       ("Open Web Page in Browser", self.on_open_browser,
                        "Opens https://localhost:9443 (start step 6 first). The browser warns because the lab root CA is private."),
                       ("Copy API Token", self.on_copy_token, "Copies the step-4 API token and shows a curl.exe test command."),
                       ("Clear Log", self.clear_log, "Clears the log below.")))
        self.status = ttk.Label(tools, text="Ready", foreground="gray")
        self.status.pack(side="right")

        self.ca_label = tk.Label(root, font=("Segoe UI", 9, "bold"), anchor="w", justify="left")
        self.ca_label.pack(fill="x", pady=(4, 2))
        self.ca_btns = [b for b in self.btns if b.cget("text").startswith(("1a.", "Sign with ADCS", "1b."))]
        self.unlock_btn = next(b for b in self.btns if b.cget("text").startswith("Unlock CA"))
        self.refresh_ca_lock()

        self.log = tk.Text(root, height=18, font=("Consolas", 9), wrap="word", bg="#111", fg="#ddd",
                           insertbackground="#ddd")
        self.log.pack(fill="both", expand=True)
        for tag, color in (("pass", "#4caf50"), ("fail", "#f44336"), ("warn", "#ffb300"), ("head", "#64b5f6")):
            self.log.tag_configure(tag, foreground=color)

    # ------------------------------------------------------------------ actions
    def _settings(self) -> g.LabSettings:
        fields = set(g.LabSettings.__dataclass_fields__)
        v = {k: var.get().strip() for k, var in self.vars.items() if k in fields}
        v["backup_passphrase"] = self.vars["backup_passphrase"].get()  # keep spaces
        for k in ("spire_ca_ttl_hours", "svid_ttl_minutes"):
            try:
                v[k] = int(v[k])
            except ValueError:
                raise ValueError(f"{k.replace('_', ' ')} must be a whole number")
        return g.LabSettings(**v)

    def on_create_csr(self) -> None:
        try:
            s = self._settings()
        except ValueError as exc:
            messagebox.showerror("Invalid input", str(exc))
            return
        if g.CA_FILES["crt"].exists() and not messagebox.askyesno(
                "Replace CA key?", "A signed subordinate CA is already imported. Creating a new key + CSR replaces it, "
                "and you will need a new signed certificate. Continue?", parent=self):
            return
        errors, warnings, csr = g.create_ca_csr(s)
        self.write("=== 1a. Create CA Key + CSR ===\n", "head")
        for e in errors:
            self.write(f"[FAIL] {e}\n", "fail")
        for w in warnings:
            self.write(f"[WARN] {w}\n", "warn")
        if errors:
            self.status.config(text="Fix the errors above", foreground="red")
            messagebox.showerror("Validation failed", "\n\n".join(errors))
            return
        self.write(f"PASS  Subordinate CA key + CSR created (no certificate was generated):\n  {csr}\n"
                   "NEXT: send sub-ca.csr to your external / enterprise CA (it must issue a CA certificate with "
                   "basicConstraints CA=TRUE, pathlen 1 (SPIRE adds its own intermediate CA below it), keyCertSign), then click '1b. Import Signed CA' with the signed "
                   "certificate and the chain up to the root.\n", "pass")
        self.status.config(text="CSR ready - get it signed, then 1b", foreground="green")

    def refresh_ca_lock(self) -> None:
        """Grey out the one-time CA setup buttons once the CA is imported and locked."""
        locked = g.ca_locked()
        for b in self.ca_btns:
            b.state(["disabled"] if locked else ["!disabled"])
        self.unlock_btn.state(["!disabled"] if locked else ["disabled"])
        if locked:
            self.ca_label.config(text="\U0001F512 CA LOCKED - set up once, reused for every deployment and certificate: "
                                      + g.ca_lock_info(), fg="#1b7f3b")
        else:
            self.ca_label.config(text="CA not set up yet: 1a -> Sign with ADCS-Sandbox CA (or your enterprise CA) -> 1b. "
                                      "This is done once; the CA is then locked.", fg="#b36b00")

    def on_unlock_ca(self) -> None:
        answer = simpledialog.askstring(
            "Unlock CA", "The CA is locked so the same root and subordinate CA are reused.\n"
            "Unlocking allows 1a / ADCS-Sandbox signing / 1b to REPLACE them; all SPIRE identities and server "
            "certificates must then be re-issued.\n\nType  REPLACE CA  to unlock:", parent=self)
        if answer is None:
            return
        if g.unlock_ca(answer):
            self.write("CA UNLOCKED - 1a / Sign / 1b are enabled. It locks again after the next successful import.\n", "warn")
        else:
            messagebox.showinfo("Still locked", "The phrase did not match - the CA stays locked.")
        self.refresh_ca_lock()

    def on_adcs_sandbox_sign(self) -> None:
        """Sign sub-ca.csr with the isolated ADCS-Sandbox root CA in WSL, then import it (1b)."""
        if g.ca_locked():
            messagebox.showinfo("CA locked", "The CA is already set up and locked - it is reused, not re-signed.")
            return
        if not g.CA_FILES["csr"].exists():
            messagebox.showinfo("Create the CSR first", "Click '1a. Create CA Key + CSR' first.")
            return
        export = Path.home() / "ADCS-Sandbox" / "export"
        to_wsl = lambda p: "/mnt/" + p.drive[0].lower() + p.as_posix()[2:]  # noqa: E731 - C:\x -> /mnt/c/x
        script = to_wsl(g.PROJECT_DIR / "scripts" / "adcs-sandbox-sign.sh")
        cmd = ["wsl", "-d", WSL_DISTRO, "--", "bash", script, to_wsl(g.CA_FILES["csr"]), to_wsl(export)]
        self.write("=== Sign with ADCS-Sandbox CA (isolated offline root in WSL, outside this project) ===\n", "head")
        self.status.config(text="ADCS-Sandbox: signing ...", foreground="blue")

        def worker() -> None:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            out = (p.stdout + p.stderr).strip()
            if p.returncode != 0:
                self.after(0, lambda: (self.write(out + "\nFAIL  ADCS-Sandbox signing failed\n", "fail"),
                                       self.status.config(text="ADCS-Sandbox signing failed", foreground="red")))
                return
            results = g.import_signed_ca(export / "sub-ca-signed.crt", export / "adcs-sandbox-root.crt")

            def show() -> None:
                self.write("\n".join(ln for ln in out.splitlines() if ln.startswith(("subject", "issuer", "notAfter", "    CA:", "EXPORTED", "ADCS"))) + "\n", None)
                self._results("1b. Import Signed CA (automatic)", results)
                self.refresh_ca_lock()
                if all(ok for _, ok, _ in results):
                    self.write("NEXT: click '1c. Create SPIRE Config'.\n", "pass")

            self.after(0, show)

        threading.Thread(target=worker, daemon=True).start()

    def on_import_ca(self) -> None:
        cert = filedialog.askopenfilename(parent=self, title="1b. Signed subordinate CA certificate (may include the chain)",
                                          filetypes=[("Certificates", "*.crt *.cer *.pem *.der"), ("All files", "*.*")])
        if not cert:
            return
        chain = filedialog.askopenfilename(parent=self, title="Optional: chain / root CA file (Cancel if already included)",
                                           filetypes=[("Certificates", "*.crt *.cer *.pem"), ("All files", "*.*")])
        try:
            results = g.import_signed_ca(Path(cert), Path(chain) if chain else None)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            messagebox.showerror("Import failed", str(exc))
            return
        self._results("1b. Import Signed CA", results)
        self.refresh_ca_lock()
        if all(ok for _, ok, _ in results):
            self.write("NEXT: click '1c. Create SPIRE Config' (and steps 4-7 can now issue server certificates).\n", "pass")

    def on_generate(self) -> None:
        try:
            s = self._settings()
        except ValueError as exc:
            messagebox.showerror("Invalid input", str(exc))
            return
        errors, warnings, out = g.generate(s)
        self.write("=== 1c. Create SPIRE Config ===\n", "head")
        for e in errors:
            self.write(f"[FAIL] {e}\n", "fail")
        for w in warnings:
            self.write(f"[WARN] {w}\n", "warn")
        if errors:
            self.status.config(text="Fix the errors above", foreground="red")
            messagebox.showerror("Validation failed", "\n\n".join(errors))
            return
        self.write((out / "report.txt").read_text(), None)
        self.write(f"Files written to {out}\n", "pass")
        self.status.config(text="Generated - ready to deploy", foreground="green")

    def run_wsl(self, script: str) -> None:
        if self.running:
            return
        if script.endswith("deploy.sh") and not (g.OUT_DIR / "lab.env").exists():
            messagebox.showwarning("Generate first", "Click '1c. Create SPIRE Config' before deploying.")
            return
        self.running = True
        for b in self.btns:
            b.state(["disabled"])
        self.status.config(text=f"Running {script} ...", foreground="blue")
        self.write(f"=== wsl -d {WSL_DISTRO}: {script} ===\n", "head")
        cmd = ["wsl", "-d", WSL_DISTRO, "--", "bash", "-lc", f"cd {WSL_PROJECT} && bash {script}"]

        def worker() -> None:
            try:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, encoding="utf-8", errors="replace",
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                for line in p.stdout:
                    self.out_q.put(line)
                rc = p.wait()
                self.out_q.put(f"\n[exit code {rc}]\n")
            except FileNotFoundError:
                self.out_q.put("[FAIL] wsl.exe not found\n")
            self.out_q.put("\x00DONE")

        threading.Thread(target=worker, daemon=True).start()

    def _drain_output(self) -> None:
        try:
            while True:
                line = self.out_q.get_nowait()
                if line == "\x00DONE":
                    self.running = False
                    for b in self.btns:
                        b.state(["!disabled"])
                    self.refresh_ca_lock()
                    self.status.config(text="Done", foreground="gray")
                    continue
                tag = "pass" if "PASS" in line else "fail" if ("FAIL" in line or "ERROR" in line) else \
                    "warn" if "WARN" in line else None
                self.write(line, tag)
        except queue.Empty:
            pass
        self.after(100, self._drain_output)

    # ------------------------------------------------------------ certificate files / HTTPS / API
    def _results(self, title: str, results) -> None:
        self.write(f"=== {title} ===\n", "head")
        for name, ok, detail in results:
            self.write(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else "") + "\n",
                       "pass" if ok else "fail")
        failed = sum(1 for _, ok, _ in results if not ok)
        self.write(("ALL CHECKS PASSED\n" if not failed else f"{failed} CHECK(S) FAILED\n"), "pass" if not failed else "fail")
        self.status.config(text=f"{title}: {'PASS' if not failed else 'FAIL'}", foreground="green" if not failed else "red")

    def refresh_active(self) -> None:
        names = [p.name for p in wt.leaf_folders()]
        self.active_combo["values"] = names or ["(none yet - click 4)"]
        current = wt.active_folder()
        self.active_var.set(current.name if current else (names[0] if names else "(none yet - click 4)"))

    def on_select_active(self, _=None) -> None:
        folder = wt.CERTS_ROOT / self.active_var.get()
        if not folder.exists():
            return
        wt.set_active(folder)
        if self.web.running:  # serve the newly selected certificate
            self.web.stop()
            self.web_btn.config(text="6. Start HTTPS Web Server")
            self.write("HTTPS server stopped - start it again to serve the selected certificate.\n", "warn")
        self.write(f"Active certificate: {folder.name} (CN={wt.HOST})\n", "pass")

    def on_cert_generate(self) -> None:
        try:
            key_type = self.vars["svid_key_type"].get()
            days = int(self.vars["leaf_days"].get().strip())
            lines = wt.generate_cert_files(common_name=self.vars["leaf_cn"].get(), key_type=key_type, validity_days=days)
        except (FileNotFoundError, ValueError, FileExistsError) as exc:
            messagebox.showerror("Cannot issue certificate", str(exc) if not isinstance(exc, ValueError) or str(exc)
                                 else "Validity must be a whole number of days.")
            return
        self.refresh_active()
        if self.web.running:  # restart so the server uses the new certificate
            self.web.stop()
            self.web_btn.config(text="6. Start HTTPS Web Server")
            lines.append("HTTPS server stopped - start it again to use the new certificate")
        self.write("=== 4. Issue Server Certificate ===\n", "head")
        for line in lines:
            self.write(line + "\n", None)
        self.write("API bearer token created (use 'Copy API Token'); only its SHA-256 hash is used by the server.\n", "warn")
        self.on_cert_validate()

    def on_cert_validate(self) -> None:
        try:
            self._results("5. Check Server Certificate", wt.validate_cert_files())
        except FileNotFoundError as exc:
            messagebox.showerror("Cannot validate", str(exc))

    def on_web_toggle(self) -> None:
        try:
            if self.web.running:
                msg = self.web.stop()
                self.web_btn.config(text="6. Start HTTPS Web Server")
            else:
                msg = self.web.start()
                self.web_btn.config(text="6. Stop HTTPS Web Server")
        except (FileNotFoundError, OSError, ssl.SSLError) as exc:
            messagebox.showerror("HTTPS server", str(exc))
            return
        self.write(msg + "\n", "pass")

    def on_web_test(self) -> None:
        if not wt.FILES["chain"].exists():
            messagebox.showinfo("Generate first", "Click '4. Issue Server Certificate' first.")
            return
        # Always show the traffic in Wireshark: reuse the live capture this lab opened, otherwise start one
        if not (getattr(self, "keylog", None) and wt.wireshark_running()) and not wt.wireshark_available():
            self.on_calltrace()  # opens Wireshark live (UAC), then runs these same tests
            return
        if not self.web.running:
            self.write(self.web.start() + "\n", "pass")
            self.web_btn.config(text="6. Stop HTTPS Web Server")
        self.write("Sending the HTTPS + API token tests into the open Wireshark capture ...\n", None)

        def worker() -> None:
            # if a live Calltrace is open, keep logging TLS keys so Wireshark can decrypt this traffic too
            results = wt.run_web_tests(keylog=getattr(self, "keylog", None))
            self.after(0, lambda: (self._results("Test HTTPS + API Token", results),
                                   self.write("See the Wireshark window for the decrypted trace of these tests.\n", "warn")))

        threading.Thread(target=worker, daemon=True).start()

    def on_calltrace(self) -> None:
        """Capture the HTTPS + API tests with Wireshark (loopback), decrypt with TLS keys, show the trace."""
        reason = wt.wireshark_available()
        if reason:
            messagebox.showerror("Wireshark not available", reason)
            return
        if not wt.FILES["chain"].exists():
            messagebox.showinfo("Generate first", "Click '4. Issue Server Certificate' first.")
            return
        if not self.web.running:
            self.write(self.web.start() + "\n", "pass")
            self.web_btn.config(text="6. Stop HTTPS Web Server")
        self.write("=== Calltrace: live Wireshark capture of the HTTPS + API token tests (loopback, tcp port 9443) ===\n", "head")
        self.write("Approve the Windows UAC prompt so Wireshark can capture (Npcap is restricted to administrators).\n", "warn")
        try:
            self.keylog, elevated = wt.start_wireshark_live()
        except Exception as exc:  # noqa: BLE001 - shown to the user
            self.write(f"FAIL  Could not start Wireshark: {exc}\n", "fail")
            return
        if not elevated:
            self.write("UAC was declined - Wireshark started without administrator rights and may capture 0 packets.\n", "fail")
        self.status.config(text="Calltrace: waiting for Wireshark to start capturing ...", foreground="blue")
        self.write("Wireshark is opening and capturing live. The tests will run in 10 seconds ...\n", None)
        self.after(10000, self._calltrace_run_tests)

    def _calltrace_run_tests(self) -> None:
        self.status.config(text="Calltrace: running tests - watch the Wireshark window", foreground="blue")

        def worker() -> None:
            results = wt.run_web_tests(keylog=self.keylog)
            self.after(0, lambda: self._calltrace_done(results))

        threading.Thread(target=worker, daemon=True).start()

    def _calltrace_done(self, results) -> None:
        self._results("Calltrace test results", results)
        self.write("In Wireshark you should now see, for each test: Client Hello -> Server Hello, Certificate, Finished "
                   "(TLS 1.3, decrypted with the session keys) -> GET / or GET /api/status -> HTTP 200 OK / 401 Unauthorized, "
                   "plus a TLS alert for the untrusted client and the refused TLS 1.1 attempt.\n"
                   "Click '7. Test HTTPS + API Token (Wireshark)' again to send more traffic into the same live trace. "
                   "In Wireshark use File > Save As to keep the capture.\n"
                   f"TLS session key log (lab only): {self.keylog}\n", None)

    def _show_calltrace(self, data: dict) -> None:
        s = data["stats"]
        self.write(f"Captured {s['packets']} packets, {s['tls_sessions']} TLS sessions, "
                   f"{s['decrypted_http']} decrypted HTTP messages\n", "pass" if s["decrypted_http"] else "warn")
        self.write("\n--- TLS handshakes, alerts and decrypted HTTP (frame | time s | src port -> dst port | protocol | info) ---\n", "head")
        for line in data["trace"]:
            f = (line.split("\t") + [""] * 6)[:6]
            info = f[5]
            tag = "fail" if ("Alert" in info or " 401 " in info or "Unauthorized" in info) else \
                  "pass" if (" 200 " in info or "200 OK" in info) else None
            self.write(f"{f[0]:>5} | {float(f[1] or 0):7.3f} | {f[2]:>5} -> {f[3]:<5} | {f[4]:<8} | {info}\n", tag)
        self.write("\n--- Decrypted HTTP exchanges (bearer token is never printed) ---\n", "head")
        for line in data["http"]:
            f = (line.split("\t") + [""] * 5)[:5]
            text = f"{f[1]} {f[2]}" if f[1] else f"HTTP {f[3]} {f[4]}"
            tag = "pass" if f[3] == "200" else "fail" if f[3] == "401" else None
            self.write(f"{f[0]:>5} | {text}\n", tag)
        self._results("Calltrace test results", data["results"])
        self.write(f"Trace saved: {data['pcap']}\nTLS keys:    {data['keylog']}  (lab only - lets Wireshark decrypt this capture)\n"
                   "Opening the capture in Wireshark (display filter: TLS handshakes, alerts and HTTP) ...\n", None)
        wt.open_in_wireshark(data["pcap"], data["keylog"])

    def on_decode(self) -> None:
        """Viewer window: decode a certificate or CSR and check its parameters."""
        known = {
            "External root CA - trust anchor (ca/trust-bundle.pem)": wt.ROOT_CRT,
            "Subordinate CA certificate (ca/sub-ca.crt)": wt.SUB_CRT,
            "Subordinate CA CSR (ca/sub-ca.csr)": g.CA_FILES["csr"],
        }
        for folder in wt.leaf_folders():  # every issued leaf certificate, newest first
            known[f"{folder.name} : server.crt"] = folder / "server.crt"
            known[f"{folder.name} : server.csr"] = folder / "server.csr"
        win = tk.Toplevel(self)
        win.title("Certificate / CSR Decoder")
        win.geometry("980x720")
        top = ttk.Frame(win, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="File:").pack(side="left")
        choice = tk.StringVar()
        combo = ttk.Combobox(top, textvariable=choice, width=60, state="readonly",
                             values=[k for k, p in known.items() if p.exists()] or ["(no files yet - generate first)"])
        combo.pack(side="left", padx=6)
        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        views = {}
        for name in ("Decoded parameters + checks", "OpenSSL -text"):
            txt = tk.Text(nb, font=("Consolas", 9), wrap="none", bg="#111", fg="#ddd")
            for tag, color in (("pass", "#4caf50"), ("fail", "#f44336"), ("head", "#64b5f6")):
                txt.tag_configure(tag, foreground=color)
            nb.add(txt, text=name)
            views[name] = txt

        def show(path) -> None:
            for t in views.values():
                t.delete("1.0", "end")
            try:
                report, checks = dc.decode(path)
            except Exception as exc:  # noqa: BLE001 - shown to the user
                views["Decoded parameters + checks"].insert("end", f"Could not decode {path}: {exc}\n", "fail")
                return
            v = views["Decoded parameters + checks"]
            for line in report.splitlines(keepends=True):
                v.insert("end", line, "head" if line.startswith("---") else ())
            v.insert("end", "\n--- Standards checks " + "-" * 40 + "\n", "head")
            for name, ok, detail in checks:
                v.insert("end", f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else "") + "\n",
                         "pass" if ok else "fail")
            views["OpenSSL -text"].insert("end", dc.openssl_text(path))
            self.write(f"Decoded {path}: {sum(ok for _, ok, _ in checks)}/{len(checks)} checks passed\n", None)

        def on_pick(_=None) -> None:
            if choice.get() in known:
                show(known[choice.get()])

        def browse() -> None:
            p = filedialog.askopenfilename(parent=win, title="Choose a certificate or CSR",
                                           filetypes=[("Certificates / CSRs", "*.crt *.cer *.pem *.csr *.der *.req"), ("All files", "*.*")])
            if p:
                choice.set(Path(p).name)
                show(Path(p))

        combo.bind("<<ComboboxSelected>>", on_pick)
        ttk.Button(top, text="Browse...", command=browse).pack(side="left", padx=4)
        if combo["values"] and combo["values"][0] in known:
            combo.current(0)
            on_pick()

    def on_open_browser(self) -> None:
        if not self.web.running:
            messagebox.showinfo("Start the server", "Click '6. Start HTTPS Web Server' first.")
            return
        self.write("Opening https://localhost:9443/ - your browser will warn that the certificate is not trusted, because "
                   "the lab root CA is private (not in Windows' trust store). The test in step 7 trusts the lab root CA and "
                   "verifies the connection fully.\n", "warn")
        webbrowser.open(f"https://localhost:{wt.PORT}/")

    def on_copy_token(self) -> None:
        token = wt.read_token()
        if not token:
            messagebox.showinfo("No token", "Click '4. Issue Server Certificate' first.")
            return
        self.clipboard_clear()
        self.clipboard_append(token)
        self.write("API token copied to clipboard. Test from PowerShell:\n"
                   f"  curl.exe --ssl-no-revoke --cacert C:\\Spiffe_Spire\\generated\\ca\\upstream-ca.crt --resolve {wt.HOST}:{wt.PORT}:127.0.0.1 "
                   f"-H \"Authorization: Bearer <paste token>\" https://{wt.HOST}:{wt.PORT}/api/status\n", None)

    def write(self, text: str, tag: str | None) -> None:
        self.log.insert("end", text, tag or ())
        self.log.see("end")

    def clear_log(self) -> None:
        self.log.delete("1.0", "end")


def start_wsl_keepalive() -> subprocess.Popen | None:
    """WSL stops Ubuntu (and Docker + the kind cluster) a few seconds after the last
    command exits. Keep one idle process running while the GUI is open."""
    try:
        return subprocess.Popen(["wsl", "-d", WSL_DISTRO, "--", "sleep", "infinity"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except FileNotFoundError:
        return None


if __name__ == "__main__":
    keepalive = start_wsl_keepalive()
    try:
        LabGui().mainloop()
    finally:
        if keepalive:
            keepalive.terminate()
