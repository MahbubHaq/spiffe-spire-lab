"""SPIFFE/SPIRE Lab - desktop form.

Collects the PKI and SPIFFE settings, validates them against standards
(NIST SP 800-131A/800-57, FIPS 186-5, RFC 5280, SPIFFE, SPIRE), generates the
root CA and all SPIRE/Kubernetes files, and runs deploy / test / destroy in WSL.

Run:  C:\\Spiffe_Spire\\run_gui.bat
"""
from __future__ import annotations

import queue
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import generator as g

WSL_DISTRO = "Ubuntu"
WSL_PROJECT = "/mnt/c/Spiffe_Spire"


class LabGui(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("SPIFFE/SPIRE Workload Identity Lab")
        self.geometry("980x780")
        self.minsize(900, 700)
        self.vars: dict[str, tk.Variable] = {}
        self.out_q: queue.Queue[str] = queue.Queue()
        self.running = False
        self._build()
        self.after(100, self._drain_output)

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

        section(0, "Root CA subject (RFC 5280)")
        entry(1, 0, "Common Name (CN)*", "common_name", d.common_name)
        entry(1, 2, "Organization (O)*", "organization", d.organization)
        entry(2, 0, "Org Unit (OU)", "org_unit", d.org_unit)
        entry(2, 2, "Country (C, ISO 3166)*", "country", d.country, width=6)
        entry(3, 0, "State (ST)", "state", d.state)
        entry(3, 2, "City (L)", "locality", d.locality)

        section(4, "Root CA key (NIST SP 800-131A / 800-57, FIPS 186-5)")
        combo(5, 0, "Algorithm / key size*", "root_algorithm", list(g.ROOT_ALGORITHMS), d.root_algorithm)
        combo(5, 2, "Signature hash*", "signature_hash", list(g.HASHES), d.signature_hash)
        entry(6, 0, "Validity length (days)*", "root_validity_days", d.root_validity_days, width=8)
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

        buttons = ttk.Frame(root)
        buttons.pack(fill="x", pady=10)
        self.btns = []
        for text, cmd in (("1. Validate && Generate", self.on_generate),
                          ("2. Deploy to kind (WSL)", lambda: self.run_wsl("scripts/deploy.sh")),
                          ("3. Run Tests", lambda: self.run_wsl("scripts/test.sh")),
                          ("Destroy Cluster", lambda: self.run_wsl("scripts/destroy.sh")),
                          ("Clear Log", self.clear_log)):
            b = ttk.Button(buttons, text=text.replace("&&", "&"), command=cmd)
            b.pack(side="left", padx=4)
            self.btns.append(b)
        self.status = ttk.Label(buttons, text="Ready", foreground="gray")
        self.status.pack(side="right")

        self.log = tk.Text(root, height=18, font=("Consolas", 9), wrap="word", bg="#111", fg="#ddd",
                           insertbackground="#ddd")
        self.log.pack(fill="both", expand=True)
        for tag, color in (("pass", "#4caf50"), ("fail", "#f44336"), ("warn", "#ffb300"), ("head", "#64b5f6")):
            self.log.tag_configure(tag, foreground=color)

    # ------------------------------------------------------------------ actions
    def _settings(self) -> g.LabSettings:
        v = {k: var.get().strip() for k, var in self.vars.items()}
        v["backup_passphrase"] = self.vars["backup_passphrase"].get()  # keep spaces
        for k in ("root_validity_days", "spire_ca_ttl_hours", "svid_ttl_minutes"):
            try:
                v[k] = int(v[k])
            except ValueError:
                raise ValueError(f"{k.replace('_', ' ')} must be a whole number")
        return g.LabSettings(**v)

    def on_generate(self) -> None:
        try:
            s = self._settings()
        except ValueError as exc:
            messagebox.showerror("Invalid input", str(exc))
            return
        errors, warnings, out = g.generate(s)
        self.write("=== Validate & Generate ===\n", "head")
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
            messagebox.showwarning("Generate first", "Click 'Validate & Generate' before deploying.")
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
                    self.status.config(text="Done", foreground="gray")
                    continue
                tag = "pass" if "PASS" in line else "fail" if ("FAIL" in line or "ERROR" in line) else \
                    "warn" if "WARN" in line else None
                self.write(line, tag)
        except queue.Empty:
            pass
        self.after(100, self._drain_output)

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
