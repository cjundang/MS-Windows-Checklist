import json
import subprocess
import ctypes
import sys
import tempfile
import os
import argparse
import tkinter as tk
from tkinter import ttk, messagebox
from abc import ABC, abstractmethod
from typing import List

# ============================================================
# Utilities
# ============================================================

def is_windows():
    return sys.platform.startswith("win")

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def run_powershell(cmd: str):
    p = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
        capture_output=True, text=True
    )
    return p.returncode, p.stdout.strip()

def reg_get(path: str, name: str):
    rc, out = run_powershell(
        f"(Get-ItemProperty '{path}' -ErrorAction SilentlyContinue).{name}"
    )
    return None if out == "" else out

def reg_set(path: str, name: str, value, kind="DWord"):
    cmd = f"""
    New-Item -Path '{path}' -Force | Out-Null
    Set-ItemProperty -Path '{path}' -Name '{name}' -Value '{value}' -Type {kind} -Force
    """
    rc, _ = run_powershell(cmd)
    return rc == 0

def get_secedit_value(key: str):
    with tempfile.NamedTemporaryFile(delete=False, suffix=".cfg") as f:
        cfg = f.name

    run_powershell(f"secedit /export /cfg '{cfg}' /quiet")

    value = None
    with open(cfg, encoding="utf-16") as f:
        for line in f:
            if line.strip().startswith(key):
                _, v = line.split("=")
                value = v.strip()
                break

    os.remove(cfg)
    return value

# ============================================================
# Base Check
# ============================================================

class BaseCheck(ABC):
    def __init__(self, item: dict):
        self.id = item["id"]
        self.description = item["description"]
        self.risk = item["risk"]
        self.cis = item["cis"]
        self.nist = item["nist"]
        self.check = item["check"]
        self.enforce_cfg = item.get("enforce", {})
        self.status = "UNKNOWN"
        self.evidence = ""

    @abstractmethod
    def evaluate(self) -> bool:
        pass

    def enforce(self) -> bool:
        return False

# ============================================================
# Registry Check
# ============================================================

class RegistryCheck(BaseCheck):
    def evaluate(self) -> bool:
        path = self.check["path"]
        name = self.check["value_name"]
        expected = str(self.check["expected"])

        val = reg_get(path, name)
        self.evidence = f"{name}={val}"
        return str(val) == expected

    def enforce(self) -> bool:
        if "value" not in self.enforce_cfg:
            return False
        return reg_set(
            self.check["path"],
            self.check["value_name"],
            self.enforce_cfg["value"]
        )

# ============================================================
# PowerShell Check
# ============================================================

class PowerShellCheck(BaseCheck):
    def evaluate(self) -> bool:
        cmd = self.check["command"]
        expected = str(self.check.get("expected", ""))

        rc, out = run_powershell(cmd)
        self.evidence = out

        t = self.check["type"]
        if t.endswith("_not"):
            return out != expected
        if t.endswith("_contains"):
            return expected in out
        return out == expected

# ============================================================
# Secedit Check
# ============================================================

class SeceditCheck(BaseCheck):
    def evaluate(self) -> bool:
        key = self.check["key"]
        expected = int(self.check["expected"])
        actual = get_secedit_value(key)

        self.evidence = f"{key}={actual}"

        if actual is None:
            return False

        actual = int(actual)
        t = self.check["type"]

        if t == "secedit_min":
            return actual >= expected
        if t == "secedit_equals":
            return actual == expected

        return False

# ============================================================
# Audit Policy Check
# ============================================================

class AuditPolicyCheck(BaseCheck):
    def evaluate(self) -> bool:
        sub = self.check["subcategory"]
        expected = self.check["expected"]

        rc, out = run_powershell(
            f"auditpol /get /subcategory:'{sub}'"
        )
        self.evidence = out
        return expected in out

# ============================================================
# Service Check
# ============================================================

class ServiceCheck(BaseCheck):
    def evaluate(self) -> bool:
        svc = self.check["service"]
        rc, out = run_powershell(
            f"(Get-Service '{svc}').Status"
        )
        self.evidence = out
        return out.strip() == "Running"

# ============================================================
# Factory
# ============================================================

def build_check(item: dict) -> BaseCheck:
    t = item["check"]["type"]

    if t.startswith("registry"):
        return RegistryCheck(item)
    if t.startswith("powershell"):
        return PowerShellCheck(item)
    if t.startswith("secedit"):
        return SeceditCheck(item)
    if t == "auditpol":
        return AuditPolicyCheck(item)
    if t == "service_running":
        return ServiceCheck(item)

    raise ValueError(f"Unsupported check type: {t}")

# ============================================================
# Load Checklist
# ============================================================

def load_checklist(path: str) -> List[BaseCheck]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return [build_check(x) for x in data["items"]]

# ============================================================
# Engine
# ============================================================

def run(items: List[BaseCheck], mode="audit"):
    for i in items:
        ok = i.evaluate()
        i.status = "PASS" if ok else "FAIL"

        if mode == "enforce" and not ok:
            if i.enforce():
                ok2 = i.evaluate()
                i.status = "ENFORCED" if ok2 else "FAIL"

# ============================================================
# GUI
# ============================================================

class App:
    def __init__(self, root, items):
        self.items = items
        root.title("Windows CIS v8 Scanner")

        ttk.Button(root, text="Audit", command=self.audit).pack(pady=4)
        ttk.Button(root, text="Enforce", command=self.enforce).pack(pady=4)

        self.tree = ttk.Treeview(
            root,
            columns=("id", "risk", "status", "desc", "ev"),
            show="headings"
        )
        for c in ("id", "risk", "status", "desc", "ev"):
            self.tree.heading(c, text=c.upper())
        self.tree.pack(fill="both", expand=True)

        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for i in self.items:
            self.tree.insert(
                "",
                "end",
                values=(i.id, i.risk, i.status, i.description, i.evidence)
            )

    def audit(self):
        run(self.items, "audit")
        self.refresh()

    def enforce(self):
        if not is_admin():
            messagebox.showerror("Permission", "Run as Administrator")
            return
        run(self.items, "enforce")
        self.refresh()

# ============================================================
# Main (AS REQUESTED)
# ============================================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--checklist", default="checks/windows_lab.json")
    ap.add_argument("--mode", choices=["audit", "enforce"])
    ap.add_argument("--gui", action="store_true")
    args = ap.parse_args()

    if not is_windows():
        print("Windows only")
        return

    items = load_checklist(args.checklist)

    if args.gui:
        root = tk.Tk()
        App(root, items)
        root.mainloop()
    else:
        run(items, args.mode or "audit")
        for i in items:
            print(f"[{i.status}] {i.description} -> {i.evidence}")

if __name__ == "__main__":
    main()
