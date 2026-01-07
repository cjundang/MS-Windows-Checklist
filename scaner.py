import argparse
import ctypes
import csv
import json
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, List, Tuple

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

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

def run_powershell(cmd: str) -> Tuple[int, str]:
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

# ============================================================
# Data Model
# ============================================================

RISK_WEIGHT = {"High": 5, "Medium": 3, "Low": 1}

@dataclass
class CheckItem:
    id: int
    description: str
    risk: str
    cis: str
    nist: str
    check_type: str
    path: str
    value_name: str
    expected: str
    enforce_value: Optional[str] = None
    status: str = "UNKNOWN"
    evidence: str = ""

    @property
    def weight(self):
        return RISK_WEIGHT.get(self.risk, 1)

# ============================================================
# Load checklist
# ============================================================

def load_checklist(json_path: str) -> List[CheckItem]:
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    items = []
    for x in data["items"]:
        items.append(CheckItem(
            id=x["id"],
            description=x["description"],
            risk=x["risk"],
            cis=x["cis"],
            nist=x["nist"],
            check_type=x["check"]["type"],
            path=x["check"]["path"],
            value_name=x["check"]["value_name"],
            expected=str(x["check"]["expected"]),
            enforce_value=str(x.get("enforce", {}).get("value"))
        ))
    return items

# ============================================================
# Engine
# ============================================================

def evaluate(it: CheckItem) -> Tuple[bool, str]:
    val = reg_get(it.path, it.value_name)
    if it.check_type == "registry_dword":
        return str(val) == it.expected, f"{it.value_name}={val}"
    if it.check_type == "registry_string_not":
        return str(val) != it.expected, f"{it.value_name}={val}"
    return False, "Unsupported check"

def enforce(it: CheckItem) -> bool:
    if it.enforce_value is None:
        return False
    kind = "DWord" if it.check_type == "registry_dword" else "String"
    return reg_set(it.path, it.value_name, it.enforce_value, kind)

def run(items: List[CheckItem], mode: str):
    for it in items:
        ok, ev = evaluate(it)
        it.status = "PASS" if ok else "FAIL"
        it.evidence = ev

        if mode == "enforce" and not ok and it.enforce_value:
            if enforce(it):
                ok2, ev2 = evaluate(it)
                it.status = "ENFORCED" if ok2 else "FAIL"
                it.evidence = ev2

# ============================================================
# Export
# ============================================================

def export_csv(items, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ID", "Description", "Risk", "Status", "Evidence"])
        for i in items:
            w.writerow([i.id, i.description, i.risk, i.status, i.evidence])

# ============================================================
# GUI
# ============================================================

class App:
    def __init__(self, root, items):
        self.items = items
        root.title("Windows Security Scanner (JSON-driven)")

        ttk.Button(root, text="Audit", command=self.audit).pack(pady=4)
        ttk.Button(root, text="Enforce", command=self.enforce).pack(pady=4)

        self.tree = ttk.Treeview(root, columns=("id","risk","status","desc","ev"), show="headings")
        for c in ("id","risk","status","desc","ev"):
            self.tree.heading(c, text=c.upper())
        self.tree.pack(fill="both", expand=True)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for i in self.items:
            self.tree.insert("", "end", values=(i.id, i.risk, i.status, i.description, i.evidence))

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
# Main
# ============================================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--checklist", default="checks/windows_lab.json")
    ap.add_argument("--mode", choices=["audit","enforce"])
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
