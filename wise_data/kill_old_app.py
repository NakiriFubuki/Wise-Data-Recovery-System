"""Kill leftover Wise Data Recovery python processes (English, no PowerShell)."""
from __future__ import annotations

import os
import sys

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None


def _kill_with_psutil() -> int:
    killed = 0
    me = os.getpid()
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            if proc.info["pid"] == me:
                continue
            name = (proc.info.get("name") or "").lower()
            if name not in ("python.exe", "pythonw.exe"):
                continue
            cmd = " ".join(proc.info.get("cmdline") or []).lower()
            if "wise_data" in cmd or cmd.endswith("app.py") or "\\app.py" in cmd.replace("/", "\\"):
                print("  kill PID", proc.info["pid"])
                proc.kill()
                killed += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return killed


def _kill_with_tasklist() -> int:
    """Fallback without psutil: best-effort taskkill of python if cmdline matches."""
    import subprocess

    killed = 0
    try:
        out = subprocess.check_output(
            ["wmic", "process", "where", "name='python.exe'", "get", "ProcessId,CommandLine", "/FORMAT:LIST"],
            stderr=subprocess.DEVNULL,
            text=True,
            errors="ignore",
        )
    except Exception:
        print("  (skip kill — close old Wise windows manually if needed)")
        return 0
    pid = None
    cmd = ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("CommandLine="):
            cmd = line[12:].lower()
        elif line.startswith("ProcessId="):
            pid = line[10:].strip()
            if pid and ("wise_data" in cmd or "app.py" in cmd):
                try:
                    subprocess.call(["taskkill", "/PID", pid, "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    print("  kill PID", pid)
                    killed += 1
                except Exception:
                    pass
            pid = None
            cmd = ""
    return killed


def main() -> int:
    if psutil is not None:
        n = _kill_with_psutil()
    else:
        n = _kill_with_tasklist()
    print("  closed", n, "old process(es)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
