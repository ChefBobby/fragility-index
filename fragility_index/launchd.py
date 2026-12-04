"""Turn the automatic schedule on or off, using macOS's built-in launchd.

launchd is the macOS service that starts background jobs. We give it a small
settings file (a "plist") saying: every 15 minutes, run our scheduler.

Usage:
    python -m fragility_index.launchd install     # turn the schedule on
    python -m fragility_index.launchd status      # is it loaded? did the last run work?
    python -m fragility_index.launchd uninstall   # turn it off
"""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path

from fragility_index.config import LOG_DIR, PROJECT_ROOT

LABEL = "local.fragility-index.scheduler"
PLIST_PATH = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"
INTERVAL_SECONDS = 15 * 60
VENV_PYTHON = PROJECT_ROOT / ".venv" / "bin" / "python"


def _domain() -> str:
    return f"gui/{os.getuid()}"  # the logged-in user's session


def build_plist() -> dict:
    return {
        "Label": LABEL,
        "ProgramArguments": [str(VENV_PYTHON), "-m", "fragility_index.scheduler"],
        "WorkingDirectory": str(PROJECT_ROOT),
        "StartInterval": INTERVAL_SECONDS,
        "RunAtLoad": True,  # also run once right away when installed or at login
        "ProcessType": "Background",  # tells macOS this is low-priority work
        "StandardOutPath": str(LOG_DIR / "launchd.log"),
        "StandardErrorPath": str(LOG_DIR / "launchd.log"),
    }


def install() -> None:
    if not VENV_PYTHON.exists():
        sys.exit(f"Virtual environment not found at {VENV_PYTHON}. Create it first.")
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    PLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(PLIST_PATH, "wb") as f:
        plistlib.dump(build_plist(), f)
    # Unload any older version first, then load the new one.
    subprocess.run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], capture_output=True)
    subprocess.run(["launchctl", "bootstrap", _domain(), str(PLIST_PATH)], check=True)
    print(f"Schedule installed: the scheduler runs every {INTERVAL_SECONDS // 60} minutes.")
    print(f"Settings file: {PLIST_PATH}")


def uninstall() -> None:
    subprocess.run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], capture_output=True)
    PLIST_PATH.unlink(missing_ok=True)
    print("Schedule removed. Collectors will no longer run automatically.")


def status() -> None:
    result = subprocess.run(
        ["launchctl", "print", f"{_domain()}/{LABEL}"], capture_output=True, text=True
    )
    if result.returncode != 0:
        print("Not installed. Turn it on with: python -m fragility_index.launchd install")
        return
    wanted = ("state =", "runs =", "last exit code =", "run interval =")
    print(f"Installed ({PLIST_PATH.name})")
    seen = set()
    for line in result.stdout.splitlines():
        key = line.strip().split(" =")[0]
        if line.strip().startswith(wanted) and key not in seen:  # first occurrence only
            seen.add(key)
            print("  " + line.strip())


def main() -> None:
    commands = {"install": install, "uninstall": uninstall, "status": status}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(f"Usage: python -m fragility_index.launchd [{'|'.join(commands)}]")
    commands[sys.argv[1]]()


if __name__ == "__main__":
    main()
