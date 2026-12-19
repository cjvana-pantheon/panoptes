"""Recover both leases even if the controller or systemd stops responding."""

import fcntl
import os
import re
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

STATE = Path("/var/lib/panoptes-actions/leases")
HANDOFF = "handoff"
SLOTS = ("ci-a", "ci-b", "dependencies", HANDOFF)
SUFFIXES = (".vm", ".vm0", ".vm1")


class CleanupError(Exception):
    """Do not include the contents of a malformed marker."""


@contextmanager
def slot_lock(slot, state):
    if slot not in SLOTS:
        raise CleanupError("Unknown slot")
    with (state / (slot + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def inactive(unit):
    # is-active alone cannot distinguish deactivating from fully stopped.
    response = subprocess.run(
        ["systemctl", "show", "--no-pager", "--property=ActiveState,MainPID,Job", unit],
        capture_output=True,
        check=True,
        timeout=5,
    )
    return sorted(response.stdout.splitlines()) == [
        b"ActiveState=inactive",
        b"Job=",
        b"MainPID=0",
    ]


def stop_guest(unit):
    """An already collected transient unit is also inactive. Verify every stop."""
    if not re.fullmatch(r"evt-vm-[a-z0-9-]{1,42}", unit):
        raise CleanupError("Invalid guest unit")
    for attempt in range(3):
        if attempt:
            time.sleep(0.25 * attempt)
        try:
            subprocess.run(
                ["systemctl", "stop", unit],
                check=False,
                timeout=20,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            pass  # The service may have stopped while its caller timed out.
        try:
            if inactive(unit):
                return
        except (OSError, subprocess.SubprocessError):
            pass  # A failed status query cannot establish retirement.
    raise CleanupError("Could not confirm guest shutdown")


def clean(slot, suffix, state):
    if slot not in SLOTS or suffix not in SUFFIXES:
        raise CleanupError("Unknown slot or marker")
    marker = state / (slot + suffix)
    if marker.exists():
        unit = marker.read_text(encoding="ascii").strip()
        if not re.fullmatch("evt-vm-" + slot + r"-[a-f0-9]{12}", unit):
            raise CleanupError("Invalid guest unit")
        stop_guest(unit)
        marker.unlink(missing_ok=True)


def reconcile(slot, state):
    failed = False
    for suffix in SUFFIXES:
        try:
            clean(slot, suffix, state)
        except (OSError, UnicodeError, CleanupError):
            failed = True
    if failed:
        raise CleanupError("Cannot retire every guest. Pending leases retained.")


if __name__ == "__main__":
    try:
        with slot_lock(sys.argv[1], STATE):
            reconcile(sys.argv[1], STATE)
    except (OSError, CleanupError):
        print(
            "Could not confirm guest shutdown. Check pending leases.", file=sys.stderr
        )
        time.sleep(30)
        sys.exit(1)
    if os.environ.get("SERVICE_RESULT") != "success":
        time.sleep(30)
