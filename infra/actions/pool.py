#!/usr/bin/env python3
"""Operate a warm runner slot or exercise a fresh local candidate without registration."""

from __future__ import annotations

import argparse
import json
import os
import pwd
import re
import selectors
import shutil
import signal
import subprocess as sp
import sys
import time
from pathlib import Path
from uuid import uuid4

from cleanup import HANDOFF, CleanupError, reconcile, slot_lock, stop_guest
from machine import IMAGE, ROOT, check_root, unit_name, vm_command

EVENTS = frozenset(
    {
        b"ready",
        b"tools",
        b"toolchain",
        b"project-tools",
        b"trial-setup",
        b"trial-install",
        b"trial-prepare",
        b"trial-checks",
        b"trial-suites",
        b"trial-teardown",
        b"trial-ok",
        b"dependencies",
        b"browser",
        b"database",
        b"network",
        b"starting",
        b"finished",
        b"failure",
        b"busy",
        b"completed",
    }
)


class Failure(Exception):
    """Fixed messages only. Never include guest data or GitHub API responses."""


def record(event, **fields):
    print(json.dumps({"event": event, **fields}, separators=(",", ":")), flush=True)


def image_path(candidate=None):
    path = (candidate or (ROOT / "current")).resolve(strict=True)
    info = path.stat()
    if (
        path.parent != IMAGE
        or info.st_uid != 0
        or info.st_mode & 0o222
        or not path.is_file()
    ):
        raise Failure("Only sealed images from the local builder can boot")
    if not re.fullmatch(r"job-\d{8}-\d{6}\.qcow2", path.name):
        raise Failure("Not a job image")
    # Reserve room for a full 48 GiB overlay even if the current job fills it.
    if shutil.disk_usage("/var/tmp").free < 64 * (1 << 30):
        raise Failure("Less than 64 GiB of free guest scratch space")
    return path


class VM:
    """Use a private stdio channel. Treat the guest as untrusted, including its output."""

    def __init__(
        self, image, *, cpus=6, memory=14336, ttl=180, tag="check", trial_seed=None
    ):
        self.unit = unit_name(tag)
        self.command = vm_command(
            image=image,
            cpus=cpus,
            memory=memory,
            ttl=ttl,
            unit=self.unit,
            trial_seed=trial_seed,
        )
        self.child = None
        self.selector = selectors.DefaultSelector()
        self.buffer = b""

    def __enter__(self):
        self.start = time.monotonic()
        self.child = sp.Popen(self.command, stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0)
        self.selector.register(self.child.stdout, selectors.EVENT_READ)
        return self

    def __exit__(self, *_):
        self.selector.close()
        if self.child:
            try:
                # systemd-run is only a wrapper. Even if it died, confirm the
                # transient unit has stopped before acknowledging this lease.
                stop_guest(self.unit)
            finally:
                self.child.stdin.close()
                self.child.stdout.close()
                try:
                    self.child.wait(10)
                except sp.TimeoutExpired:
                    self.child.kill()
                    self.child.wait()
                    # The launcher may have been interrupted during startup.
                    stop_guest(self.unit)

    def send(self, payload):
        # The controller never writes a job credential to disk or argv.
        view = memoryview(payload)
        while view:
            count = self.child.stdin.write(view)
            if not count:
                raise Failure("No response from the VM")
            view = view[count:]

    def _frame(self, timeout):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            if not self.selector.select(max(deadline - time.monotonic(), 0)):
                return "timeout"
            fragment = os.read(self.child.stdout.fileno(), 512)
            if not fragment:
                return "exit"
            self.buffer += fragment
            if len(self.buffer) > 1024:
                raise Failure("VM protocol error")
        msg, self.buffer = self.buffer.split(b"\n", 1)
        return msg

    def receive(self, timeout):
        msg = self._frame(timeout)
        if isinstance(msg, str):  # Local timeout or a closed device.
            return msg
        if msg not in EVENTS or msg == b"failure":
            raise Failure("Guest reported a failed step")
        return msg.decode("ascii")

    def expect(self, step, timeout=60):
        try:
            message = self.receive(timeout)
        except Failure:
            raise Failure(f"Guest failed during {step}") from None
        if message != step:
            raise Failure(f"Expected {step}, got {message}")
        return time.monotonic()


CHECK_STEPS = (
    "toolchain",
    "tools",
    "project-tools",
    "dependencies",
    "browser",
    "database",
    "network",
)


def benchmark(image, repeats):
    for iteration in range(repeats):
        timing = {}
        with VM(image, cpus=4) as vm:
            record("begin", iteration=iteration + 1, cpus=4, memory_mib=14336)
            last = vm.start
            for step in ("ready", *CHECK_STEPS):
                now = vm.expect(step, timeout=80)
                timing[step] = round(1000 * (now - last))
                record("step", name=step, duration_ms=timing[step])
                last = now
                if step == "ready":
                    last = time.monotonic()
                    vm.send(b"check\n")
        timing["dispose"] = round(1000 * (time.monotonic() - last))
        timing["total"] = round(1000 * (time.monotonic() - vm.start))
        record("benchmark", iteration=iteration + 1, image=image.name, ms=timing)


REPOSITORY = "eventools-io/panoptes"
REPO_ID = 1493411582
REPO = "repos/" + REPOSITORY
RUNNERS = REPO + "/actions/runners"
STATE = ROOT / "leases"
LABELS = {
    "ci-a": ["self-hosted", "Linux", "X64", "panoptes", "pan-verify"],
    "ci-b": ["self-hosted", "Linux", "X64", "panoptes", "pan-verify"],
    "dependencies": ["self-hosted", "Linux", "X64", "dependabot", "pan-updates"],
}


class RequestError(Failure):
    pass


def gh(method, path, data=None, *, missing_ok=False):
    """Use only the host operator's authorized CLI, outside the guest."""
    if not (
        (method == "GET" and path == REPO)
        or (method == "POST" and path == RUNNERS + "/generate-jitconfig")
        or (
            method in {"GET", "DELETE"}
            and re.fullmatch(re.escape(RUNNERS) + r"/[1-9][0-9]*", path)
        )
    ):
        raise Failure("Unexpected GitHub endpoint")
    user = Path("/etc/panoptes-actions/operator").read_text().strip()
    if not re.fullmatch("[a-z][a-z0-9_-]{0,30}", user):
        raise Failure("Invalid host operator")
    account = pwd.getpwnam(user)
    if account.pw_uid == 0:
        raise Failure("Expected an unprivileged operator")
    args = [
        "/usr/sbin/runuser",
        "-u",
        user,
        "--",
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        "GH_PROMPT_DISABLED=1",
        "HOME=" + account.pw_dir,
        "/usr/bin/gh",
        "api",
        "--hostname",
        "github.com",
        "--method",
        method,
        path,
    ]
    if data is not None:
        args += ["--input", "-"]
    result = sp.run(
        args,
        cwd="/",
        input=json.dumps(data).encode() if data is not None else b"",
        capture_output=True,
        timeout=20,
        check=False,
    )
    if result.returncode:
        digits = re.search(rb"HTTP (\d\d\d)", result.stderr)
        code = digits.group(1).decode("ascii") if digits else "unavailable"
        if code == "404" and missing_ok:
            return None
        raise RequestError("Actions registration API " + code)
    return json.loads(result.stdout) if result.stdout else {}


def private_repo():
    repo = gh("GET", REPO)
    if (
        repo.get("id") != REPO_ID
        or repo.get("full_name") != REPOSITORY
        or repo.get("private") is not True
        or repo.get("visibility") != "private"
        or repo.get("archived") is not False
    ):
        raise Failure("Only the approved private repository may receive jobs")


def status(ident, name):
    runner = gh("GET", f"{RUNNERS}/{ident}", missing_ok=True)
    if runner is None:
        return "absent"
    if runner.get("id") != ident or runner.get("name") != name:
        raise Failure("Unrecognized registration")
    if runner.get("busy") is not False:
        return "busy"
    return runner.get("status", "unknown")


def remove_idle(ident, name):
    state = status(ident, name)
    if state == "absent":
        return True
    if state not in ("online", "offline"):
        return False
    gh("DELETE", f"{RUNNERS}/{ident}", missing_ok=True)
    return True


def retire(slot):
    # Keep a record of just the slot name and registration number to recover after a host reboot.
    path = STATE / slot
    if not path.exists():
        return
    data = json.loads(path.read_text())
    ident = data["id"]
    name = data["name"]
    if (
        type(ident) is not int
        or ident <= 0
        or not re.fullmatch("evs-" + slot + r"-[a-f0-9]{12}", name)
    ):
        raise Failure("Invalid slot lease")
    if not remove_idle(ident, name):
        raise Failure("The previous job is still active")
    path.unlink(missing_ok=True)


def registration(slot):
    name = "evs-" + slot + "-" + uuid4().hex[:12]
    body = {
        "name": name,
        "runner_group_id": 1,
        "work_folder": "_work",
        "labels": LABELS[slot],
    }
    result = gh("POST", RUNNERS + "/generate-jitconfig", body)
    runner = result["runner"]
    ident = runner.get("id")
    if runner.get("name") != name or type(ident) is not int or ident <= 0:
        raise Failure("Invalid registration response")
    path = STATE / slot
    temp = STATE / (slot + ".tmp")
    temp.write_text(json.dumps({"id": ident, "name": name}) + "\n")
    temp.replace(path)
    data = result["encoded_jit_config"]
    if not isinstance(data, str) or not re.fullmatch("[A-Za-z0-9+/=]{16,131071}", data):
        raise Failure("Missing JIT registration")
    return ident, name, data.encode()


def announce(vm, slot):
    private_repo()
    ident, name, config = registration(slot)
    vm.send(b"job\n" + config + b"\n")
    vm.expect("starting", 10)
    record("registered", slot=slot, runner=name)
    return ident, name


def monitor(vm, slot, ident, name, rotation):
    probe = rotation.probe
    # Jobs run to completion. Stop and image rotation requests drain idle capacity only.
    start = time.monotonic()
    observed = False
    # A registration accepts a single job. A later API read can lag behind
    # the runner hook or a previous busy response, even while draining.
    started = False
    next_check = start + 1
    errors = 0
    while True:
        now = time.monotonic()
        if now >= next_check:
            try:
                state = status(ident, name)
                if (observed or started) and not probe:
                    private_repo()
                errors = 0
            except (RequestError, sp.TimeoutExpired):
                errors += 1
                if errors == 1:
                    record("registration-check-delayed", slot=slot)
                next_check = now + min(5 * errors, 60)
                continue
            if state == "absent":
                # GitHub deletes a JIT registration just after job completion.
                if not observed:
                    raise Failure("Runner registration ended before listening")
                return not rotation.stopping
            if state in ("online", "busy") and not observed:
                observed = True
                record(
                    "listening",
                    runner=name,
                    from_boot_ms=round(1000 * (now - vm.start)),
                    registered_ms=round(1000 * (now - start)),
                    slot=slot,
                )
            if not observed and not started and now - start > 75:
                raise Failure("GitHub did not report the registered runner online")
            if observed and not started and state == "offline" and now - start > 90:
                raise Failure("Runner went offline")
            if (
                observed
                and not started
                and state == "online"
                and (probe or rotation.stopping or now - start >= 12 * 3600)
                and remove_idle(ident, name)
            ):
                record("drained", slot=slot)
                return False
            if state == "busy":
                started = True
                rotation.preheat()
            next_check = now + (
                180
                if started or (observed and not rotation.stopping and not probe)
                else 2
            )
        msg = vm.receive(min(5, max(0.05, next_check - time.monotonic())))
        if rotation.stopping and not started:
            next_check = min(next_check, time.monotonic() + 2)
        if msg == "busy":
            started = True
            rotation.preheat()
            continue
        if msg == "finished":
            record("job-finished", slot=slot)
            return not rotation.stopping
        if msg != "timeout":
            raise Failure("Runner listener exited early")


class Rotation:
    """One active registration and at most one unregistered guest for the next job."""

    def __init__(self, image, slot, probe):
        self.image = image
        self.slot = slot
        self.probe = probe
        self.stopping = False
        self.warm = None
        self.current = None
        self.side = 0

    def stop(self, *_):
        self.stopping = True

    def start_vm(self):
        if shutil.disk_usage("/var/tmp").free < (64 << 30):
            raise Failure("Not enough free disk for an isolated job")
        is_update = self.slot == "dependencies"
        side = 1 - self.side
        vm = VM(
            self.image,
            tag=self.slot,
            cpus=3 if is_update else 6,
            memory=8192 if is_update else 14336,
            ttl=600 if self.slot == HANDOFF else 23 * 3600,
        )
        vm.marker = STATE / (self.slot + ".vm" + str(side))
        # Never overwrite an unresolved stop from an earlier controller.
        pending = vm.marker.with_suffix(vm.marker.suffix + ".next")
        try:
            pending.write_text(vm.unit, encoding="ascii")
            vm.marker.hardlink_to(pending)
        finally:
            pending.unlink(missing_ok=True)
        try:
            vm.__enter__()
        except Exception:
            self.dispose(vm)
            raise
        self.side = side
        return vm

    @staticmethod
    def dispose(vm):
        if vm is None:
            return
        vm.__exit__(None, None, None)
        vm.marker.unlink(missing_ok=True)

    def preheat(self):
        # A guest can request a spare but cannot decide whether another registration is issued.
        if (
            self.probe
            or self.stopping
            or self.warm is not None
            or self.slot == "dependencies"
        ):
            return
        try:
            if not has_spare_capacity():
                return
            self.warm = self.start_vm()
            record("preheating", slot=self.slot)
        except (CleanupError, Failure, OSError, sp.SubprocessError):
            record("preheat-skipped", slot=self.slot)

    def acquire(self):
        if self.current is not None:
            raise Failure("A runner is still in use")
        booted = self.warm is not None
        began = time.monotonic()
        self.current, self.warm = self.warm or self.start_vm(), None
        self.current.expect("ready", timeout=90)
        wait = round(1000 * (time.monotonic() - began))
        record("available", slot=self.slot, preheated=booted, wait_ms=wait)
        return wait

    def release(self):
        current, self.current = self.current, None
        self.dispose(current)

    def serve(self):
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        try:
            while not self.stopping:
                self.acquire()
                if self.stopping:
                    return
                ident, name = announce(self.current, self.slot)
                try:
                    finished = monitor(self.current, self.slot, ident, name, self)
                finally:
                    retire(self.slot)
                self.release()
                if self.probe or not finished or image_path() != self.image:
                    return
        finally:
            try:
                self.dispose(self.warm)
            finally:
                self.dispose(self.current)


def has_spare_capacity():
    values = {
        k.split(":")[0]: int(k.split()[1])
        for k in Path("/proc/meminfo").read_text().splitlines()
        if k.startswith("MemAvailable:")
    }
    return values.get("MemAvailable", 0) >= 18 * 1024 * 1024 and shutil.disk_usage(
        "/var/tmp"
    ).free >= (112 << 30)


def serve(image, slot, probe):
    STATE.mkdir(mode=0o700, exist_ok=True)
    with slot_lock(slot, STATE):
        private_repo()
        retire(slot)
        reconcile(slot, STATE)
        Rotation(image, slot, probe).serve()


def rotation_check(image):
    """Exercise two separate scratch disks with the real slot handoff, without GitHub."""
    STATE.mkdir(mode=0o700, exist_ok=True)
    # Never register a probe. Serialize runs so the next one can recover the
    # previous controller's markers without racing a live diagnostic.
    with slot_lock(HANDOFF, STATE):
        reconcile(HANDOFF, STATE)
        check_turnover(image)


def check_turnover(image):
    rotation = Rotation(image, HANDOFF, False)
    try:
        cold_ms = rotation.acquire()
        first = rotation.current
        first.send(b"check\n")
        rotation.preheat()
        spare = rotation.warm
        if spare is None:
            raise Failure("Insufficient capacity for a spare")
        rotation.preheat()
        if rotation.warm is not spare or spare.unit == first.unit:
            raise Failure("Expected exactly one independent successor")
        for step in CHECK_STEPS:
            first.expect(step)
        # Model a job longer than VM boot without consuming the spare's ready message.
        if not spare.selector.select(90):
            raise Failure("The spare did not finish booting")
        then = time.monotonic()
        rotation.release()
        state = sp.run(["systemctl", "is-active", "--quiet", first.unit], check=False)
        if first.marker.exists() or state.returncode not in (3, 4):
            raise Failure("Previous guest was not retired")
        warm_ms = rotation.acquire()
        turnover = round(1000 * (time.monotonic() - then))
        if rotation.current is not spare or rotation.warm is not None:
            raise Failure("The wrong guest was selected")
        spare.send(b"check\n")
        for step in CHECK_STEPS:
            spare.expect(step)
        rotation.release()
        if spare.marker.exists():
            raise Failure("Previous marker was not retired")
        record(
            "handoff",
            image=image.name,
            cold_ms=cold_ms,
            warm_ms=warm_ms,
            turnover_ms=turnover,
            assignments=2,
        )
    finally:
        try:
            rotation.dispose(rotation.warm)
        finally:
            rotation.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation", choices=["check", "serve", "online", "rotation-check"]
    )
    parser.add_argument("--image", type=Path)
    parser.add_argument("--repeat", type=int, choices=range(1, 61), default=1)
    parser.add_argument(
        "--slot", choices=["ci-a", "ci-b", "dependencies"], default="ci-a"
    )
    args = parser.parse_args()
    check_root()
    path = image_path(args.image)
    if args.operation == "check":
        benchmark(path, args.repeat)
    elif args.operation == "rotation-check":
        rotation_check(path)
    else:
        serve(path, args.slot, args.operation == "online")


if __name__ == "__main__":
    try:
        main()
    except (Failure, CleanupError) as error:
        record("error", reason=str(error))
        sys.exit(1)
    except (OSError, sp.SubprocessError, ValueError, KeyError, TypeError) as error:
        record("error", reason=type(error).__name__)
        sys.exit(1)
