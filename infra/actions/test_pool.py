"""Offline checks for the host contract, runner lifecycle and reviewed workflow."""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import build
import cleanup
import machine
import pool
import timings
import trial
import yaml

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
IMAGE = Path("/images/job-20261212-020000.qcow2")
NAME = "evs-ci-a-123456abcdef"
REPO = {
    "id": pool.REPO_ID,
    "full_name": pool.REPOSITORY,
    "private": True,
    "visibility": "private",
    "archived": False,
}


class TempCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        p = patch.object(pool, "STATE", self.root)
        p.start()
        self.addCleanup(p.stop)


class ImageTests(TempCase):
    def test_linux_start_hook_matches_the_guest_installer(self):
        # Runner.Worker selects the interpreter by extension before checkout.
        listener = (HERE / "runner.sh").read_text()
        installer = (HERE / "build-guest.sh").read_text()
        declarations = [
            line.strip().split("=", 1)[1]
            for line in listener.splitlines()
            if line.strip().startswith("export ACTIONS_RUNNER_HOOK_JOB_STARTED=")
        ]
        self.assertEqual(len(declarations), 1)
        hook = declarations[0]
        self.assertRegex(hook, r"^/usr/local/bin/[a-z-]+\.sh$")
        self.assertIn(f"'touch /run/desk-run/busy' >{hook}\n", installer)
        self.assertIn(f"chmod 0755 {hook}\n", installer)
        check = listener.split("\n    check)\n", 1)[1]
        self.assertIn('as_runner "$ACTIONS_RUNNER_HOOK_JOB_STARTED"', check)
        self.assertIn("test -f /run/desk-run/busy", check)

    def test_constants_and_media(self):
        version, values = build.read_versions()
        self.assertEqual(len(version), 64)
        self.assertTrue(values["PACKAGE_MANAGER"].startswith("pnpm@"))
        self.assertTrue(values["NODE_VERSION"].startswith("24."))
        for key in ["NODE_IMAGE", "POSTGRES_IMAGE"]:
            self.assertRegex(values[key], r"@sha256:[0-9a-f]{64}$")

        def make_media(*args):
            if args[0] == "genisoimage":
                Path(args[3]).touch()

        with patch.object(build, "run", side_effect=make_media):
            iso = build.media(self.root, values)
        self.assertEqual(iso.stat().st_mode & 0o777, 0o440)
        project = self.root / "seed/project"
        self.assertTrue((project / "pnpm-lock.yaml").is_file())
        self.assertTrue((project / "apps/site/package.json").is_file())
        for path in project.rglob("*"):
            if path.is_file():
                self.assertIn(
                    path.name,
                    {
                        "Dockerfile",
                        "pnpm-lock.yaml",
                        "pnpm-workspace.yaml",
                        "package.json",
                        "tsconfig.base.json",
                    },
                )
        self.assertNotIn("github.com", build.INIT)

    def test_reject_bad_hash(self):
        stock = json.loads((HERE / "versions.json").read_text())
        orig = Path.read_text
        with (
            patch.object(
                Path,
                "read_text",
                lambda p: (
                    json.dumps({**stock, "actionsSha256": "345"})
                    if p.name == "versions.json"
                    else orig(p)
                ),
            ),
            self.assertRaises(SystemExit),
        ):
            build.read_versions()

    def test_image_must_be_sealed_and_have_capacity(self):
        valid = self.root / IMAGE.name
        valid.touch()
        valid.chmod(0o440)
        # The test account on a developer machine is intentionally unprivileged.
        stat = Path.stat

        def owned(p, *args, **kwargs):
            item = stat(p, *args, **kwargs)
            return (
                os.stat_result([*item[:4], 0, *item[5:]])
                if p.name == IMAGE.name
                else item
            )

        with (
            patch.object(pool, "IMAGE", self.root.resolve()),
            patch.object(Path, "stat", owned),
            patch("shutil.disk_usage") as usage,
        ):
            usage.return_value.free = 64 << 30
            self.assertEqual(pool.image_path(valid), valid.resolve())
            usage.return_value.free -= 1
            with self.assertRaises(pool.Failure):
                pool.image_path(valid)
            usage.return_value.free += 1
            valid.chmod(0o640)
            with self.assertRaises(pool.Failure):
                pool.image_path(valid)
            bad = self.root / "bad.qcow2"
            bad.touch(mode=0o440)
            with self.assertRaises(pool.Failure):
                pool.image_path(bad)
            outside = self.root / "other"
            outside.mkdir()
            other = outside / IMAGE.name
            other.touch(mode=0o440)
            with self.assertRaises(pool.Failure):
                pool.image_path(other)

    @patch.object(machine, "run")
    def test_scratch_is_isolated(self, run):
        run.return_value.stdout = json.dumps(
            [
                {
                    "addr_info": [
                        {"local": "192.168.1.9"},
                        {"local": "8.8.8.8"},
                        {"local": "::1"},
                    ]
                }
            ]
        )
        config = {
            "image": IMAGE,
            "cpus": 6,
            "memory": 14336,
            "unit": machine.unit_name("ci-a"),
            "ttl": 9000,
        }
        job = machine.vm_command(**config)
        for value in [
            "DynamicUser=yes",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "UMask=0077",
            "ProtectHome=yes",
            "ProtectSystem=strict",
            "MemoryMax=15360M",
            "MemorySwapMax=0",
            "DevicePolicy=closed",
            "DeviceAllow=/dev/kvm rw",
            "RuntimeMaxSec=9000",
        ]:
            self.assertIn("--property=" + value, job)
        self.assertEqual(job[job.index("-smp") + 1], "6")
        self.assertEqual(job[job.index("-m") + 1], "14336")
        self.assertIn("snapshot=on", job[job.index("-drive") + 1])
        self.assertNotIn("-virtfs", job)
        self.assertNotIn("-fsdev", job)
        self.assertNotIn("hostfwd", " ".join(job))
        self.assertFalse(any(x.startswith("--property=ReadWritePaths=") for x in job))
        deny = next(x for x in job if x.startswith("--property=IPAddressDeny="))
        for network in [
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "8.8.8.8/32",
            "::/0",
        ]:
            self.assertIn(network, deny)
        builder = machine.vm_command(**config, build_seed=Path("/seed.iso"))
        self.assertIn("--property=ReadWritePaths=" + str(IMAGE), builder)
        self.assertNotIn("snapshot=on", " ".join(builder))
        for override in [
            {"cpus": 9},
            {"memory": 1024},
            {"ttl": 86401},
            {"unit": "bad unit"},
            {"trial_seed": Path("/foo")},
        ]:
            with self.assertRaises(ValueError):
                machine.vm_command(**{**config, **override})
        local = machine.vm_command(
            **{
                **config,
                "unit": machine.unit_name("local"),
                "trial_seed": Path("/disc"),
            }
        )
        self.assertIn("file=/disc,readonly=on,media=cdrom,format=raw", local)


class RegistrationTests(TempCase):
    def test_limit_endpoints(self):
        for method, path in [
            ("DELETE", pool.REPO),
            ("GET", "repos/other/private"),
            ("GET", pool.RUNNERS + "extra"),
            ("POST", pool.RUNNERS + "/7"),
            ("DELETE", pool.RUNNERS + "/../8"),
        ]:
            with self.assertRaises(pool.Failure):
                pool.gh(method, path)

    @patch.object(pool, "gh")
    def test_private_only(self, gh):
        gh.return_value = REPO
        pool.private_repo()
        gh.assert_called_once_with("GET", pool.REPO)
        for field, value in [
            ("full_name", "other/project"),
            ("id", 1),
            ("private", False),
            ("visibility", "public"),
            ("archived", True),
        ]:
            gh.return_value = {**REPO, field: value}
            with self.assertRaises(pool.Failure):
                pool.private_repo()

    @patch.object(pool, "gh")
    def test_private_config_and_slot_labels(self, gh):
        fixture = "0123456789abcdEF" * 4
        for slot in pool.LABELS:

            def route(method, path, data=None, *, slot=slot):
                if method == "GET":
                    return REPO
                self.assertEqual(method, "POST")
                self.assertEqual(path, pool.RUNNERS + "/generate-jitconfig")
                self.assertEqual(data["work_folder"], "_work")
                self.assertEqual(data["runner_group_id"], 1)
                common = {"self-hosted", "Linux", "X64"}
                expected = common | (
                    {"dependabot", "pan-updates"}
                    if slot == "dependencies"
                    else {"panoptes", "pan-verify"}
                )
                self.assertEqual(set(data["labels"]), expected)
                return {
                    "runner": {"id": 99, "name": data["name"]},
                    "encoded_jit_config": fixture,
                }

            gh.side_effect = route
            vm = Mock()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                ident, name = pool.announce(vm, slot)
            self.assertEqual(ident, 99)
            self.assertRegex(name, "^evs-" + slot + "-[a-f0-9]{12}$")
            self.assertNotIn(fixture, output.getvalue())
            self.assertEqual(
                json.loads((self.root / slot).read_text()), {"id": 99, "name": name}
            )
            vm.send.assert_called_once_with(f"job\n{fixture}\n".encode())
            vm.expect.assert_called_once_with("starting", 10)
        self.assertEqual(len(list(self.root.iterdir())), 3)

    @patch.object(pool, "gh")
    def test_retire_only_own_idle_lease(self, gh):
        slot = self.root / "ci-a"
        for runner in [
            {"id": 6, "name": NAME, "busy": False, "status": "online"},
            {"id": 7, "name": "other", "busy": False, "status": "online"},
            {"id": 7, "name": NAME, "busy": True, "status": "online"},
            {"id": 7, "name": NAME, "status": "offline"},
            {"id": 7, "name": NAME, "busy": False, "status": "unknown"},
        ]:
            slot.write_text(json.dumps({"id": 7, "name": NAME}))
            gh.return_value = runner
            with self.assertRaises(pool.Failure):
                pool.retire("ci-a")
            self.assertTrue(slot.is_file())
            self.assertEqual(gh.call_args.args[0], "GET")
        for state in ("online", "offline"):
            slot.write_text(json.dumps({"id": 7, "name": NAME}))
            gh.return_value = {"id": 7, "name": NAME, "busy": False, "status": state}
            pool.retire("ci-a")
            gh.assert_called_with("DELETE", pool.RUNNERS + "/7", missing_ok=True)
            self.assertFalse(slot.exists())
        gh.return_value = None
        slot.write_text(json.dumps({"id": 7, "name": NAME}))
        pool.retire("ci-a")
        self.assertFalse(slot.exists())
        gh.assert_called_with("GET", pool.RUNNERS + "/7", missing_ok=True)
        for bad in [
            {"id": 0, "name": NAME},
            {"id": True, "name": NAME},
            {"id": 7, "name": "evs-ci-b-123456abcdef"},
        ]:
            slot.write_text(json.dumps(bad))
            with self.assertRaises(pool.Failure):
                pool.retire("ci-a")


class LifecycleTests(TempCase):
    def setUp(self):
        super().setUp()
        capture = patch.object(pool, "record")
        self.log = capture.start()
        self.addCleanup(capture.stop)
        # The controller targets the VPS filesystem. CI itself runs in a smaller guest.
        disk = patch("shutil.disk_usage")
        self.usage = disk.start().return_value
        self.addCleanup(disk.stop)
        self.usage.free = 128 << 30

    @patch.object(pool, "VM")
    def test_disk_reserve_precedes_guest_and_lease_creation(self, vm):
        self.usage.free = (64 << 30) - 1
        rotation = pool.Rotation(IMAGE, "ci-b", False)
        with self.assertRaisesRegex(pool.Failure, "free disk"):
            rotation.acquire()
        vm.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])
        self.usage.free += 1
        vm.return_value.unit = "first"
        rotation.acquire()
        rotation.release()
        vm.assert_called_once()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_interrupted_handoff_is_recovered_under_its_own_lock(self):
        for side in (0, 1):
            (self.root / f"handoff.vm{side}").write_text(f"evt-vm-handoff-{side:012x}")
        live = self.root / "ci-a.vm1"
        live.write_text("evt-vm-ci-a-111111111111")
        with (
            patch.object(cleanup, "stop_guest") as stop,
            patch.object(pool, "VM") as vm,
            patch.object(pool, "has_spare_capacity", return_value=True),
            patch.object(pool.sp, "run", return_value=Mock(returncode=3)),
            patch.object(pool, "gh") as gh,
        ):
            vm.side_effect = [
                MagicMock(unit="evt-vm-handoff-222222222222"),
                MagicMock(unit="evt-vm-handoff-333333333333"),
            ]
            pool.rotation_check(IMAGE)
            self.assertCountEqual(
                [c.args[0] for c in stop.call_args_list],
                ["evt-vm-handoff-000000000000", "evt-vm-handoff-000000000001"],
            )
            self.assertEqual(vm.call_count, 2)
            for call in vm.call_args_list:
                self.assertEqual(call.kwargs["tag"], "handoff")
                self.assertLessEqual(call.kwargs["ttl"], 600)
            self.assertFalse(list(self.root.glob("handoff.vm*")))
            self.assertTrue(live.exists())
            with (
                cleanup.slot_lock("handoff", self.root),
                self.assertRaises(BlockingIOError),
            ):
                pool.rotation_check(IMAGE)
            self.assertEqual(vm.call_count, 2)
            gh.assert_not_called()

    def test_diagnostic_cleanup_rejects_a_live_unit(self):
        path = self.root / "handoff.vm1"
        path.write_text("evt-vm-ci-b-111111111111")
        with (
            patch.object(cleanup, "stop_guest") as stop,
            patch.object(pool, "VM") as vm,
            patch.object(pool, "has_spare_capacity", return_value=False),
        ):
            vm.side_effect = AssertionError("Cannot launch before reconciliation")
            with self.assertRaises(cleanup.CleanupError):
                pool.rotation_check(IMAGE)
        stop.assert_not_called()
        vm.assert_not_called()
        self.assertTrue(path.exists())

    def test_guest_lines_are_allowlisted(self):
        vm = pool.VM.__new__(pool.VM)
        vm.buffer = b"ready\nbusy\nfinished\n"
        self.assertEqual(vm.receive(0), "ready")
        self.assertEqual(vm.receive(0), "busy")
        self.assertEqual(vm.receive(0), "finished")
        vm.child = Mock()
        vm.selector = Mock()
        vm.selector.select.return_value = []
        self.assertEqual(vm.receive(0.001), "timeout")
        vm.selector.select.return_value = [1]
        for data in [b"", b"failure\n", b"random private text\n", b"x" * 1025]:
            vm.buffer = b""
            with patch("os.read", return_value=data):
                if not data:
                    self.assertEqual(vm.receive(0.1), "exit")
                else:
                    with self.assertRaises(pool.Failure) as failed:
                        vm.receive(0.1)
                    self.assertNotIn("private", str(failed.exception))

    @patch.object(pool, "private_repo")
    def test_stop_waits_for_busy_guest(self, private_repo):
        rotation = pool.Rotation(IMAGE, "ci-a", False)
        rotation.stop()
        vm = Mock(start=1)
        vm.receive.side_effect = ["busy", "finished"]
        with (
            patch.object(pool, "status", return_value="busy"),
            patch.object(pool, "remove_idle") as remove,
            patch("time.monotonic", side_effect=range(1, 30)),
        ):
            self.assertFalse(pool.monitor(vm, "ci-a", 99, NAME, rotation))
        remove.assert_not_called()
        self.assertIsNone(rotation.warm)

    def test_prior_start_prevents_drain_on_a_stale_idle_read(self):
        # A single GitHub busy response or a job hook is enough for this one-use
        # registration. Later reads may disagree while the listener is still busy.
        for source in ("hook", "api"):
            for stopping in (True, False):
                with self.subTest(source=source, stopping=stopping):
                    self.assert_started_listener(source, stopping)

    def assert_started_listener(self, source, stopping):
        rotation = pool.Rotation(IMAGE, "ci-a", False)
        if stopping:
            rotation.stop()
        vm = Mock(start=1)
        clock = Mock(return_value=1)
        events = iter(
            [
                "busy" if source == "hook" else "timeout",
                "timeout",
                "finished",
            ]
        )

        def step(_timeout):
            clock.return_value += 200 if stopping else 6 * 3600
            return next(events)

        vm.receive.side_effect = step
        readings = ["busy" if source == "api" else "online", "online"]
        with (
            patch.object(pool, "status", side_effect=readings) as status,
            patch.object(pool, "private_repo"),
            patch.object(pool, "remove_idle", return_value=True) as remove,
            patch.object(pool, "has_spare_capacity", return_value=False),
            patch("time.monotonic", clock),
        ):
            result = pool.monitor(vm, "ci-a", 99, NAME, rotation)
        remove.assert_not_called()
        self.assertEqual(result, not stopping)
        self.assertEqual(status.call_count, 2)
        self.assertEqual(vm.receive.call_count, 3)

    def test_started_listener_survives_a_transient_offline_read(self):
        rotation = pool.Rotation(IMAGE, "ci-a", False)
        vm = Mock(start=1)
        vm.receive.side_effect = ["timeout", "timeout", "finished"]
        with (
            patch.object(pool, "status", side_effect=["busy", "offline"]),
            patch.object(pool, "private_repo") as private,
            patch.object(pool, "has_spare_capacity", return_value=False),
            patch.object(pool, "remove_idle") as remove,
            patch("time.monotonic", side_effect=[1, 1, 1, 2, 2, 200, 200]),
        ):
            self.assertTrue(pool.monitor(vm, "ci-a", 99, NAME, rotation))
        remove.assert_not_called()
        private.assert_called_once()
        self.assertEqual(vm.receive.call_count, 3)

    def test_confirmed_removal_still_retires_a_busy_registration(self):
        rotation = pool.Rotation(IMAGE, "ci-a", False)
        vm = Mock(start=1)
        vm.receive.side_effect = ["timeout", "timeout"]
        with (
            patch.object(pool, "status", side_effect=["busy", "absent"]),
            patch.object(pool, "private_repo") as private,
            patch.object(pool, "has_spare_capacity", return_value=False),
            patch.object(pool, "remove_idle") as remove,
            patch("time.monotonic", side_effect=[1, 1, 1, 2, 2, 200]),
        ):
            self.assertTrue(pool.monitor(vm, "ci-a", 99, NAME, rotation))
        private.assert_called_once()
        remove.assert_not_called()

    def test_probe_comes_online_then_drains(self):
        rotation = pool.Rotation(IMAGE, "ci-a", True)
        vm = Mock(start=1)
        vm.receive.return_value = "timeout"
        with (
            patch.object(pool, "status", side_effect=["offline", "online"]),
            patch.object(pool, "remove_idle", return_value=True) as remove,
            patch("time.monotonic", side_effect=range(1, 30)),
        ):
            self.assertFalse(pool.monitor(vm, "ci-a", 99, NAME, rotation))
        remove.assert_called_once_with(99, NAME)
        self.assertIsNone(rotation.warm)

    def test_service_resumes_after_transient_status_error(self):
        rotation = pool.Rotation(IMAGE, "ci-a", False)
        vm = Mock(start=1)
        vm.receive.return_value = "timeout"
        with (
            patch.object(
                pool,
                "status",
                side_effect=[pool.RequestError("retry"), "online", "absent"],
            ),
            patch.object(pool, "private_repo"),
            patch("time.monotonic", side_effect=range(1, 4000, 10)),
        ):
            self.assertTrue(pool.monitor(vm, "ci-a", 99, NAME, rotation))
        self.log.assert_any_call("registration-check-delayed", slot="ci-a")

    @patch.object(pool, "has_spare_capacity", return_value=True)
    @patch.object(pool, "VM")
    def test_one_successor_and_cleanup(self, vm, capacity):
        vm.side_effect = [MagicMock(unit="first"), MagicMock(unit="next")]
        rotation = pool.Rotation(IMAGE, "ci-a", False)
        rotation.acquire()
        first = rotation.current
        with self.assertRaises(pool.Failure):
            rotation.acquire()
        self.assertTrue(first.marker.exists())
        rotation.preheat()
        rotation.preheat()
        successor = rotation.warm
        self.assertIsNot(first, successor)
        self.assertEqual(vm.call_count, 2)
        self.assertNotEqual(first.marker, successor.marker)
        self.assertTrue(successor.marker.exists())
        rotation.release()
        self.assertFalse(first.marker.exists())
        rotation.acquire()
        self.assertIs(rotation.current, successor)
        self.assertIsNone(rotation.warm)
        self.assertEqual(vm.call_count, 2)
        rotation.release()
        self.assertFalse(successor.marker.exists())
        capacity.assert_called_once_with()
        for guest in [first, successor]:
            guest.expect.assert_called_once_with("ready", timeout=90)
            guest.__exit__.assert_called_once()

    @patch.object(pool, "VM")
    def test_spare_never_uses_probe_dependencies_or_low_capacity(self, vm):
        with patch.object(pool, "has_spare_capacity", return_value=True):
            pool.Rotation(IMAGE, "dependencies", False).preheat()
            pool.Rotation(IMAGE, "ci-a", True).preheat()
        with patch.object(pool, "has_spare_capacity", return_value=False):
            pool.Rotation(IMAGE, "ci-b", False).preheat()
        vm.assert_not_called()
        with (
            patch.object(Path, "read_text", return_value="MemAvailable: 18874368 kB\n"),
            patch("shutil.disk_usage") as disk,
        ):
            disk.return_value.free = 112 << 30
            self.assertTrue(pool.has_spare_capacity())
            disk.return_value.free -= 1
            self.assertFalse(pool.has_spare_capacity())
        with patch.object(Path, "read_text", return_value="MemAvailable: 512 kB\n"):
            self.assertFalse(pool.has_spare_capacity())

    @patch.object(pool, "VM")
    def test_launch_error_drops_marker(self, vm):
        vm.return_value.unit = "first"
        vm.return_value.__enter__.side_effect = OSError("spawn error")
        rot = pool.Rotation(IMAGE, "ci-b", False)
        with self.assertRaises(OSError):
            rot.acquire()
        self.assertEqual(list(self.root.glob("*.vm*")), [])

    @patch.object(pool, "has_spare_capacity", return_value=True)
    @patch.object(pool, "VM")
    def test_preheat_retry_preserves_running_marker(self, vm, capacity):
        current, broken, spare = (
            MagicMock(unit=unit) for unit in ("one", "two", "three")
        )
        broken.__enter__.side_effect = OSError("spawn error")
        vm.side_effect = [current, broken, spare]
        rotation = pool.Rotation(IMAGE, "ci-a", False)
        rotation.acquire()
        rotation.preheat()
        self.assertIsNone(rotation.warm)
        self.assertFalse(broken.marker.exists())
        self.assertEqual(current.marker.read_text(), "one")
        rotation.preheat()
        self.assertIs(rotation.warm, spare)
        self.assertEqual(spare.marker, broken.marker)
        self.assertEqual(current.marker.read_text(), "one")
        rotation.release()
        self.assertEqual(spare.marker.read_text(), "three")
        rotation.acquire()
        rotation.release()
        self.assertEqual(list(self.root.glob("*.vm*")), [])

    def test_crash_handler_only_stops_its_slot(self):
        with patch.object(cleanup, "stop_guest") as stop:
            with self.assertRaises(cleanup.CleanupError):
                cleanup.clean("unrelated", ".vm1", self.root)
            with self.assertRaises(cleanup.CleanupError):
                cleanup.clean("ci-a", ".vm9", self.root)
            marker = self.root / "ci-a.vm1"
            marker.write_text("evt-vm-ci-b-123456abcdef")
            with self.assertRaises(cleanup.CleanupError):
                cleanup.clean("ci-a", ".vm1", self.root)
            stop.assert_not_called()
            marker.write_text("evt-vm-ci-a-123456abcdef")
            cleanup.clean("ci-a", ".vm1", self.root)
            stop.assert_called_once_with("evt-vm-ci-a-123456abcdef")
            self.assertFalse(marker.exists())

    def test_confirm_inactivity_after_stop_even_for_a_collected_unit(self):
        unit = "evt-vm-ci-b-123456abcdef"
        dead = b"MainPID=0\nActiveState=inactive\nJob=\n"
        for pending in [
            dead.replace(b"inactive", b"deactivating"),
            dead.replace(b"PID=0", b"PID=1"),
            dead.replace(b"Job=", b"Job=34"),
            b"",
            OSError("service manager unavailable"),
        ]:
            with (
                self.subTest(pending=pending),
                patch.object(cleanup.subprocess, "run") as run,
                patch.object(cleanup.time, "sleep") as delay,
            ):
                run.side_effect = [
                    Mock(returncode=0),
                    pending if isinstance(pending, OSError) else Mock(stdout=pending),
                    Mock(returncode=5),  # Already collected on the second attempt.
                    Mock(stdout=dead),
                ]
                cleanup.stop_guest(unit)
                self.assertEqual(
                    run.call_args_list[0].args[0], ["systemctl", "stop", unit]
                )
                self.assertEqual(run.call_args_list[1].args[0][-1], unit)
                self.assertEqual(run.call_count, 4)
                delay.assert_called_once()

    def test_cannot_replace_lease_when_stop_or_state_is_unknown(self):
        vm = pool.VM.__new__(pool.VM)
        vm.unit = "evt-vm-ci-a-123456abcdef"
        vm.marker = self.root / "ci-a.vm1"
        vm.marker.write_text(vm.unit)
        vm.selector = Mock()
        vm.child = Mock()
        vm.child.poll.return_value = 1
        rot = pool.Rotation(IMAGE, "ci-a", False)
        rot.current = vm
        with (
            patch.object(cleanup.time, "sleep"),
            patch.object(cleanup.subprocess, "run") as run,
        ):
            run.side_effect = cleanup.subprocess.TimeoutExpired("systemctl", 5)
            with self.assertRaises(cleanup.CleanupError):
                rot.release()
            self.assertEqual(run.call_count, 6)
            vm.child.wait.assert_called_once()
            vm.child.stdin.close.assert_called_once()
            vm.child.stdout.close.assert_called_once()
        with patch.object(pool, "VM") as next_vm:
            next_vm.return_value.unit = "evt-vm-ci-a-111111111111"
            with self.assertRaises(FileExistsError):
                rot.acquire()
            next_vm.return_value.__enter__.assert_not_called()
        self.assertEqual(vm.marker.read_text(), vm.unit)

    def test_reconcile_both_disks_even_after_one_stop_fails(self):
        first = self.root / "ci-a.vm0"
        spare = self.root / "ci-a.vm1"
        first.write_text("evt-vm-ci-a-123456abcdef")
        spare.write_text("evt-vm-ci-a-111111111111")
        with patch.object(cleanup, "stop_guest") as stop:
            stop.side_effect = [cleanup.CleanupError(), None, None]
            with self.assertRaises(cleanup.CleanupError):
                cleanup.reconcile("ci-a", self.root)
            self.assertTrue(first.exists())
            self.assertFalse(spare.exists())
            cleanup.reconcile("ci-a", self.root)
            self.assertFalse(first.exists())
            self.assertEqual(stop.call_count, 3)

    @patch.object(pool, "retire")
    @patch.object(pool, "private_repo")
    def test_controller_reclaims_both_markers_before_start(self, private, retire):
        state = self.root / "ci-a.vm1"
        state.write_text("evt-vm-ci-a-222222222222")
        with (
            patch.object(cleanup, "stop_guest") as stop,
            patch.object(pool, "Rotation") as rotation,
        ):
            stop.side_effect = cleanup.CleanupError()
            with self.assertRaises(cleanup.CleanupError):
                pool.serve(IMAGE, "ci-a", False)
            rotation.assert_not_called()
            self.assertTrue(state.exists())
            stop.side_effect = None
            pool.serve(IMAGE, "ci-a", False)
            rotation.return_value.serve.assert_called_once()
            self.assertFalse(state.exists())
        with cleanup.slot_lock("ci-a", self.root), self.assertRaises(BlockingIOError):
            pool.serve(IMAGE, "ci-a", False)


class TrialTests(TempCase):
    def setUp(self):
        super().setUp()
        self.path = PROJECT / trial.WORKFLOW
        self.plan = yaml.safe_load(self.path.read_text())

    def test_all_workflow_commands_are_run_privately(self):
        self.assertEqual(set(self.plan["jobs"]), set(trial.PHASES))
        self.assertEqual(self.plan["permissions"], {"contents": "read"})
        triggers = self.plan.get("on", self.plan.get(True))
        self.assertEqual(set(triggers), {"pull_request", "push"})
        self.assertEqual(triggers["push"]["branches"], ["main"])
        self.assertNotIn("secrets.", self.path.read_text())
        for lane, job in self.plan["jobs"].items():
            self.assertEqual(job["runs-on"], pool.LABELS["ci-a"])
            self.assertEqual(job["if"], "github.event.repository.private == true")
            self.assertLessEqual(job["timeout-minutes"], 45)
            self.assertRegex(
                job["steps"][0]["uses"], r"^actions/checkout@[a-f0-9]{40}$"
            )
            steps = trial.commands(self.plan, lane)
            self.assertIn("toolchain.sh", steps["setup"])
            self.assertIn("--frozen-lockfile", steps["install"])
            self.assertIn("compose down", steps["teardown"])
            if lane == "verify":
                self.assertIn("export PANOPTES_TEST_RECOVERY=1", steps["suites"])
            job["steps"].append({"name": "New step", "run": "true"})
            with self.assertRaises(ValueError):
                trial.commands(self.plan, lane)

    def test_browser_database_is_bounded_and_separate_from_recovery(self):
        override = "infra/actions/compose.journeys.yaml"
        memory = trial.commands(self.plan, "journeys")
        for stage in ("prepare", "teardown"):
            self.assertIn("COMPOSE_PROJECT_NAME=panoptes-browser", memory[stage])
            self.assertIn(f"COMPOSE_FILE=compose.yaml:{override}", memory[stage])
        cleanup = self.plan["jobs"]["journeys"]["steps"][-1]
        self.assertEqual(
            cleanup["if"], "always() && steps.database.outcome != 'skipped'"
        )
        durable = trial.commands(self.plan, "verify")
        self.assertNotIn(override, str(durable))
        self.assertNotIn("panoptes-browser", str(durable))
        default = yaml.safe_load((PROJECT / "compose.yaml").read_text())
        self.assertEqual(
            default["services"]["db"]["volumes"], ["database:/var/lib/postgresql/data"]
        )
        temporary = yaml.safe_load((PROJECT / override).read_text())
        self.assertEqual(list(temporary["services"]), ["db"])
        db = temporary["services"]["db"]
        self.assertEqual(set(db), {"volumes", "environment", "restart", "healthcheck"})
        self.assertEqual(db["restart"], "no")
        self.assertEqual(
            db["environment"], {"PGDATA": "/var/lib/postgresql/data/browser"}
        )
        [volume] = db["volumes"]
        self.assertEqual(volume["type"], "tmpfs")
        self.assertEqual(volume["target"], "/var/lib/postgresql/data")
        self.assertEqual(volume["tmpfs"]["size"], 3 * 1024**3)

    def test_diagnose_replays_steps_in_order_without_host_output(self):
        for lane, phases in trial.PHASES.items():
            for phase in phases:
                diagnostics = trial.diagnose_plan(self.plan, lane, phase)
                self.assertEqual(list(diagnostics), list(phases))
                visible = [
                    (label, script) for label, script in diagnostics.values() if label
                ]
                if phase != "setup":
                    self.assertEqual(visible[0][0], "Prerequisites")
                    self.assertIn("toolchain.sh", visible[0][1])
                if lane == "verify" and phase == "setup":
                    self.assertEqual(
                        [item[0] for item in visible],
                        [
                            "Prepare Node and pnpm",
                            "Controller tests",
                            "ShellCheck",
                            "actionlint",
                        ],
                    )
                if lane == "verify" and phase == "suites":
                    self.assertIn("export PANOPTES_TEST_RECOVERY=1", visible[2][1])
                    self.assertIn("pnpm start", visible[3][1])
                if phase == "checks":
                    self.assertNotIn(
                        "pnpm start", "".join(script for _, script in visible)
                    )
        for phase in ("static", "tests"):
            self.assertRaises(
                ValueError, trial.diagnose_plan, self.plan, "journeys", phase
            )
            diag = trial.diagnose_plan(self.plan, "verify", phase)
            self.assertEqual(len(diag), 6)
            self.assertEqual(diag["setup"][0], "Prerequisites")
            self.assertIn("docker compose up", diag["setup"][1])
            self.assertIn("pnpm", diag["teardown"][1])
        lint = trial.diagnose_plan(self.plan, "verify", "static")["install"]
        self.assertEqual(lint[0], "Lint")
        self.assertIn("pnpm run lint:source .", lint[1])
        groups = trial.diagnose_plan(self.plan, "verify", "controller")
        self.assertEqual(groups["setup"][0], "Python modules")
        labels = []
        for label, script in list(groups.values())[1:]:
            if label is not None:
                labels.append(label)
                self.assertIn("-k " + label, script)

        def classes(suite):
            for test in suite:
                if isinstance(test, unittest.TestSuite):
                    yield from classes(test)
                else:
                    yield type(test).__name__

        discovered = unittest.TestLoader().discover(str(HERE), pattern="test_*.py")
        self.assertCountEqual(labels, set(classes(discovered)))
        with self.assertRaises(ValueError):
            trial.diagnose_plan(self.plan, "journeys", "controller")
        with self.assertRaises(ValueError):
            trial.diagnose_plan(self.plan, "verify", "anything")
        self.plan["jobs"]["verify"]["steps"][2]["run"] = "true"
        with self.assertRaises(ValueError):
            trial.diagnose_plan(self.plan, "verify", "setup")

    def test_narrow_browser_failures_without_reading_guest_logs(self):
        diagnostic = trial.diagnose_plan(
            self.plan,
            "journeys",
            "browser",
            specs=["event-volume", "chatgpt:91"],
            project="tablet",
        )
        self.assertEqual(list(diagnostic), list(trial.PHASES["journeys"]))
        [(label, startup), (first, search), (second, auth)] = [
            row for row in diagnostic.values() if row[0]
        ]
        self.assertEqual(label, "Prerequisites")
        for command in (
            "toolchain.sh",
            "install --frozen-lockfile",
            "docker compose up",
            "guides:print",
        ):
            self.assertIn(command, startup)
        self.assertIn("event-volume", first)
        self.assertIn("chatgpt:91", second)
        self.assertIn("--project=tablet e2e/event-volume.operations.spec.ts", search)
        self.assertIn("--project=tablet e2e/chatgpt.operations.spec.ts:91", auth)
        for specs in [
            [],
            ["a", "a"],
            ["a", "b", "c", "d", "e", "f"],
            ["a:0"],
            ["-h"],
            ["../a"],
            ["a;false"],
            ["a --help"],
            ["a:1:2"],
        ]:
            with self.assertRaises(ValueError):
                trial.diagnose_plan(self.plan, "journeys", "browser", specs=specs)
        for lane, phase, project in [
            ("verify", "browser", None),
            ("journeys", "suites", None),
            ("journeys", "browser", "bad"),
        ]:
            with self.assertRaises(ValueError):
                trial.diagnose_plan(
                    self.plan, lane, phase, specs=["reports"], project=project
                )
        self.plan["jobs"]["journeys"]["steps"][-2]["run"] = "pnpm e2e && true"
        with self.assertRaises(ValueError):
            trial.diagnose_plan(self.plan, "journeys", "browser", specs=["reports"])

    def test_full_matrix_keeps_parallelism_and_every_project(self):
        step = self.plan["jobs"]["journeys"]["steps"][-2]
        self.assertEqual(step["run"], "pnpm e2e --workers=6 --fully-parallel")
        for workers in (4, 6):
            for flag in ("", " --fully-parallel"):
                command = f"pnpm e2e --workers={workers}{flag}"
                step["run"] = command
                plan = trial.diagnose_plan(self.plan, "journeys", "matrix")
                self.assertEqual(
                    plan["suites"][1].splitlines()[-1],
                    command + " --reporter=/run/checkout/trial-report.mjs",
                )
        for suffix in (
            " --workers=9",
            " --workers=0",
            " --workers=4 --retries=2",
            " --workers=6 --fully-parallel --project=desktop",
        ):
            step["run"] = "pnpm e2e" + suffix
            with self.assertRaises(ValueError):
                trial.diagnose_plan(self.plan, "journeys", "matrix")

    def test_layout_and_restricted_browser_matrix(self):
        for layout in ("desktop", "tablet", "phone"):
            diagnostic = trial.diagnose_plan(
                self.plan, "journeys", "browser", project=layout
            )
            self.assertIn("--project=" + layout, diagnostic["install"][1])
            self.assertNotIn("trial-report", str(diagnostic))
        for lane, specs, project in [
            ("verify", (), None),
            ("journeys", (), "landscape"),
            ("journeys", ["shell"], None),
        ]:
            with self.assertRaises(ValueError):
                trial.diagnose_plan(
                    self.plan, lane, "matrix", specs=specs, project=project
                )
        plan = trial.diagnose_plan(self.plan, "journeys", "matrix", project="phone")
        for phase, script in trial.commands(self.plan, "journeys").items():
            if phase == "suites":
                self.assertIn(
                    "--project=phone --reporter=/run/checkout/trial-report.mjs",
                    plan[phase][1],
                )
            else:
                self.assertEqual(plan[phase], (phase, script))

    def test_script_diagnostics_keep_concurrency_and_failing_status(self):
        with self.assertRaises(ValueError):
            trial.diagnose_plan(self.plan, "journeys", "scripts")
        steps = list(trial.diagnose_plan(self.plan, "verify", "scripts").values())
        self.assertEqual(len(steps), 6)
        early = "pnpm exec vitest run scripts/maintenance.test.ts"
        self.assertEqual(steps[0][1].count("vitest run"), 1)
        self.assertIn(early, steps[0][1])
        self.assertLess(steps[0][1].index(early), steps[0][1].index("docker compose up"))
        self.assertIn("docker compose up", steps[0][1])
        self.assertIn("pnpm exec vitest run --reporter=json", steps[1][1])
        self.assertEqual(sum(command.count("vitest run") for _, command in steps[1:]), 1)

        def check(index, expected):
            result = subprocess.run(
                ["bash", "-c", steps[index][1]],
                cwd=self.root,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode == 0, expected, steps[index][0])
            self.assertEqual(result.stdout, b"")

        status = self.root / ".trial-cli.status"
        report = self.root / ".trial-cli.json"
        status.write_text("0\n")
        names = [
            "paired-process",
            "investigator",
            "investigator-recovery",
            "entrypoints",
            "import-report",
            "release-check",
            "setup",
        ]
        rows = [
            {"name": f"scripts/{name}.test.ts", "status": "passed"} for name in names
        ]
        report.write_text(json.dumps({"success": True, "testResults": rows}))
        for index in range(2, 6):
            check(index, True)
        status.write_text("7\n")
        check(5, False)
        status.write_text("0\n")
        for row, index in zip(rows, (2, 3, 3, 4, 4, 4, 5), strict=True):
            row["status"] = "failed"
            report.write_text(json.dumps({"success": True, "testResults": rows}))
            check(index, False)
            row["status"] = "passed"
        report.write_text(json.dumps({"success": False, "testResults": rows}))
        check(5, False)
        report.write_text(json.dumps({"success": True, "testResults": rows[1:]}))
        check(2, False)
        for content in ["{}", "not json", '{"success":true,"testResults":[]}']:
            report.write_text(content)
            check(5, False)

    def test_browser_diagnostic_frames_cannot_change_job_protocol(self):
        sample = b"case-d-3-44-45-expect\n"
        for tag, seed in [("ci-a", Path("/demo")), ("local", None)]:
            with self.assertRaises(ValueError):
                trial.BrowserTrial(IMAGE, tag=tag, trial_seed=seed)
        vm = pool.VM.__new__(pool.VM)
        vm.buffer = sample
        with self.assertRaises(pool.Failure):
            vm.receive(1)
        vm = trial.BrowserTrial.__new__(trial.BrowserTrial)
        vm.in_suite = False
        vm.buffer = sample
        vm.references = 0
        with self.assertRaises(pool.Failure):
            vm.receive(1)
        vm.in_suite = True
        with patch.object(trial, "record") as record:
            for bad in (
                b"case-t-0-1-1-test",
                b"case-x-7-1-0-time",
                b"case-p-7-0-1-expect",
                b"case-d-7-3-222222-setup",
                b"case-d-7-3-22-private",
            ):
                vm.buffer = bad + b"\n"
                with self.assertRaises(pool.Failure):
                    vm.receive(1)
            record.assert_not_called()
            vm.buffer = sample + b"trial-teardown\n"
            self.assertEqual(vm.receive(1), "trial-teardown")
            record.assert_called_once_with(
                "failed-case",
                project="desktop",
                spec=3,
                line=44,
                step=45,
                kind="expect",
            )
            vm.buffer = sample * 16 + b"failure\n"
            with self.assertRaises(pool.Failure):
                vm.receive(1)
            self.assertEqual(record.call_count, 16)

    def test_package_diagnostics_use_real_build_recovery_and_smoke(self):
        plan = trial.diagnose_plan(self.plan, "verify", "package")
        scripts = [command for label, command in plan.values() if label]
        self.assertEqual(len(scripts), 6)
        self.assertIn("docker compose up", scripts[0])
        self.assertNotIn("pnpm check", scripts[0])
        for script, fragment in zip(
            scripts[1:],
            [
                "pnpm build",
                "export PANOPTES_TEST_RECOVERY=1",
                "docker compose build",
                "pnpm start",
                "/NOTICE.txt",
            ],
            strict=True,
        ):
            self.assertIn(fragment, script)
        with self.assertRaises(ValueError):
            trial.diagnose_plan(self.plan, "journeys", "package")
        self.plan["jobs"]["verify"]["steps"][-2]["run"] = "false"
        with self.assertRaises(ValueError):
            trial.diagnose_plan(self.plan, "verify", "package")

    def test_unexpected_commands_require_review(self):
        steps = self.plan["jobs"]["verify"]["steps"]
        old = steps[1]
        for changes in [
            {"env": {"CUSTOM": "on"}},
            {"if": "always()"},
            {"run": "echo $" + "{{ github.ref }}"},
            {"name": "renamed"},
        ]:
            steps[1] = {**old, **changes}
            with self.assertRaises(ValueError):
                trial.commands(self.plan, "verify")
        steps[1] = old
        steps[0]["with"]["persist-credentials"] = True
        with self.assertRaises(ValueError):
            trial.commands(self.plan, "verify")

    def test_trial_source_digest_members_and_credentials(self):
        src = self.root / "source.tgz"
        for name in [
            ".env.example",
            ".env",
            "apps/site/.env.local",
            "../unrelated",
            "node_modules/abc",
            "personal.signin",
            "personal.pem",
            ".git/config",
        ]:
            with tarfile.open(src, "w:gz") as archive:
                archive.add(self.path, arcname=trial.WORKFLOW)
                archive.addfile(tarfile.TarInfo(name))
            digest = hashlib.sha256(src.read_bytes()).hexdigest()
            if name == ".env.example":
                self.assertEqual(trial.validate(src, digest), self.plan)
            else:
                with self.assertRaises(ValueError):
                    trial.validate(src, digest)
        with self.assertRaises(ValueError):
            trial.validate(src, "wrong")

    def test_nearest_rank_and_broken_series(self):
        rows = []
        for i in range(1, 21):
            rows.append(
                json.dumps(
                    {"event": "begin", "iteration": i, "cpus": 4, "memory_mib": 14336}
                )
            )
            fields = dict.fromkeys(["ready", *pool.CHECK_STEPS, "dispose", "total"], i)
            rows.append(
                json.dumps(
                    {
                        "event": "benchmark",
                        "iteration": i,
                        "image": IMAGE.name,
                        "ms": fields,
                    }
                )
            )
        summary = timings.report(rows)
        self.assertEqual(summary["milliseconds"]["tools"], {"p50": 10, "p95": 19})
        self.assertEqual(summary["trials"], 20)
        for bad in [
            [],
            rows[1:],
            rows[:-1],
            rows + [json.dumps({"event": "error"})],
            [rows[0], rows[1].replace('"ready": 1', '"ready": -1')],
            [*rows[:-1], rows[-1].replace(IMAGE.name, "new-image")],
        ]:
            with self.assertRaises(ValueError):
                timings.report(bad)


if __name__ == "__main__":
    unittest.main()
