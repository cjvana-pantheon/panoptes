#!/usr/bin/env python3
"""Exercise Actions run steps on a private throwaway VM. This never registers with GitHub."""

import argparse
import hashlib
import re
import shutil
import tarfile
import tempfile
import time
from pathlib import Path

import yaml
from machine import GROUP, ROOT, check_root, run
from pool import VM, Failure, image_path, record

WORKFLOW = ".github/workflows/verify.yml"
# The job deliberately has the same sequence as the GitHub file. Fail if a command disappears.
PHASES = {
    "verify": {
        "setup": ["Prepare Node and pnpm", "Check runner contracts and workflow files"],
        "install": ["Install dependencies", "Check package and database compatibility"],
        "prepare": ["Start isolated PostgreSQL"],
        "checks": [
            "Check sources, documentation, types and tests",
            "Verify the generated reference",
            "Check workspace inventories",
        ],
        "suites": [
            "Build production bundles",
            "Test backup, interruption and recovery",
            "Boot the packaged application",
        ],
        "teardown": ["Stop the disposable stack"],
    },
    "journeys": {
        "setup": ["Prepare Node and pnpm"],
        "install": ["Install dependencies", "Check package and database compatibility"],
        "prepare": ["Start isolated PostgreSQL"],
        "checks": [
            "Build application and reference guides",
            "Verify the pinned browser and print layouts",
        ],
        "suites": ["Exercise desktop, tablet and phone"],
        "teardown": ["Stop the disposable stack"],
    },
}


class BrowserTrial(VM):
    """Opt-in, unregistered trials. The normal pool rejects every such frame."""

    def __init__(self, image, **kwargs):
        if kwargs.get("tag") != "local" or not kwargs.get("trial_seed"):
            raise ValueError("Diagnostic media is required")
        super().__init__(image, **kwargs)
        self.references = 0
        self.in_suite = False

    def _frame(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            frame = super()._frame(max(0, deadline - time.monotonic()))
            if not isinstance(frame, bytes):
                return frame
            if not self.in_suite or self.references >= 16:
                return frame
            fields = re.fullmatch(
                rb"case-([dtp])-([1-9][0-9]{0,2})-([1-9][0-9]{0,4})-([0-9]{1,5})-(time|expect|action|setup|test)",
                frame,
            )
            if not fields:
                return frame
            self.references += 1
            record(
                "failed-case",
                project={b"d": "desktop", b"t": "tablet", b"p": "phone"}[fields[1]],
                spec=int(fields[2]),
                line=int(fields[3]),
                step=int(fields[4]),
                kind=fields[5].decode("ascii"),
            )


def commands(workflow, lane, *, diagnostics=None):
    steps = workflow["jobs"][lane]["steps"]
    if (
        not steps[0].get("uses", "").startswith("actions/checkout@")
        or steps[0]["with"]["persist-credentials"] is not False
    ):
        raise ValueError("Review checkout")
    steps = iter(steps[1:])
    result = {}
    for stage, names in PHASES[lane].items():
        group = ["set -euo pipefail"]
        for name in names:
            step = next(steps)
            if (
                step.get("name") != name
                or "run" not in step
                or "$" + "{{" in step["run"]
                or step.get("env", {}) not in ({}, {"PANOPTES_TEST_RECOVERY": "1"})
            ):
                raise ValueError("Review the changed workflow and trial plan")
            if "if" in step and stage != "teardown":
                raise ValueError("Conditional step needs review")
            if diagnostics is not None:
                if name == "Check runner contracts and workflow files":
                    commands = step["run"].strip().splitlines()
                    if len(commands) != 3:
                        raise ValueError("Review runner checks")
                    diagnostics[stage].extend(
                        zip(
                            ("Controller tests", "ShellCheck", "actionlint"),
                            commands,
                            strict=True,
                        )
                    )
                else:
                    prefix = "export PANOPTES_TEST_RECOVERY=1\n" if step.get("env") else ""
                    diagnostics[stage].append((name, prefix + step["run"]))
            group.append("(")
            if step.get("env"):
                group.append("export PANOPTES_TEST_RECOVERY=1")
            group.extend((step["run"], ")"))
        result[stage] = "\n".join(group) + "\n"
    if next(steps, None):
        raise ValueError("Trial plan is incomplete")
    return result


def script_checks():
    # Preserve concurrency. Store the report and process status only in the VM.
    # Check known groups first, then every result and the original exit code.
    run_all = """status=0
pnpm exec vitest run --reporter=json --outputFile=.trial-cli.json || status=$?
echo "$status" > .trial-cli.status
test -s .trial-cli.json"""
    read = """python3 -I - <<'RESULT'
import json, pathlib, sys
data = json.loads(pathlib.Path(".trial-cli.json").read_bytes())
rows = data["testResults"]
if not isinstance(rows, list) or not rows:
    sys.exit(1)
"""
    steps = [("Collect CLI test results", run_all)]
    for label, names in [
        ("Paired process lifecycle", ("paired-process",)),
        ("Investigation clients", ("investigator", "investigator-recovery")),
        ("Command entry points", ("import-report", "release-check", "entrypoints")),
    ]:
        check = f"""names = {{name + ".test.ts" for name in {names!r}}}
selected = [row for row in rows if pathlib.Path(row["name"]).name in names]
if {{pathlib.Path(row["name"]).name for row in selected}} != names:
    sys.exit(1)
sys.exit(0 if all(row["status"] == "passed" for row in selected) else 1)
RESULT"""
        steps.append((label, read + check))
    complete = """ok = data["success"] is True and all(row["status"] == "passed" for row in rows)
sys.exit(0 if ok and pathlib.Path(".trial-cli.status").read_text().strip() == "0" else 1)
RESULT"""
    return [*steps, ("All CLI and manual tests", read + complete)]


def diagnose_plan(workflow, lane, phase, *, specs=(), project=None):
    # Keep the guest's fixed six-stage protocol. Rehearse prerequisites together,
    # then time individual steps. Labels always come from this reviewed file.
    parts = {name: [] for name in PHASES[lane]}
    commands(workflow, lane, diagnostics=parts)
    if phase in ("browser", "matrix"):
        if lane != "journeys" or len(specs) > 5 or (phase == "matrix" and specs):
            raise ValueError("Use the journeys job and select specs only for browser")
        if phase == "browser" and not (specs or project):
            raise ValueError("Choose browser specs or a project")
        if project not in (None, "desktop", "tablet", "phone"):
            raise ValueError("Unknown browser project")
        if any(
            not re.fullmatch(r"[a-z][a-z0-9-]{0,60}(?::[1-9][0-9]{0,4})?", s)
            for s in specs
        ) or len(set(specs)) != len(specs):
            raise ValueError("Use distinct spec names with an optional line number")
        [(label, command)] = parts["suites"]
        if not re.fullmatch(
            r"pnpm e2e --workers=[1-8](?: --fully-parallel)?", command.strip()
        ):
            raise ValueError("Review the browser command")
        if project:
            command = command.strip() + " --project=" + project
        if phase == "matrix":
            plan = commands(workflow, lane)
            plan["suites"] = (
                "set -euo pipefail\n"
                + command.strip()
                + " --reporter=/run/checkout/trial-report.mjs\n"
            )
            return {stage: (stage, body) for stage, body in plan.items()}
        parts["suites"] = [] if specs else [(f"{label} ({project})", command)]
        for spec in specs:
            name, colon, line = spec.partition(":")
            path = f"e2e/{name}.operations.spec.ts{colon}{line}"
            parts["suites"].append((f"{label} ({spec})", f"{command.strip()} {path}"))
        phase = "suites"
    elif project or specs:
        raise ValueError("Browser selections require --diagnose browser")
    if phase == "scripts":
        if lane != "verify":
            raise ValueError("CLI checks are in the verify job")
        parts["checks"] = script_checks()
        phase = "checks"
    if phase == "package":
        if lane != "verify":
            raise ValueError("Package checks are in the verify job")
        parts["checks"] = []
        build, recovery, boot = parts["suites"]
        up, _, smoke = boot[1].partition("\n")
        if up != "pnpm start" or not smoke:
            raise ValueError("Review packaged startup")
        parts["suites"] = [
            build,
            recovery,
            ("Build the Compose image", "docker compose build"),
            ("Start the packaged application", up),
            ("Check health and notices", smoke),
        ]
        phase = "suites"
    if phase == "controller":
        if lane != "verify":
            raise ValueError("Controller checks are in the verify job")
        prefix = "python3 -B -m unittest discover -s infra/actions -p 'test_*.py' -k "
        parts["setup"] = [
            (
                "Python modules",
                "cd infra/actions && python3 -B -c 'import yaml, test_pool'",
            )
        ] + [
            (group, prefix + group)
            for group in (
                "ImageTests",
                "RegistrationTests",
                "LifecycleTests",
                "TrialTests",
                "HostedTimingTests",
            )
        ]
        phase = "setup"
    if phase in ("static", "tests"):
        if lane != "verify":
            raise ValueError("Source checks are in the verify job")
        # The normal workflow is authoritative. These subsets only localize
        # failures without transferring any guest output, even on failure.
        parts["checks"] = (
            [
                ("Lint", "pnpm run lint:source ."),
                ("Format", "pnpm exec prettier --check ."),
                ("Types", "pnpm typecheck"),
                *parts["checks"][1:],
            ]
            if phase == "static"
            else [
                (
                    "Domain and site",
                    "pnpm --filter @panoptes/core --filter @panoptes/analytics --filter @panoptes/site run test",
                ),
                ("Database", "pnpm --filter @panoptes/db run test"),
                ("Operations", "pnpm --filter @panoptes/capabilities run test"),
                (
                    "API and worker",
                    "pnpm --filter @panoptes/api --filter @panoptes/worker run test",
                ),
                ("CLI and manuals", "pnpm exec vitest run"),
            ]
        )
        phase = "checks"
    tasks = []

    def script(body):
        return "set -euo pipefail\n" + "".join("(\n" + cmd + "\n)\n" for _, cmd in body)

    prior = []
    for name, rows in parts.items():
        if name == phase:
            if prior:
                tasks.append(("Prerequisites", script(prior)))
            tasks.extend((row[0], script([row])) for row in rows)
            break
        prior.extend(rows)
    else:
        raise ValueError("Unknown phase")
    if len(tasks) > len(parts):
        raise ValueError("Too many diagnostic steps")
    tasks.extend((None, "true\n") for _ in range(len(parts) - len(tasks)))
    return dict(zip(parts, tasks, strict=True))


def validate(archive, expected):
    if (
        not archive.is_file()
        or archive.is_symlink()
        or archive.stat().st_size > 128 * 1024**2
    ):
        raise ValueError("Expected a small Git source archive")
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError("Source archive digest mismatch")
    with tarfile.open(archive, "r:gz") as data:
        for item in data:
            filename = Path(item.name)
            if (
                filename.is_absolute()
                or ".." in filename.parts
                or not (item.isfile() or item.isdir())
            ):
                raise ValueError("Expected regular project files")
            if any(
                part in {".git", "node_modules", "backups", "test-results", ".npmrc"}
                for part in filename.parts
            ):
                raise ValueError("Disallowed build input")
            if (
                filename.name.startswith(".env") and filename.name != ".env.example"
            ) or filename.suffix in {".signin", ".private", ".key", ".pem"}:
                raise ValueError("Local configuration cannot be included")
        yml = data.extractfile(WORKFLOW)
        if yml is None or data.getmember(WORKFLOW).size > 100_000:
            raise ValueError("Missing verification workflow")
        return yaml.safe_load(yml.read())


def trial(candidate, source, digest, lane, diagnose=None, *, specs=(), project=None):
    check_root()
    image = image_path(candidate)
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="trial-") as tmp:
        root = Path(tmp)
        run("chgrp", GROUP, root)
        root.chmod(0o750)
        stage = root / "disc"
        stage.mkdir()
        archive = stage / "source.tgz"
        if (
            source.is_symlink()
            or not source.is_file()
            or source.stat().st_size > 128 * 1024**2
        ):
            raise ValueError("Expected a Git archive")
        shutil.copyfile(source, archive)
        workflow = validate(archive, digest)
        if (specs or project) and diagnose not in ("browser", "matrix"):
            raise ValueError("Browser selections require --diagnose browser")
        if diagnose:
            plan = diagnose_plan(workflow, lane, diagnose, specs=specs, project=project)
        else:
            plan = {
                name: (name, script)
                for name, script in commands(workflow, lane).items()
            }
        vm_type = VM
        if diagnose == "matrix":
            reporter = Path(__file__).with_name("trial-report.mjs")
            shutil.copyfile(reporter, stage / reporter.name)
            vm_type = BrowserTrial
        steps = {slot: script for slot, (_, script) in plan.items()}
        for step, script in steps.items():
            (stage / f"{lane}-{step}.sh").write_text(script)
        iso = root / "source.iso"
        run("genisoimage", "-quiet", "-o", iso, "-V", "trial", "-J", "-r", stage)
        run("chgrp", GROUP, iso)
        iso.chmod(0o440)
        record(
            "diagnosing" if diagnose else "local-build",
            lane=lane,
            digest=digest,
            image=image.name,
            phase=diagnose,
        )
        with vm_type(image, tag="local", trial_seed=iso, ttl=3600) as vm:
            started = vm.expect("ready", timeout=90)
            vm.send(("local-build\n" + lane + "\n").encode())
            vm.expect("trial-setup")
            before = time.monotonic()
            for label, next_label in zip(steps, [*list(steps)[1:], "ok"], strict=True):
                stage = plan[label][0]
                if isinstance(vm, BrowserTrial):
                    vm.in_suite = label == "suites"
                if stage:
                    record("trial", lane=lane, stage=stage)
                try:
                    now = vm.expect("trial-" + next_label, timeout=3000)
                    if isinstance(vm, BrowserTrial) and vm.references:
                        raise Failure("Browser cases failed")
                except Failure:
                    record("failed", lane=lane, stage=stage)
                    raise Failure(
                        f"Guest failed in {stage or 'finalization'}"
                    ) from None
                if stage:
                    record(
                        "passed",
                        lane=lane,
                        stage=stage,
                        duration_ms=round(1000 * (now - before)),
                    )
                before = now
            record(
                "diagnosed" if diagnose else "verified",
                lane=lane,
                wall_ms=round(1000 * (time.monotonic() - started)),
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("lane", choices=PHASES)
    parser.add_argument("--image", type=Path)
    parser.add_argument(
        "--diagnose",
        choices=[
            *PHASES["verify"],
            "controller",
            "static",
            "tests",
            "scripts",
            "browser",
            "matrix",
            "package",
        ],
    )
    parser.add_argument("--project", choices=["desktop", "tablet", "phone"])
    parser.add_argument(
        "--spec",
        action="append",
        default=[],
        help="Browser spec name or name:line. Repeat up to five times.",
    )
    options = parser.parse_args()
    trial(
        options.image,
        options.source,
        options.sha256,
        options.lane,
        options.diagnose,
        specs=options.spec,
        project=options.project,
    )
