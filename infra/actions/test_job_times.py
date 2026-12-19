"""Run the read-only timing command against realistic fictional job metadata."""

import json
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
WORKFLOW = yaml.safe_load(
    (HERE.parents[1] / ".github/workflows/verify.yml").read_text()
)


def example():
    def at(second):
        return f"2026-01-01T00:00:{second:02d}Z"

    def job(pos, source, start, end):
        steps = ["Set up job"] + [s["name"] for s in source["steps"]]
        return {
            "id": 101 + pos,
            "run_id": 420,
            "run_attempt": 2,
            "run_url": "https://api.github.com/repos/eventools-io/panoptes/actions/runs/420",
            "head_sha": "f" * 40,
            "workflow_name": WORKFLOW["name"],
            "name": source["name"],
            "labels": source["runs-on"],
            "runner_name": f"evs-ci-a-{pos:012x}",
            "status": "completed",
            "conclusion": "success",
            "created_at": at(pos),
            "started_at": at(start),
            "completed_at": at(end),
            "steps": [
                {
                    "name": name,
                    "status": "completed",
                    "conclusion": "success",
                    "started_at": at(start + i),
                    "completed_at": at(start + i + int(i != 2)),
                }
                for i, name in enumerate(steps)
            ],
        }

    return {
        "total_count": 2,
        "jobs": [
            job(1, WORKFLOW["jobs"]["verify"], 5, 29),
            job(2, WORKFLOW["jobs"]["journeys"], 7, 45),
        ],
    }


def run_cli(data):
    return subprocess.run(
        [sys.executable, "-B", str(HERE / "job_times.py")],
        check=False,
        input=data,
        capture_output=True,
        text=True,
        timeout=10,
    )


class HostedTimingTests(unittest.TestCase):
    def test_complete_attempt_with_overlap(self):
        sample = example()
        sample["jobs"].reverse()
        result = run_cli(json.dumps(sample))
        self.assertEqual(result.returncode, 0, result.stderr)
        times = json.loads(result.stdout)
        self.assertEqual(times["commit"], "f" * 40)
        self.assertEqual(times["attempt"], 2)
        self.assertEqual(times["first_job_created_to_both_complete_s"], 44)
        self.assertEqual(times["overlap_s"], 22)
        self.assertEqual(times["verify"]["created_to_start_s"], 4)
        self.assertEqual(times["verify"]["created_through_tools_s"], 6)
        self.assertEqual(times["verify"]["step_s"]["Check out repository"], 1)
        self.assertEqual(times["verify"]["step_s"]["Prepare Node and pnpm"], 0)
        self.assertEqual(times["journeys"]["run_s"], 38)
        self.assertNotIn("evs-ci-a-", result.stdout)

    def test_reject_incomplete_or_mixed_runs_without_echoing_source(self):
        from job_times import report

        sample = example()
        for field, value in [
            ("id", sample["jobs"][1]["id"]),
            ("id", None),
            ("run_attempt", 1),
            ("run_id", 99),
            ("head_sha", "e" * 40),
            ("run_url", "other"),
            ("workflow_name", "other"),
            ("status", "in_progress"),
            ("name", "unknown"),
            ("runner_name", "evs-ci-a-000000000002"),
            ("runner_name", "evs-dependencies-abcd12345678"),
            ("labels", ["self-hosted"]),
            ("conclusion", "cancelled"),
            ("created_at", None),
            ("created_at", "2026-01-01T00:00:06Z"),
            ("steps", []),
        ]:
            data = deepcopy(sample)
            data["jobs"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                report(data)
        for field, value in [
            ("name", "unexpected"),
            ("conclusion", "skipped"),
            ("started_at", "2026-01-01T00:00:20Z"),
            ("started_at", "2026-01-01T00:00:01Z"),
            ("completed_at", "2026-01-01T00:00:50Z"),
        ]:
            data = deepcopy(sample)
            data["jobs"][1]["steps"][2][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                report(data)
        sample["jobs"][1]["steps"].append(sample["jobs"][1]["steps"][1])
        with self.assertRaises(ValueError):
            report(sample)
        for payload in [
            "unreadable fixture",
            "{}",
            '{"jobs":[]}',
            '{"total_count":2,"jobs":[null,{}]}',
            json.dumps(sample),
        ]:
            result = run_cli(payload)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(
                result.stderr,
                "Expected both successful jobs from one private verification attempt.\n",
            )

    def test_serial_jobs_have_zero_overlap(self):
        from job_times import report

        data = example()
        job = data["jobs"][1]
        for record in [job, *job["steps"]]:
            for key in ("started_at", "completed_at"):
                record[key] = record[key].replace("00:00:", "00:01:")
        self.assertEqual(report(data)["overlap_s"], 0)
