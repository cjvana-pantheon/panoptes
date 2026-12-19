#!/usr/bin/env python3
"""Measure one GitHub workflow attempt from its jobs response on stdin."""

import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import yaml
from pool import LABELS, REPO


def require(condition):
    if not condition:
        raise ValueError("Incomplete or mismatched attempt")


def timestamp(value):
    require(isinstance(value, str))
    date = datetime.fromisoformat(value)
    require(date.tzinfo == UTC and date.microsecond == 0)
    return int(date.timestamp())


def interval(item):
    require(item["status"] == "completed" and item["conclusion"] == "success")
    start, end = timestamp(item["started_at"]), timestamp(item["completed_at"])
    require(start <= end)
    return start, end


def report(data):
    """Use wall-clock differences. Parallel jobs and rounded steps must not be summed."""
    path = Path(__file__).resolve().parents[2] / ".github/workflows/verify.yml"
    workflow = yaml.safe_load(path.read_text())
    jobs = data["jobs"]
    require(data["total_count"] == len(jobs) == len(workflow["jobs"]) == 2)
    require(
        all(
            isinstance(job, dict) and type(job["id"]) is int and job["id"] > 0
            for job in jobs
        )
    )
    require(len({j["id"] for j in jobs}) == len({j["runner_name"] for j in jobs}) == 2)
    first = jobs[0]
    run, attempt, sha = first["run_id"], first["run_attempt"], first["head_sha"]
    require(all(type(v) is int and v > 0 for v in (run, attempt)))
    require(isinstance(sha, str) and re.fullmatch("[a-f0-9]{40}", sha))
    result = {"run": run, "attempt": attempt, "commit": sha}
    created, started, finished = [], [], []
    for lane, source in workflow["jobs"].items():
        [job] = [j for j in jobs if j["name"] == source["name"]]
        require(
            (job["run_id"], job["run_attempt"], job["head_sha"]) == (run, attempt, sha)
        )
        require(job["run_url"] == f"https://api.github.com/{REPO}/actions/runs/{run}")
        require(job["workflow_name"] == workflow["name"])
        require(re.fullmatch("evs-ci-[ab]-[a-f0-9]{12}", job["runner_name"]))
        require(sorted(job["labels"]) == sorted(LABELS["ci-a"]))
        begin = timestamp(job["created_at"])
        start, end = interval(job)
        require(begin <= start)
        created.append(begin)
        started.append(start)
        finished.append(end)

        durations = {}
        ready = None
        previous = start
        for name in ["Set up job", *(s["name"] for s in source["steps"])]:
            [step] = [s for s in job["steps"] if s["name"] == name]
            left, right = interval(step)
            require(previous <= left <= right <= end)
            previous = right
            durations[name] = right - left
            if name == "Prepare Node and pnpm":
                ready = right
        require(ready is not None)
        result[lane] = {
            "created_to_start_s": start - begin,
            "created_through_tools_s": ready - begin,
            "run_s": end - start,
            "step_s": durations,
        }
    result["first_job_created_to_both_complete_s"] = max(finished) - min(created)
    result["overlap_s"] = max(0, min(finished) - max(started))
    return result


if __name__ == "__main__":
    try:
        result = report(json.load(sys.stdin))
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        print(
            "Expected both successful jobs from one private verification attempt.",
            file=sys.stderr,
        )
        sys.exit(2)
    print(json.dumps(result, indent=2))
