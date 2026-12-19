#!/usr/bin/env python3
"""Read consecutive host measurements. Only like-for-like timing fields are summarized."""

import argparse
import json
import math
from pathlib import Path


def report(lines):
    series = []
    pending = False
    image = None
    fields = {
        "ready",
        "toolchain",
        "tools",
        "project-tools",
        "dependencies",
        "browser",
        "database",
        "network",
        "dispose",
        "total",
    }
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        event = row["event"]
        if event == "begin":
            if (
                pending
                or row["iteration"] != 1 + len(series)
                or row["cpus"] != 4
                or row["memory_mib"] != 14336
            ):
                raise ValueError("Incomplete or mixed trial series")
            pending = True
        elif event == "benchmark":
            if (
                not pending
                or row["iteration"] != 1 + len(series)
                or (image and image != row["image"])
            ):
                raise ValueError("Incomplete or mixed trial series")
            if set(row["ms"]) != fields or any(
                type(v) is not int or v < 0 for v in row["ms"].values()
            ):
                raise ValueError("Incomplete timing data")
            image = row["image"]
            series.append(row["ms"])
            pending = False
        elif event != "step" or not pending:
            raise ValueError("Failed or unexpected event")
    if pending or not series:
        raise ValueError("No complete result")
    summary = {}
    for field in sorted(fields):
        durations = sorted(row[field] for row in series)
        summary[field] = {
            f"p{p}": durations[math.ceil(len(durations) * p / 100) - 1]
            for p in (50, 95)
        }
    return {"image": image, "trials": len(series), "cpus": 4, "milliseconds": summary}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    print(json.dumps(report(args.results.read_text().splitlines()), indent=2))
