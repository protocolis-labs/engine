"""Recompute the README table from the published outcomes.csv. No new runs."""
import csv
from pathlib import Path
import sys

if len(sys.argv) != 2:
    raise SystemExit("Usage: python3 examples/matched.py path/to/outcomes.csv")

systems = {}
with Path(sys.argv[1]).open(encoding="utf-8", newline="") as source:
    for row in csv.DictReader(source):
        if row["task_set"] != "long" or row["category"] != "Tools":
            continue
        key = (row["task_id"], row["model"])
        runs = systems.setdefault(row["system"], {})
        if key in runs or row["judged_complete"] not in ("yes", "no"):
            raise SystemExit(f"Ambiguous outcome for {row['system']} on {key}")
        runs[key] = row["judged_complete"] == "yes"

if not systems:
    raise SystemExit("No long tasks in the Tools category")
shared = set.intersection(*(set(runs) for runs in systems.values()))
if not shared:
    raise SystemExit("No task and model combinations shared by every system")
for system, runs in systems.items():
    print(f"{system:<26} {sum(runs[key] for key in shared)}/{len(shared)}")
