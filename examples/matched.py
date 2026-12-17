"""Recompute the README table from the published outcomes.csv. No new runs."""
import csv
from pathlib import Path
import sys

args = sys.argv[1:]
options = {"--category": "Tools", "--size": None}
paths = []
while args:
    word = args.pop(0)
    if word in options and args:
        options[word] = args.pop(0)
    elif not word.startswith("--"):
        paths.append(word)
    else:
        raise SystemExit("Usage: python3 examples/matched.py path/to/outcomes.csv [--category Tools|Agents] [--size small|strong|frontier]")
if len(paths) != 1:
    raise SystemExit("Usage: python3 examples/matched.py path/to/outcomes.csv [--category Tools|Agents] [--size small|strong|frontier]")
category, size = options["--category"], options["--size"]

systems = {}
with Path(paths[0]).open(encoding="utf-8", newline="") as source:
    for row in csv.DictReader(source):
        if row["task_set"] != "long" or row["category"] != category or (size and row["model_size"] != size):
            continue
        key = (row["task_id"], row["model"])
        runs = systems.setdefault(row["system"], {})
        if key in runs or row["judged_complete"] not in ("yes", "no"):
            raise SystemExit(f"Ambiguous outcome for {row['system']} on {key}")
        runs[key] = row["judged_complete"] == "yes"

if not systems:
    raise SystemExit(f"No long tasks in the {category} category")
shared = set.intersection(*(set(runs) for runs in systems.values()))
if not shared:
    raise SystemExit("No task and model combinations shared by every system")
for system, runs in systems.items():
    print(f"{system:<26} {sum(runs[key] for key in shared)}/{len(shared)}")
