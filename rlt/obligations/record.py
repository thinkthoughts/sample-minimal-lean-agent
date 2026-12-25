#!/usr/bin/env python3
"""record.py <controls output> <file>: keep the raw records of the proof controls for tests that need no Lean."""
import gzip
import json
from pathlib import Path
import sys

out, target = Path(sys.argv[1]), Path(sys.argv[2])
rows = []
for line in (out / "results.jsonl").read_text().splitlines():
    r = json.loads(line)
    d = out / r["id"]
    if r["id"][0] in "PN":
        read = lambda n: json.loads((d / n).read_text())
        facts = d / "check.out"
        rows.append({"id": r["id"], "title": r["title"], "expected": r["expected"], "expected_reason": r["expected_reason"],
                     "registration": read("registration.json"), "inputs": read("inputs.json"), "commands": read("commands.json"),
                     "artifacts": read("artifacts.json"), "facts": facts.read_text() if facts.exists() else "",
                     "files": {p.name: p.read_text(errors="replace") for p in sorted(d.iterdir())
                               if r["id"] in {"P01", "N01"}}})
pack = {"format": "rlt-pi/recorded-controls/1", "controls": rows}
target.write_bytes(gzip.compress(json.dumps(pack, sort_keys=True).encode(), 9, mtime=0))
print(len(rows), "controls recorded")
