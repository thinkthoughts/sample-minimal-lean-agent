#!/usr/bin/env python3
"""Registered mutants MO01-MO12 and MR01-MR10, and R2's M01-M08, against the tests that need no Lean."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from mutate_r2 import MUTANTS as R2

BASE = Path(__file__).resolve().parent
OBL = {
    "MO01": ('if not set(f["axioms"]) <= permitted:', "if False:"),
    "MO02": ('if f["statement_sha256"] != o["statement_sha256"]:', "if False:"),
    "MO03": ('elif kernel_reason(facts["kernel"]):', "elif False:"),
    "MO04": ('found.append(("FAIL", "MISSING"))', "pass"),
    "MO05": ('if f["kind"] != "theorem":', "if False:"),
    "MO06": ('if c is None or c["status"] == "ERROR":\n            return whole("BLOCKED", "BUILD_FAILED", b)',
             'if c is None or c["status"] == "ERROR":\n            continue'),
    "MO07": ('need(rows[-1] == {"r": "end", "records": len(rows) - 1} and sum(r["r"] == "end" for r in rows) == 1,', "need(True,"),
    "MO08": ('for s in ("FAIL", "TIMEOUT", "BLOCKED"):\n        if s in statuses:\n            return s\n    return "PASS" if statuses and set(statuses) == {"PASS"} else "BLOCKED"',
             'return "PASS" if "PASS" in statuses else (statuses or ["BLOCKED"])[0]'),
    "MO09": ('if affected(head["lean"]):', "if False:"),
    "MO10": ('need(inputs["candidate"] == tree(candidate),', "need(True,"),
    "MO11": ('need(result == finish(reg, inputs, commands, artifacts, out),', "need(True,"),
    "MO12": ('need(manifest_sha256 is None or sha(raw) == manifest_sha256,', "need(True,"),
}
RUN = {
    "MR01": ('if status != "PASS" or "isolated readonly source and loopback ready" not in log:', "if False:"),
    "MR02": ('if head.strip() != PIN or diff.strip():', "if False:"),
    "MR03": ('r.mark("A02",status,"default executable build")', 'r.mark("A02","PASS","default executable build")'),
    "MR04": ("status=worst(results)", "status=results[-1]"),
    "MR05": ('if cs=="PASS" and not checked_modules(log,mods): cs="BLOCKED"', "pass"),
    "MR06": ('outcome=worst([s if s!="PASS" or not warning_seen(l) else "FAIL" for s,l in results])', 'outcome="PASS"'),
    "MR07": ("reviewed=digest_bytes(canonical(hits))==SCAN_DIGEST", "reviewed=True"),
    "MR08": ('    if gates["A01"] != "PASS":\n        for g, s', "    if False:\n        for g, s"),
    "MR09": ('require(record("runner-inputs.json")==input_digests(),', "require(True,"),
    "MR10": ('require(gates["A01"]=="PASS" or "PASS" not in gates.values(),', "require(True,"),
}
TESTS = [sys.executable, "-B", "-m", "unittest", "test_runner", "test_r2", "test_r3", "test_obligations"]
SETS = [("obligations/obligations.py", OBL), ("runner.py", RUN), ("runner.py", R2)]


def main():
    titles = {m["id"]: m["change"] for m in json.loads((BASE / "r3" / "controls.json").read_text())["mutants"]}
    assert set(titles) == set(OBL) | set(RUN)
    if subprocess.run(TESTS, cwd=BASE, capture_output=True).returncode:
        print("the unmodified tests fail, so mutants would show nothing")
        return 2
    rows = []
    for file, mutants in SETS:
        source = (BASE / file).read_text()
        for name, (old, new) in mutants.items():
            assert source.count(old) == 1, f"{name}: target found {source.count(old)} times"
            with tempfile.TemporaryDirectory() as tmp:
                # Tests read the baseline commit from the repository, so the copy is a clone with this tree in it.
                repo = Path(tmp) / "repo"
                subprocess.run(["git", "clone", "-q", "--no-checkout", str(BASE.parent), str(repo)], check=True)
                shutil.copytree(BASE, repo / "rlt", ignore=shutil.ignore_patterns("__pycache__", "evidence"))
                (repo / "rlt" / file).write_text(source.replace(old, new))
                p = subprocess.run(TESTS, cwd=repo / "rlt", capture_output=True, text=True, env=dict(os.environ))
            tail = p.stderr.strip().splitlines()[-1]
            failures = re.search(r"failures=(\d+)", tail)
            # A mutant that only breaks the program is no evidence for a test.
            caught = p.returncode != 0 and failures is not None
            tests = sorted(set(re.findall(r"^FAIL: (\w+)", p.stderr, re.M)))
            rows.append({"id": name, "change": titles.get(name, name), "caught": caught, "tests": tests, "summary": tail})
            print(name, "CAUGHT  " if caught else "SURVIVED OR INVALID", tail, flush=True)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text("".join(json.dumps(r) + "\n" for r in rows))
    print(f"{sum(r['caught'] for r in rows)}/{len(rows)} caught")
    return 0 if all(r["caught"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
