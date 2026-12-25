#!/usr/bin/env python3
"""Independent replay of the R3 candidate, gate R3-05. Run as an ordinary user, from a fresh clone.

  python3 -B rlt/r3/accept.py --commit <40 hex> --lean431 DIR --lean4371 DIR --out <new directory> --reviewer NAME

Every step runs, also after a failure. Exit 0 only if every step holds. This is a replay, never an acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

RLT = Path(__file__).resolve().parents[1]
REPO = RLT.parent


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for n in ("commit", "lean431", "lean4371", "out", "reviewer"):
        p.add_argument("--" + n, required=True)
    a = p.parse_args()
    out = Path(a.out).resolve()
    out.mkdir(parents=True)
    rows, py = [], [sys.executable, "-B"]

    def step(name, ok, detail=""):
        rows.append({"step": name, "ok": bool(ok), "detail": detail})
        print("ok  " if ok else "FAIL", name, detail, flush=True)

    def run(name, cmd, cwd=RLT):
        with (out / f"{name}.log").open("w") as log:
            code = subprocess.run([str(c) for c in cmd], cwd=cwd, stdout=log, stderr=subprocess.STDOUT).returncode
        step(name, code == 0, f"exit {code}")
        return code == 0

    git = lambda *x: subprocess.run(["git", "-C", str(REPO), *x], capture_output=True, text=True).stdout.strip()
    step("ordinary user", os.geteuid() != 0)
    step("pinned commit", git("rev-parse", "HEAD") == a.commit, git("rev-parse", "HEAD"))
    step("clean checkout", not git("status", "--porcelain"))
    missing = [t for t in ("bwrap", "rg", "fd", "aws", "curl", "tar", "git") if not shutil.which(t)]
    step("prerequisites", not missing, "missing: " + ", ".join(missing) if missing else "")
    # Limits of about 8 GB for both toolchains lie outside this check. It covers the run itself.
    step("2 GB free", shutil.disk_usage(out).free > 2e9)
    run("tests", py + ["-m", "unittest", "test_runner", "test_r2", "test_r3", "test_obligations"])
    run("mutants", py + ["mutate_r3.py", out / "mutants.jsonl"])
    run("controls", py + ["obligations/controls.py", "--toolchain", a.lean4371, "--affected", a.lean431, "--out", out / "controls"])
    run("baseline", py + ["runner.py", "run", "--source", REPO, "--toolchain", a.lean431, "--out", out / "baseline", "--reviewer", a.reviewer])
    run("baseline-verify", py + ["runner.py", "verify", out / "baseline", "--require-gates"])
    expected = {c["id"]: c for c in json.loads((RLT / "r3" / "controls.json").read_text())["controls"]
                if c["area"] in {"proof", "evidence", "registration"}}
    path = out / "controls" / "results.jsonl"
    got = {r["id"]: r for r in map(json.loads, path.read_text().splitlines())} if path.is_file() else {}
    step("every registered control ran", set(got) == set(expected), f"{len(got)} of {len(expected)}")
    step("outcomes equal the registration", got and all(
        r["observed"] == expected[i]["expected"] and expected[i].get("reason") in (None, *r["reasons"]) for i, r in got.items()))
    (out / "summary.json").write_text(json.dumps({"commit": a.commit, "reviewer_label": a.reviewer, "platform": platform.platform(),
                                                  "python": platform.python_version(), "steps": rows, "acceptance": "not decided here"}, indent=1) + "\n")
    lines = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(out).as_posix()}\n"
             for f in sorted(out.rglob("*")) if f.is_file()]
    (out / "SHA256SUMS").write_text("".join(lines))
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} steps hold")
    print("SHA256SUMS", hashlib.sha256((out / "SHA256SUMS").read_bytes()).hexdigest())
    return 0 if all(r["ok"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
