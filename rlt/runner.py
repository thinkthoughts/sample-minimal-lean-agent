#!/usr/bin/env python3
"""RLT-PI-001A developer/reviewer runner (Linux, Python >=3.10)."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

PIN = "642ebb3282f7edf9b2e52e40a557e1824af61006"
ALLOW = {"propext", "Classical.choice", "Quot.sound"}
GATES = {f"A{i:02}": "PENDING" for i in range(1, 8)}
GROUPS = (
    "loop basics", "tool errors", "truncated tool calls", "error stops run",
    "terminate and hooks", "parallel ordering", "steering and follow-ups",
    "tool declarations", "validation", "Bedrock auth", "Bedrock request", "Bedrock response",
    "read", "bash", "edit and write", "grep, find, ls", "credentials", "pinned rg and fd",
    "catalog overlay", "terminal text", "system prompt", "Chat Completions", "Responses",
    "Anthropic Messages", "Gemini", "CLI over HTTP", "sessions", "compaction",
    "skills, templates, settings, models", "agent session", "abort after compaction",
    "compaction guards", "a run and a compaction on two threads", "user bash during a run",
    "system prompt after compaction", "extensions", "RPC mode", "tool result pairing",
    "system section order", "tail truncation", "sessions of colliding directories",
)
MODULES = {"LeanAgentProofs." + x for x in (
    "Compaction", "Transcript", "Session", "Truncation", "Providers",
    "ToolCalls", "Bedrock", "SystemSnapshot",
)}

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for buf in iter(lambda: f.read(1024*1024), b""):
            h.update(buf)
    return h.hexdigest()

def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

def parse_inventory(log):
    rows = {}
    for line in log.splitlines():
        if not line.startswith("RLT_DECL\t"):
            continue
        prefix, module, kind, name, axes = line.split("\t")
        if name in rows or kind not in {"theorem", "axiom", "definition", "opaque", "other"}:
            raise ValueError("duplicate or unrecognized declaration")
        rows[name] = {"module": module, "kind": kind,
                      "axioms": sorted(filter(None, axes.split(",")))}
    if not MODULES <= {r["module"] for r in rows.values() if r["kind"] == "theorem"}:
        raise ValueError("missing a required theorem module")
    return rows

def parse_axioms(log):
    rows = {}
    lines = iter(log.splitlines())
    header = re.compile(r"'([^'\r\n]+)' (does not depend on any axioms|depends on axioms:)(.*)$")
    for line in lines:
        match = header.search(line)
        if not match:
            continue
        name, verb, tail = match.groups()
        if name in rows:
            raise ValueError("duplicate upstream axiom row")
        if verb == "does not depend on any axioms":
            if tail.strip():
                raise ValueError(f"malformed axiom record: {name}")
            rows[name] = []
            continue

        record = tail.strip()
        if not record.startswith("["):
            raise ValueError(f"malformed axiom list: {name}")
        while "]" not in record:
            continuation = next(lines, None)
            if (continuation is None or not continuation.startswith((" ", "\t"))
                    or header.search(continuation)):
                raise ValueError(f"incomplete axiom record: {name}")
            record += " " + continuation.strip()
        if not re.fullmatch(r"\[[^\[\]]*\]", record):
            raise ValueError(f"malformed axiom list: {name}")
        body = record[1:-1].strip()
        axes = [x.strip() for x in body.split(",")] if body else []
        if any(not x or any(c.isspace() for c in x) for x in axes) or len(axes) != len(set(axes)):
            raise ValueError(f"malformed axiom entries: {name}")
        rows[name] = sorted(axes)
    if not rows:
        raise ValueError("no upstream axiom results")
    return rows

def reconcile_axioms(source, upstream, inventory):
    expected = re.findall(r"(?m)^#print axioms\s+(\S+)\s*$", source)
    if not expected or len(expected) != len(set(expected)) or set(expected) != set(upstream):
        raise ValueError("upstream audit declarations and output disagree")
    if any(n not in inventory or inventory[n]["axioms"] != axs
           or inventory[n]["kind"] != "theorem" for n, axs in upstream.items()):
        raise ValueError("upstream and independent inventory disagree")
    violations = {n: r for n, r in inventory.items()
                  if r["kind"] == "axiom" or set(r["axioms"]) - ALLOW}
    return {"listed": len(upstream),
            "unlisted_theorems": sorted(n for n, r in inventory.items()
                                        if r["kind"] == "theorem" and n not in upstream),
            "declarations": len(inventory),
            "theorems": sum(r["kind"] == "theorem" for r in inventory.values()),
            "violations": violations}

def check_groups(log):
    passes = re.findall(r"(?m)^PASS (.+)$", log)
    failures = re.findall(r"(?m)^FAIL (.+)$", log)
    summaries = re.findall(r"(?m)^(\d+)/(\d+) test groups passed$", log)
    return {"passed": passes, "failed": failures, "summaries": summaries,
            "ok": passes == list(GROUPS) and not failures and summaries == [("41", "41")]}

def seal(out):
    names = sorted(p.name for p in out.iterdir() if p.name != "manifest.json")
    if any(not stat.S_ISREG((out / n).lstat().st_mode) for n in names):
        raise ValueError("nonregular artifact")
    dump(out / "manifest.json", {n: sha(out / n) for n in names})
    verify(out)

def verify(out):
    mpath = out / "manifest.json"
    if not stat.S_ISREG(mpath.lstat().st_mode):
        raise ValueError("manifest is not a regular file")
    def unique(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError("duplicate manifest member")
            result[k] = v
        return result
    m = json.loads(mpath.read_text(), object_pairs_hook=unique)
    if not isinstance(m, dict) or not m or "manifest.json" in m:
        raise ValueError("invalid manifest")
    actual = {p.name for p in out.iterdir()} - {"manifest.json"}
    if actual != set(m):
        raise ValueError("artifact set mismatch")
    for n, digest in m.items():
        if Path(n).name != n or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid manifest entry")
        p = out / n
        if not stat.S_ISREG(p.lstat().st_mode) or sha(p) != digest:
            raise ValueError(f"artifact integrity mismatch: {n}")

class Run:
    def __init__(self, out, reviewer, timeout):
        self.out, self.timeout = out, timeout
        self.gates = GATES.copy()
        self.notes = {}
        self.commands = []
        self.reviewer = reviewer
        self.sandbox = []
        self.cwd = None

    def mark(self, gate, status, note):
        self.gates[gate] = status
        self.notes[gate] = note
        print(f"{gate} {status}: {note}", flush=True)

    def command(self, label, argv, *, isolated=False):
        cmd = self.sandbox + ["--"] + argv if isolated else argv
        start = time.monotonic()
        logfile = self.out / f"{label}.log"
        status, code = "FAIL", None
        with logfile.open("wb") as log:
            try:
                p = subprocess.run(cmd, cwd=self.cwd, stdout=log, stderr=subprocess.STDOUT,
                                   timeout=self.timeout, env={"PATH": "/usr/local/bin:/usr/bin:/bin",
                                   "HOME": "/nonexistent", "LANG": "C.UTF-8",
                                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"})
                code = p.returncode
                status = "PASS" if code == 0 else "FAIL"
            except subprocess.TimeoutExpired:
                status = "TIMEOUT"
            except OSError as e:
                log.write(str(e).encode())
                status = "BLOCKED"
        self.commands.append({"label": label, "argv": cmd, "status": status,
                              "returncode": code, "seconds": round(time.monotonic()-start, 3)})
        return status, logfile.read_text(errors="replace")

    def finish(self):
        dump(self.out / "commands.json", self.commands)
        dump(self.out / "report.json", {"baseline": PIN, "reviewer_label": self.reviewer,
             "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "gates": self.gates, "notes": self.notes,
             "accepted": False, "disclaimer": "A06 manual correspondence review and A07 separate reviewer acceptance are outstanding. Manifest integrity alone is not verification."})
        seal(self.out)

def replay(r, source, toolchain):
    if os.geteuid() == 0:
        r.mark("A01", "BLOCKED", "non-root execution required")
        return
    if not shutil.which("bwrap") or not all((toolchain / "bin" / name).is_file()
                                            for name in ("lean", "lake", "leanc")):
        r.mark("A01", "BLOCKED", "bubblewrap and provisioned Lean distribution required")
        return
    with tempfile.TemporaryDirectory(prefix="rlt-pi-source-") as tmp:
        src = Path(tmp) / "source"
        result, _ = r.command("clone", ["git", "clone", "--no-local", "--no-hardlinks",
                                        "--no-checkout", str(source), str(src)])
        if result != "PASS":
            r.mark("A01", result, "fresh local clone failed"); return
        r.cwd = src
        result, _ = r.command("checkout", ["git", "checkout", "--detach", PIN])
        if result != "PASS":
            r.mark("A01", result, "frozen checkout failed"); return
        result, head = r.command("head", ["git", "rev-parse", "HEAD"])
        clean, diff = r.command("clean", ["git", "status", "--porcelain"])
        if result != "PASS" or head.strip() != PIN or clean != "PASS" or diff.strip() or (src / ".lake").exists():
            r.mark("A01", "FAIL", "source pin or clean checkout mismatch"); return
        if (src / "lean-toolchain").read_text().strip() != "leanprover/lean4:v4.31.0":
            r.mark("A01", "FAIL", "unexpected toolchain pin"); return
        r.command("machine", ["uname", "-a"])
        r.command("tree", ["git", "ls-tree", "-r", PIN])
        dump(r.out / "toolchain.json", {n: sha(toolchain / "bin" / n)
                                       for n in ("lean", "lake", "leanc")})
        dump(r.out / "runner-inputs.json", {n: sha(Path(__file__).with_name(n))
                                            for n in ("runner.py", "Inventory.lean")})
        r.sandbox = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
                     "--clearenv", "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev",
                     "--tmpfs", "/tmp", "--dir", "/home", "--dir", "/home/runner", "--dir", "/etc",
                     "--bind", str(src), "/src", "--ro-bind", str(toolchain), "/toolchain",
                     "--chdir", "/src", "--setenv", "PATH", "/toolchain/bin:/usr/local/bin:/usr/bin:/bin",
                     "--setenv", "HOME", "/home/runner", "--setenv", "LANG", "C.UTF-8",
                     "--setenv", "TMPDIR", "/tmp", "--setenv", "LEAN_AGENT_OFFLINE", "1",
                     "--setenv", "GIT_CONFIG_NOSYSTEM", "1"]
        for lib in ("/bin", "/sbin", "/lib", "/lib64"):
            p = Path(lib)
            if p.is_symlink():
                r.sandbox += ["--symlink", os.readlink(p), lib]
            elif p.exists():
                r.sandbox += ["--ro-bind", lib, lib]
        for f in ("/etc/ld.so.cache",):
            if Path(f).is_file():
                r.sandbox += ["--ro-bind", f, f]
        preflight = ("import os,socket; assert os.environ['HOME']=='/home/runner'; "
                     "assert set(n for _,n in socket.if_nameindex())=={'lo'}; "
                     "s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); "
                     "assert os.geteuid()!=0; print('isolated loopback ready')")
        result, _ = r.command("isolation", ["/usr/bin/python3", "-c", preflight], isolated=True)
        if result != "PASS":
            r.mark("A01", "BLOCKED" if result == "FAIL" else result, "namespace or loopback preflight failed"); return
        result, version = r.command("lean-version", ["lean", "--version"], isolated=True)
        if result != "PASS" or not re.search(r"\bversion 4\.31\.0\b", version):
            r.mark("A01", "BLOCKED" if result != "PASS" else "FAIL", "Lean version mismatch/unavailable"); return
        r.mark("A01", "PASS", "frozen source, clean build directory and isolated loopback preflight")
        result, _ = r.command("build-executable", ["lake", "build"], isolated=True)
        binary = src / ".lake/build/bin/lean-agent"
        if result == "PASS" and not binary.is_file():
            result = "FAIL"
        if result == "PASS":
            dump(r.out / "binary.json", {"lean-agent": sha(binary)})
        r.mark("A02", result, "default executable build")
        result, prooflog = r.command("build-proofs", ["lake", "build", "LeanAgentProofs"], isolated=True)
        if result == "PASS" and re.search(r"\bdeclaration uses 'sorry'\b", prooflog):
            result = "FAIL"
        r.mark("A03", result, "proof build; axiom and declaration inventory separately required")
        if result == "PASS":
            shutil.copyfile(Path(__file__).with_name("Inventory.lean"), src / "RLTInventory.lean")
            i_status, inv = r.command("inventory", ["lake", "env", "lean", "RLTInventory.lean"], isolated=True)
            a_status, axioms = r.command("upstream-axioms", ["lake", "env", "lean", "proofs/Axioms.lean"], isolated=True)
            # Textual scan is a diagnostic; axiom reconciliation is decisive for imported declarations.
            suspect = re.compile(r"\b(?:sorry|admit|native_decide)\b")
            hits = []
            for p in sorted((src / "proofs").rglob("*.lean")):
                for idx, line in enumerate(p.read_text().splitlines(), 1):
                    if suspect.search(line):
                        hits.append({"path":str(p.relative_to(src)), "line":idx, "text":line})
            dump(r.out / "source-scan.json", hits)
            if i_status != "PASS" or a_status != "PASS":
                r.mark("A04", "TIMEOUT" if "TIMEOUT" in (i_status, a_status) else "FAIL",
                       "one or both axiom commands unsuccessful")
            else:
                try:
                    rows = parse_inventory(inv)
                    dump(r.out / "declarations.json", rows)
                    rec = reconcile_axioms((src / "proofs/Axioms.lean").read_text(),
                                           parse_axioms(axioms), rows)
                    dump(r.out / "axiom-reconciliation.json", rec)
                    r.mark("A04", "FAIL" if rec["violations"] else ("PENDING" if hits else "PASS"),
                           "upstream audit reconciled with imported proof-module declarations; review scan separately")
                except ValueError as e:
                    r.mark("A04", "FAIL", str(e))
        if r.gates["A02"] == "PASS":
            result, log = r.command("tests", ["lake", "test"], isolated=True)
            checked = check_groups(log)
            dump(r.out / "test-groups.json", checked)
            r.mark("A05", result if result != "PASS" else ("PASS" if checked["ok"] else "FAIL"),
                   "registered 41 test groups with individual output")
        result, diff = r.command("tracked-source-check", ["git", "diff", "--exit-code", PIN, "--"])
        if result != "PASS" or diff.strip():
            r.mark("A01", "FAIL", "tracked baseline content changed during replay")
        shutil.copyfile(src / "proofs/README.md", r.out / "upstream-proof-scope.md")
        r.mark("A06", "PENDING", "manual correspondence matrix required; upstream scope copied as source")
        r.mark("A07", "PENDING", "sealing developer run only; separate reviewer and reconciliation required")
        r.cwd = None

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("run")
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--toolchain", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--reviewer", required=True)
    p.add_argument("--timeout", type=int, default=1800)
    v = sub.add_parser("verify")
    v.add_argument("out", type=Path)
    args = parser.parse_args()
    if args.action == "verify":
        verify(args.out)
        print("Manifest integrity PASS (not evidence validity or independent acceptance)")
        return 0
    if args.timeout <= 0:
        parser.error("timeout must be positive")
    args.out.mkdir(mode=0o700, parents=False, exist_ok=False)
    r = Run(args.out.resolve(), args.reviewer, args.timeout)
    try:
        replay(r, args.source.resolve(), args.toolchain.resolve())
    except Exception as exc:
        r.mark("A01", "FAIL", f"runner exception: {type(exc).__name__}: {exc}")
    finally:
        r.finish()
    return 0 if all(r.gates[f"A{i:02}"] == "PASS" for i in range(1,6)) else 1

if __name__ == "__main__":
    sys.exit(main())
