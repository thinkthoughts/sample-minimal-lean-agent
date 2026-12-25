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

sys.path.insert(0, str(Path(__file__).resolve().parent / "obligations"))
import obligations  # noqa: E402  the structural audit shares its record reader

PIN = "642ebb3282f7edf9b2e52e40a557e1824af61006"
SCHEMA = "rlt-pi-001a-r3"
TREE_COUNT = 14620
SOURCE_TREE_DIGEST = "254bbce54b5265f622060aedf71dafc76da2f870ec1acae41987d38651fe990c"
TOOLCHAIN_DIGEST = "08c2184bceded5e4b8403061e5156a48b40af7cd4c1da1b0d01aac5d9a947b5d"
RELEASE_OBSERVED = "07a633cc8d9151cbc08825ea4cdda50d4b02a2c9cb852c0131b13046f49cad7f"
INVENTORY_DIGEST = "43fac4b24c4e724caa9daa2dddea8057794e1727ebd503767ffb0f728907e1f3"
STATEMENTS_DIGEST = "e712e591b87db288d654219e852184e8194342fc4d520c4b9e42e6ade1367d0d"
# The nine source lines that match `admit` at the baseline: all name the method `AgentSession.admit`.
SCAN_DIGEST = "985ac38ca22af77ccafb2d17da12fc2d83f7fc282c73888b0a0ce69f381c3f4d"
KERNEL_ADVISORY = ("Lean 4.31.0 is affected by CVE-2026-72844 and CVE-2026-72711, fixed in 4.32.2. "
                   "A03 and A04 report what this kernel accepted.")
FIXTURES = ("rg", "fd", "aws", "python3", "curl", "tar")
STATUSES = {"PASS", "FAIL", "BLOCKED", "PENDING", "TIMEOUT", "UNSUPPORTED"}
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

HERE = Path(__file__).resolve().parent
PROBES = {"RLTInventory.lean": "Inventory.lean", "RLTStatements.lean": "Statements.lean", "RLTCheck.lean": "obligations/Check.lean"}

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
    summaries = [list(m) for m in re.findall(r"(?m)^(\d+)/(\d+) test groups passed$", log)]
    skips = re.findall(r"(?m)^[ \t]*SKIP(?:\b.*)$", log)
    return {"passed": passes, "failed": failures, "skipped": skips, "summaries": summaries,
            "ok": passes == list(GROUPS) and not failures and not skips and summaries == [["41", "41"]]}

def canonical(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")

def digest_bytes(b):
    return hashlib.sha256(b).hexdigest()

def warning_seen(log):
    return bool(re.search(r"declaration uses\s+[`'\"‘’]?(?:sorry|sorryAx)\b", log, re.I))

def status_for_tests(command_status, log):
    checked = check_groups(log)
    if command_status != "PASS":
        return command_status
    if checked["failed"]:
        return "FAIL"
    if checked["skipped"]:
        return "BLOCKED"
    return "PASS" if checked["ok"] else "FAIL"

def worst(statuses):
    """A conclusive failure outlives anything that merely did not finish."""
    return next((s for s in ("FAIL", "TIMEOUT", "BLOCKED") if s in statuses), "PASS")

def source_scan(src, tree):
    hits = []
    for name in tree:
        if name.endswith(".lean"):
            for idx, line in enumerate((src/name).read_text().splitlines(), 1):
                if re.search(r"\b(?:sorry|admit|native_decide|sorryAx|skipKernelTC)\b", line):
                    hits.append({"path": name, "line": idx, "text": line})
    return hits

def checked_modules(log, modules):
    """leanchecker -v names each module. Exit 0 without the full list is no check."""
    return sorted(re.findall(r"(?m)^replaying (\S+)$", log)) == sorted(modules)

def validate_structure(log, inventory):
    """Second audit: read from the compiled records, without running them or using their axiom table."""
    registered = json.loads((HERE/"r3"/"baseline-obligations.json").read_text())["obligations"]
    facts = obligations.parse_facts(log)
    if facts["kernel"]["accepted"] is not True or facts["open_terms"] or facts["redeclared"] or facts["axioms"]:
        raise ValueError("structural audit: declarations refused")
    if {n: f["statement_sha256"] for n, f in facts["obligations"].items()} != registered:
        raise ValueError("structural audit: statements differ from the registered identities")
    for n, f in facts["obligations"].items():
        if f["kind"] != "theorem" or not set(f["axioms"]) <= ALLOW or sorted(f["axioms"]) != inventory[n]["axioms"]:
            raise ValueError(f"structural audit: kind or axioms of {n}")

def input_digests():
    return {n: sha(HERE/n) for n in ("runner.py", *PROBES.values(), "obligations/obligations.py", "r3/baseline-obligations.json")}

def validate_inventory(log, upstream_source, upstream_log, statement_log):
    rows = parse_inventory(log)
    end = [l for l in log.splitlines() if l.startswith("RLT_END")]
    if end != ["RLT_END\t637\t490"] or log.strip().splitlines()[-1] != end[0]:
        raise ValueError("missing, duplicate or invalid inventory terminator")
    if len(rows) != 637 or sum(r["kind"] == "theorem" for r in rows.values()) != 490:
        raise ValueError("inventory counts differ from baseline")
    rec = reconcile_axioms(upstream_source, parse_axioms(upstream_log), rows)
    if rec["listed"] != 156 or rec["violations"]:
        raise ValueError("audit count or axiom policy violated")
    if digest_bytes(canonical(rows)) != INVENTORY_DIGEST:
        raise ValueError("inventory digest differs from frozen reference")
    types = {}
    for line in log.splitlines():
        if line.startswith("RLT_TYPE\t"):
            _, name, raw = line.split("\t", 2)
            ty = json.loads(raw)
            if name in types or not isinstance(ty, str) or not ty.strip():
                raise ValueError("duplicate or malformed theorem type")
            types[name] = ty
    if set(types) != {n for n, v in rows.items() if v["kind"] == "theorem"}:
        raise ValueError("theorem types incomplete")
    expected = re.findall(r"(?m)^#print axioms\s+(\S+)\s*$", upstream_source)
    lines = statement_log.splitlines()
    if len(lines) != 157 or lines[-1] != "STMT_END":
        raise ValueError("statement output incomplete")
    actual = []
    for line in lines[:-1]:
        tag, name, ty = line.split("\t", 2)
        if tag != "STMT" or not ty.strip():
            raise ValueError("bad statement row")
        actual.append(name)
        if types.get(name, "").replace("\n", " ") != ty:
            raise ValueError("explicit statement differs from inventory type")
    if actual != expected or digest_bytes(statement_log.encode()) != STATEMENTS_DIGEST:
        raise ValueError("statement names or types differ from reference")
    return rows, rec, types

def parse_tree(log):
    rows = {}
    for line in log.splitlines():
        m = re.fullmatch(r"(100644|100755) blob ([0-9a-f]{40})\t([^\t\r\n]+)", line)
        if not m:
            raise ValueError("unexpected tracked tree entry")
        mode, blob, name = m.groups()
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or "." in path.parts or name in rows or path.as_posix() != name:
            raise ValueError("invalid tracked path")
        rows[name] = (mode, blob)
    if not rows:
        raise ValueError("empty tree")
    return rows

def regular_inside(root, name):
    p = root / name
    if not p.resolve().is_relative_to(root.resolve()) or not stat.S_ISREG(p.lstat().st_mode):
        raise ValueError(f"artifact is not a confined regular file: {name}")
    if any(parent.is_symlink() for parent in [p, *p.parents] if parent != root and parent.is_relative_to(root)):
        raise ValueError(f"symlink in artifact path: {name}")
    return p

def check_source(src, tree, extras=()):
    actual = set()
    for root, dirs, files in os.walk(src, followlinks=False):
        base = Path(root)
        if base == src and ".lake" in dirs:
            if (src/".lake").is_symlink(): raise ValueError("symlink build directory")
            dirs.remove(".lake")
        for name in dirs+files:
            p = base/name
            rel = p.relative_to(src).as_posix()
            if p.is_symlink(): raise ValueError(f"symlink in source: {rel}")
            if stat.S_ISREG(p.lstat().st_mode): actual.add(rel)
            elif not p.is_dir(): raise ValueError(f"unexpected source entry: {rel}")
    if actual != set(tree) | set(extras):
        raise ValueError("source file set mismatch")
    for rel, (mode, blob) in tree.items():
        p = regular_inside(src, rel)
        data = p.read_bytes()
        current = hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()
        if current != blob or bool(p.stat().st_mode & 0o111) != (mode == "100755"):
            raise ValueError(f"source blob/mode mismatch: {rel}")

def build_modules(tree):
    impl = sorted(n[:-5].replace("/", ".") for n in tree
                  if n == "LeanAgent.lean" or n.startswith("LeanAgent/") and n.endswith(".lean"))
    proof = sorted(n.removeprefix("proofs/")[:-5].replace("/", ".") for n in tree
                   if n == "proofs/LeanAgentProofs.lean" or n.startswith("proofs/LeanAgentProofs/") and n.endswith(".lean"))
    if len(impl) != 28 or len(proof) != 10:
        raise ValueError(f"module set mismatch: {len(impl)} implementation, {len(proof)} proof")
    other = {n for n in tree if n.startswith("proofs/") and n.endswith(".lean")}
    if other != {"proofs/Axioms.lean"} | {"proofs/"+n.replace(".", "/")+".lean" for n in proof}:
        raise ValueError("unregistered proof source")
    return impl, proof

def toolchain_manifest(root):
    files, links = [], {}
    for p in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            if not p.resolve(strict=True).is_relative_to(root) or not p.resolve().exists():
                raise ValueError(f"unsafe toolchain symlink: {rel}")
            links[rel] = os.readlink(p)
        elif p.is_file():
            if not stat.S_ISREG(p.lstat().st_mode):
                raise ValueError("nonregular toolchain entry")
            files.append(f"{sha(p)}  {rel}\n")
        elif not p.is_dir():
            raise ValueError("nonregular toolchain entry")
    return "".join(files), links

def toolchain_matches(manifest):
    return len(manifest.splitlines()) == TREE_COUNT and digest_bytes(manifest.encode()) == TOOLCHAIN_DIGEST

def fixture_rows(log):
    rows = {}
    for line in log.splitlines():
        if line.startswith("RLT_FIXTURE\t"):
            row = json.loads(line.split("\t",1)[1])
            name = row["name"]
            if name in rows or name not in FIXTURES or row["status"] != 0 or not row["version"].strip() or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
                raise ValueError("invalid fixture record")
            if name == "aws" and not re.search(r"\baws-cli/2\.", row["version"]):
                raise ValueError("AWS CLI v2 required")
            rows[name] = row
    if set(rows) != set(FIXTURES):
        raise ValueError("missing fixture")
    return rows

FIXTURE_PROBE = r"""
import hashlib,json,os,shutil,subprocess,sys
for name in ("rg","fd","aws","python3","curl","tar"):
    path=shutil.which(name)
    if not path:
        sys.exit("missing fixture: "+name)
    path=os.path.realpath(path)
    result=subprocess.run([path,"--version"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=30)
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): h.update(chunk)
    print("RLT_FIXTURE\t"+json.dumps({"name":name,"path":path,"version":result.stdout,"status":result.returncode,"sha256":h.hexdigest()}),flush=True)
    if result.returncode: sys.exit(1)
"""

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

def verify_evidence(out, expected_manifest=None):
    """Structural consistency only; cannot authenticate a reviewer or verify execution."""
    verify(out)
    if expected_manifest is not None and sha(out/"manifest.json") != expected_manifest:
        raise ValueError("external manifest digest mismatch")
    def record(name): return json.loads((out/name).read_text())
    def log(label): return (out/(label+".log")).read_text()
    def require(condition, reason):
        if not condition: raise ValueError(reason)
    report=record("report.json")
    require(report.get("schema")==SCHEMA and report.get("baseline")==PIN
            and report.get("accepted") is False, "report identity/acceptance mismatch")
    gates=report["gates"]
    require(set(gates)==set(GATES) and all(v in STATUSES for v in gates.values())
            and gates["A06"]==gates["A07"]=="PENDING","invalid gate schema")
    allowed_labels={"clone","checkout","head","clean","tree","isolation","lean-version",
       "build-executable","build-proofs","check-implementation","check-proofs",
       "inventory","upstream-axioms","statements","structural","fixture-preflight","tests"}
    commands={}
    for row in record("commands.json"):
        name=row["label"]; status=row["status"]; rc=row["returncode"]
        require(name in allowed_labels and name not in commands and status in {"PASS","FAIL","BLOCKED","TIMEOUT"}
                and isinstance(row["argv"],list) and bool(row["argv"])
                and ((status=="PASS" and rc==0) or (status=="FAIL" and isinstance(rc,int) and rc!=0)
                     or (status in {"BLOCKED","TIMEOUT"} and rc is None)
                     or (status=="BLOCKED" and isinstance(rc,int) and ended_by_signal(rc))), "invalid command record")
        commands[name]=row
    metadata={"toolchain-files.sha256","toolchain.json","modules.json","runner-inputs.json",
          "audit-source.lean","upstream-proof-scope.md","source-check.json","binary.json",
          "module-artifacts.json","source-scan.json","declarations.json","axiom-reconciliation.json",
          "types.json","fixtures.json","test-groups.json"}
    actual={p.name for p in out.iterdir()}
    expected={"manifest.json","report.json","commands.json"}|{n+".log" for n in commands}
    require(expected <= actual <= expected|metadata,"unexpected or missing evidence file")
    def passed(*names):
        for n in names:
            require(n in commands and commands[n]["status"]=="PASS", "missing successful command: "+n)
    def hashes(data, names):
        return set(data)==set(names) and all(isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v) for v in data.values())
    require("PASS" not in (gates["A03"],gates["A04"]) or report.get("kernel_advisory")==KERNEL_ADVISORY,"kernel advisory missing")
    require(gates["A01"]=="PASS" or "PASS" not in gates.values(),"PASS without A01 intake")
    if gates["A01"]=="PASS":
        passed("clone","checkout","head","clean","tree","isolation","lean-version")
        require(log("head").strip()==PIN and not log("clean").strip(),"source checkout mismatch")
        require(record("source-check.json")=={"pre":True,"post":True},"source check mismatch")
        require("isolated readonly source and loopback ready" in log("isolation") and
                re.search(r"\bversion 4\.31\.0\b",log("lean-version")),"preflight output mismatch")
        require(digest_bytes(log("tree").encode())==SOURCE_TREE_DIGEST,"source tree mismatch")
        tree=parse_tree(log("tree")); impl,proof=build_modules(tree)
        require(record("modules.json")=={"implementation":impl,"proof":proof},"module inventory mismatch")
        for name, tracked in (("audit-source.lean","proofs/Axioms.lean"),("upstream-proof-scope.md","proofs/README.md")):
            data=(out/name).read_bytes()
            require(hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()==tree[tracked][1],"source artifact blob mismatch")
        require(toolchain_matches((out/"toolchain-files.sha256").read_text()),"toolchain manifest mismatch")
        tc=record("toolchain.json")
        require(tc["sha256"]==TOOLCHAIN_DIGEST and tc["count"]==TREE_COUNT,"toolchain record mismatch")
        require(record("runner-inputs.json")==input_digests(),"evidence was made by another runner version")
    if gates["A02"]=="PASS":
        passed("build-executable")
        require(not warning_seen(log("build-executable")) and hashes(record("binary.json"),{"lean-agent"}),"invalid binary/build evidence")
    if gates["A03"]=="PASS":
        require(gates["A02"]=="PASS","proof gate prerequisite missing")
        passed("build-proofs","check-implementation","check-proofs")
        require(not any(warning_seen(log(n)) for n in ("build-proofs","check-implementation","check-proofs")),"proof warning")
        impl,proof=build_modules(parse_tree(log("tree")))
        require(hashes(record("module-artifacts.json"),impl+proof),"module artifact set mismatch")
        require(checked_modules(log("check-implementation"),impl) and checked_modules(log("check-proofs"),proof),
                "checker output does not name every module")
    if gates["A04"]=="PASS":
        require(gates["A03"]=="PASS","audit gate prerequisite missing")
        passed("inventory","upstream-axioms","statements","structural")
        require(not any(warning_seen(log(n)) for n in ("inventory","upstream-axioms","statements")),"audit warning")
        rows,rec,types=validate_inventory(log("inventory"),(out/"audit-source.lean").read_text(),
                                         log("upstream-axioms"),log("statements"))
        require(record("declarations.json")==rows and record("axiom-reconciliation.json")==rec
                and record("types.json")==types,"audit artifact mismatch")
        require(digest_bytes(canonical(record("source-scan.json")))==SCAN_DIGEST,"unreviewed source scan")
        validate_structure(log("structural"),rows)
    if gates["A05"]=="PASS":
        require(gates["A02"]=="PASS","test gate prerequisite missing")
        passed("fixture-preflight","tests")
        require(fixture_rows(log("fixture-preflight"))==record("fixtures.json"),"fixture record mismatch")
        require(status_for_tests("PASS",log("tests"))=="PASS"
                and check_groups(log("tests"))==record("test-groups.json"),"test evidence mismatch")
    return gates

def audited(source):
    return re.findall(r"(?m)^#print axioms\s+(\S+)\s*$", source)

def ended_by_signal(code):
    """Directly, or relayed by the sandbox as 128 plus the signal."""
    return code < 0 or 128 < code <= 192

def settle(gates, notes):
    """Nothing rests on a failed intake."""
    if gates["A01"] != "PASS":
        for g, s in gates.items():
            if s == "PASS":
                gates[g], notes[g] = "BLOCKED", f"withdrawn, A01 is {gates['A01']}: {notes.get(g, '')}"

class Run:
    def __init__(self, out, reviewer, timeout):
        self.out, self.timeout = out, timeout
        self.gates = GATES.copy()
        self.notes = {}
        self.commands = []
        self.reviewer = reviewer
        self.sandbox = []
        self.cwd = None
        self.stage = "A01"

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
                status = "PASS" if code == 0 else "BLOCKED" if ended_by_signal(code) else "FAIL"
            except subprocess.TimeoutExpired:
                status = "TIMEOUT"
            except OSError as e:
                log.write(str(e).encode())
                status = "BLOCKED"
        self.commands.append({"label": label, "argv": cmd, "status": status,
                              "returncode": code, "seconds": round(time.monotonic()-start, 3)})
        return status, logfile.read_text(errors="replace")

    def finish(self):
        settle(self.gates, self.notes)
        dump(self.out / "commands.json", self.commands)
        dump(self.out / "report.json", {"schema": SCHEMA, "baseline": PIN, "reviewer_label": self.reviewer,
             "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "gates": self.gates, "notes": self.notes, "kernel_advisory": KERNEL_ADVISORY,
             "accepted": False, "disclaimer": "A06 manual correspondence review and A07 separate reviewer acceptance are outstanding. Manifest integrity alone is not verification."})
        seal(self.out)
        print("Manifest SHA-256:", sha(self.out / "manifest.json"))

def replay(r, source, toolchain):
    if os.geteuid() == 0 or os.uname().machine != "x86_64":
        r.mark("A01", "BLOCKED", "registered non-root Linux x86_64 environment required"); return
    if not shutil.which("bwrap") or not all((toolchain / "bin" / n).is_file()
                for n in ("lean", "lake", "leanc", "leanchecker")):
        r.mark("A01", "BLOCKED", "bubblewrap and complete Lean distribution required"); return
    manifest, links = toolchain_manifest(toolchain)
    (r.out / "toolchain-files.sha256").write_text(manifest)
    dump(r.out / "toolchain.json", {"count":len(manifest.splitlines()), "sha256":digest_bytes(manifest.encode()),
         "symlinks":links, "reviewer_observed_release_sha256":RELEASE_OBSERVED})
    if not toolchain_matches(manifest):
        r.mark("A01", "FAIL", "toolchain differs from registered reviewer reference"); return
    with tempfile.TemporaryDirectory(prefix="rlt-pi-source-") as tmp:
        intake, src = Path(tmp)/"intake", Path(tmp)/"source"
        status, _ = r.command("clone", ["git", "clone", "--no-local", "--no-hardlinks",
                  "--no-checkout", str(source), str(intake)])
        if status != "PASS":
            r.mark("A01", status, "fresh local clone failed"); return
        r.cwd = intake
        status, _ = r.command("checkout", ["git", "checkout", "--detach", PIN])
        if status != "PASS":
            r.mark("A01", status, "frozen checkout failed"); return
        status, head = r.command("head", ["git", "rev-parse", "HEAD"])
        clean, diff = r.command("clean", ["git", "status", "--porcelain"])
        ts, raw = r.command("tree", ["git", "ls-tree", "-r", PIN])
        r.cwd = None
        if worst((status, clean, ts)) != "PASS":
            r.mark("A01", worst((status, clean, ts)), "source commands unsuccessful"); return
        if head.strip() != PIN or diff.strip():
            r.mark("A01", "FAIL", "source pin or clean checkout mismatch"); return
        if digest_bytes(raw.encode()) != SOURCE_TREE_DIGEST: raise ValueError("source tree differs from frozen reference")
        tree = parse_tree(raw)
        impl, proof = build_modules(tree)
        dump(r.out / "modules.json", {"implementation":impl, "proof":proof})
        src.mkdir()
        for rel, (mode, _) in tree.items():
            dst = src / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(regular_inside(intake, rel), dst)
            dst.chmod(0o755 if mode == "100755" else 0o644)
        probes = PROBES
        inputs = input_digests()
        dump(r.out / "runner-inputs.json", inputs)
        for name, original in probes.items():
            shutil.copyfile(HERE/original, src/name)
        request = {"modules": impl+proof, "obligations": audited((src/"proofs/Axioms.lean").read_text())}
        dump(src/"RLTRequest.json", request)
        def check():
            check_source(src, tree, (*probes, "RLTRequest.json"))
            if any(sha(src/n) != inputs[o] for n,o in probes.items()) or json.loads((src/"RLTRequest.json").read_text()) != request:
                raise ValueError("probe changed")
        check()
        if (src/"lean-toolchain").read_text().strip() != "leanprover/lean4:v4.31.0":
            raise ValueError("Lean pin mismatch")
        (src/".lake").mkdir()
        shutil.copyfile(src/"proofs/Axioms.lean",r.out/"audit-source.lean")
        shutil.copyfile(src/"proofs/README.md",r.out/"upstream-proof-scope.md")
        py = Path("/usr/bin/python3").resolve(strict=True)
        if not py.is_relative_to(Path("/usr")):
            raise ValueError("interpreter resolves outside /usr")
        r.sandbox = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
                     "--clearenv", "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev",
                     "--tmpfs", "/tmp", "--dir", "/home", "--dir", "/home/runner", "--dir", "/etc",
                     "--dir", "/rlt-bin", "--symlink", str(py), "/rlt-bin/python3",
                     "--ro-bind", str(src), "/src", "--bind", str(src/".lake"), "/src/.lake",
                     "--ro-bind", str(toolchain), "/toolchain", "--chdir", "/src",
                     "--setenv", "PATH", "/toolchain/bin:/rlt-bin:/usr/local/bin:/usr/bin:/bin",
                     "--setenv", "HOME", "/home/runner", "--setenv", "LANG", "C.UTF-8",
                     "--setenv", "TMPDIR", "/tmp", "--setenv", "LEAN_AGENT_OFFLINE", "1",
                     "--setenv", "GIT_CONFIG_NOSYSTEM", "1"]
        for lib in ("/bin", "/sbin", "/lib", "/lib64"):
            p = Path(lib)
            if p.is_symlink():
                r.sandbox += ["--symlink", os.readlink(p), lib]
            elif p.exists():
                r.sandbox += ["--ro-bind", lib, lib]
        if Path("/etc/ld.so.cache").is_file():
            r.sandbox += ["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"]
        preflight = """import os,socket
assert os.environ['HOME']=='/home/runner' and os.geteuid()!=0
assert set(n for _,n in socket.if_nameindex())=={'lo'}
assert not os.path.exists('/src/.git')
try:
    with open('/src/.rlt-write-probe','x'): pass
except OSError: pass
else: raise RuntimeError('source writable')
with open('/src/.lake/.rlt-write-probe','x'): pass
os.unlink('/src/.lake/.rlt-write-probe')
s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen()
print('isolated readonly source and loopback ready')
"""
        def cmd(label, args): return r.command(label, args, isolated=True)
        try:
            status, log = cmd("isolation", [str(py), "-c", preflight])
            if status != "PASS" or "isolated readonly source and loopback ready" not in log:
                r.mark("A01","BLOCKED" if status != "TIMEOUT" else status,"isolation preflight unsuccessful"); return
            status, version = cmd("lean-version", ["lean","--version"])
            if status != "PASS" or not re.search(r"\bversion 4\.31\.0\b",version):
                r.mark("A01","FAIL" if status=="PASS" else status,"Lean version mismatch"); return
            r.mark("A01","PASS","registered source, toolchain and isolation preflight")
            r.stage = "A02"
            status, log = cmd("build-executable",["lake","build"])
            if status=="PASS":
                try:
                    binary=regular_inside(src,".lake/build/bin/lean-agent")
                    if not os.access(binary,os.X_OK) or warning_seen(log): raise ValueError("build warning or nonexecutable")
                    dump(r.out/"binary.json",{"lean-agent":sha(binary)})
                except (OSError,ValueError): status="FAIL"
            r.mark("A02",status,"default executable build")
            r.stage = "A03"
            status, log = cmd("build-proofs",["lake","build","LeanAgentProofs"])
            if status=="PASS" and warning_seen(log): status="FAIL"
            if status=="PASS" and r.gates["A02"]=="PASS":
                try:
                    artifacts={n:sha(regular_inside(src,".lake/build/lib/lean/"+n.replace(".","/")+".olean"))
                               for n in impl+proof}
                    dump(r.out/"module-artifacts.json",artifacts)
                except (OSError,ValueError): status="FAIL"
                if status=="PASS":
                    results=[]
                    for label, mods in (("check-implementation",impl),("check-proofs",proof)):
                        cs, log=cmd(label,["lake","env","leanchecker","-v",*mods])
                        if cs=="PASS" and warning_seen(log): cs="FAIL"
                        if cs=="PASS" and not checked_modules(log,mods): cs="BLOCKED"
                        results.append(cs)
                    status=worst(results)
            elif status=="PASS": status="BLOCKED"
            r.mark("A03",status,"proof build and same-kernel direct artifact checks")
            r.stage = "A04"
            if status=="PASS":
                results=[cmd(label,["lake","env","lean",path]) for label,path in
                         (("inventory","RLTInventory.lean"),("upstream-axioms","proofs/Axioms.lean"),
                          ("statements","RLTStatements.lean"))]
                # Outside `lake env`: this program must not find the project's modules as imports.
                results.append(cmd("structural",["lean","--run","RLTCheck.lean","/src/.lake/build/lib/lean","RLTRequest.json"]))
                hits=source_scan(src,tree)
                dump(r.out/"source-scan.json",hits)
                reviewed=digest_bytes(canonical(hits))==SCAN_DIGEST
                outcome=worst([s if s!="PASS" or not warning_seen(l) else "FAIL" for s,l in results])
                if outcome!="PASS":
                    r.mark("A04",outcome,"audit command unsuccessful")
                else:
                    try:
                        rows,rec,types=validate_inventory(results[0][1],(src/"proofs/Axioms.lean").read_text(),results[1][1],results[2][1])
                        validate_structure(results[3][1],rows)
                        dump(r.out/"declarations.json",rows); dump(r.out/"axiom-reconciliation.json",rec); dump(r.out/"types.json",types)
                        r.mark("A04","PASS" if reviewed else "PENDING","exact inventory, statements and structural audit; source scan "+("as reviewed" if reviewed else "needs review"))
                    except (ValueError,KeyError) as e: r.mark("A04","FAIL",str(e))
            r.stage = "A05"
            if r.gates["A02"]=="PASS":
                fs,log=cmd("fixture-preflight",[str(py),"-c",FIXTURE_PROBE])
                try:
                    if fs!="PASS": raise ValueError("fixture command unsuccessful")
                    dump(r.out/"fixtures.json",fixture_rows(log))
                except (ValueError,KeyError) as e:
                    r.mark("A05","BLOCKED",str(e))
                else:
                    status,log=cmd("tests",["lake","test"])
                    dump(r.out/"test-groups.json",check_groups(log))
                    r.mark("A05",status_for_tests(status,log),"registered 41 groups; any skip blocks acceptance")
        finally:
            try:
                check()
                dump(r.out/"source-check.json",{"pre":True,"post":True})
            except (ValueError,OSError) as e:
                dump(r.out/"source-check.json",{"pre":True,"post":False})
                r.mark("A01","FAIL",str(e))
            r.mark("A06","PENDING","manual correspondence and scope review")
            r.mark("A07","PENDING","separate reviewer and reconciliation required")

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
    v.add_argument("--expected-manifest")
    v.add_argument("--require-gates", action="store_true", help="exit nonzero unless A01 to A05 are PASS")
    args = parser.parse_args()
    if args.action == "verify":
        gates = verify_evidence(args.out, args.expected_manifest)
        for g, s in sorted(gates.items()):
            print(g, s)
        print("Evidence CONSISTENT. This shows neither that the run took place nor independent acceptance.")
        return 1 if args.require_gates and any(gates[f"A{i:02}"] != "PASS" for i in range(1, 6)) else 0
    if args.timeout <= 0:
        parser.error("timeout must be positive")
    args.out.mkdir(mode=0o700, parents=False, exist_ok=False)
    r = Run(args.out.resolve(), args.reviewer, args.timeout)
    try:
        replay(r, args.source.resolve(), args.toolchain.resolve())
    except Exception as exc:
        # ValueError is a refusal by the runner's own checks. Anything else decides nothing.
        r.mark(r.stage, "FAIL" if isinstance(exc, ValueError) else "BLOCKED", f"runner exception: {type(exc).__name__}: {exc}")
    finally:
        r.finish()
    try:
        verify_evidence(r.out)
    except (ValueError, OSError, KeyError) as exc:
        print("Evidence schema FAIL:", exc, file=sys.stderr)
        return 1
    return 0 if all(r.gates[f"A{i:02}"] == "PASS" for i in range(1,6)) else 1

if __name__ == "__main__":
    sys.exit(main())
