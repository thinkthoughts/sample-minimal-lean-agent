#!/usr/bin/env python3
"""Check proofs from any source against registered statements. No model, key or network is used.

  obligations.py register --spec SPEC --reference DIR --toolchain DIR --out FILE
  obligations.py check    --registration FILE --candidate DIR --toolchain DIR --out DIR [--registration-sha256 HEX]
  obligations.py verify   OUT --registration FILE --candidate DIR [--manifest-sha256 HEX] [--require-pass]
  obligations.py replay   OUT --registration FILE --candidate DIR --toolchain DIR --scratch DIR [--manifest-sha256 HEX]

Exit 0: check gave PASS; verify found the evidence consistent; replay matched. Read the printed verdict:
consistent evidence can hold a FAIL.
"""
import argparse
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

HERE = Path(__file__).resolve().parent
FORMAT = "rlt-pi/obligations/1"
RESULT = "rlt-pi/obligation-result/1"
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
CHECKER = ("Check.lean", "obligations.py")
# CVE-2026-72844 and CVE-2026-72711: Lean before 4.32.2, and 4.33.0-rc1.
FIRST_FIXED = (4, 32, 2)
# Kernel replies that say something about the declaration. Any other reply leaves the question open.
REJECTIONS = ("declaration type mismatch", "declaration has metavariables", "declaration has free variables",
              "function expected", "type expected", "let-declaration type mismatch", "type mismatch",
              "application type mismatch", "invalid projection", "type of theorem", "unknown constant")


class Refused(ValueError):
    """The input or evidence cannot be used."""


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def dump(path, value):
    path.write_text(json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def load(text):
    def unique(pairs):
        need(len({k for k, _ in pairs}) == len(pairs), "duplicate JSON key")
        return dict(pairs)
    try:
        return json.loads(text, object_pairs_hook=unique)
    except json.JSONDecodeError as e:
        raise Refused(f"invalid JSON: {e}") from None


def affected(version):
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(-.+)?", version)
    if not m:
        return True
    number = tuple(map(int, m.groups()[:3]))
    return number < FIRST_FIXED or version == "4.33.0-rc1" or (number == FIRST_FIXED and bool(m[4]))


def read_registration(path, expected=None):
    data = Path(path).read_bytes()
    need(expected is None or sha(data) == expected, "registration digest differs from the external one")
    r = load(data.decode("utf-8"))
    need(isinstance(r, dict) and set(r) == {"format", "id", "lean", "toolchain_sha256", "axioms", "modules",
                                            "limits", "obligations"}, "registration fields")
    need(r["format"] == FORMAT and isinstance(r["id"], str) and r["id"], "registration format")
    hex64 = lambda v: isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)
    need(isinstance(r["lean"], str) and hex64(r["toolchain_sha256"]), "toolchain pin")
    need(isinstance(r["axioms"], list) and set(r["axioms"]) <= STANDARD_AXIOMS and len(set(r["axioms"])) == len(r["axioms"]),
         "only the three standard axioms can be permitted")
    names = []
    for m in r["modules"]:
        need(set(m) == ({"name", "role", "sha256"} if m.get("role") == "fixed" else {"name", "role"})
             and m["role"] in {"fixed", "proof"} and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*", m["name"])
             and (m["role"] == "proof" or hex64(m["sha256"])), "module entry")
        names.append(m["name"])
    need(names and len(set(names)) == len(names) and any(m["role"] == "proof" for m in r["modules"]), "module list")
    need(set(r["limits"]) == {"build_seconds", "check_seconds"}
         and all(type(v) is int and 0 < v <= 86400 for v in r["limits"].values()), "limits")
    need(isinstance(r["obligations"], list) and r["obligations"], "no obligations registered")
    for o in r["obligations"]:
        need(set(o) == {"name", "statement_sha256"} and isinstance(o["name"], str) and o["name"]
             and hex64(o["statement_sha256"]), "obligation entry")
    need(len({o["name"] for o in r["obligations"]}) == len(r["obligations"]), "duplicate obligation")
    return r, sha(data)


def filename(module):
    return module.replace(".", "/") + ".lean"


def tree(root):
    """Digest of every file under root. Anything that is not a plain file or directory is refused."""
    root, rows = Path(root), {}
    for base, dirs, files in os.walk(root, followlinks=False):
        for n in dirs + files:
            p = Path(base) / n
            mode = p.lstat().st_mode
            need(stat.S_ISREG(mode) or stat.S_ISDIR(mode), f"not a plain file: {p.relative_to(root)}")
            if stat.S_ISREG(mode):
                rows[p.relative_to(root).as_posix()] = sha(p.read_bytes())
    return rows


def toolchain_digest(root):
    """SHA-256 over sorted `digest  path` lines of all regular files, the form that R2 registered."""
    root, rows = Path(root), []
    for p in root.rglob("*"):
        if p.is_symlink():
            need(p.resolve().is_relative_to(root.resolve()), "toolchain link leaves the toolchain")
        elif p.is_file():
            h = hashlib.sha256()
            with p.open("rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    h.update(block)
            rows.append((p.relative_to(root).as_posix(), h.hexdigest()))
    return sha("".join(f"{d}  {n}\n" for n, d in sorted(rows)))


def checker_digests():
    return {n: sha((HERE / n).read_bytes()) for n in CHECKER}


def sandbox(toolchain, binds, chdir):
    cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--ro-bind", "/usr", "/usr",
           "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/home", "--ro-bind", str(toolchain), "/toolchain"]
    for lib in ("/bin", "/lib", "/lib64"):
        cmd += ["--symlink", os.readlink(lib), lib] if os.path.islink(lib) else ["--ro-bind-try", lib, lib]
    for flag, src, dst in binds:
        cmd += [flag, str(src), dst]
    for k, v in {"PATH": "/toolchain/bin:/usr/bin:/bin", "HOME": "/home", "LANG": "C.UTF-8", "TMPDIR": "/tmp",
                 "LEAN_PATH": "/out"}.items():
        cmd += ["--setenv", k, v]
    return cmd + ["--chdir", chdir, "--"]


def execute(label, cmd, seconds, out):
    """Run a command. The status describes the process, never a proof."""
    start = time.monotonic()
    with (out / f"{label}.out").open("wb") as o, (out / f"{label}.err").open("wb") as e:
        try:
            code = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=o, stderr=e, timeout=seconds,
                                  env={"PATH": "/usr/bin:/bin"}).returncode
            status = "DONE" if code == 0 else "ERROR"
        except subprocess.TimeoutExpired:
            code, status = None, "TIMEOUT"
        except OSError as x:
            e.write(str(x).encode())
            code, status = None, "ERROR"
    return {"label": label, "argv": cmd[cmd.index("--") + 1:] if "--" in cmd else cmd, "status": status, "returncode": code,
            "seconds": round(time.monotonic() - start, 2)}


def parse_facts(text):
    lines = text.splitlines()
    need(lines, "no checker records")
    rows = [load(l) for l in lines]
    need(all(isinstance(r, dict) and isinstance(r.get("r"), str) for r in rows), "checker record")
    need(rows[-1] == {"r": "end", "records": len(rows) - 1} and sum(r["r"] == "end" for r in rows) == 1,
         "checker records are incomplete")
    by = lambda k: [r for r in rows if r["r"] == k]
    need(len(by("header")) == 1 and len(by("kernel")) == 1 and rows[0]["r"] == "header", "checker header or kernel record")
    need({r["r"] for r in rows} <= {"header", "kernel", "open_term", "axiom", "redeclared", "obligation", "definition", "end"},
         "unknown checker record")
    defs = {}
    for d in by("definition"):
        need(d["name"] not in defs, "duplicate definition record")
        defs[d["name"]] = (d["key"], sha(d["text"]))
    obligations = {}
    for o in by("obligation"):
        need(o["name"] not in obligations and set(o["mentions"]) <= set(defs), "obligation record")
        obligations[o["name"]] = {
            "kind": o["kind"], "axioms": o["axioms"],
            # The statement, and by name and content every non-toolchain definition that gives it meaning.
            "statement_sha256": sha(json.dumps([sha(o["statement"]), sorted(defs[m] for m in o["mentions"])]))}
    return {"header": by("header")[0], "kernel": by("kernel")[0], "obligations": obligations,
            "axioms": [a["name"] for a in by("axiom")], "redeclared": [a["name"] for a in by("redeclared")],
            "open_terms": [a["name"] for a in by("open_term")]}


def kernel_reason(kernel):
    if kernel["accepted"] is True:
        return None
    # A name chosen by the candidate can repeat the marker. Then the reply is ambiguous and decides nothing.
    reply = kernel["message"].split("(kernel) ")
    if len(reply) == 2 and reply[1].startswith(REJECTIONS):
        return "FAIL", "KERNEL_REJECTED"
    if re.search(r"\bInvalid (constructor|recursor) ", kernel["message"]):
        return "FAIL", "KERNEL_REJECTED"
    return "BLOCKED", "KERNEL_UNDECIDED"


def combine(statuses):
    """PASS only if every part passed. One conclusive refusal decides."""
    statuses = list(statuses)
    for s in ("FAIL", "TIMEOUT", "BLOCKED"):
        if s in statuses:
            return s
    return "PASS" if statuses and set(statuses) == {"PASS"} else "BLOCKED"


def judge(reg, inputs, commands, artifacts, facts_text):
    """The verdict, computed from recorded facts alone."""
    names = [o["name"] for o in reg["obligations"]]

    def whole(status, reason, detail=""):
        return {"verdict": status, "reasons": [reason], "detail": detail,
                "obligations": {n: {"status": status, "reasons": [reason]} for n in names}}

    want = {filename(m["name"]) for m in reg["modules"]}
    if set(inputs["candidate"]) != want:
        return whole("BLOCKED", "INPUT_MISMATCH", "module files: " + ", ".join(sorted(set(inputs["candidate"]) ^ want)))
    for m in reg["modules"]:
        if m["role"] == "fixed" and inputs["candidate"][filename(m["name"])] != m["sha256"]:
            return whole("BLOCKED", "INPUT_MISMATCH", "fixed module changed: " + m["name"])
    if inputs["toolchain_sha256"] != reg["toolchain_sha256"]:
        return whole("BLOCKED", "INPUT_MISMATCH", "toolchain")
    runs = {c["label"]: c for c in commands}
    # Builds stop at the first failure, so a failed one is looked for before a missing one.
    builds = ["build-" + m["name"] for m in reg["modules"]]
    for b in sorted(builds, key=lambda b: b not in runs):
        c = runs.get(b)
        if c is None or c["status"] == "ERROR":
            return whole("BLOCKED", "BUILD_FAILED", b)
        if c["status"] == "TIMEOUT":
            return whole("TIMEOUT", "BUILD_TIMEOUT", b)
        if c["status"] != "DONE" or c["returncode"] != 0:
            return whole("BLOCKED", "BUILD_FAILED", b)
    for m in reg["modules"]:
        if m["name"] not in artifacts:
            return whole("BLOCKED", "ARTIFACT_MISSING", m["name"])
    c = runs.get("check")
    if c is None or (c["status"], c["returncode"]) != ("DONE", 0):
        timeout = c is not None and c["status"] == "TIMEOUT"
        return whole("TIMEOUT" if timeout else "BLOCKED", "CHECK_TIMEOUT" if timeout else "CHECK_FAILED")
    try:
        facts = parse_facts(facts_text)
    except (Refused, KeyError, TypeError) as e:
        return whole("BLOCKED", "CHECK_FAILED", str(e))
    head = facts["header"]
    if head["lean"] != reg["lean"] or head["modules"] != [m["name"] for m in reg["modules"]]:
        return whole("BLOCKED", "INPUT_MISMATCH", "Lean version or module list")
    if set(facts["obligations"]) != set(names):
        return whole("BLOCKED", "CHECK_FAILED", "obligation records differ from the registration")

    permitted, everywhere = set(reg["axioms"]), []
    if facts["redeclared"]:
        everywhere.append(("FAIL", "REDECLARES_TOOLCHAIN_NAME"))
    elif facts["open_terms"]:
        everywhere.append(("FAIL", "OPEN_TERM"))
    elif kernel_reason(facts["kernel"]):
        everywhere.append(kernel_reason(facts["kernel"]))
    if facts["axioms"]:
        everywhere.append(("FAIL", "AXIOM_NOT_PERMITTED"))
    if affected(head["lean"]):
        everywhere.append(("BLOCKED", "KERNEL_ADVISORY"))
    rows = {}
    for o in reg["obligations"]:
        f, found = facts["obligations"][o["name"]], list(everywhere)
        if f["kind"] == "absent":
            found.append(("FAIL", "MISSING"))
        else:
            if f["kind"] != "theorem":
                found.append(("FAIL", "WRONG_KIND"))
            if f["statement_sha256"] != o["statement_sha256"]:
                found.append(("FAIL", "STATEMENT_DIFFERS"))
            if not set(f["axioms"]) <= permitted:
                found.append(("FAIL", "AXIOM_NOT_PERMITTED"))
        if o["name"] in facts["kernel"]["skipped"]:
            found.append(("BLOCKED", "KERNEL_UNDECIDED"))
        rows[o["name"]] = {"status": combine([s for s, _ in found] or ["PASS"]), "reasons": sorted({r for _, r in found}),
                           "kind": f["kind"], "axioms": f["axioms"], "statement_sha256": f["statement_sha256"]}
    verdict = combine(r["status"] for r in rows.values())
    return {"verdict": verdict, "reasons": sorted({x for r in rows.values() for x in r["reasons"]}),
            "detail": facts["kernel"]["message"][:2000], "obligations": rows}


def seal(out):
    dump(out / "manifest.json", {p.name: sha(p.read_bytes()) for p in sorted(out.iterdir()) if p.name != "manifest.json"})
    return sha((out / "manifest.json").read_bytes())


def build_and_check(modules, names, limits, source, toolchain, out, after_build=None):
    """Compile the copied sources, then read the result. Two sandboxes; only the first runs candidate code."""
    commands, artifacts = [], {}
    with tempfile.TemporaryDirectory(prefix="rlt-obl-") as tmp:
        lib = Path(tmp) / "lib"
        lib.mkdir()
        for m in modules:
            (lib / filename(m)).parent.mkdir(parents=True, exist_ok=True)
        box = sandbox(toolchain, [("--ro-bind", source, "/src"), ("--bind", lib, "/out")], "/src")
        for m in modules:
            target = "/out/" + filename(m)[:-5] + ".olean"
            commands.append(execute("build-" + m, box + ["lean", "-R", "/src", "-o", target, "/src/" + filename(m)],
                                    limits["build_seconds"], out))
            if commands[-1]["status"] != "DONE":
                return commands, artifacts
        if after_build:
            after_build(lib)
        for m in modules:
            p = lib / (filename(m)[:-5] + ".olean")
            if p.is_file() and not any(q.is_symlink() for q in [p, *p.parents] if q.is_relative_to(lib)):
                artifacts[m] = sha(p.read_bytes())
        if set(artifacts) != set(modules):
            return commands, artifacts
        request = Path(tmp) / "request.json"
        dump(request, {"modules": modules, "obligations": names})
        box = sandbox(toolchain, [("--ro-bind", lib, "/out"), ("--ro-bind", HERE / "Check.lean", "/check/Check.lean"),
                                  ("--ro-bind", request, "/check/request.json")], "/check")
        # LEAN_PATH stays empty here: the checker must not be able to import a candidate module.
        box[box.index("LEAN_PATH") + 1] = ""
        commands.append(execute("check", box + ["lean", "--run", "/check/Check.lean", "/out", "/check/request.json"],
                                limits["check_seconds"], out))
    return commands, artifacts


def copy_source(candidate, files, to):
    for f in files:
        (to / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(candidate) / f, to / f)


def check(registration, candidate, toolchain, out, expected=None, toolchain_sha256=None, after_build=None):
    reg, digest = read_registration(registration, expected)
    out, toolchain = Path(out), Path(toolchain).resolve()
    out.mkdir(parents=True)
    shutil.copyfile(registration, out / "registration.json")
    inputs = {"registration_sha256": digest, "candidate": tree(candidate), "checker": checker_digests(),
              "toolchain_sha256": toolchain_sha256 or toolchain_digest(toolchain)}
    dump(out / "inputs.json", inputs)
    commands, artifacts = [], {}
    if judge(reg, inputs, [], {}, "")["reasons"] != ["INPUT_MISMATCH"]:
        with tempfile.TemporaryDirectory(prefix="rlt-src-") as tmp:
            copy_source(candidate, inputs["candidate"], Path(tmp))
            need(tree(tmp) == inputs["candidate"], "candidate changed while it was copied")
            commands, artifacts = build_and_check([m["name"] for m in reg["modules"]], [o["name"] for o in reg["obligations"]],
                                                  reg["limits"], tmp, toolchain, out, after_build)
    dump(out / "commands.json", commands)
    dump(out / "artifacts.json", artifacts)
    result = finish(reg, inputs, commands, artifacts, out)
    dump(out / "result.json", result)
    return result, seal(out)


def finish(reg, inputs, commands, artifacts, out):
    facts = out / "check.out"
    text = facts.read_text(encoding="utf-8", errors="replace") if facts.is_file() else ""
    return {"format": RESULT, "id": reg["id"], "lean": reg["lean"], "inputs_sha256": sha(json.dumps(inputs, sort_keys=True)),
            "facts_sha256": sha(text), "establishes": "the artifact, under this Lean version, proves the registered statements",
            "not_assessed": ["written claim", "strength of the statement", "compiled program", "termination", "second kernel"],
            **judge(reg, inputs, commands, artifacts, text)}


def verify(out, registration, candidate, manifest_sha256=None):
    """Consistency with the presented inputs. This cannot show that the recorded run took place."""
    out = Path(out)
    raw = (out / "manifest.json").read_bytes()
    need(manifest_sha256 is None or sha(raw) == manifest_sha256, "external manifest digest differs")
    need(load(raw.decode()) == {n: d for n, d in tree(out).items() if n != "manifest.json"}, "evidence files differ from the manifest")
    reg, digest = read_registration(registration)
    inputs = load((out / "inputs.json").read_text())
    need(inputs["registration_sha256"] == digest and (out / "registration.json").read_bytes() == Path(registration).read_bytes(),
         "evidence belongs to another registration")
    need(inputs["candidate"] == tree(candidate), "evidence belongs to another candidate")
    need(inputs["checker"] == checker_digests(), "evidence was made by another checker version")
    commands, artifacts = load((out / "commands.json").read_text()), load((out / "artifacts.json").read_text())
    need(len({c["label"] for c in commands}) == len(commands), "duplicate command")
    expected = {"manifest.json", "registration.json", "inputs.json", "commands.json", "artifacts.json", "result.json"}
    expected |= {c["label"] + x for c in commands for x in (".out", ".err")}
    need({p.name for p in out.iterdir()} == expected, "missing or unexpected evidence file")
    result = load((out / "result.json").read_text())
    need(result == finish(reg, inputs, commands, artifacts, out), "stored result does not follow from the records")
    return result


def replay(out, registration, candidate, toolchain, scratch, manifest_sha256=None, toolchain_sha256=None):
    recorded = verify(out, registration, candidate, manifest_sha256)
    fresh, _ = check(registration, candidate, toolchain, scratch, toolchain_sha256=toolchain_sha256)
    return "MATCH" if fresh == recorded else "MISMATCH", recorded, fresh


def register(spec, reference, toolchain, toolchain_sha256=None):
    """Derive a registration from reference sources, whose proofs may be unfinished."""
    s = load(Path(spec).read_text())
    need(set(s) == {"id", "lean", "axioms", "fixed", "proof", "obligations", "limits"}, "spec fields")
    files = tree(reference)
    modules = s["fixed"] + s["proof"]
    need(set(files) == {filename(m) for m in modules}, "reference files differ from the module list")
    with tempfile.TemporaryDirectory(prefix="rlt-ref-") as tmp:
        commands, artifacts = build_and_check(modules, s["obligations"], s["limits"], Path(reference).resolve(),
                                              Path(toolchain).resolve(), Path(tmp))
        need(all(c["status"] == "DONE" for c in commands) and set(artifacts) == set(modules), "the reference does not compile")
        facts = parse_facts((Path(tmp) / "check.out").read_text())
    need(facts["header"]["lean"] == s["lean"], "Lean version differs from the spec")
    need(facts["kernel"]["accepted"] and all(o["kind"] == "theorem" for o in facts["obligations"].values()),
         "every obligation has to be a well-formed theorem in the reference")
    return {"format": FORMAT, "id": s["id"], "lean": s["lean"], "axioms": s["axioms"], "limits": s["limits"],
            "toolchain_sha256": toolchain_sha256 or toolchain_digest(toolchain),
            "modules": [{"name": m, "role": "fixed", "sha256": files[filename(m)]} for m in s["fixed"]]
            + [{"name": m, "role": "proof"} for m in s["proof"]],
            "obligations": [{"name": n, "statement_sha256": facts["obligations"][n]["statement_sha256"]} for n in s["obligations"]]}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="action", required=True)
    a = sub.add_parser("register")
    for f in ("spec", "reference", "toolchain", "out"):
        a.add_argument("--" + f, required=True, type=Path)
    a = sub.add_parser("check")
    for f in ("registration", "candidate", "toolchain", "out"):
        a.add_argument("--" + f, required=True, type=Path)
    a.add_argument("--registration-sha256")
    for name in ("verify", "replay"):
        a = sub.add_parser(name)
        a.add_argument("evidence", type=Path)
        for f in ("registration", "candidate") + (("toolchain", "scratch") if name == "replay" else ()):
            a.add_argument("--" + f, required=True, type=Path)
        a.add_argument("--manifest-sha256")
        a.add_argument("--require-pass", action="store_true")
    a = p.parse_args()
    try:
        if a.action == "register":
            r = register(a.spec, a.reference, a.toolchain)
            dump(a.out, r)
            read_registration(a.out)
            print("registration sha256", sha(a.out.read_bytes()))
            return 0
        if a.action == "check":
            r, manifest = check(a.registration, a.candidate, a.toolchain, a.out, a.registration_sha256)
            print(json.dumps({"verdict": r["verdict"], "reasons": r["reasons"], "manifest_sha256": manifest}))
            return 0 if r["verdict"] == "PASS" else 1
        if a.action == "verify":
            r, word = verify(a.evidence, a.registration, a.candidate, a.manifest_sha256), "CONSISTENT"
        else:
            word, r, _ = replay(a.evidence, a.registration, a.candidate, a.toolchain, a.scratch, a.manifest_sha256)
        print(json.dumps({"evidence": word, "recorded_verdict": r["verdict"], "reasons": r["reasons"]}))
        return 0 if word in {"CONSISTENT", "MATCH"} and (r["verdict"] == "PASS" or not a.require_pass) else 1
    except (Refused, OSError, KeyError, TypeError, AttributeError) as e:
        print(json.dumps({"refused": f"{type(e).__name__}: {e}"}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
