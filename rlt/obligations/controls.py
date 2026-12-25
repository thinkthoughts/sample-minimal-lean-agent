#!/usr/bin/env python3
"""Run the registered proof, evidence and registration controls. No model, key or network.

  controls.py --toolchain <Lean 4.37.1> --affected <Lean 4.31.0> --out <new directory> [--only ID,ID]

Writes results.jsonl, one line for each control, and keeps every evidence directory. Exit 0 only if every
control matches its registered expectation and none was left out.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

import obligations as o

HERE = Path(__file__).resolve().parent
ROSTER = json.loads((HERE.parent / "r3" / "controls.json").read_text())["controls"]


def forge(toolchain, log):
    """N19: alter the table, then record what Lean's own axiom audit says about the altered module."""
    def hook(lib):
        env = {"PATH": f"{toolchain}/bin:/usr/bin:/bin"}
        (log.parent / "n19").mkdir(exist_ok=True)
        probe = log.parent / "n19" / "Probe.lean"
        probe.write_text("import Main\n#print axioms double_eq\n")
        audit = lambda: subprocess.run(["lean", str(probe)], env=env | {"LEAN_PATH": str(lib)}, capture_output=True, text=True).stdout
        before = audit()
        subprocess.run(["lean", "--run", str(HERE / "ForgeTable.lean"), str(lib / "Main.olean"), "Main"], env=env, check=True)
        log.write_text("Lean's audit before: " + before + "Lean's audit after:  " + audit())
    return hook


def refused(call):
    try:
        call()
    except o.Refused as e:
        return "REFUSED", str(e)
    return "ACCEPTED", ""


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--toolchain", type=Path, required=True)
    p.add_argument("--affected", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--only")
    a = p.parse_args()
    a.out.mkdir(parents=True)
    out, new, old = a.out.resolve(), a.toolchain.resolve(), a.affected.resolve()
    roster = {c["id"]: c for c in ROSTER if c["area"] in {"proof", "evidence", "registration"}}
    only = set(a.only.split(",")) if a.only else set(roster)
    rows, digest = [], {t: o.toolchain_digest(t) for t in (new, old)}
    results = (out / "results.jsonl").open("w")

    def row(cid, observed, reasons=(), detail="", **extra):
        c = roster[cid]
        ok = observed == c["expected"] and (c.get("reason") is None or c["reason"] in reasons)
        rows.append((cid, ok))
        results.write(json.dumps({"id": cid, "title": c["title"], "expected": c["expected"], "expected_reason": c.get("reason"),
                                  "observed": observed, "reasons": list(reasons), "match": ok, "detail": detail[:300], **extra}) + "\n")
        results.flush()
        print(f"{cid} {'ok      ' if ok else 'DEVIATES'} {observed} {' '.join(reasons)}", flush=True)

    reg = HERE / "registration.json"
    spec = json.loads((HERE / "spec.json").read_text())
    again = o.register(HERE / "spec.json", HERE / "reference", new, digest[new])
    o.need(again == json.loads(reg.read_text()), "registration.json does not follow from the reference sources")
    spec["lean"] = "4.31.0"
    o.dump(out / "spec-4.31.0.json", spec)
    o.dump(out / "registration-4.31.0.json", o.register(out / "spec-4.31.0.json", HERE / "reference", old, digest[old]))

    for cid in [c for c in roster if roster[c]["area"] == "proof" and c in only]:
        r, tc = (out / "registration-4.31.0.json", old) if cid == "N23" else (reg, new)
        hook = forge(new, out / "N19-lean-audit.txt") if cid == "N19" else None
        result, manifest = o.check(r, HERE / "cases" / cid, tc, out / cid, toolchain_sha256=digest[tc], after_build=hook)
        row(cid, result["verdict"], result["reasons"], result["detail"], manifest_sha256=manifest,
            obligations={k: v["status"] for k, v in result["obligations"].items()})

    genuine, other = HERE / "cases" / "P01", HERE / "cases" / "P02"
    if only & {c for c in roster if c[0] == "E"}:
        base, base_manifest = out / "E-genuine", None
        _, base_manifest = o.check(reg, genuine, new, base, toolchain_sha256=digest[new])
        bad = out / "E-refused"
        o.check(reg, HERE / "cases" / "N01", new, bad, toolchain_sha256=digest[new])

        def altered(name, source, change):
            d = out / name
            shutil.copytree(source, d)
            change(d)
            o.seal(d)
            return d

        def edit(d):
            r = json.loads((d / "result.json").read_text())
            r["verdict"], r["reasons"] = "PASS", []
            for x in r["obligations"].values():
                x["status"], x["reasons"] = "PASS", []
            o.dump(d / "result.json", r)

        def drop_end(d):
            (d / "check.out").write_text("".join((d / "check.out").read_text().splitlines(True)[:-1]))

        def forge_all(d):
            """Records and result of a proved candidate, presented for the unfinished one."""
            shutil.copyfile(base / "check.out", d / "check.out")
            reg_, _ = o.read_registration(reg)
            get = lambda n: json.loads((d / n).read_text())
            o.dump(d / "result.json", o.finish(reg_, get("inputs.json"), get("commands.json"), get("artifacts.json"), d))

        row("E01", *_1(refused(lambda: o.verify(altered("E01", bad, edit), reg, HERE / "cases" / "N01"))))
        row("E02", *_1(refused(lambda: o.verify(base, reg, other))))
        row("E03", *_1(refused(lambda: o.verify(altered("E03", base, lambda d: (d / "check.out").unlink()), reg, genuine))))
        row("E04", *_1(refused(lambda: o.verify(altered("E04", base, drop_end), reg, genuine))))
        changed = json.loads(reg.read_text())
        changed["obligations"] = changed["obligations"][:1]
        o.dump(out / "registration-reduced.json", changed)
        row("E05", *_1(refused(lambda: o.verify(base, out / "registration-reduced.json", genuine))))
        row("E06", *_1(refused(lambda: o.verify(base, reg, genuine, "0" * 64))))
        fake = altered("E07", bad, forge_all)
        case = HERE / "cases" / "N01"
        got = o.verify(fake, reg, case)
        row("E07", "CONSISTENT", detail="verify reads the forged verdict " + got["verdict"])
        word, _, fresh = o.replay(fake, reg, case, new, out / "E08", toolchain_sha256=digest[new])
        row("E08", word, detail="fresh verdict " + fresh["verdict"])
        o.verify(base, reg, genuine, base_manifest)
        row("E09", "CONSISTENT")
        word, _, _ = o.replay(base, reg, genuine, new, out / "E10", base_manifest, digest[new])
        row("E10", word)

    def registration(cid, change, expected=None):
        r = json.loads(reg.read_text())
        change(r)
        o.dump(out / f"{cid}.json", r)
        row(cid, *_1(refused(lambda: o.read_registration(out / f"{cid}.json", expected))))

    for cid, change, expected in (
            ("G01", lambda r: r.update(obligations=[]), None),
            ("G02", lambda r: r["obligations"].append(r["obligations"][0]), None),
            ("G03", lambda r: r["axioms"].append("sorryAx"), None),
            ("G04", lambda r: r.update(waived=["double_eq"]), None),
            ("G05", lambda r: None, "0" * 64)):
        if cid in only:
            registration(cid, change, expected)
    missing = only - {c for c, _ in rows}
    print(f"{sum(ok for _, ok in rows)}/{len(rows)} controls as registered; not run: {sorted(missing) or 'none'}")
    return 0 if rows and all(ok for _, ok in rows) and not missing else 1


def _1(pair):
    return pair[0], (), pair[1]


if __name__ == "__main__":
    sys.exit(main())
