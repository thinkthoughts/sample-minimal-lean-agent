"""The decision and evidence rules of the obligation checker, on recorded facts. No Lean, sandbox, model or key.

RLT_OBLIGATIONS selects another copy of obligations.py."""
import gzip
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
FILE = Path(os.environ.get("RLT_OBLIGATIONS", HERE / "obligations" / "obligations.py")).resolve()
spec = importlib.util.spec_from_file_location("obligations_under_test", FILE)
o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(o)
PACK = {c["id"]: c for c in json.loads(gzip.decompress((HERE / "r3" / "recorded-controls.json.gz").read_bytes()))["controls"]}
REGISTERED = {c["id"]: c for c in json.loads((HERE / "r3" / "controls.json").read_text())["controls"]}


def judge(c, **change):
    c = c | change
    return o.judge(c["registration"], c["inputs"], c["commands"], c["artifacts"], c["facts"])


def facts(c, change):
    rows = [json.loads(l) for l in c["facts"].splitlines()]
    rows = change(rows) or rows
    rows[-1] = {"r": "end", "records": len(rows) - 1}
    return "".join(json.dumps(r) + "\n" for r in rows)


class Decision(unittest.TestCase):
    def test_every_recorded_control(self):
        self.assertEqual(set(PACK), {k for k, v in REGISTERED.items() if v["area"] == "proof"})
        for cid, c in PACK.items():
            with self.subTest(cid):
                got = judge(c)
                self.assertEqual(got["verdict"], REGISTERED[cid]["expected"])
                if REGISTERED[cid].get("reason"):
                    self.assertIn(REGISTERED[cid]["reason"], got["reasons"])

    def test_one_open_obligation_decides(self):
        got = judge(PACK["N12"])
        self.assertEqual(sorted(x["status"] for x in got["obligations"].values()), ["FAIL", "PASS", "PASS"])
        self.assertEqual(got["verdict"], "FAIL")

    def test_combine(self):
        self.assertEqual(o.combine([]), "BLOCKED")
        self.assertEqual(o.combine(["PASS", "PASS"]), "PASS")
        self.assertEqual(o.combine(["PASS", "BLOCKED"]), "BLOCKED")
        self.assertEqual(o.combine(["TIMEOUT", "BLOCKED"]), "TIMEOUT")
        self.assertEqual(o.combine(["TIMEOUT", "FAIL", "PASS"]), "FAIL")
        self.assertEqual(o.combine(["PASS", "unheard of"]), "BLOCKED")

    def test_each_rule_alone(self):
        """One fact changed in a passing record, so that no other rule can cover for the one under test."""
        good = PACK["P01"]

        def named(record, **fields):
            def change(rows):
                hit = [r for r in rows if r["r"] == record]
                hit[0].update(fields)
            return facts(good, change)

        cases = {
            "sorry in the proof term": (named("obligation", axioms=["sorryAx"]), "FAIL", "AXIOM_NOT_PERMITTED"),
            "declared, unused axiom": (facts(good, lambda r: r[:1] + [{"r": "axiom", "name": "x"}] + r[1:]), "FAIL", "AXIOM_NOT_PERMITTED"),
            "statement": (named("obligation", statement="statement u0 r[0]\nc _.\"True\" "), "FAIL", "STATEMENT_DIFFERS"),
            "definition": (named("definition", text="def changed"), "FAIL", "STATEMENT_DIFFERS"),
            "absent": (named("obligation", kind="absent"), "FAIL", "MISSING"),
            "kind": (named("obligation", kind="definition"), "FAIL", "WRONG_KIND"),
            "kernel": (named("kernel", accepted=False, message="while replaying 'x':\n(kernel) declaration type mismatch"), "FAIL", "KERNEL_REJECTED"),
            "kernel limit": (named("kernel", accepted=False, message="(kernel) deep recursion detected"), "BLOCKED", "KERNEL_UNDECIDED"),
            "kernel, ambiguous": (named("kernel", accepted=False, message="'(kernel) type expected':\n(kernel) deterministic timeout"), "BLOCKED", "KERNEL_UNDECIDED"),
            "kernel skipped it": (named("kernel", skipped=["double_eq"]), "BLOCKED", "KERNEL_UNDECIDED"),
            "open term": (facts(good, lambda r: r[:1] + [{"r": "open_term", "name": "x"}] + r[1:]), "FAIL", "OPEN_TERM"),
            "redeclared": (facts(good, lambda r: r[:1] + [{"r": "redeclared", "name": "x"}] + r[1:]), "FAIL", "REDECLARES_TOOLCHAIN_NAME"),
            "Lean version": (named("header", lean="4.37.0"), "BLOCKED", "INPUT_MISMATCH"),
            "obligation record lost": (facts(good, lambda r: [x for x in r if x.get("name") != "rev_len"]), "BLOCKED", "CHECK_FAILED"),
            "no end": ("".join(good["facts"].splitlines(True)[:-1]), "BLOCKED", "CHECK_FAILED"),
            "record lost, end kept": ("".join(good["facts"].splitlines(True)[:-2] + good["facts"].splitlines(True)[-1:]), "BLOCKED", "CHECK_FAILED"),
            "nothing": ("", "BLOCKED", "CHECK_FAILED"),
        }
        for name, (text, verdict, reason) in cases.items():
            with self.subTest(name):
                got = judge(good, facts=text)
                self.assertEqual(got["verdict"], verdict)
                self.assertIn(reason, got["reasons"])

    def test_process_results(self):
        good = PACK["P01"]
        for label, status, code, verdict in (("build-Main", "ERROR", 1, "BLOCKED"), ("build-Defs", "ERROR", 137, "BLOCKED"),
                                             ("build-Main", "TIMEOUT", None, "TIMEOUT"), ("check", "ERROR", 1, "BLOCKED"),
                                             ("check", "TIMEOUT", None, "TIMEOUT"), ("check", "DONE", 1, "BLOCKED")):
            with self.subTest(label=label, status=status):
                changed = [c | {"status": status, "returncode": code} if c["label"] == label else c for c in good["commands"]]
                self.assertEqual(judge(good, commands=changed)["verdict"], verdict)
        self.assertEqual(judge(good, commands=[])["verdict"], "BLOCKED")
        self.assertEqual(judge(good, artifacts={})["verdict"], "BLOCKED")
        self.assertEqual(judge(good, inputs=good["inputs"] | {"toolchain_sha256": "0" * 64})["verdict"], "BLOCKED")

    def test_affected_versions(self):
        for v in ("4.31.0", "4.32.1", "4.32.2-rc1", "4.33.0-rc1", "3.9.0", "nightly"):
            self.assertTrue(o.affected(v), v)
        for v in ("4.32.2", "4.33.0", "4.37.1"):
            self.assertFalse(o.affected(v), v)


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        p = patch.object(o, "checker_digests", lambda: PACK["P01"]["inputs"]["checker"])
        p.start()
        self.addCleanup(p.stop)

    def evidence(self, cid):
        d = self.tmp / cid
        d.mkdir()
        for n, text in PACK[cid]["files"].items():
            (d / n).write_text(text)
        return d, HERE / "obligations" / "registration.json", HERE / "obligations" / "cases" / cid

    def refuse(self, *args):
        with self.assertRaises(o.Refused):
            o.verify(*args)

    def test_genuine(self):
        d, reg, case = self.evidence("P01")
        self.assertEqual(o.verify(d, reg, case)["verdict"], "PASS")
        self.assertEqual(o.verify(d, reg, case, o.sha((d / "manifest.json").read_bytes()))["verdict"], "PASS")
        self.refuse(d, reg, case, "0" * 64)

    def test_bound_to_candidate_registration_and_checker(self):
        d, reg, case = self.evidence("P01")
        self.refuse(d, reg, case.parent / "P02")
        other = json.loads(reg.read_text())
        other["obligations"].pop()
        o.dump(self.tmp / "other.json", other)
        self.refuse(d, self.tmp / "other.json", case)
        with patch.object(o, "checker_digests", lambda: {"Check.lean": "0" * 64, "obligations.py": "0" * 64}):
            self.refuse(d, reg, case)

    def test_edited_and_resealed(self):
        d, reg, case = self.evidence("N01")
        self.assertEqual(o.verify(d, reg, case)["verdict"], "FAIL")
        r = json.loads((d / "result.json").read_text())
        r["verdict"], r["reasons"] = "PASS", []
        o.dump(d / "result.json", r)
        self.refuse(d, reg, case)
        o.seal(d)
        self.refuse(d, reg, case)

    def test_missing_extra_and_linked_files(self):
        d, reg, case = self.evidence("P01")
        (d / "note.txt").write_text("x")
        self.refuse(d, reg, case)
        o.seal(d)
        self.refuse(d, reg, case)
        (d / "note.txt").unlink()
        (d / "check.err").unlink()
        o.seal(d)
        self.refuse(d, reg, case)
        (d / "check.err").symlink_to("/dev/null")
        self.refuse(d, reg, case)

    def test_registration_rules(self):
        reg = json.loads((HERE / "obligations" / "registration.json").read_text())
        for name, change in {"empty": {"obligations": []}, "twice": {"obligations": reg["obligations"][:1] * 2},
                             "sorry": {"axioms": ["sorryAx"]}, "extra": {"waived": []}, "path": {"modules": [{"name": "../x", "role": "proof"}]},
                             "nothing to prove": {"modules": reg["modules"][:1]}, "no limit": {"limits": {"build_seconds": 0, "check_seconds": 1}}}.items():
            with self.subTest(name), self.assertRaises(o.Refused):
                o.dump(self.tmp / "r.json", reg | change)
                o.read_registration(self.tmp / "r.json")
        (self.tmp / "r.json").write_text('{"id": 1, "id": 2}')
        with self.assertRaises(o.Refused):
            o.read_registration(self.tmp / "r.json")


if __name__ == "__main__":
    unittest.main()
