import json
from pathlib import Path
import tempfile
import unittest

from runner import (GROUPS, MODULES, parse_inventory, parse_axioms, reconcile_axioms,
                    check_groups, seal, verify)

class RunnerTests(unittest.TestCase):
    def inventory_fixture(self):
        return "\n".join(f"RLT_DECL\t{m}\ttheorem\t{m}.t\tpropext" for m in sorted(MODULES))

    def test_inventory_complete(self):
        self.assertEqual(len(parse_inventory(self.inventory_fixture())), len(MODULES))

    def test_inventory_missing_module(self):
        with self.assertRaises(ValueError):
            parse_inventory(self.inventory_fixture().split("\n", 1)[1])

    def test_inventory_duplicate(self):
        fixture = self.inventory_fixture()
        with self.assertRaises(ValueError):
            parse_inventory(fixture + "\n" + fixture)

    def test_axioms_reconcile(self):
        inv = parse_inventory(self.inventory_fixture())
        name = sorted(inv)[0]
        src = f"#print axioms {name}"
        log = f"file.lean:1:0: '{name}' depends on axioms: [propext]"
        rec = reconcile_axioms(src, parse_axioms(log), inv)
        self.assertEqual(rec["listed"], 1)
        self.assertEqual(len(rec["unlisted_theorems"]), len(MODULES)-1)
        self.assertFalse(rec["violations"])

    def test_wrapped_axiom_record_f01(self):
        name = "LeanAgentProofs.Transcript.leadingResultIds_append_of_noResultHead"
        log = ("'before' depends on axioms: [propext]\n"
               f"'{name}' depends on axioms: [propext,\n"
               " Classical.choice,\n Quot.sound]\n"
               "'after' does not depend on any axioms\n")
        self.assertEqual(parse_axioms(log), {
            "before": ["propext"],
            name: ["Classical.choice", "Quot.sound", "propext"],
            "after": [],
        })

    def test_wrapped_duplicate_refused(self):
        row = "'t' depends on axioms: [propext,\n Quot.sound]\n"
        with self.assertRaises(ValueError):
            parse_axioms(row + row)

    def test_wrapped_truncated_refused(self):
        for log in ("'t' depends on axioms: [propext,\n Quot.sound",
                    "'t' depends on axioms: [propext,\n"
                    "'u' does not depend on any axioms\n",
                    "'t' depends on axioms: [propext,\n"
                    " 'u' does not depend on any axioms\n"):
            with self.subTest(log=log), self.assertRaises(ValueError):
                parse_axioms(log)

    def test_wrapped_malformed_refused(self):
        for log in ("'t' depends on axioms: [propext,\n ]",
                    "'t' depends on axioms: [propext,\n Quot.sound] extra",
                    "'t' depends on axioms: [propext,\n propext]",
                    "'t' depends on axioms: [propext,\n Quot.sound]]"):
            with self.subTest(log=log), self.assertRaises(ValueError):
                parse_axioms(log)

    def test_wrapped_unapproved_axiom_visible(self):
        inv = parse_inventory(self.inventory_fixture())
        name = sorted(inv)[0]
        inv[name]["axioms"] = ["propext", "sorryAx"]
        upstream = parse_axioms(f"'{name}' depends on axioms: [propext,\n sorryAx]")
        self.assertEqual(upstream[name], ["propext", "sorryAx"])
        rec = reconcile_axioms(f"#print axioms {name}", upstream, inv)
        self.assertIn(name, rec["violations"])

    def test_unlisted_bad_axiom_detected(self):
        inv = parse_inventory(self.inventory_fixture())
        name, other = sorted(inv)[:2]
        inv[other]["axioms"] = ["sorryAx"]
        rec = reconcile_axioms(f"#print axioms {name}", {name:["propext"]}, inv)
        self.assertIn(other, rec["violations"])

    def test_listed_axiom_mismatch(self):
        inv = parse_inventory(self.inventory_fixture())
        name = sorted(inv)[0]
        with self.assertRaises(ValueError):
            reconcile_axioms(f"#print axioms {name}", {name:[]}, inv)

    def test_missing_audit_output(self):
        inv = parse_inventory(self.inventory_fixture())
        name = sorted(inv)[0]
        with self.assertRaises(ValueError):
            reconcile_axioms(f"#print axioms {name}", {}, inv)

    def test_groups_valid(self):
        out = "\n".join("PASS "+g for g in GROUPS) + "\n41/41 test groups passed\n"
        self.assertTrue(check_groups(out)["ok"])
        self.assertFalse(check_groups(out.replace("PASS loop basics\n", ""))["ok"])
        self.assertFalse(check_groups(out + "PASS unexpected\n")["ok"])
        self.assertFalse(check_groups(out + "FAIL loop basics: failure\n")["ok"])

    def test_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/"test.log").write_text("PASS")
            seal(p)
            verify(p)
            (p/"test.log").write_text("FAIL")
            with self.assertRaises(ValueError):
                verify(p)

    def test_manifest_missing_extra(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/"test.log").write_text("PASS")
            seal(p)
            (p/"extra").write_text("fake")
            with self.assertRaises(ValueError):
                verify(p)
            (p/"extra").unlink()
            (p/"test.log").unlink()
            with self.assertRaises(ValueError):
                verify(p)

    def test_manifest_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/"test.log").write_text("PASS")
            seal(p)
            (p/"test.log").unlink()
            (p/"test.log").symlink_to("manifest.json")
            with self.assertRaises(ValueError):
                verify(p)

if __name__ == "__main__":
    unittest.main()
