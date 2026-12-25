"""R3 controls T01 to T15: the real `replay()` and `main()` with recorded output in place of the Lean commands.

The records in r3/genuine-logs.json.gz come from a real run on the frozen baseline. Git commands and all file
checks run for real. No Lean, sandbox, model, key or network is needed. RLT_RUNNER selects another runner file."""
import contextlib
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
RUNNER = Path(os.environ.get("RLT_RUNNER", HERE / "runner.py")).resolve()
spec = importlib.util.spec_from_file_location("runner_under_test", RUNNER)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
LOGS = json.loads(gzip.decompress((HERE / "r3" / "genuine-logs.json.gz").read_bytes()))
REPO = HERE.parent
TOOLS = "0" * 64 + "  bin/lean\n"


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.tool = self.tmp / "toolchain"
        (self.tool / "bin").mkdir(parents=True)
        for n in ("lean", "lake", "leanc", "leanchecker"):
            (self.tool / "bin" / n).write_text("placeholder")
        self.count = 0

    def run_with(self, change=None, on=None, logs=None):
        """change: label -> (status, returncode, log text or None). on: label -> action(source directory)."""
        change, on, logs = change or {}, on or {}, LOGS | (logs or {})
        self.count += 1
        out, seen, real = self.tmp / f"out{self.count}", [], r.Run.command

        def command(run, label, argv, *, isolated=False):
            seen.append(label)
            if not isolated and label not in change:
                return real(run, label, argv)
            box = run.sandbox
            src = Path(box[[i for i, x in enumerate(box) if x == "/src"][0] - 1]) if box else None
            status, code, text = change.get(label, ("PASS", 0, None))
            text = logs.get(label, "") if text is None else text
            if status == "PASS" and label == "build-executable":
                self.write(src / ".lake/build/bin/lean-agent", 0o755)
            if status == "PASS" and label == "build-proofs":
                for f in [src / "LeanAgent.lean", *(src / "LeanAgent").rglob("*.lean"), *(src / "proofs").rglob("*.lean")]:
                    rel = f.relative_to(src / "proofs" if (src / "proofs") in f.parents else src)
                    self.write(src / ".lake/build/lib/lean" / rel.with_suffix(".olean"))
            if label in on:
                on[label](src)
            (run.out / f"{label}.log").write_text(text)
            run.commands.append({"label": label, "argv": argv, "status": status, "returncode": code, "seconds": 0})
            return status, text

        args = ["runner.py", "run", "--source", str(REPO), "--toolchain", str(self.tool), "--out", str(out), "--reviewer", "test"]
        err = io.StringIO()
        with self.host(), patch.object(r.Run, "command", command), patch("sys.argv", args), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = r.main()
        report = json.loads((out / "report.json").read_text())
        return code, report["gates"], out, seen, err.getvalue() + json.dumps(report["notes"])

    @contextlib.contextmanager
    def host(self):
        with patch.object(os, "geteuid", lambda: 1000), patch.object(shutil, "which", lambda n: "/usr/bin/" + n), \
                patch.object(r, "toolchain_manifest", lambda root: (TOOLS, {})), patch.object(r, "TREE_COUNT", 1), \
                patch.object(r, "TOOLCHAIN_DIGEST", r.digest_bytes(TOOLS.encode())):
            yield

    def write(self, path, mode=0o644):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("compiled")
        path.chmod(mode)

    def verify(self, out):
        with self.host():
            return r.verify_evidence(out)

    def cli(self, *args):
        with self.host(), patch("sys.argv", ["runner.py", *map(str, args)]), \
                contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(io.StringIO()):
            return r.main(), o.getvalue()

    def edit(self, out, name, change):
        value = json.loads((out / name).read_text())
        change(value)
        r.dump(out / name, value)
        with self.host():
            r.seal(out)

    def test_T01_genuine_baseline(self):
        code, gates, out, _, notes = self.run_with()
        self.assertEqual([gates[f"A0{i}"] for i in range(1, 8)], ["PASS"] * 5 + ["PENDING"] * 2, notes)
        self.assertEqual(code, 0, notes)
        self.verify(out)

    def test_T02_source_changed_withdraws_all(self):
        code, gates, *_ = self.run_with(on={"tests": lambda src: (src / "Main.lean").write_text("changed")})
        self.assertEqual(code, 1)
        self.assertEqual(gates["A01"], "FAIL")
        self.assertNotIn("PASS", gates.values())

    def test_T03_failed_intake_refuses_later_pass(self):
        _, _, out, *_ = self.run_with()
        self.edit(out, "report.json", lambda v: v["gates"].update(A01="FAIL"))
        with self.assertRaisesRegex(ValueError, "A01|intake"):
            self.verify(out)

    def test_T04_exception_charged_to_its_stage(self):
        with patch.object(r, "validate_inventory", side_effect=RuntimeError("synthetic")):
            code, gates, *_ = self.run_with()
        self.assertEqual(code, 1)
        self.assertNotIn(gates["A04"], ("PASS", "PENDING"))
        self.assertEqual(gates["A01"], "PASS")

    def test_T05_timeout_while_reading_the_pin(self):
        for label in ("head", "clean", "tree"):
            with self.subTest(label):
                _, gates, *_ = self.run_with({label: ("TIMEOUT", None, "")})
                self.assertEqual(gates["A01"], "TIMEOUT")

    def test_T06_rejection_outlives_a_later_timeout(self):
        _, gates, *_ = self.run_with({"check-implementation": ("FAIL", 1, "found a problem"), "check-proofs": ("TIMEOUT", None, "")})
        self.assertEqual(gates["A03"], "FAIL")

    def test_T07_signal_is_no_rejection(self):
        run = r.Run(self.tmp, "test", 20)
        self.assertEqual(run.command("signal", ["/bin/sh", "-c", "kill -9 $$"])[0], "BLOCKED")
        self.assertEqual(run.command("relayed", ["/bin/sh", "-c", "exit 137"])[0], "BLOCKED")
        self.assertEqual(run.command("refusal", ["/bin/sh", "-c", "exit 1"])[0], "FAIL")
        _, gates, *_ = self.run_with({"check-proofs": ("BLOCKED", 137, "")})
        self.assertEqual(gates["A03"], "BLOCKED")

    def test_T08_silent_checker(self):
        for label in ("check-implementation", "check-proofs"):
            _, gates, *_ = self.run_with({label: ("PASS", 0, "")})
            self.assertNotEqual(gates["A03"], "PASS")

    def test_T09_checker_misses_one_module(self):
        text = LOGS["check-proofs"].replace("replaying LeanAgentProofs.Truncation\n", "")
        self.assertNotEqual(text, LOGS["check-proofs"])
        _, gates, *_ = self.run_with({"check-proofs": ("PASS", 0, text)})
        self.assertNotEqual(gates["A03"], "PASS")

    def test_T10_other_runner_version(self):
        _, _, out, *_ = self.run_with()
        self.edit(out, "runner-inputs.json", lambda v: v.update({"runner.py": "0" * 64}))
        with self.assertRaisesRegex(ValueError, "runner"):
            self.verify(out)

    def test_T11_consistent_evidence_of_a_failed_run(self):
        code, gates, out, *_ = self.run_with({"tests": ("FAIL", 1, None)})
        self.assertEqual((code, gates["A05"]), (1, "FAIL"))
        code, text = self.cli("verify", out)
        self.assertIn("CONSISTENT", text)
        self.assertIn("A05 FAIL", text)
        self.assertNotIn("schema PASS", text)
        self.assertNotEqual(self.cli("verify", out, "--require-gates")[0], 0)
        _, _, good, *_ = self.run_with()
        self.assertEqual(self.cli("verify", good, "--require-gates")[0], 0)

    def test_T12_source_scan_is_exact(self):
        self.assertTrue(hasattr(r, "source_scan"), "no source_scan")
        real = r.source_scan
        for name, scan in {"one more": lambda *a: real(*a) + [{"path": "x.lean", "line": 1, "text": "admit"}],
                           "one fewer": lambda *a: real(*a)[1:], "none": lambda *a: []}.items():
            with self.subTest(name), patch.object(r, "source_scan", scan):
                self.assertNotEqual(self.run_with()[1]["A04"], "PASS")

    def test_T13_failed_builds(self):
        for label, blocked in (("build-executable", ("A02", "A03", "A04", "A05")), ("build-proofs", ("A03", "A04"))):
            for status, code in (("FAIL", 1), ("TIMEOUT", None)):
                with self.subTest(label=label, status=status):
                    exit_, gates, *_ = self.run_with({label: (status, code, "")})
                    self.assertEqual(exit_, 1)
                    self.assertFalse([g for g in blocked if gates[g] == "PASS"])
                    self.assertEqual(gates[blocked[0]], status)

    def test_T14_isolation(self):
        for change in (("FAIL", 1, ""), ("PASS", 0, "something else")):
            exit_, gates, _, seen, _ = self.run_with({"isolation": change})
            self.assertEqual((exit_, gates["A01"]), (1, "BLOCKED"))
            self.assertEqual(seen[-1], "isolation")

    def test_T15_other_commit(self):
        exit_, gates, _, seen, _ = self.run_with({"head": ("PASS", 0, "0" * 40 + "\n")})
        self.assertEqual((exit_, gates["A01"]), (1, "FAIL"))
        self.assertNotIn("isolation", seen)

    def test_audit_commands_decide(self):
        for label in ("inventory", "upstream-axioms", "statements"):
            for status, code in (("FAIL", 1), ("TIMEOUT", None), ("BLOCKED", 137)):
                with self.subTest(label=label, status=status):
                    self.assertEqual(self.run_with({label: (status, code, None)})[1]["A04"], status)


if __name__ == "__main__":
    unittest.main()
