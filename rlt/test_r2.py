import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import runner as r

class R2Tests(unittest.TestCase):
    def groups(self):
        return "".join("PASS "+g+"\n" for g in r.GROUPS)+"41/41 test groups passed\n"

    def test_skip_blocks(self):
        for marker in ("SKIP missing fd", "  SKIP missing aws", "\tSKIP rg"):
            self.assertEqual(r.status_for_tests("PASS", self.groups()+marker+"\n"),"BLOCKED")

    def test_pass_requires_exact_groups(self):
        self.assertEqual(r.status_for_tests("PASS",self.groups()),"PASS")
        self.assertEqual(r.status_for_tests("PASS",self.groups()+"PASS extra\n"),"FAIL")
        self.assertEqual(r.status_for_tests("PASS",self.groups()+"FAIL bad\n"),"FAIL")
        self.assertEqual(r.status_for_tests("TIMEOUT",self.groups()),"TIMEOUT")

    def test_warning(self):
        for warning in ("declaration uses 'sorry'", "declaration uses `sorry`", "declaration uses sorry"):
            self.assertTrue(r.warning_seen("warning: "+warning))
        self.assertFalse(r.warning_seen("proof build complete"))

    def fixture_log(self, omit=None, aws="aws-cli/2.31.0"):
        return "".join("RLT_FIXTURE\t"+json.dumps({"name":n,"status":0,"version":aws if n=="aws" else "version 1",
                  "path":"/usr/bin/"+n,"sha256":"0"*64})+"\n" for n in r.FIXTURES if n!=omit)

    def test_fixtures(self):
        self.assertEqual(set(r.fixture_rows(self.fixture_log())),set(r.FIXTURES))
        with self.assertRaises(ValueError): r.fixture_rows(self.fixture_log(omit="fd"))
        with self.assertRaises(ValueError): r.fixture_rows(self.fixture_log(aws="aws-cli/1.2.0"))
        with self.assertRaises(ValueError): r.fixture_rows(self.fixture_log()*2)

    def inventory_data(self):
        mods=sorted(r.MODULES)
        names=[f"{mods[i%len(mods)]}.t{i}" for i in range(490)]
        declarations=[f"RLT_DECL\t{mods[i%len(mods)]}\ttheorem\t{n}\tpropext" for i,n in enumerate(names)]
        declarations += [f"RLT_DECL\t{mods[0]}\tdefinition\td{i}\t" for i in range(147)]
        types=[f'RLT_TYPE\t{n}\t"True"' for n in names]
        selected=names[:156]
        audit="".join(f"#print axioms {n}\n" for n in selected)
        axioms="".join(f"'{n}' depends on axioms: [propext]\n" for n in selected)
        statements="".join(f"STMT\t{n}\tTrue\n" for n in selected)+"STMT_END\n"
        inv="\n".join(declarations+types+["RLT_END\t637\t490"])+"\n"
        return inv,audit,axioms,statements

    def test_complete_inventory_and_mutations(self):
        inv,audit,axioms,statements=self.inventory_data()
        with patch.object(r,"INVENTORY_DIGEST",r.digest_bytes(r.canonical(r.parse_inventory(inv)))), \
             patch.object(r,"STATEMENTS_DIGEST",r.digest_bytes(statements.encode())):
            self.assertEqual(len(r.validate_inventory(inv,audit,axioms,statements)[2]),490)
            for bad in (inv.replace("RLT_END\t637\t490\n",""),
                        inv.replace("RLT_END\t637\t490","RLT_END\t637\t489"),
                        inv.replace("\ttheorem\t","\tdefinition\t",1),
                        inv.replace("RLT_TYPE\t","IGNORED\t",1),
                        "\n".join([l for l in inv.splitlines() if not (l.startswith("RLT_TYPE\t") and ".t489\t" in l)])+"\n",
                        inv.replace("\tpropext","\tsorryAx",1)):
                with self.subTest(bad=bad[:100]),self.assertRaises(ValueError):
                    r.validate_inventory(bad,audit,axioms,statements)
            with self.assertRaises(ValueError): r.validate_inventory(inv,audit,axioms,statements.replace("True","False",1))

    def test_source_blob_and_mode(self):
        data=b"data"
        blob=hashlib.sha1(b"blob 4\0"+data).hexdigest()
        tree=r.parse_tree(f"100644 blob {blob}\tfile\n")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); p=root/"file"; p.write_bytes(data)
            r.check_source(root,tree)
            p.chmod(0o755)
            with self.assertRaises(ValueError): r.check_source(root,tree)
            p.chmod(0o644); p.write_bytes(b"bad")
            with self.assertRaises(ValueError): r.check_source(root,tree)
            p.unlink(); p.symlink_to("/etc/passwd")
            with self.assertRaises(ValueError): r.check_source(root,tree)

    def test_tree_rejects_invalid_paths(self):
        for path in ("../file","/file","a/../file"):
            with self.assertRaises(ValueError): r.parse_tree("100644 blob "+"0"*40+"\t"+path)

    def test_toolchain_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"a").write_text("file")
            manifest,links=r.toolchain_manifest(root)
            with patch.object(r,"TREE_COUNT",1),patch.object(r,"TOOLCHAIN_DIGEST",r.digest_bytes(manifest.encode())):
                self.assertTrue(r.toolchain_matches(manifest))
                self.assertFalse(r.toolchain_matches(manifest+"x"))
                self.assertFalse(r.toolchain_matches(manifest.replace("a\n","b\n")))
            (root/"bad").symlink_to("/etc/passwd")
            with self.assertRaises(ValueError): r.toolchain_manifest(root)

    def test_schema_resealed_false_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); gates=r.GATES.copy(); gates["A01"]="BLOCKED"
            r.dump(root/"report.json",{"schema":r.SCHEMA,"baseline":r.PIN,"accepted":False,"gates":gates})
            r.dump(root/"commands.json",[]); r.seal(root)
            self.assertEqual(r.verify_evidence(root)["A01"],"BLOCKED")
            with self.assertRaises(ValueError): r.verify_evidence(root,"0"*64)
            for gate in ("A01","A02","A03","A04","A05","A07"):
                bad=gates.copy(); bad[gate]="PASS"
                r.dump(root/"report.json",{"schema":r.SCHEMA,"baseline":r.PIN,"accepted":False,"gates":bad})
                r.seal(root); r.verify(root)
                with self.subTest(gate=gate),self.assertRaises(ValueError): r.verify_evidence(root)
