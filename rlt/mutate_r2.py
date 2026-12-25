"""Registered safe Python gate mutations; no attack code or unpublished controls."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

MUTANTS = {
    "M01-ignore-skips": ('if checked["skipped"]:', 'if False:'),
    "M02-ignore-command-status": ('if command_status != "PASS":', 'if False:'),
    "M03-ignore-aws-version": ('if name == "aws" and not re.search', 'if False and not re.search'),
    "M04-ignore-fixture-completeness": ('if set(rows) != set(FIXTURES):', 'if False:'),
    "M05-ignore-external-digest": ('if expected_manifest is not None and sha(out/"manifest.json") != expected_manifest:', 'if False:'),
    "M06-ignore-toolchain-digest": ('and digest_bytes(manifest.encode()) == TOOLCHAIN_DIGEST', ''),
    "M07-ignore-source-mode": (' or bool(p.stat().st_mode & 0o111) != (mode == "100755")',''),
    "M08-ignore-type-completeness": ('if set(types) != {n for n, v in rows.items() if v["kind"] == "theorem"}:', 'if False:'),
}
def main():
    base=Path(__file__).resolve().parent
    source=(base/"runner.py").read_text()
    survivors=[]
    for name,(old,new) in MUTANTS.items():
        if source.count(old)!=1: raise ValueError("mutation target not unique: "+name)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"runner.py").write_text(source.replace(old,new,1))
            for f in ("test_runner.py","test_r2.py"): shutil.copyfile(base/f,root/f)
            shutil.copytree(base/"obligations",root/"obligations",ignore=shutil.ignore_patterns("cases","__pycache__"))
            proc=subprocess.run([sys.executable,"-m","unittest","-q"],cwd=root,
                                stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            # A broken mutant is not counted as a guard rejection.
            if proc.returncode==0 or "FAILED (failures=" not in proc.stdout:
                survivors.append(name); print(name,"SURVIVED OR INVALID")
            else: print(name,"REJECTED")
    print(f"{len(MUTANTS)-len(survivors)}/{len(MUTANTS)} rejected")
    return bool(survivors)
if __name__=="__main__": sys.exit(main())
