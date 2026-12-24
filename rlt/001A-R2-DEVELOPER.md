# RLT-PI-001A-R2 developer candidate

Registered at 75ddbff3863f517393e9b30ee075c21d5c1d0e3e. Baseline remains 642ebb3282f7edf9b2e52e40a557e1824af61006. No upstream code or old evidence changed.

## Results and limitations

- Python compile and 25/25 developer unit tests PASS (16 retained R1, nine R2).
- Eight targeted Python gate mutations rejected after developer test refinement. An initial mutation trial rejected six of eight; one surviving redundant guard was replaced by the command-status control and one strengthened test checks an unlisted theorem type. This is development testing, not a blind mutation challenge or a repeat of the independent reviewer's 20-mutant experiment.
- Independent run2 sparse test log classifies BLOCKED, run5 complete log PASS; registered inventory and explicit-statement digests reproduced from existing frozen reviewer evidence.
- Missing-toolchain negative replay correctly produced A01 BLOCKED and evidence integrity/schema verification. No actual Lean 4.31.0 or namespace build replay in this developer environment.
- R2 remains a candidate. Full in-sandbox fixture and Lean probe execution, exact installed tree comparison, module checks, readonly source integration and separate reviewer challenge are outstanding. A06 and A07 remain PENDING. A03 is same-kernel replay, not independent kernel verification. The evidence schema checks consistency, not authenticity of execution. The toolchain reference was observed by the independent reviewer, not authenticated as a publisher signature.
- The public branch contains no private reproduction attachments; coordinate isolation findings separately. The original source remains unchanged.

## Replay

From this branch at a detached candidate pin, run:

    python3 -m unittest discover -s rlt -v
    python3 rlt/mutate_r2.py
    TOOLCHAIN=$(elan run leanprover/lean4:v4.31.0 lean --print-prefix)
    python3 rlt/runner.py run --source "$PWD" --toolchain "$TOOLCHAIN" --out "$OUT" --reviewer dan-vps
    python3 rlt/runner.py verify "$OUT" --expected-manifest "$EXTERNAL_MANIFEST_SHA"

Use a fresh OUT directory and record nonzero status and logs without editing or resealing. Fixtures are rg, fd, AWS CLI v2, python3, curl, tar; their actual sandbox presence and versions are tested by R2. A05 must not pass if any test skips. If blocked, retain that run and provision dependencies before another fresh replay. Record the external manifest digest outside the evidence tree. Do not label any run accepted without A06/A07 resolution.
