# RLT-PI-001A — reciprocal reconciliation and acceptance hold

2026-12-24. **A07 NOT ACCEPTED.** This record supersedes the gate interpretation in 001A-R1-VPS-RESULT.md and 001A-INTAKE-A06.md without rewriting the original records.

Baseline `642ebb3282f7edf9b2e52e40a557e1824af61006`; R1 runner `5c33ec580d47e2c507b13881f07ebb175eafd87b`.

## Frozen evidence intake

Separate reviewer archive digest `1ee3db802f52192e76b8370e274d5429c487ec8f6f68fda01cdc80eddd95035d`; separate manifest digest `c61f2db5efd2fc7550bc2724a952a752eb1689b3959476c53bdd274a8c6710a7`. Both match the operator-provided values; all 212 manifest members and seven internal manifests checked; the three separately uploaded report files match their archived copies byte for byte.

Original VPS intake digest remains `733cbd5050fd6f43ae4f36afc3c2c8ad800cf4bdbff23884ec8e1ae4f40226aa`. VPS R1 and separate review run5 have byte-identical declaration inventory, upstream axiom output, source tree, runner input hashes, toolchain hash records, executable hash and source scan.

| Gate | VPS R1 corrected disposition | Separate review |
|---|---|---|
| A01–A04 | Recorded PASS, corroborated for frozen baseline; runner qualification withheld | PASS, additionally checked with Lean's leanchecker and a separate axiom traversal |
| A05 | BLOCKED: two SKIP sections (fd and AWS CLI), despite 41 PASS labels | PASS in fifth run, 41/41 and no skipped sections |
| A06 | Scoped mapping reviewed; qualified by separate-review findings | Review submitted, all 12 groups mapped; scope/wording gaps recorded |
| A07 | NOT ACCEPTED | Not claimed |

The reviewer preserved five baseline attempts including blockers, incorrect prerequisite provisioning and partial execution. The source inventory and audit agree: 637 declarations, 490 theorem declarations, 156 listed, no unapproved axioms recorded. Leanchecker uses Lean's own kernel; it is an additional replay route, not 001C's independent kernel.

## Reconciliation

The independent reviewer independently demonstrated false acceptance by R1 beyond F01. Eight of 18 log/archive controls failed (two concern documented limitations), and 14 of 20 deliberately weakened runners survived the existing regression tests (one may be equivalent; classification needs review). An altered-baseline control also demonstrated inadequate proof-checking coverage (the fixed baseline pin was deliberately substituted for the control). The real frozen baseline is not thereby shown to contain an invalid proof. The fixed baseline's separately recorded leanchecker runs succeeded.

F01 wrapped-record repair remains corroborated. The original A05 PASS disposition is withdrawn for both VPS runs; no run was erased or rewritten.

The separate A06 reviewed the same 12 property groups. The principal non-security research qualifications are: a pure truncation bound does not ensure the final tool output obeys it; algebraic pairing alone does not imply observational provenance; and the token-cap statement needs the strict premise used in the theorem. The reviewer also supplied evidence of specification weakness, compiler/runtime trust assumptions, and boundary testing gaps. These are not assertions that the headline proofs fail. The full private reviewer materials are retained separately.

## R2 requirements (proposed; not executed)

Before any acceptance:
- Require positive in-sandbox fixture preflight and reject skipped test sections. Full 41 distinct executed groups, zero skips.
- Require direct kernel rechecking of every applicable implementation and proof module; record declaration types, exact frozen scope/counts and check completeness of module inventory.
- Register trusted toolchain release and full relevant file digests; record unresolved supply-chain assumptions.
- Harden isolation and post-build source integrity checks; complete private review of boundary issues before any further reliance on untrusted build execution.
- Correct warning detection and source scan coverage, and add end-to-end gate controls and mutation testing.
- Require a sealed evidence set conforming to an explicit schema; distinguish integrity and acceptance, retain failures and externally bind the manifest.
- Preserve proof of F01 regression, pin original baseline, register R2 controls before running, then replay with complete fixtures on both environments.
- Reconcile the qualified A06 matrix and independently review remaining boundaries. No A07 PASS merely on reviewer agreement.

The archive and reproduction material are not published here. Potential security-sensitive details are withheld pending coordinated review. The original baseline and main branch remain unchanged.
