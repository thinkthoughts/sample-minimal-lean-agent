# RLT-PI-001A R3: verification runner (registration)

2026-12-24. **REGISTERED BEFORE IMPLEMENTATION.** Every control result below is an expectation. Controls and expected outcomes are in [r3/controls.json](r3/controls.json).

| Pin | Value |
|---|---|
| Upstream baseline | `642ebb3282f7edf9b2e52e40a557e1824af61006`, Lean 4.31.0 |
| Starting point | R2 candidate `c0a33e5`, kept unchanged on `rlt-pi-001a-r2` |
| Work branch | `rlt-pi-001a-r3` |
| Upstream candidate branch | `rlt-pi-001a-r3-upstream`, from the baseline |

R3 stays inside 001A. 001B (correspondence and negative controls for LeanAgent) stays closed until A07 is accepted. A06 and A07 stay PENDING.

## Where 001A stands

**Accepted:** nothing yet. A07 is NOT ACCEPTED and R2-08 is outstanding.

| Item | State |
|---|---|
| A01 to A04 on the frozen baseline | corroborated by two replays; runner qualification withheld |
| A05 | PASS only in independent run5; both VPS runs are BLOCKED by skipped sections |
| A06 | 12 of 12 groups mapped twice; qualifications open |
| F01, wrapped axiom records | corrected in R1, corroborated |
| R-01, R-02, R-03, R-05, R-06, R-08, R-09 | correction candidates in R2, never executed against real Lean |
| R-04, isolation boundary | correction candidate in R2; private review still required |
| R-07, untested gate logic | partly addressed: nothing drives `replay()` |
| U-01 to U-09, upstream boundary and wording | open, outside R3 |

**False acceptance already reproduced (R1):** skipped tests counted as passes; a theorem of `False` that no kernel checked; a headline theorem replaced by `True`; 481 of 637 inventory rows lost; a gate edited from FAIL to PASS and resealed.

**Open correspondence questions (A06), for the 001B stage:** the bash tool can exceed the proved truncation bound (U-01); property 6 is false as worded at equality (U-02); "exactly one result" says nothing about the real result surviving (U-03). R3 changes none of them.

## Observed today, before this registration

The first real run of the unmodified R2 candidate, on x86_64 Linux with every pinned prerequisite present:

| ID | Observation | Kind |
|---|---|---|
| **D1** | A05 passed, then the runner refused its own evidence: `check_groups` holds a tuple where the stored JSON holds a list | false refusal |
| **D2** | A04 stopped at PENDING: nine lines matched `admit`, all of them uses or mentions of the method `AgentSession.admit` | false refusal |

So **R2 cannot accept the genuine baseline**. Its 25 tests pass because none of them runs the whole path.

## Hypotheses to investigate

Found by reading R2. Each is tested on R2 first, then on the candidate. A hypothesis that fails is reported as such.

| ID | Hypothesis |
|---|---|
| **H1** | A01 can end FAIL (source changed during the run) while A02 to A05 stay PASS, and `verify` accepts that report |
| **H2** | An exception late in the run is charged to A01, and the stage where it happened stays PENDING |
| **H3** | A timeout in `head`, `clean`, `tree` or an audit command is reported as FAIL or hidden by a later result; in A03 the second checker result replaces the first |
| **H4** | A process ended by a signal is reported as FAIL, as if a proof had been rejected |
| **H5** | `leanchecker` with exit 0 and no output counts as a check of all 38 modules |
| **H6** | Evidence made by a different runner version passes `verify` |
| **H7** | `verify` exits 0 and prints `PASS` for a run whose gates failed |
| **H8** | Both axiom audits read the same precomputed table inside the compiled module, so an altered table hides an axiom from both |
| **H9** | Statements are compared as printed text, so a changed definition under an unchanged statement goes unseen. The source pin covers this for the baseline, and nothing covers it for a new proof |
| **H10** | Deliberately weakened gate logic in `replay()` survives the R2 tests |

## Kernel advisory

Lean 4.31.0 is affected by [CVE-2026-72844](https://www.openwall.com/lists/oss-security/2026/10/26/2) and [CVE-2026-72711](https://seclists.org/oss-sec/2026/q4/380), both listed as fixed in 4.32.2. RV-DEV-016 already excludes such versions from RLT-RV.

- This shows no invalid proof in the baseline. It limits what "accepted by the 4.31.0 kernel" means.
- The obligation checker gives **no PASS** on an affected kernel.
- The runner records the advisory beside A03 and A04. Whether those gates may pass on 4.31.0 is **Dan's decision**; R3 leaves their criteria as registered.
- **H11:** the unmodified baseline also builds and replays on Lean 4.32.2 or later. If so, that is a second observation, separate from A03.

## Requirements

| ID | Requirement | Covers |
|---|---|---|
| **V1** | A process result alone never gives PASS. PASS needs the kernel's acceptance of the named theorem, read from the compiled records by a program that never runs candidate code | kernel acceptance versus reported success |
| **V2** | Axioms are found by walking the proof terms. `sorryAx`, axioms outside the registered list, and names that collide with the toolchain are refused | unfinished proofs, unauthorized axioms |
| **V3** | Statement identity covers the statement and every non-toolchain definition it mentions, by structure and never by printed text | changed theorem statements |
| **V4** | The set of results equals the registered set: none missing, none added, none of another kind | missing or substituted obligations |
| **V5** | Build failure, crash, signal and missing output give BLOCKED; a limit gives TIMEOUT | compilation failures, timeouts |
| **V6** | Evidence is bound to registration, candidate, checker and toolchain by digest. `verify` recomputes the verdict from raw records. Consistent evidence is reported as `CONSISTENT`, never as PASS | stale or fabricated evidence |
| **V7** | One conclusive refusal makes the whole FAIL. PASS needs every obligation. A failed prerequisite withdraws what rests on it | success aggregation |
| **V8** | Genuine proofs pass, including other proofs of the same statement and renamed variables | valid proofs |
| **V9** | Everything runs without a model, key or generation service | model-free verification |

**FAIL and BLOCKED follow RV-DEV-016 amendment 001:** FAIL only for what is conclusively established about the artifact, BLOCKED for missing evidence. FAIL never means that the statement is false.

## Scope

| Part | Content |
|---|---|
| **A. Runner** | corrections in `rlt/runner.py` for D1, D2 and the confirmed hypotheses |
| **B. Obligation checker** | `rlt/obligations/`: a proof from any source is checked against a registered statement. Proof generation is outside it |
| **C. Upstream** | `Tests.lean` only: skipped sections are counted and shown, with an opt-in strict mode. Default exit status and existing lines stay |

**D2 is corrected by exact match:** the nine reviewed lines are pinned by digest. Any other set of hits stays PENDING.

**Relation to RLT-RV:** nothing in RLT-RV changes, and none of its unaccepted code is used. The checker is local to this fork and is not the engine registered as RV-DEV-016. The controls are exported in a neutral form that a later engine can reuse.

## Limits known in advance

- `verify` cannot detect a complete, self-consistent forgery. `replay` can, by running the check again (control E07).
- The checker shares Lean's kernel and reader. A second kernel is 001C.
- A weak or empty registered statement stays weak. Choosing the statement is a human task.
- A hostile process of the same user can alter files between steps.

## Acceptance gates

| Gate | Condition | By |
|---|---|---|
| **R3-01** | every control matches its registered expectation, or the deviation is recorded | developer |
| **R3-02** | R1 and R2 tests pass, and each registered mutant is caught | developer |
| **R3-03** | the genuine baseline gives A01 to A05 PASS with consistent evidence | developer |
| **R3-04** | the same results from a clean clone | developer |
| **R3-05** | independent replay on another machine | **Dan or a named reviewer** |
| **R3-06** | reviewer challenge with controls the developer has not seen | **named reviewer** |
| **R3-07** | R2-08, A06, A07 and the private isolation review | **Dan** |

Work stops at a pinned developer candidate before R3-05. No upstream PR, merge, release or acceptance claim.
