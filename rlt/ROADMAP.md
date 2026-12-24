# RLT-PI-001 — reciprocal verification of LeanAgent

**Status:** Registered proposal; no independent execution or acceptance yet.  
**Priority recommendation:** P1 (strategic research).  
**Registration:** 2026-12-24.  
**Upstream:** https://github.com/aws-samples/sample-minimal-lean-agent  
**Frozen baseline:** `642ebb3282f7edf9b2e52e40a557e1824af61006` (Lean 4.31.0, no external Lean package dependencies).  
**Research branch:** `rlt-pi-001a`.  
**Upstream source:** MIT-0; ported pi material retains its MIT notice. This is a demonstration sample, not production safety infrastructure.

## Question

Can an independent verifier establish which observations, instructions, tool calls and results survive the agent's transformations, and precisely distinguish formal guarantees from executable evidence and assumptions? The AI may generate proofs, tests, or reports; its assertion is not independent evidence.

LeanAgent imports actual shipped pure definitions in its proof library, eliminating a separate source-to-model translation for those functions. It does not eliminate specification fidelity, IO wiring, compiler/runtime trust, or environmental assumptions. Start from upstream's documented twelve property groups and limits in [proofs/README.md](../proofs/README.md), rather than treating approximately 150 theorems as an independently verified count.

## 001A — independent baseline replay

Execute from a fresh, detached checkout of the frozen baseline, with a distinct evidence directory. Do not change upstream source or use cached proof outputs as evidence. Use a disposable non-root environment with no genuine credentials, no mounted personal home, no provider calls, no extensions from outside the checkout, and no external network during replay. Provision toolchain and tools first; allow only isolated local fixture traffic during tests. Record provisioning separately. The upstream sample executes model-selected commands with user privileges and is explicitly not a sandbox; do not launch it against live accounts.

| Gate | Required evidence / acceptance criterion |
|---|---|
| A01 Intake | Clone, verify frozen HEAD and clean worktree; record source tree, toolchain version, environment, architecture, executable/tool hashes, exact commands and exit statuses. |
| A02 Executable | Fresh `lake build`; record output and binary digest. This build alone does not check the proof target. |
| A03 Proofs | Fresh `lake build LeanAgentProofs`; configuration and output captured; no unfinished proof or unapproved axiom. Inventory all proof declarations from the environment, distinguishing theorems/lemmas, examples and helpers. |
| A04 Axioms | Run `lake env lean proofs/Axioms.lean`. Compare its listed declarations with the independent inventory, auditing omitted declarations separately. Only `propext`, `Classical.choice`, `Quot.sound` or no axioms permitted for target proofs. Inspect source for `sorry`, `admit`, `native_decide` and nonstandard trust dependencies; textual scans alone are insufficient. |
| A05 Tests | `lake test`; verify reported 41 groups by enumerating actual executed groups; capture individual outcomes and fixture dependencies. No credentials or paid calls. A mismatch between documented and observed counts is recorded, not normalized away. |
| A06 Coverage | Register each of the 12 upstream property groups with exact Lean declaration(s), pure implementation, callers, documented assumptions, runtime boundary and test evidence. Distinguish representative examples from universal proofs. |
| A07 Acceptance | Seal manifest of commands, logs, declaration/axiom inventory, test results, baseline commit, environment and SHA-256 digests. Verify manifest integrity and perform a clean replay by a separately identified reviewer/environment. Report developer run and independent replay separately; no acceptance without both. |

Status vocabulary: PASS (criterion met with evidence), FAIL (criterion violated), BLOCKED (prerequisite absent), UNSUPPORTED (backend explicitly cannot handle a feature), TIMEOUT (bounded execution exhausted). Non-executed checks are PENDING; none count as PASS. An explanatory report is not a proof or replay result.

## 001B — correspondence and negative controls

Register expected outcomes before executing controls. Keep positive controls, mutations and counterexamples separate from baseline acceptance; use synthetic data only. Audit the expected relation, not merely successful compilation.

| Target | Research question |
|---|---|
| B01 Transcript | Does formally paired output preserve observational provenance, distinguishing original tool results, omitted results and synthetic records? |
| B02 Compaction | Which records survive verbatim vs as summaries, under documented transcript and identifier assumptions? |
| B03 Persistence | Which guarantees apply to JSON values, serialized text, session files and actual reload? Do not claim full assistant-message or filesystem fidelity from the pure round trip. |
| B04 Prompt | Verify rendered prompt, ordered sections and tools through save/reload and compaction; distinguish pure snapshot proof from IO execution. |
| B05 Truncation | Compare bounds, Unicode scalar/UTF-8 behavior and content preservation against independent reference checks. |
| B06 Other properties | Audit session branching, provider limits, headers, argument validation, ID normalization and documented endpoint/selection properties at their stated scope. |
| B07 Controls | Include sound cases, weakened/vacuous statements, deliberately altered implementation or evidence, missing observations and malformed records. Require justified positive/negative outcomes; never equate matching hashes with proof validity. |

No allegation of a new defect is made at registration. Upstream's already documented fixes and limitations are not new RLT findings.

## 001C — independent checker comparison

Freeze exact backend versions and export format. Replay eligible theorem exports with Lean's checker and independently with OxiLean and Nanoda. Record counts by declaration and backend, unsupported features, timeouts, errors and resource consumption. Never translate unsupported/missing results into PASS. Include rejected malformed or invalid proof controls when the checker supports the format; isolate checker acceptance from source and runtime correspondence. Report which target declarations are covered by each backend rather than claiming blanket verification.

## 001D — RLT-RV research record pilot

Design a provider-independent evidence schema for source pin, task/instruction digest, tool-call identity, actual result artifact and digest, synthetic result marker, transformation lineage, test/replay command, reviewer identity and disposition. The original immutable evidence is distinct from a compacted or summarized context. A transcript's existence does not establish the truth of its contents. Use offline scripted fixtures; verify completeness and tamper rejection with independent reviewers. Integrate using an explicit pinned RLT-RV version, not a speculative claim of integration. Demonstrate that reviewers can reconcile without trusting model text or paid provider access.

## Disclosure and outreach

This is a public fork. Publish ordinary non-sensitive baseline results, correspondence work and remediation proposals; do not publish sensitive security reproduction artifacts, real credentials, or private traces. For suspected security issues follow [SECURITY.md](../SECURITY.md) and AWS's vulnerability reporting process rather than a public issue. Discuss significant contributions with maintainers before opening a PR, per [CONTRIBUTING.md](../CONTRIBUTING.md). Keep `main` unchanged; each later phase is separately registered and accepted.

## Immediate next step

Implement the 001A runner and evidence manifest, then execute the frozen baseline in an isolated disposable environment. A second reviewer independently replays the required checks. Only then promote to 001B. This roadmap is registration, not a claim of completed work.
