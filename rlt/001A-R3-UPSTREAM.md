# Proposed upstream contribution (NOT SUBMITTED)

Branch `rlt-pi-001a-r3-upstream`, one commit, `Tests.lean` only, 18 lines added and 7 removed. CONTRIBUTING.md asks for an issue before significant work, so the report below goes first.

## Pull request text

**Title:** Report skipped test sections, with an opt-in strict mode

*Issue #, if available:* (add after discussion)

*Description of changes:*

When `rg`, `fd`, `aws` or `python3` is missing, `lake test` prints a `SKIP` line and leaves that section out. The group still prints `PASS`, and the run ends with `41/41 test groups passed`.

This change counts those sections and adds one line at the end:

```
41/41 test groups passed
4 test sections skipped; see the SKIP lines above
```

Setting `LEAN_AGENT_TESTS_REQUIRE_ALL=1` makes a skipped section fail the run, which helps in CI. By default the exit status and all existing lines stay as they are, and a complete run prints the same as before.

Tested on x86_64 Linux with Lean 4.31.0: with and without the tools, in both modes. The change was prepared with AI assistance.

## Report for the maintainers

Thank you for publishing LeanAgent with its proofs. We replayed the published commit `642ebb3` on Linux: the build, the proofs, the axiom list and all 41 test groups pass. Four observations may be useful:

1. **Skipped tests look like passes.** We counted two incomplete runs as complete before noticing. The proposed change addresses this.
2. **Lean 4.31.0 is affected by CVE-2026-72844 and CVE-2026-72711,** both fixed in 4.32.2. We found nothing wrong with your theorems. An upgrade would let a corrected kernel check them. On 4.32.2, `Catalog.lean` line 380 needs a type annotation, and the proofs in `Truncation.lean`, `Transcript.lean`, `Session.lean` and `Compaction.lean` need changes. `SystemSnapshot.lean` depends on those, so we could not test it.
3. **Property 6 in `proofs/README.md`** says the bound holds when the estimate plus 4096 fits the window. The theorem assumes strictly less.
4. **`leanchecker`** ships with Lean and could join the "Checking" section. It sends the compiled proofs to the kernel again.

Would you welcome the first change as a pull request?
