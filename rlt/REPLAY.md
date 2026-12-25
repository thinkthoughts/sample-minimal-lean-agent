# RLT-PI-001A candidate runner

> **Current candidate: R3.** See the [report](001A-R3-DEVELOPER.md) and [replay commands](001A-R3-ACCEPTANCE.md). The text below describes R1.

**State:** developer implementation; the Python evidence checks were exercised with synthetic fixtures. VPS operator output from the initial candidate reports A01–A03 and A05 PASS, A04 FAIL due to a wrapped axiom list lost by the runner parser, and A06/A07 PENDING. See [001A-R1.md](001A-R1.md); the corrected parser requires a fresh replay. The original evidence has not been independently received.

## Run on a provisioned Linux machine

Non-root, Python 3.10+, git, bubblewrap (with functioning user, PID, mount and network namespaces), a provisioned Lean 4.31.0 distribution, standard C toolchain and shell, curl, and fixture prerequisites are required. Provision outside replay; retain provisioning evidence separately. Do not disable TLS verification or namespace checks.

From the research checkout:

```sh
python3 -m unittest discover -s rlt -v
TOOLCHAIN="$(elan run leanprover/lean4:v4.31.0 lean --print-prefix)"
OUT="$HOME/rlt-pi-001a-$(date -u +%Y%m%dT%H%M%SZ)"
python3 rlt/runner.py run --source "$PWD" --toolchain "$TOOLCHAIN" \
  --out "$OUT" --reviewer "vps-reviewer"
python3 rlt/runner.py verify "$OUT"
```

The runner creates a fresh local clone of the already-provisioned repository and detaches at the registered upstream commit. Its temporary clone, toolchain and explicit system executable/library paths are the only non-ephemeral filesystem mounts in the replay namespace. It removes inherited environment variables and uses a disposable home, offline mode and an isolated network with loopback for fixture traffic. No real API calls or credentials should be present. Use a disposable VM if system paths themselves contain sensitive material. The boundary is not a general-purpose hardened production sandbox.

A01 refuses to proceed if the isolation preflight or pinned toolchain check fails. If A02 or A03 fails, the associated dependent checks do not pass. A04 contrasts upstream's printed list with a module-origin inventory and reports unlisted imported theorems separately; it leaves textual scan hits for explicit review. The inventory counts kernel declarations, not necessarily source-level theorem statements or anonymous examples that were not exported. No claim of exhaustive proof-body visibility is made. A05 requires exact ordered group output and summary in addition to exit status.

A06 remains pending a reviewer completing the correspondence matrix. A07 remains pending independent replay, reviewer identity and reconciliation; a successful command exit or manifest never marks the overall research accepted. The candidate runner returns 0 only when A01–A05 pass, and 1 otherwise. Both outcomes produce a manifest and report. The separate verify subcommand checks the artifact set and hashes only, and will reject tampered, missing or extra artifacts. The caller must preserve/authenticate the manifest digest separately.

Report failures as failures or blockers, rather than editing the baseline. Review generated artifacts for sensitive content before publishing. Follow upstream SECURITY.md for potential security issues.
