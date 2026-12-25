# RLT-PI-001A R3: independent replay

Gate R3-05. For another machine, by someone other than the developer session. x86_64 Linux, ordinary user, Python 3.10 or later.

**Needs:** git, bubblewrap, curl, tar, ripgrep 16.0.0, fd 10.5.2, AWS CLI v2, all under `/usr`; about 9 GB of free disk including both toolchains; about 10 minutes on two cores after the downloads.

```sh
set -eu
C=6c1a14ddad98a97c69afe979712dcb46c8d838bc
W=$(mktemp -d "$HOME/rlt-pi-r3.XXXXXX"); cd "$W"

for v in 4.31.0 4.37.1; do
  curl -fsSLO "https://github.com/leanprover/lean4/releases/download/v$v/lean-$v-linux.tar.zst"
done
sha256sum -c <<'SUMS'
07a633cc8d9151cbc08825ea4cdda50d4b02a2c9cb852c0131b13046f49cad7f  lean-4.31.0-linux.tar.zst
dd354d8f12414de3ca9c53290c70c38f4272bd6d6c9b659da24fd3438873bea1  lean-4.37.1-linux.tar.zst
SUMS
for v in 4.31.0 4.37.1; do zstd -dc "lean-$v-linux.tar.zst" | tar x; done

git clone https://github.com/thinkthoughts/sample-minimal-lean-agent repo
cd repo && git checkout --detach "$C"
python3 -B rlt/r3/accept.py --commit "$C" --lean431 "$W/lean-4.31.0-linux" \
  --lean4371 "$W/lean-4.37.1-linux" --out "$W/evidence" --reviewer YOUR-LABEL
```

Expected: every step `ok`, exit 0. Keep the printed `SHA256SUMS` digest away from the evidence folder. On a failure keep the folder unchanged and start again in a new one.

**Upstream candidate**, in a second clone, with the 4.31.0 `bin` folder first in `PATH`:

```sh
git checkout --detach 41627d5989143896a81ac353cbc054266ed9aa80
LEAN_AGENT_TESTS_REQUIRE_ALL=1 lake test   # exit 0 with rg, fd and aws; exit 1 when one is missing
```

A successful replay settles R3-05 only. It is separate from the reviewer challenge, A06 and A07.
