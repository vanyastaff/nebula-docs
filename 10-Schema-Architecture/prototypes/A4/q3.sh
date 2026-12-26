#!/bin/sh
# Question 3 of the final. `sh q3.sh` = the new kind in a copy of the crate, the waiting rule of another crate, then 300 forms with two released editions each. About two minutes.
cd "$(dirname "$0")" || exit 1; export RUSTUP_TOOLCHAIN=1.101.0
w=${TMPDIR:-/tmp}/a3-q3; rm -rf "$w/src"; mkdir -p "$w/src"; tar cf - --exclude target --exclude scale . | tar xf - -C "$w/src"
python3 q3/kind.py "$w/src" "$w/target"
cargo test -q -j2 --offline -p app --test q3 -- --nocapture 2>/dev/null | grep '^q3'
python3 scale/gen.py && sh scale/run.sh
