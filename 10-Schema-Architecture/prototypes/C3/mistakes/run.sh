#!/bin/sh
# Every program but a00 must not compile. The text of rustc goes to expected.txt.
cd "$(dirname "$0")" || exit 1
export CARGO_TARGET_DIR=../target/mistakes
cargo run -q -j2 --bin a00_right || exit 1
: > expected.txt
for f in src/bin/a*.rs; do
  n=$(basename "$f" .rs)
  [ "$n" = a00_right ] && continue
  if out=$(cargo check -q -j2 --bin "$n" 2>&1); then echo "COMPILES: $n"; continue; fi
  { echo "== $n"; echo "$out" | grep -v '^error: could not compile' | cut -c1-400; } >> expected.txt
done
grep -c '^==' expected.txt
