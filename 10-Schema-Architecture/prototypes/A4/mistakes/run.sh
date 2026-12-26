#!/bin/sh
# Compile each mistake alone and keep the text of rustc. Exit 1 if one of them compiles.
cd "$(dirname "$0")/.." && cargo build -q --offline -p app || exit 1
lib() { find target/debug -name "lib$1-*.rlib" -o -name "lib$1.rlib" | xargs ls -t | head -1; }
: > mistakes/errors.txt; bad=0
for f in mistakes/*.rs; do
  echo "== $(basename "$f" .rs)" >> mistakes/errors.txt
  dir="$PWD/${f%.rs}"; [ -d "$dir" ] || dir="$PWD/mistakes"
  if CARGO_MANIFEST_DIR="$dir" rustc --edition 2024 --emit=metadata -o /tmp/m.rmeta -A dead_code --extern form="$(lib form)" --extern acme="$(lib acme)" --extern app="$(lib app)" $(find target/debug -type d -name deps -o -type d -path '*build*/out' | sed 's/^/-L dependency=/') "$f" >> mistakes/errors.txt 2>&1; then echo "COMPILES: $f"; bad=1; fi
done
exit $bad
