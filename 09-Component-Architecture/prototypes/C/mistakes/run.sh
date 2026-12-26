#!/bin/sh
# Each file is one author mistake. Prints the real compiler error.
cd "$(dirname "$0")/.." && cargo build --offline -q 2>/dev/null
for f in mistakes/m*.rs; do
  echo "== $f: $(head -1 "$f" | cut -c4-)"
  rustc --edition 2024 --crate-type lib --emit=metadata -o /tmp/mistake.rmeta --extern stops=target/debug/libstops.rlib -L target/debug/deps "$f" 2>&1 | grep -vE "^warning|unused" 
done
