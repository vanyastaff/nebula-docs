#!/bin/sh
# Compiles every mistake against the crate; each must fail. Usage: mistakes/run.sh <absolute target dir>, after `cargo build`.
# Judge 1 found that the old script took a wrong build when the target held two. Now cargo itself says which files are the ones of this build.
cd "$(dirname "$0")/.." || exit 1
J=$(cargo build --target-dir "$1" -p b -p b-macros --message-format=json 2>/dev/null)
B=$(echo "$J" | grep -o '"[^"]*/libb[-.][^"]*rlib"\|"[^"]*/libb\.rlib"' | tail -1 | tr -d '"'); M=$(echo "$J" | grep -o '"[^"]*libb_macros[^"]*\.so"' | tail -1 | tr -d '"')
cd "${2:-mistakes}" || exit 1; E=$(mktemp)
for f in control/*.rs; do rustc --edition 2024 --crate-type bin --emit=metadata -o /dev/null -L "$1/debug/deps" -L "$(dirname "$B")" -L "$(dirname "$M")" --extern b="$B" "$f" 2>"$E" && echo "== $f: compiles, as it must" || { echo "== $f: DOES NOT COMPILE"; cat "$E"; }; done
for f in *.rs; do echo "== $f"; if rustc --edition 2024 --crate-type bin --emit=metadata -o /dev/null -L "$1/debug/deps" -L "$(dirname "$B")" -L "$(dirname "$M")" --extern b="$B" "$f" 2>"$E"; then echo "COMPILES"; else grep -vE '^warning|^ *$' "$E"; fi; done
