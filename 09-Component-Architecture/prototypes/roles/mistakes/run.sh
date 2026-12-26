#!/bin/sh
# Compiles every wrong program against the crate; each must be refused, and the control must compile. Usage: mistakes/run.sh
cd "$(dirname "$0")/.." || exit 1
J=$(cargo build --message-format=json 2>/dev/null)
L=$(echo "$J" | grep -o '"[^"]*/libk[-.][^"]*rlib"' | tail -1 | tr -d '"'); M=$(echo "$J" | grep -o '"[^"]*libk_macros[^"]*\.so"' | tail -1 | tr -d '"')
E=$(mktemp); bad=0
for f in mistakes/control/*.rs mistakes/*.rs; do
  if rustc --edition 2024 --crate-type bin --emit=metadata -o /dev/null -L target/debug/deps -L "$(dirname "$L")" -L "$(dirname "$M")" --extern k="$L" "$f" 2>"$E"; then said=compiles; else said=refused; fi
  case "$f:$said" in mistakes/control/*:compiles|mistakes/[0-9]*:refused) ;; *) bad=1; echo "!! WRONG" ;; esac
  echo "== $f: $said"; [ $said = refused ] && grep -E '^error|= note:' "$E" | grep -vE 'required|aborting|originates' | sort -u | head -3
done
rm -f "$E"; exit $bad
