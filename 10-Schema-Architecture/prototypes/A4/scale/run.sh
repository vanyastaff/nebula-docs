#!/bin/sh
# 300 structs of 8 fields, debug, the leaf crate only, three times each: serde alone, forms, forms with two released editions in the lock.
cd "$(dirname "$0")" && export CARGO_TARGET_DIR=$PWD/target && cargo build -q -j2 --offline || exit 1
for r in 1 2 3; do for m in serde form locked; do touch $m/src/main.rs; s=$(date +%s.%N); cargo build -q -j2 --offline -p scale-$m; e=$(date +%s.%N); echo "q3 scale: $m $(echo "$e - $s" | bc) s"; done; done
for m in serde form locked; do cp target/debug/scale-$m /tmp/a3-scale; strip /tmp/a3-scale; echo "q3 size: $m $(stat -c %s target/debug/scale-$m) bytes, stripped $(stat -c %s /tmp/a3-scale)"; done
echo "q3 committed: locked/forms.lock $(wc -c < locked/forms.lock) bytes, $(wc -l < locked/forms.lock) lines, one file for 300 forms and 600 editions; $(uptime)"
