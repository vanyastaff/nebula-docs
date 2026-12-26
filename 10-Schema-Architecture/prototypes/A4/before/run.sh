#!/bin/sh
# Runs before.rs in a copy of proto/A2. All of its tests have to fail there.
cd "$(dirname "$0")" && w=${TMPDIR:-/tmp}/a3-before && rm -rf "$w/src" && mkdir -p "$w/src" && (cd ../../A2 && tar cf - --exclude target --exclude scale .) | tar xf - -C "$w/src" && cp before.rs "$w/src/app/tests/" && cd "$w/src" && RUSTUP_TOOLCHAIN=1.101.0 CARGO_TARGET_DIR=$w/target cargo test -j2 --offline -p app --test before 2>&1 | grep -E '^test |^error'
