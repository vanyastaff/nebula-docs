#!/bin/sh
# A against C over random forms and chains of releases: ./run.sh <seed> <chains>
cd "$(dirname "$0")" && cargo run --offline -q --bin duel -- "$@"
