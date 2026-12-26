#!/bin/sh
# Do the laws see a broken contract? Each line breaks one thing; the named law must fail.
# `sh mutants.sh 7` runs one of them (at most a minute).
cd "$(dirname "$0")" || exit 1
N=0
try() { N=$((N + 1)); [ -n "$ONE" ] && [ "$ONE" != "$N" ] && return
  cp "$2" /tmp/c3_keep; trap 'cp /tmp/c3_keep "'"$2"'"; exit 1' TERM INT; python3 - "$2" "$3" "$4" <<'P'
import sys
p,a,b=sys.argv[1:]; s=open(p).read(); assert a in s,a; open(p,'w').write(s.replace(a,b,1))
P
  if cargo test -q -j2 -p ${1%%:*} $(case $1 in demo:nothing*) echo "${1##*:}";; demo:*) echo --test "${1##*:}";; *) echo "${1##*:}";; esac) >/tmp/c3_out 2>&1; then echo "$N SURVIVED: $5"; elif grep -q '^error\[' /tmp/c3_out; then echo "$N DOES NOT COMPILE: $5"; else echo "$N caught by $1: $5"; fi
  cp /tmp/c3_keep "$2"; }
ONE=$1
P=core/src/plan.rs; C=core/src/check.rs; S=core/src/seal.rs; A=core/src/audit.rs
try nebula-form:law_of $P '&& !taken.contains(o)' '' 'a taken name is given to the newcomer'
try nebula-form:law_of $P 'if empty && filled.contains(&p) {' 'if false {' 'the old default is not written down'
try nebula-form:law_of $P 'if !self.holds_still(&doc, path)' 'if false' 'a value that stood aside goes on to its new place'
try nebula-form:law_of $P 'self.gap(&format!("{fa}{p}"), "left_over", Harm::Breaks, json!(null))' '()' 'a left over place is not told'
try nebula-form:law_of $C 'r.post_all(&p, t, Account::Aside);' '' 'the check forgets to account for what stands aside'
try nebula-form:law_check $C 'Seen::Is(prepared(shape, t).unwrap_or_else(|| t.clone()).json())' 'Seen::Is(t.json())' 'a condition reads 5.0 as it was written'
try nebula-form:law_check $S 'return *t = Tree::Sealed(Secret::junk());' 'return;' 'a secret of the wrong shape stays in clear'
try demo:nothing_shows $S 'text.clear()' '()' 'an expression in the place of a secret keeps its text'
try nebula-form:law_check $C 'r.wrong(&p, "unknown_field", json!({"near": near}))' '()' 'an unknown key is let through'
try nebula-form:agree $A 'same(row.kind, "secret") || same(row.kind, "use")' 'false' 'a secret below an open place'
try nebula-form:agree $A 'self.claimed[i] = true' '()' 'an old place is given away twice'
try demo:repairs $C 'nothing && !n.empty' 'false && nothing' '"" is an answer again'
try demo:q1 $P '&& !counted.contains(path)' '' 'what counted before does not count again'
try demo:q3 core/src/kinds.rs 'return Err("decides before the answers that can change it are known".into());' '()' 'a rule may answer too early'
try demo:repairs core/src/plan.rs 'if b.outside == Outside::Nothing {' 'if false {' 'the plan does not name the third state'
