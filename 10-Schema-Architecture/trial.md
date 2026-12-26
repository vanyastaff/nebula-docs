# TRIAL — fixed BEFORE any idea exists. Every design is judged against this, nothing else.

## A. Forms that must be expressible, with code (T) — the coverage list C1–C18 of FACTS.md comes on top
| id | form | why it is here |
|---|---|---|
| T1 | `http.request` as in crates/plugin-http/src/input.rs | the real one; defaults, body union, headers |
| T2 | `postgres.query` with a chosen connection, SQL that takes no expression, `$1` values of any type | need at a place |
| T3 | auth: 8 alternatives, exactly one, secrets inside | union + secrets |
| T4 | chat completion: options that only some models take, tools list, JSON answer schema | conditions through a nested struct |
| T5 | update an issue: keep / clear / set per field, "change something" | Patch, rule between fields |
| T6 | append a row: spreadsheet → sheet → columns, all loaded with the chosen login | sources in a chain, run-time shape |
| T7 | filter builder: groups of AND/OR inside groups | recursion |
| T8 | dictionary with typed values (environment, labels) and a list as the whole input | shapes missing today |
| T9 | schedule: every N minutes / cron with a time zone / dates; exactly one, cross-field limits | trigger config |
| T10 | pool settings with defaults that the code really gets, ordered(min, max) | resource config |
| T11 | OAuth app: client id, secret, long private key, scopes; edit form of the stored one | credential, disclosure |
| T12 | invoice: dates in order, exact decimals, lines unique by id with their own conditions | formats, rows |
| T13 | approval form made at run time by a person, stored, answered three weeks later | form without a Rust type |
| T14 | output of a node with a known part and an open part; used by an expression and by a connection | outputs |
| T15 | the same action as a tool for a language model: some values pinned, the rest asked, no secrets | projection to JSON Schema |

## B. Stress scenarios
S1 v1→v2: a field renamed, one moved into a group, a flag split into a union, a list row changed; stored nodes (with expressions at those places), a stored resource config and a trigger move; the author mistypes an old path.
S2 a new release tightens a limit; 200 stored nodes break it. Who learns what, when; can the user still edit an unrelated field.
S3 a new release changes a default. What do old nodes do.
S4 a field becomes a secret; a secret becomes plain. Stored values, edit form, compatibility.
S5 an expression stands in a field that decides whether others are shown or required; checks before the run, and after it.
S6 a webhook body contains `{{ secrets }}`, `{"$expr": ..}`, `{"mode": ..}`, something that looks like a chosen component.
S7 old editor + new server (new kind, new operator, new rule); old server + newer stored definition during a rolling deploy.
S8 a third-party plugin brings a new input (cron editor, map picker), a new check (IBAN) and a new annotation without a release of the core; an old client shows something useful; the server still checks.
S9 the columns changed since the form was filled in; the source is down; the source lies.
S10 the output of A no longer fits the input of B after an update of A; label changes must not alarm anyone; name the exact place.
S11 a language model fills the form wrongly three times: what it is told.
S12 five mistakes at once, in row 3 of a list inside a variant, one in a secret; the UI is Russian.
S13 1000 forms of 8 fields in one binary: compile time, size, startup, memory.
S14 a value typed before its field was hidden: what is stored, sent, checked, given to the code.
S15 create, update, read and output of one thing (a contact) without four hand-kept structs, and a secret that is only ever written.
S16 the author renames a Rust field, an enum variant, a serde attribute, and does not think of stored data.
S17 a condition of a row field that reads the row, the outer record and the chosen variant.
S18 the core gets a new kind (as `use` in #1299): how many places change, what the compiler says about the forgotten ones.

## C. Criteria (weights fixed)
| | criterion | weight |
|---|---|---:|
| A | Author experience: concepts, lines for T1/T3/T4/T10, nothing twice, the Rust type tells the truth, quality of errors | 20 |
| B | Mistakes caught early: rustc > test/admission > activation > run | 15 |
| C | Coverage: C1–C18 kept, T1–T15 without escape hatches | 20 |
| D | Stored data over years: upgrades, compatibility, defaults, unknown parts, readable diffs, number of versions | 15 |
| E | Safety: secrets, injection, proofs, budgets, unknown is never valid | 15 |
| F | Growth and Rust reality: price of a new kind/rule/widget/projection inside and outside the core; compile time, recursion, coherence, size | 10 |
| G | Cost and risk of getting there from main | 5 |
Each criterion 0–10 with evidence; total = Σ weight × score / 10.
A design may not claim "the macro handles it" without showing what the macro emits. A design may not borrow a mechanism in a later round without naming the rival design it came from.
