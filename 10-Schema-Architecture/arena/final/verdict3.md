# Third verdict: A wins, with a stored past beside it

Everything marked [run] was run in my copies under `/tmp/final3`; [read] was only read. Both claims that split the first two judges turned out to be repairable, so neither decides by itself. What decides is what each repair did to the core.

## 1. Can A get a past? (claim i) Yes [run]
**What I added.** `A3/core/src/past.rs`: `Past` (a table: name of a form -> its document), `Stored` (draft + kept values), `Kept` (a value without a place, with the name of its form), `Opened`. 279 lines in A's dense style, **573 lines after rustfmt at 100 columns**. Two more lines in `lib.rs` and one repaired line in `history.rs`. Nothing deleted, and no existing type changed.
It has no planner of its own and no new format. It stores the document that `describe` already writes, reads the `was` marks the other way round, and lets A's own `upgrade_from` and `check_shape` do the work.

**The duel.** `/tmp/final3/duel` gives A and C the same random forms, the same chains of three releases and the same documents (a fifth of the answers are expressions), on seven ways through the builds, among them back, edited by the old build, and forward again. Changes: added, renamed, moved between arms, removed, default, kind, moved into a group, limit, made required. Four seeds, 400 chains each, 23 185 walks, 44 049 openings per side.

| 44 049 openings | A + table | C as delivered |
|---|---:|---:|
| the same | 33 929 | 33 985 |
| different, and named | 7 225 | 7 131 |
| refused, with a reason | 2 895 | 2 901 |
| another meaning, in silence | **0** | **8** |
| named only by an address of the middle release (the value is in `kept`) | 0 | 24 |
| there and back: identical / completed | 11 576 / 11 591 | 11 520 / 11 581 |

- **To A's debit**: up to 573 of its "named" cases are a default that went away with its arm. A does not say so per document; C does. My harness counted them apart and not as silent.
- **Kind changed under one key**: rustc refuses all 60 such releases in A. When I forced them through, 13 of A's openings changed in silence and C named all 13. So here A depends on its author's gate.
- **Selection**: chains that A's gate refuses were skipped for both sides (about 72 of 300 for seed 7, nearly all of them kind changes).
- **Limits of the harness**: flat forms, one group, two arms, text and integers. Rows, secrets and strangers' kinds are only in the hand-written tests below.

**Hand-written cases** (`A3/app/tests/past.rs`, 4 of 4):
- `core.datetime` of question 1, 200 nodes made by the new build: the old build opens **200 of 200** (120 whole, 80 with one value kept by name), and going forward again all 200 are the same. As delivered it opened 0 of 200.
- Rows, a group and a renamed secret go back and forward, and the vault still finds the secrets.
- Plugin absent: the node opens but is not valid, and nothing is lost when the plugin returns. An edited table is refused.

**A new fault in A as delivered**: `upgrade_from` **panics** when a field with a default moves into a group that was there already and the stored document does not hold it (`history.rs:654`). rustc accepts that release. One line cures it (`A3/app/tests/panic.rs`: red before, green after).
**A new fault in C as delivered**: the old build deletes row 0, then the new build opens the node. The kept value of the deleted row goes to the next row, valid and silent (`C3/demo/tests/j3_rows.rs`). My `Past` binds a kept value to its unchanged row and names it otherwise.

**Does A now own a second C?** No, something smaller: a table and a hop. It has no gaps between forms, no packs, and no proof for all documents. C's `plan.rs`, `shelf.rs` and `save.rs` are 2 327 lines.
Verdict 1 was wrong that this is A's model of the past; verdict 2 was right about the direction, but too light. "Only a table" is not enough: the reversed marks and the kept values are most of the 573 lines.

## 2. Can C ask one key with two limits? (claim ii) Yes, for limits [run]
**What I changed.** `Slot` got `under`: limits that hold under a condition. **10 core files, +205 -28; the derive, +32 -28; the laws, +41 -1**; and `vectors/check.json` had to be written anew.
- `every` with 1..=365 daily and 1..=52 weekly works, also while `freq` waits.
- `flat` with `case` works. main's `DateTimeOp` works word for word but for attributes, and the value gives main's flat JSON back (12 documents, `C3/demo/tests/j3_flat.rs`).
- **The law of the plan stays at 0**, with the new limits in the random forms: 19 968 pairs and 171 879 documents over one release, 15 979 pairs and 102 681 documents over two. A planted lie is caught.
- Its other suites are green (demo 81 of 81 besides my tests, `mistakes` 32 of 32).

So verdict 2 was wrong that it cannot be done, and right about where it sits: the document of every form got a new part.
**What is left between the two is small.** One key in two arms, C patched, A untouched (`C3/demo/tests/j3_{defs,kinds,owed}.rs`, `A3/app/tests/j3_datetime.rs`):
| | A | C patched |
|---|---|---|
| other limits; required in one arm only | yes | yes |
| another default | yes | refused at registration (`one_key_two_questions`) |
| another kind of answer | refused by rustc | refused by rustc |

In C, `when` without `must` also still gives `None`, and conditions are checked by `preflight`, not by rustc [read].

**The same in A costs nothing.** main's enum, main's field `data`, one key with two limits and with two defaults run on A's untouched core (3 of 3). A form line with a needless `empty` was stopped by rustc. "The field `data` is missing" therefore leaves the to-do list.

After my changes A's whole suite is green (125, then 3 more) and its 51 mistakes still do not compile.

## 3. Which core is cheaper to bring to "author's side of A, stored side of C"?
| | A to the goal | C to the goal |
|---|---|---|
| added | `past.rs`, 573 formatted lines, shown | conditional limits, about 240 lines, shown; then a default per arm, and rustc's look at conditions and at every release, **not shown** |
| changed in the core | 1 line (a bug) | `Slot`, the form document, plan, check, lint, derive |
| deleted | nothing | nothing so far; a default per arm would end "a slot has one default" [read] |
| broken promise | "there is no way back" becomes "there is" | the format of the form document grows; every form that uses the new part gets a new name |
| what stays weaker | no law over all documents, no form-level list of gaps | the author learns later |

By lines, C's shown step was the smaller one. But it is the first of three, and it went through the base shape on which the planner and its law rest. A's step stands beside the core and takes nothing back.

## 4. Winner: A
1. A's missing past could be added beside its core with nothing deleted; C's missing author's side goes through `Slot` and ten core files, and I brought only its first part.
2. With the table A is level with C on stored documents: 0 silent changes against 8 in 44 049, and nearly the same share of whole round trips. That is level, not better: C's 8 look as repairable as A's panic was.
3. What A does for the author (limits and defaults per arm, conditions read by rustc) is in its core today; `core.datetime` itself is no argument any more, since the patched C carries it too.
4. A's rustc compares a new form with every release in the lock, so most mistakes end before a release exists.
5. **The margin is small**, and it is a margin of "how much of the core must move", not of quality: C has the better proof (random laws at 0), names gaps between forms, and is readable today, while A had a panic that no earlier test found and its text cannot be reviewed as it is.

**What would change my mind**: if a cheap default per arm were shown in C with the law still at 0, the rest of the gap would be only rustc's look at conditions. And if form-level answers ("which stored forms can this build open, and what would be lost?") are needed before the first release, C has them and A does not.

## 5. The final shape
| Type | One responsibility | Output |
|---|---|---|
| `#[form]` type | what the author writes | a const `Shape`, and a Rust value |
| `Shape` | the questions, as a table | document (`describe`/`parse`), name (digest) |
| computed enum (`Cases`) | which arm applies | one arm with its own fields, limits and defaults |
| `forms.lock` | what was released | rustc's yes or no to a new release |
| `Draft` | answers and expressions, unchecked | itself, stored |
| `check` | one draft against one form | valid value, or notes with an address |
| `Past` | every form that was ever stored | a draft for today's build, back or forward |
| `Kept` | a value without a place, with its form and row | returns, or is named |
| `Vault` | secrets by address | never a value in a draft |

**Grafts from C that run in A**: a stored table of forms, and `Kept` (`A3/core/src/past.rs`; tests `A3/app/tests/past.rs` and the duel).
**Not grafted**: C's plan, packs and shelf of moves.

## 6. Before the first pull request
1. Take the fix of the panic, with `panic.rs`.
2. Take `Past`, `Stored` and `Kept`; write the form into the table at each save, in the same transaction.
3. Turn the duel into a law test of the crate, and widen it to rows, nested groups, more than two arms, secrets and strangers' kinds. This is C's best habit, and the panic shows that A needs it.
4. `Opened` names a default that went away with its arm.
5. `check` refuses a draft that names another form. Today a forgotten upgrade changes a default in silence (verdict 2).
6. Settle the name: SHA-256 or BLAKE3 over `canonical_json_v1`, random ids, and a written list of what is in it. It is stored in every node and cannot be changed later.
7. `given_for` added later binds the stored secrets; `advice` looks into neighbour records and one level up.
8. The sweep of the vault looks into `kept`, or a secret that is only waiting will be deleted.
9. The author's test is not optional: one macro registers the forms of a plugin, and a missing `forms.lock` section fails the build.
10. rustfmt, clippy and the owner's lints; split `walk.rs` and `history.rs`. The core is about 9 200 lines once formatted, not 3 100.
11. Lints: an arm that an earlier one covers, defaults that break the form's own rule, a rule that can never fail, a last arm that swallows a new operation.
12. A yes or no to each missing word (own message, `emit_as`, transformers, must be an expression) and to the time format.

**Dropped, because my runs disproved it**: "add the field `data`"; "A cannot go back"; "C cannot have limits per arm".

## 7. Leave out of version one
Packs; `Changed` over computed enums; witnesses, `rev`, `follow` and `adopt`; strangers' conditions; `nearest` and the value tables of `was`; the second language; `cases`/`recheck` until there is a second client; loaders for fields; and either generated patch forms or `Patch`, not both.

## 8. Not checked
Speed and size of `Past` on a real database; two builds writing at once; the duel's gaps named in section 1; C with its kept-row fault repaired. The 13 and 60 for forced kind changes are from one seed.
