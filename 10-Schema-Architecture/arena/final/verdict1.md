# Final, judge 1
**C (Frozen form and plan) wins, 71.8 to 71.5. By score this is a tie.** What decides is which faults can be repaired: C's worst faults closed under my hands in 4 and 27 lines, A's worst one is its model of the past.
Marks: **[run]** I ran it, **[read]** read in the code, **[text]** the champion's word. My copies: `/tmp/final1/{A,C,M}`; probes `A/app/tests/j{1,2,4}.rs`, `C/demo/tests/j{1,2,3,4}.rs`, `M/tests/rows.rs` (the real main).

## 1. Rebuilt and run again
| | A | C |
|---|---|---|
| tests | 120 green [run] | 87 green [run] |
| programs that rustc must refuse | 51 of 51 [run] | 32 of 32 [run] |
| q1 | 175 same, 25 told, 0 silent; way back 200 of 200 refused [run] | 120 same, 70 told, 10 ask, 0 silent; way back 200 of 200 [run] |
| q2 as printed | S 39 D 4 W 0 I 5 [run] | S 37 D 3 W 0 I 8 [run] |
| q3, two editions of 300 forms | 4.9-6.7 s, one file of 171 KB [run] | 8.0-9.6 s, 300 files of 1.35 MB [run] |
| referee, new seeds 90210 and 60606, 3000 pairs | 0 broken in 14 201 [run] | 0 broken in 13 146; 48 other verdicts, the four that I read are "a required record left out counts as `{}`" [run] |

**q2 against the real main** (rows 5, 7-11, 13, 14, 16, 18, 19, 22, 23, 25, 26, 29, 30, 32, 39, 44, 47, and `null` in `set` for 17). Main's answers are written down rightly except here:
- **47**: main refuses `{}` for `()`; both tests say main takes it.
- **22**: main refuses the time `09:30` (no seconds); both take it. A's test writes `23:59`, the same spelling, as main's "ok".
- **17**, C only: main refuses `null` as a new value (`/title/value required`). C drops the change and reports nothing. "Never clears" is true, "the same" is not. I ran the literal `null`, not an expression.

So A is S 37 D 6 I 5, and C is S 34 D 6 I 8. The new D are looser than main; none is dangerous.

## 2. Attack: people first
**Two forms written from the text alone**: a chat message (retry, schedule, "also send to channel" only in a thread) and an MQTT listener (login as an enum, topics unique, `ordered`, CA only with TLS).
| | A | C |
|---|---|---|
| rounds with rustc until it compiled | 3 | 3 |
| things that rustc named | 3: `#[when]` on a plain `bool`; `given_for` on an enum; an enum with `by` is always a computed one | 4: `format = date_time`; the spelling of `given`; `must` beside `length = 1..`; `when` on a plain `bool` |
| worst sentence | "evaluation panicked", but the reason follows | E0308 "expected `&Option<_>`, found `&bool`", no word about `when` |
| compiled and was wrong | `format = "date_time"`: only `lint` says so, else every value is `cannot_tell`. `#[when(tls)] ca_pem: Option<String>` is **required** when shown; I meant optional (that is `Option<Option<String>>`) | `rule(given_for(auth, broker_url))` on an enum: only `admit` says so, **`check` runs the form and ignores the rule** |
| looked up in the code | `advice`, `lint` | how to run a form, `admit`, date type |

**The same new tests for both** [run]:
| # | Test | A | C |
|---|---|---|---|
| 1 | **A result from above.** `sql` takes nothing from outside; the expression or reference stands at its parent | right: `/g/sql takes_no_data`; a secret is refused too | **wrong and silent**: the code gets the foreign SQL, also with `by_hand`, and a run may bring a secret. Main's check lets such a source stand as well; I did not run main's resolution |
| 2 | **Token in a login enum, `base_url` in the record above**: the shape of every HTTP login | the token goes to the new address; `given_for` cannot be written; `advice` is empty | the same; `advise` is empty |
| 3 | **Forgot the tool**: an optional `note` ships without lock or seal, people fill it, the next release renames it | rustc is silent. As `check` leaves the draft it says no form: `note` is **removed**, one `Left` names the address. If the caller added the name: refused, "put its section back" | rustc and `preflight` are silent too. The document names its form. With the table of forms the value is `kept` and a gap says so; without the table it is refused |
| 4 | **Rollback after a save** | refused, **also when the release only added an optional field that nobody used** | opens with the table of forms. After a rename the pack is needed; without its moves the title is asked again and the old one is kept |
| 5 | A new operation without an arm or a condition | the **last arm swallows it**: `round` asks for `from` and `to`; `lint` and `advice` are empty | it falls under `op != Diff`: the same kind of mistake |
| 6 | Another condition and a shorter `length` in a release | rustc names both kinds [run, `mistakes/`: `r_o3_becomes_o4`, `s2_tighter_limit`] | **compiles**. `preflight` names both; `seal` **writes the edition all the same** |
| 7 | Plugin removed, installed again | the form is gone with the type; the document stays raw JSON and is read again by the same build. An older build: as in 4 [read] | refused, with an outline of places and no values [run]; the same build reads it again [read] |

**How hard are C's faults?** I repaired two in my copy [run]:
- Row 1: 27 lines in `check.rs::settle` (a result is compared with the ban of each place below it). The laws stay green. Two recorded answers of the hostile documents change: "a secret text" is refused now (it was let through), and "a held marker" is refused with another code. That recording test is red until somebody accepts them.
- Row 6: 4 lines in `view.rs::seal`; it refuses while `preflight` has open gaps.

**A's row 3 and 4** are not of this kind. The lock holds rows for a comparison, not forms that can judge, and it lives in the build, not beside the documents. A table of whole forms and moves in both directions would be C's shelf and plan. The small part (`check` writes the name of the form into the draft) A should have in any case.

## 3. Scores
Noise: 1 on a cell, 3.5 on a total. As delivered, without my patches.
| | weight | main | A | C | Evidence |
|---|---:|---:|---:|---:|---|
| Author | 20 | 4 | **8** | 7 | section 2; `core.datetime` is an enum in A and eight `Option` in C's own port |
| Early | 15 | 5 | **7.5** | 6.5 | A: rustc compares with every release. C: conditions and lengths only in a test, `seal` does not mind |
| Coverage | 20 | 7 | **8** | 7.5 | q2 corrected 37 / 34 S; A lacks 5 words, C 8 |
| Years | 15 | 4 | 5 | **9** | tests 3 and 4, q1 |
| Safety | 15 | **8** | 7.5 | 6.5 | test 1 (C), test 2 (both) |
| Growth | 10 | 3 | 7 | 7 | a rule from outside is 1 file in both; A compiles faster; C needs fewer files for a shape |
| Cost, risk | 5 | **10** | 5 | 5.5 | C's steps 1-5 are useful alone [text]; both need the whole walk replaced |
| **Total** | 100 | **55.5** | **71.5** | **71.8** | main's cells are those of round 2; I found no reason to move them |

## 4. What each costs this owner
| | First year: pre-release, one owner | Fifth year: plugins of other people |
|---|---|---|
| **A, no way back** | almost nothing: restore the database or go forward. The real risk is test 3, a forgotten lock | every plugin update is a door that shuts behind the first save. A bad release of a stranger cannot be taken back without losing the edits made since |
| **C, the shelf** | the higher bill: 11.8k lines [text] to own, `plan.rs` alone 1 988, a table of forms, a tool to run. Little of it pays back yet | small in bytes: 4.5 KB for a form with two editions, so 100 forms with ten editions are about 2 MB (reckoned). The true cost: the spelling of a form becomes an identity that must never drift, and no backup may forget the table |

By source size the two are nearer than the line counts say: 321 KB for A, whose lines are very long, and about 430 KB for C without its three law files.

## 5. The strongest argument against my choice
A is better on every day on which nothing goes wrong. It is shorter to write, its rustc says more, it covers more of main, it compiles faster, and it had no silent wrong answer in test 1 where C had one. The owner asked for pleasant and minimal daily authoring, and they have no old documents today. If they never mean to let anybody go back a version, A is the right choice and C is an expensive insurance. I choose C because they asked for the long-term design and for plugins of other people, and because a form that nobody stored beside its documents cannot be fetched later, except by digging in git.

## 6. Before the first pull request
1. **Results from above obey the ban** and never bring a secret (my patch in `/tmp/final1/C/core/src/check.rs`, or better).
2. **Only an admitted form can be checked.** `check` takes a frozen form; registration refuses `unreleased` and a form that is not sealed; `seal` refuses open gaps.
3. **The author's test is not optional**: one macro registers the forms of a plugin and writes `assert_admitted` for each. Without it C is weaker than A in "caught early".
4. **`given_for` reaches out of an alternative** to the record around it, and `advise` looks there. As it is, R4 is closed only for flat forms.
5. **The identity is settled**: the real hash over `canonical_json_v1`, and a written list of what is in it, before the first name is stored. Today it is FNV, and C's text does not say so.
6. **The eight missing words get a yes or a no each.** Old names and external tagging first, because stored bytes depend on them; then `09:30`, `{}` for `()`, and the silent `null` of an update.

## 7. Leave out of the first version
- `Pack` and `pack_for`: one server and one database need only the table of forms and moves. They come with separate workers.
- `Changed<T>` over computed enums; `Patch` is enough at first.
- Witnesses of strangers' checks, `rev`, `follow`, `adopt`.
- The second language of the look (keep the look as its own document).
- One of the two ways to write a condition in the documentation: teach the computed enum when one field picks a group, `when` for a single field.

## 8. One decision of A for C
**A ban belongs to the place and is judged when the value arrives, wherever its source stood.** I saw it in A's code and it fits in C: that is item 1. A's comparison by rustc with *every* release is worth copying too, but I did not try it: C's `audit` reads only the last edition.

## 9. Wrong or too strong in the texts
- **A**: "rustc refuses a build in which an old answer would be lost": not when the lock was not written (test 3). "`advice()` names every secret beside ..": not one level up. q2 "S 39": 37.
- **C**: "`by_hand` = nothing" and row 38, "covers what is below": false for a result from above. `advise`: as in A. q2 "S 37": 34. The name of a form is called a hash of its content; that it is a placeholder stands only in the code.
- Both say R4 plainly, but neither says that the usual login form cannot use the cure.

**Housekeeping.** `C3/.cargo/config.toml` has an absolute target path, so my first build of C wrote about 3 000 cache files into `prototypes/C3/target`. No source file was touched; I left the cache because another copy may use it. The two `q3.sh` also clear and refill fixed folders, `/tmp/a3-q3` and `/tmp/c3_shape`.
