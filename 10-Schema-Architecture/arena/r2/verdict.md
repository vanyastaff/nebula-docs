# Round 2: verdict
My copies: `/tmp/judge2/{A,B,C}` (from `/tmp/repairs`, with my probes `*/tests/judge.rs` and my patches). Marks: **[run]** I ran it, **[read]** I read it in the code, **[att]** an attacker ran it, **[claim]** the entrant's word. rustc 1.101.0.

**B (Shapes and words) leaves. The final is A against C.** C is ahead at the edge of the noise. A and B are half a point apart, far inside the noise; section 3 says how I decided and what speaks against it.

## 1. What I ran
| # | Finding | Result | Hole or limit |
|---|---|---|---|
| H4 | A: `null` clears; clearing alone is refused | **true** [run]: a mistyped expression gives `Up { title: Clear, .. }` with a proof; `{"number":1,"body":null}` says `at_least_one` | **Hole.** One spelling was used for two meanings. Medium price: `Patch` gets a tag; walk, lock, `fits` and JSON Schema follow |
| H5 | C: `null` in a list of open values is refused | true as delivered [run]. **The attacker's price is wrong**: two conditions in `check.rs` (he tried one) and `[1, null, {"a":1}]` is `READY`, and `Vec<Value>` gets it. The law of `check` finds nothing in 299 990 documents; only the recorded vectors file changes, and in the first difference I read exactly this case turns right | **Hole**, 4 lines |
| H6 | C: "required when, shown always" cannot be said | true for `when` and for the computed enum [run]. But a rule from **outside** the core says it: `needs(op, format)`, one small `impl Kind`, waits when `op` is computed, no false gap [run]. The finding stands at the record, not at `/format` | **Hole.** The base shape is not to blame, as `main` says. A word of its own is still owed |
| H8 | B, C: conditions into an optional struct | true for both macros. **Both grammars can say it** [run]. In C two lines in the derive are enough [run]: with a real `Option<Opts>` nothing is asked when it is left out, and a stale token goes aside | **Hole** in the macros |
| H1 | `""` passes, also as a secret | true. With `length 1..` A and B refuse text and secret [run]; C refuses the text, but cannot put `length` on a secret [run] | Hole (decision) |
| R1 | A: rules do not see a field under a condition | **true** [run], all three rules. Repaired in 12 lines: a rule looks through computed arms (`node.rs: Fields::get`) [run]. Then `ordered`, `at_least_one`, `unique_by` are right, 72 tests stay green, and the referee's class "rule over a conditional field" is empty in 7 500 new pairs | **Hole.** One rest is a limit: a rule cannot reach from a record into a `#[cases]` enum; rustc says so [run] |
| R2 | A: `String` → `Secret` passes the lock | **true** [run]: 9 broken documents in 7 500 new pairs, all of them this | **Hole**, one branch and one mark |
| R3 | A: the vault guesses the arm from a key called `mode` | **true** [run]: the signing key opens as `value`; editing the text `mode` closes the secret | **Hole**: the place is computed from the JSON and not from the form |
| R6 | B: plain renames are breaks | true, 3 of 5 [run]. **The attacker's price is wrong too**: `rename` works, and the next line, `forget(b)`, throws its result away. 4 lines moved: 5 of 5 are right, the 53 tests of its six main files are green, B's own law and the referee stay at 0 [run] | **Hole**, not "the hardest file" |
| R9 | A, B: the order of loading decides which `bank.code@1` counts | **true** for both [run] | Hole, 5–15 lines, an error at start. C refuses |
| R10 | C: `Changed::over` gives a forbidden value | **true** [run]. Repaired: `over` goes through `check` (about 10 lines); `mode := off` drops the note, `lo := 8` says `ordered` [run] | **Hole**; the signature changes |

**Nobody's hit so far: a rule is judged before its field is certain** [run]. Form: `min`, `on`, `max` only when `on`, `ordered(min, max)`. Document: `min 50, max 3`, `on` is computed.
- **B and C refuse** (`ordered`), although the document is right when `on` turns out false. main's rule is "a rule waits only while the expression can change the answer" (C10). In C 3 lines close it [run]; B is open.
- A as delivered says valid *and stays silent when `on` is true*. With the repair of R1 it is right in all three states without another line, because an open arm **is** `Wait`.
- The Python referee is blind here: 0 hits in its class "refused early". It belongs in the final.

**The law on fresh seeds** (424242, 515151, 616161, 717171; 8 200 pairs, 38 000 to 39 500 judged documents each) [run]: broken yes **A 9, B 0, C 0**. Pairs without a gap for seed 717171, of 2500: A 2374, B (repaired) 2377, C 2289; C asks more often, I did not look into which of these questions are needless.

**About the attackers.** `main` is right about what is missing today and wrong about the reason: of the nine SERIOUS hits on C four are closed in my copy (H5 and H8 in the crate, H6 and H12 as rules from outside) with fewer than 60 lines, and the laws and the agreement test hold. `repairs` is right about A's three silent faults and wrong that they condemn it: the one that comes from the idea cost 12 lines.

## 2. Scores
| | weight | main | A | B | C |
|---|---:|---:|---:|---:|---:|
| A author | 20 | 4 | **8.5** | 6.5 | 7.5 |
| B caught early | 15 | 5 | 7 | 7 | **8** |
| C coverage | 20 | 7 | **7.5** | **7.5** | 6.5 |
| D years | 15 | 4 | 6 | 7 | **9** |
| E safety | 15 | **8** | 6.5 | 7 | 7.5 |
| F growth, Rust | 10 | 3 | 6.5 | **8** | 7 |
| G cost, risk | 5 | **10** | 5.5 | 5 | 5 |
| **total** | 100 | **55.5** | **70.5** | **70.0** | **74.3** |

Noise ±3.5 on a total, ±1 on a cell. Scored as delivered; the size of a repair counts, my patches do not.

**main.** *Author* 348 lines for the nine forms, 266 more for `condition.rs` [att]. *Early* forms are a run-time `Result`; inputs are not compared. *Coverage* the measure of the 48 rows, but no recursion, no dictionary. *Years* seven version numbers, upgrades for actions only. *Safety* the only finished secrets, commitment, budgets. *Growth* 26 matching files. *Cost* it is there.
**A.** *Author* all nine forms at the first try, no error, `core.datetime` 140 → 64 lines with an enum of five arms [att]. *Early* 47 mistakes in rustc [claim], but R1 and R2 are green and wrong [run]. *Coverage* 23 rows same, 9 wrong, 11 missing [att]. *Years* arms are in the lock now; 9 broken promises [run]; forward only; a rename under `ordered` is a false alarm [run].
*Safety* R3, R9, `null` clears; the text does not say R4. *Growth* 8 files for a kind, 0 silent for a rule. *Cost* the bytes of `oauth2` and `Body` stay [att].
**B.** *Author* 17 rustc errors in the ports, 236 lines, no `u16` or `i32` [att]; P4 stays; two blocks for one field, and with one the value goes aside silently. *Early* law of the words, lint, 21 mistakes; three right renames stopped [run]. *Coverage* 23 / 5 wrong / 14 missing; 7 of 9 ports [att].
*Years* 0 broken [run]; no way back, and the text does not say it [run]. *Safety* `given_for` is the only answer to R4; the bond has no arm [run]; 390 000 entries of a result pass the budget [run]. *Growth* best: a rule states its laws and may read only what it names. *Cost* every union is respelled, three files per form.
**C.** *Author* fewest lines (184) and the enum if wanted; `Option` in conditions missing. *Early* one judge, tested on 60 000 pairs; `preflight` tells meaning. *Coverage* 17 same, 23 missing, 6 of 9 ports [att]: the lowest, and it is cheap words.
*Years* 0 broken, 0 of 5 renames, two builds write in turns without loss [run]. *Safety* clash refused, arm in the place [run]; R10; the key of a dictionary is not in the place [run]. *Growth* a rule cannot say "certain already" (its interface has two answers); `seal` has a wildcard. *Cost* a table of forms for ever.

## 3. B leaves
The gap A–B is 0.5, so the score does not decide. The question of the brief does: *which core claim has a limit that no repair removes, and how often does nebula meet it?*
1. **Conditions.** In the shipped plugins they stand in two forms, `core.datetime` and `core.delay` [run: grep over `crates/plugin-*`], and in both one field picks a group of others. That is A's case exactly: in `core.datetime` its claim (the condition is an arm, the arm is a Rust type) gives the best port of the day, and B's (a block over the record) gives an `Option` that the check already knows. B's own text calls this its weak point and offers no repair.
   Where A's claim costs something, a *changed* condition in a later release, it says so in rustc and asks for the old rule. With `#[when]` on one field A also has the plain way.
2. **What remains of A if it leaves:** its enum already lives in C as a way of writing, but its walk does not. An open arm is a value with three states, and that is why A, once repaired, was right where B and C refused.
3. **What remains of B if it leaves: nearly everything.** Its past already has C's shape (print, carry, fit). What is B's own, the word with three answers that names what it reads, is an interface and not a model. I put a piece of it on C and it ran (section 7). A final B–C would compare two builds of nearly one design; A–C compares two answers to "who owns the form, the type or the document".

**Why the opposite would be wrong.** *A out:* the loudest reasons are R1 to R3, and the only one from the idea is closed in 12 lines. The final would lose the entrant that carries all nine shipped forms and keeps stored bytes. *C out:* it is the only one with a way back, runs whose past travels along, and no false alarm in the five renames; its list from `main` shrank under my hands.
**What speaks against me.** B's worst hit was a bug of four lines, so B is better than its attackers say. If the owner values "a type with one duty and its own output" above daily writing, B would stay: `Reading`, `Passage`, `Pairing`, `Word` are still the cleanest types of the three. Therefore the first graft below is not optional.

## 4. What the finalists must take from B
| What | Where it is shown | Who |
|---|---|---|
| **A rule has three answers and may read only what its data names** (`Stop::Waits`, `Stop::Unnamed`) | `core/src/word.rs`; `forms/tests/question.rs: who_finds_the_lie`, `repairs.rs: words_that_lie_about_themselves` | C must; A has the answers but not the names |
| **`given_for(.token, .url)`**: a secret also belongs to a neighbour. Add what B lacks: a lint when a secret stands beside a url, host or `Use` in one record | `repairs.rs: a_copied_id_is_no_secret` | both |
| **An update returns a draft, not a value** | `core/src/kinds.rs: Edit::over(&g, &stored)` | C must; A for its `Patch` form |
| Test vectors written per form with this server's answers, which also find a check that changed under its id | `forms/forms/*.cases.json`, `assert_admitted` | both |
| Each (shape, address) is walked once while arms are open | `repairs.rs: six_hundred_bytes_cost_no_seconds` | both |
| `sweep(kept versions)` and `revoke(id)` | `repairs.rs: version_1_after_version_2` | both |

## 5. Demanded for the final
**Both, with the same tests:**
| | Repair | Cheapest proof |
|---|---|---|
| 1 | **H1** empty text and secret are "required" unless the field allows them | the nine ported forms with `""` at each required text and secret; `datetime.format` takes `""` |
| 2 | **H2** three states: anything / data, no program / nothing from outside | `sql` with a `reference` and with an `expression`, against main's probe; the comparison names each change of the state |
| 3 | **H3** a file as link and inline | main's two documents (`file_fields`), a lying size, a link that is only known in the run |
| 4 | **H7** conditions on `Option<bool>`, `Option<Enum>`, `Option<u32> > 5`; C also **H8** | main's `Options` in its three states: left out, `{}`, filled |

**A alone:**
5. **The form is asked, never the JSON or a name:** R1 (my patch or better), R2, R3, R9. *Proof:* the referee on three new seeds at 0, `att.rs: secrets`, `rep.rs: two_plugins`.
6. **H4**: `Patch` gets its own spelling; an expression that gives `null` never clears; clearing alone counts as a change. *Proof:* `q9.rs` and main's `patch_fields`.

**C alone:**
5. **Rules with three answers, and presence with a condition of its own**: early refusal, H6 with the finding at `/format`, H12, `at_most_one`, `<`. *Proof:* my `demo/tests/judge.rs`, and `core.datetime` with nothing lost.
6. **No value that the form forbids, none refused that it allows:** R10, `Changed` over a computed enum, H5, H9, and the key of a dictionary in the place of a secret. *Proof:* `rep.rs: changed` and `att.rs: secrets`; `null` and `Changed` in the random law.

R4 is no seventh repair, but a finalist that does not say it plainly loses the point again.

## 6. The three questions of the final
1. **Next release of `core.datetime`.** `format` is asked for one more operation, a field moves between two operations, one is renamed, a default changes; 200 stored nodes, a third with expressions, one edited in turns by the old and the new build. Count: lines changed by the author, mistakes named by rustc, documents that change their meaning in silence, documents lost on the way back.
2. **Side by side with main.** The 48 rows, the 29 hostile documents and the referee, extended by rules over conditional fields with a *computed* decider, `null` in open lists, updates and `""`. One silent wrong answer weighs more than ten missing words. Who has 0?
3. **#1299 once more, and the bill.** A person who did not write the crate adds a base shape that can hide a secret, and from another crate a rule that can wait. Count files, rustc errors, silent places. Then 300 forms with two released editions each: compile time, size, committed files.

## 7. One design that beats both by swapping one decision?
**No, not counted.** C with A's enum was the answer of round 1; C has it now, so it *is* C.
The best candidate is **C with B's rule interface**. I showed one edge only [run]: a method `already(args, known) -> Option<bool>` on `Kind`, and C's walk asks it while a field is open. `at_least_one(a, b)` with `a` given and `b` computed is then decided and no longer waits; the laws and the audit agreement still hold. Not shown: `Look` in place of the JSON value, names enforced for strangers, B's words inside `plan`. That is repair 5 of C, and it does not touch C's claim.
A on C's shelf fits on paper only, and gives up A's lock.

## 8. Decisions for the owner
**H1. Is `""` an answer? No, not for a required text or secret**, as in main. An empty HMAC key is a signature that anybody can make, and a browser sends `""` for an untouched box, so "required" would mean nothing. It must be *written in the form* (at least 1 character), so that the editor, the comparison and JSON Schema see it. A field that means it says `empty`. For an optional text `""` stays what was typed; silence is the missing key. It has to be decided before the first form moves.
**H2. Is a reference an expression? No.** A program computes, a reference hands data over; main lets the second through today and stored workflows use it. Keep main's meaning as the default of "no expression", so that nothing stops. But give a third state, "nothing from outside", and let the author of `postgres.query` choose it for `sql`: a text from another node in that place is SQL written by a stranger, reference or not. That is a tighter form, so it goes through the normal release with a warning on old nodes.
**H3. Files by link and inline? Keep both, as one kind with two spellings.** The action crate and the engine work with exactly these two, and stored nodes have them. An id of a stored file may become a third spelling later. The inline one is measured at the check (size, first bytes); of a link nothing is believed, it says "perhaps" at the check and is judged when it is fetched.
