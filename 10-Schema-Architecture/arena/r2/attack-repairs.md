# Attack `repairs`, round 2: the repairs of this round, and the scenarios nobody had run
Copies in `/tmp/repairs/{A,B,C}`, originals untouched. **[run]** = I ran it, **[read]** = read in the code or text.
Tools: `gen.py law.py new/count2.py` (random form pairs, one neutral form written in three dialects, an independent judge in Python), `new/fresh.py` (the law on fresh seeds), `new/host.py` (29 hostile documents), `new/ren.py` (five plain renames), `new/cmp2.py` + `clients.py` (three editors written from the documents alone).
Rust: `att.rs` and `rep.rs` in `A/app/tests`, `B/forms/tests`, `C/demo/tests`; `cargo test -j2 --test rep -- --nocapture <name>`.
Part of the tools was left by an attacker who was cut off. Nothing of his log is used before I had a small case for it by hand; section 4 lists what turned out to be his (or my) mistake. Hits H1–H13 of `attack-main.md` are not repeated.

## 1. The law on random pairs [run]
Four old seeds and three fresh ones (9001–9003): renames, moved secrets, conditions, rules, kinds, recursion, unions, `Use`, expressions with results.
| | A | B | C |
|---|---:|---:|---:|
| documents judged under "no gap" | 59 772 | 58 331 | 57 654 |
| "no gap", and the document breaks | **11** | 0 | 0 |
| verdict differs from the independent judge, real cause in the entrant | **yes (R1)** | 0 | 0 |
| plain renames (5 kinds) that are called a break | 1 | **3** | 0 |

B's zero and C's zero are confirmed by a generator that is not theirs, and it covers what B's own did not: secrets that move, recursion, `Use`. That is the best news of the round.

## 2. The hits

### Entrant A
**R1. A rule between fields does not work when one of the fields is under a condition. SERIOUS.** [run, `a_rule_over_a_field_with_a_condition`, `rules_and_arms`]
```rust
#[form("lim", ordered(min, max))]   struct Lim { min: u32, on: bool, #[when(on)] max: Option<u32> }
#[form("alo", at_least_one(a, b))]  struct Alo { on: bool, a: Option<String>, #[when(on)] b: Option<String> }
```
- `{"min":50,"on":true,"max":3}` is **valid**, the code gets it. B and C say `ordered`.
- `{"on":true,"b":"x"}` is **refused** with `at_least_one`, though `b` is given. A right form cannot be saved.
- `unique_by(name)` with a conditional `name`: two equal rows pass.

rustc is silent, `lint` is silent, the editor document shows the rule as if it held. The cause is the core idea: a field with a condition lives in a choice called `max?`, and the rule looks for `max` beside it (`words.rs`: `None => {}`).
The check in `consts.rs` finds the name, so it promises what the walk does not do. A's own test of "rules in arms" covers a rule *inside* one arm only.
Price: one function that finds a field through the computed arms, used by three words and by strangers' words too, plus a decision for one key in two arms. 30–60 lines. Until then this is "unknown is valid", the thing that round 2 was to end.

**R2. The lock lets `String` → `Secret` pass and stored expressions stop. SERIOUS.** [run, `marks`, 11 of 59 772 documents, all 11 with `takes_no_expression`]
`covers_now` says `Ok`, `fits` says `No: text is not secret`: two judges, two answers. A field with `$input.key` becomes a secret, the build is green, the upgrade says nothing, and activation says `/key takes_no_expression`.
A's stated law ("if the lock does not complain and no mark was written, every document that was valid is valid after the upgrade") is false for S4. C says `no_expression_any_more`; in B a secret may be computed, so nothing breaks. Price: small, one branch in `history.rs` and one mark.

**R3. The vault guesses the arm from a key that is called `mode`. SERIOUS.** [run, `secrets`; read, `vault.rs: place_of`]
The place of a secret is computed from the JSON alone: an object with `mode` *is taken for* a union, and `value` is replaced by the text in `mode`. In an ordinary record `{ mode: String, value: Option<Secret>, signing: Option<Secret> }`:
- write `"signing"` into the text field `mode` and put the id of `/r/signing` at `/r/value`: it opens, the code gets the signing key as `value`. The text says "nowhere else".
- change `mode` from `plain` to `other` and touch nothing else: `/r/value secret_elsewhere`; the person has to type the key again and is not told why.

B and C ask the form for the place and are right in the first case and in the second. Price: small, the walk knows the shape at that point.

**R4. A held token beside another `url`. SERIOUS, and A does not say it.** [run]
Whoever may edit a row writes `https://evil` beside a token that he cannot read, and the document is valid. The same in all three. B has `given_for` and says that nothing reminds the author; C names it as its weakest point; A's table says "a secret goes with its row and nowhere else" and stops there. Price: B's word.

**R5. Minor.** A rename under `ordered` is called a new rule, and the advice is `beyond(ask)`, which stays and then hides real changes [run].
The lock complains about a form that did not change at all: a type that holds itself inside `Option<..>`, after `describe` → `parse` (`/tree/day, and nothing here reads it`) [run]; that is every edited T13 form with a tree in it.
A webhook that answers `{"held": "<id>"}` gets the stored secret of that place into the code [run]; it needs the id, which the stored document shows to every reader. In B and C the id is no data, so it cannot happen.

### Entrant B
**R6. Plain renames are called breaks. SERIOUS.** [run, `new/ren.py`]
| rename, with `was` | A | B | C |
|---|---|---|---|
| the field that decides (`mode` → `kind`) | ok | **`/x stands under a new condition`** + `required under a new condition` | ok |
| a field in `ordered` | false alarm | **`ordered: nothing -> [..]`** | ok |
| a field in an optional group | ok | **`a step writes into g, which may be absent`** | ok |
| a field with a condition | ok | ok | ok |

I moved real documents over for the third: `{}`, `{"g":{"a":"x"}}`, `{"g":{"a":"x","n":1}}` are all right afterwards.
B's text says "a renamed field renames the rule (its JSON is rewritten and read again)". For `was` that is not so. S16 is the everyday case, the release is stopped with a wrong reason, and the way out is `narrows(place, "..")`: a false reason in the source, which then silences *true* gaps at that place (`plan.rs:514`).
Price: carry the names of conditions and words through `was` as through a step, and do not call an existing group "made". 40–80 lines in the hardest file.

**R7. An older build cannot read a newer document, and the text does not say so. SERIOUS.** [run, `three`]
`no_such_release: g@2 is no release that g@1 knows`. A is the same and says it. In C one person in the old build and one in the new one edited the same node in six turns: the secret, the dropped field `old`, the merged option and the field that only the new build has all came back (`two_builds_write_in_turns`).
C needs the table of forms and moves for it: an old build with an empty shelf refuses too, and with the form alone and no moves it says `/name no_answer`. Price for B: steps have no way back; a store for them, and rules for what is lost. Medium to large.

**R8. Minor.**
- The bond has no arm: the key of `Token { value }` opens as the password of `Basic { value }`, also when the tag is computed [run, `arms`]. A and C refuse both.
- Results of a run pass the budget: a stored value of 150 000 entries or 120 levels is refused, a result of 390 000 entries or 3000 levels is `Ready` [run]. With the usual 2 MB stack the 3000 levels ended the test process (debug build). A JSON text cannot be that deep (128), an expression can build it. Two lines.
- Two releases with a name that came back (`b`→`b2`, then `a`→`c`, `b2`→`a`): the marks do not reach from 1 to 3. It is loud. A needs both old names, C does it alone.
- A document without `print` is opened under any form of that number [run].

### A and B
**R9. Two plugins with one id: the order of loading decides. SERIOUS for both.** [run, `two_plugins`]
Two crates bring `bank.code@1`, one wants 4 letters, one 2. A: the first wins. B: the last wins. `lint` is empty in both. So an approval form that a person made, or a released form that is read from its document, says yes on one server and no on the other.
B repaired this for core words and not between strangers. C refuses (`the_name_is_taken`), and `bank.code` rev 1 and rev 2 can live side by side.
C's price: after such a clash *no* run-time form can be frozen, also those that have nothing to do with it [run]; right in kind, too wide. Price for A and B: 5–15 lines, an error at start.

### Entrant C
**R10. `Changed::over` gives the code a value that its own form forbids. SERIOUS.** [run, `changed`]
```text
form:   mode, note (only when mode == "on"), ordered(lo, hi)        stored: on, "N", 2, 5
change  mode := "off"   ->  Ok(Ch { mode: "off", note: Some("N"), lo: 2, hi: 5 })
change  lo := 8         ->  Ok(Ch { mode: "on",  note: Some("N"), lo: 8, hi: 5 })
```
A comment in `patch.rs` says that the rules "have to be checked again"; the text for the reader does not, and the type `T` in the hand looks like a proof. The first line is worse than a rule: the author of an update action deals with a state that the form says cannot be.
B returns a draft that has to go through `check`, which is the right answer. Price: 20–30 lines, `over` returns a draft or a `Valid`.
`Changed` over a struct with a *computed* enum does not work at all (`cases_need_a_field`, from the test of the plugin and not from rustc): the two repairs of C do not know each other. A refuses this in rustc with a sentence.

**R11. Minor.**
- A pack carries its moves without a name. I swapped `cents` and `euro` in the move inside a pack: it unpacks, and `cents` runs as `euro` [run, `exports`]. The text says that moves "come only from a build". Whoever can change the pack can also change the document in it, so nothing is won by it; a hash over the pack closes it.
- The key of a dictionary is no part of a secret's place: the key for `a.com` opens under `evil.com` [run]. A and B refuse. For `Map<host, Secret>` the key *is* the neighbour. One line in `place`.
- The same record of optional fields may be left out in a plain struct and is `required` in a computed arm [run, `p4`, `left_out`].
- `freeze` accepts a form in which a condition finds its field on the first level of a recursion and nothing below [run]. The derive never writes such a form, a builder can.

### All three
**R12. The editor document says "must", the server does not ask. MINOR.** [run, `cmp2.py`, 6000 drafts each for two forms]
A record that has only optional fields may be left out (`{"model":"gpt","prompt":"p"}` without `options`). The documents say `"absent":"refused"` / `"must":true` / no `absent`. My client, written from the document, asks for it.
It is the largest reason for a different verdict (A 62 of 77, all of what I opened in B). One word in each document, and one vector.

## 3. Scenarios that no report shows as run
| Scenario | A | B | C |
|---|---|---|---|
| same place given twice; a source above a source; a source over a value | refused, with the address | refused, `bad_document`, no address | refused, with the address |
| source at a row that is not there, at `-`, at `name` without `/` | refused | refused | refused |
| `/rows/00/a`, `/rows/+0/a`, `~2` | refused | taken as row 0 | taken as row 0 |
| a result for a place that nobody asked | ignored | ignored | ignored |
| result with `{"$expr": ..}` in open data | data | data | data |
| 50 000 and 1 000 000 wrong rows | one error, 1.2 s | one error, 3.1 s | one error, 2.0 s |
| 15 000 expressions in rows | refused, too many | 0.3 s | 9 000 in 0.04 s |
| 100 000 sources without a place | 100 000 errors | one error | one error |
| a text of 50 MB | refused | **taken** | **taken** |
| JSON 10 000 deep | refused | refused | refused |
| a check that is not installed | an error now | "perhaps", stopped at the run | an error now |
| a stranger's check changes under its id [read] | nobody sees it | only if a vector touches it | witness, if a sample touches it |
| a new revision of a check (4 letters → 2) | – | – | `tighter`, and the move is refused [run] |
| label with `{max}` or `{1}` in two languages | shown as it is | not run | shown as it is |
| one change of a held secret: rows swapped | goes along | goes along | goes along |
| three wrong answers of a language model | sentences with label and limits | `should be Int, is text` | sentences, "did you mean tools?" |
| six turns of two builds on one node | the old one refuses (admitted) | the old one refuses (R7) | nothing lost |

Rows swapped: the key of a goes to the url of b, in all three. That is R4 once more.

## 4. What looked like a hit and is none
- C, "a condition in a list that holds itself is not asked": the Python side wrote the path `/parent/x` for the inner levels too. C's derive unrolls the first level and is right.
- C, "`why` is missing and nobody says so": the field was an `Option`, so it may be missing.
- Fresh seeds, 27 000 documents: of all differences from the independent judge 71, 68 and 68 (A, B, C) are R12 and nothing else. The rest: 3 in A are R1, 2 in C are the path fault of the first line. Nothing is left unexplained.
- Stack overflows at depth 3000 for *stored* data in A and B: my helper and `serde_json::clone`; with a larger stack both say `too_deep`.
- C, `bank.code` rev 1 → rev 2 with a `compare` that always says "fits": I expected a silent yes, `plan` says `tighter`.

## 5. What held
- C's computed arm is picked by the fields that are there; I tried arms with only optional fields, stale fields of two other arms and an empty record: right each time.
- A's P4, taken alone, is the best of the three: the arm that a run chooses, with a stale value in another arm, gives the right enum for all three answers.
- Held ids: moved between fields, from child to parent, into another arm with a computed tag: refused by A (except R3) and C, by B except for the arm. In 81 000 random stored documents, also those with wrong shapes, no typed secret stood in the clear [run, `count2.py`].
- Clients from the document alone reach the same verdict in 98.6 to 100 % of 6000 drafts per form.

## 6. Admitted holes that are SERIOUS in my field
A 2: an older build refuses a newer document; a new operator stops an old server for that form.
B 3: `Option` in Rust though the check knows (P4); `given_for` only if the author thinks of it; a reused name of the same kind passes.
C 4: the neighbour of a secret; a forgotten rename between equal shapes; a store needs all its old forms and the collector is not written; a new base shape that hides a secret is shown by `seal`.

## 7. Attacks × entrants
| Attack | A | B | C |
|---|---|---|---|
| law of the plan, 7 seeds | 11 broken | 0 | 0 |
| R1 rule over a field with a condition | SERIOUS | – | – |
| R2 text → secret with an expression | SERIOUS | – | – (told) |
| R3 the vault guesses the arm | SERIOUS | – | – |
| R4 secret beside another url | SERIOUS, not said | admitted, has a word | admitted |
| R5 false alarms and the marker as data | MINOR | – | – |
| R6 plain renames are breaks | 1 of 5 (MINOR) | 3 of 5 (SERIOUS) | 0 of 5 |
| R7 way back to the older build | admitted | SERIOUS, not said | works with the shelf |
| R8 arm in the bond; budget of results | – | MINOR | – |
| R9 two plugins, one id | SERIOUS | SERIOUS | refused, too widely (MINOR) |
| R10 an update makes a forbidden value | – | – | SERIOUS |
| R11 moves in a pack; key of a dictionary | – | – | MINOR |
| R12 "must" in the editor document | MINOR | MINOR | MINOR |
| 50 MB text | – | MINOR | MINOR |
| hostile sources, depth, size, double keys | held | held | held |
| **new SERIOUS / FATAL** | **5 / 0** | **3 / 0** | **1 / 0** |
| admitted SERIOUS in my field | 2 | 3 | 4 |

**Build on: C.** It is the only one whose repairs kept their promise: no broken yes, no false alarm on a plain rename, two builds that write in turns without loss, a clash of plugins that is refused. Its one new hole is one function.
**Throw out: A.** Three of its repairs are silently wrong (R1, R2, R3): green build, empty lint, wrong answer. B's faults are mostly loud.
What speaks against me: R1–R3 cost perhaps 150 lines together, while B's R7 and C's list in `attack-main.md` (H5, H6, H8, H12) are larger. R1 is the one that comes from A's idea and not from haste: a field with a condition is no longer a field of its record, and everything that names fields has to learn that. If A stays, a rule over a conditional field belongs in its law test first.
**For whoever wins:** the Python judge and the 29 hostile documents run against all three through one small program (`drive`). Keep them as the outside referee; an author's own generator found neither R1 nor R2 nor R6.
