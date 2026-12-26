# Round 1: verdict
Copies in `/tmp/judge1/{A,B,C,D}`; `C2` is C with my repair. Marks: **[run]** = I ran it, **[read]** = I read it in the code, **[att]** = an attacker ran it and I did not repeat it, **[claim]** = the entrant's word. The installed compiler is 1.100.1.

**D (Worlds) leaves.** B and C are not separated. A stays with a clear gap to D and a clear debt.

## 1. What I checked
| # | Finding | Result |
|---|---|---|
| 1 | A: a form does not fit itself | **true** [run]: `fits(Chat, Chat)` = one alarm, `fits(Payout, Payout)` = five |
| 2 | A: recursion cut by the Rust name of a type | **true** [run]: `fits` says `[]`, the same value is right before and wrong after |
| 3 | A: default of one computed arm changed, 25 → 2525 | **true** [run]: rustc green under the lock, `changes []`, the old document gives 2525 |
| 4 | A and C: `ordered` on two texts lets everything pass; A also drops the rule under `#[flat]` | **true** [run] |
| 5 | A: secret under an arm without fields stays in the clear | true [run], but the document is refused; it is a leak in a draft, not in a proof |
| 6 | B: 594 bytes of plain JSON cost 2.9 s | **true** [run], about ×2.1 a level, in `Draft::open`, before any finding |
| 7 | B: delete row 0, row 1 gets the key of row 0 | **true** [run]: `blog gets BANK-KEY`, ready |
| 8 | B, C: a value over 2^53 passes its limit | true [run] |
| 9 | C: `{"n": 5.0}` gets a proof for the state that the form forbids | **true** [run] |
| 10 | C: a stale token `["hunter2", 5]` gets a proof and is stored in the clear | **true** [run] |
| 11 | D: wrong shapes of a secret in the edit form | true [run, 5 of 5 wrong shapes]. But only the stale list carries a proof; there D is exactly as bad as C. The attacker's "8 of 10" weighs less than it sounds |
| 12 | D: a stranger's check named `within` on field `s` switches off the limit of field `n` | **true** [run]: 999 is valid with a limit of 10 |
| 13 | Compatibility against random values, **new seed**, 6000 pairs | table below [run] |

| "yes", and it breaks | A | B | B, saved first | C | D, stored | D, output |
|---|---:|---:|---:|---:|---:|---:|
| my seed | 182 | 24 | 4 | **0** of 3927 | 132 | 565 |
| a form against itself, alarms of 3250 | 1218 | 0 | 0 | 0 (of 3168) | 0 | 0 |

The attacker's table holds with another seed. It is the best supported fact of the round.

**Corrections to the attackers.**
- "C must split its one walk in two to repair 5.0": false. I repaired four of C's holes in `C2`: conditions read whole numbers as the code gets them, limits compare integers, `ordered` refuses what has no order, whatever stands at a possible secret is sealed whole.
  About 77 added lines, half of them a second copy of `promote`; the contract did not change. Rows 4, 8, 9, 10 are closed, all 29 tests pass, among them the two random law tests, and the zero stays zero [run].
- So these faults of C were bugs. But C's 315 000 random documents saw none of them: its law speaks about `plan`, not about `check`.

**New hits, tried by nobody before me** [all run]
- **A: the *condition* of an arm changes from `model in ["o3"]` to `["o4"]`.** rustc green, `changes` says nothing about it, the stored `effort: "high"` and `budget: 2000` go aside, and the code gets `Sampling { temperature: 1 }` with a proof. The people attack had only read this. B says `stands under a new condition`, C has a `Meaning` gap, D says `new_rule`.
  A's condition *is* the type, and A is the only one that does not see it change.
- **C: a secret moves to another place.** `submit` asks only if the id was in the old document. Somebody who may edit and must not read puts the id of `/bank` also at `/hook`, writes `url: https://evil`, and the code gets `hook = BANK-KEY`. B refuses the foreign address and mixes up rows; C keeps rows apart and lets the key travel. Both answer half of the question.
- **C: the name of the content does not cover the meaning.** A plugin tightens `acme.code` from 3 to 5 letters under the same id. The form id is equal, the plan has no gap, and `apply` then refuses the document. It is loud, but the sentence "no gap means every document goes over" is false between two builds. B writes `acme.iban@1`, by habit; nothing forces the 1 to become 2.

## 2. Scores
| | weight | main | A | B | C | D |
|---|---:|---:|---:|---:|---:|---:|
| A author | 20 | 4 | **8.5** | 7 | 7 | 6 |
| B caught early | 15 | 5 | 7 | 7.5 | 7.5 | **8.5** |
| C coverage | 20 | 7 | 7 | **8** | 7.5 | 7 |
| D years | 15 | 4 | 5 | 6.5 | **8.5** | 5 |
| E safety | 15 | **8** | 6.5 | 7 | 6 | 5 |
| F growth, Rust | 10 | 3 | 6.5 | **8.5** | 7 | 5 |
| G cost, risk | 5 | **10** | 5.5 | 5.5 | 5 | 4.5 |
| **total** | 100 | **55.5** | **68.0** | **72.8** | **71.5** | **61.0** |

Noise ±3.5 on a total, ±1 on a cell. B–C: inside the noise. A–C: at its edge. D–A: 7 points, twice the noise. If D's safety is set equal to C's, D has 62.5 and is still last. All four beat main, D only just.
Loaders, files, dates with order, decimals and messages in Russian are paper for everybody. They are the larger part of the real work, and no score sees them.

**main**, as in the qualifying round: defaults written three times; forms are a run-time `Result`; no recursion and no dictionary; inputs are not compared; the only finished secrets, proofs and budgets; 26 files; it is there.
**A.**
- *Author*: the only one whose code uses `match` without an impossible arm; `was` costs 2 to 8 lines a change [att]. Minus: `0.5..=2.5` is no limit, unread settings are dropped.
- *Early*: 14 of 21 careless edits in rustc, but 3 silent changes of meaning [att] and my fourth; a run-time form is hardly linted.
- *Coverage*: a condition cannot read inside a neighbour; no typed order for texts and dates; the fraction of a stored limit is lost.
- *Years*: rows and marks merge well; arms are missing in the lock and in `fits`; forward only; no past for run-time forms.
- *Safety*: exact integers and a closed list of unknown things; type identity by name also decides what is redacted.
- *Growth*: 7 places for a leaf, **0** for an operator [att]. *Cost*: one optional number in stored data; every `Option` with a default changes.
**B.**
- *Author*: the only first green build that was also right [att]; 12 concepts; E0277 with a false reason; P4 stays.
- *Early*: 10 in rustc and 4 in the emitted test [att]; that test is red for every date until the author brings samples.
- *Coverage*: all kinds have a place; `less than`, `contains` and conditions into rows are paper. *Years*: comparison good, samples not proof; two kinds of file; a release number can come back with another meaning.
- *Safety*: best sealing of wrong shapes; rows 6, 7, 8 above. *Growth*: E0046 and E0004 in most places, typed foreign checks, cheaper than serde. *Cost*: projections move one by one, but the spelling of every union is rewritten.
**C.**
- *Author*: marks of 2 to 7 lines, best error texts; P4 stays. *Early*: 1 silent change of 21 [att]; but `preflight` returns only `Breaks` gaps [read], so a changed condition is not told to the author.
- *Coverage*: the only one with run-time forms that have a past; `gt`/`lt`, flatten, "prohibition covers the subtree" are not built.
- *Years*: 0 of 3927; withdrawn release, two branches, changed default all held [att]. Minus: the worker needs the shelf, and meaning is not in the id.
- *Safety*: rows 9 and 10, the key that travels, no sealed draft when something is wrong. *Growth*: 4 of 4 for an operator; a leaf 2 plus its twin; a foreign id replaces a core check. *Cost*: four stores get a new member.
**D.**
- *Author*: shortest T3; conditions with real values; 27 to 38 lines for a small second release and a conflict for every second author [att]. *Early*: the best, 16 of 21 in rustc and no silent change of meaning.
- *Coverage*: no `u64`, no flatten, no pattern; T7 with the arm `All` does not compile [att]. *Years*: "fits" is wrong 132 and 565 times; an upgrade is code, so it is not stored, not shown, not for run-time forms.
- *Safety*: rows 11 and 12. *Growth*: four generic methods and a second type for every form; six errors for one mistake [claim, against itself].

## 3. D leaves
1. It answered my question honestly: "for upgrades: little". It took the table of moves from Sheet and says that without S15 and strangers' worlds it is a graft. Then the unit has two edges to live from, and both can be cut out.
2. The place where code was to beat a table (a flag in a row that holds an expression) lost the expression and called the result valid [att].
3. The constructor pays for none of the walks. They run over the erased `Doc`, and there D is the weakest of the four.

**What the others must take from D, and name it**
- **All:** the update form of the same struct, `Changed<Contact>` with keep / clear / set per field, runs in D; it is their open S15. And `broken_by`: the comparison names the stored nodes, not only the rule.
- **A:** the released file knows defaults and arms. That is why `25 → 2525` is an error in D and silent in A.
- **B:** the ratchet, which D has and B has on paper: a *new* mistake on an untouched field stays an error.
- **C:** the same ratchet, and a condition written as real code over places with the names in scope (`model.one_of([..])` above a field sees only what stands above it).
- **C and B:** the edit form says where a secret *came from* (`was`). Together with C's id and B's "not at another address" this makes the whole rule (decision g).

## 4. The survivors in round 2
### A
**Demanded:** (1) Arms are first-class in the lock and in `fits`: condition, defaults and limits per arm. Tests: every form fits itself; `o3 → o4` and `25 → 2525` do not pass in silence.
(2) A type is known by its structure or its pointer, never by its name: `fits`, `hides`, `describe`. (3) One lint for Rust forms and for documents. "Cannot tell" with nothing waiting is a refusal; `ordered` is typed; fractions are limits; a setting that nobody reads is an error.
**Untried attack:** an old reader meets a new operator in the *first* arm. "The first certain arm wins", so it can never rule out the first and never be sure of the others. Show what an old server and an old editor do with a form of five such choices.
**Cannot be repaired:** the condition owns the Rust type, so a new "shown when" is a change of the plugin's code. And one address may have several declarations (three arms, one `port`, three defaults), so every tool that speaks in addresses needs a second coordinate: the lock, labels, comparison, upgrade.
### B
**Demanded:** (1) A stored secret has an identity of its own, tied to its place and its row, not only an address. (2) A budget on *visits*, or each (shape, address) once; 600 bytes must not cost seconds, with or without expressions.
(3) The third walk states a law and holds it at zero (take C's image, with its name), and release rows are filed by form id and address instead of the Rust name, with a digest so that a number cannot return with another meaning. Integers as integers is a bug fix and expected anyway.
**Untried attack:** two versions of one workflow. Version 2 deletes a row and the vault, keyed by address, is written again; then version 1 runs, or somebody goes back to it. Which key does it get?
**Cannot be repaired:** a word is native code, so its laws are samples for ever; the green test looks like proof. And P4: the block stands over the record, the field stays an `Option`.
### C
**Demanded:** (1) `check` gets a law like `plan` has: the code never gets a state that the form forbids, and no draft, proof or report shows a possible secret, for random documents with fractions, wrong shapes and stale arms. It must also give back a *sealed* draft when something is wrong.
(2) A `held` id is bound to its place. A check is named by id *and* version of its meaning; a foreign kind cannot take a core id and says which shape and which arguments it accepts. (3) One judge: `audit` and `plan` must be shown to agree, `preflight` must tell `Meaning` gaps, and a setting that nobody reads is an error.
**Untried attack:** the shelf. The form of a stored value is missing, was collected, or comes from an import that lies about it; the worker is in the middle of a run and needs it for `late`. What still opens, what is refused, who can repair it?
**Cannot be repaired:** a value cannot be read without a second document. Content names only what is *in* the document: not the code of a check, not seconds against milliseconds, not a forgotten rename under a wider kind. And C has no answer of its own for the author's daily code.

## 5. The decisions that remain
| | Options | Best answer on its own |
|---|---|---|
| **a. Where a condition lives** | A: in an arm, it makes the Rust type · B: a block above the record with paths · C: on the place, with relative reads · D: rules as closures | **Stored: on the place, with relative reads (C).** One address, one declaration; comparison, labels and upgrades can speak of it. **In Rust: a computed arm (A)** when a group hangs on one condition, `Option` else. The arm is a way of writing, not a second model |
| **b. Who carries the laws of a fact** | A: a static with three laws · B: a trait without defaults, a *type* on which it may stand, `Look` that stops at the unknown, samples · C: a trait over JSON values · D: a struct with laws | **B.** Add from C: a comparison gives a witness. Add for all: the version of the meaning is part of the id, and core ids cannot be taken |
| **c. How a stored value knows its form** | A, B, D: a number the author counts · C: the name of the content | **C.** The number came back with another meaning in three of four [att]. Show the number to people, compare the name |
| **d. How the past is moved** | A: marks on fields, rows in a lock · B: marks and a function of steps · C: marks become data, `carry` then `fit` · D: a typed function | **C.** Written on the field (A and C, clean merges), kept as data, judged by one law. A function cannot be shown, stored, run backwards or used by a run-time form |
| **e. Who reads documents** | serde, or an own reader | **Our own; this is settled.** All four left serde for inputs, and A's panic of the qualifying round died with it. Open: start at the bytes, since all four drop a duplicate key in silence; and a stated way for foreign types |
| **f. Are labels part of the form** | A, B, D: beside the field, ignored by comparison · C: a second document | **Outside (C)**, but the address inside a union must be the address in the data, which it is not today |
| **g. What identifies a secret** | address (A, B) · id (C) · address plus "was" (D) | **None as built.** Id *and* place: keeping it is free, moving a row is free, moving to another field asks for the text again |
| **h. What bounds the work** | entries of the data, depth (all) | **Visits.** All four said "does not multiply", all four multiply when a choice stands in a choice [run for B and C, att for A and D] |
| **i. What a doubt means** | silence is yes (A `ordered`) · refuse | **Refuse**, except where an expression really waits, and then name it |

**Convergence.** a (stored half), c, d, e, h and i are engineering answers that every survivor can take. If A takes c and d, its lock and law become C's, and A is a pen. If C takes b, its `Kind` becomes B's word. The real quarrel is a (does the condition deserve a Rust type) and b (value or `Look`, how far a law is proven).

## 6. An entrant, or an entrant with one decision replaced?
No entrant is the best design as it stands. The best that was **shown to run** is **C with A's computed arm as its way of writing**.
I built it (`C2/demo/tests/judge4.rs`): `enum Tune { Thinking { effort, budget }, Sampling { temperature } }` over C's flat record, by hand, as a macro would emit it. The core of C was not touched. The check picks the arm, the stale field of the other one is aside, a missing `effort` is `required`, and the code gets the enum without an impossible arm in its own code.
**It is not free:** C refuses one key in two arms (`bad_or_same_key`), so A's port with three defaults cannot be written; and an arm needs one place that is always present, or the reader cannot tell the arms apart. In exchange the change that A does not see becomes visible: C reports a changed condition as `Meaning`.
**Is it still C?** Yes. C's claim is about identity and moves; it says itself that it has nothing for the author. The reverse, A on C's shelf, is the same product, and there A has given up its lock, its law and its shared keys.
**Not counted:** C's plan with B's words. It is probably the better core, but C's checks take JSON values and B's take a `Look`, and nobody has put one on the other. B with `carry` + `fit`, the wish of the machine attacker, is in the same state. Whoever claims it in round 2 must run it: the law at zero with B's words in the forms, conditions and strangers' words included.

## 7. A type with a clear responsibility and its own output
**B serves this best inside the crate.** `Reading`, `Passage` and `Pairing` are three traits for the three questions (what is the form, what does this value mean under it, does this form go into that one), each with its own `Out`; the driver owns the walking and no projection may do it; a word owns one fact and answers for it everywhere.
**C serves it best in the stored data:** `Form` (what is asked), `Look` (how it is shown), `Moves` (what changed), `Plan` (gaps and the moved document), `Valid`, `Ready`: each is one document or one result with one reader. Its code is behind its data: `plan.rs` has 1700 lines, `check` returns *either* a proof *or* a report and so loses the draft, and `audit` and `plan` answer one question twice.
A has clear types for the author (one arm, its own fields), but its `Report` holds five results of one walk. D is the opposite of the wish: one family in which a type is whatever world it is put into. If the owner's taste is a criterion, it favours B over C by a little and is one more reason against D.
