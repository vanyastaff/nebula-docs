# Qualifying round: verdict
Judge's probes were run in a copy (`/tmp/q/proto`, rustc 1.101.0); the entrants' files and the nebula repo were not touched. **[run]** = I ran it, **[read]** = I read it in the code of main, **[claim]** = the entrant's word.

**E (Dialogue) leaves.** It scores below main, the gap to the fourth place is four times my noise, and its fault lies in the unit itself.

## 1. Scores
| | weight | main | A Cases | B Shapes+words | C Frozen form | D Worlds | E Dialogue |
|---|---:|---:|---:|---:|---:|---:|---:|
| A author | 20 | 4 | **9** | 7 | 6.5 | 5 | 6 |
| B caught early | 15 | 5 | 8 | 6.5 | 5 | **9** | 6 |
| C coverage | 20 | 7 | 7 | **9** | 8.5 | 7.5 | 5 |
| D years | 15 | 4 | 6 | 6 | **9** | 7 | 4 |
| E safety | 15 | **8** | 6.5 | 7 | 7 | 7.5 | 5 |
| F growth, Rust | 10 | 3 | 7 | **9** | 6 | 4 | 4 |
| G cost, risk | 5 | **10** | 5 | 7 | 5 | 3 | 2 |
| **total** | 100 | **55.5** | **72.3** | **73.8** | **70.0** | **65.8** | **49.5** |

Noise: ±4 on a total, ±1 on a cell. So A, B and C are **not separated**; D is probably fourth; E is certainly last. The order of A, B, C must not be used as a seeding.

### Evidence, one line per cell
**main 0.47.0**
- A: default written three times, `Option` unwrapped three times in `plugin-http/src/input.rs` [read]. B: many compile-fail tests exist, but the form itself is still a run-time `Result`. C: everything in C1–C18, but T7 and T8 have no description. D: `KeepReason::Computed` leaves every moved expression to a person (`workflow/src/upgrade.rs:205,302`), inputs are not compared (`plugin/src/succession.rs:80`) [read].
- E: the only one of the six whose secrets, proofs and budgets exist and are tested. F: 26 non-test files name `Property::X` [read, my grep gives the same 26]. G: it is there.

**A Cases**
- A: `max_attempts: u32`, `match input.tuning`, T1 half as long; it runs [run]. The best text for a reader of plugin code.
- B: ten deliberate mistakes, ten compile errors at the right field [run]. But the lock knows only names: `max_attempts: bool, path: u32` against a lock of a number and a text **compiles**, and so does a renamed root type [run].
- C: independent conditions need one enum each; no "visible but optional with a reason"; T11, T13, T15 are not compiled.
- D: marks `was`, `before(3)`, `then = nearest` are a list of attributes without one law. If old and new key are both present, the old value vanishes without a word: `{"min":1,"low":7}` gives `min: 1`, no note, `aside []` [run].
- E: two readers of one document (table walk and serde) can disagree: `budget: -1` on a `u32` passes the walk and **panics** in `expect("the walk and the type agree")` [run]. When the deciding value is an expression, nothing inside any arm is looked at [run].
- F: about 1.75 s for 300 forms with serde against 1.38 s for D's lean form without serde [run]: no difference worth a point. Closed `Fact` + `Ext` is weaker than B's words. G: it rewrites the stored envelope of every union and owns serde.

**B Shapes and words**
- A: same struct as A, but conditions stand in a block above the struct and the field stays an `Option` that the code unwraps. B: a check on the wrong Rust type is E0277, a missing law E0046 [run]; dead keys are found only by a test; the default is JSON text, `Else("\"many\"")` on a `u32` compiles [run].
- C: the only one that places all 15 kinds, by name. D: hand-written steps as in main, now for every form and tested against a committed form.
- E: secrecy sits in the leaf and no word can drop it (good). In the prototype a number in a text field, a text in place of a list and an unknown key all pass in silence [run]. F: the entrant's own seat; third-party check and kind without a core change [run]. G: `form.rs` and `json_schema.rs` can move one after the other.

**C Frozen form and plan**
- A: the pen is as short as A's, but C itself adds nothing for the author. B: every mistake about old data is a test or preflight finding.
- C: T13, S9 and an uninstalled plugin fall out of one mechanism; nobody else has that. D: "absent" gets its meaning from the form it was absent under; moves, expression with `then` and rollback run [run].
- E: "cannot check" is never "valid"; but a plan can say *no gap* and be wrong (section 6). F: a new base shape is an arm in five folds; content ids and a shelf are a new table with garbage collection. G: storage, export files and preflight all change.

**D Worlds**
- A: rustc speaks of `RequestIn<Plain>` in an ordinary type error [run]; four generic associated types under every form. B: all ten errors reproduce [run]: forgotten old field, moved twice, mistyped old path, secret in a condition, missing translation. The best list of the five.
- C: rows kept, but P4 stays half solved, by its own word. D: S1, S3, S16 in rustc, forward only: an upgrade is a Rust function, so an older build cannot run it backwards and the editor cannot show it.
- E: no `Debug`, no `Seen` for `Secret`; three-valued check kept. F: two forms that contain each other fail with four E0275, none of which names the author's mistake [run]; a new structural kind breaks the worlds of plugins; naive emission 151 s release [claim]. G: every line that names an input type changes meaning.

**E Dialogue**
- A: conditions are free (`if`, `match`, capture) and it reads well; but the name of a field is written in the struct, in `let` and in the key, which is more than Sheet was turned away for.
- B: scope and move errors are real [run]; duplicate key and wrong default only at admission; purity is a promise. C: outputs keep "a derive", so C14 and T14 need a second schema model beside it (K2). D: old addresses are strings; its S1 lists the taken values as set aside [run].
- E and F: section 3.

## 2. The strongest thing nobody else has, and the question that would kill
| | Nobody else has | The question |
|---|---|---|
| **A** | exactly one arm holds, and the code's `match` is the proof: a value that does not apply *cannot be read* | **The deciding value is an expression, and a stale password lies in an arm that is not chosen. Show the walk that promotes, redacts and checks what stands in *all* arms, before and after the run.** Today the walk leaves the enum at once |
| **B** | adding a check, a kind or a look is one file, also for strangers, and every projection either answers or says what it lost | **Show the second and third recursion (schema+value, schema+schema) compiled with a condition block, a secret and a `Use` in the form. Who finds a word whose `check`, `export` and `change` contradict each other?** Only the first of the three exists |
| **C** | what an absent, old or uninstalled value *meant* can be answered in 2031 without the type | **State the law of `plan`: no gap ⇒ every document valid under `from` becomes one valid under `to`. Prove it for a reused name, a skipped release, a many-to-one table, rows and unions.** It is false today for two of the five; rows and unions are not built |
| **D** | an old release is a typed value that is *moved*; a forgotten old field is E0027 | **All your generic walks run over the erased `KIND`. What do you still win with the type constructor over a frozen `mod v1` struct plus typed handles (Sheet: `moved(v1::chat::engine, chat::model)`)?** If the answer is only the language table, D is a graft, not an architecture |
| **E** | the check over all *remaining ways*: wrong on every way = error, wrong on some = warning | asked and answered below |

## 3. Who leaves: E
1. **The number of ways is the unit's own disease.** 12 independent switches: 89 ms; 13: panic `form.too_many_ways` [run]. For a filter whose operator is an expression in each row its prototype seems fine: 13 rows, 2 ways. That is a bug: rows are collected into an `Option` that stops at the first failure. Three rows that each lack a value report **one** mistake (S12 asks for all) [run]. I repaired it in one line: all three appear, 8 rows are 256 ways, 12 rows are 4096, 13 rows are refused [run]. An ordinary table with expressions is therefore not checkable. Counting rows apart is named as a cure and not built.
2. **It is not one source.** Outputs, run-time forms (`interpret(doc)`) and connections need a described shape. That is a second model beside the function, against K2 and K8.
3. **"Pure" cannot be held.** The document, the check and the proof come from separate runs of author code; a clock or a static inside it changes the form without a word.
4. What it is best at, conditions, is the smallest pain in our code today: outside schema and validator only *one* shipped form uses `visible_when`/`required_when` (3 lines, `plugin-core/src/actions/datetime.rs`), and that one is a union by an *asked* tag [read]. T4 keeps the point alive for the future, but it cannot carry a tournament.

### What the others must take from E, and name it
- **All (A first):** the verdict over remaining ways for S5: check *every* arm that is still possible; "wrong in all" is an error now, "wrong in some" a warning. On data this is a loop over the arms of one choice and does not multiply between choices or rows, because arms cannot look at each other.
- **C and B:** `Who`: person, model, pinned values, old document and "nobody" are one interface for filling in a form (T15 and S1 are then the same call).
- **A and D:** a condition may only read what was asked *before* it. This removes cycles without a lint.
- **B:** an opaque answer without `Debug` and `==` for everything that conditions touch.
- Test for all: three wrong rows give three findings. E failed it without noticing.

## 4. Objections to FIVE.md
1. **B is a wrong merge as written.** In growth #1 a *word* is an annotation with laws, and the field owns its label. In author #3 a *word* is the domain type; it owns label, default, conditions (`Suits`) and upgrades for all forms at once. These are two owners for the same facts. B must choose; I score growth's reading and allow from author #3 only "id over a known base", sent once as `$defs`. Shared label and shared upgrades (one word moves 40 plugins) must stay out.
2. **C hides a contradiction.** Years #2: "the Rust type owns nothing", mistakes appear in a test. Invent-foreign #1: the type is the present and rustc audits the sealed past. The merge is *good*, because the second half repairs the first (`kept` for lossy tables, a mistyped old path in rustc), but C must say which one is the source. The audit has a hole too: its comment promises "every new required place gets a value", yet two new required fields without `Add` compile [run].
3. **Sheet was rejected on a ground that E also fails** (names written more than once). Its author is right that this is two reads and not two facts. I do not reopen it, but `moved(old, new)` with both sides typed, and `Edits<T>` for S15, are stronger than "a free graft": A and D have no other answer to S15.
4. **"One judge" and "Balanced books" were rightly not entered, but should not be optional.** E's lost rows and B's silent value walk are exactly what a balance catches. I would make both a duty of round 1: the law test, and "no proof unless every entry was accounted for".
5. The line for A, "stops the build when a released key vanishes", is true, but it reads as more than it is: type, default, limit and root id are not in the lock [run].
6. **The organiser should rule on S14.** Main holds "visibility never waives validation" (C4). A, B and C set a hidden value aside unchecked; of the four that stay only D keeps the rule. Either the row C4 changes for all, or it costs all of them. I took no points, but a secret in such a value (K5) is not a matter of taste.

## 5. Who will converge: A and B
Both end in the same thing: a const table of few closed shapes, references by `fn()`, presence with four answers, server-filled defaults, a stranger's kind as an id over a base, one walk. A's `Shape`/`Ask`/`Named` and B's `Shape`/`Field`/`Name` can be renamed into each other in an afternoon. D's `KIND` is the same table once more.
What will **stay different**:
- **The condition.** A: an arm of a computed choice; it changes the Rust type. B: a block of words over a record; the type keeps an `Option`. This is the only real quarrel, and it decides P4.
- **Who carries the law.** A: a closed list of facts with a class and one extension slot. B: every fact, the core's own as well, answers check, merge, change and export.
- **The wire.** A owns serde and has one spelling for unions; B keeps a tag chosen by the author.
Expected end: A as the author's surface on B's model. A pairing A–B now would therefore produce a merger, not a fight. Better pairs: **A–D** (computed arm against type constructor: who deserves the Rust type) and **B–C** (what a schema *is* against what it *was*).
C stays apart from all: identity by content and the shelf are independent of how the tree looks. It can live *under* any winner, and that is also its danger: it may win as a layer and not as an architecture.

## 6. Checked by me
| # | Claim | Result |
|---|---|---|
| 1 | A: ten mistakes are compile errors; T1, T4, T7 run | true |
| 2 | A: the lock stops S16 | true for a vanished key; blind to a changed type and to a renamed root |
| 3 | A: a stale value is harmless | only if its key is in one arm: with `limit: String` in one arm and `limit: u32` in the other, a change of model gives `wrong_kind`; two cases that both store `tools` in one record are accepted silently |
| 4 | B: IBAN and cron without the core, "lost" list, three compile errors | true |
| 5 | B: a forgotten place is named by rustc | half true: with a new leaf `Bytes` rustc names *one* place (JSON Schema); the value walk has `Leaf(_) => {}` and the editor document prints the variant's `Debug` name; both say nothing |
| 6 | C: moves, expression with `then`, rollback, mistyped `was` | true |
| 7 | C: a plan without gaps is a good upgrade | **false**: `a` renamed to `b` and a new required `a` in one release gives `gaps []` and a result without `a`; a many-to-one table goes back `"b" → "a"`, also without a gap |
| 8 | C: a skipped release | seen (`LeftOver`), so hints of all earlier releases must stay for ever |
| 9 | D: ten errors; S1 output | true |
| 10 | D: forms that contain each other need `#[form(recursive)]` | true (E0275 four times without it; the attribute itself is not built) |
| 11 | E: eight errors, 14 ways for T1, S5 answer | true for one record; false for rows (section 3) |
| 12 | main: 26 files, defaults written several times, wrong old path found late | true |

Faults of prototypes are not faults of designs, and I scored them only where the unit causes them (E's ways, C's missing law, A's two readers). Rows marked "true" are true for the hand-written tables; **only A has a real macro**.
Not checked: compile times of thousands of forms, binary size, anything about the editor, any claim about the rivals.

## 7. Duties for round 1 (all four)
1. Secrets on the screen: no prototype has shown promotion, redaction and disclosure in one walk. Main has all three; that is why it still leads on safety.
2. One form with a union, a list of rows, a `Use`, a secret and two expressions, taken through check, upgrade and editor document. So far each of them shows its best corner only.
3. The three tests that found something here: three wrong rows, a reused name, a new leaf.
