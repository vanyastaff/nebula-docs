# Round 1, attack `machine`: soundness, safety, growth, cost
Copies in `/tmp/machine/{A,B,C,D}`; the originals were not touched. Probes: `*/tests/machine.rs`, `m2..m5.rs` (hand cases), `fz.rs` (random pairs, one generator `/tmp/machine/fz/gen.py`, four spellings), `sc/` (300 forms, one generator `sc/gen.py`), `gr/` (new leaf and operator).
Every number is from a run unless it says **[read]** (a line of code) or **[extrapolated]**. rustc 1.101.0, debug, 4 cores, load 1.3 to 2.
Severity: F = FATAL, **S** = SERIOUS, m = MINOR, – = attacked, held, ? = not tested. I found **no FATAL hit** on anybody.

## 1. The table of hits
| # | Attack | A | B | C | D |
|---|---|---|---|---|---|
| 1 | Nested unions whose tags are expressions: work grows by a factor per level | **S** ×2 | **S** ×4 | **S** ×2 | **S** ×3.5 |
| 2 | The same with plain JSON and no expression | – | **S** ×2 | – | – |
| 3 | A secret in the clear in the stored document or edit form | **S** | m | **S** | **S** |
| 4 | Row deleted, the secret of another row takes its place | **S** | **S** | – (by id) | m (client must send `was`) |
| 5 | A value over its limit, or a wrong number, gets a proof (2^53+1, 2^63) | – | **S** | **S** | **S** |
| 6 | `5.0` decides a condition differently from the `5` that the code gets | – | **S** (run-time forms) | **S** | – (refuses 5.0: m) |
| 7 | "Fits" although a value breaks (6000 random pairs) | **S** 160 | m 28 / 7 | – **0** | **S** 108 |
| 8 | Hand cases of 7: limit on rows, `literal`, two types of one name | **S** | – | ? | **S** |
| 9 | False alarm: a form against itself | **S** | – | – | – |
| 10 | Two types with the same Rust name | **S** | **S** | – | lint **[read]** |
| 11 | A stranger's check with the id of a core check replaces it | – **[read]** | m (run-time forms) | **S** | **S** |
| 12 | Ratchet hides a *new* mistake | m | not built | not built | – |
| 13 | Ruling S14: stale value of an arm that was not picked | **S** (an error) | – | – | – |
| 14 | Text check on a number, arguments that are no JSON | – | – | m (admitted in part) | – |
| 15 | Injection S6, fake `use`, forged proof, unknown keys, null, absent | – | – | – | – |
| 16 | New operator: places that rustc names | **S** 0 | – 3 | – 4 | – 2 |
| 17 | Compile time above serde | m (ten lines repair it) | – | – | m (admitted) |
| 18 | Duplicate keys in JSON | m | m | m | m |
| | **SERIOUS / MINOR** | **9 / 3** | **6 / 4** | **5 / 2** | **6 / 4** |

(C also gets one S in section 3 that belongs to row 3, and D one m for `FAll`, section 6; they are not counted twice.)

## 2. Budgets: "it does not multiply" is false for all four (rows 1, 2)
All four say it: A "a loop over the arms of **one** choice, so rows and choices do not multiply"; B walks "*all* arms"; C "the work is the sum, not the product"; D "Linear in the arms".
That holds for choices side by side. It fails for a choice **inside** a choice when two arms have the same key, which is exactly T7: `enum F { All { of: Vec<F> }, Any { of: Vec<F> }, Is { field: String } }`, one row per level, every tag an expression.

| levels (bytes of data) | A | B | C (opt-level 0) | D |
|---|---:|---:|---:|---:|
| 8 (~250, B 168) | not noted | 1.05 s | not noted | 52 ms |
| 10 (~310, B 210) | 20 ms | **15.3 s** | 32 ms | 0.72 s |
| 12 (~375) | 88 ms | not waited for | 161 ms | **8.9 s** |
| 14 (~435) | 0.38 s | | 0.65 s | |

Entry and depth budgets do not help, because the document is tiny. Depth 64 allows about 21 levels in A and D and 31 in B: about a minute in A, days in B and D **[extrapolated]**. C has no depth limit of its own.
**B, without any expression:** `{"mode":"is","field":"a","of":[ …same… ]}`. `of` is a stray key of `is`, so `Walk::stray` walks it once per other arm that has it (`walk.rs`, `for o in others`), again at each level.
16 levels, 528 bytes, 0.86 s for `Draft::open` alone; ×2.1 per level. This is ordinary data that anybody may send, and it happens in *preparation*, before the first finding.
*Repair, all:* walk a (shape, address) pair once, or count visits against the budget. Small in A, C, D; in B the driver hands results to `Passage` by value, so memory needs `Out: Clone` or a visit limit with a new code. SERIOUS and not FATAL.

## 3. Secrets
Form `Wrap { auth: None | Basic { user, password } | Bearer { token }, note }`. "Edit form" = what each calls disclosure or the stored document. B writes the fields of an arm beside `mode`, so its "beside" is a token under a stray `value`. "Refused" for C: no document comes back at all.

| what stands there | A | B | C | D: edit form |
|---|---|---|---|---|
| `token: 987654` | sealed | sealed | refused | **`987654`** |
| `token: ["hunter2"]` | sealed | sealed | refused | **clear** |
| `tokn: "hunter2"` | sealed | sealed | refused | **clear** |
| `token` beside `mode`, not in `value` | sealed | sealed | refused | **clear** |
| `value: "hunter2"` / `auth: "hunter2"` | sealed | no such level / sealed | refused | **clear** both |
| unknown root key `password` | sealed | sealed | refused | **clear** |
| `mode` missing or misspelt | sealed | sealed | refused | sealed |
| `mode: none`, `value: {token: "hunter2"}` | **clear** | sealed | sealed **[read]** | sealed **[read]** |
| `mode: none` or `basic`, `token: ["hunter2"]` | **clear** for `none` **[read]** | sealed | **valid, stored in clear** | **valid, clear, and in `Debug`** |

- **D, SERIOUS.** `disclose` says "`tree` may hold secrets as text: they are promoted here first". `Prep::node` promotes only `Tree::Text` at the right place (`check.rs`, `Node::Leaf(l) if l.secret`), and an unknown key has no declaration (`promote(&below(k))` with an empty list).
  8 of 10 wrong shapes come out in the clear. The *upgrade report* too: `sync.rows` v1 → v2 with `tokn` gives `aside: [("/tokn", Text("hunter2")), ..]`, and `token: ["hunter2"]` is carried on as `List([Text("hunter2")])`, both in `Debug` of `Moved`. Repair: "whatever stands at or under a possible secret is one", and unknown keys closed; a few lines, but a rule that the walk lacks today.
- **C, SERIOUS, and against its own sentence** "one secret in the set seals the text". `promote` seals a text only. A stale token of the wrong shape under an alternative that was not picked is no mistake (aside), so it gets a **proof** and goes into the stored definition. Real output of `stow`:
  `{"auth":{"mode":"basic","value":{"password":null,"token":["hunter2",5],"user":"u"}}}`; `format!("{valid:?}")` contains it as well. C is safe in the other rows only because it *returns nothing*:
  `check(..) -> Result<Valid, Report>` gives no draft when something is wrong, and `promote` is private **[read]**. So a draft with one mistake cannot be saved sealed at all; an editor that saves drafts must store the raw text. This hole goes with the first one.
- **A, SERIOUS.** (a) `mode: "none"` with `{"token": ..}`: `unknown` closes a key only if the *chosen* arm hides something; `None` has no fields. Draft: `{"auth":{"mode":"none","value":{"token":"hunter2"}}}`, secrets `[]`; `disclose` of the mixed form shows `"password":"hunter2"`.
  This is the judge's question to A, "what stands in **all** arms", for an *asked* choice; A tested the computed one. (b) `hides()` recognises an open type by its Rust name, see section 5.
- **B, MINOR.** `{"mode":{"bearer":"hunter2"}}`: what stands in the place of the tag is never sealed. All else held; B is the best of the four here.
- **Row 4.** Stored: `rows: [{bank, BANK-KEY}, {blog, BLOG-KEY}]`. The user deletes row 0 in the edit form; blog is now row 0.
  A: `reseal` → `{"url":"blog","token":"BANK-KEY"}`. B: the marker stands at `/rows/0/token` and the vault is keyed by address → `blog gets BANK-KEY`, checked, ready, read by the code. B says "the marker at another address is refused", which is true and is the problem: the *right* use is refused and the wrong one passes.
  The code then sends the key of the bank to the blog. C uses ids and is right. D has `was`, but a plain mark gives BANK-KEY too. Repair: an id per secret, as C; in B it changes the stored source and the vault key.

## 4. Numbers and conditions
- **Limit `..= 9007199254740992`, value `9007199254740993`** (`u64`; `i64` in D, which has no `u64` at all: 6 errors E0277 for one field). B, C, D give a proof and the code gets `…993`: their `range` compares as `f64` (`words.rs` Range, `kinds.rs` `within`, `checks.rs` WITHIN). A compares `i128` and refuses.
- **`i64` with `9223372036854775808`**: B and C say "ready" and then the reader says `Misfit("b: the code wants int, the tree has number")`, `Broken { at: "/b" }`. So "nothing wrong, everything known" is not enough to run. A and D refuse at the check.
- **C: a condition reads the raw tree, the code gets the prepared one.** `struct Cnd { n: u32, #[ask(when(n == 5), must)] x: Option<String> }`:
  `{"n": 5.0, "x": "v"}` → `Ok(Cnd { n: 5, x: None })`, aside `["/x"]`; `{"n": 5.0}` → `Ok(Cnd { n: 5, x: None })`, with no `required`. A proof for exactly the state that the form forbids. Results of expressions are often `5.0`. Cause: `Walk::read` takes `t.clone()` from the document and compares JSON (`5.0 != 5`). Repair: normalise first, about ten lines, but "one walk prepares and judges" becomes two.
- **B, the same fault in a form made at run time** (`Test::In(["n"], [5])`): `{"n":5.0,"x":"v"}` is checked and the code gets `{"n":5}`; `x` vanished. `Prepare` decides `aside` on the raw value, `Check` on the prepared one, and `without_aside` believes the first. Two passes disagree and the balance does not notice, because it counts *visits*, not verdicts. For Rust types it is shut off: `is_one` on a `u32` is E0277.
- D does not normalise (it says so): `5.0`, `1e3` and `-0` are refused for integers. A is right in all eight number documents.
- Held by all: `1e400` (serde_json refuses it), `-0.0` in a float, `""` is not absent, `null` is absent, 4 294 967 296 in a `u32`.
- **Duplicate keys**, all four, MINOR: `{"a":1,"a":2}` gives 2 without a word, since everybody starts at `serde_json::Value`. No text mentions it.

## 5. Compatibility against random values
6000 pairs of forms (records, nested records, unions, lists with a maximum, ranges, options, defaults, conditions on a flag; 0 to 2 changes), 12 documents each. "Breaks" = right under the old form by the entrant's own check, wrong under the new one. For C the document went through `plan.apply` first.

| | A `fits` | B, raw | B, saved first | C `plan` | D, `Stored` | D, `Output` |
|---|---:|---:|---:|---:|---:|---:|
| **"yes" and it breaks** | **160** | **28** | **7** | **0** | **108** | **524** |
| "yes" and it holds | 2722 | 4077 | 4098 | 4047 | 3765 | 4058 |
| no / unknown, and it breaks | 958 / 509 | 1374 / 179 | 1334 / 177 | 978 / 0 | 1246 / 231 | 813 / 248 |
| alarm, no sample breaks (may be true) | 1651 | 329 | 371 | 839 | 638 | 345 |
| **identical forms: alarms of 3302** | **1196** | 0 | 0 | 0 | 0 | 0 |

- **C keeps its law**: 4047 clean plans, none broken, by a generator that it did not write. The price is more caution (839). This is the strongest result of the round.
- **D, SERIOUS.** (a) A dropped `show` is not looked at (`compat.rs` compares only `b.rules` that `a` has not): `{"b":false,"f0":{"junk":1}}` was aside and right, and is `wrong_type` now, verdict `Yes`.
  (b) A new `#[literal]`: `fits Yes`, and the stored expression is `expression.not_allowed`. (c) `Aim::Output`: "additional keys are not harmful", while the consumer's check says `unknown_key`. The two halves of D contradict each other; its judge samples only `Aim::Stored`.
- **A, SERIOUS.** (a) `each(range = 0..=5)` on a list is never compared: `fits []`, the value `[9]` is right before and wrong after (`compat.rs` looks at `b.facts`, not `b.each`). (b) A default that becomes required is "fits". For an output one can argue that `Give` always writes it; the doc comment says "for a connection, and for two versions of an output" and does not say so.
  (c) **Recursion is cut by the Rust name.** `three::Line { inner: Option<four::Line { key: u32 }> }` against `five::Line { inner: Option<six::Line { key: String }> }` → `fits []`, while `{"inner":{"key":5}}` passes the first and fails the second.
  The same name rule in `hides`: the text `"hunter2"` in the place of a `Line` that contains another `Line` with a secret is **not** redacted. The same in `describe`: the inner type becomes `{"is":"ref","of":"Line"}` and `defs` holds one body for both, so the editor draws a wrong form. FACTS calls this out ("branching on the type name was a shipped bug").
- **A, false alarm, SERIOUS.** `fits(Chat, Chat)` = `[Unknown /options/effort "needed, and the producer may leave it out"]`; `fits(Payout, Payout)` has five. Every form with a computed arm and a required field is "unknown" against itself. A's best idea is invisible to its own comparison: the arms are flattened to "maybe".
- **B, MINOR.** A new or changed default of a *deciding* field: `b` may be absent → `b` else `false`, with "`f0` must when `b` is false": verdict yes, `{}` breaks. The text reports 'no broken "yes"' from its own 600 random releases; the 7 survive a save as well. Repair: a changed default under a condition is `Unknown`.
- **B, SERIOUS, row 10.** The committed rows are named by the bare Rust name (`forms/rows/Line.txt`). A second `Line` in another module of the crate does not compile: "`id` of `Line` was released and is not here" (14 errors in my file), and two such types can never both be released.
- Labels: B, D and C alarm nobody; in A only the arms do.
- **Ratchet, A, MINOR.** The user turns `on` to true, `x` becomes required and is empty: the note at `/x` is downgraded to a warning, since `/x` itself did not change. D gets this right.

## 6. Replacing a check, forging a proof
- `Kinds::core().with(Fake)` with `id() == "range"`: C's `admit` says `[]`, and `Pool { max: 100000 }` with a limit of 200 is `Ready` and taken. `BTreeMap::insert` overwrites.
- D: a stranger's `CheckDef { id: "within" }` on **another field of the same form** switches off the limit of `n`: `{"n": 999}` with `within(1, 10)` is `valid`. One careless plugin author is enough; he need not be evil.
- B: `dictionary(&[&made])` puts a stranger's words over the core's: a pool read from its document takes `max: 999999`, lint `[]`. Typed forms are safe, since their word is a function pointer.
- A: `CORE.iter().chain(words).find(..)`, the core wins **[read]**. Repair for the others: refuse a taken id, one line each.
- **Not broken, any of them:** private fields of the proofs; a fake `use`, `held`, `{{ }}`, `$expr` or `mode` inside data; a source at a place that is not null; a result that looks like a source; an expression in the place of a component; `use` with another component.
- D: `enum F { All { of: Vec<F> }, .. }` does not compile: E0428 "the name `FAll` is defined multiple times" (its own `AuthAll` twin). T7 as A, B and C wrote it cannot be written in D, and `All` and `One` are not listed as reserved. MINOR.

## 7. Growth
A new leaf with a maximum size and the operator `starts_with`, only the variants added, `cargo check` once:

| | A | B | C | D |
|---|---|---|---|---|
| leaf: E0004, files | **7 in 6** | 5 in 2 | 2 in 2 (plus the twin table `Ty`: 2 more, its word) | 2 in 2 |
| leaf: silent | 2 safe | 5; `hides` matters if the new leaf can hold a secret | 3 safe | the check (`_ => false`); `compat` accepts any two `Bytes` and never sees the size |
| operator: E0004 | **0** | 3 in 2 | **4 in 4** | 2 in 2 |
| operator: silent | 5: const check, `holds`, reader, JSON Schema, macro | the reader (reads "strange", safe) | the table twin and the derive | method on `Place`; JSON Schema says "lost" |

- A's zero follows from `(op, arg)` with `_` at each place. Forgotten = "cannot tell", so a form never becomes ready and nobody says why. A admits it; I count it as S since C1/C5 say that operators will come.
- **A stranger's check with an argument, wrong Rust type under it.** A: `iban_of("DE")`, compile error on a number. B: `mult(5)`, `type On = Numeric`, E0277. D: `Check<T>`, E0308. **C: compiles and is admitted**: `check(Limit { id: "acme.iban", args: Args::Json("{bad") })` on an `i64` gives `admit [] `, and then every value is refused. C admits the missing judgement of arguments, not the missing type.
- B's law test refuses a true answer: `Exact({"multipleOf": 5})` → "no law can check the keyword `multipleOf`". The stranger has to say "looser" for something exact. MINOR.
- Widget: 0 changes in the core in all four.

## 8. Cost, one generator
300 forms, 8 fields (text, limited number with default, flag, optional text, list, float, integer, secret), each with an id, checked and taken once by `main`. Leaf crate with link, `-j2`, no incremental, line tables; median of 3.

| | serde + `from_str` | A | B | C | D |
|---|---:|---:|---:|---:|---:|
| build, s | 8.4 | **10.0** | 6.1 | **4.5** | 9.7 |
| binary / stripped, MB | 12.8 / 5.3 | 38.7 / 14.4 | 29.8 / 10.5 | 24.2 / 8.5 | 29.4 / 11.6 |
| first use of all 300, ms | 1.7 | 8.8 | 16 | **68** (second round 34) | 20 |
| 1000 rows of 8, right, ms | – | 48 | 42 | 31 | 23 |
| 1000 rows, 5000 mistakes, ms | – | **231** | 46 | 46 | 25 |
| 100 000 rows | – | refused, 30 ms | refused, 63 ms | refused, 22 ms | refused, 40 ms |

- **A's 1.3 s is not the price of a form that is used.** Its `scale/form` calls only `take`, never `check`. `run<T>` in `walk.rs` is generic over the type, so the whole walk is compiled 300 times. I moved the body to a function without `T` (about ten lines): **5.9 to 6.2 s**. MINOR, but the comparison with serde in A's report does not stand.
- A removes double notes with `kept.contains`: quadratic, 5000 mistakes take 231 ms.
- Rows of 8 fields that fit the budget **[extrapolated from the limits]**: D 1 250, A and C about 2 200, B about 11 000. D's 10 000 ends refuse a table of 2000 rows; no text says it.
- D's own 2.0× was measured with other settings; here it is 1.15×. C has the cheapest build and the dearest first use.

## 9. Holes that the entrants admit and that I count as SERIOUS
A 2 (a run-time form is not linted; loaders, decimals, dates are paper) · B 2 (a reused name with a default passes everything; laws and proofs are only samples) · C 3 (a forgotten rename under a wider kind plans clean; `fixed` does not cover the subtree; the worker needs old forms at run time) · D 2 (P4 not solved; the lock compares words and not types).

## 10. What I could not check
Release builds, 1000 forms, incremental builds, the audit of C and the lock of A in the cost table (they were measured without a past), `within` and rows in the random forms, expressions in the random documents. "Alarm, no sample breaks" is an upper bound for false alarms, not a count.
One claim I dropped: C aborts on a document 19 000 levels deep, but so does merely dropping such a tree, and a JSON parser stops at 128.

## 11. My choice
**Build on B.** Its driver owns conditions, arms, aliases, sealing and the count, so its faults sit in one place: every wrong shape of a secret that I tried was sealed, except one that stood in the tag itself, a stranger's check is typed and must state its laws, the build is cheaper than serde.
Conditions of the choice, before anything else: a budget on *visits* (rows 1, 2), an id per secret instead of an address (row 4), integers compared as integers (row 5). And its third walk should be replaced by **C's `carry` + `fit`**: 0 broken promises out of 4047 against 28.
**Throw out D.** The type constructor pays for none of its safety: 8 of 10 wrong shapes of a secret reach the edit form, one more is printed by the upgrade report, a foreign check switches off a core limit on another field, and "fits" is wrong 108 times for stored values and 524 times for outputs. What is good in it (typed places, `was` on a mark, partial worlds) can be taken out alone.
C is the runner-up. A comes third: exact numbers and the best compiler errors, but a type is identified by its name and a form does not fit itself.
