# Attack by `people`: those who live with it for years
Copies in `/tmp/people/{A,B,C,D}`; the new forms are in `<L>/cal/src/lib.rs` (`r1.rs`, `r2.rs` = releases 1 and 2). Scripts there: `mutate.py` (21 careless edits), `merge.py` (two branches), `probe.sh` + `sweep_*.txt` (misplaced settings), `{B,D}/cal/tests/ap.rs` (approval; the programs for A and C were overwritten by later tests).
The machine has `rustc 1.100.1`, the reports say 1.101.0; everything built. The originals were not edited. Everything below was run unless it says "read".
A rule for fairness: faults of my own first draft (missing `use`, `Component` not implemented) are not counted. No fault here is FATAL: each has a repair inside its entrant.

## 1. The table of hits
S = serious, M = minor, – = tried and held, (adm) = the entrant says so himself, not counted.

| # | Attack | A | B | C | D |
|---|---|---|---|---|---|
| 1 | Event that ends before it starts, rule written as the report shows | **S** | – | **S** | – (rustc refuses the text) |
| 2 | A setting at a place where it means nothing is dropped without a word | **S** | M | **S** | **S** |
| 3 | Limit or default with a fraction (`0.5..=2.5`) | **S** | M | – | – |
| 4 | Port whose default depends on the encryption, later one default is changed | **S** | (adm) | – | – (rustc) |
| 5 | A rule between fields is added in a release | **S** | – (emitted test) | – (preflight) | – (`fits`) |
| 6 | A release is withdrawn, its number is used again | **S** | **S** | – | **S** |
| 7 | The release test on a form with a stranger's text format (a date) | – (has no such test) | **S** | – | **S** |
| 8 | A flag in a list row is split; one row holds an expression | – | not run | – | **S** |
| 9 | A secret becomes plain | – (rustc, no way round) | – (rustc) | **S** | – (rustc) |
| 10 | Two branches change two places of one form | – clean | **S** | – clean | **S** |
| 11 | The form's Rust type or a row type is renamed; two types share a name | M | **S** | – | (adm) |
| 12 | Approval form edited while an answer is open | **S** | **S** | – | **S** |
| 13 | Mistakes of the person who makes a form at run time | **S** | M | M | M |
| 14 | The TypeScript author: what is written, what is only in Rust | **S** | **S** | **S** | **S** |
| 15 | Text of the errors | M | M | – | M |
| | **serious (without 14, equal for all) / minor** | **8 / 2** | **5 / 4** | **3 / 1** | **6 / 2** |
| | serious holes admitted in the report | 4 | 5 | 5 | 5 |

Admitted and serious, as I count: A no loaders, no lint of run-time forms, forward only, conditions cannot read inside a neighbour. B samples, unsaved defaults change, reused name, no condition from outside into rows, wire of unions rewritten. C reused name, two judges, a worker needs the shelf, arguments of checks unjudged, P4. D P4, token lock, draft switches the lock off, old steps are rewritten at every release, compile time 2x serde.

## 2. A stranger writes two forms
Calendar: login, calendar, summary, `when` = timed or all-day in order, attendees (email, optional flag) unique, recurrence of 4 alternatives, reminders default or own list of 1 to 5. SMTP: host, encryption, port 25/587/465, auth none or login with a secret.
Lines after rustfmt (width 100, no comments, no `use`). "Trips" = runs of rustc until the form was *right*, not until it was green.

| | A | B | C | D |
|---|---:|---:|---:|---:|
| calendar / SMTP | 82 / 38 | 84 / 29 | 85 / 28 | 82 / 27 |
| two date formats and their order, which nobody ships | **67** | **8** | 55 | 44 |
| trips | 4 | 5 | 5 | 4 |
| rustc green while the rule on the dates did not work | **yes, twice** | no | **yes, twice** | **yes** |
| loading the calendars with the chosen login | paper | paper | paper | paper |

B is the only one where the first green build was also a right form. `#[word(ordered(.start, .end))]` takes any two places of one type, and a date is `#[form(name = "cal.date")] #[word(pattern(..))] struct Date(pub String)`.

**Hit 1, A.** `#[form(ordered(a, b))] struct TwoTexts { a: String, b: String }` compiles. `{"a":"z","b":"a"}` gives `valid=true`, no note, nothing waiting. The word answers "cannot tell" (`core/src/words.rs`, `Some(Node::Int(i)) => .., _ => None`) and the walk takes that for a yes.
The report says that `ordered` compares whole numbers only. It does not say that rustc accepts it on texts and the check then lets everything pass; its own S7 says "cannot check is never valid". Price: `fits` must look at the kinds of the named fields, and `None` without a waiting value must be a refusal.
**Hit 1, C.** The same: `rule(ordered(a, b))` on two texts: `admit []`, `preflight []`, `{"a":"z","b":"a"}` valid. `Ordered::check` keeps `filter_map(Value::as_f64)` and an empty list is in order (`core/src/kinds.rs:244`). Price: `freeze` asks each named field for a `rank`.
**Hit 1, D** held: `String` has no `Ordered`, E0277. B held: ISO texts are compared. (B compares texts with different offsets wrongly; my pattern with `Z` closes it.)

**Hit 2, settings that nobody reads.** Eleven snippets for each. Compiles, no lint, not in the form:
```
A  #[ask(range = 1..=2)] A { .. }   #[ask(default = 3)] A { .. }                              on an alternative
A  #[form(ordered(a, b))] struct TwoNumbers, used as #[flat] pub t: TwoNumbers                {"a":9,"b":1} is VALID; alone it is refused
B  #[otherwise(3)] A {..}   #[flat] A {..}   #[form(under(nobody, must(.a)))] A {..}          on an alternative;  #[was] #[key] #[otherwise] on a struct
C  #[form(rule(ordered(start, end)))] Timed { .. }     #[form(nobody(knows))] A { .. }        on an alternative;  #[form(..)] on a field, #[ask(..)] on a struct
D  #[rule(nobody.knows(this))] AllDay { .. }   #[show(nobody.is(3))]   #[check]  #[or]  #[literal]   on an alternative;  #[rule(a.nothing())] above an enum
```
Every one of us writes the rule about `start` and `end` above `Timed { start, end }`. In C and D it compiled, and an event from 12:00 to 11:00 was valid. A forbids exactly this spelling, but the `#[flat]` way that it leaves open drops the rule: serious.
B passes misplaced `word(..)` to rustc (`E0609 no field a on type &Root0`), only its other attributes fall through: minor. Price for all: the macro must refuse an attribute that it did not use; about 20 lines each.

**Hit 3.** `Lit` of A is `Null Bool Int Text List Arm`. `#[ask(range = 0.5..=2.5)] a: f64` → ``error[E0080]: `a`: `range` does not fit a number``; `default = 0.7` → E0308. The report's own T4 has `temperature: u32, range = 0..=2`: the real field is 0.7.
Worse for a run-time form: `{"type":{"is":"float"},"limits":{"range":[0.5,2.5]}}` is *read*, both ends become `Null` (`doc.rs`, `lit`), and the amount 99 comes out as `Valid` with no note. A limit on money vanishes when the form is stored. Price: `Float` in `Lit`, the const compare, the lock's text.
B: `range(0.5, 2.5)` is E0308, integers only; own word needed, loud: minor. C and D take it.

**Hit 15, errors that mislead.** B: ``E0277 `u16` may be absent, so it cannot have a default too`` (false: `u16` is just not known), and the same text for a type whose derive failed; 30 errors for the first draft, 5 of them real.
D: a missing `Component` is reported three times. A: a lock with two sections of one number says ``gcal.create@2 has /login, and nothing here reads it``, and `login` stands there. C, best sentence of the test: `` `days` means `[]` when it is absent, and its own limit refuses that: add `must` ``. The others let that pass.

## 3. Three releases by a careless author
21 single edits against release 1, nothing marked. "Test" = the emitted test (B), `preflight` (C), `fits` against the released file (D).

| | A | B | C | D |
|---|---:|---:|---:|---:|
| refused by rustc | 14 | 10 | 10 | **16** |
| found by the test that the entrant prescribes | 0 | 4 | 4 | 2 |
| silent and harmless | 2 | 2 | **4** | 1 |
| silent, and a stored document changes its meaning or breaks | **3** | **3** | **1** | 0 |
| nobody warns (`summary` and `calendar` swap names; D's `fits` says Yes) | 1 | 1 | 1 | 1 |
| the id of the form renamed, nothing noticed without a hand-kept list | 1 | 1 | 1 | 1 |

Rename, move into a group, split flag, new required field, renamed option, secret made plain: rustc in all four. That part of the promise is true, and it is far above main.
D is strictest: any difference needs a new version, so it is the only one that also stopped "summary → title, and a new `summary`" when the new one is required and `title` is optional. The others are silent there (B and C admit it).

**Hit 4, A, its own showpiece.** The port is the case for which A has computed arms: three arms, one key, three defaults. `forms.lock` has one line for the address: `/port int =465`. In release 2 the default of the *plain* arm goes from 25 to 2525. rustc: green. Old document `{"host":"h","encryption":"plain"}`: `valid=true, changes=[]`, port **2525**.
A's sentence "S3 tested, no mark needed" is false for computed arms. Conditions of arms are not in the lock either (read). Price: rows of the lock by arm and condition, so one address has several owners and the "one owner" law must be said again.
In B the same edit is silent for documents that no server saved (adm). C: `port: 25` is written down. D: ``error: `port` is `u16 or 25` in smtp v1 and `u16 or 2525` here``.

**Hit 5, A.** A rule between fields that is new in release 2 (`ordered`, `with(..)` on the record): rustc green, no line in the lock (read: `Row` holds places only), stored documents break at activation. The report says "S2 rustc makes the author choose". B, C, D name it in their test.

**Hit 6, a release is withdrawn.** Release 2 changes the default of `repeat` from never to daily. A user saves an event and leaves `repeat` out. `git revert` takes back the source *and* the lock, as every revert does. The next release 2 adds a field.
```
A  document @2 without repeat, new build:  valid=true  changes=[]   repeat = never      B  the same     D  the same      (the user had been shown "daily")
C  document f:<withdrawn form>:            gaps=0  valid=true       repeat = daily
```
In A, B and D a number is the identity, and the number came back with another meaning. A saved default would save B and D, A does not store defaults by design. C's name is the content: nothing to confuse. Price for the three: a digest beside the number. That is C's idea.
If only the source is reverted, all four refuse to compile and ask for marks; C's report owns up to `era`.

**Hit 7.** B's release 2 of the calendar, correct in all marks: `form_createevent` panics with `gcal.create@1: no sample value passes, so nothing is proven`. A date is a `pattern`, its samples are not dates, `example(..)` is not used as a sample (read), so the test stays red until the author writes an own `Word` with seven answers and samples.
The red text does not say so. The tempting way out is `FORMS_RECORD=1`, which overwrites `forms/<id>@<rev>.json` without a question (`admit.rs:record`, read). D: `law::judge` says `no sample is valid under the old form: the judge saw nothing` for the same form, and leaves cannot give samples at all. C has `Kind::samples` in its trait.

**Hit 8, D.** `attendees[*].optional: bool` becomes `role`. Row 0 holds the expression `$input.o`. The step is written as the report shows it (`each` + `aside.turn("/attendees/*/optional", ..)`):
```
lost=["/attendees/1/optional"]  ask=["/attendees/*/optional"]  aside=[("/attendees/*/optional", Code $input.o)]   valid=true   row 0: "role":"required"
```
The expression is gone from the plan, the default stands there, and the result is valid; `ask` does not know the row. And `lost` accuses a value that was turned correctly (row 1), because the path of `turn` is a text that cannot name a row. A and C carry the table on the expression, rows included.
**Hit 9, C.** Asked about `password: Secret` → `String`, rustc itself proposes `` `was(..)` with a table, or `breaks = "why"` ``. With `breaks = "shown now"`: `gaps=1 valid=true data={"auth":{..,"value":{"password":"hunter2",..}}}`. The report says "never clean"; it still goes through and shows the secret. Price: no way out for this pair.

**Hit 11, B.** Rows are filed under the Rust name in one folder per crate. (a) A second form with its own `enum Auth` in another module: ``error: `login` of `Auth` was released and is not here`` and two more, for a type that was never released. Two actions with a private `Options` or `Auth` in one plugin are normal.
(b) Rename the *root* type and a field together: rustc is silent (no `rows/NewEvent.txt`), only the test sees it. (c) Rename the *row* type only: ``Say gone("attendees"), again("attendees") and write an upgrade``, that is: give up a field for a name that no document contains. (c) is admitted, (a) and (b) are not. Price: file by form id and address, as A and C do.
A asks for `name = "Attendee"` (one line, minor). C does not notice at all, and is right.

## 4. Two branches, one merge
Branch x renames `summary`, branch y splits the flag in the row. Marks written, nothing released yet. `git merge`:

| | A | B | C | D |
|---|---|---|---|---|
| lines added by x / y | **2 / 8** | 6 / 24 | **2 / 7** | 27 / 38 (two files) |
| merge | clean | 2 conflict blocks | clean | 2 conflict blocks |
| merged build, old document with an expression in row 0 | right | – | right | – |

**Hit 10.** In A and C the past hangs on the field. In B it is a line above the struct plus one function for the whole form, in D a version, a draft file and one function that names every field, so two people who touch different fields always meet. In D one more *optional* field already needs version 3, a draft and a new step that lists every field.
Both released before the merge, both blocks kept: A and C refuse to compile. Loud, with poor texts.

## 5. The editor's author, TypeScript, no Rust
What must be written again, counted in the documents and the core:

| | A | B | C | D |
|---|---|---|---|---|
| shapes | 13, 3 wires for a choice | 6 + 7 leaves | 12 | 9 + 7 bases |
| ways to be absent | 6 | 3 | 3 | 3 + `need` |
| operators of conditions | 10 + 3 | 3 + 3 | 3 + 3 | 7 + 3 |
| limits of the core | 8 | 7 | 7 | 5 |
| scoping | names passed by `by`/`reads`, renamed on the way | paths from the owner | `{up, path}` | paths from the owner, `*` |
| own rules | first certain arm wins, all other arms possible; one key in many arms | `under` at a distance | order in a second document; `/encryption/tls/port` there is `/encryption/value/port` in the data | names must be resolved; `words` by type, `checks` by address |
| an old editor that meets something new | written rule: `limits` must be understood, `view` may be ignored | the same split, `checks`/`looks` | a list `needs`; a new base shape closes the whole form (adm) | `checks` against `looks`; a new fact is kept, but nothing says if it matters |

**Hit 14, all four.** Pain P8 ("the client's half is prose, no test vectors") is not touched: the word "vector" stands in no report, and no crate writes one file with form, document and expected findings. The three-valued check with "wrong on every way" is harder than main's nine rules, and it exists only in Rust. Price: 100 generated cases as JSON; each has the generator already (fuzz, law, samples).
Best for this reader: A's one sentence about old clients. Labels: A and C derive them ("Start tls"), B sends none, D sends `["",""]`.

## 6. An approval form made by a person and edited while an answer is open
Release 1: decision approve/reject, limit default 5, reason when rejected. Edits: `reject` → `decline`; default 5 → 500. The open answer: `{"decision":"reject","reason":"late"}`.

| | A | B | C | D |
|---|---|---|---|---|
| the answer names its form | no field for it (`release: 1`) | `id@rev`, typed by the person | content id | (adm) no |
| default changed, same id | valid, **500** | valid, **500** | `limit: 5`, no gap | valid, **500** |
| option renamed | wrong, no way over | wrong, no way over | moves as data: `decline`, no gap | wrong, no way over |

**Hit 12.** A: `upgrade_from` wants `&'static [Release]` and `&'static Shape`. D: `from_doc` sets `history: vec![]`, steps are Rust functions. B: `Old(&'static str)`, a revision that nobody forces (`id@2` is refused as `other_form`; with `id@1` nothing is said).
So K8 forms have no past in three of four. C is the only one where a person's form is a first-class form. Price for A: owned rows, large, because `covers` is const. For B: `String` in `Old` and a digest. For D: the table of moves that it already took from Sheet, as data.

**Hit 13, what the server accepts from the form's maker:**

| mistake | A | B | C | D |
|---|---|---|---|---|
| condition reads a name that is not there | accepted (adm) | refused | refused | refused |
| condition on an option that is not there | accepted | accepted | accepted | accepted |
| one key twice | **accepted** | refused | refused | refused |
| default outside its limit | **accepted**, then nobody can answer | **accepted** | refused | refused |
| broken pattern | accepted, every answer refused | accepted, every answer refused | the same (adm) | in a condition: accepted, and the answer is *valid* |
| `"absent": {"value": 5}` in place of `{"is": 5}` | **accepted**, read as "required" | – | – | – |

The question is answered three weeks later; that is the wrong moment to learn it. A checks its Rust forms best and its documents worst: the const checks do not run on what `parse` reads. That is a second lint (its report calls it paper, for one of the five).

## 7. Attacked and not broken
- All: renamed field, moved into a group, split flag, new required field, renamed option in rustc with a text that names the cure; attendees unique; `[]` for "own reminders" refused where a limit was written; port defaults right in release 1.
- A: an expression in a split flag inside a row; `git merge`; changed default of a plain field pinned to the old meaning without a mark.
- B: comparison of texts in order; a changed limit, a new rule and a new `unique_by` are each named by the emitted test with old and new value.
- C: old marks may stay after the release (I expected an error for a stale `was`, none came); Rust names are free; a withdrawn form keeps its meaning; run-time form with moves as data.
- D: 16 of 21 edits in rustc, no silent change of a stored meaning; `String` has no order; an old type is really a type (`v1::RepeatOne::Never`), though it took one more trip to learn that name.

## 8. Choice
**Build on C.** After years the question is always "what did this stored value mean", and C is the only one that answers it for a withdrawn release, a changed default behind an alternative, two branches and a form without a Rust type, with the least written by the author (2 and 7 lines). Its three serious faults are holes in the macro and in `freeze`, not in the idea.
It must take from others: B's `Look`, which stops at what it cannot judge (hit 1), and a macro that refuses what it does not read. A's pen can stand on top, if the lock below it is C's sealed document.
**Throw out D.** Its lock catches the most, but by treating every difference as a new version: 27 to 38 lines where A and C write 2 to 8, a conflict for every second author, steps that cannot be stored, shown or used for a form without a Rust type, and in the one place where code was to beat a table (a flag in a row with an expression) the table was right and the code lost the expression.
