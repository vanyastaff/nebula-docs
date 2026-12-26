# Entrant A, "Cases", round 2
**Idea.** A form is an algebraic type: records, choices, leaves. A condition ("shown when") is no property of a field; it is a choice whose arm is *computed* from neighbours. So the Rust type says what the code gets (`Tuning::Thinking { budget }` or `Tuning::Sampling { heat }`), and one const table, read by rustc and by the server, answers every other question.

Prototype `prototypes/A2`: `core` (crate `form`), `macros`, `acme` (a stranger's plugin), `app` (forms, tests), `old` (prints old releases), `mistakes`, `scale`, `vectors.json`. Everything called *compiled* below was run. **76 tests green** (16 history, 25 walk, 31 round 2, 2 unit, 1 fuzz that does nothing without `FZ=<file>`, 1 that prints) and **47 mistakes** that rustc refuses (`sh mistakes/run.sh`).

## 1. The contract
```rust
pub trait Form: Sized + 'static {                    // a Rust type that can stand in a form
    const KIND: Kind; const NAME: &str = ""; const READS: &[(Str, Kind)] = &[]; const ABSENT: Absent = Absent::Refused;
    const SHAPE: &'static Shape;                     // a reference to one `static`: this address IS the type
    fn take(n: Node) -> Result<Self, Defect>; }      // checked value -> Rust; never reads JSON
pub trait FormRecord: Form { const ITEMS: &[Item]; const FACTS: &[Fact]; fn take_fields(..) -> ..; }
pub trait Root: Form { const ID: &str; const RELEASES: &[Release]; }      // a form that is stored
pub trait Give { fn give(&self) -> Value; }          // an output; `Secret` has none

pub enum Shape { Text, Bool, Json, Secret, Float, Int { lo, hi }, Use(Str), File, Loaded, List { of: Ref, row }, Map { of: Ref, row },
    Record(Record), Choice { name, wire, arms, gone },            // a person picks the arm
    Cases { name, reads, arms, gone },                            // the neighbours pick it
    Named { id, over: Ref, unit: Str, admit },                    // a stranger's kind; `unit` = what it is ordered by
    Unknown { kind, doc } }                                       // from a newer server, kept as it came
pub struct Record { name, reads, items: Seq<Item>, facts: Seq<Fact>, gone, open: bool, beyond: bool }
pub enum Item { Ask(Ask), Cases { rust, by, shape: Ref } }
pub struct Ask { rust, key, kind, shape: Ref, absent: Absent, reads, by, also, was: Seq<Was>, literal: bool, facts, each, from: Option<From_> }
pub struct Arm { rust, key, label, when: Option<Cond>, was: Seq<Str>, was_when: Seq<Cond>, facts, items: Seq<Item> }
pub enum Cond { Test { read, op: Op, arg: Lit }, All(..), Any(..), Not(..), Is(bool), Strange(Str) }
pub enum Absent { Refused, Null, Empty, Keep, Fill(Lit) }          // what "left out" means
pub enum Ref { Const(&Shape), Fn(fn() -> &Shape), Own(Arc<Shape>), Late(Arc<OnceLock<Shape>>) }
impl Word { const fn limit(id, fits: &[Kind], laws: Laws) -> Word; const fn view(id) -> Word; }   // open set, `acme.iban@1`
pub struct Laws { test: fn(&Lit,&Node)->Option<bool>, implies: fn(&Lit,&Lit)->bool, schema: .., args: fn(&Lit)->bool }

pub struct Draft { release: u32, form: Option<String>, data: Value, sources: Vec<Source>, seen: BTreeMap<String, Value> }
pub fn check<T: Form>(d: Draft) -> Report<T>;                      // also check_with(env), check_shape (no Rust type)
pub fn check_edit(shape: Ref, before: &Draft, after: Draft, env: &Env) -> Report<()>;             // the ratchet
pub struct Report<T> { notes: Vec<Note>, aside: Vec<String>, cases: BTreeMap<String, Vec<String>>, secrets: Vec<Taken>, draft: Draft, valid: Option<Valid<T>> }
impl<T> Valid<T> { fn waits(&self) -> &[(String, bool)]; fn fill(self, results) -> Report<T>; fn ready(self) -> Result<Ready<T>, Valid<T>>; }
pub struct Env<'e> { limits: Limits /* nodes depth text visits */, vault: &Vault, files: &dyn Fn(&str)->Option<File>, known: Known, .. }
impl Vault { fn keep(&mut self, Vec<Taken>); fn moved(&mut self, &[Change]); fn only(&mut self, documents: &[&Value]); }

pub trait Loads { const ID: &str; type Query: Form; fn load(cx: &Cx, q: Self::Query, page: &Page) -> Result<Got, Refusal>; }
pub fn load(form: &Ref, draft: &Draft, at: &str, sources: &[SourceRow], cx: &Cx, page: &Page, env: &Env) -> Result<Answer, String>;
pub enum Answer { Options { rows, next, dropped }, Fields { seen }, First { missing, computed }, Down(Refusal) }
pub fn since_seen(draft, at, today: &Value, known) -> Result<Vec<Gap>, String>;

pub fn lint(&Shape) -> Vec<String>;                                // the questions rustc asks, for a form from a document
pub const fn covers(title, rows, &Shape);  pub fn covers_now(title, &Release, &Shape) -> Result<(), String>;       // the past
pub fn upgrade<T: Root>(Draft) -> Result<(Draft, Vec<Change>), String>;  pub fn upgrade_from(&[Release], &Ref, Draft) -> ..;
pub fn fits(Aim::{Stored, Output}, out: &Shape, into: &Shape) -> Vec<Gap>;    // No | Unknown | Means, each with an address
pub fn reach(out: &Ref, path: &str) -> Reach;  pub fn broken_by(old, new, uses) -> Vec<(String, Gap)>;
pub fn describe(&Shape) -> Value;  pub fn parse(&Value, &Known) -> Result<Shape, String>;  pub fn json_schema(&Shape, pins) -> (Value, Vec<lost>);
pub fn labels(&Shape) -> BTreeMap<place, label>;  impl Talk { fn say(&self, &Note) -> String; }
```
**Four rules of the walk.** (1) One walk over (shape, data, sources) does aliases, defaults, arms, limits, secrets and budgets; nothing else decides validity. (2) A test answers *yes, no, waits* or *nobody here can judge*. The first certain *yes* wins; *waits* keeps arms open, and an error is an error now only if it stands on every way; *nobody can judge* is the error `unknown_rule` at the choice. (3) `None` from a limit when nothing waits is the error `cannot_tell`. (4) What does not apply is set aside: counted, sealed, not judged, not computed, not given to the code.

**A place has two coordinates**: the address, and the computed arms above it: `/options/?tuning/thinking/budget`. Lock, `fits`, upgrade, labels and findings all use it.

## 2. What the macro emits
For `struct Pool` (T10), shortened:
```rust
impl FormRecord for Pool { const ITEMS: &[Item] = &[ Item::Ask(Ask { rust: "min", key: "min", kind: <u32 as Form>::KIND, shape: <u32 as Form>::REF,
        absent: Absent::Fill(Lit::Int({ const D: u32 = 0; D as i128 })),  /* rustc compares the literal with the field's type */ facts: [LABEL="Min"], .. }), .. ];
    const FACTS: &[Fact] = &[ORDERED=["min","max"]];  fn take_fields(f) { Ok(Pool { min: f.take("min")?, .. }) } }
impl Form for Pool { const SHAPE: &Shape = { static TABLE: Shape = Shape::Record(..); &TABLE }; fn take(n) { Self::take_fields(&mut n.record()?) } }
const _: () = form::check_item(Pool::ITEMS, 0, Pool::READS);       // one per field, with the span of the field
const _: () = form::check_type(Pool::SHAPE);
const _: () = form::covers("postgres.pool@1", &[Row { .. }, ..], Pool::SHAPE);     // one per release in forms.lock
impl Root for Pool { const ID = "postgres.pool"; const RELEASES = &[Release { n: 1, id: "<digest>", rows }]; }
```
The macro does no checking of meaning. By itself it refuses what it does not read (an unknown setting, a setting on the wrong thing), a broken pattern literal, `0.5..2.5` without `=`, `open` without `#[rest]`, a last arm with a condition, and a section of the lock whose rows do not give its digest. All other checks are const functions; `twice!` compiles the same source a second time as ordinary functions, and that is `lint` and `covers_now`.

## 3. The tasks (all compiled, in `app/src/{forms,rich}.rs`)
**T1** HTTP request: 57 lines
```rust
#[form(uppercase)] pub enum HttpMethod { Get, Post, Put, Patch, Delete, Head, Options }
#[form] pub struct Parameter { pub name: String, pub value: String }
#[form] pub enum Body { None, #[ask("JSON")] Json { #[ask("JSON")] json: Value }, Form { #[ask(widget = "key_value")] fields: Vec<Parameter> },
    Text { #[ask(widget = "textarea")] text: String, #[ask(default = "text/plain; charset=utf-8", example = "application/xml")] content_type: String } }
#[form("http.request")] pub struct RequestInput {
    #[ask(default = HttpMethod::Get)] pub method: HttpMethod,
    /// Starts with / and is added to the base URL of the resource.
    #[ask(example = "/orders/42")] pub path: String,
    #[ask(widget = "key_value")] pub query: Vec<Parameter>,
    #[ask(widget = "key_value", unique_by(name))] pub headers: Vec<Parameter>,
    #[ask(default = Body::None)] pub body: Body,
    #[ask(example = "order-42")] pub idempotency_key: Option<String>,
    #[ask("Return refusals")] pub accept_rejections: bool,
    #[ask("Attempts", default = 3, range = 1..=10)] pub max_attempts: u32 }
```
**T3** eight ways to log in: 53 lines
```rust
#[form("http.auth")] pub enum Auth { None, Basic { user: String, password: Secret }, Bearer { token: Secret },
    ApiKey { #[ask(default = Place::Header)] place: Place, name: String, key: Secret }, Digest { user: String, password: Secret },
    Hmac { #[ask(length = 16..)] key: Secret, #[ask(default = Hash::Sha256)] hash: Hash },
    ClientCert { #[ask(widget = "textarea")] cert: String, #[ask(widget = "textarea")] key: Secret }, Login { login: Use<HttpSign> } }
```
**T4** a model decides which options exist: 48 lines
```rust
#[form(by(model: String))] pub enum Tuning {
    #[when(model in ["o3", "o4-mini"])] Thinking { effort: Effort, #[ask(default = 4096, range = 1024..)] budget: u32 },
    Sampling { #[ask(default = 1, range = 0..=2)] temperature: u32 } }                      // the last arm takes the rest
#[form(by(model: String))] pub struct Options { #[ask(items = ..=4)] pub stop: Vec<String>, #[cases] pub tuning: Tuning,
    #[when(!matches(model, "^o1"))] #[ask(unique_by(name))] pub tools: Option<Vec<Tool>>, pub answer: Option<Value> }
#[form("llm.chat")] pub struct Chat { pub model: String, #[ask(widget = "textarea")] pub prompt: String, #[ask(by(model))] pub options: Options }
```
(Leaving out the small `Effort` and `Tool`; T3 likewise `Hash` and `Place`.) The next release says `["o3", "o4"]`? rustc, with the text of `mistakes/r_o3_becomes_o4` and the names of this form: *"llm.chat@1 has /options/?tuning/thinking chosen when In("model", ["o3","o4-mini"]), and `thinking` has another rule or another turn now: stored answers would change their arm. If that is meant, repeat the old rule on the arm: `#[was(when(..))]`"*. A changed default needs no mark: old documents get the old one written in.

**T6** spreadsheet, tab, columns through a connection chosen in the same form: 11 lines, 20 for each source
```rust
#[form] pub struct TabsOf { pub login: Use<Google>, pub sheet: String }                    // what the source needs is a form
impl Loads for Tabs { const ID: &str = "google.tabs"; type Query = TabsOf;
    fn load(cx: &Cx, q: TabsOf, page: &Page) -> Result<Got, Refusal> { cx.open(&q.login)?.list(&q.sheet, page) } }   // cx.open gives Google's live client
#[form("sheets.append")] pub struct Append { pub login: Use<Google>,
    #[ask(from(Sheets, login))] pub spreadsheet: String,
    #[ask(from(Tabs, login, sheet = spreadsheet))] pub tab: String,
    #[ask(from(Columns, login, sheet = spreadsheet, tab))] pub row: Loaded }               // fields the source names at run time
```
rustc: `the source google.sheets needs login, and login is of another type` (a Slack login), `needs sheet, and this record has no such field`. The test covers search, the next page, the label of a stored value, a missing login (`First { missing: ["login"] }`), a computed spreadsheet (`First { computed: ["sheet"] }`) and a dead service (`Down`, stored values stay right). For S9 the columns that the person saw lie in `draft.seen["/row"]`; the check reads those and asks nobody; `since_seen` says `/sum: the consumer has no such field` after the column was renamed.

**T7** a filter inside a filter: 20 lines with two forms that hold each other
```rust
#[form("sheet.filter")] pub enum Filter { All { of: Vec<Filter> }, Any { of: Vec<Filter> }, Not { of: Box<Filter> }, Is { field: String, value: Value } }
```
**T10** connection pool: 25 lines
```rust
#[form] pub enum Tls { #[ask("Verify the certificate")] Verify { #[ask("Extra root certificates (PEM)", widget = "textarea")] extra_roots: Vec<String> },
    #[ask("Encrypt only, any certificate")] Encrypt, #[ask("Off, for a trusted network")] Off }
#[form("postgres.pool", ordered(min, max))] pub struct Pool { #[ask(default = 0)] pub min: u32, #[ask(default = 10, range = 1..=1000)] pub max: u32,
    #[ask("Wait (ms)", default = 30_000, range = 1..=240_000)] pub wait_ms: u64, #[ask(default = Tls::Verify)] pub tls: Tls }
```
**T13** a form that a person makes; it has a lint, a past and an upgrade like any other
```rust
let form = parse(&document, &Known { words: acme::WORDS, kinds: acme::KINDS })?;    // the editor document of section 5 is the builder
let mistakes = lint(&form);                                                         // same source as rustc's checks; empty = may be saved
covers_now("approval@1", &release(1, &old_form), &form)?;                           // "/decision/decline, and nothing here reads it"
let (draft, changes) = upgrade_from(&releases, &Ref::Own(form.into()), stored)?;    // decline -> reject, days: 5 written in
let report = check_shape(form, draft);
```
**Dates, money, files, update form** (`Invoice`, 14 lines): `#[form("invoice.send", ordered(from, until), ordered(net, gross))]` over `Date`, `Option<Date>`, `Decimal`; `#[ask(accept = ["application/pdf", "image/*"], size = 1..=5_000_000)] scan: Option<File>` (looked up by id, never believed); `#[form(patch = PayoutEdit)]` makes the form where each field is keep, clear or set.
The newcomer's calendar from round 1 needed about 40 lines of hand-made date kinds; now it is `ordered(start, end)` over `Instant`, and 18:00+01:00 to 17:30Z is in order.

## 4. C1–C18
| | How | State |
|---|---|---|
| C1 kinds | text, secret, int, float, bool, JSON, choice, list, record, union, dictionary, component, unknown; **new:** file, decimal, date, instant, loaded record | compiled; select with custom text and notice: **paper** |
| C2 roots | record, `mode/value`, `outer`, scalar, list, dictionary | compiled; the *internal* tag of serde: **lost** |
| C3 presentation | words: label, help, example, widget, group, start; labels of arms | compiled; `hint` merged into help: **lost** |
| C4 presence | from the type; what "left out" means is one of five; two arms with one key | compiled |
| C5 conditions | ten operators, all/any/not; outer record, row; **new:** inside a neighbour record (`by(f = mail.format)`) | compiled (`a_rule_reads_inside_a_neighbour`); named conditions: **lost** |
| C6 rules between fields | at_least_one, ordered over whole numbers, decimals, dates, instants or a stranger's unit; on records, arms, under `#[flat]` | compiled; exactly_one = a union; at_most_one and `rule(C, message)`: **paper** (write a word) |
| C7 value rules | range (fractions too), length, items, pattern, unique_by, accept, size, `each` | compiled; url, email: **paper** (words) |
| C8 | `Patch`, `#[flat]` with key collision in rustc, aliases, dictionaries, `gone` | compiled |
| C9 options, loaders | typed query, search, pages, label of a stored value, fields | compiled; async, cache and call budget of main: **paper** |
| C10 expressions | any depth; needed on every way or not; results are data | compiled; "expression required", evaluation: **paper** |
| C11 phases | `Draft`, `Valid`, `Ready`; one walk | compiled |
| C12 secrets | taken from all arms, id in place, bound to its place, one use | compiled; keyed commitment of main: not ported |
| C13 projections | editor document both ways, JSON Schema with its losses, output, typed value | compiled |
| C14 compatibility | `fits`, `reach`, `broken_by` | compiled |
| C15 upgrades | compiled and run-time forms, rows, sources, recursion, arms, secrets | compiled |
| C16 mistakes | 47 by rustc; the same questions for documents | compiled |
| C17 errors | all at once; address, code, args, arm, place, label; sentences in EN and RU | compiled; cause chain: **paper** |
| C18 forms by hand | the document is the builder | compiled; typed builder in Rust, old schema wire: **lost** |

## 5. Documents
**Stored** (T4, model computed): `form` is the content of the form it answers; the number `release` is for people.
```json
{"form":"4a87919cf0f66e30","data":{"model":null,"options":{"effort":"high","temperature":2},"prompt":"Sort these"},"sources":[{"kind":"expression","path":"/model","text":"$input.model"}]}
```
Its report: no notes; `cases` = `{"/options/tuning":["thinking","sampling"],"/options/tools?":["yes","no"]}`. A secret: `{"mode":"bearer","value":{"token":{"held":"2d92c393e77fc0a6732a5687b63d204e"}}}`.

**Editor** (two of the items of `Options`): `limits` and `when` must be understood, `view` may be ignored.
```json
{"cases":"tuning","name":"Tuning","reads":{"model":"text"},"arms":[
 {"arm":"thinking","label":"Thinking","when":{"in":["model",["o3","o4-mini"]]},"items":[{"ask":"budget","absent":{"is":4096},"limits":{"range":[1024,null]},"type":{"is":"int","bounds":["0","4294967295"]},"view":{"label":"Budget"}}]},
 {"arm":"sampling","label":"Sampling","items":[{"ask":"temperature","absent":{"is":1},"limits":{"range":[0,2]},"type":{"is":"int","bounds":["0","4294967295"]},"view":{"label":"Temperature"}}]}]}
```
**Lock** (tabs between; a rule is a row, a default and a limit belong to one arm):
```
[llm.chat@1 4a87919cf0f66e30]
/options/?tuning/thinking         case  In("model", ["o3","o4-mini"])       @model=/model
/options/?tuning/thinking/budget  int   =4096   range=[1024,null]  int=[0,4294967295]
/options/?tuning/sampling         case  nothing before it holds            @model=/model
```

## 6. The hit table
Demanded repairs (tests in `app/tests/round2.rs` unless named otherwise; `r_…` = a file in `mistakes/`):
| Repair | Answer | |
|---|---|---|
| 1 arms in lock and `fits` | `every_form_fits_itself` (12 forms, both aims, plus `covers_now`), `o3_to_o4_does_not_pass_in_silence`, `port_25_to_2525_keeps_25_in_old_documents`; `r_o3_becomes_o4`, `r_an_arm_in_between`, `r_an_arm_is_gone`, `r_a_tighter_limit_in_an_arm` | repaired |
| 2 type by pointer, not name | `two_types_with_one_name` (`fits`, sealing, `describe`, JSON Schema). The first try with `const` tables was **wrong**: a const has another address in each crate; hence the `static` | repaired |
| 3 one lint; cannot tell; units; fractions; unread settings | `the_same_lint_reads_forms_of_people` (12 mistakes), `what_cannot_be_told_is_refused`, `fractions_are_limits`; `r_ordered_on_texts`, `r_ordered_on_two_units`, `r_limit_on_an_arm`, `r_default_on_a_computed_choice`, `r_rule_on_an_enum`, `r_accept_on_a_text`, `r_two_defaults_disagree` | repaired |

**The untried attack**, five choices whose *first* arm has an operator that is new (`near`): `an_old_server_and_an_old_editor_meet_…`.
Old **server**: five errors `unknown_rule`, one at each choice, nothing is activated and nothing guessed. `cases` says `["far","else"]`: the middle arm is out for certain (its own rule is known and false), the first cannot be ruled out, so the last is not certain. A wrong value in an open arm is a warning that names the arm. All five secrets are sealed though nobody knows whether they apply; the draft can be saved, read again and sent back with `near` untouched. `lint` names all five before anybody answers.
Old **editor** on a new server: it does not judge rules it does not know; `Report.cases` has the arms that can hold. The price: one round trip after a change of the deciding field, and offline it shows both arms. Five such choices *inside* each other: same answers, no blow-up. So the attack costs *activation on the old server* and no data; that is what I would want, but it is a full stop for that form until the server is updated.

| Hit | Answer | |
|---|---|---|
| people 1 ordered on texts | typed by unit, see repair 3 | repaired |
| 2 a setting is dropped | error with the list of what is allowed; rule under `#[flat]`: `a_rule_under_flat_and_an_update_form` | repaired |
| 3 fractions | exact decimals, no `f64` in limits | repaired |
| 4 port 25 → 2525, 5 new rule in a release | repair 1; `a_limit_or_a_rule_that_is_new_in_a_release`, `r_a_new_rule_between_fields` | repaired |
| 6 withdrawn release number | `a_release_that_was_withdrawn`; `r_edited_lock` | repaired |
| 12 run-time forms have no past, 13 their mistakes | `a_form_of_a_person_changes`; repair 3 | repaired |
| 14 nothing for the TypeScript author | `vectors.json`: 8 forms, 86 cases; the test fails if code and file differ. No TypeScript was run against it | repaired in part |
| machine 1 nested unions | `nested_choices_whose_modes_are_computed_…`: 6 levels 0.6 ms, 14 levels 3.6 ms, deeper is `too_deep`; budget of 100 000 visits, then `too_much_work` and all is sealed | repaired |
| 3 secret in the clear | `a_password_beside_an_arm_without_fields_is_sealed` | repaired |
| 4 deleted row | `a_secret_goes_with_its_row_and_nowhere_else` (delete, swap, copy to a row, a field, a text, another thing, another arm, two versions) | repaired |
| 7, 8, 9 `fits` | `app/tests/fz.rs`, attackers' generator, seeds 7, 20261226, 99991 (6000 pairs each): "yes but breaks" **0** (was 160), a form against itself **0** alarms (was 1196) | repaired |
| 10 two types, one name | repair 2. **Rest:** in the lock two *row* types of one crate with one name still need `#[form(name = ..)]` | repaired, one rest |
| 13 S14 stale arm | `a_stale_value_of_an_asked_arm_is_set_aside` | repaired |
| 16 new operator | rustc names 3 places (was 0) | repaired |
| minors: ratchet, compile time, quadratic rows, duplicate keys | `an_old_error_warns_and_a_new_one_stops`; section 7; `wide_forms_cost_what_they_weigh` (1500 rows 32 ms, 6000 rows 145 ms, debug); `a_key_given_twice_is_refused` | repaired |

**What I found myself.** A stronger law in `fz.rs`: *if the lock does not complain and no mark was written, every document that was valid is valid after the upgrade and keeps its arms.* It broke in 20 of 12 000 pairs: `Option<bool>` → `bool` turned "nothing" into `false` and changed an arm; `Option<Record>` → `Record` passed; a default inside a record that was left out was lost. All three repaired (`left_out_meant_nothing_and_a_record_that_may_be_left_out`), now 0 of the 12 735 pairs (of 18 000) that the lock lets through. Second law: what is refused before the run is refused after it on every way: 33 711 drafts with a computed deciding value, 0 refused too early.

## 7. Counting
Same rule as round 1 (rustfmt width 100; no comments, help, `use`): **T1 57, T3 53, T4 48, T10 25** (unchanged), T7 20, T6 11 + 20 per source, Invoice 14, the newcomer's calendar 75 with nothing hand-made, SMTP 38.
**Concepts: 16** (were 13). The 13: `#[form]`, `#[ask]`, label and help, absence by type, `default`, limits, `Secret`/`Use`/`Patch`, `#[cases]` + `by`, `#[when]`, `#[flat]`, an id, `#[was]`/`gone`, `forms.lock`. New: `from(..)` with `Loads`, `#[was(when(..))]`, `Vault`. A first form still needs six.
**Size** after rustfmt: core 7.3k lines (was 4.9k), macro 1.6k (was 1.2k). `history.rs` alone is 1.5k.
**Compile time**, 300 structs of 8 fields, debug, leaf crate, last two of three runs: serde 1.9–2.0 s; forms with `check` called for each type 1.4–2.0 s; forms with one release in the lock 3.4–3.8 s, about 6 ms per form and release as before.

| Price of | Files | rustc names | Silent |
|---|---|---|---|
| a new kind of the core | 8 + its Rust type | 9 E0004 in 6 files (`consts` 3, `walk` 2, `doc`, `history`, `json_schema`, `table`) | 3: reading a document (`doc.rs`, 2 places), `compat` (falls to "a is not b": an alarm, not a lie) |
| a kind of a stranger | 1 | `Form` with its items | 0 |
| a new rule, by anybody | 1 | E0063 if a law is missing; `words::laws` in a test compares `implies` with `test` | 0 |
| a new operator | 5 | 3 E0004 (`consts`, `json_schema`, `walk`) | 2: its name in `doc.rs`, its spelling in the macro; forgotten, it is an `unknown_rule`, not a wrong answer |
| a new way to combine conditions | 9 | 7 E0004 | 3: reading in `doc.rs`, the spelling and the lock reader in the macro |

## 8. From main to here, main green after each step
1. `table`, `consts`, `node`, `words`, `walk` beside the old model; limits call `nebula-validator`. A function `Property → Shape` runs in all tests: both walks must agree on every fixture. Nothing stored changes.
2. Projections one at a time from `Shape`: editor document (the editor reads both versions for one release), JSON Schema, compat, output. Each old file goes when its tests pass.
3. The macro beside `derive(Schema)`; forms move crate by crate. `Option<u32>` + `unwrap_or` becomes `u32` in the same commit as the code of the action.
4. Loaders: main's registry keeps its cache and budgets and calls `Loads` through one adapter; the query is read by the walk instead of `source_request`.
5. The vault: existing secret slots get a random id and their place; the stored text is replaced by `{"held": id}` when a document is next saved.
6. The release tool writes release 1 of every form as it is. `NodeParameters` gets `form` and `release` (absent = 1). `ParameterStep` lists become `#[was]`; `workflow/src/upgrade.rs` goes.
7. `Property`, `lint/*` and the old derive go. Outside the crate `plugin/{plan,succession}.rs` call `covers`/`fits`.
Not measured on main: steps 4 and 5 are read from the code, not tried.

## 9. Grafts, and why this is still Cases
From **B**: words with laws; "a secret does not open at another address". From **C**: a release is named by its content, a secret has an id, `then` on an expression, labels beside the form. From **D**: the update form with keep, clear and set; a new mistake stays an error in the ratchet; `was` with a place; the released form knows defaults and arms; stored nodes named by `broken_by`. My own in this round: arms as steps of the path, one source for rustc and the server (`twice!`), the marker inside the row, the typed query of a source, the law of the lock.
**Still itself:** no graft moved the core. The condition still *is* the choice, the choice is still a Rust enum, and rustc still reads the table. The repairs went the other way: once an arm was a step of a path, defaults, limits, rules, labels and secrets per arm needed no mechanism of their own; they are rows below that step. The core claim ("one fold per question over one algebraic type") was not given up. One claim of round 1 is gone: "a changed rule is just a release". It needs a mark, because it moves stored answers.

## 10. What got worse, and the three weakest points
**Worse than round 1:** the core is half again as large; every check function exists twice in the binary; more marks (a changed rule wants the old rule repeated, and marks such as `beyond = ask` stay in the source as long as the old release is in the lock and cover later changes of that field too); the lock is longer; a form that holds itself and comes from a document is never freed (a cycle of `Arc`); forms whose old release is dropped from the lock are refused with an error and not guessed at.
1. **The condition owns the Rust type.** "Shown when" cannot change without changing an enum, so code changes with it; for the person who only wants to hide a field this is heavy. One waiting answer that *two* choices read is judged apart: "every way is wrong" is then seen only in the run (`limit_two_cases_on_one_answer_are_judged_apart`).
2. **rustc carries the past.** 6 ms per form and release, one error at a time, and `history.rs` is the largest and hardest file. It is held up by a law and random pairs, not by being simple. It goes forward only: an older build refuses a newer document. An operator that is new stops an old server for that form.
3. **The promise to other languages is young.** The TypeScript side has 86 vectors and no second implementation; vectors carry no upgrade, vault or loader cases. `load` is synchronous here. Translated labels in a form that holds itself reach only its first level. The random pairs know records, unions, one boolean condition and four mutations; ordered dates, loaded records, maps and recursion under `fits` have hand-written cases only.
