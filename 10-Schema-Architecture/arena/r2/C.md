# C, round 2: frozen form and plan
Prototype: `prototypes/C2/` (`core`, `derive`, a stranger's crate `acme`, `demo` with the forms, `mistakes`, `cost`). C1 is untouched. Marks: **[run]** compiled and tested by me, **[paper]** designed only, **[lost]**.
Tests, all green at the end: `demo` **57** (attack 20, rich 11, plan 11, trial 15) · core **5** (law of `plan` for one and for a skipped release, law of `check`, agreement of the two judges, one helper) · `mistakes/run.sh`: 24 programs that must not compile, 1 that must · `mutants.sh`: 11 broken contracts, 10 caught, 1 harmless.

## 1. The entrant in ten lines
1. A **form** is an immutable document without texts for people; its name is the hash of its content. A Rust type is the source of today's form; the **sealed editions** in the repo are the source of every older one.
2. A stored value names its form, so it is always read by the document that it was written under, never by today's type.
3. `check(form, doc)` gives `Valid` or `Refused`, both with a *sealed* draft; `Valid` → `Ready` → the type. Nothing else makes these values.
4. `plan(from, to, moves)` is the one operation between two forms: upgrade, way back, output into input, columns seen into columns now. No gap means: every right document of `from` is right under `to` and says the same.
5. rustc compares today's type with the last sealed edition (`audit`) and proposes the missing word (`was`, `absent`, `breaks`).
6. What people read is a second document by address, the **look**: label, help, order, widget, loaders, in any language.
7. A check is known by id **and revision**; what it says about samples is sealed with the edition (new).
8. A secret is an id in a **vault**, bound to (form, address) (new).
9. A run takes a **pack**: the document and every form it needs (new).
10. A strange kind, loader or message is one `impl` or one entry outside the core.

## 2. The three demanded repairs
**1. `check` has a law.** *(a)* `Ready` never holds a document that the form forbids; *(b)* no draft, report or stored document shows a text that stands where some alternative, known or not, could ask for a secret, whatever its shape; *(c)* a wrong document comes back as a sealed draft that can be stored; *(d)* conditions, checks and the code see one prepared value (`5.0` = `5`).
`law_check.rs` [run]: 29 999 random forms, 299 990 spoiled documents (fractions, wrong shapes, stale arms, strange keys, tags of other arms), 192 611 ready, 107 379 refused, 75 457 hidden secrets looked for in every output, 8 397 whole numbers written as floats. The judge in the test (`forbids`) is written from the text of the contract, shares no code with `check`, and must agree on every document. 120 cases are written to `core/vectors/check.json` for a client in another language; a change of behaviour changes that file and fails the test.
*Outside of this law:* expressions (that is the law of `plan`), strangers' kinds, `Cells`.
**2. A `held` id is bound to its place, a check to its meaning, a kind to its name.** The vault keeps `id -> (secret, {(form, address)})`. `submit` refuses an id that the document did not have or that stands elsewhere; `open` refuses it again before the run, so a store written by hand gains nothing. Only `upgrade` adds a place, along the plan. Rows may change places (address `/rows/*/token`). Ids are never given twice.
`Check { id, rev, args }`: a new meaning is a new `rev`, the old one stays installed for old forms. Whoever forgets it is found by **witnesses**: each kind has samples; what it said about them is sealed with the edition (`"words"`), and `preflight` asks again (`acme.code` from 3 to 5 letters → `another_meaning`, `"abc"`). `Kinds::with` refuses an id without a dot (the core's) and an id that is taken; `Kind::accepts(args, on)` says for which shape, fields and arguments a check may stand, so a wrong `re`, `ordered` on texts or `length` on a number is a fault of the *form*.
**3. One judge.** `agree.rs` [run]: 60 000 random pairs. Audit says yes 35 213 times: `plan` then finds nothing except eight named classes that a table without documents cannot judge (they are in the test as a list; the largest, 1 903, is "asked only if"). Audit says no 6 686 times: `plan` finds a breaking gap 6 685 times. It is still two pieces of code: agreement is *tested*, not proven.
This test found four faults of C1, each a real hole: **a green build depended on the order of the fields** (a renamed field written above the newcomer that takes its old name); `u32` → `u8` passed; a record that holds a secret could become open data; `was` in a shared type was asked at places that never had it. `preflight` now tells `Breaks` *and* `Meaning`. A setting that nobody reads is an error of the derive, a word that nobody reads is an error of `from_json`.

## 3. The untried attack: the shelf
A document was upgraded; its expression still speaks the form of 2026 (`speaks`). The worker is in the middle of the run and needs that form for `late`. [all run: `the_shelf_is_emptied…`, `an_import_cannot_lie…`, `a_value_whose_form_is_lost`]

| what happens | what opens, what is refused | who repairs |
|---|---|---|
| The form is missing **before** the start | `Shelf::pack(doc)` refuses and names the missing ids; nothing starts | whoever has the plugin of that edition, or the form alone, from anywhere |
| The shelf is emptied **during** the run | nothing happens: the pack holds the document, its 2 forms and the move between them (4 677 bytes for a document of 536). `late` ran in "another process" after the shelf was dropped, and the code got `Format::Html` | nobody has to |
| No pack was made | the result of the expression is refused at its place (`/format result_does_not_move`); no guess, no default | start again with a pack |
| An import **lies** about a form (`secret` → `text` under the old id) | refused: a name is the hash of the content; also in a pack changed on the way. A form that is not sound is refused too. An import cannot bring moves: moves are claims and come only from a build | the importer |
| A form was **collected** for ever | `needed` lists it. `outline(doc)` shows places and sorts (`/lines/0/iban: a text`), no value, because each could be a secret | a person: `adopt(doc, form)`; the document must be right under it, and every secret must be typed again, since it was bound to the lost form. While the true form is here, `adopt` is refused |

**The attack hit.** A form that is needed by an expression *and* by a `kept` entry was taken for "only kept", so a run could start without it. Repaired. **What stays true:** a value cannot be read without a second document. The pack makes that harmless for runs, not for a database that is opened in ten years without its table of forms. The rule for collecting: a form may go when no stored document, no pack and no `kept` entry names it; `Stored::forms()` gives the names; the collector itself is [paper].

## 4. The contract
```rust
pub struct Form { nodes: Vec<Node>, era: u32 }                 // private; made by `freeze`, the derive, `from_json`
pub struct Node { pub shape: Shape, pub checks: Vec<Check>, pub fixed: bool /* no expression here or below */, pub rest: bool /* strange keys pass */ }
pub enum  Shape { Text, Int, Number, Bool, Open, Secret, Cells, Use(String), Choice(Vec<String>), List(At), Map(At), Record(Vec<Slot>), OneOf(Vec<Arm>) }
pub struct Slot { pub key: String, pub shape: At, pub absent: Absent, pub when: Option<Cond> }
pub enum  Absent { Must, Nothing, Means(Value), Unasked }
pub struct Check { pub id: String, pub rev: u32, pub args: Value }          // limits, rules between fields, strangers' kinds: one thing
pub enum  Cond { Is(Read, Vec<Value>), Matches(Read, String), Given(Read), Not(Box<Cond>), All(Vec<Cond>), Any(Vec<Cond>), Lost }
pub enum  Reach<'a> { Known(&'a Node), Open, Nothing(Option<&'a str>) }     // Form::reach("/body/id"): what an expression can find

pub trait Ask: Sized { const TY: Ty; const ABSENT: Absence; fn take(v: Option<Tree>) -> Result<Self, Broken>; fn tree(&self) -> Tree; }
pub trait Rooted: Ask { const ID: &'static str; fn edition() -> &'static Edition; fn chain() -> &'static [Edition]; }
pub struct Edition { pub form: Form, pub look: Look, pub moves: Moves, pub faults: Vec<Fault>, pub words: Vec<Witness> }

pub trait Kind: Send + Sync {                                  // no method has a body: a forgotten one is E0046
    fn id(&self) -> &'static str;                              fn rev(&self) -> u32;
    fn accepts(&self, args: &Value, on: &On) -> Result<(), String>;                       // shape, units of the fields, arguments
    fn check(&self, args: &Value, v: &Value, ranks: &[Option<Rank>]) -> Result<(), Fault>;
    fn compare(&self, old: &Value, new: &Value) -> Fit;        fn json_schema(&self, args: &Value) -> Say;
    fn rank(&self, v: &Value) -> Option<Rank>;                 fn samples(&self) -> Vec<Value>; }  // Rank: unit + exact (i128, u128)

pub fn read_json(text: &str) -> Result<Value, Vec<Finding>>;                               // key_twice, not_json
pub fn check(form: &Form, kinds: &Kinds, doc: Tree) -> Result<Valid, Refused>;             // Refused { draft: Sealed, report }
pub fn settle(form, kinds, &Valid, results: &BTreeMap<String, Value>, late) -> Result<Ready, Refused>;
impl Ready { pub fn take<T: Rooted>(self) -> Result<T, Broken>; }                          // refuses another form
pub fn plan(kinds, from: &Form, to: &Form, moves: &Moves, goal: Goal) -> Plan;             // Goal: Upgrade | Connect; gaps have a Harm
pub fn preflight<T: Rooted>(kinds) -> Vec<(FormId, Gap)>;                                  // the one-line test of every plugin

pub fn save(form, kinds, old: &Stored, edit: Tree, &mut Vault) -> Result<Saved { stored, warnings }, NotSaved::{Wrong(new mistakes, Refused), Secret(paths)}>;
pub fn open(&Stored, form, kinds, &Vault) -> Result<Tree, Vec<String>>;                    // just before the run
pub fn upgrade(&Shelf, kinds, &Stored, to: &str, &mut Vault) -> Result<Moved, String>;     // the only one that binds a secret anew
impl Shelf { put, take_in(kinds, named, &json), plan, needed(&doc) -> (all, missing), pack(&doc) -> Result<Pack, missing> }

pub trait Load { const ID: &'static str; type Needs: Needs; fn load(&self, needs: Self::Needs, q: &Query, live: &Live) -> Result<Loaded, LoadFail>; }
pub struct Query { pub search: String, pub page: Option<String>, pub label_of: Option<Value> }
pub enum  Loaded { Page { offers: Vec<Offer>, next: Option<String> }, Shape(Form) }
impl Loaders { pub fn ask(&self, form, look, kinds, doc: &Tree, at: &str, q, live) -> Answer }   // Loaded | Waits(paths) | Failed | Lied | Nothing
```
**Work is bounded** [run]: 20 000 entries, depth 96, 100 000 visits; a read of a condition is a visit and a long list of answers costs more; patterns have a size limit and are built once. Three alternatives in each other with *computed* tags: depth 4 0.4 ms, 8 28 ms, 12, 16 and 20 `too_much_work` after about 0.3 s. Of my own bombs one hit: a dear pattern in a condition over 6 000 rows took **7.2 s**, now 39 ms.
**The ratchet** [run]: `save` compares the mistakes of the stored document with those of the edit. The same mistake about the same answers (a rule: about the same fields; a moved row: the same whole row) is a warning, any other is an error. Activation has no such mercy, since only `check` gives a `Valid`.

### What the macro emits
One const table, two functions, proofs. T10, long paths and empty members cut:
```rust
impl f::Ask for Pool {
    const TY: f::Ty = f::Ty::Record(&f::Table { name: "Pool", rows: &[
        f::Row { rust: "min", key: "min", ty: <u32 as f::Ask>::TY, absent: f::Absence::Means(f::Lit::Int(0), || give(0)), limits: &[], when: None, was: "", breaks: "", flat: false, rest: false, cases: &[], face: .. },
        f::Row { rust: "max", .., limits: &[f::Limit { id: "range", args: f::Args::MinMax(Int(1), Int(200)) }], face: f::Face { start: Some(|| give(20)), .. } }, /* acquire */ ],
        rules: &[f::Limit { id: "ordered", args: f::Args::Fields(&["min", "max"]) }], within: &[], dropped: &[], loads: &[] });
    fn take(v: Option<f::Tree>) -> Result<Self, f::Broken> { let mut o = f::record(v)?; Ok(Self { min: f::pick(&mut o, "min")?, max: f::pick(&mut o, "max")?, acquire: .. }) }
    fn tree(&self) -> f::Tree { .. } }
const _: fn() = || { const _: () = f::sound("max", ..);                     // limit and default go together
    f::one_order(|s: &Pool| &s.min, |s: &Pool| &s.max); };                  // both have an order, of one unit
impl f::Rooted for Pool { const ID: &'static str = "postgres.pool"; fn edition() -> &'static f::Edition { /* OnceLock: f::lower(TY, 0, chain()) */ } .. }
```
Also `f::whole(&TABLE)` (two answers with one key, an alternative without its `case`), for a loader `f::needs::<Tables, _>(|s: &Append| (the(&s.db), the(&s.schema)))` (rustc compares the types), and with `sealed = ".."` the last edition as `static PAST` and `const AUDIT: () = f::audit::<N>(&TY, &PAST, DROPPED)`.

## 5. The forms, as compiled
```rust
// T1 (53 lines with Method, Parameter, Body)
#[derive(Form)] #[form(id = "http.request", sealed = "forms/http.request.json")]
pub struct RequestInput {
    #[ask(absent = Method::Get)] pub method: Method,
    /// Starts with / and is added to the base URL of the resource.
    #[ask(example = "/orders/42")] pub path: String,
    #[ask(look = key_value)] pub query: Vec<Parameter>,
    #[ask(look = key_value, unique_by = name)] pub headers: Vec<Parameter>,
    #[ask(absent = Body::None)] pub body: Body,
    #[ask(example = "order-42")] pub idempotency_key: Option<String>,
    #[ask(label = "Return refusals", absent = false)] pub accept_rejections: bool,
    #[ask(label = "Attempts", absent = 3, limit = 1..=10)] pub max_attempts: u32 }
#[derive(Form)] pub enum Body { None, Json { json: Value }, Form { #[ask(look = key_value)] fields: Vec<Parameter> },
    Text { #[ask(look = textarea)] text: String, #[ask(absent = "text/plain; charset=utf-8")] content_type: String } }
// T3 (44): exactly one = enum; a secret is a type
#[derive(Form)] pub enum Auth { None, Basic { user: String, password: Secret }, Bearer { token: Secret }, Header { name: String, value: Secret }, Query { name: String, value: Secret },
    Digest { user: String, password: Secret }, Hmac { key: Secret, #[ask(absent = Hash::Sha256)] hash: Hash }, ClientCert { cert: String, #[ask(look = textarea)] key: Secret } }
// T4, new way (from Computed arms): the code gets an enum without impossible states. This answers P4
#[derive(Form)] #[form(computed)] pub enum Tune { Thinking { effort: String, budget: Option<u32> }, Sampling { #[ask(absent = 1.0, limit = 0.0..=2.0)] temperature: f64 } }
#[derive(Form)] #[form(id = "llm.tuned", unreleased)]
pub struct Chat { pub model: String, #[ask(case(Thinking: when(model.matches("^o[0-9]")), Sampling: otherwise))] pub tune: Tune }
// T4, old way (44 lines, all options): conditions on fields of a nested struct; the code opens an `Option`
#[ask(within(effort: when(model.matches("^o[0-9]")), temperature: when(!model.matches("^o[0-9]"))))] pub options: Options,
// T6 (19 lines with Sort; each loader is one more `impl Load`). rustc knows each loader, its needs and their types
#[derive(Form)] #[form(id = "postgres.append", unreleased)]
pub struct Append { pub db: Use<Postgres>, #[ask(loads(Schemas(db)))] pub schema: String, #[ask(loads(Tables(db, schema)))] pub table: String,
    #[ask(loads(Columns(db, schema, table)))] pub row: Cells,                                   // S9: the columns are a small form
    #[ask(loads(column: Tables(db, schema)))] pub sort: Vec<Sort> }                             // a field of a row, needs outside of it
impl Load for Tables { const ID: &'static str = "postgres.tables"; type Needs = (Use<Postgres>, String);
    fn load(&self, (db, schema): Self::Needs, q: &Query, live: &Live) -> Result<Loaded, LoadFail> { let base = live.of(&db)?; /* typed: &Database */ .. } }
// T7: a type that names itself needs nothing; two that contain each other need one `later`
#[derive(Form)] pub enum Filter { All { of: Vec<Filter> }, Any { of: Vec<Filter> }, Not { of: Box<Filter> }, Test { column: String, op: Op, value: Value } }
#[derive(Form)] pub struct Block { pub title: String, #[ask(later)] pub links: Vec<Link> }
// T10 (10): the code gets 10, a new node shows 20
#[derive(Form)] #[form(id = "postgres.pool", unreleased, rule(ordered(min, max)))]
pub struct Pool { #[ask(absent = 0)] pub min: u32, #[ask(absent = 10, start = 20, limit = 1..=200)] pub max: u32, #[ask(absent = Duration::from_secs(30))] pub acquire: Duration }
// T12 (22)
#[derive(Form)] #[form(id = "invoice", unreleased, rule(ordered(issued, due)), rule(ordered(paid, total)), rule(ordered(sent, seen)))]
pub struct Invoice { pub issued: NaiveDate, pub due: NaiveDate, pub sent: Option<DateTime<FixedOffset>>, pub seen: Option<DateTime<FixedOffset>>, #[ask(absent = ..)] pub paid: Decimal,
    #[ask(check(between("0.01", "1000000000000000000000")))] pub total: Decimal, #[ask(accept("application/pdf", "image/*"), max_size = 5_000_000)] pub scan: Option<File> }
// T13: no Rust type. The document is stored beside the question; the answer is checked by it
let form = Draft::new().ask("decision", Shape::Choice(options), Absent::Must).ask_if("reason", Shape::Text, Absent::Must, Some(when_refused), vec![]).freeze(&kinds)?;
// T14, C8, S15
pub struct Body { pub id: u64, #[ask(rest)] pub more: BTreeMap<String, Value> }                 // known and open part of an output
pub struct List { pub folder: String, #[ask(flat)] pub page: Page }                             // no level of its own; one key twice: rustc
pub struct Update { pub id: u64, pub change: Changed<Contact> }                                 // keep | set | clear per field; `.over(&old)`; output: `Shown<Contact>`
```
**The rich end, what was run** (`demo/tests/rich.rs`, 11 tests, all code in the core, none in a test):
- *Loaders* (T6, P11): the connection chosen in the same form, search, pages, label of a stored value, a loader in a row, `Waits(["/schema"])` for a missing, wrong or computed answer, somebody else's connection `NotAllowed`, offers that are no answers here are dropped and counted (`Lied`), `hang_on("/db")` = everything to ask again.
- *Columns* (S9): the answer is `{"form": "f:03d0…", "value": {"id": 7, "email": ".."}}`: cells and the name of the shape that was seen. Checked like any answer, also after an expression; an unknown shape is `shape_not_known`, never "fine". `drift(seen, now)` is `plan`: `/id other_kind`, `/tenant no_answer`.
- *T12*: `10:00+02:00` is before `09:00Z`; `"9"` < `"10.00"`; 20 digits exact. `vouch(form, doc, store)` finds the file that said 10 bytes and has 9 MB.
- *S12*: `translate(look, said)` gives the look in another language and the list of what is missing. One wrong document: `Due on: a day like 2026-12-26` / `Срок оплаты: день, например 2026-12-26`; `Scan: at most 5000000 bytes` / `Скан: не больше 5000000 байт`. A test reads the source of the core and asks that every code has both sentences.
- *T14*: `reach("/body/nmae/deep")` is `Open`, `reach("/stauts")` is `Nothing(Some("status"))`; connected to a form that wants `name: String`, the plan says `perhaps_there`.
- [paper]: a loader with a secret as a need (refused by rustc on purpose: it takes the connection); caching of pages; expressions with holes ("the third row of an open list"); more plural forms than one, few, many.

## 6. Stored document and editor document
Stored after an upgrade (output of the shelf test; the document of 2026 had an expression at the old flag `/rich`):
```json
{"form": "f:72b769a7dc3ffc98",
 "data": {"attempts": 3, "auth": {"mode": "bearer", "value": {"token": null}}, "db": null, "format": null, "lines": [{"account": "DE89370400440532013000", "amount": 1.0}], "message": {"title": "Oct"}},
 "sources": [{"path": "/auth/value/token", "kind": "held", "id": "s1"}, {"path": "/db", "kind": "use", "id": "main", "of": "postgres.database"},
             {"path": "/format", "kind": "expression", "text": "$in.rich", "speaks": {"form": "f:69ecf59fd97d9acd", "at": "/rich"}}],
 "kept": [{"form": "f:69ecf59fd97d9acd", "path": "/preview", "why": "no place", "value": "yes"}]}
```
`3` was the meaning of silence in 2026 and is written down; new nodes get 5. The old flag yields `true`, `late` makes `{"mode": "html"}` of it. The editor gets four parts; only the first is in the name:
```json
{"form": {"id": "f:…", "lang": 1, "needs": ["acme.iban", "range", "…"], "root": {"record": [
   {"key": "attempts", "absent": {"means": 5}, "shape": {"is": "int", "checks": [{"id": "range", "args": {"min": 1, "max": 10}}]}},
   {"key": "db", "shape": {"use": "postgres.database"}}, {"key": "row", "shape": {"is": "cells"}},
   {"key": "reason", "shape": {"is": "text"}, "when": {"is": [{"path": "/speed"}, ["instant"]]}}, "…"]}},
 "look": {"/table": {"order": 2, "label": "Table", "loads": {"id": "postgres.tables", "needs": ["/db", "/schema"]}}, "/schedule": {"label": "Schedule", "look": "acme.cron_editor|text", "order": 37}, "…": {}},
 "doc": {"form": "f:…", "data": {}, "sources": []},
 "report": {"wrong": [], "maybe": [], "aside": [], "waiting": {"/lines": "rule unique_by", "/lines/1/account": "expression"}}}
```
A wrong draft that is saved: `{"name": "a", "stars": 9, "token": ["hunter2"], "tokn": "hunter3"}` → `{"name": "a", "stars": 9, "token": null, "tokn": null}` and `/stars range, /token wrong_kind, /tokn unknown_field`. The price: a secret typed under a mistyped key has to be typed again, and *every* value under an unknown key is hidden in a form that has a secret.

## 7. The hits of round 1
| hit | state | where |
|---|---|---|
| people 1: `ordered` on two texts | repaired: E0277 in rustc, a fault in `freeze`; numbers compare exactly | a22, `an_order_is_only_between…` |
| people 2: settings that nobody reads | repaired; `#[form(rule(..))]` on a variant works now, the rest is an error with the right place | a16, a17 |
| people 9: secret → plain with `breaks` | repaired: rustc stops, whatever is written; `plan` erases the text and asks again; also below open data | a24, `a_secret_never_becomes_a_text` |
| people 13: condition on an option that is not there, broken pattern | repaired: faults of the form | `arguments_and_conditions…` |
| people 14: no test vectors for a client | repaired in part: 120 cases for `check`. For `plan` none; no client in TypeScript was written | `core/vectors/check.json` |
| machine 1: nested alternatives with computed tags | repaired: a budget, an answer after 0.3 s | `work_has_a_bound` |
| machine 3: wrong-shaped secret in clear, no draft back | repaired; law (b), (c) | `nothing_shows_a_secret…`, `law_check` |
| machine 5: 2^53+1 passes, i64 with 2^63 "ready" | repaired: exact rank, the type's range is in the form | `numbers_are_exact…` |
| machine 6: `5.0` and `5` in a condition | repaired | same test |
| machine 11: strange kind takes `range` | repaired | `a_foreign_kind_takes_nobodys_name` |
| machine 12: ratchet | repaired | `an_old_mistake_does_not_block…` |
| machine 14, 18: check on the wrong shape, key twice | repaired | `arguments_and…`, `a_key_that_stands_twice…` |
| judge: the id of `/bank` at `/hook` | repaired in `save` and in `open` | `a_secret_stays_at_its_place`, `rows_move…` |
| judge: `acme.code` tightened under its id | repaired as far as samples reach | `a_check_that_changes_its_mind_is_seen` |
| judge: `preflight` only `Breaks` | repaired | `preflight_tells_a_change_of_meaning` |
| admitted: two judges | repaired as a test, not as one piece of code | `agree.rs` |
| admitted: `fixed` not below | repaired | `fixed_covers_what_is_below` |
| admitted: worker needs old forms | repaired for runs (`Pack`), stays for the store | section 3 |
| admitted: forgotten rename under a wider kind | **half**: if the shape changed, `perhaps_renamed` (Meaning). If the shapes are equal, nobody sees it: 39 and 82 documents of 185 623 and 115 190 in the random test, only where a line was left out on purpose | `a_forgotten_rename_is_asked_about` |
| admitted: P4, `Option` in the author's code | repaired by computed alternatives, if the author chooses them; `within` still gives `Option` | `t4_as_computed_alternatives` |
| judge: seconds → milliseconds under one name | **not repaired**, and cannot be: content does not know it. `rev` and `era` are the words for it, nothing asks for them | – |

## 8. Coverage C1–C18
| | how | state |
|---|---|---|
| C1 | 13 base shapes; all else is a name over one. File is a record with a check, columns are `Cells`; notice = an entry of the look | **run**, notice **paper** |
| C2 | any shape as root; one spelling of alternatives, `mode`/`value` | **run**; a choice of external or adjacent spelling **lost** |
| C3 | look by address, fallback `a\|b`, `start`, options, languages | **run**; one look for all levels of a recursion |
| C4 | `T` / `Option` / `absent` / `when`; what does not apply is aside, sealed, never in `Ready` | **run** |
| C5 | is, not, matches, given, all, any, alternatives, outer record | **run**; `<`, contains, names for conditions **paper** |
| C6 | ordered (all units), exactly_one, unique_by | **run**; at_most_one, a rule in the author's own words **paper**, one `impl Kind` each |
| C7 | range, length, pattern, duration, date, instant, decimal, file, IBAN, cron | **run**; other formats **paper**, one file each |
| C8 | `Patch`, `Changed`, `flat`, reserved = the sealed file, key twice | **run**; aliases **paper** (an older edition is one) |
| C9 | loaders and columns | **run**; cache **paper** |
| C10 | `fixed` with all below it, expressions in open data, reasons for waiting | **run**; "must be an expression" **paper** |
| C11 | Tree → Valid → Ready, one walk | **run**; transforms, compiled expressions **paper** |
| C12 | sealing first, vault, binding, disclosure | **run**; keyed commitment of main, rules over secrets **paper** |
| C13 | editor, JSON Schema with a list of what it lost, value | **run** |
| C14 | `plan(.., Connect)`, `reach`, open part | **run** |
| C15 | every stored form, both directions, expressions, checked before it runs | **run** |
| C16 | section 9; `freeze` gives all faults of a round at once; arguments are judged | **run** |
| C17 | all at once, path, code, params, "did you mean", no value; wrong / maybe / waiting; two languages; warnings on save | **run** |
| C18 | `Draft` and derive give one document | **run**; converter from main's wire form **paper** |

T2 T9 T15 are as in round 1: T2 as part of the mixed form, T9 by parts, T15 = export with the list of lost words [run]. S1–S17 have a run each except: S8's annotation of a stranger (an entry in the look) [paper]; S15 is run for change and output, a webhook that sends `null` for "clear" is [paper].

## 9. Mistakes of an author (`mistakes/expected.txt`)
a01–a15 of round 1 still hold (renamed field or option, mistyped `was`, new question without a word, tighter limit, other kind, secret decides, `when` on a plain type, …). New, first line of rustc:
```text
a16 `limt = 1..=5`           error: unknown word; known are `key`, `absent`, `start`, `limit`, …
a17 at the wrong place       error: nobody reads `#[form(..)]` here; this place has `#[ask(..)]`
a18 flat, one key twice      error[E0080]: … the key `limit` of `limit` stands in the flat `page` too: two answers cannot stand at one place
a19 computed without `case`  error[E0080]: … `e`: say once when `b` is asked: `case(..: when(..), ..: otherwise)`
a20 loader needs a secret    error[E0277]: `Secret` cannot decide whether another field is asked      <- true, but the wrong sentence for a loader
a21 loader, other type       error[E0308]: mismatched types, at the field in `loads(L(schema))`
a22 `ordered` on texts       error[E0277]: a `String` has no order that a form knows
a23 `accept` on a text       error[E0277]: `accept` and `max_size` stand on a `File`, not on a `String`
a24 secret made plain        error[E0080]: … `/token` was a secret. No word makes it readable: write `dropped("/token")` on the type and ask anew under another name
```

## 10. Prices
| new … | files | rustc errors | silent places |
|---|---|---|---|
| kind, limit, rule between fields | 1 file, 1 line in `Kinds::core()`; outside: 0 files of the core. `duration` 63 lines, `acme` 85 for two kinds (79 before: `rev`, `accepts`) | a missing method E0046 | none found; wrong samples are weak witnesses |
| loader | 1 `impl Load` in the plugin | needs of another type E0308 | the id is a word: loader not installed = `Nothing(id)`, not an error at start |
| operator of a condition (tried: `More`) | 4 in the core, the derive, the laws | **4** (check, form, lint, plan) | the derive: an unknown method is an error of the macro, so not silent |
| base shape (tried: `Blob`; and `Cells` for real) | `Cells`: 10 files of the core, 1 to 7 lines in most | **2** for `Shape` (name, JSON Schema), **2** for `Ty` (audit, lowering) | **seal, check, plan** have wildcards: check says `wrong_kind`, plan `other_kind`, so they refuse; `seal` lets the shape pass **open** if it holds a secret. This is the dangerous one |

*Size.* Core and derive without the tests: 6 342 → **9 971 lines**. 12 files of the core name a base shape. *Time* (`cost/run.sh`, 300 structs × 8 fields, debug, `-j2`): one measured round: serde used 8.2 s, C 3.6 s, C with the audit 7.2 s; debug binary 19 → **49 MB** (38 in round 1).
*Concepts* by the rule of round 1: day one 7 (presence by type, `absent`/`start`, enum, `when`, `within`, limits and `rule`, `Secret`/`Use`), after a release 4 (sealed edition, `was`/`dropped`, `breaks`, `era`), rare 2 (`later`, `follow`) = **13, as before**; the rich end adds 7, each only for who needs it (`loads`, `Cells`, `case`/`computed`, `flat`, `rest`, `Changed`/`Shown`, files): **20**. Words on a field 21 → **27**, on a type 7 → **8**. Lines: T1 53, T3 44, T4 44 (19 for the two-arm version), T10 10: unchanged.

## 11. Grafts, and why this is still C
From **Worlds (D)**: the ratchet and `Changed<T>`. From **Computed arms (A)**: the enum that other answers pick. From **B**: the idea that a secret belongs to a place and that a check has a version. From A and B: seal what has the wrong shape instead of showing it. My own in this round: witnesses, the pack, columns as a named form, `rest` and `reach`, the law of `check` with vectors, the agreement test.
It is still C because none of these touches the claim: *a form is a document named by its content, a stored value is read by the document it names, and one operation relates two forms.* The computed arm is only a way of writing: in the form it is fields with conditions, so `plan`, `seal` and the editor do not know that it exists. The columns, the drift and the edge check cost no new concept, because they are forms and plans. The vault and the witnesses even need the name of the form as their key. **The core claim was not given up. One sentence of round 1 is withdrawn:** "content names the form, so the form is enough". It is not: the meaning of a check, the place of a secret and the presence of old forms each needed something beside it.

## 12. The way from main (main green after each step)
1. **Names.** `form_id()` over today's canonical bytes without label, help, widget; tables `forms(id, bytes)` and `form_moves(from, to, bytes)`. Nothing else changes.
2. **Stored.** `Node.form` beside `form_version`, also for resources, credentials, triggers, approvals. "Absent" gets a date only from here on.
3. **Law first.** `law_check` as a test against today's validation, with the vectors file; it is independent of the design and finds today's holes.
4. **Carry and fit** over today's `Property` for the successor check and connections, read only; `compat/` goes when both agree on its tests. Then upgrade steps become `Moves`, and the pack goes into the activated plan.
5. **Vault with places.** Existing credentials get the place at which they are found at the first save.
6. **The document.** Form v3 beside v2, look apart; the editor chooses by `lang`.
7. **The derive** emits a table; today's `Property` is built from it for as long as somebody reads that. Plugins move one by one; seal and preflight join `dev:check`.
8. **The walk** replaces the modules of validation, preparation and disclosure; then `Property` goes. Steps 1 to 4 are useful if the rest never comes.

## 13. The three weakest points left
1. **Sense is still outside, and the net has holes one can name.** Seconds → milliseconds, and a forgotten rename between equal shapes, plan without a gap. Witnesses see only what the samples of a kind touch: a change between two samples is invisible. A secret is bound to its place, not to its **neighbours**: whoever may edit the `url` beside a held token sends the token elsewhere; the same holds for a row whose other fields are changed.
2. **It is large, and the largest file is the hardest.** `plan.rs` has 1 774 lines, `audit` is a second judge of 732 lines that a random test, not a proof, keeps honest (the test found four faults that I had not seen in round 1). `seal` is a wildcard over shapes: a new shape that hides a secret and is forgotten there shows it, and rustc is silent.
3. **The past has to be carried.** A document without its form is an outline. Runs are safe with a pack (nine times the size of a small document), but a store needs its forms, a collector that is not written, backups that take both, and old revisions of strangers' checks as code for as long as a stored form names them. If the plugin is gone, its documents open, say `cannot_check`, and never run.
