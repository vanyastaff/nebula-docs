# C, final: frozen form and plan

Prototype: `prototypes/C3/` (`core`, `derive`, a stranger's crate `acme`, `demo`, `mistakes`, `cost`). C2 is untouched. Everything runs with `RUSTUP_TOOLCHAIN=1.101.0`, offline, in `C3`. Marks: **run** = a test that is named, **compiled**, **paper**, **lost**.

## 1. The idea in five sentences
1. A **form** is an immutable document without texts for people, and its name is the hash of its content; a Rust type is the source of today's form, sealed files in the repo are the source of every older one.
2. A stored value **names its form**, so it is always read by the document it was written under and never by today's type.
3. `check(form, doc)` is the only way from a document to the code, and what comes back when it is wrong is a sealed draft with everything that is wrong.
4. `plan(from, to)` is the **one** operation between two forms (new release, way back, output into input), and no gap means: every right document of the one is right under the other and says the same.
5. What people read (label, help, order, widget, language) is a second document by address, so a new word never makes a new form.

## 2. What the verdict demanded
`cargo test -p demo --test repairs` (15 tests; each behaviour was wrong or impossible in C2).

| | what is true now | test | state |
|---|---|---|---|
| H1 | `""` for an owed text or secret is `required`, also in an alternative and in `set` of a patch; `#[ask(empty)]` allows it. Rows of a list and optional answers may be `""`, as in main. `plan` says `empty_is_no_answer` | `h1_empty_is_no_answer_in_the_nine_forms` (22 places of nine forms), `h1_what_may_be_left_out…` | done |
| H2 | three states: anything · `fixed` = data, no program · `by_hand` = nothing. `sql` takes a `reference` and waits, refuses an `expression`; `plan` names both steps | `h2_three_states_of_from_outside` | done |
| H3 | one kind, two spellings: `"https://…"` or `{"$type":"file","name","data"}` up to 512 KiB. The size is measured, a stated one that differs is `file_size_lies`; first bytes are compared as in main; a link is `maybe` until `fetched(form, doc, get)` has the bytes | `h3_a_file_as_link_and_inline`, `rich: a_file_is_judged…` | done; I tell one finding for a file, main tells size and content together |
| H7 | `Option<bool>`, `Option<Enum>`, `Option<u32> > 5` decide; no answer = the condition does not hold | `h7_optional_answers_decide` | done |
| H8 | `within` reaches into `Option<Struct>` and `Option<Vec<Struct>>`: left out, `{}`, filled | `h8_conditions_reach_into…` | done; a second `Option` further below is an error of rustc |
| 5 | a rule answers yes, no, or **waits**; `must(cond)` beside `when(cond)`; `at_least_one`, `at_most_one`, `<` `<=` `>` `>=`; the finding stands at `/format`; `core.datetime` loses nothing | `h6_owed_under_a_condition…`, `h12_rules_that_count_and_wait`, `no_refusal_before_the_answer_is_known` | done |
| 6 | `Changed::over` goes through `check`; `Changed` over a computed enum; `null` in open lists; limits on rows and on what a patch sets; the key of a dictionary is part of the place of a secret | `r10_…`, `r5_…`, `h5_…`, `h9_…`, `a_secret_belongs_to_its_key…` | done |

**From B, as ordered.** Three answers (`Stop::Waits`, `Stop::Unnamed`): a kind that decides too early is a fault of the form, one that reads a field it does not name is an error of the check (`q3.rs`). `rule(given_for(token, url))` and `advise(form)`, which names a secret beside an address without it. `Changed::onto(&stored)` returns a draft. `forms/*.cases.json` with `assert_admitted` for the nine forms (`vectors.rs`). A place is walked once per shape while alternatives are open (depth 12 to 20: refused after about 0.3 s before, now an answer in 3 to 6 ms, `work_has_a_bound`). `Vault::sweep(kept)` and `revoke(id)` (`attack.rs`).

**R4, plainly.** A held token stands beside a `url`. Who may edit the `url` can send the token elsewhere, **unless the author wrote `given_for`**. The core does not refuse the form without it; `advise` tells the author, and nothing makes him listen. With the word, a changed `url` means: type the token again.

## 3. The contract
Every type has one task. Left: what it is for; right: what comes out.
```rust
// ---- documents
pub struct Form;                       // what may be answered            -> id(), to_json(), places, reach(path)
pub struct Node { shape: Shape, checks: Vec<Check>, outside: Outside, empty: bool, rest: bool }
pub enum  Shape { Text, Int, Number, Bool, Open, Secret, Cells, Use(String), Choice(Vec<String>), List(At), Map(At), Record(Vec<Slot>), OneOf(Vec<Arm>) }
pub enum  Outside { Anything, Data /* no program */, Nothing }
pub struct Slot { key: String, shape: At, absent: Absent, when: Option<Cond> }              // `when`: is it asked?
pub enum  Absent { Must, MustWhen(Cond), Nothing, Means(Value), Unasked }                   // `absent`: what is silence?
pub enum  Cond { Is(Read, Vec<Value>), Order(Read, Than, Value), Matches(Read, String), Given(Read), Not(..), All(..), Any(..), Lost }
pub struct Check { id: String, rev: u32, args: Value }                                      // limit, format or rule: one thing
pub type  Look = BTreeMap<String, Entry>;                                                   // what people read, by address
pub struct Stored { form: String, data: Value, sources: Vec<Placed>, kept: Vec<Kept> }      // what the database holds; no secret in it
// ---- one document
pub fn check(&Form, &Kinds, Tree) -> Result<Valid, Refused>;       // Refused = { draft: Sealed, report }: storable, shows no secret
pub fn settle(&Form, &Kinds, &Valid, &results, late) -> Result<Ready, Refused>;             // the expressions have answers now
impl Ready { pub fn take<T: Rooted>(self) -> Result<T, Broken>; }                           // the only way to the code
// ---- two forms
pub fn plan(&Kinds, from: &Form, to: &Form, &Moves, Goal) -> Plan;                          // -> gaps with a Harm: Breaks | Meaning | Computed
impl Plan { pub fn apply(&self, &Kinds, Tree, kept) -> Result<(Tree, Vec<Kept>), String>; pub fn late(..) }
pub fn preflight<T: Rooted>(&Kinds) -> Vec<(FormId, Gap)>;                                  // today against every release
pub fn assert_admitted<T: Rooted>(&Kinds, cases: &Path);                                    // the one test of a form
// ---- the store
impl Shelf { put, chain, take_in, plan, needed(&doc), pack(&doc), pack_for(&doc, reader) }  // forms and moves by name
pub fn save(..) -> Result<Saved, NotSaved>;  pub fn open(..) -> Result<Tree, Vec<String>>;  pub fn upgrade(..) -> Result<Moved, String>;
impl Vault { lock, sweep(&[&Stored]), revoke(id) }                                    // id -> secret, bound to form, address, neighbours
// ---- what a type or a stranger adds
pub trait Ask { const TY: Ty; const ABSENT: Absence; fn take(Option<Tree>) -> Result<Self, Broken>; fn tree(&self) -> Tree; }
pub trait Rooted: Ask { const ID: &'static str; fn edition() -> &'static Edition; fn chain() -> &'static [Edition]; }
pub trait Decides: Ask { type Plain: Ask; }                                                 // may stand in a condition
pub trait Kind {                                                                            // no method has a body: a forgotten one is E0046
    fn id(&self) -> &'static str;  fn rev(&self) -> u32;
    fn accepts(&self, args: &Value, on: &On) -> Result<(), String>;                         // may it stand here?
    fn check(&self, args: &Value, look: &Sees) -> Result<(), Stop>;                         // Stop::{Wrong(Fault), Perhaps(Fault), Waits, Unnamed}
    fn compare(&self, old: &Value, new: &Value) -> Fit;  fn json_schema(&self, args: &Value) -> Say;
    fn rank(&self, v: &Value) -> Option<Rank>;  fn samples(&self) -> Vec<Value>; }          // order; sealed witnesses
pub trait Load { const ID: &'static str; type Needs: Needs; fn load(&self, Self::Needs, &Query, &Live) -> Result<Loaded, LoadFail>; }
```

## 4. Six forms as an author writes them
All of it compiles there (here `..` and a comment shorten 4, and other derives are left out): `demo/src/lib.rs` (`t1`), `nine.rs`, `rich.rs` (`contact`), `tests/q2.rs` (`Send`).
```rust
// 1. http.request
#[derive(Form)] #[form(id = "http.request", sealed = "forms/http.request.json")]
pub struct RequestInput {
    #[ask(absent = Method::Get)]                                 pub method: Method,
    /// Starts with / and is added to the base URL of the resource.
    #[ask(example = "/orders/42")]                               pub path: String,
    #[ask(look = key_value)]                                     pub query: Vec<Parameter>,
    #[ask(look = key_value, unique_by = name)]                   pub headers: Vec<Parameter>,
    #[ask(absent = Body::None)]                                  pub body: Body,          // an enum with fields: one alternative
    #[ask(example = "order-42")]                                 pub idempotency_key: Option<String>,
    #[ask(label = "Return refusals", absent = false)]            pub accept_rejections: bool,
    #[ask(label = "Attempts", absent = 3, limit = 1..=10)]       pub max_attempts: u32 }
// 2. core.datetime: nothing of main's meaning is lost, and the JSON is main's
#[derive(Form)] #[form(id = "core.datetime", unreleased)]
pub struct DateTimeInput {
    pub data: Option<Object>,
    #[ask(label = "Operation")]                                                                        pub op: Op,
    #[ask(when(op != Op::Diff), must)]                                                                 pub input: Option<String>,
    #[ask(when(op == Op::Format || op == Op::Parse), must(op == Op::Format), empty)]                   pub format: Option<String>,
    #[ask(label = "UTC offset, seconds", when(op == Op::Format))]                                      pub tz_offset_seconds: Option<i32>,
    #[ask(limit = 0..=9223372036854775807, when(op == Op::Add || op == Op::Subtract), must)]           pub amount: Option<i64>,
    #[ask(when(op == Op::Add || op == Op::Subtract || op == Op::Diff), must)]                          pub unit: Option<Unit>,
    #[ask(when(op == Op::Diff), must)]                                                                 pub from: Option<String>,
    #[ask(when(op == Op::Diff), must)]                                                                 pub to: Option<String> }
// 3. postgres config
#[derive(Form)] #[form(id = "postgres.database", unreleased)]
pub struct DatabaseConfig {
    #[ask(label = "Host", example = "db.example.com", matches = r"^[^\s/@?#]+$")]                      pub host: String,
    #[ask(label = "Port", absent = 5432, limit = 1..=65535)]                                           pub port: u16,
    #[ask(label = "Database", example = "orders", length = 1..=63)]                                    pub database: String,
    #[ask(label = "TLS", absent = TlsMode::Verify)]                                                    pub tls: TlsMode,
    #[ask(label = "Extra root certificates (PEM)", look = textarea)]                                   pub extra_root_certificates_pem: Vec<String>,
    #[ask(label = "Statement timeout (ms)", absent = 30_000, limit = 1..=240_000)]                     pub statement_timeout_ms: u64,
    #[ask(label = "Max result bytes", absent = 1_048_576)]                                             pub max_result_bytes: u64 }
// 4. oauth2 login: the choice of the flow is the enum itself, also as the whole input
#[derive(Form)] pub struct OAuth2Client { #[ask(label = "Client ID", length = 0..=4096)] pub client_id: String, pub client_secret: Secret }
#[derive(Form)] #[form(id = "oauth2", unreleased)]
pub enum OAuth2Properties {
    AuthorizationCode { client: OAuth2Client, #[ask(length = 0..=8192, matches = "^https?://")] auth_url: String, /* token_url, redirect_uri alike */ .. },
    ClientCredentials { client: OAuth2Client, #[ask(length = 0..=8192, matches = "^https?://")] token_url: String, scopes: Vec<String>, auth_style: AuthStyle } }
// 5. an update form: one struct for create, change and output
#[derive(Form)] #[form(id = "crm.contact", unreleased)]
pub struct Contact { #[ask(label = "Name")] pub name: String, pub phone: Option<String>, #[ask(absent = 1, limit = 1..=5)] pub stars: u32, pub token: Secret }
#[derive(Form)] #[form(id = "crm.contact.update", unreleased)]
pub struct Update { pub id: u64, pub change: Changed<Contact> }     // per field keep | set | clear; `.over(&old, &kinds)` is checked as a whole
// 6. a list whose rows have conditions
#[derive(Form)] pub struct Recip { kind: String, #[ask(when(kind == "email".to_owned()), must)] address: Option<String> }
#[derive(Form)] #[form(id = "send", unreleased)] pub struct Send { to: Vec<Recip> }        // -> "/to/1/address required"
```
**Words.** On a field: presence `absent`, `start`, `when`, `must`, `must(..)`, `empty`; limits `limit`, `length`, `matches`, `format`, `max_bytes`, `accept`, `max_size`, `unique_by`, `check`, `each(..)`; from outside `fixed`, `by_hand`; look `label`, `help`, `example`, `group`, `look`, `loads`; structure `key`, `flat`, `rest`, `case`, `within`, `later`; release `was`, `follow`, `breaks`. That is **33** (27 in round 2). Day one needs about eight.

## 5. From the editor to the code
1. The editor gets four documents: form, look, stored document, report. It sends `{form, data, sources}`; a source (expression, reference, component, held secret) stands beside the data at an address, so nothing in the data is ever taken for a program.
2. `Tree::read` puts each source at its empty place. A second source there, `00` or `+1` as a row, `~2`, or an unknown word in a source is refused.
3. `check` first seals whatever can be a secret, then walks once: is it asked → is it there → its kind → its limits → the rules. All that is wrong is told at once; what waits is told with its reason; what does not apply stands **aside**, is kept and never reaches the code.
4. `save` puts secrets into the vault, bound to form, address (with the key of a dictionary) and the neighbours of `given_for`. Old mistakes of a stored document are warnings, new ones are errors.
5. `open` fetches the secrets, `settle` puts the results in and checks again, `Ready::take` gives the type. **The code sees no `Value` that nobody has checked.**

*Laws, tried on random forms* (`cargo test -p nebula-form`): 29 999 forms with 299 990 spoiled documents: the code never gets what a second judge calls forbidden; no draft shows a secret; **576 465** times a right answer was replaced by an expression: never refused early, and the same value after `settle`. 32 607 changes through `Changed`: nothing wrong passes, nothing else moves. The random forms have `must(..)`, `empty`, `<`, the three counting rules and `null` in open values.

## 6. A form over the years
The author changes the type; `sealed = ".."` lets rustc compare it with the last release: a renamed field, a new question without a word, a tighter limit, another kind, a secret made plain are errors that name the missing word (`mistakes/`, 32 programs that must not compile). What needs conditions or strangers' limits is seen by `preflight` in the author's test, not by rustc.
- A stored document moves when it is opened: `upgrade`. What silence meant is written down first, so a new default never reaches an old node; `follow` says the opposite.
- What has no place any more is `kept` with the form it belongs to and comes back on the way back. **New, found by q1:** a value that counted and is only no longer *asked* was kept but not put back; the old build then ran with a default. Now a note says that it counted, and an untouched one counts again (mutant 13).
- An old build reads a newer document from a **pack** (`pack_for(doc, reader)`): the document, the forms and moves on the way to his. A form is trusted by its hash; **the moves in a pack are not hashed**, so a pack is only as good as its sender.
- Law of `plan`: 171 222 documents over one release and 102 154 over two: no gap means right, the same, nothing lost, and back again. 14 and 44 of them lie although nobody could tell: a forgotten rename between two equal shapes.

## 7. The numbers of the three questions
**q1** `cargo test -p demo --test q1 -- --nocapture`. The second release of `core.datetime` (`demo/src/q1.rs`): `format` owed for `parse` too, `tz_offset_seconds` moved from `format` to `parse`, `input` renamed, a silent `unit` is hours instead of days. (`v1` is main's form with two defaults added, so that one can change.)

| | |
|---|---|
| lines the author touches | 5 |
| forgotten words named by rustc | **1 of 3** (the rename, a25). The new duty and the moved question are named by `preflight`, that is by the author's test. The changed default needs no word |
| 200 stored nodes, 67 of them with an expression | 120 give the code the same · 70 differ at a place that the plan had named (the offset) · 10 `parse` nodes without a `format`: a person is asked |
| other meaning in silence | **0** |
| 800 turns, old and new build, the old one knows only its own form and the pack | texts lost **0** · back in the old build with the same meaning **200 of 200** |

**q2** `cargo test -p demo --test q2 -- --nocapture`. The 48 rows of `attack-main.md` §2: **S 37 · D 3 · W 0 · I 8** (round 2: 17 / 3 / 5 / 23). A row that does not behave as its letter says fails the test.
- D: `null` for a patch keeps (16); an absent list is `[]` unless `length = 1..` (31); a wrong kind that does not apply stands aside and is told (33).
- I: own message on a rule (12; `at_most_one` itself is there), select with own values (27), alias (35, 36), `emit_as` (37), "must be an expression" (40), transformers (42), external tagging (48).
- The 29 hostile documents: no panic, no secret shown, 21 refused before the run, 1 in the run, 7 run as they say (`tests/hostile.txt`).
- The judge's referee in Python on seven fresh seeds, 10 497 pairs, about 63 000 documents, after I taught it that `""` is no answer: **0** hits of the law of `plan`; 15 to 28 other verdicts per seed, and those that I read are one class: a required record that is **left out** is right here when nothing in it is owed (read as `{}`), and the referee and main say `required`; for the same reason `null` as the whole document is `{}`. That is a D that the 48 rows do not have.

**q3** `sh cost/q3.sh` (parts: `forms`, `time`, `shape`) and `cargo test -p demo --test q3`.

| 300 forms, 8 fields, two released editions, debug, `-j2`, two runs of three rounds, without one cold build of 12.9 s for `serde` | time | binary |
|---|---|---|
| empty structs | 0.1 s | 4.6 MB |
| `serde` derive, used | 7.0–8.0 s | 19 MB |
| C with the audit against the last edition | **7.7–9.3 s** | **54 MB** |

Sealed files: 300, together **1.35 MB** (4.5 KB a form after two releases, pretty JSON). It grows with every release that changes a form.

| adding … | files | rustc says | silent |
|---|---|---|---|
| a kind, a limit, a rule that waits, from another crate | **1**, none of the core; a rule is about 25 lines | a missing method E0046 | nothing about waiting: "too early" and "reads what it does not name" are found by the core |
| a base shape that can hold a secret (`Lazy(At)`) | **3** files of the core for `Shape`, more for a Rust type over it | **5** errors: `kids`, `is_secret`, the name, `seal`, JSON Schema | `check` answers `wrong_kind` and `plan` `other_kind` until somebody writes them [read, not run]. The secret can no longer slip through `seal`: in round 2 it did |

## 8. Coverage C1–C18
| | what | state |
|---|---|---|
| C1 | 13 base shapes, all else a name over one; file by link or inline | **run** `h3_…`, `rich.rs`; select with own values **lost**; notice **paper** |
| C2 | any root, `()`, scalar root; `mode`/`value` | **run** q2 rows 46, 47; external tagging **lost** |
| C3 | look by address, fallback, languages | **run** `rich.rs`; one look for all levels of a recursion |
| C4 | always / never / under a condition owed; `""`; aside | **run** `h1`, `h6`; "required list" only by `length = 1..` |
| C5 | is, order, matches, given, not, all, any, outer record, optional deciders, into `Option<Struct>` | **run** `h7`, `h8`; `contains`, names for conditions **paper** |
| C6 | ordered, unique_by, exactly / at least / at most one, given_for, three answers | **run** `h12`, `q3`; own message in place **paper** (one `impl Kind`) |
| C7 | range, length, pattern, 6 formats, max_bytes, duration, date, instant, decimal, file; on rows and patches | **run** `h9`, q2 rows 20–24 |
| C8 | `Patch`, `Changed`, `flat`, reserved names = the sealed file | **run** `r10`, `r5`, `rich.rs`; alias, `emit_as` **lost** |
| C9 | loaders with needs, search, pages, columns as a form | **run** `rich.rs`; cache **paper** |
| C10 | three states of from outside, covers what is below, reasons for waiting | **run** `h2`; "must be an expression" **lost** |
| C11 | Tree → Valid → Ready, one walk, bounded work | **run** `law_check`, `work_has_a_bound`; transformers **lost**, compiled expressions **paper** |
| C12 | sealed first, vault, place, neighbours, sweep, revoke | **run** `attack.rs`, `repairs`; keyed commitment of main **paper** |
| C13 | editor document, JSON Schema with the list of what it lost | **run** `trial.rs` |
| C14 | output into input: `plan(.., Connect)`, `reach` | **run** `plan.rs` |
| C15 | every stored form, both directions, expressions, packs | **run** `law`, `q1` |
| C16 | 32 mistakes in rustc, `freeze`, `preflight`, `assert_admitted` | **run** `mistakes/run.sh`, `vectors.rs` |
| C17 | all at once, path, code, params, two languages, warnings on save | **run** `rich.rs`, `attack.rs` |
| C18 | `Draft` and derive give one document | **run** `trial.rs`; converter from main's wire form **paper** |

*All tests at the end:* **87 green, 0 red**: `cargo test -p nebula-form` 6 (71 s), `cargo test -p demo` 81 (attack 20, plan 11, rich 11, trial 15, repairs 15, q1 2, q2 2, q3 1, vectors 2, the judge's `port_forms` 2). Two of them print a panic: they want it. `sh mistakes/run.sh`: 32 programs do not compile, 1 does. `sh mutants.sh N`: 15 broken contracts, **14 caught, 1 survives** (no. 6, a condition reads `5.0` unprepared). I read that one as harmless, since conditions compare numbers by value; no test proves it.

## 9. What cannot be done, and never will
- **Sense under an equal shape.** Seconds that become milliseconds, a rename that nobody wrote down between two texts: the content is the same, so no plan sees it. The words exist (`rev`, `era`, `was`); nothing can ask for them.
- **A value without its form.** It is an outline of places, not an answer. A backup without the table of forms is worth little; that is the price of sentence 2.
- **What is behind a link** before it is fetched, and what an expression gives before the run. The check says `maybe` and `waiting`; it does not guess.
- **A stranger's code.** Witnesses compare what a kind says about its samples; a change between two samples is not seen, and a removed plugin leaves documents that open and never run (`cannot_check`).
- **A secret at a place that may show it.** No word of an author makes a secret readable again.

*Missing, not impossible:* the eight I rows; `within(.. must(..))`; `within` into `Patch<Struct>`; a rule on one alternative of a computed enum other than `ordered` and `at_most_one` (refused as a fault); an order of a stranger's kind as decider of a computed enum (an error in `take`); the collector of forms; a client in TypeScript; `Use` by ability.

## 10. The way from main
Each step is a pull request that leaves main green and is worth it alone.

| | what comes | what is deleted | better on that day |
|---|---|---|---|
| 1 | the laws of `law_check` and the 48 rows as tests against today's validation, with the vectors | duplicated table tests of validation | today's holes are known, and every later step has a judge |
| 2 | `form_id()` over today's canonical bytes without label, help, widget; table `forms(id, bytes)`, written at each save | nothing | "which form was this written under" has an answer; the clock of the past starts |
| 3 | stored nodes, resources and credentials name their form | `form_version` as a guess of the past | a document of last year is read as last year |
| 4 | `plan` over today's `Property`, read only, for the successor check and for connections | `schema/src/compat/` once both agree on its tests | one verdict for upgrade and connection, with a named harm |
| 5 | sealed files, `audit`, `preflight` in `dev:check` | hand written upgrade steps that only rename or fill | a forgotten rename is an error in the author's editor |
| 6 | the vault binds form, address, key and `given_for` | ids of secrets that stand anywhere | a copied id opens nothing |
| 7 | the look leaves the form; the editor reads two documents | label, help, group, widget inside of `Property` | a corrected label is no new form; translations |
| 8 | the derive emits one table, `Property` is built from it; plugins move one by one | the builders in `derive`, `HasSchema` by hand | six forms as in section 4, limits and defaults checked by rustc |
| 9 | `check` replaces validation, preparation and disclosure | `Property`, `validated/`, the export budget | one walk, one report, conditions and code see one value |

Steps 1 to 5 stay useful if the rest never comes. Before step 9 the eight missing words must be there or be given up by name, since main has them.

## 11. `Property::Use` (#1299) and `Component`
- `Property::Use` is right as it is, and C has the same idea: the choice of a component is a **source**, not data, so neither JSON nor an expression can make one (q2, hostile "result: a use"). `Shape::Use` is its place, `From::Use { id, of }` its `ComponentRef`.
- Main says more: `UseTarget::Ability { key, version }` beside `Component { key }`. C's `Shape::Use(String)` holds only the key of a type. It has to take `UseTarget` unchanged: one variant of `Shape`, one line in `plan` (another version is another ability). **Paper.**
- `Component` in C is a trait with a `KEY` and the type of its live connection, only so that `Use<Postgres>` and a loader's needs are typed. It should *be* main's component trait and not a second one. The input of a component is `Rooted`: its `ID`, today's edition, its past.
- `given_for(token, db)` works with a `Use` as neighbour: another component, another token.

## 12. The three weakest points
1. **It is large.** Core and derive have 11 776 lines without their tests (9 971 in round 2), `plan.rs` alone 1 988, and `audit` is still a second judge beside `plan` that a random test keeps honest (41 818 pairs that `audit` decided) and nothing proves. q1 found a loss in `plan` after two rounds of attacks; I do not claim that it was the last.
2. **rustc names only a part of a release.** Conditions, `must(..)`, `empty` and strangers' limits are seen by `preflight`: whoever does not run his own test ships them. And 33 words on a field are many, although a form of eight fields uses three or four.
3. **The past has to be carried**: 4.5 KB per form and two releases in the repo, a table of forms that no backup may forget, moves in packs that nobody can verify, a collector that is not written. Main carries less, and forgets.
