# years: three architectures for data that must open in 2031

My seat: a workflow saved in 2026, 400 plugins with 30 releases each, two builds side by side in every deploy. What fails today:
a node says only *which semver of the action* its form had (`form_version`, `crates/workflow/src/node.rs:39-48`); the form of that version is in no build and no table,
so a wrong old path "shows only when a node is moved" (`crates/action/src/upgrade.rs`, doc of `ActionUpgrade`), an absent value has no meaning (P3), and nobody notices a renamed Rust field (P5).

| | what the schema **is** | the one source of truth | what a stored value says about itself |
|---|---|---|---|
| 1 Permanent questions | an append-only dictionary of questions; the form is a throw-away sheet over it | the dictionary (`questions.lock` + type) | nothing: its keys are for ever |
| 2 Frozen form and plan | an immutable document named by its content | the document; a Rust type is one producer of it | the name of the form it was answered under |
| 3 Ledger | the history of edits; the present is its last line | the ledger, and rustc proves the type equals its end | a small revision number |

Compiled (rustc 1.101.0, edition 2024): the core trick of each idea, in `prototypes/years/`. **Not** compiled: any derive (what it emits is written by hand in `ledger.rs`), the author's code below, loaders, the editor.

## 0. The pen: the author's surface, the same in all three ideas
Judge it as part of each idea. Each idea adds a few words to it, shown in its own section.
- The derive owns the wire; there is no `serde` derive beside it. `T` must be answered, `Option<T>` may be absent, `absent = 3` says what absence **means** and *the code gets it*: `max_attempts: u32`, no `Option`, no `unwrap_or`. `Vec<T>` is `[]` when absent.
- A default is two facts. `absent = 3`: the meaning of "not answered", part of the stored contract. `start = 5`: what the editor writes, visibly, into a *new* node, part of the look. Mixing both is the reason why S3 has no good answer in n8n, Home Assistant and main.
- A limit is one of two things. `limit = 1..=10`: a promise to the code, checked before every run. `advise = 1..=5`: for the person; new and changed answers only (ratchet: stored-config.md, Kubernetes Q8).
- Alternatives are enums, stored as `{"mode": .., "value": ..}` as today. Conditions are main's language (C5), written on typed field handles (rust-crates.md §8: `field!(Conf, port).eq(443)` compiles on stable) and lowered to data.
- Secrets, needs, files, time are Rust types (`Secret`, `Use<Postgres>`, `File`, `Timestamp`), never flags.

```rust
#[derive(Schema)] #[schema(form = "http.request")]                       // T1
pub struct RequestInput {
    #[ask(absent = Method::Get)]                pub method: Method,
    /// Starts with / and is added to the base URL of the resource.
    #[ask(example = "/orders/42")]              pub path: String,
    #[ask(look = KeyValue)]                     pub query: Vec<Parameter>,
    #[ask(look = KeyValue, unique_by = name)]   pub headers: Vec<Parameter>,
    #[ask(absent = Body::None)]                 pub body: Body,
    #[ask(example = "order-42")]                pub idempotency_key: Option<String>,
    #[ask(absent = false)]                      pub accept_rejections: bool,
    #[ask(absent = 3, limit = 1..=10)]          pub max_attempts: u32,
}
#[derive(Schema)] pub enum Body { None, Json { json: Json }, Form { #[ask(look = KeyValue)] fields: Vec<Parameter> },
    Text { #[ask(look = TextArea)] text: String, #[ask(absent = "text/plain; charset=utf-8")] content_type: String } }

#[derive(Schema)] pub enum Auth {                                        // T3: exactly one; secrets are types
    None, Basic { user: String, password: Secret }, Bearer { token: Secret }, Header { name: String, value: Secret },
    Query { name: String, value: Secret }, Digest { user: String, password: Secret },
    Hmac { key: Secret, #[ask(absent = Hash::Sha256)] hash: Hash }, ClientCert { cert: String, #[ask(look = TextArea)] key: Secret } }

#[derive(Schema)] pub struct Chat {                                      // T4: the outer record sets conditions on the inner one
    #[ask(options = Models)] pub model: String,  pub messages: Vec<Message>,  pub tools: Vec<Tool>,
    #[ask(within(effort.when(model.matches("^o[0-9]")), temperature.when(not(model.matches("^o[0-9]")))))] pub options: Options,
    #[ask(absent = Answer::Text)] pub answer: Answer }
#[derive(Schema)] pub struct Options { effort: Option<Effort>, #[ask(limit = 0.0..=2.0)] temperature: Option<f64>, max_tokens: Option<u32> }
#[derive(Schema)] pub enum Answer { Text, Json { schema: Json } }

#[derive(Schema)] pub enum Filter {                                      // T7: a type reaches itself through a fn pointer
    All { of: Vec<Filter> }, Any { of: Vec<Filter> }, Not { of: Box<Filter> }, Test { column: String, op: Op, value: Json } }

#[derive(Schema)] #[schema(ordered(min, max))] pub struct Pool {         // T10: the code gets real numbers
    #[ask(absent = 0)] min: u32,  #[ask(absent = 10, start = 20)] max: u32,  #[ask(absent = Duration::from_secs(30))] acquire: Duration }

let form = Form::new("Refund above limit")                               // T13: made at run time
    .ask(Ask::choice("decision", ["approve", "refuse"]).required())
    .ask(Ask::text("reason").when(answer("decision").eq("refuse")).required()).freeze()?;
```
One line each: **T2** `db: Use<Postgres>`, `sql: Sql` (type forbids expressions), `args: Vec<Json>`. **T5** `Patch<T>` + `at_least_one`. **T6** `options = Sheets(login, spreadsheet)`, `row: Columns<..>` = main's `FieldSource`.
**T8** `BTreeMap<String, T>` and a root that is not a record are shapes. **T9** `enum When { Every{..}, Cron{..}, Dates{..} }` + `rule`. **T11** a `Secret` reads back as "given". **T12** `Timestamp`, `Decimal`, `ordered`, `unique_by`, rows with conditions.
**T14** `#[ask(open)] rest: Json`. **T15** export = shape + limits minus pinned, secret and need questions, plus the list of rules it could not say.

---
## 1. Permanent questions
**Claim: a question is asked once and for ever. A schema only grows; a question that would change its meaning is a new question that says how to derive its answer from the old one. So stored data has no version and there is no upgrade.**
From: protobuf field numbers and `reserved` (stored-config.md §3 Q8), Smithy's `addedDefault` (§4 Q8), names of a "sheet" apart from meaning (config-languages.md, table row Pkl). Not in any rival read: (a) the split `absent`/`start`;
(b) a derived answer computed *when read*, thus also behind an expression; (c) the **echo**, which lets two builds write the same record in turns without a clock or a version.

Where things live: the **dictionary** owns key, shape, meaning of absence, derivation. The **sheet** (today's release) owns label, group, order, look, `start`, conditions, limits, rules. The **data** owns answers, flat per record: a layout group is not in the address.

```rust
pub trait Form: Sized { const DICT: Dict; const SHEET: Sheet; fn take(a: &mut Answers<'_>) -> Result<Self, Faults>; }
pub struct Dict  { pub form: &'static str, pub questions: &'static [Question], pub closed: &'static [&'static str] }
pub struct Question { pub key: &'static str, pub shape: Shape, pub absent: Absent, pub from: Option<Derive> }
pub enum  Absent { MustAnswer, Nothing, Means(Lit) }
pub enum  Shape { Text, Int(Bits), Number, Bool, Choice(&'static [&'static str]), List(&'static Shape), Rows(fn() -> Dict),
                  OneOf(fn() -> &'static [Arm]), Open, Secret, Need(Target), Kind(&'static Kind) }
pub enum  Derive { Same(&'static str), Table(&'static str, &'static [(Lit, Lit)]) }   // data, so the editor can show it
pub struct Sheet { pub places: &'static [Place], pub rules: &'static [Rule] }
pub struct Place { pub key: &'static str, pub label: &'static str, pub help: &'static str, pub group: Option<&'static str>,
                   pub look: Look, pub start: Option<Lit>, pub when: Option<Cond>, pub limits: &'static [Limit] }
pub struct Kind  { pub id: &'static str, pub over: Shape, pub check: fn(&Args, &Value) -> Result<(), Fault>, pub args: Args }
```
The derive reads and tracks `questions.lock` in the plugin crate (tool-written, append-only, published with the crate). For `RequestInput` after a change it emits:
```rust
impl Form for RequestInput {
    const DICT: Dict = Dict { form: "http.request", closed: &[], questions: &[
        Question { key: "path", shape: <String as Ask>::SHAPE, absent: MustAnswer, from: None },
        Question { key: "on_refusal", shape: Shape::Choice(&["fail", "pass"]), absent: Means(Lit::Str("fail")),
                   from: Some(Table("accept_rejections", &[(Lit::Bool(false), Lit::Str("fail")), (Lit::Bool(true), Lit::Str("pass"))])) }, /* 6 more */ ] };
    const SHEET: Sheet = /* one `Place` per question */;
    fn take(a: &mut Answers<'_>) -> Result<Self, Faults> { Ok(Self { path: a.take("path")?, on_refusal: a.take("on_refusal")?, /* .. */ }) }
}
const _: () = { widens(LOCK, &RequestInput::DICT) };   // a key gone, a narrower shape or another `absent` stops the build
```
What the author adds to the pen, for the changes of S1:
```rust
#[ask(key = "max_attempts", absent = 3, start = 5, limit = 1..=10)]  pub attempts: u32,          // renamed in Rust and on the form; data untouched
#[ask(group)]                                                        pub message: Message,        // `subject` moved into a group: layout only
#[ask(absent = Refusal::Fail, from(accept_rejections: false = Fail, true = Pass))]  pub on_refusal: Refusal,
```
- **T1, T3, T4, T10**: exactly the pen on day one. **T4**: `options` with `#[ask(group)]` is flat; without it, it is a record with its own dictionary. **T7**: `Rows(fn() -> Dict)` points back; one dictionary, not one per depth.
- **T13**: `freeze()` makes a `Dict` + `Sheet` as data, stored with the question to the person; three weeks later the answer is read by *that* dictionary. This is the weakest fit: a form that lives once gains nothing from permanence.

Stored (2026 answer, then opened and saved by the build of 2031), and the document for the editor (one entry):
```json
{"data": {"path": "/orders", "accept_rejections": true, "on_refusal": "pass"}, "sources": []}
{"ask": "on_refusal", "shape": {"choice": ["fail", "pass"]}, "absent": "fail", "from": {"accept_rejections": [[false, "fail"], [true, "pass"]]},
 "place": {"label": "On refusal", "group": "Delivery", "look": {"id": "radio", "else": "select"}, "limits": []}}
```
**The trick, compiled** (`frozen/src/bin/slots.rs`). A new build always writes the pair so that both halves agree. So a pair that does *not* agree was last touched by an older build, and the old half wins:
```text
stored in 2026       {"accept_rejections":true}
  old: accept_rejections=true  not asked here: []
  new: on_refusal="pass"  not asked here: []
new build saves fail {"accept_rejections":false,"on_refusal":"fail"}
  old: accept_rejections=false  not asked here: ["on_refusal"]
  new: on_refusal="fail"  not asked here: []
old build saves true {"accept_rejections":true,"on_refusal":"fail"}
  old: accept_rejections=true  not asked here: ["on_refusal"]
  new: on_refusal="pass"  not asked here: []
```
Not compiled: `take`, the lock file, sources in an echo (planned: the same source plus a value table).

- **S1** Rename and group: no data moves. Flag to union: a derivation; if the old answer is an expression, it is computed first and the table is applied to its result (main leaves it, `KeepReason::Computed`). A list row is a dictionary of its own. A trigger, resource or credential needs nothing special. A mistyped old key: rustc, because the lock lists all keys ever asked.
- **S2** A limit is in the sheet: the 200 nodes load, unrelated edits pass (unchanged answer = warning), activation refuses with the place; `advise` breaks nobody.
- **S3** Cannot happen: another `absent` stops the build ("this is a new question"), and `start = 5` reaches new nodes only, written down in them.
- **S7** (my seat's own case) An older build keeps a key it does not know, never drops it, and refuses to *run* the node unless an echo covers that key: "needs a newer build".
- **S5** `on_refusal` pending: dependent questions are shown with "depends on a value of the run"; before the run the check says *pending*, after it the condition and the affected answers are checked again.
- **S8** `Kind` over a base shape, `look` with a fallback id, both in the plugin crate; an old client draws the base, the server runs `check`.
- **S14** The answer stays in `data`, is not sent to the code, and the report says `kept, not asked`; when the condition returns, it is back.
- **S16** The key vanishes from the type while the lock has it: build error with the two ways out, `key = "old"` or `closed(old)`. A renamed enum variant is a `Choice` that lost an entry: same error.
- **S18** A new `Kind` is one constant. A new base `Shape` is an arm in each of about five exhaustive matches (check, take, form, JSON Schema, comparison), no wildcard arms allowed.

Rows. Better: C8 (`reserved` cannot be forgotten), C10 (derivation behind an expression), C13 (label is not contract), C15 (all stored forms; no steps), C16. Same: C1, C3–C7, C9, C11, C12, C14, C17, C18. Lost: external/adjacent choice of tagging in C2 (one wire is enough and serde no longer owns it).
Versions: seven become two: the form language and `canonical_json_v1`. A *stored value* has none.
**Pain removed at the root: P5, P10, and the changed-default half of P3.**
Weak points: **(1)** A stored key is a birth name for ever. In 2031 the field "Attempts" is still `max_attempts` in data, in expressions and for a language model; 30 releases leave a sediment of closed questions, and echoes must be written until no older build can return.
**(2)** The echo needs a table that can be inverted, and it cannot see an old build *deleting* its half. A change that is no table (one text split in two) falls back to "unanswered, the old answer is shown beside it".

---
## 2. Frozen form and plan
**Claim: a schema is an immutable document named by its content; every stored value names the form it was answered under; that form is kept next to the data. Between two forms there is exactly one operation, `plan(from, to)`, and upgrade, rollback, compatibility of a connection, changed columns and changed defaults are all answers of it.**
From: phon, "if the plan cannot be built the schemas are incompatible" (rust-crates.md §1b), taxon's content id and `Semantic {name, args, representation}`, `storedVersions` of Kubernetes (stored-config.md §2 Q8), witness of lost values (`jsonschema`, config-languages.md §5 Q8b).
New: the *writer's* form gives meaning to what is **absent** in the data; one plan runs in **both** directions because the hints are part of the document; the same mechanism holds a run-time form (T13), loaded columns (S9) and an old release of a plugin.

Where things live: the **form document** owns shape, absence, limits, rules, conditions, hints `was`; its id is a hash of these. The **look** (labels, help, groups, widgets, languages) is a second document *for* a form id: a label can never change an id. The **Rust type** owns nothing: it produces a document and reads through a plan.
The precedent is in main: an activated plan already records the schemas of its components (`RecordedSchemaV1`, `crates/plugin/src/plan.rs`); here it records their ids.

```rust
pub struct Form { pub lang: u16, pub needs: Vec<KindId>, pub root: Shape, pub rules: Vec<Rule> }   // needs = "must understand"
pub enum  Shape { Text, Int(Bits), Number, Bool, Choice(Vec<Key>), List(Box<Shape>), Record(Vec<Ask>), OneOf(Vec<Arm>), Map(Box<Shape>),
                  Open, Secret, Need(Target), Def(DefId), Named { id: KindId, args: Value, over: Box<Shape> } }
pub struct Ask  { pub key: Key, pub shape: Shape, pub absent: Absent, pub when: Option<Cond>, pub limits: Vec<Limit>, pub was: Vec<Was> }
pub struct Was  { pub at: ValuePath, pub table: Vec<(Value, Value)>, pub only: Option<FormId>, pub follow: bool }
pub struct Look { pub of: FormId, pub locale: Locale, pub entries: BTreeMap<ValuePath, Entry> }
impl Form { pub fn id(&self) -> FormId; }                       // BLAKE3 over canonical_json_v1

pub struct Stored { pub form: FormId, pub data: Value, pub sources: Vec<ValueSource> }
pub fn plan(from: &Form, to: &Form) -> Plan;                    // pure, cached by the pair of ids
pub struct Plan { pub moves: Vec<Move>, pub gaps: Vec<Gap> }    // a gap has a place, a reader who breaks, a witness value
pub enum  Move { Take { from: ValuePath, to: ValuePath, table: Vec<(Value, Value)> }, Pin { to: ValuePath, value: Value }, SetAside(ValuePath) }
pub trait Shelf { fn form(&self, id: &FormId) -> Option<Arc<Form>>; }   // Core has the trait, storage has the table

pub trait Schema: Sized { fn table() -> &'static Table; fn take(from: &mut Taker<'_>) -> Result<Self, Faults>; }
pub trait Kind: 'static { const ID: &'static str; type Args: Serialize + DeserializeOwned; const OVER: Base;
    fn check(args: &Self::Args, value: &Value) -> Result<(), Fault>;
    fn compare(old: &Self::Args, new: &Self::Args) -> Verdict; }        // the owner of a kind says what breaks
```
The derive emits one const table and one reader; the table becomes a `Form` once per process:
```rust
impl Schema for RequestInput {
    fn table() -> &'static Table { static T: Table = Table { key: "http.request", asks: &[
        Row::new("path", <String as Ask>::TY).example("/orders/42"),
        Row::new("attempts", <u32 as Ask>::TY).absent(|| json(5)).limit(1, 5).was("/max_attempts"), /* .. */ ], rules: &[] }; &T }
    fn take(t: &mut Taker<'_>) -> Result<Self, Faults> { Ok(Self { path: t.take("path")?, attempts: t.take("attempts")?, /* .. */ }) }
}
```
What the author adds to the pen, for S1 and S3:
```rust
#[ask(absent = 5, limit = 1..=10, was = "/max_attempts")]             pub attempts: u32,        // old nodes keep 3: their form says so
#[ask(absent = Refusal::Fail, was("/accept_rejections", false = Fail, true = Pass))]  pub on_refusal: Refusal,
pub struct Message { #[ask(was = "/subject")] title: String, .. }     // relative to the root of the old form; `*` = same row
```
- **T1, T3, T10**: the pen. **T4**: the condition is one entry of the document, on `/options/effort`. **T7**: `Def("filter")`; the id covers the whole cycle (taxon `identity.rs:7-12`), a plan remembers pairs of definitions, so it ends.
- **T13**: the best fit of all. `freeze()` *is* the general case: the approval keeps `form: f:9c..`; the answer is checked under it after any number of deploys, and an edited template has another id. **T6**: the columns seen at fill time are a small form too; `plan(seen, now)` answers S9 ("`Amount` is gone, `Total` is new").

Stored; the shelf keeps each form once (`forms(id, bytes)`), an exported workflow file carries the forms it uses:
```json
{"form": "f:401b4dc415a3451d", "data": {"path": "/orders", "accept_rejections": true}, "sources": []}
```
For the editor: form + look, e.g. `{"form": {"id": "f:85..", "needs": ["acme.iban"], "root": {"record": [{"key": "attempts", "shape": "int", "absent": 5, "limits": [{"range": [1, 5]}]}]}}, "look": {"/attempts": {"label": "Attempts", "group": "Delivery"}}}`.

**The trick, compiled** (`frozen/src/bin/frozen.rs`, serde_json from the cache; FNV stands in for BLAKE3; records, tables, defaults, one limit; no lists, unions, conditions). Neither form is a Rust type there:
```text
2026 = f:401b4dc415a3451d
2031 = f:85030d92353abb60
  Take { from: "/max_attempts", to: "/attempts", table: [] }
  Pin { to: "/attempts", value: Number(3) }
  Take { from: "/subject", to: "/message/title", table: [] }
  Take { from: "/accept_rejections", to: "/on_refusal", table: [(Bool(false), String("fail")), (Bool(true), String("pass"))] }
  gaps: [Limit { at: "/attempts", from: Some(10), to: 5 }]
2031 reads: {"data":{"attempts":3,"message":{"title":"hi"},"on_refusal":null,"path":"/orders"},"form":"f:85030d92353abb60",
  "sources":[{"kind":"expression","path":"/on_refusal","text":"$input.soft","then":[[false,"fail"],[true,"pass"]]}]}
old build, new data: []
  reads: {"data":{"accept_rejections":true,"max_attempts":2,"message":{},"path":"/a","subject":"x"},"sources":[]}
mistyped `was`: [NoAnswer("/attempts"), LeftOver("/max_attempts")]
edge: [Kind { at: "/id", was: "Int", now: "Text" }]
```
Three things to see. `attempts: 3` was never stored: the 2026 form says what absence meant. The expression moved and got `then`, a table over its future result. The old build read the new record with the hints of the *new* document (its empty group `message` is a wart to clean).

- **S1** As above, for every stored form: a node, a resource config, a trigger, a credential are `Stored`. A mistyped old path is a gap `LeftOver` against the released forms kept in the plugin's repo (`forms/*.json`, checked by the admission test), and again against the shelf: **not** a rustc error.
- **S2** Before a deploy the new build runs `plan` for each pair (form on the shelf, own form) and asks the storage only about places with a gap: "7 of 200 nodes store `attempts` over 5: …". The owner learns it before traffic, the person at the field. An unchanged answer is a warning on save and an error on activation.
- **S3** Old nodes keep their value by law, with no word from the author; `follow` on a `was` hint makes them take the new one, and the preview says how many. In main the author must think of `set_missing` himself, for actions only; in n8n a changed default simply changes old nodes.
- **S7** An older build finds the unknown form on the shelf and plans backwards; a gap or an unknown entry in `needs` means: open read only, do not run. No form on the shelf: refuse, lose nothing.
- **S5** The value is unknown but has a *type* (cty, stored-config.md §1 Q6); conditions are three-valued; the record of obligations is kept with the form id, and after the run the same form decides.
- **S8** The plugin implements `Kind`; the form lists its id in `needs`. An old client that lacks it draws `over`, shows "checked by the server" and may save a draft; a *server* that lacks it answers "cannot check", never "valid".
- **S14** As in idea 1. A plan never turns a hidden answer into a shown one: `SetAside` keeps it under its old address in the draft and the definition no longer has it.
- **S16** The type yields another form id. The admission test against `forms/` prints the gap: `LeftOver("/max_attempts")`, "new `/tries`: add `was`?". If the author skips the test, the preflight of the installation still catches it before a node is opened.
- **S18** `use` would have been a base shape: an arm in five folds (check, take, plan, JSON Schema, document), rustc lists the missing ones. Everything else (cron, IBAN, color, duration) is `impl Kind`, inside or outside the core.

Rows. Better: C9 and P11 (columns leave a trace), C13, C14 (993 lines of comparison, the output succession and the upgrade become one function with one list of findings), C15, C18 (a stored form is read by the same code). Same: C1, C3–C8, C10–C12, C16, C17. Lost: serde taggings of C2.
Versions: `lang` of the document and `canonical_json_v1`; semver of a component is for people and for behaviour, no longer for data.
**Pain removed at the root: P2, P5, P10, all of P3, and the second half of P11** (a loaded table leaves a trace; a list that uses a connection is a question of loaders and is not solved here).
Weak points: **(1)** Data is not readable alone: a lost shelf row or a hand-cut export has no meaning for absence. It needs a foreign key, garbage collection and forms in every export file (my estimate 2–6 KB per component).
**(2)** The plan sees shape, not sense: `timeout` that silently changes from seconds to milliseconds plans perfectly. And the author's mistakes show in a test or a preflight, one step later than in idea 3.

---
## 3. Ledger
**Claim: a schema is the list of edits that made it. The Rust type is the present; the ledger is what a type cannot say, the past; rustc refuses a build in which the last line of the ledger is not the type. So every decision about old data is asked at the minute the author makes the change, and never later.**
From: TypeSpec `@renamedFrom`, `@madeOptional` with computed old shapes (config-languages.md §4 Q8), serde-reflection's registry file under version control (rust-crates.md §5b), Smithy: an annotation says who breaks (stored-config.md §4 Q3). TypeSpec's three holes are closed: an ordered list, so optional → required → optional can be said; steps for a changed default and limit; tables that convert values.
New: the proof "history = type" in const evaluation, with the missing line in the text of the rustc error; an old build that receives the *tail* of the ledger as data and rewinds.

Where things live: the **ledger** (`schema/http.request.ledger`, one per type, committed and published) owns the stored contract in time: keys, kinds, absence, limits. The **Rust type** owns the present, rules, conditions, look; look is never in the ledger. The unit is an **edit**: it goes forward, goes back, and names the reader it breaks.
```text
form RequestInput                                              # r1 is written by `cargo nebula ledger`, never by hand
r1  0.4.0   path text! | headers list<Parameter@1> | accept_rejections bool=false | max_attempts int=3 limit 1..=10
r2  0.5.0   map     accept_rejections -> on_refusal  false=fail true=pass
            rename  max_attempts -> attempts
            default attempts 3 -> 5 keep                       # or: follow
r3  0.5.2   limit   attempts 1..=10 -> 1..=5 tell              # tell = a warning on unchanged answers; stop = a preflight error
```
```rust
pub trait Schema: Sized { const NAME: &'static str; const REV: u16; const CELLS: &'static [Cell]; const LEDGER: &'static [Edit];
    fn sheet() -> &'static Sheet; fn take(t: &mut Taker<'_>) -> Result<Self, Faults>; }
pub struct Cell { pub key: &'static str, pub ty: Ty, pub absent: Lit, pub limits: &'static [Limit] }
pub enum  Ty { Text, Int, Number, Bool, Choice(&'static [&'static str]), List(&'static Ty), Map(&'static Ty), Open, Secret, Need(Target),
               Def { name: &'static str, rev: u16, cells: fn() -> &'static [Cell] }, Named { id: &'static str, over: &'static Ty } }
pub enum  Step { Add(Cell), Rename{..}, Move{..}, Map{..}, Default{ old: OldNodes, .. }, Limit{..}, Seal(&'static str) /* plain -> secret */, Drop{..}, Bump{ def, from, to } }
pub struct Edit { pub rev: u16, pub release: &'static str, pub steps: &'static [Step] }
impl Step { pub const fn breaks(&self) -> &'static [Reader]; }         // SavedValue, SavedSecret, Downstream, OldBuild, PluginSource
pub fn forward(e: &[Edit], stored: Stored) -> (Stored, Vec<Change>);   // Stored { rev, data, sources }
pub fn back(tail: &[Edit], stored: Stored) -> Result<Stored, Lossy>;   // for an older build, or a rollback
```
The derive emits the cells (from the type), the edits (from the file) and the proof; written out by hand in `ledger/ledger.rs`:
```rust
impl Schema for RequestInput { const REV: u16 = 2; const CELLS: &'static [Cell] = &[
    Cell { key: "path", ty: Ty::Text, absent: "!" },
    Cell { key: "headers", ty: Ty::List(&Ty::Def { name: "Parameter", rev: Parameter::REV, cells: || Parameter::CELLS }), absent: "[]" }, /* .. */ ]; }
const _: () = { let mut f = Fold::start(R1); let mut i = 0; while i < R2.len() { f = f.step("r2", &R2[i]); i += 1 } f.is("RequestInput", RequestInput::CELLS) };
```
**The trick, compiled**: four builds of one file; the first is right, in the others one thing is wrong (output of rustc, notes cut):
```text
RequestInput r2: ledger and type agree; history in the binary: 544 bytes
error[E0080]: evaluation panicked: ledger r2: the form before it has no field `max_attemps`
error[E0080]: evaluation panicked: `RequestInput` asks `tries`, which its ledger does not know. New field: `add tries`. Renamed: `rename <old> -> tries`. Then: cargo nebula ledger
error[E0080]: evaluation panicked: the default of `RequestInput.attempts` was `5` and is `8`. Say what saved nodes do: `default attempts 5 -> 8 keep` or `.. follow`
```
Price, measured in `cost/` (1000 types × 8 fields, 3 renames each, debug, CPU): tables only 0.4 s; the whole fold in const evaluation 6.4–7.6 s; fold done by the macro and only a comparison in order left to rustc 1.3–1.6 s. So the macro folds, and rustc proves only what a macro cannot know (types, revisions, constants): about 1 ms per type.
`forward`, `back`, the file parser and moves *across* types are not compiled here; idea 2's prototype runs the same moves on data.

What the author adds to the pen: nothing in the type; one line in the ledger per change, proposed by the compiler.
- **T1, T3, T10**: the pen + a generated `r1`. **T4**: conditions are not in the ledger; a changed condition gives a *notice*, not an edit. **T7**: `Def { rev, cells: fn }`; `REV` is a plain number from the file, so there is no const cycle; types that reach each other share one ledger.
- **T13**: a run-time form has no author and no history. It is stored whole, as `r1` of itself, and never moves. It works, but the ledger adds nothing.

Stored: `{"rev": 1, "data": {"path": "/orders", "accept_rejections": true}, "sources": []}`. For the editor: the form as in idea 2, with `"rev": 3`, and on opening an old node the list of `Change`s ("Attempts: 3 kept; new nodes use 5").

- **S1** Renames, moves, tables with sources and `then` as in idea 2, for each stored form, since the ledger belongs to the type and not to the action. A mistyped old path: **rustc**. A changed list row is an edit in the row type's ledger; each user of that type gets a `bump`, which the tool writes.
- **S2** The author must write `tell` or `stop`. `tell` promises that the code still copes with the old range, so old answers run and new ones obey; with `stop` the preflight counts the nodes. Unrelated edits always pass.
- **S3** The build stops until `keep` or `follow` is written. `keep` writes the old value down when the node moves.
- **S5** As in idea 2. **S14** As in idea 1.
- **S8** `Named { id, over }`. A foreign kind brings `breaks` for its own arguments; the *steps* stay a closed set, on purpose: an unknown step cannot be rewound.
- **S16** Field, enum variant and serde attribute alike: the second and third error above. This is the strongest answer to S16 of the three: it needs no test, no store, no memory.
- **S18** A new `Ty` breaks the exhaustive `same`, `check`, `take`, `form`, `export`; the steps are untouched, they move values of any kind.
- Two builds: at start a build puts its ledgers into the shared store; an older build that meets `rev` 3 reads the tail and goes `back`. `Drop` and a table that is not one-to-one are lossy: then only the new build runs that node, and says so.

Rows. Better: C8, C14 (each edit names its reader; the tool computes the smallest honest release number and refuses less), C15, C16. Same: C1, C3–C7, C9–C13, C17, C18. Lost: serde taggings of C2.
Versions: `rev` per form (counted by the tool), one language number, `canonical_json_v1`. The `from_version` of upgrades is gone.
**Pain removed at the root: P5, P6 for everything about stored data, and P2's "only its author knows whether that matters": the author is asked.**
Weak points: **(1)** A second file beside the type. The tool writes it, but it must be kept, reviewed and merged; two branches that edit one form meet in a git conflict, and a shared type (`Parameter`, model options) makes a `bump` in every component that uses it. K2 holds only in the reading "the ledger has the past, the type the present".
**(2)** Development hurts first: the first unreleased days of a form must be free (`r1` stays open until the first release), and "released" must be known to the macro (a line in the file). History also weighs: 400 plugins × 5 forms × 30 edits × ~100 B is about 6 MB of constants, unless kept as packed text.

---
## 4. Side by side, and what I would keep
| question of 2031 | 1 questions | 2 frozen form | 3 ledger |
|---|---|---|---|
| what did "absent" mean in 2026? | the same as now, by law | the form on the shelf says it | the edits say it |
| rename nobody thought about | rustc (lock) | test or preflight | rustc, with the line to add |
| old flag held an expression | derived after it is computed | `then` | `then` |
| old build reads a new record | echo | plan backwards | tail, backwards |
| plugin was uninstalled in 2029 | keys and values, no labels | **the full form still opens, read only** | nothing but data |
| run-time form, columns, connections | separate mechanisms | **the same mechanism** | separate mechanisms |
| needs besides the data | a lock file per plugin | a table of forms | a file per type |
| rewriting of stored data | never | on save | on save |

They are rivals in what the schema *is*, but not all parts exclude each other. If I had to choose one, I take **2** as the ground: it alone answers for an uninstalled plugin, for T13 and for S9 with one mechanism. Its real gap is S16 and the mistyped path at build time.
Two parts fit any winner: the split **`absent` / `start`** (idea 1, removes S3 as a problem) and the **comparison of the type with the last released form in rustc** (idea 3), where the released form is a file in the crate and the error text has the missing word.
What none of the three solves: a change of *behaviour* under an unchanged form (seconds to milliseconds under one name). Only a person can say that; the ledger is at least a place to write it.
