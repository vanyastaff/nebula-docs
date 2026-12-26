# Three ideas from the seat of the plugin author (and the reader of their code)

What the code of main shows from this seat: `DatabaseConfig` (`crates/plugin-postgres/src/config.rs:43-81`) has 7 fields, 5 of them `Option` that the code never wants to be `None`; so it has 5 getters
with `unwrap_or` (`:103-124`), and `validate()` (`:171`) repeats limits that the form does not show (`statement_timeout_ms` 1..=240000) and a condition that the type could hold ("extra roots have no effect unless tls is verify").
Every mistake of the form design is paid for in the action code. The three ideas remove that in three places:

| | What the schema *is* | Where a condition lives | Where a rule lives | Unit of evolution |
|---|---|---|---|---|
| 1 **Cases** | the algebraic type itself: records and choices; a choice is *asked* or *computed* | in the enum | attribute of the field | a form, held by a lock file |
| 2 **Sheet** | a const value in ordinary Rust, apart from the struct, over typed handles | a line of the sheet | a method call | a frozen old struct + typed moves |
| 3 **Words** | a dictionary of domain types; a form only lists words | between two words | in the word | the word, for all forms at once |

Common to all (said once): the source becomes one owned model `Form` (records, choices, lists, leaves; each with an id); a form made at run time makes the same model without a type; one non-generic walk `prepare` reads aliases, fills
defaults, chooses cases, runs `nebula-validator`, promotes secrets; proof tokens (K3) and `sources` (K4) stay as they are. Presence has **four** answers and they follow from the Rust type: `T` must be given · `T` with a default ·
`Option<T>` may be absent and the code cares · `Vec`/`bool`/map absent = empty/false. **The server fills the default in**, so `Option` never means "I forgot to unwrap".

**Compiled** (rustc 1.101.0; sources in `prototypes/author/`): `cases/` a real attribute macro (125 lines, syn) + table, const checks and walk (140 lines) + forms T1, T4, T7; `sheet/sheet.rs` (std only, `macro_rules` in place of the derive);
`words/` (`macro_rules`, serde_json). All output below is pasted from them, with long lines and blank lines cut. **Not compiled**: everything marked (nc).

---
# Idea 1 — Cases: a condition is an enum whose arm is computed

**Claim.** "Shown and required when X" is a tagged union whose tag is *computed* from the neighbours instead of asked. So there is one concept, the choice, and no `visible_when` + `required_when` + `Option`.
**From**: Angular `applyWhenValue` narrows a block of rules under one condition (FACTS, rivals); n8n now generates unions back out of its flat conditions (`rivals/workflow-forms.md` §1 Q1). AJV's list for a sound discriminator (`rivals/config-languages.md` §5 Q4).
**New**: the tag is not stored and not asked; the arms are ordered like a `match` and the last has no condition, so *exactly one arm always holds*, and rustc makes the code handle each.

```rust
/// What a model takes: thinking models have an effort, the others a temperature.
#[form(by(model: String))]
pub enum Tuning {
    #[when(model in ["o3", "o4-mini"])]
    Thinking { effort: Effort, #[ask(default = 4096)] budget: u32 },
    Sampling { #[ask(default = 1)] temperature: u32 },
}
#[form] pub struct Chat { pub model: String, pub prompt: String, #[cases] pub tuning: Tuning }
```
`by(..)` are the parameters of the enum, like those of a function. It cannot reach for anything else: no relative paths, no `within`, no named conditions. The author's code is `match input.tuning { Thinking { effort, .. } => .., Sampling { temperature } => .. }`.
Real output (stored data stays flat; only the Rust side is nested):
```
{"model":"o3","prompt":"hi","effort":"high","temperature":2}
    Chat { model: "o3", prompt: "hi", tuning: Thinking { effort: High, budget: 4096 } } aside ["/temperature"]
same document, "model":"gpt-4o"
    Chat { model: "gpt-4o", prompt: "hi", tuning: Sampling { temperature: 2 } }         aside ["/effort"]
{"model":"o3","prompt":"hi"}               [Note { at: "/effort", code: "required" }]
model is an expression                     [Note { at: "/tuning", code: "waits_for_expression" }]
```
## Contract and expansion
```rust
pub trait Form  { const KIND: Kind; const ABSENT: Absent; fn shape() -> &'static Shape; }     // fn, not const: a type may hold itself
pub trait Cases { const READS: &'static [(&'static str, Kind)]; const ARMS: &'static [Arm]; }  // the parameters are part of the contract
pub enum Shape  { Text, Int, Bool, Json, List(Ref), Record(&'static [Item]), Choice(&'static [Arm]) /* (nc) Secret, Bytes, Map(Ref), Use(..), Named(..) */ }
pub enum Item   { Ask(Ask), Cases { rust, reads, arms } }
pub struct Ask  { rust, key, was: &[&str], kind: Kind, shape: Ref, absent: Absent, facts: &'static [Fact] }
pub enum Absent { Refused, Null, Empty, Fill(Lit) }
pub struct Arm  { key, when: When, items: &'static [Item] }
pub enum When   { Asked, OneOf(..), IsTrue(..), Otherwise }        // (nc) the full operator list of C5
pub enum Fact   { Label, Help, Example, Range(..), /* (nc) */ Ext { id: &'static str, json: fn() -> Value, must_understand: bool } }
pub trait Named { const ID: &'static str; type Over: Form; fn admit(v: &Self::Over) -> Result<(), Refusal>; }   // (nc) a stranger's kind over a known shape
```
Shape = `Shape`/`Item`; presence = `Absent`; value rules and presentation = `Fact`, each fact with its class (`limit | view | note`), so "same shape" is a comparison without facts (P2). Conditions = `Arm::when`. Stored form = `key`, `was`, the lock.
What the macro emits for a field and for the record (real, from `-Zunpretty=expanded`, one of two fields shown):
```rust
#[derive(Deserialize)] #[serde(crate = "::form::serde", deny_unknown_fields)] pub struct Pool { pub min: u32, pub name: Option<String> }
impl ::form::Form for Pool { const KIND: Kind = Kind::Record; fn shape() -> &'static Shape { static S: Shape = Shape::Record(Pool::ITEMS); &S } }
impl Pool { #[doc(hidden)] pub const ITEMS: &'static [Item] = &[
    Item::Ask(Ask { rust: "min", key: "min", was: &["low"], kind: <u32 as Form>::KIND, shape: <u32 as Form>::shape,
        absent: Absent::Fill(Lit::Int({ const D: u32 = 1; D as i64 })),
        facts: &[Fact::Label("Smallest"), Fact::Range(0 as i64, 100 as i64), Fact::Help("Open all the time.")] }), ..]; }
const _: () = ::form::check_item(Pool::ITEMS, 0usize);          // one per field, with the span of the field
```
An **attribute** macro, not a derive: it owns the serde attributes, so the author writes none (P7: nested enums need no `tag`/`content`; the choice is stored as `{"basic": {..}}` everywhere, and the arm stands in every address).
Label = first text, else the field name ("Max attempts"); help = the doc comment. Nothing is said twice.

## What rustc says (real)
```
error[E0080]: evaluation panicked: `attempts`: the default is outside its own range
2 | const MAX: u32 = 5; #[form] struct A { #[ask(default = 30, range = 1..=MAX)] attempts: u32 }
  |                                                                              ^^^^^^^^
error[E0599]: no variant, associated function, or constant named `Gett` found for enum `M` … help: there is a variant with a similar name `Get`
error[E0080]: evaluation panicked: `tuning` is chosen by `model`, and this record has no such field
3 | #[form] struct Chat { modell: String, #[cases] tuning: T }
  |                                                ^^^^^^
error: the last arm takes the rest and has no `when`, so that one arm always holds
error[E0080]: evaluation panicked: `tuning` and its record both store `model`
error[E0308]: expected `Option<u32>`, found integer                    // a default on an Option: refused, one meaning per field
error: no setting `defualt`; there are: key, was, default, example, range
error: stored forms of `Released` have the field `max_attempts`, and no field here reads it.
       If you renamed it, write `#[ask(was("max_attempts"))]` on the field that takes its place; if it is gone, `#[form(gone("max_attempts"))]`
2 | #[form] struct Released { max_tries: u32, path: String }
  |                ^^^^^^^^
```
The last one is **the lock**: `forms.lock` in the plugin's repository lists what was released (`RequestInput max_attempts`); the macro reads it at expansion and emits `include_bytes!` so a change recompiles. S16 is thus an error in the editor, not a lost value in a year.
It fails today only for vanished keys and arms (compiled for a struct; the same call stands for enums). (nc): `gone`; type, default and limit in the lock line; a lost lock line for a renamed root type (the root needs a fixed id, `#[form("http.request")]`).

## Trial code
T1 (whole form: **52** lines after rustfmt, main has 126 with its doc comments; `RequestInput` 23 against 54; `DEFAULT_ATTEMPTS`, `unwrap_or` ×3 and `== Some(true)` go away). Compiled except `Pair`, `unique_by`, `widget`:
```rust
#[form(uppercase)] pub enum HttpMethod { Get, Post, Put, Patch, Delete, Head, Options }
#[form] pub enum Body { None, Json { json: Value }, Form { fields: Vec<Pair> },
    Text { #[ask(widget = Textarea)] text: String, #[ask(default = "text/plain; charset=utf-8")] content_type: String } }
#[form] pub struct RequestInput {
    #[ask(default = HttpMethod::Get)] pub method: HttpMethod,
    /// Starts with / and is added to the base URL of the resource.
    #[ask(example = "/orders/42")] pub path: String,
    pub query: Vec<Pair>,
    #[ask(unique_by(name))] pub headers: Vec<Pair>,
    #[ask(default = Body::None)] pub body: Body,
    #[ask(example = "order-42")] pub idempotency_key: Option<String>,          // the one Option: absence means something
    #[ask("Return refusals")] pub accept_rejections: bool,
    #[ask("Attempts", default = 3, range = 1..=10)] pub max_attempts: u32,
}   // {"path": "/orders/42"} → RequestInput { method: Get, …, query: [], body: None, accept_rejections: false, max_attempts: 3 }   (real)
```
T3 (nc; 8 arms, each secret has a type that has no `Debug` and no `Serialize`):
```rust
#[form] pub enum Auth { None, Basic { user: String, password: Secret }, Bearer { token: Secret },
    ApiKey { #[ask(default = Place::Header)] place: Place, name: String, key: Secret }, Digest { user: String, password: Secret },
    Hmac { key: Secret, #[ask(default = Hash::Sha256)] hash: Hash }, ClientCert { cert: String, key: Secret }, Login { login: Use<HttpSign> } }
```
T4 through a nested struct (nc; the parameter is passed on by name, as in a function call): `#[form(by(model: String))] struct Options { stop: Vec<String>, #[cases] tuning: Tuning, tools: Vec<Tool>, answer: Option<JsonSchema> }` and `struct Chat { model: Model, #[ask(by(model))] options: Options }`.
T7 (compiled; no macro help, no `Box`): `#[form] enum Filter { All { of: Vec<Filter> }, Any { of: Vec<Filter> }, Is { field: String, value: Value } }`.
T10 (nc; the "no effect unless" rule of today has become a type, and `max` cannot be less than `min` even by default because the const check compares defaults too):
```rust
#[form(ordered(min, max))] pub struct Pool { #[ask(default = 0)] pub min: u32, #[ask(default = 10, range = 1..=1000)] pub max: u32, #[ask(default = "30s")] pub wait: Duration, pub tls: Tls }
#[form] pub enum Tls { #[default] Verify { extra_roots: Vec<Pem> }, Encrypt, Off }
```
T13 (nc): the owned model by hand; the same two item kinds, so there is no second language:
```rust
let form = Draft::record("approval", [ask("decision", Choice::of(["approve", "reject"])),
    cases(by("decision"), [when(["reject"], [ask("reason", Text).max(2000)]), otherwise([])])]).seal()?;   // stored whole; answered later by `form.prepare(data)`
```
T2 `db: Use<Postgres>`, `#[ask(literal)] sql: Sql`, `parameters: Vec<Value>` · T5 `Patch<T>` + `#[form(at_least_one(..))]` · T6 `#[ask(from = Columns, reads(sheet))] row: Loaded` · T8 `Map<String, T>`, `Vec<T>` as root (both are `Form`) ·
T9 `enum When { Every { minutes }, Cron { text, zone }, Dates { .. } }` · T11 `Secret`, `scopes: Vec<String>`, disclosure unchanged · T12 `Vec<Line>`, row cases with `by(kind: Kind)` · T14 `#[form(open)] struct` keeps the rest as `rest: Json` · T15 projection with `pin`.

## Documents
Stored: `{"form": "http.request@1.4", "data": {"path": "/orders", "max_attempts": 3, "body": {"json": {"json": null}}}, "sources": [{"kind": "expression", "path": "/body/json/json", "text": "$input"}]}`. Defaults are written on save.
Editor (T4), the condition is one object with exactly one winner; a client needs no rule for "visible but not required":
```json
{"items":[{"ask":"model","label":"Model","is":"text"},{"cases":"tuning","by":["/model"],"arms":[
  {"key":"thinking","when":{"in":["/model",["o3","o4-mini"]]},"items":[{"ask":"effort","is":{"choice":["low","high"]}},{"ask":"budget","is":"int","default":4096}]},
  {"key":"sampling","items":[{"ask":"temperature","is":"int","default":1}]}]}]}
```
## Scenarios
- **S1** rename → `was`; a move into a group → `was("/subject")`; flag → union → `arm(from = "/flag", [(true, Verify), (false, Off)])`; all are facts of the *new* field, `sources` move with the address. An old path that is not in the lock is a compile error. Triggers, resources, credentials: the same, since the marks are in the type.
- **S2** the lock knows the limit; a tighter one must say `then = nearest` or `breaks`. Admission lists the 200 nodes and places. In a draft an error on an unchanged value is a warning (Kubernetes); activation still refuses, because the Rust type promises the range.
- **S3** defaults are saved, so old nodes keep 3. For documents that never held the field the lock's old default forces `default = 5, before(3)`.
- **S5** no arm is chosen and nothing inside is "required" yet; fields that every arm shares are checked now (nc); the evaluated value picks the arm, and `prepare` runs again on that place only. Compiled: the note above.
- **S8** widget and annotation: `Fact::Ext` with id, JSON and "must understand"; IBAN: `Named` over text, an old client shows a text field, the server runs `admit`.
- **S14** the value stays in `data` at its address, is reported "aside", is not checked, not sent to the code (there is no field for it), and is back when the model changes back. Compiled.
- **S16** the lock, above. **S18** a kind over a known shape: 0 core places. A new `Shape` node: every `match` without `_` is a compile error; projections are one fold each, about 8 places.

**C rows better**: C1 (Map, recursion), C3 (label from the name), C4, C5 (typed parameters), C7, C15, C16 (compile time), C18. **Lost**: a field visible but optional under a condition while *other* text explains why (write an `Option` in the arm); free-form
`visible_when` over any combination; notices need a `Fact`; the `mode`/`value` envelope (a mechanical rewrite of stored data and of `sources` paths). **Pain removed at the root**: P4 and P3; largely P5 and P6.
**Cost** (measured, 1000 structs of 8 fields, wall clock, best of 3, noisy machine): debug 4.7 s with serde alone → 6.3 s; release 16.8 → 18.3 s; about +0.13 MB in the binary. So the form is ~1.6 ms per struct; serde is the rest. Main: ~10 ms on top of serde (P13), but it also has rules, conditions and DSL that this prototype lacks.
**Weakest points.** (1) *Independent* conditions multiply: temperature, top_p and tools with three different model lists need three enums of two arms, 5 lines each, where `visible_when` needs one. (2) `#[ask]` behind `cfg_attr` is invisible to an attribute macro
("cannot find attribute `ask`", hit while measuring), so a crate cannot make the form an optional feature; and `#[form]` owns `Deserialize`, so a hand-written one needs `Named`.

---
# Idea 2 — Sheet: the form is a const value written in Rust, not in attributes

**Claim.** The struct holds only what the code wants; a separate const, `Sheet<Self>`, says everything else through *typed handles*, so autocomplete, go-to-definition and rustc work on every word, and one struct may have several sheets.
**From**: the prototype `field!(Conf, http.port).eq(443)` (`rivals/rust-crates.md` §8); Angular's schema function; garde's "silence is not an answer" (`garde_derive/src/check.rs:255-262`); TypeSpec's lenses as `T -> T'`. clap forwards unknown attributes as method calls (`clap_derive/src/item.rs:849-864`): here there is nothing left to forward.
**New**: the whole sheet is a const array; a setting that makes no sense for a type *does not exist as a method*; old versions are plain structs with handles, so **an upgrade is type-checked on both sides**.

```rust
#[derive(Fields, Deserialize)] pub struct Chat { model: String, prompt: String, attempts: u32, thinking: Option<Thinking> }
const CHAT: Sheet<Chat> = sheet! { chat:
    model.label("Model");
    prompt.label("Prompt");
    attempts.label("Attempts").or(3).within(1, 10);
    thinking.label("Thinking").only_if(model.one_of(&["o3", "o4-mini"]));      // stored flat; `Some` exactly when the condition holds
};
mod v1 { /* frozen by the release tool */ pub struct Chat { engine: String, prompt: String, tries: u32 } }
const UP: &[Move] = &[moved(v1::chat::engine, chat::model), moved(v1::chat::tries, chat::attempts)];
```
## Contract and expansion
```rust
pub struct At<R, T> { line: Line, of: PhantomData<fn(R) -> T> }          // a place in R that holds a T; only the derive makes one
impl<R, T> At<R, T>         { const fn label(..); const fn at<U>(self, inner: At<T, U>) -> At<R, U>; /* (nc) */ const fn with(self, ext: &'static dyn Ext); }
impl<R>    At<R, u32>       { const fn or(self, d: u32); const fn within(self, lo: u32, hi: u32); }
impl<R>    At<R, String>    { const fn starts_with(..); const fn one_of(self, ..) -> When<R>; }
impl<R, T> At<R, Option<T>> { const fn only_if(self, w: When<R>); }                     // a place that is always there cannot go away
pub struct Sheet<R> { lines: &'static [Line] }   impl<R: Fields> Sheet<R> { pub const fn of(lines) -> Self }   // each field exactly one line
pub struct Move { from: Path, to: Path }         pub const fn moved<Old, New, T>(a: At<Old, T>, b: At<New, T>) -> Move;
// the derive emits, for `Chat`, ONLY this:
#[allow(non_upper_case_globals)] pub mod chat { pub const model: At<Chat, String> = At::new("model", true); /* .. one const per field */ }
impl Fields for Chat { const KEYS: &'static [&'static str] = &["model", "prompt", "attempts", "thinking"]; }
```
Shape = struct + handles; order, presence, limits, view, conditions = lines of the sheet (each fact a method; a stranger's method is an extension trait value via `.with(&Slider { .. })`); stored form = key of the handle + `UP`.
Real output of the running sheet and of the compiler:
```
attempts must=false [Label("Attempts"), Or(Int(3)), Range(1, 10)]
thinking must=true [Label("Thinking"), OnlyIf(Cond { at: Path { keys: ["model", ..], len: 1 }, set: ["o3", "o4-mini"], yes: None })]
engine -> model
tries -> attempts
error[E0080]: evaluation panicked: the sheet does not mention the field thinking
error[E0599]: no method named `only_if` found for struct `At<Chat, String>` … note: the method was found for `At<R, Option<T>>`
error[E0425]: cannot find value `thinkin` in this scope … help: a constant with a similar name exists `thinking`
error[E0425]: cannot find value `engin` in module `v1::chat` … help: a constant with a similar name exists `engine`     // S1: the mistyped OLD path
error[E0308]: mismatched types: moved(v1::chat::tries, chat::prompt)   expected `At<_, u32>`, found `At<Chat, String>`
```
## Trial code (nc unless said)
T1:
```rust
#[derive(Fields, Deserialize)] pub struct RequestInput { pub method: HttpMethod, pub path: String, pub query: Vec<Pair>, pub headers: Vec<Pair>, pub body: Body,
    pub idempotency_key: Option<String>, pub accept_rejections: bool, pub max_attempts: u32 }
impl HasSheet for RequestInput { const SHEET: Sheet<Self> = sheet! { request_input:
    method.or(HttpMethod::Get);
    path.help("Starts with / and is added to the base URL.").example("/orders/42");
    query; headers.unique_by(pair::name);
    body.or(Body::None);
    idempotency_key.example("order-42");
    accept_rejections.label("Return refusals");
    max_attempts.label("Attempts").or(3).within(1, 10);
}; }
```
T3: an enum's handles are grouped by arm: `sheet! { auth: basic { user; password }; bearer { token }; api_key { place.or(Place::Header); name; key }; .. }`.
T4 through a nested struct: `options.at(options::effort).only_if(model.one_of(&[..]));` – the outer sheet simply adds a line for an inner place (`at` is compiled); this is `within` without a grammar of its own.
T7: `sheet! { filter: all { of.min(1) }; any { of.min(1) }; is { field; value } }` – `of` points to the sheet by `fn() -> &'static Sheet`, so no cycle.
T10: `sheet! { pool: min.or(0); max.or(10).within(1, 1000); wait.or("30s"); }.rule(ordered(pool::min, pool::max))`.
T13: the same lines without a type: `Lines::new().ask("reason", Text).label("Reason").only_if(at("decision").is("reject")).seal()?`; `At<Dynamic, _>` has all methods and `seal` does at run time what rustc does for structs.
T2 `db.takes::<Postgres>(); sql.literal()` · T5 `Edits`, see S15 · T6 `row.columns_from(Columns, (sheet,))`, typed dependencies · T8 `Map`, `Vec` roots · T9 enum · T11 `Secret` handles have no `.or` and no `.one_of` · T12 `lines.each(line::price).min(..)` · T14 `rest.open()` ·
T15 `const TOOL: Sheet<RequestInput> = RequestInput::SHEET.pin(path, "/orders").ask(&[body])`.
**S15, the best answer of the three ideas**: one struct `Contact`, sheets `CREATE`, `READ`, and `Edits<Contact>` for update: a partial value that is read *through the handles*, `edits.get(contact::name) -> Patch<&String>`; no second struct, and `At<_, Secret>` is refused by `READ`.

## Documents
Stored: as main, plus the sheet: `{"sheet": "chat@2", "data": {"model": "o3", "prompt": "hi", "effort": "high", "budget": 4096}, "sources": []}`.
Editor: `{"sheet":"chat@2","lines":[{"at":"/model","label":"Model","is":"text"},{"at":"/attempts","is":"int","or":3,"within":[1,10]},{"at":"/thinking","flat":true,"only_if":{"in":["/model",["o3","o4-mini"]]},"lines":[{"at":"/effort"},{"at":"/budget"}]}]}`.
## Scenarios
- **S1** `UP`, both sides checked by rustc (real errors above); every form with a sheet has it, not only actions. `split(v1::flag, tls, [(true, Tls::Verify), ..])` for flag → union.
- **S2/S3** the old *sheet* is not kept, only the old shape, so a changed limit or default is seen by comparing sheet documents in a test, not by rustc. Defaults are written on save. Weaker than idea 1.
- **S5** `only_if` is undecided: not required yet, checked after the value is there. **S14** kept, not sent.
- **S8** anything `const` that implements `Ext { const ID; const MUST; fn json(&self) }` goes into `.with(..)`; a new check is an extension trait `trait IbanExt { fn iban(self) -> Self }` on `At<R, String>`: *the stranger's rule reads like a built-in one* (not const without a macro: trait functions cannot be const on stable).
- **S16** the stored key is `.key("old")` or a move; a renamed field without a move is found only while `v1` exists: the release tool must write it. **S18** a new kind = a type + `impl At<R, Kind>`; the lines stay erased data.

**C rows better**: C5, C6, C9 (dependencies are handles), C13 (several projections of one type), C14, C15, C16, C18 (one grammar). **Lost**: none in meaning; the doc comment as help text (a const cannot read it, unless the derive copies it into the handle).
**Pain removed at the root**: P6 (the compiler knows the types because the setting *is* a typed call), P5, P9; it also ends the 5.2k-line derive: this one emits one const per field.
**Weakest points.** (1) Every field name stands twice, in the struct and in the sheet; one looks in two places to answer "may this be empty?". Not two facts, but two reads, 300 times a year. (2) `thinking: Option<Thinking>` still says "maybe", not "when o3": rustc does not know
the condition, and independent single fields stay `Option` as today. Also: in a `macro_rules` sheet an error of the const check points into the macro first; a proc macro is needed for good spans.

---
# Idea 3 — Words: the schema is a dictionary; a form only names words

**Claim.** 300 forms a year are made of the same 100 questions. Make the *question* the unit: a domain type owns its label, limit, default, check, conditions and upgrades, and a form is a struct of such types with (almost) no attributes.
**From**: taxon `Semantic { name, args, representation }`, "a name over a known shape" (`taxon/src/lib.rs:172-176`); Smithy puts `@sensitive` on the shape and forbids it on the member, "secrecy belongs to the type" (`prelude.smithy:826-829`); Pipedream `propDefinition` reuses a declared field (`rivals/workflow-forms.md` §5); SDK newtypes in Rust.
**New**: (a) a condition between two *words*, said once and true in every form where both stand; (b) an upgrade of a word moves every stored form that uses it; (c) the type tells the value rules too: `Attempts` cannot hold 40.

```rust
word!(pub Effort(String) = "llm.effort", "Reasoning effort", Text by as_str, else Text "medium";
      Rule::OneOf(&["low", "medium", "high"]); was [(2, "minimal", "low")]);
word!(pub Attempts(u32) = "http.attempts", "Attempts", Int by as_u64, else Int 3; Rule::Range(1, 10));
impl Suits<Model> for Effort { const BESIDE: &'static [&'static str] = &["o3", "o4-mini"]; }      // once, not in each of ten provider plugins
record! { pub struct Chat { model: Model, effort: Beside<Model, Effort>, attempts: Attempts } }
```
## Contract and expansion
```rust
pub struct Def { id, version: u32, over: Over, label, absent: Option<Lit>, rules: &'static [Rule], check: Option<fn(&Value) -> bool>, was: &'static [(u32, &str, &str)] }
pub trait Word: Sized { const DEF: &'static Def; fn wrap(v: Value) -> Option<Self>; }
pub trait Suits<M: Word>: Word { const BESIDE: &'static [&'static str]; }
pub enum Given<T> { Yes(T), Unsuited }           pub struct Beside<M, T>(pub Given<T>, PhantomData<M>);
pub struct Place { key, word: &'static Def, beside: Option<(&'static str, &'static [&'static str])> }
// `record!` emits:
impl Chat { pub const FORM: &'static [Place] = &[Place { key: "model", word: <Model as Fits>::WORD, beside: None },
      Place { key: "effort", word: <Beside<Model, Effort> as Fits>::WORD, beside: <Beside<Model, Effort> as Fits>::BESIDE }, ..];
  pub fn read(doc: &Doc) -> Result<Self, Vec<(String, &'static str)>> { .. } }
const _: () = check(Chat::FORM);                 // each `Beside<M, _>` finds exactly one M in the record
```
Shape = the word's `over`; rules, presentation, default, secret = the word; a *place* adds only its key, and may override label and default (`#[at("From", default = 5)]`, nc); conditions = `Suits`; stored form = word id + version. Records, choices and lists are words too.
Real output:
```
{"model":"o3"}                                     Ok((Model("o3"), Yes(Effort("medium")), 3))
{"model":"gpt-4o","effort":"high"}                 Ok((Model("gpt-4o"), Unsuited, 3))
{"model":"o3","effort":"minimal","attempts":40}    Err([("/attempts", "http.attempts")])        // "minimal" was moved to "low" by the word itself
two IBANs, the second with a wrong check digit     Err([("/to", "acme.iban")])                  // a stranger's word, no change in the core
effort = llm.effort v2 over Text Some(("llm.model", ["o3", "o4-mini"]))
error[E0080]: evaluation panicked: a place stands `Beside` a word that this record does not have
error[E0277]: the trait bound `Beside<Model, Attempts>: Fits` is not satisfied                  // Attempts says nothing about models
error[E0277]: the trait bound `String: Fits` is not satisfied … the trait `Word` is not implemented for `String`
```
The last error is a decision: **a bare `String` is no question**. In the full design it carries `#[diagnostic::on_unimplemented(note = "make a word, or use Line / LongText / Json")]`.

## Trial code (nc unless said)
T1: `record! { pub struct RequestInput { method: Method, path: RequestPath, query: Pairs, headers: Headers, body: Body, idempotency_key: Option<IdempotencyKey>, accept_rejections: AcceptRefusals, attempts: Attempts } }` + six words of 2–4 lines, of which `Method`, `Pairs`, `Headers`, `Attempts` come from the SDK.
T3: `choice! { pub Auth = "http.auth" { None, Basic(BasicLogin), Bearer(Token), ApiKey(ApiKey), Digest(BasicLogin), Hmac(HmacKey), Cert(ClientCert), Login(Use<HttpSign>) } }` – `BasicLogin` is one word in 40 plugins; a secret word is `over Secret`, so no form can forget it.
T4: compiled above; `tools: Vec<Tool>`, `answer: Beside<Model, JsonAnswer>`. A nested record reads an outer word as `Beside<Outer<Model>, Effort>`; the outer form checks that it has one.
T7: `choice! { pub Filter = "sheet.filter" { All(Vec<Filter>), Any(Vec<Filter>), Is(Comparison) } }`; `Def` refers to parts by `fn`.
T10: `record! { pub struct Pool { min: PoolMin, max: PoolMax, wait: PoolWait } }` with `ordered(min, max)`; `PoolMin = 0` and `PoolMax = 10` are SDK words, so **all resources have the same pool settings, labels and limits**.
T13: the place where it pays most: a form made by a person is a list of *references to words*: `{"form": [{"key": "decision", "word": "approval.decision"}, {"key": "iban", "word": "acme.iban", "label": "Refund to"}]}`; it has the check and the widget of the plugin's word without any code.
T2 `db: Use<Postgres>, sql: Sql, parameters: SqlValues` · T5 `Patch<Title>` · T6 `sheet: SheetId` (the *word* knows its list source and that it needs a `SpreadsheetId`) · T8 `Map<EnvName, EnvValue>` · T9 `Cron`, `Zone`, `Every` · T11 `ClientId`, `ClientSecret`, `Scopes` ·
T12 `Date`, `Money`; `before` is a rule of the record · T14 outputs carry words, so `ChannelId → ChannelId` connects by *meaning*; open rest `Json` · T15 ids become `$defs`, small prompts.

## Documents
Stored: main's, plus versions that are not 1: `{"data": {"model": "o3", "effort": "low"}, "sources": [], "words": {"/effort": 2}}`.
Editor: `{"places":[{"key":"model","word":"llm.model"},{"key":"effort","word":"llm.effort","beside":["/model",["o3","o4-mini"]]}],"words":{"llm.effort":{"v":2,"over":"text","label":"Reasoning effort","one_of":["low","medium","high"],"or":"medium"}}}` –
the dictionary is sent once per catalog; labels are translated once per word (P12), not once per form.
## Scenarios
- **S1** a changed row or option value: `was` of the word, for all forms, all component roles. A renamed *place* or a move into a group stays a fact of the form (`#[at(was = "..")]`): this idea alone does not check old paths; it needs idea 1's lock.
- **S2/S3** a tighter limit or another default is a new version of the word; it is declared in one place and *hits all plugins that use it*: the catalog can list them all, and the author sees the radius before release. The old default is a row in `was`.
- **S5** as idea 1. **S14** kept in data, `Unsuited` for the code. **S16** renaming the Rust type changes nothing, the id is written; renaming a field needs the lock.
- **S8** the native case: word = id + base + rules as data + check as function; an old client that does not know `acme.iban` shows a text field with its label (compiled, IBAN with mod 97). **S18** 0 places for a word; only a new `Over` touches the core.

**C rows better**: C1 (open), C3, C7, C9, C12, C14 (same id = fits, no comparison of rules; other id = compare the base and answer Unknown with a reason), C17 (codes are word ids), C16. **Lost**: "just a String with a label": every question needs a name; formatting rules that belong to one form only are awkward.
**Pain removed at the root**: P1 (a kind is a value of `Def`, not a variant that 26 files match), P9, P12, a large part of P2 (what is the same question is said by an id, not guessed by comparing bags).
**Weakest points.** (1) *Governance*: a shared word is a shared fate. One plugin wants 5 attempts, another "Retries" as label; with place overrides the word leaks back into fields, without them people copy words, and `http.attempts` and `acme.attempts` drift apart. (2) Three to six small types per
form and `input.attempts.get()` in the code; the first form of a plugin is longer than today, only the tenth is shorter. The prototype's typed `read` is generated per struct; its compile cost was not measured.

---
# If only one thing of each survives
1. **Computed choice** (idea 1): one enum in place of `Option` + `visible_when` + `required_when`; the arm that cannot apply cannot be read. And the lock that turns a renamed field into a compile error.
2. **Typed handles** (idea 2): old and new place of an upgrade checked by rustc; `Edits<T>` read through handles.
3. **Id over a known base** (idea 3): strangers' kinds, translated labels, upgrades once per question.

They fit together: a word is a leaf of idea 1's record, and `UP` can use handles that `#[form]` emits anyway. The order of value for the author is 1, 3, 2; idea 2 is the one that reads worst day to day and gives the best errors.
