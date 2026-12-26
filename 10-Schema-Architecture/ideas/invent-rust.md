# invent-rust: two schemas that only Rust can have

**Idea 1, Worlds**: the form is not described *by* data; the author's struct is a type constructor, and the stored document, the language table, the addresses, the old version and the value for the code are the *same struct in another world*.
**Idea 2, Dialogue**: the form is a function that asks questions. The document for the editor is what comes out when that function talks to somebody who answers nothing.
They differ in (1), the unit: a type constructor against a function. I would send Worlds into the arena; section 3 says why.

Compiled with rustc 1.101.0, edition 2024, std only, in `prototypes/invent-rust/`: `worlds.rs` + `worlds_use.rs` (records, lists, recursion, conditions, language, upgrade), `worlds_union.rs`, `worlds_lock.rs` (published shape), `lean.rs` (cheap emission, measured), `dialogue.rs` + `dialogue_use.rs` (core, T1-like, T7, T15, S1, S5), and the deliberate mistakes `bad_*.rs`, `badd_*.rs`.
**Not compiled**: the `#[form]` proc macro (a `macro_rules!` stands for it), JSON in and out, sources loaded at run time, the validator and the expression engine, the nebula crates. `/// [derive]` marks what the macro would write. Code marked *sketch* below was not compiled.

---
# Idea 1: Worlds

**Claim.** `Request` is one member of a family `RequestIn<W>`; `W` says what stands at each field. A projection of the form is a new `W`, and a field forgotten in any of them is a missing struct field, so rustc reports it.

**Where from, what is new.** Nearest in the notes: confique generates *one* twin, `Layer`, with all fields optional (rust-crates.md:145-147); TypeSpec computes other *shapes* from a model (config-languages.md:181-192); Angular runs a schema once over a proxy tree of typed paths (schema-libs-and-renderers.md:245). None has one declaration with an open set of worlds. A search for "functor", "higher-kinded" and "typestate" in the five files finds nothing.
Prior art outside schemas (from memory, not read here): "higher-kinded data" in Haskell (`barbies`, the tables of `beam`), "trees that grow" in GHC. What Rust adds: worlds are `const` (a language table in `.rodata`), a stored value is *moved* by an upgrade and cannot be used twice, the family is cheap because it is monomorphised only where used.

**(2) Who owns what**

| Fact | Lives in | Owner |
|---|---|---|
| shape: names, types, alternatives | the struct / enum | author; the macro emits `KIND`, one erased const table |
| presence, default | the type: `T`, `Option<T>`; default beside the field | author; **the server fills the default**, so the code has no `Option` for it |
| value rules | newtype (`Url`, `Iban`) or const `RULES` over world `Places` | author; run by `nebula-validator` |
| conditions, rules between fields | the same const `RULES`, built from typed places, lowered to data | author |
| label, help, option text | world `Words`, one const per language | author, translators, also another crate |
| widget, group, option source | world `Looks`, one const | author |
| stored form | world `Authored` = `Slot<T>` per field; bytes stay `data` + `sources` (K4) | core |
| history | one published text file per version + `fn from_vN` | author, demanded by rustc |

**Contract** (the core of `worlds.rs` and `lean.rs` put together; compiled there: all of it except `any`, `needed_when`, `given_any`, `Slot::Use`, `Union`/`Map`/`Open`/`Named` of `Kind`)
```rust
pub trait World: Sized + 'static {
    type At<T: Form>;                      // what stands at a field that holds a T
    type Leaf<T: 'static>;                 // what a plain value is
    type Rows<T: Form>;                    // what a list is
    type Sum<One: 'static, All: 'static>;  // a union: ONE alternative (values) or ALL of them (descriptions)
}
pub trait Form: Sized + 'static {
    type In<W: World>: 'static;
    const KIND: Kind;                      // erased: Leaf | Record(&[Row]) | Union | List | Map | Open | Named{id, over}
    fn plain(c: &mut Cur) -> Option<Self::In<Plain>>;   // from a tree that the check has passed
}
impl World for Plain    { type At<T: Form> = T::In<Plain>; type Sum<One, All> = One; /* … */ }
impl World for Authored { type At<T: Form> = Slot<T>;      type Sum<One, All> = One; }
impl World for Words    { type At<T: Form> = Word<T>;      type Sum<One, All> = All; }
impl World for Places   { type At<T: Form> = Place<T>;     type Sum<One, All> = All; }
#[must_use] pub enum Slot<T: Form> { Absent, Given(T::In<Authored>), Expr(..), Use(..), Odd(Tree) }  // Odd = kept, not understood
impl<T> Place<T> {                         // const fns: a condition is made by rustc and stored as data
    pub const fn is(self, v: Lit<T>) -> Fact where T: Seen;          // Secret is not Seen
    pub const fn before(self, o: Place<T>) -> Fact where T: Ordered; // text is not Ordered
    pub const fn shown_when(self, f: Fact) -> Rule;
}
```
`World::Sum` is the one non-obvious part. To a *value* a union is one alternative; to a *description* it is all of them. The enum therefore has two twins, `AuthOne<W>` and `AuthAll<W>`, and the world picks. Without this, higher-kinded data and enums do not go together.

**What the macro emits for one struct** (`worlds.rs`, macro `record!`; lean version `lean.rs`)
```rust
pub struct RetryIn<W: World> { pub first: W::At<u32>, pub most: W::At<u32> }
pub type Retry = RetryIn<Plain>;                                     // the author's name, the author's field types
impl RetryIn<Places> { pub const fn under(p: Path) -> Self { RetryIn { first: Place::at(p.then("first")), most: Place::at(p.then("most")) } } }
impl Form for Retry {
    type In<W: World> = RetryIn<W>;
    const KIND: Kind = Kind::Record(&[Row { key: "first", default: Some(1), kind: || &u32::KIND, .. }, ..]);
    fn plain(c: &mut Cur) -> Option<Self> { Some(RetryIn { first: c.field::<u32>("first")?, most: c.field::<u32>("most")? }) }
}
const _: () = assert!(same(Retry::SHAPE, include_str!("forms/…v1.shape")), "the stored form differs from the published v1 …");
```
Everything else (check, form document, JSON Schema, lint, compatibility, disclosure) is ordinary code over the erased `Kind`. A form made at run time (K8) is the same `Kind` table, owned.

### Trial forms
**T1** `http.request`
```rust
#[form(id = "http.request", version = 2)]
pub struct Request {
    /// Method
    #[or(Method::Get)] pub method: Method,
    /// Path
    pub path: PathText,                            // a named leaf over text: starts with /
    /// Query
    pub query: Vec<Parameter>,
    /// Headers
    pub headers: Vec<Parameter>,
    /// Body
    #[or(Body::None)] pub body: Body,
    /// Idempotency key
    pub idempotency_key: Option<String>,
    /// Return refusals
    #[or(false)] pub accept_rejections: bool,
    /// Attempts
    #[or(3)] pub max_attempts: Between<1, 10>,     // u32 for the code
}
impl Request { const RULES: &[Rule] = &[P.idempotency_key.shown_when(P.method.any(&[Method::POST, Method::PATCH])),
                                        P.headers.rows_unique_by(ParameterIn::ROW.name)]; }
```
The constant 3 is written once; `fill` loses `unwrap_or(DEFAULT_ATTEMPTS)` and `== Some(true)` (input.rs:205-208).

**T3** a union with secrets (`worlds_union.rs`)
```rust
#[form] pub enum Auth { None, Bearer(Secret), OAuth(OAuthApp), /* … 8 */ }
const DE: AuthAll<Words> = AuthAll { none: (), bearer: w("Token"), oauth: w("OAuth-App") };  // every alternative must be named
```
Real output for a missing inner secret: `["/auth/oauth/client_secret: required"]`. "Exactly one" is the enum itself.

**T4** (*sketch*) a condition of the outer record on a field of a nested one: no `within(..)`, the place simply goes deeper.
```rust
const O: OptionsIn<Places> = OptionsIn::under(P.options.path);
const RULES: &[Rule] = &[O.reasoning_effort.shown_when(P.model.any(REASONING)), O.temperature.shown_when(P.model.any(CLASSIC).not()),
                         P.answer_schema.needed_when(P.answer.is(Answer::JSON))];
```
**T7** a group holds groups (compiled; the document closes the cycle through `fn() -> &'static Kind`)
```rust
#[form] pub struct Group { join: Join, tests: Vec<Test>, groups: Vec<Group> }
```
Finding: the plain family does **not** compile for this: `E0275 overflow evaluating Vec<GroupIn<Plain>>: Form`. The macro must replace the struct's own name inside its fields by an empty type `GroupForm` with `In<W> = GroupIn<W>`; the code still sees `Vec<Group>`. For two forms that contain each other the macro cannot see it and the author gets E0275 and writes `#[form(recursive)]`.

**T10** pool settings (compiled as `Retry`): `#[or(1)] min: u32, #[or(10)] max: u32` and `Rule::Must(P.min.before(P.max), "min is not more than max")`. The code reads `pool.max: u32`.

**T13** (*sketch*) no Rust type, the same erased table, owned and stored with a `form` hash:
```rust
let form = Kind::record([row("approve", yes_no()).label("Approve?"), row("why", text().max(500)).needed_when(eq("/approve", false))]).admit()?;
let answer: Tree = form.check(json)?.into_tree();     // three weeks later, against the stored form
```
One line each. T2: `db: Use<Postgres>`, `sql: Literal<Sql>` (a type without `Slot::Expr`), `values: Vec<Any>`. T5: `Patch<T>` is a form with `In<Plain> = Patch<T>`; `Rule::Must(any_of(&[P.title.given(), ..]))`. T6: `Looks { sheet: list(Sheets, (P.login, P.file)), row: columns(Columns, (P.login, P.file, P.sheet)) }`; the loader's arguments are typed places, so a `Use` can feed it (P11). T8: `BTreeMap<String, T>: Form` as `Kind::Map`, a list as a root is only `Vec<T>: Form`. T9: an enum of 3, each a record with its own rules. T11: `Secret` is a leaf; a world `Held` (`At<T> = Given | Missing | Value`) is the edit form. T12: named leaves `Date`, `Decimal` are `Ordered`; rules of a row are `LineIn::ROW`. T14: `#[rest] rest: Open` beside known fields. T15: walk of `KIND` minus the pinned places.

### Documents
Stored (one number is added to today's shape):
```json
{"form": 2, "data": {"method": "POST", "path": null, "headers": [{"name": "a", "value": null}], "retry": {"first": 5}},
 "sources": [{"kind": "expression", "path": "/path", "text": "$input.path"}, {"kind": "expression", "path": "/headers/0/value", "text": "$input.a"}]}
```
For the editor (printed from `KIND` + `Words` + `Looks` + `RULES`, each in its own part, so a label is never next to a type):
```json
{"form": "http.request", "version": 2,
 "shape": [{"key": "method", "kind": "choice", "of": ["GET", "POST"], "default": "GET"}, {"key": "path", "kind": "path", "over": "text"}],
 "rules": [{"show": "/idempotency_key", "when": {"eq": ["/method", "POST"]}}],
 "words": {"en": {"/method": "Method"}, "ru": {"/method": "Метод"}}, "looks": {"/headers": {"widget": "key_value"}}}
```

### Real compiler answers (`exp/bad.sh`)
```text
language without a text     E0063 missing field `retry` in initializer of `RequestIn<_>`
mistyped field in a rule    E0609 no field `idempotncy_key` on type `RequestIn<Places>` … a field with a similar name exists
wrong value in a condition  E0308 expected `Lit<u32>`, found `Lit<Method>`
order of two texts          E0277 the trait bound `String: Ordered` is not satisfied
secret in a condition       E0277 the trait bound `Secret: Seen` is not satisfied
upgrade forgets a field     E0027 pattern does not mention field `trace`
upgrade: mistyped old path  E0609 no field `uri` on type `v1::RequestIn<Authored>`
upgrade: other type         E0308 expected `Slot<String>`, found `Slot<u32>`
upgrade uses a value twice  E0382 use of moved value: `old.url`
unchecked data to the code  E0599 no method named `total` found for struct `RequestIn<Authored>`
stored key renamed          E0080 http.request: the stored form differs from the published v2. Publish v3 (…) and write `from_v2`
```

### Scenarios
- **S1** Old forms *are* in the build: the macro reads `forms/http.request.v1.shape` and writes `mod v1 { struct RequestIn<W> }`. The upgrade is a function `fn from_v1(old: v1::RequestIn<Authored>, aside: &mut Vec<Tree>) -> RequestIn<Authored>`. A field is moved together with its expression, because the `Slot` is moved. Output of the prototype for a node with expressions at both places:
  `("path", Expr("$input.path")), ("headers", List([… ("value", Expr("$input.a")) …])), ("retry", Rec([("first", Int(5))]))`, set aside `[Text("{{ secrets }}")]`.
  The same trait serves actions, triggers, resources, credentials (K9). A flag that is an expression cannot be split into a union: `Slot::known()` returns `Err(slot)`, and the author must send it to `aside`; the user is told.
- **S2** `RULES` are not in the shape but are in the published file, so a tighter limit is seen at build and must be published. For a stored node: warning on an unchanged value at save, error at the run (Kubernetes' ratcheting, stored-config.md). Which nodes break is known only when they are checked.
- **S3** The default is part of `SHAPE`, so changing it is a new version, and `from_v2` receives `Slot::Absent`. One line keeps the old meaning: `max_attempts: old.max_attempts.or(3)`. Without that line old nodes take the new default, and the review sees it.
- **S5** As today: the check of the tree is three-valued and leaves a duty. New: the author's own check gets world `Known` (`At<T> = Known<T>`: value, or not known yet), so forgetting "unknown" is a type error, not a skipped `if` (Terraform's trap, stored-config.md).
- **S8** A plugin's `struct Cron(..)` implements `Form` with `KIND = Named { id: "acme.cron", over: text, needs: "ignore" | "refuse" }`. No orphan problem: the type is its own. An old client draws text; the server runs `Cron`'s check by a function pointer in the statically linked table. A rule is a const value with an id. A new *annotation* is a new world of the plugin: `const AI: RequestIn<acme::Hints>`.
- **S14** The value stays stored and is still checked, as main does (C4). The code gets `Option`; for "shown and required when" the author uses an enum. P4 is only half solved here (weak point 2).
- **S16** Rust field, variant or attribute renamed → `SHAPE` changes → the E0080 above. The author who only wants another Rust name writes `#[key("path")]` and the error goes away.
- **S18** `use` as a leaf: one type `Use<R>`, one `Slot::Use`, one `Named` id. The core's walkers match 6 structural kinds, not 15; a new *structural* kind is a new method in `World` too, and every world, also those of plugins, stops compiling (E0046). That is loud, and it is a break for plugins.

### C1–C18
Better: **C2** (list, map, option as root), **C3** (languages, no closed widget set), **C6/C16** (dangling reference, impossible value type, secret in condition, unordered fields move from lint to rustc), **C8** (Patch, flatten = a field `#[flat] W::At<Common>`; key collision by const comparison), **C12** (no `Seen`, no `Debug` for `Secret`), **C15** (all components, typed), **C14** (shape and words are apart, so labels cannot alarm), **C18** (one table for both).
Same: C1 (kinds become 6 structures + named leaves; notice = a row in `Looks`, unknown kind = `Odd`), C4, C5 (`contains`, `matches`, `*` are methods of `Place`), C7, C9, C10, C11, C13, C17.
Lost: `reserved("old_key")` as an attribute, because the published files know every key that was ever used. Lost: `#[derive(Deserialize)]` as the way in; serde attributes are refused in a form, `#[form]` has its own three (`key`, `flat`, `rest`).

### Cost, measured (1000 records × 8 fields, CPU, my machine, others running)
| emission | debug | release |
|---|---|---|
| structs only | 0.09 s | 0.09 s |
| naive: every world typed and used (`worlds.rs`) | **37 s**, 28 MB | **151 s** |
| lean: family + places + const `KIND` + typed read (`lean.rs`) | 7.3 s, 5.2 MB | 22.8 s, 0.5 MB |

The notes measured 5.5 / 12.9 s for a table with a typed decode, and main pays about 10 ms per struct in debug (P13). So the lean form is no worse than main in debug, but the naive one is five times dearer: **the typed worlds may touch only the edges** (constants, upgrades, the value for the code). Typed `Authored` is emitted only for a form that has an old version; my estimate is up to 30 ms more for each such version (37 s − 7.3 s over 1000 forms).

**Pain removed at the root**: P2 (each fact has its own world), P3, P5, P6, P7, P9, P12; P1 mostly. Not: P8, P10 (it adds the per-form version).
**Weakest points.** (1) The author's struct is not what he wrote. `Request` is an alias of `RequestIn<Plain>`; rustc and the IDE say so, `derive(Clone)` must go through the macro, recursion needs the trick above, and a newcomer who opens the expansion meets four generic associated types. (2) A field shown only when X is still an `Option` that the code unwraps, unless the author chooses an enum; rustc cannot see that `RULES` proved it.

---
# Idea 2: Dialogue

**Claim.** A form is a pure Rust function `fn(&mut Dialogue) -> Done<Request>`. It asks questions; Rust's own `if` and `match` are the conditions. Answers are opaque, so the core can run the function over *all* its ways and fold them into a document.

**Where from, what is new.** Home Assistant makes a form step by code at each request, so nobody knows the whole form (workflow-forms.md:137); Pipedream's `additionalProps` is the same illness (:206). Angular's schema function runs once, but its conditions are closures, so the exported schema has to be guessed from the current value: "the bill for a schema that is code" (schema-libs-and-renderers.md, section 7, Q11). Dialogue keeps the function and does not pay that bill: a value leaves an answer only through `pick` and `when`, and both are recorded.
Prior art outside schemas (from memory): formlets and iTasks (forms as programs), selective applicative functors (listing the effects of both branches), `loom` and symbolic execution (run a program for every schedule). None of the five rivals files has a form function that is unfolded into data. What Rust gives: `Ans<T>` with no `==`, no `Debug` and no copy; scoping and ownership as the graph of dependencies; `match` that must be complete.

**(2) Who owns what.** The function owns shape, order, presence, conditions and defaults, all by *where* a question stands. A question value `q("path", "Path").rule(starts_with("/"))` owns label, widget and value rules. The core owns `Dialogue`, `Done` and the document. Stored form: `data` + `sources` as today; it is *who answers*, not a second model.

**Contract** (compiled in `dialogue.rs`)
```rust
pub trait Who { fn answer(&self, at: &str) -> Option<Tree>; }     // a stored node, a person, a model, an old document, nobody
pub struct Ans<T> { /* private: no PartialEq, no Deref, no Debug, no Clone */ }
impl Dialogue<'_> {
    pub fn ask<T: Value>(&mut self, q: Q<T>) -> Ans<T>;
    pub fn pick<E: Closed>(&mut self, a: &Ans<E>) -> E;           // a real enum, for `match`
    pub fn when(&mut self, c: Cond) -> bool;                      // Cond is data, made by `Ans<i64>::less` and others
    pub fn each<R>(&mut self, key, label, f: impl FnMut(&mut Self) -> Done<R>) -> Rows<R>;
    pub fn rows<R: 'static>(&mut self, key, label, f: Form<R>) -> Rows<R>;   // the way to recursion
    pub fn done<T>(&mut self, make: impl FnOnce(&Given) -> T) -> Done<T>;    // runs `make` only if all answers are there and right
}
pub fn talk<T>(form: Form<T>, who: &dyn Who) -> Vec<Run<T>>;      // one run per way that the answers leave open
pub fn document<T>(runs: &[Run<T>]) -> Vec<(Asked, When)>;        // folds the ways back into questions with conditions
```
One engine, `talk`, gives everything: answered by nobody = the editor's document; by the stored node = the check; with expressions = the check of *all* ways that are still possible; by pins = the form for a language model; by an old document = the upgrade. `Done` is the proof token (K3): only `done` makes it (its field is private; forging it is E0423, see below).
The derive writes only `Closed` for enums without payload. There is no derive for the form.

### Trial forms
**T1** (compiled in this form, `dialogue_use.rs`; `query` and `accept_rejections` left out)
```rust
fn request(d: &mut Dialogue) -> Done<Request> {
    let method = d.ask(q::<Method>("method", "Method").or(Tree::Text("GET".into())));
    let path = d.ask(q::<String>("path", "Path"));
    let headers = d.each("headers", "Headers", |d| { let name = d.ask(q("name", "Name")); let value = d.ask(q("value", "Value"));
                                                    d.done(|g| Header { name: g.take(name), value: g.take(value) }) });
    let (body, key) = match d.pick(&method) {
        Method::Get => (d.done(|_| Body::None), None),
        m => (d.within("body", body), (m == Method::Post).then(|| d.ask(q::<String>("idempotency_key", "Idempotency key")))) };
    let max_attempts = d.ask(q::<i64>("max_attempts", "Attempts").or(Tree::Int(3)));
    …
    d.done(|g| Request { method: g.take(method), path: g.take(path), headers: headers.take(), … })
}
```
Real output, answered by nobody (the document for the editor, before it becomes JSON):
```text
/method            choice  default=GET         always
/headers/*/name    text                        always
/body/mode         choice                      when /method = POST or /method = PUT
/body/content_type text    default=text/plain  when (/method = POST and /body/mode = text) or (/method = PUT and /body/mode = text)
/idempotency_key   text                        when /method = POST
/pause             integer default=1           when not Less("/max_attempts", 2)
```
**T3** `match d.pick(&kind) { Kind::Bearer => { let t = d.ask(q::<Secret>("token", "Token")); d.done(|g| Auth::Bearer(g.take(t))) } … }`; 8 arms, and a missing arm is E0004.
**T4** (*sketch*) the nested form is a function with an argument; `within(..)` and named conditions are gone:
```rust
fn options(d: &mut Dialogue, model: &Ans<String>) -> Done<Options> {
    let effort = d.when(model.one_of(REASONING)).then(|| d.ask(q("reasoning_effort", "Effort")));
```
**T7** compiled: `let groups = d.rows("groups", "Groups", group);`, and the document closes with `/groups/*/groups list of <Group>`.
**T10** `let min = d.ask(q("min", "Min").or(1)); let max = d.ask(q("max", "Max").or(10)); d.rule(min.at_most(&max), "min is not more than max");` (*sketch*; `min.at_most(&max)` needs both to be asked before, or it does not compile).
**T13** (*sketch*) a form without a function: one generic function reads a stored *document* and asks its questions in order, `interpret(doc)`. The law `document(interpret(doc)) == doc` is a property test, and it ties the two halves together.

One line each. T2: `d.need::<Postgres>("db", "Connection")`, `.literal_only()`. T5: `d.change(q("title", ..))` gives `Ans<Patch<String>>`; `d.rule(any_given(&[..]))`. T6: `q("sheet", ..).from(Sheets, (&login, &file))`: a loader can take only what was asked before it. T8: `d.map(key, f)`; `Rows<R>` as the root. T9: `match` with three arms. T11: the edit form is the run whose `Who` answers "held" for secrets. T12: `each` + rules inside the closure, which can also read the outer record by capture (S17 costs nothing). T14: outputs are not asked by anybody; a form function describes them badly, they keep a derive (lost). T15 compiled: `Then(&pins, &nobody)`; with method and body pinned the condition of `/body/json` disappears from the document.

### Documents
Stored: the same `{"data": .., "sources": ..}` as on main, no version number needed for reading. For the editor:
```json
{"form": "http.request", "ways": 14, "ask": [
  {"at": "/method", "kind": "choice", "of": ["GET", "POST", "PUT"], "label": "Method", "default": "GET"},
  {"at": "/idempotency_key", "kind": "text", "label": "Idempotency key", "when": {"eq": ["/method", "POST"]}}]}
```

### Real compiler answers (`exp/badd.sh`)
```text
uses a question of another branch       E0425 cannot find value `k` in this scope
condition before the question it reads  E0425 cannot find value `k` in this scope
condition on a secret                   E0599 no method named `less` found for struct `Ans<Secret>`
looks into an answer                    E0369 binary operation `==` cannot be applied to type `Ans<String>`
forgets an alternative                  E0004 non-exhaustive patterns: `Method::Put` not covered
value with a missing field              E0063 missing field `value` in initializer of `Header`
forges the proof                        E0423 cannot initialize a tuple struct which contains private fields
puts one answer into two fields         E0382 use of moved value: `k`
```
So a dangling reference, a cycle of conditions, a condition on a value that is hidden at that time and an `Option` that was already proved cannot be written at all.

### Scenarios
- **S1** Compiled: `impl Who for FromV1` answers the new questions out of the old document; `/path` came with its expression (`open ["/path: $input.path"]`), `/body/mode` was computed from the flag. Every new question is answered or reported, by construction. But the old addresses are texts: a mistyped one shows as "required" when the published v1 sample is replayed at admission, not at rustc. Weaker than Worlds. The prototype also does not record which old values were taken, so its list of set-aside values is wrong for upgrades.
- **S2** Same as Worlds: a warning on an unchanged value at save, an error at the run; no compiler help, a snapshot test of the document shows the change.
- **S3** Defaults stand in the function; the snapshot test shows a change, `FromV1` pins the old one. Nothing forces the author.
- **S5** The best answer I know: with `method = {{ $input.verb }}` the prototype runs 3 ways and says `wrong on every way ["/path: required"]`, `wrong on some way ["/idempotency_key: required"]`, `open ["/method: $input.verb"]`. The first is an error now, the second a warning, no special rules for three values. After the run there is one way.
- **S8** A third-party question kind is a type with `impl Value`; same named-kind-with-fallback as Worlds. A plugin may add a method on `Dialogue` by an extension trait, e.g. `d.ask_cron(..)`, which is just a function that asks.
- **S14** The question is not asked, so the value is neither checked nor given to the code; it stays stored and is listed: `aside ["/pause"]` in the output. This **changes** main's rule "visibility never waives validation". The reason for that rule falls away: the code cannot see a value that was not asked.
- **S16** Renaming a struct field does nothing to stored data, because the key is the text in `q(..)`. Renaming that text is caught by the snapshot at the test, not by rustc.
- **S18** A new kind is one `impl Value`; the engine has 5 steps (ask, choose, fork, list, reference) and does not match on kinds.

### C1–C18
Better: **C4/C5/C6** (no condition language for the author, no named conditions, no `within`), **C16** (half of the lint is unwritable), **C10** (all ways, exact), **C2, C8** (shared fields = a shared function), S17.
Same: C1, C3, C7, C9, C11, C12, C13 (from the document), C17, C18.
Lost: **C14** for outputs, because an output is not a dialogue; the producer keeps a derived shape. C15 becomes weaker in one point (texts of old addresses). C4 changes as said in S14.

**Cost, measured**: 1000 functions × 8 questions: 4.0 s debug, 31.8 s release; 5 to 22 µs for one `talk` in a debug build.
**Constraints that it bends.** K2: *facts* are written once, but the *name* of a field is written in the struct, the `let` and the key; rustc holds the first two together, nothing holds the key. K7 holds: the document needs no instance.
**Pain removed at the root**: P4 (completely), P6 (most reference mistakes), P7, P13 (no big derive), P8 partly (the client gets conditions already folded).
**Weakest points.** (1) The number of ways is the product of the forks: 12 independent switches are 4096 runs, which is the budget of the prototype. Inside `each` and `rows` the forks could be counted separately, since the outer function cannot look into `Done<R>`, but that is **not built**; without it an expression in each of 20 rows is refused. The folded conditions are also longer than an author would write (see `/body/content_type`). (2) "Pure function" is a promise. `if SystemTime::now()…` compiles; the engine notices only a different number of forks. And nothing is `const`: a duplicate key or a wrong default is found at admission, not by rustc.

---
# 3. Which one, and what the other gives
Worlds wins on stored data over years (S1, S3, S16 at rustc), on languages and on outputs; Dialogue wins on conditions (P4, S5, S17) and on the length of the unusual forms. The project's constraints K2 and K9 ask for the first. What is worth carrying over, with the name of its source: from **Dialogue** the check over *all remaining ways* in place of a three-valued evaluator (it works over the `Kind` table as well), and "whoever fills in the form is a `Who`": pins, model, person, old document.
What I would not defend in either: the naive emission of idea 1, and closures as rules.
