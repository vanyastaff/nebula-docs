# Ideas from the seat of the maintainer of the core and of the editor (`growth`)

Code read: `crates/schema/src/{field,widget,form,compat/mod}.rs`, `crates/validator/src/rule/*`, `crates/action/src/upgrade.rs`, `crates/plugin-http/src/input.rs`, the diff of #1299.
Short names: SM, SD, CTY, KX = prefixes of `rivals/stored-config.md`; E4, A = those of `rivals/schema-libs-and-renderers.md`; `exp` = `./work-rust-crates/exp`.

**What makes growth dear today.** Three things are mixed in `enum Property`: how data is built (record, list), what it is called (code, file, notice), and what is said about it (13 shared slots, `field.rs:92`).
So the cost is *kinds x walks*. `Property::List|Object|Mode` stands in 15 of the 17 walk files I counted (32 lines in `lint/mod.rs`, 17 in `field_tree.rs`, 11 in `json_schema.rs`).
Eleven of these files hold 61 `_ =>` arms (counted by text; not every one is on a kind), so rustc can stay silent at a forgotten place.

| | 1. Six shapes and words | 2. Dated facts | 3. One judge |
|---|---|---|---|
| The schema *is* | a tree of a closed grammar with open names | a table of facts, each with a date | a program that judges what is known |
| Closed / open | shapes closed; names, words, projections open | readers closed; columns open | instructions closed; kinds, checks, questions open |
| Growth is | a new word: 1 impl, 0 projections | a new column: 1 impl per reader | a new check: a subprogram; a new instruction: 5 methods |
| Forgotten place | E0046 in the word or the projection | E0599 at the reader; E0080 for the past | E0046 in the instruction; the *law test* for its meaning |
| Stored data moves by | steps, checked against a committed old form | the difference of two dates (nobody writes steps) | steps, proven on "every value of the old form" |

**Shared by all three: conditions in Rust** (from `exp/handles.rs`; new: values are typed too, the path goes through nested structs, the block says "only when"). Compiled: `proto/growth/src/bin/cond.rs`.
```rust
const REASONS: Cond = at!(Chat, model).is_one(&[Model::O3, Model::O4Mini]);              // const data: ["model"] in ["o3","o4-mini"]
static UNDER: &[Under<Chat>] = &[only(at!(Chat, options.effort), &REASONS), only(at!(Chat, options.temperature), &Cond::Not(&REASONS))];
```
```
options/effort only when model in ["o3", "o4-mini"]            | is_one(&["o5"])        -> error[E0308]: mismatched types ... expected `Model`, found `&str`
options/temperature only when not(model in ["o3", "o4-mini"])  | at!(Chat, options.efort) -> error[E0609]: no field `efort` ... a field with a similar name exists
```
`only` takes `Place<S, Option<T>>`, so "conditional but not optional" is a type error; the lints "impossible value" and "dangling reference" are not needed for derived forms. Limit: no path through `Option`, `Vec` or an enum.
The prototype carries Rust names; the real derive maps them to stored keys (`serde(rename)`), which I did not build.

---
## Idea 1. Six shapes and words
**Core claim.** The schema is a tree of six shapes that hardly ever change; everything else is a *word* or a *name*, a Rust value that carries its id, its data, its check, its compatibility law and its export, so no projection has to know it.

**From**: a named kind over a known shape (taxon `Semantic{name,args,representation}`, `rivals/rust-crates.md` §1b); attribute = Rust value (`bevy_reflect/src/attributes.rs:27-36`); an annotation with its own breaking rule (SM `prelude.smithy:82-117`);
`{id, payload}` + revivers and exact/looser export (E4 `SchemaRepresentation.ts:25-28,64-67`); shape apart from value rules (KX `structural.go:27-37`).
**New**: all four in one trait without default methods, tied to the Rust type of the field; the reader table (who can revive an id) is collected from the admitted forms, nobody registers; one walk per *arity* (schema, schema+value, schema+schema).

### Contract
```rust
pub enum Shape<R> { Leaf(Leaf), Record(Vec<Field<R>>), List(R), Dict(R), Union(Tag, Vec<Arm<R>>), Any }   // closed, 6
pub enum Leaf { Null, Bool, Int, Number, Text, Secret, Use }              // who holds the value: open data, the vault, a chosen component
pub struct Field<R> { key: Key, need: Need, node: R, words: Words }       // facts of the place
pub enum Need { Must, May, Else(fn() -> Value) }                          // presence has ONE owner; Else = the default, filled in by the server
pub struct Node  { name: Option<Name>, shape: Shape<NodeId>, words: Words }      // facts of the type; a kind = name + shape
pub trait Word: Sized + Sync + 'static {        // NO method has a default
    const ID: &'static str;                     // "acme.iban@1"
    type On;                                    // Text, Int, Record, Anything: rustc refuses it on another field
    const DUTY: Duty<Self>;                     // Look | Check(fn(&Self, &Value) -> Result<(), Fault>)
    fn json(&self) -> Value;  fn read(v: &Value) -> Option<Self>;
    fn meet(outer: Self, inner: Self) -> Met<Self>;                       // law when `flatten` or an outer record adds the same word
    fn change(old: Option<&Self>, new: Option<&Self>) -> Change;          // Same | Looks | Wider | Tighter
    fn export(&self) -> Export;                                           // Exact(json) | Looser(json, why) | Not(why)
}
pub trait Reading { type Out;  fn leaf(..); fn any(..); fn list(..); fn dict(..); fn record(..); fn union(..); fn again(id) -> Self::Out; }   // a projection
pub trait Passage { type Out;  /* the same seven, with the value beside: check, prepare, disclose, redact, to wire */ }
pub trait Pairing { type Out;  /* the same seven for two nodes: fits, successor */ }
impl Graph { fn read<R: Reading>(&self, r) ; fn pass<P: Passage>(&self, v, p) ; fn pair<P: Pairing>(&self, other, p) }  // the ONLY recursion: 3 functions
```
The drivers own what each walk repeats today: recursion, budgets, addresses, rows, aliases, choice of the variant, "a parent's prohibition covers the subtree". A clippy deny of `wildcard_enum_match_arm` in the crate keeps `_ =>` out of readings.

**Who owns what**: shape: the Rust type. Presence: `Need`. Value rules: words with `Check`. Presentation: words with `Look`. Conditions: the record (`Under` blocks). Stored form: key, aliases, tag, and the committed file `forms/<id>@<rev>.json`. Secrecy: the leaf, so no word can forget it.

**The derive emits** a const table (as compiled; 8 fields are 8 lines) plus the decode through serde. It does not know any word: `#[rule(X)]` and `#[look(X)]` pass the expression `X` on.
```rust
impl Form for Payout { const TAB: &'static Tab = &Tab { name: Some("bank.payout"), shape: TabShape::Record(&[
    Field { key: "iban",  need: Need::Must, node: || String::TAB, words: &[word::<String, _>(&Label("IBAN")), word::<String, _>(&acme::Iban)] },
    Field { key: "at",    need: Need::Must, node: || acme::Cron::TAB, words: &[] },
    Field { key: "tries", need: Need::Else("3"), node: || u32::TAB, words: &[word::<u32, _>(&Range(1, 10))] }, .. ]) }; }
```

### Where today's 15 kinds go
| Shape or leaf | Name over a shape (one file each, no projection) | Neither |
|---|---|---|
| String, Secret, Number, Boolean, Object→Record, List, Mode→Union, Use, Json→Any | Select = Union of names, or Text + word `options`; Code = Text + `language`; File = Union(inline, link) + `accept`, `max_size`; Dynamic = Dict(Any) + `columns_from` | Notice: a `Look` word of the record (`note(after, text)`), it has no value. Unknown: a name nobody knows, over a shape that everybody knows |

### Forms
```rust
// T1. A default is written once, has the type of the field, and the code gets a u32.
#[derive(Form, Deserialize)] #[form(id = "http.request")]
struct RequestInput {
    #[look(label("Method"))] #[otherwise(HttpMethod::Get)] method: HttpMethod,
    #[look(label("Path"), example("/orders/42"))]          path: String,
    #[look(widget(key_value()))]                           query: Vec<Parameter>,             // a list or a dict that is absent is empty: a law of the shape
    #[look(widget(key_value()))] #[rule(unique_by("name"))] headers: Vec<Parameter>,
    #[otherwise(Body::None)]                               body: Body,
    idempotency_key: Option<String>,
    #[otherwise(false)]                                    accept_rejections: bool,
    #[otherwise(3)] #[rule(range(1, 10))]                  max_attempts: u32,
}
// T3
#[derive(Form)] #[form(tag = "type")]
enum Auth { None, Basic { user: String, password: SecretText }, Bearer { token: SecretText }, Header { name: String, value: SecretText },
            Query { name: String, value: SecretText }, Digest { user: String, password: SecretText }, Hmac { key: SecretText, #[otherwise(Sha::S256)] hash: Sha }, OAuth(Use<OAuth2Login>) }
// T4
#[derive(Form)] #[form(under(REASONS, must(options.effort)), under(not(REASONS), may(options.temperature)))]
struct Chat { model: Model, options: Options, tools: Vec<Tool>, answer: Option<JsonSchemaDoc> }          // JsonSchemaDoc: a name over Any with a Check word
// T7: references are `fn() -> &'static Tab`, so a type may contain itself
#[derive(Form)] #[form(tag = "is")]
enum Filter { Test { column: String, op: Op, value: Value }, All { of: Vec<Filter> }, AnyOf { of: Vec<Filter> } }
// T10
#[derive(Form)] #[form(rule(ordered(min, max)))]
struct Pool { #[otherwise(1)] #[rule(range(0, 1000))] min: u32, #[otherwise(10)] #[rule(range(1, 1000))] max: u32, #[otherwise(Duration::from_secs(30))] wait: Duration }
// T13: the same words, the same graph, no Rust type. Stored as the editor document; read back through the reader table.
let form = Graph::record("approval.travel").field("amount", number().must().rule(range(0, 5000)).look(label("Amount")))
    .field("iban", text().rule(acme::Iban)).field("reason", text().may()).under(eq("amount", ..)).build(&budget)?;
let asked: Value = form.read(&mut Document);        // three weeks later: Graph::from_document(&asked, &words)?.check(answer)
```
T2 `connection: Use<Postgres>`, `#[rule(no_expression())] sql: String`, `args: Vec<Value>`. T5 `title: Patch<String>` (a name over a union), rule `at_least_one(title, body)`. T6 `sheet: Picked<Sheets>`, `row: Row<Columns>`, each a name + word `asks(source, from)`; T8 `BTreeMap<String, T>` = Dict, `Vec<T>` as root.
T9 an enum, `Cron` a name over Text. T11 leaves `Secret`; disclosure is one `Passage`. T12 `Decimal`, `NaiveDate` are names over Text with a Check and an order. T14 Record + `rest: Dict(Any)`. T15 `Reading` JsonSchema over a graph with the pinned fields taken out; `lost` goes into the tool text.

**Stored** (K4 kept): `{"form":"bank.payout@2","data":{"iban":"GB82..","tries":3,"only":{"is":"all","of":[]}},"sources":[{"kind":"template","path":"/at","text":"{{ .. }}"}]}`.
The default is written into `data` when the node is saved, so the document says what will run.
**For the editor** (real output of the prototype, cut):
```json
{"name":"bank.payout","shape":"record","fields":[
 {"key":"iban","must":true,"is":{"shape":"text"},"checks":{"acme.iban@1":{}},"looks":{"label":"IBAN"}},
 {"key":"at","must":true,"is":{"name":"acme.cron@1","shape":"text"}},
 {"key":"tries","else":3,"is":{"shape":"int"},"checks":{"range":[1,10]}},
 {"key":"only","must":true,"is":{"id":4,"shape":"union","tag":"is","arms":[..{"tag":"all","is":{"shape":"record","fields":[{"key":"of","is":{"shape":"list","of":{"again":4}}}]}}]}}]}
```
The client needs six drawings and one rule per slot: a `looks` it does not know is ignored; a `checks` it does not know is shown as "checked when saved"; a `name` it does not know is drawn as its shape; a `shape` it does not know makes that field read-only JSON.
One version number is left for the grammar (it rises only when a shape or a slot is added); a word carries its own `@n`.

### Compiled: `proto/growth/src/bin/words.rs` (178 lines, serde_json, rustc 1.101.0, edition 2024)
A graph from const tables, two projections, the value walk, a third-party check (`acme.iban@1`, mod 97) and kind (`acme.cron@1`), a recursive filter.
```
LOST  ["iban: acme.iban@1 (check digits are not in the pattern)"]                     # JSON Schema got the looser pattern and says so
JUDGE ["/iban acme.iban@1: check digits are wrong", "/tries range: not in 1..=10", "/only/of/1/of/0/column required"]
DIFF  range 1..=20 -> 1..=10 Tighter; label Looks
error[E0046]: not all trait items implemented, missing: `again`      # a projection that forgot recursion (feature bad_reading)
error[E0046]: not all trait items implemented, missing: `change`     # a word without its compatibility law (bad_law)
error[E0277]: a word for `Text` cannot stand on a field of type `u32`     # IBAN on a number (bad_carrier)
```
Not compiled: the macro itself (tables written by hand as it would emit them), `meet`, `Passage`, `Pairing`, `Under` in the graph, reviving from JSON. `Else` is JSON text there, not a typed value.

### Scenarios
- **S1** Steps are data as today (`move`, `replace`, `set_missing`, `remove`), plus `into_arm`. The test that the derive emits runs their paths over the committed `forms/x@1.json` and `Self::TAB`: a mistyped old path fails in `cargo test`, not when a node moves. The unit is a form id, so triggers, resources and credentials get it by the same call.
- **S2** `Pairing` calls `Word::change` → `Tighter` → the release report names field, word and old/new value. On save an error at an unchanged value is a warning (ratchet, KX `ratcheting.go:149-154`); at run it is an error.
- **S3** Old nodes keep the default that is in their `data`. The report says "default changed, stored nodes do not follow".
- **S5** The value walk gives each word Known or Pending. An expression in a deciding field makes the block pending with a reason; it is judged again on the result.
- **S8** The core of this idea, see the output above. The plugin links its `Word`; admission reads the tables and puts each word it meets into the reader table, so a run-time form may use it as well.
- **S14** A value whose block does not hold is no value of the form: the editor moves it to `aside` in the stored document, the code gets `None`, a direct API call with it gets `not_applicable`.
- **S16** A renamed Rust field changes the key; the emitted test compares the table with `forms/x@N.json` and asks for `was("old")` or a new revision. It is a test, not rustc.
- **S18** A *name* or a *word*: one file. A *leaf* such as `use`: E0004 in every `Reading`, `Passage`, `Pairing`, plus the value tree and `sources`. My estimate for #1299 is about 10 schema files in place of 24, and none forgotten silently.

**Better**: C1, C3, C7, C8, C10, C13, C14, C16. **Same**: C2 (more roots), C4–C6, C9, C11, C12, C17, C18, C15 (all forms). **Lost**: `Property` as a public enum; per-kind widget enums (a wrong widget is refused by `On`, not by an enum); old wire v1–v4 need one reader that lowers them.
**Removes at the root**: P1 (kinds x walks becomes kinds + walks), P9; also P2 (equality of shapes never sees a `Look`), P3, P7, P10 (7 → 1 + one per word).
**Weak points.** (1) A name is weaker than a kind: an old client draws File as a union of two raw records, correct and ugly; and people will argue for each thing whether it is a name or a shape.
(2) `dyn Word` trusts the author: `change` may lie, `export` may be stricter than the check. rustc proves that an answer exists, not that it is right; it needs a shared test kit (`word_laws!`) with samples, or idea 3.

---
## Idea 2. Dated facts
**Core claim.** The schema is a ledger of facts `(field id, column, value, since release)`; the form of today, the form of March, the compatibility report and the move of stored data are four queries on one table, so nobody writes an upgrade for what the table already says.

**From**: history marks from which old shapes are computed (TypeSpec, `rivals/config-languages.md` §4 Q8), with its holes closed (changed default, changed limit, a converter); `addedDefault` in the schema (SM `prelude.smithy:513-522`);
`storedVersions` (KA `types.go:376-384`); a format registry under version control (`serde-reflection/src/lib.rs:9-12`); entity tables of game engines.
**New**: a column knows not only whether a change breaks, but how the *data follows*; rustc compares the Rust type with the committed ledger; an absent value gets the default *of the release that stored it*.

### Contract
```rust
pub struct Fact  { id: Id, col: &'static str, val: Val }                          // the derive emits only these: the form of today
pub struct Dated { rel: u32, id: Id, col: &'static str, val: Option<Val> }        // None = the fact ended. Committed: forms/http.request.rs, written by `task forms:record`
pub const fn recorded(now: &[Fact], ledger: &[Dated]);                            // panics at compile time when they differ
pub trait Column: 'static {                                                       // no defaults
    const NAME: &'static str;  type Val: FactValue;  type On;
    const UNKNOWN: Unknown;                                                       // Ignore | SayServerChecks | Refuse: what an old reader does
    fn meet(outer: Self::Val, inner: Self::Val) -> Result<Self::Val, Clash>;
    fn change(old: Option<&Self::Val>, new: Option<&Self::Val>) -> Change;        // who notices: stored data, producer, form client, nobody
    fn carry(old: Option<&Self::Val>, new: Option<&Self::Val>, m: &mut Mover);    // what the stored value does: move, fill in, ratchet, set aside, ask
}
pub trait Reads<C: Column> { fn cell(&mut self, id: Id, val: &C::Val); }          // one cell of the matrix reader x column
columns!(Key, Is, In, Need, Else, When, Tag, Label, Widget, Range, Source, ..);   // emits `trait Reader: Reads<Key> + Reads<Is> + ..`
impl Ledger { fn as_of(&self, rel) -> Table; fn change(&self, a, b) -> Report; fn bring(&self, a, b, doc) -> Moved; }
```
**Who owns what**: each fact has one column, a column has one owner crate. Shape is the columns `is`, `in`, `tag`; presence `need`, `else`; presentation `label`, `widget`, `order`; conditions `when`; stored form `key`, `alias`, `secret`. `id` is the *first* key a field ever had. It is in no stored document, only in the ledger.
A third-party column is not in `columns!`; it comes in the same `Fact` with its trait object and answers the readers through `export` and `UNKNOWN`.
**The derive emits** `const NOW: &[Fact]` (3 to 6 rows per field), `const _: () = recorded(NOW, include!("forms/http.request.rs"));` and the decode.

### Forms
```rust
// T1: the struct of idea 1. What is new shows in release 2, when the author renames `max_attempts` and moves it into `delivery`:
struct Delivery { #[id("max_attempts")] #[otherwise(5)] #[rule(range(1, 10))] attempts: u32 }
// without #[id] rustc stops; with it, the ledger gets  2 max_attempts key "attempts" | 2 max_attempts in "delivery" | 2 max_attempts else 5   and no step is written.
// T3: the enum of idea 1; an arm is a row too, so a renamed variant is the same case: #[id("token")] Bearer { .. }
// T4: UNDER becomes facts:  options.effort  when  {"in":["model",["o3","o4-mini"]]} ;  options.effort  need  "must"
// T7: rows belong to a type and refer to types by id:  filter/all/of  is  {"list":"filter"}   (no recursion in the table at all)
// T10: a flag split into a union is the one thing that a difference cannot tell. The author writes a function on the new field, and says from which rows it reads:
#[derive(Form)] struct Pool { #[otherwise(1)] min: u32, #[otherwise(10)] max: u32, #[made_from(["fast", "wait_ms"], Wait::from_flags)] wait: Wait }
// T13: a ledger with one release, stored next to the question; when the person edits the form, release 2; the answer comes with `rel` 1 and `bring` moves it.
let form = Ledger::new("approval.travel").field("amount", |f| f.is(Number).must().range(0, 5000).label("Amount")).open()?;
```
T2 `is {"use":"postgres.database"}`. T5 `is {"patch":"text"}`. T6 column `source`; the loaded columns are facts dated by a hash of the answer, so S9 is a `change` between "as seen" and "now". T8 `is {"dict":..}`. T9 `Cron` as in idea 1. T11 `is "secret"`.
T12 column `format`. T14 `rest any`. T15 a reader that skips the pinned ids.

**Stored**: `{"form":"http.request","rel":1,"data":{"tries":7,"trace":true},"sources":[]}`; only what a person typed is in `data`.
**For the editor** (rows, sent for one release; the client groups by `in`): `{"form":"http.request","rel":2,"rows":[{"id":"opts","key":"options","is":"record"},{"id":"tries","in":"opts","key":"max_attempts","is":"int","else":5,"range":[1,10],"label":"Attempts"}]}`

### Compiled: `proto/growth/src/bin/ledger.rs` (44 lines)
```
bring(1→2, {"tries":7,"trace":true})  {"options":{"max_attempts":7}}   ["set aside /trace = true", "/tries -> /options/max_attempts"]
bring(1→2, {})                        {"options":{"max_attempts":3}}   ["/tries -> /options/max_attempts", "/options/max_attempts keeps the default of release 1: 3"]
error[E0080]: evaluation panicked: the form differs from its ledger: run `task forms:record` and say what became of the old facts      # renamed field (bad_ledger)
   | const _: () = recorded(NOW, LEDGER);
error[E0599]: ... its trait bounds were not satisfied ... `Cli: Reads<Range>`                                                         # a reader without a cell (bad_reader)
```
Not compiled: `change`, `carry`, `made_from`, third-party columns, `task forms:record`. Values are texts there. The const comparison is quadratic; a real one compares one hash per type.

### Scenarios
- **S1** Rename, move and changed list row (rows of the item type) come from the difference. Union out of a flag: `made_from`. There is no path to mistype; a wrong name in `made_from` is not in the ledger and fails in `recorded`. Expressions move with their address, except under `made_from`: those are set aside and shown.
- **S2** `Range::carry` files the 200 nodes as "fits release 1 only". The node still opens and other fields can be edited: a value is judged by the facts of its own release until somebody touches it. At activation the new limit counts.
- **S3** The best answer of the three: absent stays absent, and `else` as of the stored release is used. The editor can say "the default was 3, new nodes get 5".
- **S5** As today; conditions are facts and are judged with pending answers.
- **S8** A plugin's column arrives with name, value, `UNKNOWN` and laws. IBAN: `SayServerChecks`. Cron: `is {"name":"acme.cron","over":"text"}`.
- **S14** The value stays in `data` and is marked by `when`; code gets `None`. When the condition itself changes between releases, `When::carry` sets the value aside with a note.
- **S16** The best answer of the three: **rustc** stops the build for a renamed field, variant or serde attribute, in the crate of the author, before any test.
- **S18** A new kind = a new value of `is` (each `Reads<Is>` has one exhaustive `match`) and maybe a column: E0599 for each reader without a cell. With 8 readers a column costs 8 cells, many of them empty.

**Better**: C3, C8 (`reserved`, aliases follow from the ledger), C13–C16. **Same**: C1, C2, C4–C7, C9–C12, C17, C18. **Lost**: C15's hand-written `move_value` (derived); C16's codes for a key used twice in time (now a compile error).
**Removes at the root**: P5 and P2; helps P1 (readers never recurse), P3, P10 (one release per form).
**Weak points.** (1) The ledger is one more file in every plugin: two branches that change one form conflict in it, and a form that is not released yet must be squashed by the tool, or the history fills with noise. The compile error names the ledger, not the field (a const panic takes only a fixed text).
(2) A table is a bad shape for work that is a tree. Value checks and JSON Schema have to build the tree again from `in`, so there is still a second model inside; and the matrix makes maintainers write empty cells, which is a habit that hides the one that mattered.

---
## Idea 3. One judge
**Core claim.** The schema is a small program, and there is one function `judge(program, what is known)`; a check, a check with expressions in it, "does A fit into B", "does old data pass", "can this ever be true" and "is this upgrade right" are the same call with a different amount of knowledge.

**From**: typed unknown values with refinements (CTY `docs/refinements.md:32-47`); the plan is the compatibility check (`phon-engine/src/plan.rs:5-10`); `old.subtract(new)` with a third answer (jsonschema `canonical/mod.rs:63-89`);
rules that carry their portable meaning in the same file (protovalidate `validate.proto:86-102`, `:3091`); abstract interpretation from compilers.
**New**: nebula has separate code for validation (1013 lines), pending obligations, compatibility (993) and impossible conditions (304); here they are one evaluator over a scale from "this value" to "nothing", with **one law** that a test can check for every pair of forms; and an upgrade is run on *all values of the old form at once* before it meets a node.

### Contract
```rust
pub enum Know { Absent, Is(Value), Sealed, Chosen(ComponentRef), Int(Range), Number(Range), Text(TextFacts), Rec(Map<Key, Know>, Rest), List(Box<Know>, Len),
                Maybe(Box<Know>), One(Vec<Know>), Any }                            // more knowledge = fewer values; Sealed never yields its content
pub enum Op { Kind(Kind), Range(..), Most(..), Match(Pattern), OneOf(..), At(Key, Need, Prog), Each(Prog), Entries(Prog), Alt(Tag, Arms), When(Test, Prog),
              Group(GroupRule, Keys), Same(ProgId), Call(Id, Args, Prog), Say(LookId, Json) }            // closed, about 20; data, not code
pub trait Instruction {                                                           // one impl per instruction, no defaults
    fn judge(&self, k: &Know, cx: &mut Case);                                     // notes: No(code) | Open(reason); silence = yes
    fn widest(&self, k: Know) -> Know;                                            // what is known about a value that passed
    fn given(&self, k: &Know) -> Residue;                                         // the program that is left when this much is known
    fn export(&self) -> Export;  fn read(v: &Json) -> Result<Self, Fault>;
}
pub fn judge(p: &Prog, k: &Know, natives: &Natives) -> Notes;    pub fn widest(p: &Prog) -> Know;    pub fn given(p: &Prog, k: &Know) -> Prog;
pub trait Native { const ID: &'static str; type On; const PORTABLE: &'static [Op]; const SAMPLES: &'static [(&'static str, bool)]; fn check(v: &Self::On) -> Result<(), Fault>; }
```
| Question | Call |
|---|---|
| check before the run / after it | `judge(p, Rec{ model: Text, tries: Is(3) })` / `judge(p, Is(v))`; only a judgement of `Is` with no note makes `ResolvedValues` (K3) |
| output of A into input of B | `judge(b, widest(a))` |
| new release against stored nodes | `judge(new, widest(old))` |
| condition that can never hold | `test(c, widest(p)) == No` |
| upgrade | `judge(new, steps(widest(old)))` has to be silent |
| form with pinned or loaded parts | `given(p, known)`: T15 pinned values, T6 columns, the visible part for the editor |

**Who owns what**: all facts are instructions at one place; `Say` never adds a note, so presentation cannot change an answer by construction. Shape = `Kind`, `At`, `Alt`, `Each`. Presence and conditions = `Need`, `When`. The stored form = the program itself, committed as `forms/<id>@<rev>.json`.
**The derive emits** `const PROGRAM: &[Op] = &[Kind(Rec), At("model", Must, &[Kind(Text), OneOf(&["o3","gpt-4o"]), Say("label","Model")]), At("tries", Else("3"), &[Kind(Int), Range(1,10)]), When(REASONS, &[At("effort", Must, ..)])]` and the decode.

### Forms
```rust
// T1, T3, T10: the structs of idea 1; `ordered(min, max)` is Group(Ordered, ["min","max"]), `Auth` is Alt("type", [..]).
// T4: the block is a sub-program, so rules and fields for reasoning models stand together
#[derive(Form)] struct Chat { model: Model, #[when(REASONS)] reasoning: Option<Reasoning>, #[when(not(REASONS))] sampling: Option<Sampling>, tools: Vec<Tool>, answer: Option<JsonSchemaDoc> }
// T7: Same(ProgId) is a back edge; `widest` stops at it with Any for the inner part, so the answer there is Open, never a wrong Yes
// T13: a person's form is a program by birth; `Prog::read` checks it (budget, no unknown instruction) and it is judged by the same function
let p = Prog::read(&json!([["kind","rec"],["at","amount","must",[["kind","number"],["range",0,5000],["say","label","Amount"]]]]), &natives)?;
// S1: an upgrade
upgrade!(from 1: move_value("/retries", "/tries"), set_missing("/tries", 3), set_missing("/effort", "low"));    // emits a test: judge(PROGRAM, steps(widest(old))) is silent
```
T2 `Kind(Use)`, `Forbid(Expression)`. T5 `Alt` of keep/clear/set. T6 `given(p, columns)`. T8 `Entries`; any program may be the root. T9 `Alt` + `Call("acme.cron")`. T11 `Sealed`: rules see length only by named instructions. T12 `Each` + `Group(Unique)`; `Call("decimal")` with an order. T14 `Rec(.., Rest::Any)`. T15 above.

**Stored**: `{"form":"chat@2","data":{"model":"o3","tries":3,"effort":"low"},"origin":{"default":["/tries"]},"sources":[]}`. The judge fills a default in and *says that nobody typed it*, so the editor can offer the new default (S3) and an upgrade can tell the two apart.
**For the editor**: the program is the document. The client does not follow nine rules in prose (P8); it runs the judge, our Rust as WASM, and draws from `Say` and the notes. A client in another language has about 20 instructions and one file of vectors `(program, know, notes)` made by our own tests.

### Compiled: `proto/growth/src/bin/judge.rs` (106 lines, 9 instructions)
```
1 a value                      [/tries: No("out of range"), /effort: No("required"), /iban: No("acme.iban@1")]
2 same form, client w/o acme   [/iban: Open("acme.iban@1")]                                   <- another value; not green, not red
3 model is an expression       [/model: Open("may not be a choice"), /effort: Open("depends on an open condition")]
4 output of A into this input  [/tries: Open("may be absent"), /tries: Open("may be out of range"), /iban: Open("wrong kind")]
5 old form into new, no steps  [/retries: Open("unknown field"), /tries: No("required"), /effort: Open("depends on an open condition")]
6 a wrong step                 Err("the old form has no `retry`")
7 old form after the steps     []                                                              <- the upgrade is right for every old node
8 lint                         a condition on a model never offered: No
LAW: 144 cases (16 said yes, 36 said no, the rest open), 0 broken
```
**The law**: if `judge(q, widest(p))` is silent, `q` takes every value that `p` takes; if it says No, `q` takes none. The test tries small values against all pairs of four forms. It found two faults in my own first version: a wrong *optional* field counted as "No" (116 broken cases of 976), and unknown fields were let through in one place and not in the other (64).
After both fixes 0 (fewer cases, since closed records refuse more samples). This is what the maintainer buys: a new instruction is not finished until the law holds for it.
Not compiled: `Need::Else`, the trait `Instruction` (the prototype has a `match` with wildcards, the very fault of today), `given`, `Alt`, `Same`, secrets, WASM, `origin`. A map of four forms proves an idea, not a design.

### Scenarios
- **S1** Lines 5 to 7 above. A mistyped old path is an `Err` of the emitted test; a forgotten step is a note with its address. Expressions: `Know` of their declared result travels with the step, so the same proof covers them. Same call for triggers, resources, credentials.
- **S2** `judge(new, widest(old))` says at release time `Open("may be out of range")`; then the catalog judges the 200 nodes and names them. Editing: notes at addresses that the edit did not touch are warnings.
- **S3** `origin.default`: old nodes keep 3, and it is visible that nobody chose it.
- **S5** Line 3. After the run the same program judges `Is(result)`; nothing is written for the second check.
- **S8** `Native` = id + portable part + server function + samples. Line 2 is the old client: it runs the portable part and shows "will be checked by the server". The samples test that the portable part never refuses what the server takes. A cron editor is `Say("acme.cron-editor", ..)` with a `Kind(Text)` under it.
- **S14** `given` drops the block; the value goes to `aside`; the judge on a direct API call says `unknown field` for a key whose block does not hold.
- **S16** Line 5 as a test: the committed `forms/x@N.json` against `PROGRAM`. Later than rustc, but it says *what* breaks: `/retries unknown, /tries required`.
- **S18** A new kind of data = a value of `Kind`, of `Know`, and perhaps an instruction: 5 methods in one file (E0046), then the law test. The questions in the table do not change. JSON Schema and the drawing are the only two readers of the program itself.

**Better**: C4–C7, C10, C14, C15, C16 (lints about values become questions), C17 (notes keep `No` and `Open` apart). **Same**: C1–C3, C8, C9, C11–C13, C18. **Lost**: findings of `compat` in the words of today (`FieldTypeMismatch`); readable structural lints such as "secret in a condition" stay separate.
**Removes at the root**: P8 (the client's half is the same code), P5; helps P1, P6 (what does not run in rustc runs in the emitted test), P9.
**Weak points.** (1) `Know` forgets relations: "effort is there exactly when model is o3" becomes "maybe there", so honest edges between two conditional forms answer Open. More precision (split by tag value) costs budget and explanation. Too many Opens and people stop reading them.
(2) A program is harder to read than a tree. A foreign client, a JSON Schema and a language model all want fields, not instructions, and the WASM judge is a second artefact to ship, version and debug in the browser; whoever writes a client without it is back at P8 with better test vectors.

---
## What I would take into a second round
- The seat's question ("each fact and each walk once, rustc names the forgotten place") is answered most directly by **idea 1**; it is also the cheapest from main: `form.rs` and `json_schema.rs` can become `Reading`s one by one while `Property` is still there.
- Idea 1 has no proof that a word's laws are *right*; the law test of idea 3 is exactly that proof. Idea 1 has S16 only as a test; `recorded` of idea 2 gives it to rustc.
- All three rest on one decision that is not mine alone: **a default is filled in by the server and shows in the Rust type** (`u32`, not `Option<u32>`). Without it P3 stays, whatever the schema is.

**Prototype**: `prototypes/growth` (`cargo +1.101.0 run --offline --bin words|ledger|judge|cond`; features `bad_*` show the compiler errors). Error texts above are shortened, not changed.
