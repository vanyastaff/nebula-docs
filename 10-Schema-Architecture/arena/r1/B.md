# B, Shapes and words: round 1
Prototype: `prototypes/B1` (crates `core` = `shape`, `macros`, `acme` = a stranger, `forms`; apart: `mistakes`, `bench`).
Run: `cd prototypes/B1 && CARGO_TARGET_DIR=$PWD/target cargo test --offline -j2` → **41 tests pass** (15 emitted by the derive, 26 written). `sh mistakes/run.sh` → 18 mistakes, 18 compiler errors, 1 control that compiles.
Marks: **run** = compiled and tested, **paper** = designed only, **lost**.

## 0. The answer to the judge's question
*"Show the second and third recursion compiled with a condition block, a secret and a `Use` in the form. Who finds a word whose check, export and change contradict each other?"*

1. Both recursions exist, once each (`core/src/walk.rs`, `Graph::pass` and `Graph::pair`), and run over `orders.import`, which has a condition, secrets in a nested union, two `Use`s, rows and two expressions: `forms/tests/question.rs`, tests `second_recursion`, `third_recursion`, `mixed_form_upgrade`.
2. rustc finds a word that does not *answer* (E0046); **the law test finds a word whose answers contradict each other**, because every word must bring samples and the core adds the values around each number that the word's own data names (n-1, n, n+1). It runs in the author's `cargo test` (the derive emits the call) and again at admission, for strangers' words too: test `who_finds_the_lie`.
3. It samples, so it is no proof: a check that also refuses 4711 and exports `minimum: 0` as exact is **not** found; test `a_lie_that_nobody_finds` keeps this limit visible.

Real output, four liars whose own samples are far from their limit (1 and 100, limits 5, 7, 9):
```
change breaks `change`: 7 -> 5 is called harmless, but 6 stops passing
export breaks `export`: 5 refuses 6, its export says it is exact and takes it
read breaks `read`: 5 comes back as another word
meet breaks `meet`: 5 and 7 disagree with their meeting at 6
```
The laws: `read(json(w))` is `w`; `Exact` ⇔ check and `Looser` ⇐ check (a small JSON Schema evaluator; an unknown keyword cannot be claimed); no value that passed may fail after `Same`, `Looks` or `Wider`; `Tighter` among the samples needs a witness; `meet` is "and".
The same idea holds one level up: `agree(old, new)` checks the third walk against the second. When the comparison says "harmless", no sample of the old form may fail in the new one.

**The random tests paid for themselves** (`forms/tests/fuzz.rs`: 24 000 documents, 600 random next releases of three forms). They found five faults of my own first version, all repaired:
an open value under an unknown key beside an expression; `null` sealed as a secret; an alias renamed in one arm while another arm still used the old name (twice, in two depths); a condition whose *second* path step no longer exists passed the lint.
Final: yes/no/unknown = 353/183/41, no broken "yes" (the rest of the 600 were refused by the lint).

## 1. The contract
```rust
// closed: 6 shapes, 7 leaves
pub enum Shape { Leaf(Leaf), Record(Vec<Field>, Option<Id>, Vec<Block>), List(Id), Dict(Id), Union(String, Vec<(String, Id)>), Any }
pub enum Leaf  { Null, Bool, Int, Number, Text, Secret, Use }
pub enum Need<D> { Must, May, Else(D) }                                   // presence, one owner
pub struct Field { key, was: Vec<String>, need: Need<Value>, node: Id, words: Vec<WordRef> }        // facts of the place: the field owns its label
pub struct Node  { name: Option<String>, shape: Shape, words: Vec<WordRef>, hides: bool }           // facts of the type; hides = a secret can stand below
pub struct Block { when: Test, path: Vec<String>, must: bool }            // "only when"
pub enum Test  { In(path, values), Given(path), AtLeast(path, f64), Not(..), All(..), Any(..), Strange(Value) }

// open
pub enum Duty<W> { Look, Check(fn(&W, &Look<'_>) -> Result<(), Stop>), Known }
pub enum Stop    { Wrong(String), Waits(At), Sealed, Kind, Stranger }
pub trait Word: Sized + Clone + Send + Sync + 'static {                   // no method has a default
    const ID: &'static str;  type On;  const DUTY: Duty<Self>;
    fn json(&self) -> Value;  fn read(v: &Value) -> Option<Self>;
    fn meet(self, inner: Self) -> Met<Self>;                              // One | Both | Never(why)
    fn change(old: Option<&Self>, new: Option<&Self>) -> Change;          // Same | Looks | Wider | Tighter
    fn export(&self) -> Export;                                           // Exact(json) | Looser(json, why) | Not(why)
    fn samples() -> Samples<Self>;                                        // words, good values, bad values
}
pub trait Form: Sized + 'static { const TAB: &'static Tab; const WHAT: u64; const ROWS: &'static [Row]; const NEED: Need<fn() -> Value>;
    fn read(t: &Tree) -> Result<Self, Misfit>;  fn data(&self) -> Value;  fn missing() -> Result<Self, Misfit>; }
pub trait Root: Form { const ID: &'static str; const REV: u32; fn ups() -> Vec<Upgrade>; }

// the three recursions over a form; a projection is a fold and never recurses over the form itself
impl Graph { fn read<R: Reading>(&self, r) -> R::Out;  fn pass<P: Passage>(&self, v: &Tree, p) -> Walked<P::Out>;  fn pair<P: Pairing>(&self, to: &Graph, p) -> P::Out; }
trait Reading { leaf any list dict record union again }                          // Doc, JsonSchema, Tries (samples), Lint
trait Passage { leaf any list dict record union wait misfit seen }               // Prepare, Check, Split, Deciding
trait Pairing { leaf to_any list dict record union again mixed seen }            // Accepts
```
**What a check sees is new against growth #1**: not JSON but a `Look`. `v.number()?`, `v.get("min")?`, `v.items()?`. Touching a value that is not known yet returns `Waits(its address)` by `?`, so a rule waits only for what it really reads. A secret answers `length()` and `given()`, never its text. So a stranger's word cannot leak a secret and cannot call an unknown value valid.

**What the driver of the second walk owns**, so that no projection can forget it: conditions with three answers, conditions from an outer record on a nested one, aliases, the choice of the arm, the walk of *all* arms when the tag is an expression, keys of other arms, the "no expression here or below" rule, and the count of entries.
**Balance** (from *Balanced books*): the driver counts the entries it handed over, `Tree::count` counts them without a form; if the numbers differ there is no draft and no proof (`unaccounted`). It never fired in the random tests.
**Proof** (K3): `Draft` → `check` → `Checked` (nothing wrong; notes for what is open) → `resolve` → full check again → `Ready` → `read::<T>()`. All fields are private (E0451, mistake 17). A disagreement of check and reader is an `Err`, not a panic; `min: -1` on a `u32` is a finding because `u32` carries the word `range [0, 4294967295]`.

### What the macro emits, in full, for `Pool` (T10; from `-Zunpretty=expanded`, paths `::shape::grammar::` cut, the default closure of `max` and `wait` shortened)
```rust
impl Form for Pool {
    const TAB: &'static Tab = &Tab {
        ty: TypeId::of::<Pool>(), rust: "Pool", rows: <Pool as Form>::ROWS, name: None,
        words: &[word::<Pool, _>(const { &ordered(const { Place::<Pool, Pool>::root().step("min", |s| &s.min) }, const { Place::<Pool, Pool>::root().step("max", |s| &s.max) }) })],
        shape: TabShape::Record(&[
            TabField { key: "min", was: &[], flat: false, node: || <u32 as Form>::TAB, words: &[word::<u32, _>(const { &range(0, 1000) })],
                need: Need::Else(|| { fn may<T: NotOptional>(v: T) -> T { v } let v: u32 = may::<u32>(1); Form::data(&v) }) },
            TabField { key: "max", was: &[], flat: false, node: || <u32 as Form>::TAB, words: &[word::<u32, _>(const { &range(1, 1000) })], need: Need::Else(..10..) },
            TabField { key: "wait", was: &[], flat: false, node: || <Duration as Form>::TAB, words: &[], need: Need::Else(..Duration::from_secs(30)..) },
        ], None, &[]),
    };
    const WHAT: u64 = hash("Pool");
    const ROWS: &'static [Row] = &[row("min", "min", <u32 as Form>::WHAT, &Need::Else(..), false), row("max", ..), row("wait", ..)];
    fn read(t: &Tree) -> Result<Self, Misfit> { Ok(Self { min: t.field("min")?, max: t.field("max")?, wait: t.field("wait")? }) }
    fn data(&self) -> Value { let mut m = Map::new(); put_data(&mut m, "min", &self.min); put_data(&mut m, "max", &self.max); put_data(&mut m, "wait", &self.wait); Value::Object(m) }
}
impl NotOptional for Pool {}  impl Carries<Anything> for Pool {}  impl Carries<Fields> for Pool {}
const _: &str = include_str!(".../forms/rows/Pool.txt");                                   // only when the type was released
const _: () = assert!(stands(<Pool as Form>::ROWS, "min", 0x2b9fff192bd4c83e, 2), "`min` of `Pool` was released and is not here: ..");   // one for each released key
const _: () = assert!(no_new_must(<Pool as Form>::ROWS, &["min", "max", "wait"]), "`Pool` was released, and a field that is new is required: ..");
impl Root for Pool { const ID: &'static str = "pool"; const REV: u32 = 1; fn ups() -> Vec<Upgrade> { vec![] } }
#[cfg(test)] #[test] fn form_pool() { shape::admit::assert_admitted::<Pool>(concat!(env!("CARGO_MANIFEST_DIR"), "/", "forms")) }
```
The macro knows no word: what stands in `#[word(..)]` is passed on. Its one addition to Rust's syntax: an argument that starts with a dot is a place of this form, `.options.effort` → `at!(Chat, options.effort)`.
The derive owns the decode, so there is no second reader (serde) that could disagree. The price: a foreign type needs `impl Form`; `chrono` types would live in the core behind a feature (paper).

## 2. The forms
**T1** (`forms/src/http.rs`; run: the code gets `u32`, `bool`, `Vec`, no `Option` to unwrap)
```rust
#[derive(Form)]
#[form(id = "http.request")]
pub struct RequestInput {
    #[word(label("Method"))]
    #[otherwise(HttpMethod::Get)]
    pub method: HttpMethod,
    #[word(label("Path"), example("/orders/42"), hint("Starts with / and is added to the base URL."))]
    pub path: String,
    #[word(label("Query"), widget("key_value"))]
    pub query: Vec<Parameter>,                          // an absent list is empty: a law of the shape
    #[word(label("Headers"), widget("key_value"), unique_by(at!(Parameter, name)))]
    pub headers: Vec<Parameter>,
    #[word(label("Body"))]
    #[otherwise(Body::None)]
    pub body: Body,                                     // #[form(tag = "mode")] enum: {"mode":"json","json":..}
    #[word(label("Idempotency key"), example("order-42"))]
    pub idempotency_key: Option<String>,
    #[word(label("Return refusals"), hint("Pass on 404 or 422 instead of failing."))]
    #[otherwise(false)]
    pub accept_rejections: bool,
    #[word(label("Attempts"), range(1, 10))]
    #[otherwise(3)]
    pub max_attempts: u32,
}
```
**T3** (run)
```rust
#[derive(Form)]
#[form(id = "http.auth", tag = "type")]
pub enum Auth {
    None,
    Basic { user: String, password: SecretText },
    Bearer { token: SecretText },
    Header { name: String, value: SecretText },
    Query { name: String, value: SecretText },
    Digest { user: String, password: SecretText },
    Hmac { #[word(length(16, 256))] key: SecretText, #[otherwise(Sha::Sha256)] hash: Sha },
    OAuth(Use<OAuth2Login>),                            // the value stands under the name of its arm
}
```
**T4** (run, second release, moved from the first; `forms/src/chat.rs`). The JSON answer schema of the trial is not in it (paper: a name over `Any` with one check word).
```rust
const REASONS: Cond<Chat> = at!(Chat, model).is_one(&[Model::O3, Model::O4Mini]);
#[derive(Form)]
#[form(id = "chat", rev = 2, up = ups, gone("retries", "fast", "wait_ms"))]
#[form(under(REASONS, must(.options.effort)), under(not(&REASONS), may(.options.temperature)))]
pub struct Chat { pub model: Model, pub options: Options, pub tools: Vec<Tool>, pub delivery: Delivery, #[otherwise(Wait::Never)] pub wait: Wait }
fn ups() -> Vec<Upgrade> {
    let wait = [(json!(true), json!({"is": "never"})), (json!(false), json!({"is": "up_to"}))];
    vec![Upgrade::from(1)
        .table(old!("chat@1", "/options/effort"), &[(json!("minimal"), json!("low"))])
        .moved(old!("chat@1", "/tools/*/url"), "/tools/*/endpoint")
        .moved(old!("chat@1", "/retries"), at!(Chat, delivery.attempts))            // both sides are checked by rustc
        .table(old!("chat@1", "/fast"), &wait).moved(old!("chat@1", "/fast"), at!(Chat, wait))
        .moved(old!("chat@1", "/wait_ms"), "/wait/ms")
        .narrows(at!(Chat, delivery.attempts), "no provider takes more than 10")]   // without this line the emitted test failed: "retries": 11
}
```
**T7** `enum Filter { Test { column: String, op: Op, value: Value }, All { of: Vec<Filter> }, AnyOf { of: Vec<Filter> } }`, `#[form(id = "filter", tag = "is")]`; run. Forms that contain each other (`Folder`/`File`): run, nothing to write.
**T10** `Pool`, see the expansion; run: `{"max":20}` → `Pool { min: 1, max: 20, wait: 30s }`.
**T13** (run: stored as JSON, read back by another graph, answered; also without the plugin of the IBAN: never "valid")
```rust
let made = Made::record("approval.travel@1")
    .field(ask("amount", Leaf::Number).word(range(0, 5000)).word(label("Amount")))
    .field(ask_of::<acme::Iban>("iban").word(label("Refund to")))
    .field(ask("reason", Leaf::Text).may())
    .only(Test::AtLeast(vec!["amount".into()], 1000.0), "/reason", true).build()?;      // the lint is here the only guard
let stored = made.document();   /* three weeks */   Graph::from_document(&stored, &dictionary(&[&made]))?
```
**Mixed** (`forms/src/import.rs`)
```rust
#[derive(Form)]
#[form(id = "orders.import", under(FAILS, must(.refund_to)))]                       // FAILS: clash is `fail`
pub struct Import {
    pub into: Use<Postgres>,
    pub origin: Origin,                       // Api { url, auth: Auth } | Bucket { name, key: SecretText }
    #[word(unique_by(at!(Column, to)))]
    pub columns: Vec<Column>,                 // { from, to, #[otherwise(100)] width: 1..=500 }
    #[otherwise(OnClash::Skip)]
    pub clash: OnClash,
    pub refund_to: Option<Iban>,              // acme
    pub at: Cron,                             // acme, with its own editor
}
```
| T | One line |
|---|---|
| T1, T3, T4, T7, T10, T13 | run, above |
| T2 | run: `connection: Use<Postgres>`, `#[word(known())] sql: String`, `args: Vec<Value>`; an expression in `sql` is "has to be written out", one inside `args` waits |
| T5 | run for `Patch<String>` (a union by hand, name `core.patch@1`); "change something" is **not** covered by `at_least_one`, since `keep` is a value: needs one more word (paper) |
| T6 | paper: names over Text/Dict + a look word `asks(source, needs)`; the loaded columns are a graph and `fits` compares them (S9) |
| T8 | run: `Environment(BTreeMap<String, String>)` and `Labels(Vec<u32>)` as whole inputs |
| T9 | run: enum `Minutes / Cron / Dates`; time zone names are not checked |
| T11 | run: disclosure for `Auth`; scopes = `Vec<String>` |
| T12 | run for order of ISO dates and unique lines; exact decimals and conditions *inside* a row are paper |
| T14 | run: known fields + `#[rest] more: BTreeMap<String, Value>` |
| T15 | run: `JsonSchema::of(&graph, &["/into", "/at"])` → schema + what was lost |

### Stored document of the mixed form (real, after an upgrade; the secret is in the vault under its address)
```json
{"form":"orders.import@1","data":{"at":"0 7 * * 1","clash":"skip","columns":[{"from":"Nr","to":"number","width":100},{"from":"Name","to":null,"width":100}],
 "into":null,"origin":{"auth":{"token":null,"type":"bearer"},"is":"api","url":null}},
 "sources":[{"kind":"expression","path":"/columns/1/to","text":"$input.c"},{"id":"db1","kind":"use","of":"postgres.database","path":"/into"},
  {"kind":"secret","path":"/origin/auth/token"},{"kind":"template","path":"/origin/url","text":"https://{{ $env.host }}"}]}
```
**Disclosure needs no format of its own**: the stored document *is* the edit form, because it never holds a secret. `{"kind":"secret"}` sent back untouched keeps the old text; a new text replaces it; the marker at another address is refused (test `t11_disclosure`).
### Editor document (real, cut at `..`)
```json
{"form":"orders.import@1","grammar":1,"is":{"shape":"record","fields":[
 {"key":"into","must":true,"is":{"shape":"use","checks":{"component":"postgres.database"}}},
 {"key":"origin","must":true,"is":{"shape":"union","tag":"is","arms":[{"key":"api","is":{"shape":"record","fields":[{"key":"url","must":true,"is":{"shape":"text"}},{"key":"auth",..}]}},
   {"key":"bucket","is":{"shape":"record","fields":[..,{"key":"key","must":true,"is":{"shape":"secret"},"checks":{"length":[8,200]}}]}}]}},
 {"key":"columns","else":[],"checks":{"unique_by":"to"},"is":{"shape":"list","of":{"shape":"record","fields":[..,{"key":"width","else":100,"checks":{"range":[1,500]},"is":{"shape":"int","checks":{"range":[0,4294967295]}}}]}}},
 {"key":"clash","else":"skip","is":{"shape":"text","checks":{"options":[{"key":"skip"},{"key":"replace"},{"key":"fail"}]}}},
 {"key":"refund_to","is":{"name":"acme.iban","shape":"text","checks":{"acme.iban@1":{}},"looks":{"example":"GB82 WEST 1234 5698 7654 32"}}},
 {"key":"at","must":true,"is":{"name":"acme.cron","shape":"text","checks":{"acme.cron@1":{}},"looks":{"widget":"acme.cron-editor"}}}],
 "under":[{"when":{"in":["/clash",["fail"]]},"path":"/refund_to","must":true}]}}
```
The same document is the committed release (`forms/<id>@<rev>.json`) and the stored run-time form. JSON Schema of it (real, two pins) says as lost: `/refund_to: only when {"in":["/clash",["fail"]]}`, `/columns: unique_by (JSON Schema has no unique key)`, `/refund_to: acme.iban@1 (a pattern cannot add up check digits)`, and one line for each secret that has to be pinned.

## 3. Coverage
| C | How | State |
|---|---|---|
| C1 | text, secret, int, number, bool, choice (Text + `options`), many (`Vec`), record, list, union, any, `Use`: run. Code = text + `widget`: run. An unknown kind is kept without loss and never valid: run. File (union + two words, magic bytes), dynamic record, notice (a look word of the record), custom values beside `options`: a file each | run / 4 on paper |
| C2 | record, union, scalar, list, dict, any as root. One tagging only (tag beside the fields); external tagging and `content` are **lost** on purpose, stored data is rewritten (section 7) | better / lost |
| C3 | words `label hint example widget start`, on fields, options and arms; the order of fields is kept; group = a look word; `hidden` = `widget("hidden")` | run / group paper |
| C4 | `Need` + blocks; organiser's rule: a value that does not apply is **aside** | run |
| C5 | in, given, at least, not/all/any, "this arm" (`is_arm`), outer record → nested struct: run. `lt`, `contains`, `matches`, `empty`, named conditions in the document, outer record → rows (`*`): paper. Between two rows: lost, as in main | partly |
| C6 | `ordered`, `at_least_one`; on records, arms, rows; they reach the client. `exactly_one`, `at_most_one`, `before` = a file each; `rule(C, message)` paper. Typed order only for numbers and ISO texts | partly |
| C7 | `range length pattern options unique_by` run; url, email, formats, `max_bytes`, `each`: words in the way of `pattern`, over `nebula-validator` | partly |
| C8 | `Patch<T>`, `#[flat]` with a compile-time collision check, `#[was]`, `gone(..)`/`again(..)` = reserved, key-value lists | run |
| C9 | `OptionSource`, `FieldSource`, loaders: nothing built; the words and `fits` would carry them | paper |
| C10 | sources by address at any depth, prohibition covers the subtree, results are data and judged again, a rule waits only for what it reads: run. Compiling the program at check time is a call into `nebula-expression`: paper | run / paper |
| C11 | `Tree` with RFC 6901; one `Prepare` (aliases, defaults, whole numbers, sealing). Transformers: paper | run |
| C12 | sealing before a proof escapes, also in wrong shapes, unknown keys and other arms; words over secrets by length only; the vault. Commitment: paper. `SecretText` wipes without `unsafe`, best effort; real code keeps `zeroize` | run / paper |
| C13 | editor document, JSON Schema with losses, typed value, `data()` | run |
| C14 | `out.fits(&input)` → yes / no / unknown with findings; labels alarm nobody | run |
| C15 | `moved table missing removed narrows`, `*` rows, for *every* form id; sources, secrets and components move because they are the value | better, run |
| C16 | rustc (section 4), `lint()`: order of conditions, paths, secret in a condition, a key that is secret in one arm and open in another, words that exclude each other | run, fewer codes than main |
| C17 | all at once, address, code, level, text, no value in it. `params` and typed causes: paper | partly |
| C18 | `Made::record(..)`, `ask`, `ask_of::<T>`. Reading wires v1 to v4: paper | run / paper |

| S | What happens |
|---|---|
| S1 | **run**. A wrong old path is a compile error with the names that exist. The emitted test sends 73 sample documents of `chat@1`, each also with an expression at every place, through the steps. An expression in `fast` cannot be split: `/wait_ms` stays, is named, and a person decides |
| S2 | **run**. `Tighter /max_attempts: range: [1,10] -> [1,5]`; the author says `narrows(..)` or raises the revision. The ratchet (an unchanged value only warns while editing) is paper |
| S3 | **run**. Saving writes defaults into `data`, so old nodes keep 3; the report says `NewDefault`. A document that no server ever saved gets the new default |
| S4 | **run**. open → secret: `Seals`, the old text is sealed when opened. secret → open: refused |
| S5 | **run**. All arms are walked; wrong in every arm = `no_way` now, wrong in some = `Perhaps .. (if /type decides so)` (from *Dialogue*). Deciding values are computed first, then everything is judged again |
| S6 | **run**. `{{ }}`, `$expr`, `mode`, a fake component: data in, data out, also from an expression's result |
| S7 | **run**. Unknown shape, word, condition operator, slot: the document is written back equal; the check says "this build does not know", no proof |
| S8 | **run**. `acme` (122 lines): one check, two kinds, one widget id; no change in the core |
| S9 | the comparison is run, the fingerprint of the columns that were seen is paper |
| S10 | **run**. `Tighter /max: Text was here, Int is wanted` |
| S11, S12 | errors at once with address, in rows inside open arms too (run); a Russian text needs `params` (paper) |
| S13 | section 6; forms are built on first use |
| S14 | **run**. Aside: kept in the draft, sealed, counted, not in the plan, its expression is never computed |
| S15 | paper. `Patch` and `data()` are there; lenses for create/read/update are not |
| S16 | **run**, field, variant, type, new required field: rustc |
| S17 | own record, outer record (`under(.. must(.a.b))`), arm (`is_arm`); from the outer record into rows: no |
| S18 | section 5 |

## 4. Mistakes that rustc finds (`mistakes/errors/*.txt`, first line, real)
```
m01 S16 renamed field   error[E0080]: evaluation panicked: `max_attempts` of `Released` was released and is not here: stored documents have it. Keep the key with `#[key("max_attempts")]`, read it with `#[was("max_attempts")]`, or give it up with `gone("max_attempts")` and an upgrade
m18 S16 renamed variant error[E0080]: evaluation panicked: `replace` of `Clash` was released and is not here: ..
m02 changed type        error[E0080]: evaluation panicked: `max_attempts` of `Retyped` was released with another type, or could be left out: stored documents have the old one. ..
m03 new required field  error[E0080]: evaluation panicked: `Grown` was released, and a field that is new is required: no stored document has it. ..
m04 IBAN on a number    error[E0277]: a word for `shape::word::Text` cannot stand on a `u32`
m05 IBAN on a secret    error[E0277]: a word for `shape::word::Text` cannot stand on a `shape::tree::SecretText`
m06 default "many"      error[E0308]: mismatched types                     m07 default on an Option  error[E0277]: `Option<u32>` may be absent, so it cannot have a default too
m08 .options.efort      error[E0609]: no field `efort` on type `&Options`  (help: a field with a similar name exists)
m09 is_one(&["o5"])     error[E0308]: mismatched types                     m10 conditional, not optional  error[E0308]: mismatched types (label: expected `&Option<_>`, found `&String`)
m11 condition on secret error[E0277]: a condition cannot ask for the value of a `shape::tree::SecretText`
m12 mistyped old path   error: `chat@1` has no `/tools/*/uri`; there are: name, url
m13 reused key          error: `limit` is gone and stands here again: old documents would give the new field the old value. Say `again("limit")` and move the old value away in an upgrade
m14 word without a law  error[E0046]: not all trait items implemented, missing: `change`, `samples`
m15 projection          error[E0046]: not all trait items implemented, missing: `again`
m16 flat collision      error[E0080]: evaluation panicked: a key of `paging` stands in `List` too      m17 forged proof  error[E0451]: fields `g` and `tree` of struct `Ready` are private
```
All point at the author's line. S16 is "last released form = type, by rustc" (from *Ledger*), told per type: `forms/rows/<Type>.txt`, one line per key (`max_attempts 2b9fff192bd4c83e 2`), written by `FORMS_RECORD=1 cargo test`. It holds kind and presence, not only names.
rustc does **not** see: limits and options that got tighter, changed conditions, a renamed form id. The first two are in the emitted test, the third nowhere.
**A reused name** (test `s1_..`): forgetting it with a required new field fails the proof (`/limit required`); saying `gone` makes it a compile error; but if nobody says `gone`, the new meaning has the same kind and `rows` has a default, **nothing finds it**.

## 5. The price of growth
| New | Inside the core | Outside | Who names the forgotten place |
|---|---|---|---|
| check, look, widget id | 1 `impl Word` of 20 to 40 lines + 1 line in `core_words()` | the same `impl`, no registration for typed forms; 0 changes in the core | E0046 for a missing answer, law test for a wrong one |
| kind (a name over a shape) | 0 or 1 file | 4 lines: `#[derive(Form)] #[form(name = "acme.cron")] #[word(CronLine, widget(..))] pub struct Cron(pub String);` | – |
| projection | 1 `impl Reading` (7 methods), `Passage` (9) or `Pairing` (9) | the same: the traits are public | E0046 |
| leaf | tried: `Bytes` without its arms gives **5 × E0004** (passages 2, readings 3) | not possible | rustc 5; **silent: 5** (below) |
| shape | an arm in 3 drivers and a method in 3 traits, so E0046 in every projection, strangers' too | not possible | rustc |

**Growth #1 claimed that no place is forgotten silently. That is false.** For a new leaf nobody names: the reader of documents (a match on text: the new leaf is read as "unknown", which is safe), `hides` (`== Secret`), `Split::leaf` and `Lint::leaf` (they ignore the leaf), `Accepts::leaf` (`(a, b)`: answers "no", safe). Only `hides` is dangerous, if the new leaf is secret.
The clippy lint `wildcard_enum_match_arm` is on and passes; it does not catch a binding or `==`.
And "three recursions" is true for walks over a *form*. There are about ten small ones over a value alone (count, seal, wipe, plain, merge ..) and one that builds a graph from JSON.

## 6. Author and machine
**Concepts to learn.** For T1: (1) `#[derive(Form)]` with `id`, (2) `Option` = the code cares, (3) `#[otherwise]`, (4) `#[word(..)]`. For T3 also (5) `tag`, (6) `SecretText`, (7) `Use` + `Saved`. For T4 (8) `at!`/`.place` with `Cond`, (9) `under(.., must, may)`. In the second release (10) `gone`/`was`, (11) `Upgrade` with `old!`, (12) `narrows`. **12**, plus the list of words (14 today).
**Lines** (rustfmt, width 100, no comments, helper types counted): T1 68, T3 40, T4 41 (first release), T10 13.

**Compile time**, 300 forms × 8 fields, debug, dependencies built, `CARGO_INCREMENTAL=0`, median of 3, `sh bench/run.sh`, machine shared with three champions, two rounds:
| | build | binary |
|---|---|---|
| empty crate | 0.17 s | 4.5 MB |
| serde `Deserialize` only, never called | 6.8 s | – |
| serde + one `from_str` per type | 11.5 s / 7.7 s | 19.6 MB |
| **B** (table, reader, writer, words) | **5.8 s / 4.3 s** | **41.3 MB** |

`cargo check` was too noisy to compare (B 2.9 to 12 s, serde 4.8 to 9 s). Release: B 7.3 s, serde + `from_str` 48 s; stripped 3.0 MB each. The debug binary is twice as big: that is the tables' symbols and closures.
At run time, debug: 300 graphs 15 ms, 300 documents 62 ms, lint and laws of all 300 forms 0.66 s. The proof of the chat upgrade takes 0.08 s, the random tests 18 s.
Size of the prototype: core 5 720 formatted lines + macro 652, against 15 350 lines in the files of main that do the same work (and 5 967 of derive). **Not a fair ratio**: main also has sources, files, transformers, budgets for text and full messages.

## 7. The way from main (main green after each step)
1. **`Reading` beside `Property`.** A function `Schema -> Graph` (one `match` on the 15 kinds, file, dynamic, notice and custom values become names and words). `form.rs` (1 207 lines), `json_schema.rs` (1 017), `export_budget.rs`, `context.rs` become `Reading`s over the graph; a test compares old and new output for every shipped form. Files that match on `Property`: 26 → 22. Nothing stored changes. (The file counts here and below are estimates.)
2. **`Pairing`.** `compat/mod.rs` (993) and the hole in `succession.rs` (inputs are not compared) → `Accepts`. 21.
3. **Words.** `lint/condition_values.rs`, the rule slots and widgets move into words that call `nebula-validator`; the law test runs in admission. Widgets open (P9). About 18.
4. **`Passage`.** `validated/{validation, preparation, disclosure, values, output}.rs`, `embed.rs`, `secret.rs`: first *shadow* (both walks run in tests, differences fail), then switched. About 9. The proof types keep their names. C4 changes here: "aside".
5. **The derive** emits `TAB`; `Property` becomes private and is built from the graph where something still wants it, then goes away. What is left are the 6 files that know shapes: grammar, walk, readings, passages, document, kinds.
6. **Upgrades for every form id**: `workflow/src/upgrade.rs` works on the tree; `forms/*.json` and `forms/rows/*` are recorded once; triggers, resources and credentials call the same `bring`.

**Stored data that changes** (all in step 5 and 6, one pass that has the old schema at hand):
`"form": "id@rev"` is added; unions lose the wrapper (`{"mode":"json","value":{"json":..}}` → `{"mode":"json","json":..}`), with `sources` moved along; defaults are written in; secrets inside stored things become `{"kind":"secret"}` + vault entry. `canonical_json_v1` stays; hashes of documents that contained a wrapped union change, which must be announced.
Version numbers: 7 → grammar 1, document 1, value canon, JSON canon; a word and a form carry their own.

## 8. Who gave what
*Ledger*: rustc against the last release. *Dialogue*: the verdict over open arms, "a condition reads only what was asked before". *One judge*: the law test, moved here to words and to walks. *Balanced books*: the count, exports that list losses. *Sheet*: typed new places in an upgrade. *Permanent questions*: `start` apart from the default. *Frozen form* (C, not a free graft): a table travels with an expression as `then`. *Words* (author #3): only "id over a known base".
New here: samples that come from the word's own numbers; `Look` that stops at the unknown by `?`; `old!`, which reads the committed form at compile time; the stored document that is its own edit form; sealing by *every* possible declaration.

## 9. The three weakest points
1. **Proof by samples.** Laws, upgrades and comparisons are right for the values they try. A native check with a hidden exception, a reused name with a default, a limit that no sample touches (retries = 11 was found because `range` happens to bring it) pass. The green test looks stronger than it is, and the author writes the samples.
2. **The condition is not in the Rust type.** `effort: Option<Effort>` stays an `Option`; that it is there exactly for `o3` is known to the check and not to rustc, so the code still writes a `match` whose other arm cannot happen (P4 half solved: better only when a whole group hangs on one condition). Conditions also stop at `Option`, `Vec` and enums: an outer field cannot rule over rows.
3. **It must own a lot to be true.** The decode (every foreign type needs an `impl Form`), the spelling of unions (stored data is rewritten), two kinds of committed files per released form, and a guard that also shouts when only a Rust *type* is renamed. The prototype is the easy half: loaded options and columns, files, transformers, message parameters and the ratchet are paper, and 5 of 10 places of a new leaf are still silent.
