# A — Cases, round 1
Prototype: `prototypes/A1` (workspace: `core` = crate `form`, `macros`, `acme` = a stranger's plugin, `app` = forms and tests, `old` = prints the old releases, `mistakes`, `scale`).
Run: `cd prototypes/A1 && CARGO_TARGET_DIR=$PWD/target cargo test -j2 --offline` → **43 tests pass** (26 walk, 16 history, 1 unit); `sh mistakes/run.sh` → **29 mistakes, all refused by rustc**, texts in `mistakes/errors.txt`.
rustc 1.101.0, serde/serde_json/regex/syn 2/quote. "Compiled" below means: a test or a mistake file covers it. "Paper" means: nothing was run.

**One sentence.** The Rust type is the form: records and choices; a choice is asked, or *computed* from its neighbours; one walk reads data of every arm, chosen or not; the past is a list of old rows that rustc compares with the type.

## 1. The judge's question
*"The deciding value is an expression, and a stale password lies in an arm that is not chosen. Show the walk that promotes, redacts and checks what stands in **all** arms, before and after the run."*

Test `the_deciding_value_is_an_expression_and_a_stale_password_lies_in_an_arm` (`app/tests/walk.rs:116`). The form is the mixed one (section 6); a row has `channel: null` + expression `$node.kind`, `iban: "DE00"`, `url`, `sign: "stale-pass"`, `copy: 5`.

| | errors | warnings (arm) | aside | secrets out of the draft | what the code gets |
|---|---|---|---|---|---|
| before the run | none | `/…/address required` (mail), `/…/copy wrong_kind` (mail), `/…/iban acme.iban` (bank) | – | `/receivers/0/sign` | nothing: `Valid::ready()` refuses, `/receivers/0/channel` waits |
| after, `"mail"` | `address required`, `copy wrong_kind` | – | `iban`, `sign`, `url` | `/receivers/0/sign` | nothing, it is wrong |
| after, `"webhook"` | none | – | `copy`, `iban` | `/receivers/0/sign` | `Target::Hook { url, sign }`, `sign.reveal() == "stale-pass"` |

`"stale-pass"` appears neither in the stored draft nor in `Debug` of the report. How (`core/src/walk.rs`, `items`, `ways`, `set_aside`):
```rust
let can = possible(arms, &inner);                    // three-valued conditions; the first certain arm ends the list
for a in arms not in can { for d in its fields that no possible arm has { set_aside(d, value) } }   // the same walk with findings dropped
match can[..] { [a] => self.items(a.items, ..), _ => self.ways(&can, |w, a| w.items(a.items, ..)) }  // look at every arm that can still hold
```
- `ways`: wrong in **all** possible arms = error now (`no_arm_fits`, or the common finding once); wrong in some = warning that names the arm. *Idea from Dialogue.* It is a loop over the arms of **one** choice, so rows and choices do not multiply:
  20 rows, each decided by an expression, 4 arms → 20 findings, 80 looks (test `three_wrong_rows_…`; Dialogue needed 4^20).
- `set_aside`: the value is read by its own shape, so its secrets are found and its entries counted; findings and waiting expressions are dropped. The plan (`Valid`) does not contain it, and an expression that stands there is **not evaluated** (test `wrong_on_every_way_is_wrong_now`).
- Law tested (`law_before_and_after_agree`, 14 documents × 3 outcomes): the draft is refused before the run exactly if every outcome would refuse it.
- Why "any possible declaration" is decidable: rustc refuses two arms that store one key in two shapes (`two_arms_one_key_two_shapes.rs`), so an address has *one* shape whichever arm holds.
- A misspelt secret (`"pasword": "hunter2"`), a secret of the wrong shape, an unknown arm and an unknown kind are closed whole: they count as secrets.
- **Limit** (test `limit_two_cases_…`): two cases that read *one* waiting answer are judged apart; "a is wrong in the first, b in the second" is seen only after the run. That is the price of not multiplying.

The other hits of the qualifying round:

| Hit | Now |
|---|---|
| `budget: -1` on `u32` panics | gone: serde no longer reads the document. `Int { lo, hi }` comes from the Rust type; the macro emits `take(Node)`; a disagreeing hand-written kind gives `Err(Defect)`, no panic (2 tests) |
| lock knows only names; renamed root compiles | the lock holds kind, type, absence, limits. Type, limit, new-required, secret→plain, renamed row type, renamed id: 11 mistake files |
| `{"min":1,"low":7}` drops a value silently | a document names its release. A key that its release did not have is `Change::Left`. A *reading* alias given together with the key is `given_twice` |
| marks `was`, `before`, `then` have no law | one law: **every old place has exactly one owner that can read it; every new required place has a source or somebody is asked** (section 3) |
| two cases with the same key accepted | compile error `two_cases_one_key.rs` |
| independent conditions need an enum each | `#[when(cond)] tools: Option<Vec<Tool>>` on one field = a computed case with two arms; no new concept in the model |

## 2. The contract
```rust
pub enum Shape { Text, Bool, Json, Secret, Float, Int { lo, hi }, Use(Str), List { of, row }, Map { of, row }, Record(Record),
    Choice { name, wire, arms, gone },              // the person picks; Wire: Name `"get"` | Tagged `{"mode","value"}` | Outer `{"json": {}}`
    Cases  { name, reads, arms },                   // the neighbours pick
    Named  { id, over: Ref, admit: Option<fn(&Node) -> Result<(), Refusal>> },     // a stranger's kind over a known shape
    Unknown { kind, doc } }
pub enum Item   { Ask(Ask), Cases { rust, by, shape } }                            // stored flat; one arm without a condition = `#[flat]`
pub struct Ask  { rust, key, kind, shape: Ref, absent: Absent, reads, by, also, was: Seq<Was>, literal, facts: Seq<Fact>, each: Seq<Fact> }
pub struct Arm  { rust, key, label, when: Option<Cond>, was, items: Seq<Item> }    // rustc: the last arm of `Cases` has no `when`
pub enum Absent { Refused, Null, Empty, Keep, Fill(Lit) }                          // T, Option<T>, Vec/Map, Patch<T>, default
pub enum Cond   { Test { read, op: Op, arg: Lit }, All, Any, Not }                 // `read` is a parameter of `by(..)`, never a path
pub enum Was    { At(name), Map(name, [(old, new)]), Absent(value), AbsentAsk, Nearest, BeyondAsk }
pub struct Fact { word: Heard, arg: Lit }    pub struct Word { id, fits: &[Kind], class: Class }
pub enum Class  { Limit { test, implies, schema }, View }                          // a limit without its three laws is E0063
pub trait Form: Sized { const KIND; const NAME; const READS; const ABSENT; const SHAPE: &'static Shape; const REF: Ref; fn take(Node) -> Result<Self, Defect>; }
pub trait Root: Form { const ID: &'static str; const RELEASES: &'static [Release]; }

pub fn check<T: Form>(Draft) -> Report<T>;                 // { notes, aside, secrets, draft (clean), valid: Option<Valid<T>> }
impl<T> Valid<T> { fn waits(&self); fn fill(self, results) -> Report<T>; fn ready(self) -> Result<Ready<T>, Self>; }   impl<T: Form> Ready<T> { fn take(self) -> Result<T, Defect>; }
pub fn disclose(..); reseal(..); ratchet(..); describe(&Shape) -> Value; parse(&Value, &Known) -> Shape; json_schema(&Shape, pins) -> (Value, Vec<lost>); fits(out, into) -> Vec<Gap>;
pub const fn covers(title, &[Row; N], &Shape);   pub fn upgrade<T: Root>(Draft) -> Result<(Draft, Vec<Change>), String>;
```
- `Str`, `Seq`, `Ref` are `&'static` for types and `Arc` for run-time forms: **one model** (K8).
- **Words with laws** (`Fact`/`Word`) are taken from **B** (growth #1). Before they were a closed enum plus `Ext`.
- **The answer to recursion.** A `const` that points to everything cycles (E0391, tried). So: by value a child is `Ref::Const`, behind `Vec`/map/`Box` it is `Ref::Fn`. Rust forbids a type that holds itself by value,
  therefore the const part is always finite and rustc can walk it to the bottom. The author writes nothing; `Filter` and two forms that contain each other compile (T7).
- Proofs (K3): `Valid`/`Ready` have private fields and no `Deserialize`. *Balanced books*: every entry of the data must have been read by a branch, else `unaccounted` and no proof (unit test).

### What the macro emits (real, `-Zunpretty=expanded`, second field and the paths shortened)
For `#[form(ordered(min, max))] struct Pool { #[was("low")] #[ask(default = 0)] min: u32, #[ask("Most", default = 10, range = 1..=1000)] max: u32 }`:
```rust
struct Pool { min: u32, max: u32 }
impl ::form::FormRecord for Pool {
    const ITEMS: &'static [Item] = &[
        Item::Ask(Ask { rust: S("min"), key: S("min"), kind: <u32 as Form>::KIND, shape: <u32 as Form>::REF, absent: Absent::Fill(Lit::Int({ const D: u32 = 0; D as i128 })),
            reads: Seq::S(<u32 as Form>::READS), by: Seq::S(&[]), also: Seq::S(&[]), was: Seq::S(&[Was::At(S("low"))]), literal: false,
            facts: Seq::S(&[Fact { word: Heard::Known(&words::LABEL), arg: Lit::Text(S("Min")) }]), each: Seq::S(&[]) }),
        Item::Ask(Ask { rust: S("max"), .., facts: Seq::S(&[Fact { LABEL, "Most" }, Fact { word: Heard::Known(&words::RANGE), arg: Lit::List(Seq::S(&[Lit::Int(1 as i128), Lit::Int(1000 as i128)])) }]), .. }) ];
    fn take_fields(f: &mut Fields) -> Result<Self, Defect> { Ok(Pool { min: f.take::<u32>("min")?, max: f.take::<u32>("max")? }) }
}
impl ::form::Form for Pool {
    const KIND: Kind = Kind::Record; const NAME: &'static str = "Pool"; const READS: &'static [(Str, Kind)] = &[];
    const SHAPE: &'static Shape = &Shape::Record(Record { name: S("Pool"), reads: Seq::S(Self::READS), items: Seq::S(<Self as FormRecord>::ITEMS),
        facts: Seq::S(&[Fact { word: Heard::Known(&words::ORDERED), arg: Lit::List(Seq::S(&[Lit::Text(S("min")), Lit::Text(S("max"))])) }]), gone: Seq::S(&[]), open: false });
    fn take(n: Node) -> Result<Self, Defect> { <Self as FormRecord>::take_fields(&mut n.record()?) }
}
const _: () = ::form::check_item(<Pool as FormRecord>::ITEMS, 0, <Pool as Form>::READS);     // one per field, with the span of the field
const _: () = ::form::check_item(<Pool as FormRecord>::ITEMS, 1, <Pool as Form>::READS);
// with an id and a lock, also: const _: () = ::form::covers("pool@1", &[Row { at: &["low"], kind: Kind::Int, .. }], <Pool as Form>::SHAPE);  impl Root for Pool { .. }
```
No serde derive at all. An enum emits `ARMS`, `key()`, and a `take` that matches on the arm key.

## 3. The past: rows and one law
`forms.lock` (written by the release tool, read by the macro, 130 lines for 5 releases): one line per place, tabs between; readable diffs, two branches touch different lines.
```
[orders.notify@1]
/recipients/*	record	Recipient	required
/recipients/*/email	text		required
/verify	bool		=false
/tries	int		=3	range=[1,100]	int=[0,4294967295]
```
**Resolution.** A field owns the old place with its own key. If its release has none, `#[was("old")]` claims another one, and a claim beats a key. *So no mark carries a release number*: the lock knows which release had which name; a skipped release
and a type shared by ten forms need nothing more. `covers` (rustc) and `upgrade` (run) call the same `owner` function.
Old forms are in the build as rows; "last released form = type, by rustc" is the graft from **Ledger**.
```rust
#[form("orders.notify", gone("colour"))] pub struct Notify {              // releases 1 and 2 are in the lock; this is 3
    pub recipients: Vec<Recipient>,                                       // Recipient { #[was("email")] address, name }
    pub mail: Mail,                                                       // new group: Mail { #[was("/subject")] subject, #[was(absent = Format::Plain)] format }
    #[was("verify", true => Tls::Verify, false => Tls::Off)] pub tls: Tls,
    #[was("tries")] #[was(beyond = nearest)] #[ask(default = 5, range = 1..=10)] pub attempts: u32,
    #[was("to")] pub channel: String,   #[was(absent = ask)] pub to: u32,     // a reused name
    /* speed, token, sender, wait, extra */ }
```
Real result for release 1 with four expressions (test `s1_two_releases_at_once_with_expressions`):
```json
{"release":3,"data":{"recipients":[{"address":"a@x","name":"A"},{"address":null}],"mail":{"format":"plain","subject":null},"tls":null,"attempts":10,"wait":30,"channel":"ops","sender":"robot", …},
 "sources":[{"kind":"expression","path":"/mail/subject","text":"$input.s"},{"kind":"expression","path":"/recipients/1/address","text":"$input.mail"},
            {"kind":"expression","path":"/tls","text":"$input.tls","then":[[true,{"mode":"verify"}],[false,{"mode":"off"}]]}, …]}
changes: Moved, Mapped /tls, Nearest /attempts, Gone /colour, Set /sender, OldDefault /wait (30 then, 60 now), Asks /to
```
`then` on an expression is from **C**. "Absent means what it meant under the form it was absent under" is also C's thought; here the lock's row answers it, so a changed default needs *no* mark and defaults need not be stored.
Nothing is lost in silence: what the old release did not know is `Left`; a computed group whose parts were renamed is `ComputedWhole`. A document of a newer build is refused.

## 4. What rustc says (real; 29 in `mistakes/errors.txt`)
```
S16  error[E0080]: evaluation panicked: http.request@1 has /max_attempts, and nothing here reads it.
              If it was renamed, write `#[was("max_attempts")]` on what takes its place; if it is gone, `#[form(gone("max_attempts"))]` on the type that had it
      4 | struct RequestInput { path: String, …          (the same text if the old name in `was` is mistyped)
         ^^^^^^^^^^^^
S16  http.request@1 has /query/* as `Pair`, and the type is now called `Param`.  Write `#[form(name = "Pair")]` on it
S16  `forms.lock` has the form `http.request`, and no type here has this id. An id is for ever; the Rust name is free
S2   http.request@1 has /max_attempts, and the limit `range` of `max_attempts` is new or tighter: stored values may break it.  Write `#[was(beyond = nearest)]` or `#[was(beyond = ask)]`
S4   http.request@1 has /token as a secret, and `token` would show it. Take another name and `gone(..)`
S1   http.request@1 has /verify as yes or no; `#[was(..)]` on `tls` must say what becomes of `true` and of `false`
S1   http.request@1 has /path, and the fields here only change names among themselves: old and new documents look alike.  Take a new name for one of them
     http.request@1 has /region not at all, and now it is required.  Write `#[was("old name")]` …, `#[was(absent = ..)]` …, or `#[was(absent = ask)]`
     `tuning` is chosen by `model`, which is asked after it; put `model` first          (span: the field)
     `T` looks into the secret `key`; a condition may only ask whether it is `given`
     `t`: two arms store `limit` in two shapes          `u`: another field of this record is stored as `tools`          `amount`: `acme.iban` does not fit a whole number
E0599 no variant named `Basik` found for enum `Auth` … help: there is a variant with a similar name `Basic`
E0277 `Mine` cannot stand in a form … note: put `#[form]` on the type, or use `Json`, `Secret`, `Use<..>`        E0277 `Secret: Give` (a secret in an output)
E0063 missing fields `implies` and `schema` in initializer of `form::Class`                                      E0308 a default on an `Option`
```
Less good: const errors come **one per form at a time**, and errors about the past point at the type, not at the field (the text names it). When I gave the mixed form its old release, rustc led me to the missing marks in three rounds of errors, two at a time (one per type).

## 5. Trial forms (all compiled unless said)
Lines after rustfmt, width 100, no help texts, no `use`: **T1 57, T3 53, T4 48, T10 25** (T3 includes the login component and two small enums; T10 the TLS choice).
```rust
// T1 (main: 126 lines, three places for "3 attempts")
#[form("http.request")] pub struct RequestInput {
    #[ask(default = HttpMethod::Get)] pub method: HttpMethod,
    /// Starts with / and is added to the base URL of the resource.
    #[ask(example = "/orders/42")] pub path: String,
    #[ask(widget = "key_value")] pub query: Vec<Parameter>,
    #[ask(widget = "key_value", unique_by(name))] pub headers: Vec<Parameter>,
    #[ask(default = Body::None)] pub body: Body,                       // enum Body { None, Json { json: Value }, Form { fields: Vec<Parameter> }, Text { text, content_type } }
    #[ask(example = "order-42")] pub idempotency_key: Option<String>,  // the only Option: here absence means something
    #[ask("Return refusals")] pub accept_rejections: bool,
    #[ask("Attempts", default = 3, range = 1..=10)] pub max_attempts: u32 }
// T3
#[form("http.auth")] pub enum Auth { None, Basic { user: String, password: Secret }, Bearer { token: Secret }, ApiKey { #[ask(default = Place::Header)] place: Place, name: String, key: Secret },
    Digest { user: String, password: Secret }, Hmac { #[ask(length = 16..)] key: Secret, #[ask(default = Hash::Sha256)] hash: Hash }, ClientCert { cert: String, key: Secret }, Login { login: Use<HttpSign> } }
// T4: the parameter goes down by name, as in a function call
#[form(by(model: String))] pub enum Tuning {
    #[when(model in ["o3", "o4-mini"])] Thinking { effort: Effort, #[ask(default = 4096, range = 1024..)] budget: u32 },
    Sampling { #[ask(default = 1, range = 0..=2)] temperature: u32 } }
#[form(by(model: String))] pub struct Options { #[ask(items = ..=4)] pub stop: Vec<String>, #[cases] pub tuning: Tuning,
    #[when(!matches(model, "^o1"))] #[ask(unique_by(name))] pub tools: Option<Vec<Tool>>, pub answer: Option<Value> }
#[form("llm.chat")] pub struct Chat { pub model: String, pub prompt: String, #[ask(by(model))] pub options: Options }
// T7
#[form("sheet.filter")] pub enum Filter { All { of: Vec<Filter> }, Any { of: Vec<Filter> }, Not { of: Box<Filter> }, Is { field: String, value: Value } }
// T10: `Pool {}` → Pool { min: 0, max: 10, wait_ms: 30000, tls: Verify { extra_roots: [] } }
#[form("postgres.pool", ordered(min, max))] pub struct Pool { #[ask(default = 0)] pub min: u32, #[ask(default = 10, range = 1..=1000)] pub max: u32,
    #[ask("Wait (ms)", default = 30_000, range = 1..=240_000)] pub wait_ms: u64, #[ask(default = Tls::Verify)] pub tls: Tls }     // enum Tls { Verify { extra_roots: Vec<String> }, Encrypt, Off }
// T13: made by a person, stored whole, answered later; the check of a plugin's word works by its id
let form = parse(&stored_json, &Known { words: acme::WORDS, kinds: acme::KINDS })?;      let report = check_shape(Ref::Own(Arc::new(form)), draft);
```
T2 `db: Use<Database>`, `#[ask(literal, code = "sql")] sql: String`, `parameters: Vec<Value>`: compiled, use + literal tested in the mixed form · T5 `Patch<T>` + `at_least_one(..)`: compiled · T6 paper: `#[ask(from = Columns, reads(sheet))]`, the dependencies are the same `by(..)`
· T8 `BTreeMap<String, EnvValue>` and `Vec<Line>` as roots: tested, paths `/A~1B/value/text`, `/0/count` · T9 `enum When { Every, Cron { text: acme::Cron, zone }, Dates }`: compiled · T11 `client_secret: Secret`, disclosure: tested on `Auth` · T12 rows with own conditions, unique: tested;
exact decimals and date order: paper (`ordered` compares whole numbers only) · T14 `#[form(open)]` + `#[rest]`: tested · T15 `json_schema(shape, pins)`: tested; a pin that decides removes the other arms.

**Scenarios.** S1 tested (above) · S2 rustc makes the author choose; `ratchet` turns findings on untouched values into warnings while editing, activation still refuses: tested · S3 tested, no mark needed · S4 text→secret leaves the draft: tested; secret→text is a compile error
· S5 section 1 · S6 tested: `{{ }}`, `$expr`, `mode`, fake `use` in data and in *results* stay data · S7 tested: unknown kind, limit and operator; "cannot check" is never valid; the unknown part is kept as it came
· S8 tested: `acme` adds IBAN, cron, map picker; old client sees `{"is":"named","over":{"is":"text"}}`; the server without the plugin says `unknown_kind` · S9 paper: run-time columns are a stored form, `fits(old, new)` names the change
· S10 tested: `No /kind/lost`, `No /due`, `Unknown /total`, `Unknown /note`; labels silent · S11 paper: `Note { at, code, args, arm }` → a sentence per code; pins + notes are the input of the model's loop · S12 all at once: tested; Russian text per code and a label table by address: paper
· S13 below; startup 0 (const) · S14 aside, tested · S15 `#[form(patch = IssueEdit)]` emits the update struct (tested), `#[form(output)]` refuses a secret; create/read as two forms remain two structs · S16 tested · S17 tested: `#[when(channel is Channel::Bank && strict)]`, `strict` of the outer record · S18 section 7.

## 6. The mixed form: a union with secrets, rows, a `Use`, a secret per row, two expressions, a stranger's check and kind
```rust
#[form(by(channel: Channel, strict: bool))] pub enum Target {
    #[when(channel is Channel::Mail)] Mail { #[was("mail")] address: String, copy: Vec<String> },
    #[when(channel is Channel::Bank && strict)] Checked { #[ask(with(acme::iban_of("DE")))] #[was(beyond = ask)] iban: String },
    #[when(channel is Channel::Bank)] Bank { #[ask(with(acme::IBAN))] #[was(beyond = ask)] iban: String },
    Hook { url: String, #[ask("Signing key")] sign: Secret } }
#[form(by(strict: bool))] pub struct Receiver { pub id: String, pub channel: Channel, #[cases] pub target: Target }
#[form("orders.payout", patch = PayoutEdit)] pub struct Payout {
    #[was("database")] pub db: Use<Database>, #[ask(literal, code = "sql", widget = "code")] pub sql: String, pub strict: bool,
    #[was("to")] #[was(beyond = ask)] #[ask(by(strict), unique_by(id), items = 1..=50)] pub receivers: Vec<Receiver>,
    #[ask(default = Auth::None)] pub auth: Auth, #[was(beyond = ask)] pub when: Option<acme::Cron>, pub labels: BTreeMap<String, String>, #[ask(start = 100)] pub limit: Option<u32> }
```
Stored after upgrade from release 1 and check (real; test `the_mixed_form_through_the_years`; the two secrets went to the caller, `/receivers/1/iban` is aside):
```json
{"release":2,"data":{"auth":{"mode":"bearer","value":{"token":null}},"db":null,"receivers":[{"address":null,"channel":"mail","copy":["c@x"],"id":"1"},
  {"channel":"webhook","iban":"old","id":"2","sign":null,"url":null}],"sql":"select 1","when":"0 5 * * 1"},
 "sources":[{"kind":"use","path":"/db","id":"main","of":"postgres.database"},{"kind":"expression","path":"/receivers/0/address","text":"$input.mail"},{"kind":"expression","path":"/receivers/1/url","text":"$env.hook"}]}
```
Editor document (real, cut; `describe(parse(doc)) == doc` for six forms). `limits` must be understood, `view` may be ignored: that is the whole rule for an old or foreign client. A case has always exactly one winner, so there is no rule "visible but not required".
```json
{"form_version":3,"root":{"is":"record","name":"Payout","items":[
  {"ask":"db","absent":"refused","type":{"is":"use","of":"postgres.database"},"view":{"label":"Db"}},
  {"ask":"sql","absent":"refused","literal":true,"type":{"is":"text"},"view":{"code":"sql","label":"Sql","widget":"code"}},
  {"ask":"receivers","absent":"empty","by":{"strict":"strict"},"limits":{"items":[1,50],"unique_by":["id"]},"type":{"is":"list","of":{"is":"record","name":"Receiver","reads":{"strict":"bool"},"items":[ …,
    {"cases":"target","name":"Target","reads":{"channel":"choice","strict":"bool"},"arms":[
      {"arm":"mail","when":{"eq":["channel",{"arm":"mail"}]},"items":[…]},
      {"arm":"checked","when":{"all":[{"eq":["channel",{"arm":"bank"}]},{"eq":["strict",true]}]},"items":[{"ask":"iban","limits":{"acme.iban":"DE"},"type":{"is":"text"}, …}]},
      {"arm":"bank", …}, {"arm":"hook","items":[…,{"ask":"sign","type":{"is":"secret"},"view":{"label":"Signing key"}}]}]}]}}},
  {"ask":"when","absent":"null","type":{"is":"named","id":"acme.cron","over":{"is":"text"}}}, {"ask":"limit","type":{"is":"int","bounds":["0","4294967295"]},"view":{"label":"Limit","start":100}}, … ]}}
```
JSON Schema of the same form with `/sql` and `/strict` pinned lists as lost: the component, every secret, the IBAN and cron checks, `unique_by`. (`sql` and all secrets are absent from it.)

## 7. Price of growth
| New | In the core | Outside |
|---|---|---|
| base shape (`Bytes`) | tried on a copy: rustc names **7 matches in 6 files** (`title`, `kind_of`, `hides`, the walk, editor document, JSON Schema, lock rows). **Two places stay silent**: reading a document (falls to `Unknown`: safe) and `fits` (falls to "No": a false alarm, not a false yes) | a plugin has no `match` on `Shape` |
| kind over a known shape (cron) | 0 | 1 `impl Form` of 4 items + 1 line in the plugin's list `KINDS` |
| limit (IBAN) | 0 | 1 `static Word` with 3 functions; wrong Rust type under it = compile error; forgotten law = E0063; contradicting laws = test `laws(..)` (graft: *One judge*) |
| core limit with its own setting name | 1 static + 1 line in the macro's list | – |
| widget, look | 0 (`widget = "x"` or a `View` word) | 1 `static Word` |
| condition operator | 6 places (enum, macro, const check, `holds`, JSON Schema, `parse`), **none named by rustc**; a forgotten one answers "does not fit", "cannot tell" or "lost", never yes | not possible |
| projection | one fold over `Shape`, about 200–250 lines after rustfmt | the same: `Shape` is public |

Size of the prototype after rustfmt: core 4.9k lines, macro 1.2k. Main: `field_tree`, `form`, `json_schema`, `compat`, `lint`, `validated` alone are above 10k, the derive 5.2k. The prototype has no loaders, commitments, decimals or messages, so this is a hint and not a comparison.

**Compile time**, `sh scale/run.sh`: 300 structs of 8 fields, debug, leaf crate only, `-j2`, load 3–5 (other champions). Three runs, seconds:

| serde alone (`Deserialize` + `from_value` for each) | forms, without serde | forms with an id and one release in the lock |
|---|---|---|
| 1.65 – 2.80 | **1.28 – 1.42** | 2.87 – 3.32 |

A form costs less than the serde derive that it replaces. The past costs about 6 ms per form *and release* (parsing rows and running `covers`); parsing the lock once per crate instead of per form and smaller arrays did not change that much. Ten releases of 300 forms in one crate would be ~18 s: old
releases that no stored document has any more must be cut from the lock. Not measured: release mode and 1000 forms.

**What an author must learn** (13): `#[form]`, `#[ask]`, label/help from text and doc comment, absence by type, `default`, limits, `Secret`/`Use`/`Patch`, `#[cases]` + `by`, `#[when]`, `#[flat]`, an id for a stored form, `#[was]`/`gone`, `forms.lock`. A first form needs the first six.

## 8. Coverage
| | How | State |
|---|---|---|
| C1 kinds | text, secret, int, float, bool, JSON, choice, list, record, union, dictionary, component, unknown: compiled. Code = text + word `code`. File, decimal, select with custom text (`Named`), notice (a `View` word on the record), loaded record | compiled / **paper** for file, decimal, custom text, notice, loaded record |
| C2 roots | record, `mode/value`, `Outer`, scalar, list, dictionary, any | compiled; the *internal* tag of serde is **lost** (write the output by hand) |
| C3 presentation | label, help, example, widget, group, start: words; order = order of fields; labels of arms | compiled; `hint` merged into help (**lost**), `hidden` = a view word (paper) |
| C4 presence | from the type; "shown when, optional" `Option<Option<T>>`; "shown always, required when" two arms with one key; an aside value is counted, redacted, promoted | compiled |
| C5 conditions | eq ne lt le gt ge in, true/false, given, empty, contains, matches, all/any/not; outer record, row and arm through `by(..)` | compiled. **Lost**: named conditions (the computed enum is the name), reading a field *inside* a neighbour record |
| C6 rules between fields | `at_least_one`, `ordered` for whole numbers | compiled; exactly_one (a union), at_most_one, before, order of dates and decimals, `rule(C, message)`: paper |
| C7 value rules | range, length, items, pattern, unique_by, each | compiled; url, email, formats, chrono types as words or `Named`: paper |
| C8 | `Patch`, flat with key check in rustc, reading aliases, key-value lists; `reserved` = `gone` + lock | compiled |
| C9 options, loaders | source id as a word, dependencies = `by(..)`; registration and budgets as in main | paper |
| C10 expressions | `literal` covers the subtree; any depth inside JSON; reasons and "needed on every way?"; limits that wait are listed; the result is checked as data | compiled; "expression required" and evaluation itself: paper |
| C11 phases | `Draft` → `Valid` → `Ready`; RFC 6901; integer normalisation; one walk | compiled |
| C12 secrets | promotion from all arms, rules over secrets, redaction, disclosure and back | compiled; keyed commitment: unchanged code of main, not ported |
| C13 projections | editor document both ways, JSON Schema with its losses, `Give`, typed value | compiled |
| C14 compatibility | `fits`: No / Unknown with address and reason; law test against `check` | compiled |
| C15 upgrades | every form with an id: action, trigger, resource, credential; rows, sources, any depth of recursion | compiled |
| C16 mistakes | 29 at compile time; default of a `Named` kind only at the first check | compiled |
| C17 errors | all at once, address, code, args, arm, level | compiled; sentences and cause chain: paper |
| C18 forms by hand | the stored document is the builder | compiled; typed closure DSL and old schema wire versions: **lost**, a converter once |

Not a loss but a debt: loaders (C9) are the largest part of main that this prototype has not touched.

## 9. From main to here, main green after each step
1. **Core model beside the old one.** `table`, `consts`, `node`, `words`, `walk`; limits of `words` call `nebula-validator` (K6) in place of my small functions. A function `Property → Shape` runs in all tests: the old and the new walk must agree on every existing fixture. Nothing stored changes.
2. **Projections, one at a time**, from `Shape`: `form.rs` (editor document v3; the editor reads v2 and v3 for one release), then `json_schema.rs`, `compat`, `disclosure`, `output`, `context`, `embed`, `export_budget`. Each old file goes when its tests pass on the new fold.
3. **The macro** `#[form]` beside `derive(Schema)`; forms move crate by crate (about 260 files outside the crate mention the schema, most of them only pass it on). `Option<u32>` + `unwrap_or` becomes `u32`: the code of an action changes in the same commit as its form.
4. **The lock.** The release tool writes release 1 for every form as it is. `NodeParameters` gets `release` (absent = 1); stored resource configs and credentials get the same number. `ParameterStep` lists become `#[was]`, then `workflow/src/upgrade.rs` goes.
5. `Property`, `lint/*`, the old derive go.

**Stored data changes: one optional number.** I dropped my own `{"basic": {..}}` envelope for unions and keep main's `mode`/`value`, `data` + `sources` and names of enum values. (`Outer` exists for outputs that must look like somebody else's.) K10 is not touched.
A form that *uses* the new power, such as `extra_root_certificates_pem` moving into `Tls::Verify`, is an ordinary next release with a mark.

**The 26 files that match on `Property`** → 6 (`table`, `consts`, `walk`, `doc`, `json_schema`, `history`) + `compat`:
| today | becomes |
|---|---|
| `field`, `schema`, `mode`, `field_tree`, `builder/group`, `secret`, `lib` | `table`: no kind has fields of its own any more, so there is nothing to forward |
| `validated/{mod, validation, preparation, typed, values, root, output, disclosure}`, `context`, `embed`, `export_budget` | the one walk; disclosure is its result; a budget is counted before it |
| `lint/{mod, places, condition_values}` | `consts` (rustc). For forms read from a document the same questions must run at run time: `parse` answers only the unknown parts today (**paper**) |
| `form`, `json_schema`, `compat/mod` | one fold each |
| `loader`, `source_request` | stay, over `Ask`; they match on one word instead of kinds |

Outside the crate `Property::` is named in `plugin/{plan,succession}.rs` and `workflow/error.rs`; `succession` gets `covers`/`fits` for inputs, which it does not compare today.
Risks: every action that has an `Option` with a default changes its type; `#[form]` does not combine with a hand-written `Deserialize` (such a type implements `Form`, 3 items); types that are also read from elsewhere keep their serde derive, and then that wire is written twice.

## 10. Claims that turned out false, mine
- "A default is an ordinary value, `default = Tls::Verify { .. }`": E0493 for types with a destructor. Now it names the arm; an arm whose fields have no defaults is refused.
- "The const table can reach everything": E0391 for recursion. Hence `Const`/`Fn`, and hence rustc ends at a list: the row type checks its own part of the lock.
- "Defaults are written on save": not needed, and not done.
- My first walk treated `user` of a known arm as a misspelt secret when `mode` was an expression, counted one finding twice for two arms, and a const-only accessor panicked on a run-time form. All three found by tests and repaired.
  The accessor (`Str::s`, `Seq::s`) is still public in name and still panics if somebody calls it on a run-time form; it should be private to the const checks.

## 11. The three weakest points
1. **The condition owns the Rust type.** Changing "shown when" changes the enum, so the action's code and every `match` change with it; and a condition reads whole neighbours only, never a field inside a neighbour record. One waiting answer read by two cases is judged apart (section 1).
2. **rustc carries the past and pays for it**: ~6 ms per form and release, one error at a time, pointing at the type. The lock is a second committed file; who edits an old section by hand gets a wrong check, and only the release tool can notice (**paper**). It runs forward only: an older build refuses a newer
   document, where C can go back. A cycle of renamed fields must take a new name.
3. **Half of the rich end is paper**: loaders and columns (T6, S9), dates and decimals with order (T12), files, messages in two languages, `rule(C, message)`, and the lint of a form that was made at run time (T13): `parse` accepts a condition on a name that is not there, and the walk then says "cannot tell" for ever instead of refusing the form.
