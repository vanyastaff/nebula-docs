# C, round 1: frozen form and plan
Prototype: `prototypes/C1/` (core 11 modules and the law test + derive + a stranger's crate `acme` + forms). Marks: **[run]** compiled and tested by me, **[paper]** designed only, **[lost]**.
`cargo test -p nebula-form law` 2 tests (47 s, tens of thousands of random forms) · `cargo test -p demo` 26 tests (11 `plan.rs`, 15 `trial.rs`) · `mistakes/run.sh` 15 programs that must not compile, 1 that must.

## 1. The judge's question: the law of `plan`
**The law.** Let `P = plan(from, to, moves)`. If `P.gaps` is empty, then for every document `d` that is right under `from`:
(1) `P(d)` is right under `to`, before the run and, with any results of its expressions that were right for the old question, after it; (2) an answer that was absent means under `to` what it meant under `from`; every other value stands where the moves say, or is in `kept`;
(3) `kept` never holds a secret: it says `secret, erased`. A gap has a harm, and the law is weaker in a known way: only `Meaning` gaps: (1) and (3) stay; only `Computed` gaps: it holds for documents without expressions.

**The answer in three sentences.** The law was false in my qualifying prototype and is true now, because `plan` is no longer a comparison of two lists of addresses but two steps with a small law each: **carry** moves the document and builds the *image*, a form with the places of `to` and the promises of `from`, and **fit** asks if the image lies inside `to`.
A reused name, a skipped release, a many-to-one table, rows and unions are tested by hand (`demo/tests/plan.rs`) and by random forms (`core/src/law.rs`): 35 978 pairs of forms, 18 272 of them changed and without a gap, 315 262 documents, 68 382 of them with expressions, 139 119 ways back, no exception left.
It is a structural argument plus a strong test, not a machine proof, and it has one hole that nobody can close from outside: a forgotten rename whose old name is given to a newcomer of an equal or wider kind (section 9.1).

**Why it holds** (induction over the pair of forms; a pair that is being looked at is assumed, so forms that contain themselves end):
- *carry.* Inside one scope (root, row, alternative, map value, optional record) the moves are an injective partial map of places. First what the moves say, then "same key", but only for places that nobody took and nobody dropped. This is the reused name. Every place keeps its own old shape, checks, condition and default in the image, only the addresses change (also inside conditions and rules). So `d` right under `from` ⇒ `carry(d)` right under the image. `apply` checks exactly this at run time and refuses if it is not so.
- *fit.* Both forms now have the same addresses. Per kind: is every value of the image a value of `to`? A check fits if its owner says so (`Kind::compare`); unknown id: `cannot_say`, a gap. A place without a source needs a meaning for absence. A place is *steady* if its condition is the same and all it reads is steady; a rule fits only if all its fields are steady. What stood aside and is not steady goes to `kept`, never to the code.
- *A route over releases* carries n times and fits **once**. So a limit that was tighter in a skipped release alarms nobody, and what absence meant in 2026 is not overwritten by 2028 (`a_skipped_release_needs_no_old_words` [run]). Old hints do not stay in the type: each sealed edition holds its own moves.
- *Many-to-one.* Going there, the original spelling waits in `kept` with what it became. Going back there is a gap `one_to_many`, and the kept spelling decides if the value was not touched (`many_to_one_and_back` [run]).

**What the random test found** (each was a real hole, now closed): defaults and conditions did not follow a renamed option; a value that stood aside went over when the condition itself was dropped; a dropped field came back as a newcomer of the same name on the way back; an expression that yields rows brought old defaults and stale values with it; a leaf and a group of one name shared their children; and one that changed the design:
**two fields of one shape that exchange their names give the same content, therefore the same id.** Content cannot name meaning there. Now an edition whose id repeats an earlier one while something moved is a fault, and the type says `era = 1` [the fault runs; `era` runs in the id]. The price: an exact revert of a release also needs an `era`.
**Does the test see a broken plan?** `mutants.sh` breaks the code in five places (taken name, pinned default, aside, left over, accounting): all five are caught, at seeds 14 to 697 [run]. **Is a gap true?** For 72 % of the pairs with a breaking gap 12 random documents contained one that it really bites; the rest is rare documents or caution. I did not separate these.
**What the random forms do not contain:** `ordered`, patterns, every condition other than `is`, conditions from an outer record, `fixed`, `Use`, `held`. These have hand-written tests or only the argument above.

**Which source rules?** *The type rules the present, the sealed document rules every past, and the edge between them (the moves) is written on the type until release and in the document after it.* A stored value is always read by the document that it names, never by the type. rustc compares the two (`audit`), so they cannot drift in silence.

## 2. The contract
```rust
pub struct Form { nodes: Vec<Node>, era: u32 }                  // private; only `freeze`, the derive and `from_json` make it
pub struct Node { pub shape: Shape, pub checks: Vec<Check>, pub fixed: bool }        // fixed: no expression
pub enum  Shape { Text, Int, Number, Bool, Open, Secret, Use(String), Choice(Vec<String>), List(At), Map(At), Record(Vec<Slot>), OneOf(Vec<Arm>) }
pub struct Slot { pub key: String, pub shape: At, pub absent: Absent, pub when: Option<Cond> }
pub enum  Absent { Must, Nothing, Means(Value), Unasked }       // Unasked: only in the image of a plan
pub struct Check { pub id: String, pub args: Value }            // limits, rules between fields, strangers' kinds: one thing. args.fields = addresses
pub struct Read { pub up: usize, pub path: String }             // scopes above, then the address in that scope
pub enum  Cond { Is(Read, Vec<Value>), Matches(Read, String), Given(Read), Not(Box<Cond>), All(Vec<Cond>), Any(Vec<Cond>), Lost }
impl Form { pub fn id(&self) -> FormId; pub fn to_json(&self) -> Value; pub fn from_json(v: &Value) -> Result<Form, String>;
            pub fn freeze(self, k: &Kinds) -> Result<Form, Vec<Fault>>; pub fn needs(&self) -> BTreeSet<&str>; }

pub trait Ask: Sized { const TY: Ty; const ABSENT: Absence; fn take(v: Option<Tree>) -> Result<Self, Broken>; fn give(&self) -> Value; }
pub trait Rooted: Ask { const ID: &'static str; fn edition() -> &'static Edition; fn chain() -> &'static [Edition]; }
pub struct Edition { pub form: Form, pub look: Look, pub moves: Moves, pub faults: Vec<Fault> }     // look = second document
pub struct Moves { pub takes: Vec<Take>, pub tags: Vec<TagMove>, pub drops: Vec<String>, pub breaks: BTreeMap<String, String>, .. }
pub struct Take { pub from: String, pub to: String, pub table: Vec<(Value, Value)>, pub follow: bool }

pub trait Kind: Send + Sync {                                   // no method has a body: forgotten = rustc E0046
    fn id(&self) -> &'static str;                fn check(&self, args: &Value, value: &Value) -> Result<(), Fault>;
    fn compare(&self, old: &Value, new: &Value) -> Fit;         // Fits | Narrower(witness) | CannotSay
    fn json_schema(&self, args: &Value) -> Say;  fn rank(&self, value: &Value) -> Option<f64>;  fn samples(&self) -> Vec<Value>; }

pub fn check(form: &Form, kinds: &Kinds, doc: Tree) -> Result<Valid, Report>;         // Valid, Ready: private fields, no Deserialize
pub fn settle(form, kinds, &Valid, results: &BTreeMap<String, Value>, late) -> Result<Ready, Report>;
impl Ready { pub fn take<T: Rooted>(self) -> Result<T, Broken>; }                     // refuses another form id
pub fn plan(kinds: &Kinds, from: &Form, to: &Form, moves: &Moves, goal: Goal) -> Plan;      // Goal: Upgrade | Connect
impl Shelf { pub fn plan(&self, kinds: &Kinds, from: &str, to: &str) -> Option<Plan>; }     // the route over the known moves, both directions
impl Plan { pub gaps: Vec<Gap>; pub fn apply(&self, kinds, Tree, Vec<Kept>) -> Result<(Tree, Vec<Kept>), String>; pub fn late(&self, kinds, at: &str, result: Value) -> Result<Tree, String>; }
pub fn preflight<T: Rooted>(kinds: &Kinds) -> Vec<(FormId, Gap)>;                     // the one-line test of every plugin
```
A recursive form has no names: `{"up": 4}` is "four shapes above". So the name of a Rust type is not in the id. Keys, options and alternatives are sorted before the hash; the order on the screen is in the look. (The hash is FNV-128 folded to 64 bits, a stand-in for BLAKE3.)

### What the derive emits, in full (T10, from `-Zunpretty=expanded`; long paths and empty members cut)
```rust
const _: () = { use ::nebula_form as f;
    impl f::Ask for Pool {
        const TY: f::Ty = f::Ty::Record(&f::Table { name: "demo::t10::Pool", rows: &[
            f::Row { rust: "min", key: "min", ty: <u32 as f::Ask>::TY, absent: f::Absence::Means(f::Lit::Int(0), || <u32 as f::Ask>::give(&(0))), limits: &[], when: None, fixed: false, was: "", table: &[],
                     follow: false, breaks: "", face: f::Face { label: "Min", start: None, .. } },
            f::Row { rust: "max", key: "max", ty: <u32 as f::Ask>::TY, absent: f::Absence::Means(f::Lit::Int(10), || <u32 as f::Ask>::give(&(10))),
                     limits: &[f::Limit { id: "range", args: f::Args::MinMax(f::Num::Int(1), f::Num::Int(200)) }], .., face: f::Face { label: "Max", start: Some(|| <u32 as f::Ask>::give(&(20))), .. } },
            f::Row { rust: "acquire", key: "acquire", ty: <Duration as f::Ask>::TY, absent: f::Absence::Means(f::Lit::Other, || <Duration as f::Ask>::give(&(Duration::from_secs(30)))), .. } ],
            rules: &[f::Limit { id: "ordered", args: f::Args::Fields(&["min", "max"]) }], within: &[], dropped: &[] });
        const ABSENT: f::Absence = f::Absence::Must;
        fn take(v: Option<f::Tree>) -> Result<Self, f::Broken> { let mut o = f::record(v)?; Ok(Self { min: f::pick(&mut o, "min")?, max: f::pick(&mut o, "max")?, acquire: f::pick(&mut o, "acquire")? }) }
        fn give(&self) -> f::serde_json::Value { let Self { min, max, acquire } = self; Value::Object([("min".into(), <u32 as f::Ask>::give(min)), /* 2 more */].into_iter().collect()) }
    }
    const _: fn() = || { const _: () = f::sound("max", &<u32 as f::Ask>::TY, &[/* its limit */], /* its absence */);   // rustc: limit and default go together
                         f::field(|s: &Pool| &s.min); f::field(|s: &Pool| &s.max); };                                 // rustc: the names in `rule` exist
    impl f::Rooted for Pool { const ID: &'static str = "postgres.pool"; fn chain() -> &'static [f::Edition] { &[] }
        fn edition() -> &'static f::Edition { static E: OnceLock<f::Edition> = OnceLock::new(); E.get_or_init(|| f::lower(<Self as f::Ask>::TY, 0, Self::chain())) } }
};
```
With `sealed = "forms/x.json"` it also emits `static PAST: f::Past = { last: &[f::Sealed { at: "/max_attempts", kind: "int", absent: Means, min, max, options }, ..], spent: &[..] }` and
`const AUDIT: () = f::audit::<N>(&<Pool as f::Ask>::TY, &PAST, DROPPED); const _: () = AUDIT;`. The macro crate reads the file with `Form::from_json` of the core, checks each id against its content ("changed by hand" is an error), and `include_str!` makes cargo watch it.

## 3. The forms, as compiled (`demo/src/lib.rs`, rustfmt, width 100)
```rust
// T1 (Method, Parameter are plain; labels come from names, help from doc comments)
#[derive(Form)] pub enum Body { None, Json { json: Value }, Form { #[ask(look = key_value)] fields: Vec<Parameter> },
    Text { #[ask(look = textarea)] text: String, #[ask(absent = "text/plain; charset=utf-8")] content_type: String } }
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
// T3: exactly one = enum, a secret is a type
#[derive(Form)] pub enum Auth { None, Basic { user: String, password: Secret }, Bearer { token: Secret }, Header { name: String, value: Secret }, Query { name: String, value: Secret },
    Digest { user: String, password: Secret }, Hmac { key: Secret, #[ask(absent = Hash::Sha256)] hash: Hash }, ClientCert { cert: String, #[ask(look = textarea)] key: Secret } }
// T4: the outer record sets conditions on fields of the nested one; rustc checks the path, the names and that the target is an Option
#[derive(Form)] pub struct Options { #[ask(must)] pub effort: Option<Effort>, #[ask(limit = 0.0..=2.0)] pub temperature: Option<f64>, pub max_tokens: Option<u32> }
#[derive(Form)] #[form(id = "llm.chat", unreleased)]
pub struct Chat { pub model: String, pub messages: Vec<Message>, #[ask(unique_by = name)] pub tools: Vec<Tool>,
    #[ask(within(effort: when(model.matches("^o[0-9]")), temperature: when(!model.matches("^o[0-9]"))))] pub options: Options,
    #[ask(absent = Answer::Text)] pub answer: Answer }
// T7: a type that names itself needs nothing; two that contain each other need one `later`
#[derive(Form)] pub enum Filter { All { of: Vec<Filter> }, Any { of: Vec<Filter> }, Not { of: Box<Filter> }, Test { column: String, op: Op, value: Value } }
#[derive(Form)] pub struct Block { pub title: String, #[ask(later)] pub links: Vec<Link> }
// T10: the code gets 10; a new node shows 20
#[derive(Form)] #[form(id = "postgres.pool", unreleased, rule(ordered(min, max)))]
pub struct Pool { #[ask(absent = 0)] pub min: u32, #[ask(absent = 10, start = 20, limit = 1..=200)] pub max: u32, #[ask(absent = Duration::from_secs(30))] pub acquire: Duration }
// T13: no Rust type. The document is stored beside the question and is what the answer is checked by
let form = Draft::new().ask("decision", Shape::Choice(options), Absent::Must).ask_if("reason", Shape::Text, Absent::Must, Some(when_refused), vec![]).freeze(&kinds)?;
```
Lines (whole module, rustfmt, no blank lines, no comments, no imports): **T1 53, T3 44, T4 44, T10 10**, T7 with the two circles 44. `max_attempts` is a `u32` and there is no `unwrap_or`; a conditional field stays an `Option` that the code must open: **P4 is only half solved**.

### Mixed form (my own): `acme.payout`, edition 2, and its change from edition 1 [run]
```rust
pub struct Message { #[ask(was = "/subject")] pub title: String, pub footer: Option<String> }         // moved into a group
pub enum Speed { #[ask(was = "standard")] Normal, Instant }                                           // option renamed
pub struct Line { #[ask(was = "/iban")] pub account: Iban, #[ask(limit = 0.01..=1000000.0)] pub amount: f64,   // Iban: stranger's kind
    #[ask(absent = Speed::Normal)] pub speed: Speed, #[ask(when(speed == Speed::Instant), must)] pub reason: Option<String> }
#[form(id = "acme.payout", sealed = "forms/acme.payout.json", dropped("/preview"))]
pub struct Payout { pub db: Use<Postgres>, pub message: Message,
    #[ask(absent = Format::Text, was("/rich", false = Format::Text, true = Format::Html))] pub format: Format,          // flag -> union
    #[ask(absent = 5, limit = 1..=10, was = "/retries")] pub attempts: u32,                                             // was 3
    #[ask(unique_by = account, must, length = 1..=500)] pub lines: Vec<Line>, #[ask(absent = t3::Auth::None)] pub auth: t3::Auth,
    #[ask(look = "acme.cron_editor|text")] pub schedule: Option<Cron> }
```
Stored after the upgrade (output of `the_mixed_form_goes_over`; the 2026 document had said nothing about retries and had an expression at the old flag):
```json
{"form": "f:72b769a7dc3ffc98",
 "data": {"attempts": 3, "auth": {"mode": "bearer", "value": {"token": null}}, "db": null, "format": null, "message": {"title": "October"},
          "lines": [{"account": "DE89370400440532013000", "amount": 10.5}, {"account": null, "amount": 3.0, "reason": "stale", "speed": "normal"}]},
 "sources": [{"path": "/auth/value/token", "kind": "held", "id": "s1"}, {"path": "/db", "kind": "use", "id": "main", "of": "postgres.database"},
             {"path": "/format", "kind": "expression", "text": "$input.rich", "speaks": {"form": "f:69ecf59fd97d9acd", "at": "/rich"}},
             {"path": "/lines/1/account", "kind": "expression", "text": "$input.iban"}],
 "kept": [{"form": "f:69ecf59fd97d9acd", "path": "/preview", "why": "no place", "value": "yes"}]}
```
`$input.rich` returns `true`; `late` turns that into `{"mode": "html"}`; the code gets `Format::Html`, `attempts: 3`, `reason: None`. An expression that yields a list or a record always `speaks`, so old defaults inside its rows keep their meaning. The way back restores `subject`, `iban`, `standard` and `preview` from this very document.
The editor's document has four parts: form, look, document, report. Only the first is in the name. This is the output for a node as the editor saves it, cut where marked:
```json
{"form": {"id": "f:72b769a7dc3ffc98", "lang": 1, "needs": ["acme.cron", "acme.iban", "length", "range", "unique_by"], "root": {"record": [
   {"key": "attempts", "absent": {"means": 5}, "shape": {"is": "int", "checks": [{"id": "range", "args": {"min": 1, "max": 10}}]}},
   {"key": "auth", "absent": {"means": {"mode": "none"}}, "shape": {"one_of": [
      {"tag": "basic", "of": {"record": [{"key": "password", "shape": {"is": "secret"}}, {"key": "user", "shape": {"is": "text"}}]}}, "… 6 more", {"tag": "none"}]}},
   {"key": "db", "shape": {"use": "postgres.database"}},
   {"key": "format", "absent": {"means": {"mode": "text"}}, "shape": {"one_of": [{"tag": "html"}, {"tag": "template", "of": {"record": [{"key": "name", "shape": {"is": "text"}}]}}, {"tag": "text"}]}},
   {"key": "lines", "shape": {"checks": [{"id": "length", "args": {"min": 1, "max": 500}}, {"id": "unique_by", "args": {"fields": ["/account"]}}], "list": {"record": [
      {"key": "account", "shape": {"is": "text", "checks": [{"id": "acme.iban", "args": {}}]}},
      {"key": "amount", "shape": {"is": "number", "checks": [{"id": "range", "args": {"min": 0.01, "max": 1000000.0}}]}},
      {"key": "reason", "shape": {"is": "text"}, "when": {"is": [{"path": "/speed"}, ["instant"]]}},
      {"key": "speed", "absent": {"means": "normal"}, "shape": {"choice": ["instant", "normal"]}}]}}},
   {"key": "message", "shape": {"record": [{"key": "footer", "absent": "nothing", "shape": {"is": "text"}}, {"key": "title", "shape": {"is": "text"}}]}},
   {"key": "schedule", "absent": "nothing", "shape": {"is": "text", "checks": [{"id": "acme.cron", "args": {}}]}}]}},
 "look": {"/attempts": {"label": "Attempts", "order": 9}, "/lines/*/speed": {"label": "Speed", "options": {"instant": "Instant", "normal": "Normal"}, "order": 13},
          "/schedule": {"label": "Schedule", "look": "acme.cron_editor|text", "order": 37}, "…": "35 more"},
 "doc": {"form": "f:72b769a7dc3ffc98", "kept": [],
    "data": {"auth": {"mode": "basic", "value": {"password": null, "user": "ann"}}, "db": null, "format": {"mode": "template", "value": {"name": "oct"}}, "message": {"title": null}, "schedule": "0 6 1 * *",
             "lines": [{"account": "DE89370400440532013000", "amount": 10.5}, {"account": null, "amount": 3.0, "reason": "late", "speed": "instant"}]},
    "sources": [{"path": "/auth/value/password", "kind": "held", "id": "s1"}, {"path": "/db", "kind": "use", "id": "main", "of": "postgres.database"},
                {"path": "/lines/1/account", "kind": "expression", "text": "$input.iban"}, {"path": "/message/title", "kind": "template", "text": "Payout {{ $input.month }}"}]},
 "report": {"wrong": [], "maybe": [], "aside": [], "waiting": {"/lines": "rule unique_by", "/lines/1/account": "expression", "/message/title": "template"}}}
```

## 4. Coverage C1–C18
| | how | state |
|---|---|---|
| C1 | 12 base shapes; everything else is a name over one (`acme.iban` over text). Dictionary, recursion, list as root are new. File, code, dynamic record = names over record / text / open; notice = an entry of the look | 12 shapes **run**, file/code/notice **paper**; a newer base shape is refused with a sentence, a newer *name* is kept losslessly **run** |
| C2 | any shape can be the root (record, list) **run**; one spelling of unions, `mode`/`value` | external/adjacent choice **lost**: C owns the wire, and two spellings of one thing double every plan |
| C3 | look, a second document by address: label, help, example, group, look with fallback, order, texts of options and alternatives | **run**; an address inside a recursion has one look |
| C4 | `T` / `Option` / `absent` / `when` + `must`. By the ruling: what does not apply is aside, counted against the budget (20 000 entries; the limit itself is not tested), sealed if any alternative calls it a secret, never in `Ready` | **run** |
| C5 | is, `!=`, matches, given, not/all/any, `matches!(target, Target::Mail { .. })`; own record, outer record through a nested struct or rows by `within` **run**. New: conditions that decide about themselves are a fault | gt/lt, contains, named conditions **paper**. A condition cannot compare an `Option` with a value: E0277, only `.given()` (found while testing) |
| C6 | checks on the scope record with `fields`: ordered (rank from the kind, so durations too), exactly_one **run**; before, at_most/at_least_one, `rule(C, msg)` **paper**, one `impl Kind` each | |
| C7 | range, length, pattern, unique_by, duration, IBAN, cron **run**; the other formats, max_bytes, chrono types **paper**, one file each | |
| C8 | `Patch<T>` = union keep/clear/set **run**; reserved = the sealed file **run**; same key twice = error of the derive **run**; aliases = an older edition, or a webhook alias **paper**; flatten **paper** | |
| C9 | loaders are not built. Loaded columns are a small form; `plan(seen, now)` names the lost column **run** | rest **paper**, as in main |
| C10 | `fixed` stops an expression at that place only; "the parent's word covers the subtree" is **not built**; expressions at any depth of open data **run**; `waiting` with reasons **run**; a rule waits only for the fields it names **run**; "required expression" **paper** | |
| C11 | Tree → Valid → Ready, RFC 6901 addresses, one walk prepares and judges **run**; transforms, compiled expressions **paper** | |
| C12 | sealing before anything can fail, errors without values, `disclose`, `submit` refuses a stranger's `held` id **run**; keyed commitment, rules over secrets **paper** (kept from main) | |
| C13 | editor document, JSON Schema + list of what it lost, typed value **run** | |
| C14 | `plan(out, in, Goal::Connect)` gives place, code, harm, witness **run**; labels are not in the form at all | better than main: inputs too |
| C15 | for every stored form, both directions, expressions too, checked before it runs | better **run** |
| C16 | the 15 mistakes of section 6; `freeze` finds the rest in two rounds, all of a round at once: dangling read, same key, secret decides, conditions in a circle; then defaults that do not fit | **run**; more than 4096 nodes: written, not tested. **Hole:** `freeze` does not judge the arguments of a check: `{"pattern": ..}` for `{"re": ..}` freezes and then refuses every value. The trait needs a seventh method for it |
| C17 | all at once, path, code, params, "did you mean", no value ever; severity = wrong / maybe-with-condition / waiting | **run**; messages by language are a table over codes, **paper** |
| C18 | `Draft` + `freeze`, one document for both origins **run**; old wire definitions of main become editions by a converter **paper** | |

## 5. T and S, one line each
T1 T3 T4 T5 T7 T8 T10 T13 **run** (code above, `trial.rs`). T2: `Use<Postgres>` run in the mixed form, `#[ask(fixed)] sql: String` compiles, not tested as a form. T6 S9: columns as a form run, loaders paper. T9: enum + `Cron` + `ordered`, parts run. T11: disclosure run on the mixed form. T12: decimals and dates paper (`impl Kind` with `rank`), rows with own conditions run. T14: `Open` part paper; the edge check run. T15: `pinned` + list of lost words run.
- **S1** mixed form above. The mistyped old path is an error of rustc (a03).
- **S2** (partly) The tighter limit does not compile without `breaks = "the provider allows 5"` (a05). The preflight names place, old and new limit, the value that falls out (10) and these words; of two nodes only the one with 8 is refused [run]. Saving an unrelated field while an old answer is wrong ("unchanged = warning"): paper, needs the old document beside the new one.
- **S3** Old nodes keep 3, by law and written down; new ones show `start`. `follow` lets them take the new one, and is refused if a condition reads the field [run].
- **S4** text→secret: clean if `fixed`, else a `Computed` gap; the old text is sealed on the move. secret→text is never clean [run].
- **S5** The model is an expression: before, `/options/temperature range if its condition holds`; after `gpt`: wrong; after `o1`: aside and `/options/effort required` [run].
- **S6** `{{ }}`, `$expr`, `mode`, a fake `sources` list and a fake component inside data stay data; in the place of a component they are `wrong_kind`; a source without an empty place does not load [run].
- **S7** A form with an unknown check opens, says `cannot_check`, is never valid; an unknown base shape is refused whole. An older build plans backwards and names what it cannot read [run].
- **S8** `acme` (79 lines, two kinds, core untouched): check, law test, looser export, look with fallback [run]. An annotation of a stranger: an entry in the look, paper.
- **S10** `[{"at": "/account", "code": "tighter", "what": {"limit": "acme.iban", ..}}]`; without the stranger's crate `cannot_say`, never "fits" [run].
- **S11 S12** Codes, options and "near" in params; three wrong rows give three findings, a misspelt secret key does not show its value [run]. Russian texts: paper.
- **S13** section 7. **S14** the ruling, run for unions, conditions, plans. **S15** paper: one struct + `Patch<T>`; typed `Edits<T>` (from Sheet) is not built.
- **S16** field, option: rustc (a01, a02). The name of the type is in no document. Attributes of serde do not exist here.
- **S17** a row reads itself, a flag of the outer record and the alternative chosen there, all in one test (`s17_a_condition_in_a_row`) [run]. **S18** section 6.

### The deciding value is an expression and a stale password lies there (the question to A, answered for C) [run: `t3_a_stale_secret…`]
`promote` runs first and by itself: it walks the document with the *set of all declarations* that each address can have; one secret in the set seals the text. A known alternative rules its own keys, all others judge the rest; an unknown one leaves all. Then the walk checks every alternative on its own copy of the report: wrong in all = `wrong_in_every_alternative`, wrong in some = `maybe … if /auth/mode is `bearer``.
Alternatives do not see each other, so the work is the sum, not the product. After the run: `digest` gets the password, `bearer` gives `token required` with user and password aside. `hunter2` is in no `Debug`, report or stored document in between. (`Auth` has `None`, so nothing there is wrong in *every* way; the test for that uses `Filter`.)

## 6. Mistakes of an author (`mistakes/expected.txt`, 15 programs) and the price of growth
```text
a01 S16 field renamed      error[E0080]: evaluation panicked: stored values at `/max_attempts` have no place in this type. Renamed or moved? Write `was = "/max_attempts"` on the field that has them now. Gone? Write `dropped("/max_attempts")` on the type.
a02 S16 variant renamed    error[E0080]: evaluation panicked: `/speed` has no option `slow` any more. Renamed? `was = "slow"` on the variant. Gone? `breaks = "why"` on the field.
a03 old path mistyped      error[E0080]: evaluation panicked: `was = "/max_attemps"` on `attempts`: the last edition has no place `/max_attemps`
a04 new required field     error[E0080]: evaluation panicked: `/region` is new and must be answered, but nobody has asked the stored nodes. Say what they mean: `absent = ..`. Or that they stop: `breaks = "why"`.
a05 tighter limit          error[E0080]: evaluation panicked: `/max_attempts` has a tighter limit than its last edition: stored values can fall out. Say it to their owners: `breaks = "why"`
a06 kind changed           error[E0080]: evaluation panicked: `/path` was `text` and is `bool`: say `was(..)` with a table, or `breaks = "why"`
a07 a secret decides       error[E0277]: `nebula_form::Secret` cannot decide whether another field is asked
a08 `when` on a `String`   error[E0308]: mismatched types … expected `&Option<_>`, found `&String`
a09 condition mistyped     error[E0609]: no field `sped` on type `&Send` … help: a field with a similar name exists: `speed`
a10 default of other type  error[E0308]: mismatched types … expected `&u32`, found `&String`
a11 default outside limit  error[E0080]: evaluation panicked: what `max_attempts` means when it is absent is outside of its own limit
a12 Option with a default  error: with `absent` the code always gets a value: write the type without `Option`
a13 circle without `later` error[E0391]: cycle detected when elaborating drops for `…::TY`     <- does not name the cure
a14 type without `Ask`     error[E0277]: `IpAddr` cannot be asked in a form
a15 `limit` on a text      error[E0080]: evaluation panicked: `path` is `text`, and `limit` is for numbers; `length` is for texts and lists
```
a04 closes the hole that the judge found in the sealed-edition audit. a01–a06 point at the name of the struct, not at the field: the const evaluation has no better span.

| new … | inside the core | outside |
|---|---|---|
| kind (IBAN, duration), limit, rule between fields | one file with `impl Kind` (+ `impl Ask` for a type); 52 lines for `duration`; one line in `Kinds::core()`. Missing law: E0046 | the same file, `Kinds::with(..)` at the installation. 0 changes in the core |
| widget | nothing: a word in `look` | the client draws it, or what follows `\|`, or the shape |
| base shape (`Bytes`, tried) | rustc names **4** places (name, JSON Schema, lowering, audit). Three more have a wildcard and are **not** named: check says `wrong_kind`, fit says `other_kind`, the reader says "unknown shape". So a forgotten place refuses, it does not let pass; but it is my hits, not rustc, that show it | not possible: by design |
| projection | a new function over `Form::node` and `places`; each kind answers `json_schema` or the projection invents its own trait, then old kinds answer "lost" | the same functions are public; not tried from outside |

## 7. Compile time (`cost/run.sh`: 300 structs × 8 fields, debug, no incremental, `-j2`, machine shared with three others)
| nothing | serde derives only | serde derives, `from_str` used | C, form built for all | C + audit against a sealed edition |
|---:|---:|---:|---:|---:|
| 0.1 s | 5.4 s (once) | 7.8–9.5 s | 3.4–4.4 s | 6.4–8.7 s |

So about 12 ms a form, plus 10–14 ms for the audit (const evaluation and reading the file). C replaces serde for inputs, it does not stand beside it. The debug binary is 38 MB against 19 MB for serde (regex and tables are in it); release size not measured.

## 8. What an author learns
Day one (7): `T`/`Option`/`Vec` decide presence · `absent` (meaning) against `start` (first look) · enum = alternatives · `when` + `Option` + `must` · `within` · limits and `rule` · `Secret`, `Use<T>`. After the first release (4): sealed edition · `was`/`dropped` · `breaks = "why"` · `era`. Rare (2): `later`, `follow`. **13 in all**, 21 words on a field, 7 on a type. rustc teaches the second group: it proposes the word.

**Grafts, with thanks:** verdict over remaining ways (Dialogue; `Who` is not built), `absent`/`start` (Permanent questions), last released form = type in rustc (Ledger), typed handles (Sheet), law test for kinds (One judge), no proof unless every entry was accounted for (Balanced books: a second, independent walk counts addresses; the mutant that forgets one is caught), `kept` and `speaks` (Views, my own second half).

## 9. My three weakest points
1. **Sense is outside.** (a) Seconds → milliseconds under one key plans perfectly. (b) *A forgotten rename plus a reused name of an equal or wider kind is a clean plan and a lie*: `a: bool` becomes `d`, a new `a: Value` appears, nobody writes `was`. The random test counts such documents instead of failing (325 of 315 262, only where a line was forgotten on purpose). rustc sees the forgotten line only if the old name is *gone*. A hint "did you rename `/a` to `/d`?" is possible and not built.
2. **Two judges of one question.** `audit` (const, 453 lines, knows names, kinds, absence, ranges, options) and `plan` (1700 lines, knows all) are separate code. I have no proof that they agree; `preflight::<T>()` in each plugin's test covers the difference, and an author can skip it. `plan.rs` is the hardest file of this design: about ten faults were found in it by the random test while I built it, and the random forms leave out what section 1 lists.
3. **A document cannot be read alone, and the worker needs the past.** Every stored value needs its form on a shelf (1.7 KB of JSON for `payout`), exports carry forms, deletion needs a collector (paper), and since an expression keeps speaking an old form, `late` needs that form *at run time*: the activated plan has to record it. And for the author's daily code C adds nothing: P4 stays, conditional fields are `Option`.

## 10. The way from main (main green after each step)
1. **Names.** `ValidSchema::form_id()` over today's canonical bytes without label, help, widget. Tables `forms(id, bytes)`, `form_moves(from, to, bytes)`. Activation writes the ids that it knows. `RecordedSchemaV1` keeps its bytes and gets the id beside them. Nothing else changes.
2. **Stored.** `Node.form` beside `form_version`; also in resource configs, credentials, triggers, approvals. A node without it gets it when its action version is in the build ("absent" gets a date only from here on: older nodes keep today's meaning, absent = `None`).
3. **Carry and fit** as a new module over today's `Property`, for `check_successor_of` and connections first (read only). `compat/mod.rs` (993) goes when both agree on its 1452 lines of tests. `ActionUpgrade` steps are converted to `Moves`; then `action/src/upgrade.rs` (578) and `workflow/src/upgrade.rs` (716) go, and triggers, resources and credentials can move.
4. **The document.** `Form` v3 is written beside v2; the editor chooses by `lang`. `form.rs` (1207) and `json_schema.rs` (1017) become one walk each over 12 shapes; the look leaves the form.
5. **The derive** emits a table; `HasSchema::schema()` builds today's `Property` from it for as long as anybody reads that. Plugins move one by one; `task schema:seal` and the preflight test join `dev:check`. `accept = X, default = Y` in old code becomes `absent`.
6. **The walk.** `validated/{validation, preparation, disclosure, values, typed, output, root}`, `embed`, `context`, `export_budget`, `field_tree` give way to one check. Then `Property` and its lint go.

*Files.* 26 non-test files of `crates/schema/src` name `Property::X`, 18 008 lines. Expected, not tried: after step 3: 25, after step 4: 23, after step 6 none has a match over 15 kinds. What replaces them in the prototype: **24 `match`es on a shape in 5 files** (check 6, form 3, lint 3, plan 11, view 1), most on one or two shapes, two of them exhaustive. That is fewer files, not "one fold". `loader.rs`, `source_request.rs`, `secret.rs` stay and change to addresses. The validator and the expression engine stay (K6): `Kind::check` for main's rules calls them; in the prototype the seven core checks are my own small ones.
*Stored data that changes:* a member `form` in every stored value, `kept` and `speaks` where something moved, nothing rewritten in bulk; the wire of unions stays `mode`/`value`. *Versions:* seven become two, `lang` and `canonical_json_v1`; K10 holds because the id is a hash over those bytes. *Risk:* step 2 touches four stores, and step 3 must agree with old behaviour before anything is deleted.

*Constraints:* K1–K9 kept. K2: one type is the source; the sealed file is written by a tool and holds only the past. K3: `Valid` and `Ready` have private fields and no `Deserialize`. K5: the prototype overwrites a secret on drop, a stand-in for `zeroize`; `take` moves it to the code without `serde_json`.
