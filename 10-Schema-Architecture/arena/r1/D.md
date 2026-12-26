# D, Worlds: round 1
Prototype: `prototypes/D1/` (`core` 2.5k lines, `macros` 0.55k, `acme` = a stranger's plugin, `app` = forms, `mistakes`, `scale`).
Run: `cargo test -j2` (32 tests: `forms` 11, `scenarios` 18, `rival` 3), `mistakes/run.sh` (24 mistakes, texts in `mistakes/ERRORS.txt`), `scale/run.sh`.
Marks: **C** = compiled and tested, **P** = paper, **L** = lost. "Run" is said only of what ran.

## 1. The judge's question
> All your generic walks run over the erased `KIND`. What do you still win with the type constructor over a frozen `mod v1` struct plus typed handles?

**For upgrades: little. For values of a form that are not finished: everything.** I built the rival inside D (`app/tests/rival.rs`), because typed handles fall out of the family for free: `Place<T>` is one of the worlds.
1. **Where the rival is as good.** The step v1→v2 of the mixed form as a table `moved(&old.url, &new.source.http.url)` moves everything but one flag, with the expressions, through a union and through rows. A mistyped name is E0609, a wrong pair E0308 (`mistakes/moved_between_two_types`). It also **runs backwards**, which my function cannot. So D takes it (Sheet's idea) and offers both.
2. **Where it is not.** A flag that becomes a choice, and an expression in that flag, need code that *holds* the old value. A frozen plain struct cannot hold `{{ $input.flag }}` in a `bool`; its fields must be `Slot<bool>`. That *is* a world, written out by hand. Totality (E0027, E0063) and "not twice" (E0382) come from holding a value, not from naming a place.
3. **What only the constructor gives** (test `a_value_in_another_world_is_what_a_handle_cannot_be`): `ContactIn<Change>`, the update form of `Contact` with *keep / clear / set* values (S15, T5); `PoolIn<acme::Partly>`, a partly known value for a plugin's own check, invented by a **stranger** without the core or the macro knowing. A macro can emit fixed twins, but the list is then closed, and every twin is paid for by every form. Here one generic `read<W>` is emitted and costs machine code only where somebody uses it.

**Price of keeping it**: about 5 ms of rustc per form of 8 fields (section 9), one more public type per form, four generic methods in the trait. If S15 and strangers' worlds do not matter to a judge, D is a graft on A or B, and I would say so too.

## 2. What changed since the idea file
- **The author's struct left the family.** `Request` is now the struct he wrote; `RequestIn<W>` stands beside it. rustc says `Request`, `#[derive(Debug)]` works, and recursion needs no trick: `Group` in `Group`, and `Menu` → `MenuItem` → `Submenu` → `Menu`, compile as written (**C**, `t7_and_forms_that_contain_each_other`). The four E0275 of the qualifying round are gone, and so is `#[form(recursive)]`.
- **A new structural shape no longer breaks a plugin's worlds.** A world names `At<T>` and one of two sides, `Values` or `Descriptions`. `Side` is sealed, so new shapes are added to the core only (probe: 2×E0046, both in `world.rs`).
- **Conditions are not `const` any more**, against my idea file. They are closures over places, run once when the form is lowered. Won: `method.one_of([HttpMethod::Post])` with real values, any depth. Lost: rustc evaluates nothing; type and name errors stay in rustc, default-against-limit moved to one test per plugin.
- Claim that was **false**: "a new shape is reported everywhere". My first version named *one* place (`_ =>` arms hid the rest). I wrote the arms out; now it is 8 (section 8).

## 3. The contract
```rust
pub trait World: Sized + 'static { type At<T: Form>: 'static; type Side: Side; }        // all that a stranger implements
pub trait Side: Sealed { type Leaf<T>; type Rows<W: World, T: Form>; type Dict<W: World, T: Form>; type Sum<One, All>; }
pub enum Values {}        // Leaf<T> = T,  Rows = Vec<W::At<T>>, Sum = One   (a value is ONE alternative)
pub enum Descriptions {}  // Leaf<T> = (), Rows = (),            Sum = All   (a description speaks of ALL)
pub trait Reads:  World<Side = Values>       { fn at<T: Form>(found: Option<Tree>, cx: &mut Cx) -> Self::At<T>; }
pub trait Writes: World<Side = Values>       { fn out<T: Form>(v: Self::At<T>) -> Option<Tree>; }
pub trait Builds: World<Side = Descriptions> { fn make<T: Form>(path: &str, key: &str) -> Self::At<T>; }
pub trait Tells:  World<Side = Descriptions> { fn tell<T: Form>(v: &Self::At<T>) -> Value; }

pub trait Form: Sized + 'static {
    type In<W: World>: 'static;                    // RequestIn<W>
    const KIND: Kind;                              // the erased table; all generic walks read its owned form `Doc`
    fn code(t: Tree) -> Option<Self>;              // only from a checked tree
    fn tree(self) -> Tree;                         // outputs and defaults
    fn absent() -> Option<Self> { None }           // None / Keep / [] for Option / Patch / Vec
    fn out(self) -> Option<Tree> { Some(self.tree()) }
    fn read<W: Reads>(t: Tree, cx: &mut Cx) -> Result<Self::In<W>, Tree>;    // ONE reader for every world of values
    fn write<W: Writes>(v: Self::In<W>) -> Tree;
    fn build<W: Builds>(path: &str) -> Self::In<W>;
    fn tell<W: Tells>(v: &Self::In<W>, out: &mut dyn FnMut(&'static str, Value));
}
pub enum Slot<T: Form> { Absent, Given(T::In<Stored>), Code(Code), Held(String), Odd(Tree) }   // world `Stored`
```
Worlds that exist: `Stored` (old releases), `Change`, `Places`, `Words` in the core; `Hints` and `Partly` in `acme`.
```rust
pub enum Node { Leaf(Leaf), Record(Record), Union{arms}, List{of}, Dict{of}, Maybe{of}, Patch{of}, Open, Ref{to}, Unknown(Value) }
pub struct Row { key, was, node, default, start, literal, checks: Vec<CheckDoc>, newer: BTreeMap<String, Value> /* unknown facts */ }
pub struct Rule { at: String, what: Show(Cond) | Need(Cond) | Must{that, or} }                 // addresses relative to the owner
pub struct Doc { wire, id, version, root: Node, defs, words /* per language */, looks }         // serde; shape apart from words
pub struct CheckDef { id, run, implies, export }     // no defaults: a forgotten law is E0063
Schema::<T>::of() -> Result<Schema<T>, Vec<Finding>>;   Schema::from_doc(doc, &laws) -> Schema<()>            // T13
Schema::check(tree) -> Outcome { state: Valid(Valid<T>) | Waiting(Waiting<T>) | Wrong, findings, aside, open }
Schema::run(waiting, eval) -> Outcome;   Valid<T>::code(self) -> Result<T, Finding>                             // no panic
```
`Doc` is the only model. A const table (Rust types), a published file and a run-time form all become it. **C**

### What the macro emits for T10, whole (from `-Zunpretty=expanded`, paths shortened, two of the three equal rows cut)
```rust
#[derive(Debug)] pub struct Pool { pub min: u32, pub max: u32, pub wait: u32 }                 // as written
pub struct PoolIn<W: World> { pub min: W::At<u32>, pub max: W::At<u32>, pub wait: W::At<u32> }
impl Form for Pool {
    type In<W: World> = PoolIn<W>;
    const KIND: Kind = Kind::Record(RecordKind { name: "Pool", id: "postgres.pool", version: 1, rows: &[ /* min */
        RowKind { key: "max", label: "Most connections", help: "", sig: "u32 or 10 check within(1,1000)", kind: || &<u32 as Form>::KIND, was: &[], literal: false,
            default: Some(|| <u32 as Form>::tree({ let v: u32 = 10; v })), start: None,
            checks: Some(|| { let max = &Places::make::<u32>("", "max"); vec![check_on::<u32, _>(within(1, 1000))] }), look: None }, /* wait */ ],
        rules: Some(|| { let here = <Pool as Form>::build::<Places>(""); let mut out = Vec::new();
            out.push({ let min = &here.min; let max = &here.max; let wait = &here.wait; min.at_most(max).or_say("min is not more than max") }); out }),
        history: None });
    fn code(mut t: Tree) -> Option<Self> { Some(Pool { min: match t.take("min") { Some(v) => u32::code(v)?, None => u32::absent()? }, /* … */ }) }
    fn tree(self) -> Tree { Tree::Rec([("min", u32::out(self.min)), /* … */].into_iter().filter_map(|(k, v)| Some((k.to_string(), v?))).collect()) }
    fn read<W: Reads>(mut t: Tree, cx: &mut Cx) -> Result<PoolIn<W>, Tree> {
        if !matches!(t, Tree::Rec(_)) { return Err(t) }
        let v = PoolIn { min: { let v = t.take("min"); cx.below("min", |cx| W::at::<u32>(v, cx)) }, /* … */ };
        cx.rest(t);                                                                            // keys nobody asked for go aside
        Ok(v) }
    fn write<W: Writes>(v: PoolIn<W>) -> Tree { Tree::Rec([("min", W::out::<u32>(v.min)), /* … */].into_iter()/* … */.collect()) }
    fn build<W: Builds>(path: &str) -> PoolIn<W> { PoolIn { min: W::make::<u32>(path, "min"), /* … */ } }
    fn tell<W: Tells>(v: &PoolIn<W>, out: &mut dyn FnMut(&'static str, Value)) { out("min", W::tell::<u32>(&v.min)); /* … */ }
}
const _: &[u8] = include_bytes!(".../forms/postgres.pool.v1.json");                            // rebuild when the release changes
```
A condition on a field sees only the fields above it, as local names (from Dialogue): `#[show(model.is(..))]` above `model` is E0425, so there is no cycle and no lint for one. For an enum the macro emits `AuthOne<W>` (enum) and `AuthAll<W>` (struct), `In<W> = <W::Side as Side>::Sum<AuthOne<W>, AuthAll<W>>`. A variant with fields gets a record of its own (`AuthBasic`).

## 4. The rulings
- **Aside (S14).** **C** `t4_…`, `a_stale_secret_of_another_alternative`. A value whose place does not apply is taken out of the tree, listed with its address, counted in the budget, and absent from `Valid`. Its secrets are promoted by *all* declarations that its address may have: `{"mode":"basic","value":{..,"client_secret":"c-1"}}` gives `aside [("/value/client_secret", Secret(***))]`, though `basic` knows no such key.
- **The tag is an expression** (A's killer question, answered here too, same test): secrets of all arms are promoted; each arm is tried alone: `/value: fits_only (on some ways) {"of":["none","basic","digest"]}`; if none fits it is an error now. Linear in the arms. After the run the check starts from what came in, so nothing stays promoted by mistake.
- **S5**: before the run `/confirm: wrong_type (on some ways)`, after it an error, or aside if the condition is false. An open *choice* inside a condition is tried with each option: if all agree, the answer is certain. Only one open choice per condition; two leave it open (a warning, never a proof).
- **No proof unless all is accounted for** (Balanced books): the walk counts the ends of the tree that it visited; `visited + aside ≠ all` gives `core.unaccounted`, not a proof.

## 5. Forms
**T1** `app/src/http.rs`, **C**
```rust
#[form(uppercase)] pub enum HttpMethod { Get, Post, Put, Patch, Delete, Head, Options }
#[form] pub struct Parameter { pub name: String, pub value: String }
#[form] pub enum Body { None, Json { json: Value }, Form { #[look("widget": "key_value")] fields: Vec<Parameter> },
    Text { #[look("widget": "textarea")] text: String, #[or("text/plain; charset=utf-8".into())] content_type: String } }
#[form(id = "http.request")]
pub struct Request {
    #[or(HttpMethod::Get)] pub method: HttpMethod,
    /// Path                                       // first paragraph = label, the rest = help
    #[check(starts_with("/"))] #[look("placeholder": "/orders/42")] pub path: String,
    pub query: Vec<Parameter>,                    // an absent list is an empty list
    #[check(headers.unique_by(|r| &r.name))] pub headers: Vec<Parameter>,
    #[or(Body::None)] pub body: Body,
    #[show(method.one_of([HttpMethod::Post, HttpMethod::Patch]))] pub idempotency_key: Option<String>,
    #[or(false)] pub accept_rejections: bool,
    #[or(3)] #[check(within(1, 10))] pub max_attempts: u32,
}
```
`{"path": "/orders"}` reaches the code as `Get /orders … refusals=false x3`. `DEFAULT_ATTEMPTS`, three `unwrap_or` and `== Some(true)` go away.
**T3** **C**: `#[form(id = "http.auth")] pub enum Auth { None, Bearer(Secret), Basic { user: String, password: Secret }, ApiKey { #[or(KeyPlace::Header)] place: KeyPlace, name: String, key: Secret }, Digest {..}, Hmac {..}, Certificate {..}, Oauth { client_id: String, client_secret: Secret, scopes: Vec<String> } }`, and `const AUTH_DE: AuthAll<Words> = AuthAll { none: w("Ohne Anmeldung"), digest: untranslated(), .. }`, where every alternative must be named.
**T4** **C**: the outer record speaks of a nested place; no `within`, no path text:
```rust
#[form(id = "ai.chat")]
#[rule(options.effort.show(model.one_of(REASONING)))]
#[rule(options.effort.need(model.one_of(REASONING)))]
#[rule(options.temperature.show(!model.one_of(REASONING)))]
pub struct Chat { pub model: String, pub prompt: String, pub options: Options }
```
The code still gets `effort: Option<Effort>` and unwraps it (weak point 1).
**T7** **C**: `#[form(id = "core.filter")] pub struct Group { #[or(Join::All)] pub join: Join, pub tests: Vec<Test>, pub groups: Vec<Group> }`. A record inside itself without a list is `Option<Box<Node>>`, as rustc's own help says.
**T10** **C**: `#[form(id = "postgres.pool")] #[rule(min.at_most(max).or_say("min is not more than max"))] pub struct Pool { #[or(1)] pub min: u32, #[or(10)] #[check(within(1, 1000))] pub max: u32, #[or(30)] pub wait: u32 }`
**T13** **C** `approval.rs`: the form is a stored `Doc`, `{"rows": [{"key": "decision", …}, {"key": "account", …, "checks": [{"id": "acme.iban"}]}], "rules": [{"at": "/reason", "need": {"is": ["/decision", "reject"]}}]}`; `Schema::from_doc(doc, &laws)`. A server without IBAN refuses to admit it: `Approval/account: form.unknown_check "acme.iban"`. The answer names no form version by itself; the caller stores the `Doc` with the open approval.

| | |
|---|---|
| T2 **C** in parts | `db: Use<Postgres>`, `#[literal] before: Option<String>` (an expression there: `expression.not_allowed`), values as `Vec<Value>` |
| T5 **C** | `change: Changed<Contact>`; `change.0` is `ContactIn<Change>`. "At least one": **P**, `#[rule(a.given().or(b.given()).or_say(..))]`; rules of `Contact` are not run on a change, they need the whole thing |
| T6 **P** | `#[from(Columns, (db, file, sheet))] row: Row`: arguments are places, so a chosen `Use` can feed a loader. Not built |
| T8 **C** | `Schema::<Vec<Test>>`, `BTreeMap<String, u32>`, `Option<Vec<Vec<bool>>>` as roots |
| T9 **P**, kinds **C** | an enum of three; `acme::Cron` is a kind |
| T11 **C** | `disclose` / `accept`, section 6 |
| T12 **P** | rows with own conditions are **C** (`s17_…`); `Date`, `Decimal` are leaves with `test` and `Ordered`, not written |
| T14 **P** | `#[rest] rest: Open` is not built; an output is any form, `Form::tree` writes it (**C** for defaults only) |
| T15 **C** | `json_schema(doc, laws, pins)`: pinned places go, conditions over pins are decided, secrets and connections are never asked, `lost` lists the rest |

## 6. The mixed form, `app/src/sync.rs`, all **C**
A union, rows, a `Use`, two secrets, a stranger's kind (`acme::Cron`) and check (`acme::iban()`), a condition, a second release.
```rust
#[form(id = "sync.rows", version = 2, up(v1 => from_v1))]
pub struct Sync {
    pub db: Use<Postgres>,
    #[literal] pub before: Option<String>,
    pub source: Source,                                     // enum: Http { url, token: Option<Secret> } | Table { name }
    #[or(Mode::Append)] pub mode: Mode,
    #[show(mode.is(Mode::Replace))] pub confirm: Option<String>,
    #[check(items(1, 100))] #[check(columns.unique_by(|c| &c.to))] pub columns: Vec<Column>,   // to, value: Value, token: Option<Secret>
    pub at: acme::Cron,
    #[check(acme::iban())] pub account: Option<String>,
    #[or(5)] #[check(within(1, 10))] pub attempts: u32,
}
mod v1 { form::released!("forms/sync.rows.v1.json"); }      // types of the first release, from the published file
fn from_v1(old: v1::SyncIn<Stored>, aside: &mut Aside) -> SyncIn<Stored> {
    let v1::SyncIn { connection, before, url, token, replace, mode, cols, cron, attempts, ftp_password } = old;
    aside.put("/mode", mode);                               // the name is used again and means something else now
    aside.put("/ftp_password", ftp_password);
    SyncIn { db: connection.carry(), before, source: Slot::Given(SourceOne::Http(Slot::Given(SourceHttpIn { url, token }))),
        mode: aside.turn::<bool, Mode>("/replace", replace, |r| if r { Mode::Replace } else { Mode::Append }),
        confirm: Slot::Absent, columns: cols.each(|v1::ColumnIn { name, value }| ColumnIn { to: name, value, token: Slot::Absent }),
        at: cron.carry(), account: Slot::Absent, attempts: attempts.or(3) }                    // S3: 3 was the default then
}
```
**Stored** (input of the tests; `form` is the only addition to today's shape, unions stay `mode`/`value` as on main):
```json
{"form": 2, "data": {"db": null, "source": {"mode": "http", "value": {"url": null, "token": null}}, "at": "0 6 * * 1", "account": "DE89 3704 0044 0532 0130 00",
   "columns": [{"to": "id", "value": 7}, {"to": "note", "value": {"a": [null, "{{ secrets }}"]}}]},
 "sources": [{"kind": "use", "path": "/db", "id": "main", "of": "postgres.database"}, {"kind": "expression", "path": "/source/value/url", "text": "$input.url"},
   {"kind": "held", "path": "/source/value/token"}, {"kind": "expression", "path": "/columns/1/value/a/0", "text": "$input.a"}]}
```
`held` is new: the secret is in the vault, `store()` gives it out apart from the document, `accept()` puts it back.

**Editor** (output of `cargo run --example show`, repeated parts cut; shape, rules, words and looks are apart):
```json
{"wire": 1, "form": "sync.rows", "version": 2, "root": {"is": "ref", "to": "Sync"}, "types": {
  "Sync": {"is": "record", "rows": [
    {"key": "db", "node": {"is": "leaf", "kind": "use", "base": "use", "of": ["postgres.database"]}},
    {"key": "before", "node": {"is": "maybe", "of": {"is": "leaf", "kind": "text", "base": "text"}}, "literal": true},
    {"key": "source", "node": {"is": "ref", "to": "Source"}}, {"key": "mode", "node": {"is": "ref", "to": "Mode"}, "default": "append"},
    {"key": "columns", "node": {"is": "list", "of": {"is": "ref", "to": "Column"}}, "checks": [{"id": "items", "args": [1, 100]}, {"id": "unique_by", "args": "/to"}]},
    {"key": "at", "node": {"is": "leaf", "kind": "acme.cron", "base": "text"}}, "…"],
   "rules": [{"at": "/confirm", "show": {"is": ["/mode", "replace"]}}]},
  "Source": {"is": "union", "arms": [{"key": "http", "node": {"is": "ref", "to": "SourceHttp"}}, {"key": "table", "node": {"is": "ref", "to": "SourceTable"}}]}, "…": {}},
 "words": {"Sync/db": ["Database", ""], "Source/http": ["Address", ""], "Mode/append": ["append", ""]}, "looks": {}}
```
Real results of the walks over this form:
- three wrong rows: `/columns/0/value: required`, `/columns/1/to: required`, `/columns/2/to: wrong_type`, `/columns/2/token: wrong_type`;
- S6: `{"$expr": ..}`, `{{ }}`, `mode` and `{"kind":"use",..}` inside a value stay data; the same record at `/db` is `wrong_type {"want":"use"}`; an *answer* `{"$expr": ..}` of an expression is data as well;
- upgrade: `/url` → `/source/value/url` and `/cols/0/value` → `/columns/0/value` with their expressions; aside `/colour` (a key that nobody knows), `/mode`, `/ftp_password: Secret(***)`; `attempts: 3`. If `/replace` is an expression, `ask ["/replace"]`: a person has to look, because the new default would otherwise change what the node does;
- edit form: tokens come as `held`; the user deletes row 0, the client sends `{"path": "/columns/0/token", "was": "/columns/1/token"}` and the right secret returns; a mark placed at `/columns/0/to` is `secret.not_there`;
- JSON Schema `lost`: `/columns: check unique_by`, `/account: check acme.iban`, `/at: kind acme.cron`, `/db: not asked, a person has to give it`, both tokens.

## 7. Coverage and scenarios
| C | how | |
|---|---|---|
| 1 | 9 shapes + named leaves. text, secret, integers, number, boolean, choice, list, record, union, dict, any, use, unknown shape and unknown kind (kept byte for byte) **C**; code, file, notice, multi-select with own values: named leaves or `look`, **P** | same |
| 2 | record, union, scalar, list, dict, optional, any as root **C**; `null`, external tagging **L**: one spelling, `mode`/`value` | better / L |
| 3 | label, help from doc comments; `look(..)` is open JSON; languages as const tables **C** | better |
| 4 | required, `Option`, `or`, `show`, `need`; "aside" by the ruling **C** | changed |
| 5 | is, one_of, given, at_most, below, contains, matches, and, or, not; `*` and outer record **C**; named conditions: a Rust `fn(&Place<..>) -> Cond` **P** | same |
| 6 | at_most, `or_say` **C**; exactly_one = enum; ordered dates **P**. Travels into rows and payloads because owners are kept by address **C** | same |
| 7 | within, length, items, starts_with, unique_by **C**; pattern, url, email, formats, each: `CheckDef`s, **P** | same |
| 8 | `Patch<T>`, `Changed<F>`, `was`, `key` **C**; flatten **P**; `reserved` **L**: released files know every old key | better |
| 9 | option sources **P** (T6) | not shown |
| 10 | per field, subtree, any depth in `Value`, pending places, result checked again as data **C**; "expression required" **P** | same |
| 11 | one `Tree` + `Valid`/`Waiting`; one preparation, integers not normalised **C** | same |
| 12 | promotion, redaction, disclosure, held marks **C**; keyed commitment and real zeroize stay as they are on main | same |
| 13 | editor document, JSON Schema with `lost`, typed value **C** | same |
| 14 | `fits(.., Output)`: Yes / No with places / Unknown with a reason; labels are not compared **C** | better |
| 15 | same mechanism for any root record or union, so for triggers, resources, credentials too **C** (tested on one record) | better |
| 16 | names, types, secret in a condition, order of reading, key twice, checks on wrong types: rustc **C**; default against limit, two types of one name, foreign forms: `lint` **C** | better |
| 17 | all at once, RFC 6901, code, params, `maybe`; message texts per language **P** | same |
| 18 | `Doc` from JSON **C**; a Rust builder for it **P**; old wire versions **P** | worse now |

| S | |
|---|---|
| 1 | **C** section 6. Mistyped old path E0609, forgotten old field E0027, forgotten new one E0063, twice E0382 |
| 2 | **C** `fits`: `/attempts: limit_tighter {"now":[1,10]}`; `broken_by` names the nodes; `ratchet`: an unrelated field can be saved, the old fault is a warning |
| 3 | **C** `default_changed [3,5]`; a changed default does not compile against a released file; `attempts.or(3)` keeps the old meaning |
| 4 | plain → secret: promoted at the next preparation (P); secret → plain: `secret_becomes_plain` **C** |
| 5, 6, 14 | **C** sections 4 and 6 |
| 7 | **C** new kind, fact, shape and operator come back from an old reader byte for byte, are named, and give no proof; what is known is still checked; a document of a newer version is `form.no_way` |
| 8 | **C** `acme`: check, kind, two worlds, no core change; an old client draws the base `text` |
| 9 | **P** nothing built |
| 10 | **C** exact places; a label changes nothing |
| 11 | findings are data with `args`; no loop with a model was run (**P**) |
| 12 | **C** rows and secrets; Russian messages **P**, Russian labels as `Words` |
| 13 | 300 forms measured, 1000 not |
| 15 | **C** create, update, output from one `Contact`; "written, never read" as an own view **P** |
| 16 | **C** by rustc, 4 mistakes in `mistakes/s16_*`, also for a renamed root type and a changed default or type |
| 17 | **C** a tax field reads its row, the outer record and the arm: `lines.row().taxed.is(true).and(!draft.is(true)).and(buyer.company.vat.given())` |
| 18 | section 8 |

**Upgrades and the reused name** (it broke C): `a` → `b` and a new required `a`: `a` has to be written in the literal; `Slot::Absent` gives `/a: required` at the check. If the author drops a value with `_` or `..`, rustc is silent, but `Moved.lost` names it and `law::judge` runs every step over samples (`["upgrade lost /a"]`). The balance compares *values*, so a dropped `true` can hide behind another dropped or moved `true`.
**One judge** (growth #3): `law::judge(old, new)` makes small documents from the old form and checks that `fits`, `check` and `upgrade` agree; it is a test over every released form.

### Mistakes (real text, first lines; 24 in `mistakes/ERRORS.txt`)
```text
s16 field     error: `Parameter` had `value` in http.request v1 and has not any more. If only the Rust name changed, add `#[key("value")]`. Released
              forms do not change: put `forms/http.request.v2.json` with {"draft": true} beside it, raise `version` and write a step from v1
s16 default   error: `max` is `u32 or 10 check within(1,1000)` in postgres.pool v1 and `u32 or 20 check within(1,1000)` here. … (root type renamed as well)
s16 variant   error: `HttpMethod` had `DELETE` in http.request v1 and has not any more. …
nested name   E0609 no field `efort` on type `&Place<Options>` … help: a field with a similar name exists
reads later   E0425 cannot find value `model` in this scope … a field by that name exists in `Self`
wrong value   E0308 expected `Kind`, found `&str`
secret        E0277 a condition cannot look at `form::Secret` … for a secret and a record there is only `.given()`
wrong check   E0308 expected `Check<u32>`, found `Check<String>`
language      E0063 missing field `login` in initializer of `AuthAll<_>`
old forgotten E0027 pattern does not mention field `idempotency_key`
twice         E0382 use of moved value: `old.path`
no step       error: version 2 needs 1 step(s) in `up(..)`, one from every release before it
forged proof  E0451 fields `tree` and `_t` of struct `form::Valid` are private
law missing   E0063 missing field `implies` in initializer of `CheckDef`
```
Bad one: a field whose type is not a form gives **six** E0277 for one mistake (`not_a_form`): one per generic method.

## 8. Price of growth
| new … | in the core | outside |
|---|---|---|
| leaf kind (date, cron) | 1 `leaf!` in one file, no walk touched | the same, `acme::Cron`: about 15 lines (**C**) |
| base (say `Bytes`) | probe: E0004 at 2 places (JSON Schema, samples); the check answers `wrong_type` until told; silent in the editor document, where it prints as data | not possible |
| structural shape | probe: `Node` +1 variant: E0004 at **7** places (prepare, check, compat, step, lint, export, samples), `Kind` 1 more in `lower`; if it needs its own type, 2×E0046 in `Side` | not possible; no world of a plugin breaks |
| check | 1 `CheckDef` + 1 fn | the same, `acme::iban`: about 20 lines (**C**) |
| condition operator | `Cond` + `eval` + `reads` + method on `Place`; JSON Schema says `lost` by itself | not possible: an old client could not run it |
| widget, annotation | nothing, `#[look(..)]` | nothing; typed and total as a world: `acme::Hints`: about 20 lines (**C**) |
| projection | a walk over `Doc`; or a world, where rustc names a forgotten place | the same |

**What an author learns: 14.** `#[form]` with id and version · `Option` = "the code cares" · `#[or]` · `#[check]` · `#[show]`/`#[need]` with places · `#[rule]` · `#[key]`/`#[was]` · `#[look]` · `#[literal]` · `Secret` · `Use<C>` · `Changed<F>` and `Patch` · release files with `draft` · `released!`, `Slot`, `Aside` for the first upgrade. Not needed: `World`, `Side`, `Form`. (`#[start]` exists, from Permanent questions, and is untested.)
**Lines** (rustfmt, width 100; without comments / with the label lines): T1 **59** / 86, T3 **25** / 34, T4 **39** / 46, T10 **12** / 15. In Rust the English label *is* the doc comment, so the second number is the fair one against designs with label attributes.

## 9. Compile time
300 forms × 8 fields, rustc for that crate only, debug, `CARGO_INCREMENTAL=0`; each form is read once (`scale/run.sh`: `touch src/lib.rs; cargo rustc -j2 --lib --features <x>`). Other champions were compiling (load about 5), so I ran it twice; seconds of CPU, best of each batch:

| | batch 1 | batch 2 |
|---|---:|---:|
| serde alone (`Deserialize` + `from_str`) | 7.2 | 9.1 |
| D whole | 15.3 | 18.0 |
| D without the one condition per form | 13.9 | 15.3 |
| D, and every form also read as `Change` | 18.5 | not repeated |
| D without condition **and without the family** | not clean | 13.9 |

So D costs about **2.0×** serde alone: 27–30 ms more per form, of which the family is ~5 ms and a condition 5–9 ms. The incremental rebuild (codegen reused) was 2.5 s against 1.5 s wall. The debug rlib is 86 MB against 39 MB (full debug info). D replaces serde for inputs and is not added to it; still, FACTS P13 gives main ~10 ms on top of serde, so **D is not cheaper than main**. Release builds were not measured. At run time 300 forms are lowered, linted, checked and read in 20–36 ms (debug).

## 10. From main
1. **`Doc` beside `Property`.** `schema/src/doc.rs` + a lossless `From<&ValidSchema> for Doc`. The editor document, JSON Schema and `compat` move first, because they are pure reads: `form.rs` (1207), `json_schema.rs` (1017), `compat/mod.rs` (993), `export_budget.rs` (476), `embed.rs` (394) shrink to one walk each over 9 shapes. No stored byte changes. Prototype sizes: 199 lines for both exports, 157 for compat, without main's budgets and extension keys, so expect about 2–3× that.
2. **`#[form]` beside `#[derive(Schema)]`**, both give a `ValidSchema`; new plugins may use it. `HasSchema` is implemented for every `Form`. Macro: 0.55k lines against 5.2k.
3. **Release files.** `nebula-cli publish` writes `forms/*.json` of all shipped components; from then on the lock holds. Stored parameters get the key `form` (absent means 1) and the source kind `held`. These two additions are the only wire change.
4. **Check over `Doc`**, rules lowered to `nebula-validator` predicates (`Cond` maps one to one; my `eval` is a stand-in and goes away), `nebula-expression` in place of my `run`. Old and new check run together over all test documents until they agree; then `validated/{validation,preparation,typed,disclosure}.rs`, `context.rs`, `field_tree.rs` and `lint/` go. The rule for hidden values changes here (policy_version 3), once, by the ruling.
5. **Plugins move one by one**; every line `Option<..>` + `unwrap_or` becomes `#[or]`. Unions keep `mode`/`value`, so stored nodes stay valid; external or other tagging on stored forms needs a step.
6. `action/src/upgrade.rs` steps become `up(..)`; `workflow/src/upgrade.rs` calls `Schema::upgrade` for triggers, resources and credentials too. Then `Property` and the old derive are deleted.

Of the 26 files that match on `Property`, those for form, JSON Schema, export budget, embedding, compat, lint (3), context, field tree and `validated/` (6) fold into the 7 walks that name every shape (prepare, check, compat, lint, step, export, samples); this mapping is my reading, not a trial; `field.rs`, `mode.rs`, `builder/*`, `has_schema.rs`, `input_hint.rs`, `schema.rs` go with `Property`; `loader.rs` and `source_request.rs` stay and are the part that I have not tried. Version numbers: `wire` of `Doc` and `form` per document replace five of the seven; the two canonical-JSON numbers stay (K10).

## 11. Attribution
From **Dialogue**: conditions see only what stands above; the verdict over remaining ways. From **Sheet**: `moved(old, new)` with typed places. From **Ledger**: release = type, by rustc. From **Balanced books**: no proof unless all is accounted for, exports with `lost`. From **One judge**: the samples. From **Permanent questions**: `start`. From **B**: check with laws and no defaults, id over a known base. From Kubernetes, through FACTS: ratcheting.

## 12. The three weakest points
1. **P4 is not solved.** "Shown and needed when X" is still an `Option` that the code unwraps, unless the author makes it an enum with an asked tag. T4 needs three `#[rule]` lines for one fact, and nothing ties `show` to `need`. A's computed arm is better here; a computed `Sum` would fit into D's `AuthOne`/`AuthAll`, but I did not build it and do not claim it.
2. **The constructor earns its place at two edges only** (section 1): changes and unfinished values. For that, every form carries a second public type and four generic methods, one mistake can give six errors, and compile time is twice that of serde. An upgrade function goes only forward; the table that goes back cannot turn a flag into a choice. When v3 is released, `from_v1` must be pointed at `v2::…In<Stored>` by hand: rustc demands it, but it is work on old code for every release.
3. **The lock compares words, not meaning, and has a chicken-and-egg problem.** It reads the author's tokens: `u32` against `core::num::u32`, or a nested type with a new Rust name, is a false alarm; a type alias that changes its target, a limit behind a `const`, or a changed `show`/`rule` passes rustc and is found only by the full comparison in a test. A new `forms/*.json` is not seen until the crate is rebuilt. The first file of a form can only be written by a crate that already builds, hence the `draft` marker, which switches the lock off for all nested types of that form while it stands. Also not shown at all: option sources (C9, T6, S9), files, dates and decimals.
