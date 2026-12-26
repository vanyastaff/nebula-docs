# B, Shapes and words: round 2
Prototype: `prototypes/B2` (crates `core` = `shape`, `macros`, `acme` = a stranger, `forms`; apart: `mistakes`, `bench`). B1 is untouched.
Run: `cd prototypes/B2 && ./run.sh --workspace` → **70 tests pass**, 1 is ignored because it needs the attacker's file (run apart, below). `sh mistakes/run.sh` → 21 mistakes, 21 compiler errors, 1 control and 1 helper that compile.
Marks: **run** = compiled and tested, **paper** = designed only, **lost**. "att" = found by an attacker in round 1.

**What was false in round 1.** "No broken yes": the attacker had 28 (raw) and 7 (saved) of 6000. "The marker at another address is refused": true, and after deleting row 0 the next row still got its key. "It does not multiply": 594 bytes cost 2.9 s.
**What was false inside round 2.** I believed the new plan was right after the unit tests passed. The law test then broke it four times (section 6). It holds now at the sizes given there, and not more.

## 0. The three demands and the untried attack
1. **A secret has an identity.** The document holds `{"kind":"secret","path":"/rows/0/token","id":"s-6e5d.."}`. The vault is a map from id to text plus *bonds*: the place without row numbers (`hooks@1:/rows/*/token`) and, if the author says `given_for(.token, .url)`, the neighbour's value.
   Moving or deleting a row is free. The same id twice, at another field, or beside another `url` is refused with a code (`secret.twice`, `.moved`, `.changed`, `.gone`) and is never sent.
   *Honest part:* a place alone gives no security, because whoever may edit a row can write his own `url` next to a key that he cannot read. Only `given_for` closes that, and the author must write it: **nothing warns him if he forgets.**
2. **Work is counted.** While more than one declaration is walked, each (shape, address, words, liveness) is walked once. There is also a limit of 400 000 looks per walk (`too_much_work`). 28 nested choices whose tags are all expressions: 90 ms, 112 notes, debug build (round 1: about ×4 per level). 459 bytes of plain JSON, 30 levels: 5 ms.
3. **The third walk states a law and holds it at zero.** The law: *no gap in the plan ⇒ every document that is right under the old form goes over and is right under the new one.* C's image is taken with its name: `core/src/plan.rs` carries the old form through the steps, then `Pairing` compares.
   Release rows are filed by form id and address (`forms/<id>.lock`). The document carries a print of the form, so a number cannot return with another meaning (`other_print`).

**Version 1 after version 2** (`version_1_after_version_2`): version 2 deletes row 0 and gives row b a new key. Then version 1 runs: it gets `K-A` and `K-B`, its own keys. Version 2 gets `K-B-2`. Going back to version 1 writes the same ids. A new text is always a new id, and saving only adds.
The price: somebody has to call `vault.sweep(&all_kept_versions)`. If version 1 was swept, it says `secret.gone` twice and gets no other key. To take a key back everywhere there is `revoke(id)`.

## 1. The contract
```rust
// closed: 6 shapes, 7 leaves
pub enum Shape { Leaf(Leaf), Record(Vec<Field>, Option<Id>, Vec<Block>), List(Id), Dict(Id), Union(String, Vec<(String, Id)>), Any }
pub enum Leaf  { Null, Bool, Int, Number, Text, Secret, Use }
pub enum Need<D> { Must, May, Else(D) }                          // presence, one owner
pub struct Field { key, was: Vec<String>, told: Vec<(String, Table)>, need: Need<Value>, node: Id, words: Vec<WordRef> }   // told = an old key read through a table
pub struct Node  { name: Option<String>, shape: Shape, words: Vec<WordRef>, hides: bool }      // hides = a secret can stand below
pub struct Block { when: Test, path: Vec<String>, must: bool }   // "only when"; the path may go into groups and rows (`*`)
pub enum Test  { In(path, values), Given(path), AtLeast(path, f64), Not(..), All(..), Any(..), Strange(Value) }

// open
pub enum Stop { Wrong(Msg), Unnamed(String), Waits(At), Sealed, Kind, Stranger }               // Msg { key, args, text }: S12
pub enum Duty<W> { Look, Check(fn(&W, &Look<'_>) -> Result<(), Stop>), Known }
pub trait Word: Sized + Clone + Send + Sync + 'static {          // no method has a default
    const ID: &'static str;  type On;  const DUTY: Duty<Self>;   // a stranger's id is `owner.name@n`; core ids cannot be taken
    fn json(&self) -> Value;  fn read(v: &Value) -> Option<Self>;
    fn meet(self, inner: Self) -> Met<Self>;                     // One | Both | Never(why)
    fn change(old: Option<&Self>, new: Option<&Self>) -> Change; // Same | Looks | Wider | Tighter
    fn export(&self) -> Export;                                  // Exact(json) | Looser(json, why) | Not(why)
    fn samples() -> Samples<Self>;
}
pub trait Form: Sized + 'static { const TAB; const WHAT: u64; const ROWS; const NEED; fn read(t: &Tree) -> Result<Self, Misfit>; fn data(&self) -> Value; fn missing() -> Result<Self, Misfit>; }
pub trait Root: Form { const ID: &'static str; const REV: u32; const DEEP: &'static [Row]; const PAST: &'static [&'static str]; fn ups() -> Vec<Upgrade>; }

// the three recursions over a form; a projection is a fold
impl Graph { fn read<R: Reading>(..) -> R::Out;  fn pass<P: Passage>(&self, v: &Tree, p, visits) -> Walked<P::Out>;  fn pair<P: Pairing>(&self, to: &Graph, p) -> P::Out; }

// a document's way
Document { form, print, data, sources, seen }                    // seen = the columns that a table had when it was filled in
Draft::open(&g, &doc, &vault, budget) -> Draft                   // sealed; refuses another print
draft.check(&g) -> Checked      .resolve(f) -> Ready      .read::<T>() -> T        // the only way to the code
draft.save_over(&g, &before) -> notes                            // the ratchet: `Old` does not stop a save; activation calls `check`
draft.store(&g) -> Stored { document, vault, aside }             // vault.keep(new): only adds
plan(&old, &new) -> Plan { gaps, narrowed, harmless }     bring::<T>(&doc, &vault)  /  bring_with(&new, &past, &doc, &vault)     // the second needs no Rust type
```
**New in this round, and the reason why C's plan and B's words fit together: a word may read only what its own data names.** `v.get("min")` returns `Stop::Unnamed` unless `"min"` stands in the word's `json()`. So the core knows for *any* word, a stranger's too, what its answer depends on. Three things follow and nobody has to write them:
the plan says "this rule reads `k`, which may be something else now"; a renamed field renames the rule (its JSON is rewritten and read again); the ratchet knows if the values behind an old mistake were touched. A native check in C's design gets a JSON value, so there the core cannot know this.

**`Ready` has a last law.** The plan without what stands aside is prepared and judged once more. If anything differs, there is no proof (`unsteady`).

### What the macro emits, `Pool` (from `-Zunpretty=expanded`; paths and the repeated fields are cut)
```rust
impl Form for Pool {
    const TAB: &'static Tab = &Tab { ty: TypeId::of::<Pool>(), rust: "Pool", rows: Self::ROWS, name: None,
        words: &[word::<Pool, _>(const { &ordered(const { Place::<Pool, Pool>::root().step("min", |s| &s.min) }, const { ..step("max", |s| &s.max) }) })],
        shape: TabShape::Record(&[
            TabField { key: "min", was: &[], flat: false, node: || <u32 as Form>::TAB, words: &[word::<u32, _>(const { &range(0, 1000) })],
                need: Need::Else(|| { fn may<T: NotOptional>(v: T) -> T { v } let v: u32 = may::<u32>(1); Form::data(&v) }) }, ..max, ..wait], None, &[]) };
    const WHAT: u64 = hash("record");
    const ROWS: &'static [Row] = &[row::<u32>("min", "min", <u32 as Form>::WHAT, &Need::Else(nothing), false, &[]), ..];
    fn read(t: &Tree) -> Result<Self, Misfit> { Ok(Self { min: t.field("min")?, max: t.field("max")?, wait: t.field("wait")? }) }
    fn data(&self) -> Value { let mut m = Map::new(); put_data(&mut m, "min", &self.min); ..; Value::Object(m) }
}
impl NotOptional for Pool {}  impl Carries<Anything> for Pool {}  impl Carries<Fields> for Pool {}
impl<D: 'static> Deep<More<D>> for Pool where u32: Deep<D>, Duration: Deep<D> {                 // the rows below, eight levels, as a type
    const KIDS: &'static [Row] = &[row::<u32>("min", ..).with(<u32 as Deep<D>>::GONE, <u32 as Deep<D>>::KIDS), ..];  const GONE: &'static [&'static str] = &[];
}
impl Root for Pool { const ID: &'static str = "pool"; const REV: u32 = 1; const DEEP: &'static [Row] = <Pool as Deep<Eight>>::KIDS;
    const PAST: &'static [&'static str] = &[include_str!("forms/pool@1.json")];  fn ups() -> Vec<Upgrade> { vec![] } }
const _: &str = include_str!("forms/pool.lock");
const _: () = match stands(<Pool as Root>::DEEP, <Pool as Deep<Eight>>::GONE, "/max", 3143511548502526014, 2) { Released::Fine => (), Released::Missing => panic!(".."), .. };   // each released address
const _: () = ..no_new_must..;
#[cfg(test)] #[test] fn form_pool() { assert_admitted::<Pool>(..) }     // lint, laws of the words, the plan from each released edition, the test vectors
```
The macro knows no word. A setting that it does not read is an error with the list of those that it reads (m20).

## 2. The forms
**T1** (run, `forms/src/http.rs`; as in round 1)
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
    pub query: Vec<Parameter>,                          // an absent list is empty
    #[word(label("Headers"), widget("key_value"), unique_by(at!(Parameter, name)))]
    pub headers: Vec<Parameter>,
    #[word(label("Body"))]
    #[otherwise(Body::None)]
    pub body: Body,                                     // #[form(tag = "mode")] enum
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
    OAuth(Use<OAuth2Login>),
}
```
**T4** (run, second release). A rename is now a mark on the field, so two people who rename two fields do not meet. What changes its group is still a step.
```rust
const REASONS: Cond<Chat> = at!(Chat, model).is_one(&[Model::O3, Model::O4Mini]);
#[derive(Form)] pub struct Tool { pub name: String, #[was("url")] pub endpoint: String }
#[derive(Form)]
#[form(id = "chat", rev = 2, up = ups, gone("retries", "fast", "wait_ms"))]
#[form(under(REASONS, must(.options.effort)), under(not(&REASONS), may(.options.temperature)))]
pub struct Chat { pub model: Model, pub options: Options, pub tools: Vec<Tool>, pub delivery: Delivery, #[otherwise(Wait::Never)] pub wait: Wait }
fn ups() -> Vec<Upgrade> {
    let wait = [(json!(true), json!({"is": "never"})), (json!(false), json!({"is": "up_to"}))];
    vec![Upgrade::from(1)
        .table(old!("chat@1", "/options/effort"), &[(json!("minimal"), json!("low"))])
        .table(old!("chat@1", "/retries"), &[(json!(0), json!(1))]).moved(old!("chat@1", "/retries"), at!(Chat, delivery.attempts))
        .table(old!("chat@1", "/fast"), &wait).moved(old!("chat@1", "/fast"), at!(Chat, wait)).moved(old!("chat@1", "/wait_ms"), "/wait/ms")
        .narrows(at!(Chat, delivery.attempts), "no provider takes more than 10")]
}
```
A flag that becomes a choice under a new name in the same record needs no step: `#[was("fast", (true, X), (false, Y))]`. It works in rows, and the table is kept beside an expression (`a_flag_in_a_row_becomes_a_choice`).

**T6** (run, `forms/tests/rich.rs`)
```rust
const FILES: Loader<(Use<Sheets>,)> = Loader::new("google.files@1", &["login"]);
const COLUMNS: Loader<(Use<Sheets>, String)> = Loader::new("google.columns@1", &["login", "file"]);
#[derive(Form)]
#[form(id = "append")]
struct Append {
    login: Use<Sheets>,
    #[word(options1(&FILES, .login))]             // a login of another service: E0308 (m21)
    file: String,
    #[word(columns2(&COLUMNS, .login, .file))]
    cells: Cells,
}
```
The host implements `Knows { id, page(&Question), columns(&Question) }`. It gets the id of the login and never the login. `draft.options(&g, at, search, page, sources)` → a page, or `Needs(["/login"])`, `Waits(at)`, `Down(why)`, `NoSource`. `draft.label(..)` → how the stored value is called today, `None` if this login does not know it.
`draft.look_at(..)` stores the columns in the document (`seen`), so the check needs no source; `draft.drift(..)` compares them with today's by the third walk. A source is a stranger: columns with a secret or a component are refused.

**T7** `#[form(id = "filter", tag = "is")] enum Filter { Test { column: String, op: Op, value: Value }, All { of: Vec<Filter> }, AnyOf { of: Vec<Filter> } }`; run.
**T10** (run)
```rust
#[derive(Form)]
#[form(id = "pool")]
#[word(ordered(.min, .max))]
pub struct Pool { #[word(range(0, 1000))] #[otherwise(1)] pub min: u32, #[word(range(1, 1000))] #[otherwise(10)] pub max: u32, #[otherwise(Duration::from_secs(30))] pub wait: Duration }
```
**T13** (run, now with a past: `a_form_of_the_run_time_has_a_past`)
```rust
let old = Made::record("approval@1").field(ask("amount", Leaf::Int)).build()?;                 // the lint is the only guard
let new = Made::record("approval@2").field(ask("amount", Leaf::Int)).field(ask("note", Leaf::Text))
    .up(Upgrade::from(1).missing(To::from("/note"), json!("-"))).after(&old)?;                // refuses the same number, and a plan with a gap
let up = bring_with(&new, &[old], &answer.document, &answer.vault)?;                           // an answer that was open meanwhile
```
Steps are data and stand in the form document (`"ups"`), so this form goes to a database and back with its past.

**Others.** T2 T8 T9 T15: run as in round 1. T5: run, `#[word(changes(&["title", "body"]))]` = at least one of them is not `keep`. T11: run, scopes = `Vec<String>`. T12: run, `Date`, `Decimal` with 2 digits, rules inside rows. T14: run, `g.reach(at)` → `Kind`, `Open` or `Nowhere`.
**S15**, update form from the same struct: `set: Edit<Contact>`, each field is keep, clear or set. `edit.over(&g, &stored)` judges the whole, and a secret that is kept is never seen.
**S12**: `Tongue { labels, messages }`, a second document keyed by address and message key; `missing(&g)` names what is not translated. Run: `Inhalt › Felder › 3 › Wert: fehlt`.

### Stored document of the mixed form (real)
```json
{"form":"orders.import@1","print":"81c5a0950eca1e5b5248c28c14fd2d89",
 "data":{"at":"0 5 * * *","clash":"skip","columns":[{"from":"a","to":"b","width":100},{"from":null,"to":"c","width":5}],"into":null,"origin":{"is":"bucket","key":null,"name":"b"}},
 "sources":[{"kind":"expression","path":"/columns/1/from","text":"$input.col"},{"id":"db-1","kind":"use","of":"postgres.database","path":"/into"},
  {"id":"s-6e5df8faebc3092f74dd53645c3c1ba2","kind":"secret","path":"/origin/key"}]}
```
It holds no secret, so it is also what the edit form shows.
### Editor document (real, `chat@2`, cut at `..`)
```json
{"form":"chat@2","grammar":1,"is":{"shape":"record","fields":[
 {"key":"model","must":true,"is":{"shape":"text","checks":{"options":[{"key":"o3"},{"key":"o4-mini"},{"key":"gpt-4o"}]}}},
 {"key":"options","must":true,"is":{"shape":"record","fields":[{"key":"temperature","checks":{"range":[0,2]},"is":{"shape":"number"}},{"key":"effort",..}]}},
 {"key":"tools","else":[],"is":{"shape":"list","of":{"shape":"record","fields":[..,{"key":"endpoint","must":true,"was":["url"],"is":{"shape":"text"}}]}}},..],
 "under":[{"when":{"in":["/model",["o3","o4-mini"]]},"path":"/options/effort","must":true},{"when":{"not":{"in":["/model",["o3","o4-mini"]]}},"path":"/options/temperature","must":false}]},
 "ups":[{"from":1,"steps":[{"table":["/options/effort",[["minimal","low"]]]},..,{"move":["/wait_ms","/wait/ms"]}],"narrows":[["/delivery/attempts","no provider takes more than 10"]]}]}
```
Beside it lies `forms/<id>.cases.json`: up to 40 documents with this server's answers, as test vectors for an editor in TypeScript. The same file finds a check that changed its meaning under its old id, if a vector touches the change.

## 3. Coverage
| C | How | State |
|---|---|---|
| C1 | as in round 1; new: `Date`, `Instant`, `Decimal`, `Upload`, `Cells` as named kinds. Notice, custom values beside options: paper | run / 2 paper |
| C2 | record, union, scalar, list, dict, any as root; one tagging, stored unions are rewritten | better / lost |
| C3 | words `label hint example widget start`; order kept; labels outside the form in `Tongue`. Group: paper | run / paper |
| C4 | `Need` + blocks; what does not apply is aside | run |
| C5 | in, given, at least, not, all, any, arm; own record, outer record → group, and **outer record → rows** (new). `lt`, `contains`, `matches`: paper. Between two rows: lost | partly |
| C6 | `ordered` with a real order: numbers, durations, dates, instants with offsets, decimals; two `String`s are E0277. `at_least_one`, `changes`, `given_for`. `exactly_one`: paper | run / paper |
| C7 | `range` (fractions, exact integers), `length pattern options unique_by amount accept`; url, email: words over `nebula-validator`, paper | partly |
| C8 | `Patch`, `Edit<T>`, `#[flat]` with a compile-time collision (m16), `was` with a table, `gone`/`again` | run |
| C9 | options and columns through a login of the same form, search, pages, label of a stored value | **run**; caching, time limits, filters: paper |
| C10 | sources at any depth; results are data and judged again; the program itself is not compiled at check time | run / paper |
| C11 | `Tree` with RFC 6901; one `Prepare`; duplicate keys refused by `Document::parse`. Transformers: paper | run / paper |
| C12 | sealing in wrong shapes, unknown keys, other arms, and now in the tag; ids and bonds | run |
| C13 | editor document, JSON Schema with losses, typed value, `data()`, test vectors | run |
| C14 | `out.fits(&input)`, `reach` for an open part | run |
| C15 | steps as data, marks on fields, plan with a law, for forms without a Rust type too | better, run |
| C16 | rustc and a lint that is larger: default outside its limit, pattern against its example, a rule that names a missing key, a condition that asks for an option that does not exist, core ids | run |
| C17 | all at once: address, code, level, message key + args, text | run |
| C18 | `Made`, with `after` and `up`. Reading wires v1 to v4: paper | run / paper |

## 4. The hit table
| Hit of round 1 | Now | Where |
|---|---|---|
| **S** Row deleted, wrong key | repaired | `a_deleted_row_leaves_the_right_key`, `a_copied_id_is_no_secret` |
| **S** Nested tags as expressions; **S** the same with plain JSON | repaired | `six_hundred_bytes_cost_no_seconds` |
| **S** 2^53+1, 2^63 pass their limit | repaired: compared as written | `whole_numbers_are_compared_as_whole_numbers` |
| **S** `5.0` decides differently from `5` | repaired | same test |
| **S** Two types of one Rust name; a type renamed | repaired: filed by form id and address | `forms/*.lock`, m01–m03, m18 |
| **S** A withdrawn number is used again | repaired by the print | `a_number_never_returns_with_another_meaning` |
| **S** The release test is red for every date | repaired: dates are kinds with samples, and `example(..)` counts as a sample | `form_invoice` |
| **S** Two branches, one form | repaired for renames and tables (marks on fields). Moves into another group are still one function, so **partly** | T4 |
| **S** Approval form edited while an answer is open | repaired | `a_form_of_the_run_time_has_a_past` |
| **S** The TypeScript author cannot see what is only in Rust | partly: message keys, test vectors, `ups` and all rules are data; a native check stays native | `*.cases.json`, `two_languages` |
| m 28 raw / 7 saved broken "yes" | saved **0** in 5987 and 0 in 5984 pairs (both seeds). Raw 148 and 164: the document is pushed under the new form without being prepared under the old one, and `Draft::open` refuses that by its form | `the_attackers_pairs` |
| m Secret in the tag | repaired | `a_secret_in_the_place_of_a_tag` |
| m Core check replaced by a stranger's | repaired: lint, and core words win in the dictionary | `words_that_lie_about_themselves` |
| m Ratchet | built; a new mistake on an untouched field stays wrong | `the_ratchet` |
| m Duplicate keys | repaired | `a_key_that_stands_twice` |
| m `0.5`, `multipleOf`, settings dropped, false reason in E0277, run-time form mistakes | repaired | m07, m20, `the_lint_reads_the_form_against_itself` |
| A flag in a row with an expression (not run in r1) | run, holds | `a_flag_in_a_row_becomes_a_choice` |
| adm. No condition into rows | repaired | `a_condition_that_reaches_into_rows` |
| adm. Unsaved defaults change | repaired: a document is prepared under its old form first | `take_over` in `plan.rs`, law test |
| adm. Reused name, new default, nobody says `gone` | **not**: only if the label moved to another key the plan asks "was it renamed?" | section 8 |
| adm. Laws are samples; P4; unions rewritten; form id renamed | **not repaired** | section 8 |

## 5. Rich end, one line each (run; `forms/tests/rich.rs`, flatten in `rest.rs` and m16)
Options with search, pages and label · columns with trace, drift, a source that is down, a source that lies · `10:00+02:00` is before `09:30Z`, `9.5` before `10`, `10.001` before `10.01` · a file whose claim passes `accept(&["image/*"], 1000)` and whose bytes are a PDF of 5000 bytes: two mistakes at `/file/size` and `/file/media` (`measure`) · update form · flatten · two languages, row 3 inside a variant · open output.
*Limits I know:* `seen` is keyed by the address with its row number and is not moved by upgrade steps, so a table inside a moving row has to be looked at again. `measure` knows five file types by their first bytes. All sources here are fakes in a test.

## 6. The law, how it was tested, and what it found
`forms/tests/law.rs` makes random forms (nested records, unions, lists of rows, secrets, `any`; conditions, also into groups and rows; seven kinds of words, two of them a stranger's, one of those a rule between fields), 1 to 2 random changes out of 24 kinds with their steps, and 14 documents per pair with strays, junk under closed conditions and expressions.
| Run | Pairs | Refused by lint | No gap (really changed) | Documents judged | Law broken |
|---|---|---|---|---|---|
| seed 77 | 5000 | 1409 | 2371 (1021) | 26 081, 8 189 with an expression | **0** |
| seed 5 | 5000 | 1439 | 2371 (981) | 26 072, 8 322 with an expression | **0** |
| the attacker's two files | 11 971 | – | 8456 | stored first | **0**, and 0 alarms for 6552 pairs of equal forms |

"Right" means: no mistake on any way that is still open. For 83 and 63 documents a step met an expression that it cannot split; they are named and wait for a person, and count neither way.
A plan with a gap broke one of its 14 documents in 43 % of the cases. The rest are false alarms or bites that 14 documents did not show; I cannot say how many are which.
**What it broke before that**, each repaired: (1) a rule inside a group saw a value that a condition from outside had set aside. This one was a fault of the *check*: the draft was accepted and `resolve` then refused it as `unsteady`. The lines come from round 1, which had no such last law (read, not run on B1) (own test `a_condition_does_not_see_what_another_one_set_aside`); (2) a new required group was called harmless although a condition inside it demands a value; (3) a required value moved out of an optional group was still called "always there"; (4) my first repair of (2) forgot `any`.
Not covered by the generator: moves of secrets between fields, `narrows`, recursive forms, `Use`, columns.

## 7. Prices, counted
**Concepts**, same rule as round 1: 12 were (1) derive with `id`, (2) `Option`, (3) `otherwise`, (4) `word`, (5) `tag`, (6) `SecretText`, (7) `Use`+`Saved`, (8) `at!`/`Cond`, (9) `under`, (10) `gone`/`was`, (11) `Upgrade`+`old!`, (12) `narrows`. **Now 12 for the same trials.** New for the rich end: (13) `Loader` with `options`/`columns`, (14) `given_for`, (15) `Edit`. A host author must learn `Knows`, `keep`/`sweep`, `save_over` against `check`.
**Lines**, same rule: T1 **68**, T3 **40**, T4 **41** (first release) and **77** (second, with steps), T10 **13**, T6 **15**.
**Growth**, tried by adding the variant to a copy and counting:
| New | Files | rustc names | Silent |
|---|---|---|---|
| kind over a shape (`Cron`) | 4 lines outside, 0 in the core | E0277 if a word does not fit | – |
| rule | one `impl Word`, outside; in the core +1 line in `core_words()` | E0046 for a missing answer, law test for a wrong one, `Unnamed` for a hidden read | a check that lies between samples |
| operator (`Below`) | 4 (walk, readings, pairings, plan) | **6 × E0004** (round 1: 3) | 1: the reader of documents takes it as `Strange`, which is open for ever and never true; and a method on `Place` for authors |
| leaf (`Blob`) | 2 (passages, readings) | 5 × E0004 | 5 as in round 1 (reader of documents, `hides`, `Split`, `Lint`, `Accepts`) and one new: `table.rs` decides by `hides`/`Use` what a source may send. Only `hides` is dangerous |

**Time**, 300 forms × 8 fields, debug, `sh bench/run.sh`: B 5.2 s, serde with one `from_str` per type 8.5 s, empty crate 0.13 s. The binary grew from 41 to **54 MB** (serde 20 MB): that is `Deep`. The 300 forms have no released editions, so the cost of the lock checks is **not** measured.
**Size** (formatted, no comments): core **9 300** lines (round 1: 5 720), macro 776. 14 forms have 44 committed files.

## 8. The way from main (main green after each step; file counts are estimates)
1. **`Reading` beside `Property`**: `Schema -> Graph`; `form.rs`, `json_schema.rs`, `export_budget.rs` become folds; a test compares old and new output for every shipped form. Matching files 26 → 22. Nothing stored changes.
2. **Safety first, without the new grammar**: duplicate keys, a visit budget and secrets by id with bonds go into main's own walk. The vault gets ids: old address entries are read once and written with an id.
3. **`Pairing` + plan** instead of `compat/mod.rs` and the hole in `succession.rs`. 21.
4. **Words** over `nebula-validator`; the law test runs in admission; every rule names what it reads. About 18.
5. **`Passage`** in shadow beside `validated/*`, then switched; `save_over` in the editor's save route. About 9.
6. **The derive** emits `TAB`; `Property` goes. What is left are 6 files that know shapes, and `plan.rs`.
7. **Upgrades for every form id** through `bring`; `forms/*.json`, `*.lock` and `*.cases.json` are recorded once. Loaders keep main's host side and get typed needs.

Stored data that changes: `form` + `print`; unions lose their wrapper; defaults written in; secrets become ids. `canonical_json_v1` stays, but hashes of documents with a wrapped union change and that must be announced.

## 9. Grafts, and is it still B?
*C*: the print beside the number, carry then fit, a table that travels with an expression, marks on the field, the secret's id. *D/Worlds*: `Edit` from the same struct, the ratchet, "where was it" as a bond. *One judge*: the law test. *Ledger*: last release = type, by rustc. *Dialogue*: verdict over open arms. *Balanced books*: the count. *Sheet*: typed places in steps. *Permanent questions*: `start`.
**Why it is still itself.** The core claim was: a small closed grammar, facts as words that state their laws, three recursions that nobody repeats. No shape and no leaf was added for dates, files, columns, sources or updates: they are named kinds and words, partly from outside the walk. The plan is C's idea, but it stands on something that only B has: a word that is caught when it reads what it does not name. The third recursion did not become C's: `Pairing` compares, the image is only its left side.
**What the claim lost.** "Three recursions and nothing else" is weaker than before: `plan.rs` (about 550 lines) edits a form by hand, and `table.rs` runs the second walk again for the columns below a place. I count the claim as kept, with a scratch.

## 10. The three weakest points left
1. **Green looks like proof and is not.** Laws of native checks and the zero of section 6 are samples. The generator is mine, it found an old fault of the check only in round 2, and it does not cover secrets that move, `narrows` or recursion. A reused name with a default of the same kind still passes.
2. **P4 stays.** `effort: Option<Effort>` is an `Option` in Rust although the check knows when it is there. And `given_for` has the same weakness: it protects only where the author thought of it.
3. **It is big and wants to own much.** 9 300 lines in the core before transformers and main's old wires, an `impl Form` for each foreign type, rewritten unions, three or more committed files per form with every old edition compiled into the binary, a vault that must be swept by somebody who knows all kept versions, 54 MB in debug.
