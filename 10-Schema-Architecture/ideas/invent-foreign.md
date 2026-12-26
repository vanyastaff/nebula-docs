# invent-foreign — two architectures taken from other fields

Seat: steal the principle, not the word. A borrowed idea stays only if it makes a class of errors impossible.

| | A. Views with a way back | B. Balanced books |
|---|---|---|
| Field | databases (view update problem), bidirectional programming, version control | double-entry bookkeeping |
| (1) unit | a record type **plus named views of it**; a view = a list of reversible edits | **one entry** = one fact at one address; there are no field structs at all |
| (2) owner of shape / rules / look / old forms | table of the type; old editions, edit form, tool form are *views*, not schemas | every fact owns itself and answers every reader; the schema is a flat journal |
| Class of errors removed | "a value was lost, or its meaning changed, on its way to another form and back" | "a fact was stated and a reader ignored it without telling anybody" |
| Code | `prototypes/invent-foreign/src/lib.rs`, `src/bin/views.rs` | `src/books.rs`, `src/bin/books.rs`, `src/bin/attr.rs` |

Both were compiled and run (rustc 1.101.0, edition 2024, serde_json from the cache). **No proc-macro was written**: what the derive would emit is typed by hand
in the prototypes. Prior art is cited from memory unless a path is given; only the Cambria abstract was looked up.

---

# A. Views with a way back

**Claim.** Everybody who does not see the document exactly as the current type does (an old edition, an old server, the edit form of a secret, a language model, "update" of a contact,
the code that must not see hidden values) sees a *view*; a view is data made of a few edits, each with a way there and a way back, and what the other side cannot hold is **kept, not lost**.

**Where from.** Bancilhon & Spyratos 1981 ("constant complement": a view can be written back if you store what it hides); Foster, Pierce et al., Boomerang (laws GetPut / PutGet);
Hofmann, Pierce, Wagner, "Edit lenses"; Darcs/Pijul (a version is a set of patches); [Cambria](https://www.inkandswitch.com/cambria/) (lenses between JSON versions).
Rivals that touch it: TypeSpec computes old shapes from marks but "describes shapes, never how to convert a value" (`rivals/config-languages.md` §4 Q8); phon's plan goes one way (`rust-crates.md` §1b);
n8n's `setAside` returns what did not fit but cannot put it back; Kubernetes converts both ways by a webhook that nobody checks for loss (`stored-config.md` §2 Q8).

**New (in no note):**
1. The old edition is *in the build* as a generated sealed table, and a `const fn` proves in the author's crate that the edits carry every old place to a place of today's type. A forgotten rename does not compile.
2. One mechanism for five that are separate today: `upgrade.rs`, `disclosure.rs`, aliases, hidden values, pinned tool values.
3. A stored **expression keeps speaking the edition it was written for** (`speaks: 1`); the edits are applied to its *result*. Main must leave such a place to a person (`KeepReason::Computed`, `crates/workflow/src/upgrade.rs:205,302`).

## Contract (the compiled core; bodies in the prototype)
```rust
pub struct Field { key: &'static str, kind: Kind, need: Need, of: &'static [Field] }  // full version adds: rules, conditions, show (separate slots)
pub enum Need { Required, Optional, Default(Lit) }        // full version adds When(Cond)
pub struct Row { at: &'static str, kind: Kind, need: Need }        // one line of a sealed edition; written by a tool
pub enum Edit {
    Move { from, to }, Recode { at, to: Kind, pairs: &[(Lit, Lit)] },
    Add { at, means: Lit }, Drop { at }, Default { at, was: Lit },
    Erase { at },                       // the only edit without a way back; the only one that may take a secret out
    Withhold { at }, Pin { at, value }, // for views of today's form; refused in an edition
}
pub struct Edition { number: u32, was: &'static [Row], edits: &'static [Edit] }
pub const fn audit(e: &Edition, head: &'static [Field]);           // panics in const = compile error with the address
pub struct Source { path, kind, text, speaks: u32 }
pub struct Kept { edit, path, what: Value | Source | Absent }      // the complement
pub struct Doc { edition: u32, data: Value, sources: Vec<Source>, kept: Vec<Kept> }
pub fn forward(edits: &[Edit], d: Doc) -> Result<Doc, Fault>;      // get
pub fn backward(edits: &[Edit], d: Doc) -> Result<Doc, Fault>;     // put
pub fn late(edits: &[Edit], at: &str, v: Value) -> Result<Value, Fault>; // the result of an old expression
```
Laws, to be a generated test of each edition (the prototype runs both on 256 documents): `backward(forward(d)) == d`, and `forward(backward(v)) == v` for a `v` that fits the view. `Erase` is exempt and is named in the audit.

**The derive emits, per struct:** `const TABLE: &[Field]`, the serde decode as today, and `const _: () = audit(&V1, TABLE);` for each edition listed. No builder code.
`task schema:seal` writes `editions/send_1.rs` (a `const E1: &[Row]`) at release. Nobody edits it; CI compares it with the published crate.
A cycle in the type is written `#[field(later)]` and becomes a `fn() -> &'static [Field]` (rustc says E0391 without it, `rust-crates.md` §6b); the audit stops there and the inner type has its own seal.

## Code
```rust
// T1. No Option for a default, nothing said three times. Labels come from the first doc line, `show` overrides.
#[derive(Schema)] pub struct RequestInput {
    /// Method
    #[default(HttpMethod::Get)] pub method: HttpMethod,
    /// Path
    #[show(placeholder = "/orders/42", help = "Added to the base URL of the resource.")] pub path: String,
    #[show(as = key_value)] pub query: Vec<Parameter>,                    // a Vec may be absent = empty
    #[rule(unique_by(name))] #[show(as = key_value)] pub headers: Vec<Parameter>,
    #[default(Body::None)] pub body: Body,
    pub idempotency_key: Option<String>,
    #[default(false)] pub accept_rejections: bool,
    #[default(3)] #[rule(range(1..=10))] pub max_attempts: u32,           // `unwrap_or(DEFAULT_ATTEMPTS)` and the const are gone
}
// T3. Exactly one = enum; the secret is the type.
#[derive(Schema)] pub enum Auth { None, Basic { user: String, password: SecretString }, Bearer { token: SecretString },
    ApiKey { place: KeyPlace, name: String, key: SecretString }, OAuth2(Use<OAuthApp>), Digest { user: String, password: SecretString },
    Aws { key_id: String, secret: SecretString, region: String }, Mtls { cert: String, key: SecretString } }
// T4. A field under a condition is `When<T>`: the condition is part of what the field *is* (shown, required and given together).
#[derive(Schema)] pub struct Chat {
    #[options(models)] pub model: String, pub messages: Vec<Message>, #[rule(unique_by(name))] pub tools: Vec<Tool>,
    #[within(reasoning.effort: when(root.model.starts_with("o")))] pub reasoning: Reasoning,   // sets a condition on a nested struct
    pub answer: Answer, #[when(answer == Answer::Json)] pub answer_schema: When<AnyJson>,
}
pub struct Reasoning { pub effort: When<Effort> }                         // `When` without a condition set by anybody = audit error
// T7. Recursion is said once.
#[derive(Schema)] pub enum Filter { Test { column: String, op: Op, value: AnyJson }, All(#[field(later)] Vec<Filter>), Any(#[field(later)] Vec<Filter>) }
// T10. The code gets 10, not None. A changed default needs a line in `editions!`, or the crate does not compile.
#[derive(Schema)] #[rule(ordered(min, max))] pub struct Pool { #[default(1)] pub min: u32, #[default(10)] pub max: u32, #[default(secs(30))] pub idle: Duration }
// T13. The same table, owned. The form *is* its edition 1 and travels with the request, so the answer three weeks later has the form it was asked by.
let form = Table::build().text("reason", |f| f.required()).choice("verdict", ["yes", "no"]).seal()?;   // -> OwnedTable, audited by the same rules at run time
store.put(Approval { form: form.clone(), draft: Doc::new(form.edition()) });   let ok = form.check(answer)?;
```
The view language, once for all uses. The right side is checked by rustc through typed handles (prototype `handles.rs` in `rust-crates.md` §8), the left side by `audit`:
```rust
editions!(Send { 1 => {
    "/subject" => message.title;   "/to/*/email" => to[].address;   "/preview" => gone;   attempts: default was 3;
    "/html" => format: { true => Format::Html, false | null => Format::Text };
}});
views!(Contact { create: omit(id); update: omit(id), change(all); read: withhold(password) });     // T15 of the scenarios: S15
```
`change(all)` emits one more struct, `ContactUpdate`, with `Patch<T>` fields; the other views need no Rust type.

Others. **T2** `Use<Postgres>` + `#[sources(literal)] sql: String` + `Vec<AnyJson>`. **T5** `Patch<T>` stays; "keep" = the kept value. **T6** `#[options(load, given(book, sheet))]`; the loaded columns are a
run-time table and get an edition number. **T8** `BTreeMap<String, T>` = record whose only key is `*`; the root may be a list. **T9** enum of three + `ordered`. **T11** view `withhold(secret, private_key)`.
**T12** chrono/decimal types + `ordered`, `unique_by(id)`. **T14** `struct Out { id: String, #[field(open)] rest: AnyJson }`. **T15** view `pin(model = "x"), withhold(token)`, then JSON Schema of the view.

## Stored document and editor document (from the run of `views.rs`, edition 1 → 2; the token is left out, `kept` is in the proposed stored notation)
```json
{"edition": 2, "data": {"message": {"title": null}, "to": [{"address": "a@x"}, {"address": null}], "format": null, "attempts": 3},
 "sources": [{"kind": "expression", "path": "/message/title", "text": "$input.name", "speaks": 1}, {"kind": "expression", "path": "/to/1/address", "text": "$input.mail", "speaks": 1},
             {"kind": "expression", "path": "/format", "text": "$input.rich", "speaks": 1}],
 "kept": [{"edition": 1, "path": "/preview", "value": true}, {"edition": 1, "path": "/attempts", "absent": true}]}
```
For the editor: the view `edit` of the type and of the document. A withheld secret is `null` plus a source `{"kind": "held", "path": "/token"}`; keep the entry = unchanged, drop it = cleared, write a value = replaced. No magic text.
```json
{"edition": 2, "fields": [{"at": "/format", "carrier": "union", "need": "required"}, {"at": "/attempts", "carrier": "int", "need": {"default": 3}, "rules": [{"id": "range", "min": 1, "max": 10}]}],
 "show": {"/attempts": {"label": "Attempts"}}, "doc": {"data": {"token": null}, "sources": [{"kind": "held", "path": "/token"}]}}
```

## Scenarios
- **S1** Run in the prototype: rename into a group, row field renamed, flag → union, drop, changed default, three expressions, all in one edition. A mistyped old path is an rustc error. The same `editions!` stands on any `Schema` type, so triggers, resources and credentials have it too.
  The expression at `/html` returns `true`, `late` turns it into `{"mode":"html"}`; if it returns `"x"`, the fault names `/format`, not the value.
- **S2** The rule is part of the sealed row, so a tighter one does not compile without `max_attempts: tightened(10 => 5)`. That line is what the owner of 200 nodes is told. Saving an unrelated field: a finding on an unchanged value whose document is older than the rule is a warning (Kubernetes ratcheting, `stored-config.md` §2). A run is refused.
- **S3** Old nodes keep 3: absence *means* "the default of my edition", so `forward` writes 3 and keeps "was absent". The author cannot forget to say it.
- **S5** Whether a `When` field is given is owed until the controller is known; the check says so. After resolution the view `run` is computed again and decides.
- **S8** Look and rules are `{id, params, must_understand}` made from a Rust value of the plug-in (`ext.rs`, `rust-crates.md` §8). A view edits addresses only, so it never has to know the third-party thing.
- **S14** The view `run` moves a value under a false condition to `kept`: stored yes, sent to the client yes, given to the code no, back again when the condition holds.
- **S16** Does not compile (output below). Before the first seal, renaming is free.
- **S7** With a way back a new server can write the edition that the oldest server still reads (`backward`), as Kubernetes does with its one storage version. Prototype: an edit by the old side arrives in the new document, nothing else is lost.
- **S18** Edits, audit, upgrade, disclosure, tool view know 9 carriers, not kinds. A new kind is a name over a carrier (taxon `Semantic`, `rust-crates.md` §1b): `use` = a name over text. Places that change: its check, its widget, its JSON Schema.

## Output of rustc and of the program
```text
== rename of a Rust field forgotten       error[E0080]: evaluation panicked: stored values have no place now, say `moved` or `dropped`: /message/title
== old path mistyped ("/previw")          error[E0080]: evaluation panicked: stored values have no place now, say `moved` or `dropped`: /preview
== default changed silently               error[E0080]: evaluation panicked: the default changed, say `default_was`: /attempts
== rename inside a list row forgotten     error[E0080]: evaluation panicked: stored values have no place now, say `moved` or `dropped`: /to/*/email
== secret dropped into `kept`             error[E0080]: evaluation panicked: a secret is not kept aside, say `erased`: /token
S1 expression at /format returned true  -> {"mode":"html"}
GetPut: back == original: true
edited by the old side -> {"attempts":3,"format":null,"message":{"title":null},"to":[{"address":"b@x"},{"address":null}],"token":"s3cret"}
form sees   token=null sources=[("held", "/token")]
submit untouched == stored: true
tool answer put back == stored: true
law back(forward(d)) == d on 256 documents, broken: 0
law forward(back(v)) == v after an edit on the new side, broken: 0
```
Price of the audit: 200 editions of 8 fields add 1.1–2.0 s to a build without incremental cache (6–10 ms each, about what the serde derive costs per struct), 0 when nothing changed.
**Not compiled:** the derive, `editions!`/`views!`, `When`, tightened rules, the views `run` and `change`, a chain of three editions, an expression that yields a whole record whose fields were renamed (its result must go through `forward` as a document, `late` handles one value).

## C1–C18
Better: C4 (`When`), C8 (aliases become editions, `reserved` is the sealed file), C12 (`disclose` and "unchanged" are one view), C13 (tool, create/update/read views), C14 (inputs of two builds are compared at last: against the seal), C15 (all four stored forms, both directions, expressions too), C16 (part of it in rustc), C18.
Same: C1–C3, C5–C7, C9–C11, C17. Lost: "field sent under two names in one document" (`emit_as`) becomes a view; an alias that is accepted for ever without an edition stays only for *incoming* data such as webhooks.
Version numbers (P10): the edition of the form replaces the schema wire, policy and authored-wire numbers for components; the canon numbers stay.

## Pain removed at the root, and the weak points
Root: **P5** and S16 (the old form is in the build), **P3** (absence has a meaning with a date), half of P6, and three of the ten hand-written walks of P1.
1. **The proof is about places, not about sense.** `audit` cannot see that seconds became milliseconds under the same key and kind, and `pairs` cover finite tables only: "split `host:port` into two fields" needs a code edit (`Edit::Code` with two functions and only a test of the law). I would allow it; it is the crack in the wall.
2. **The seal is a new ritual.** A file per release and type, and if a release goes out without sealing, the audit proves against the wrong past. It needs a CI gate against the published crate. `kept` also grows, and someone must decide when it is thrown away (my rule: when no fleet member reads that edition). Presentation and rules gain little from A: it moves data well and says nothing new about how a form looks.

---

# B. Balanced books

**Claim.** The schema is a journal of entries `(address, fact)`; whoever reads it (check, form, JSON Schema, compatibility, tool) must account for **every** entry as *said*, *said weaker*, *left out with a reason* or *still owed*, and an independent count refuses the result when the books do not balance.

**Where from.** Double-entry bookkeeping (Pacioli, 1494): each amount is posted twice, so an *omission* shows as a difference without anybody looking for it; accounts receivable (owed, but not a loss); closing a period (a closed period is never edited, only corrected by a new entry); sub-ledgers.
Neighbours: Datomic (facts with a time), entity-component systems (data by aspect, not by object). In the notes: Smithy traits carry `breakingChanges`; Effect marks one export as exact or looser; JSON Schema has "must understand" vocabularies. Those are three separate tricks for three readers.

**The errors it removes are the commonest regret in the notes, each time under another name:**
Terraform's validator returns at the first unknown and drops the other checks (`stored-config.md` §1 Q4); facet skips an unknown rule with `_ => continue` (`rust-crates.md` §1 Q10); Airbyte's secret flag under `anyOf` is never seen; buf does not see a tightened rule; CUE exports "as permissively as possible" without a list;
Pydantic drops a union variant from the export in silence; Kestra turns "wrong" into "nothing"; TypeSpec's JSON Schema emitter does not read `@secret`; clap: "Validation isn't ready yet for nested arg groups, so just don't populate". In nebula: 26 files match on the kind, and the succession check "does not compare inputs at all" (FACTS P1, P2).

**New (in no note):** the *balance*: completeness is counted by the engine and is a condition of the proof token, not a duty of the author of a reader. And "unknown" is not a value that a rule can see.

## Contract (compiled)
```rust
pub enum Carrier { Text, Int, Bool, List, Record, Any }              // full: + Bytes, Decimal, Choice, Null
pub enum Class { Carrier(Carrier), Secret, Need, Rule, Default, Show }
pub enum Silent { Refuse, Waive(&'static str) }                       // what a reader does that does not know the fact
pub enum Seen<'a> { Absent, Is(&'a Value) }                           // no "unknown": the engine owes such a check, so no fact can take unknown for absent
pub enum Outcome { Holds, Broken(&'static str), Owed(String) }
pub enum Say { Exact(Value), Looser(Value, &'static str), Nothing }
pub enum Harm { Nobody, StoredValue, Meaning, Client, Ask }           // who breaks when the fact changes

pub trait Fact: Sync {                 // NO method has a default body: a new fact answers every reader or does not compile
    fn body(&self) -> Value;
    fn check(&self, own: &Seen, reads: &[Seen]) -> Outcome;
    fn json_schema(&self) -> Say;
    fn change(&self, old: Option<&Value>) -> Harm;
    fn gone(&self) -> Harm;
}
pub trait Account: Fact + Sized { const ID: &'static str; const CLASS: Class; const SILENT: Silent; }
pub struct Entry { at, id, class, silent, reads: &'static [&'static str], fact: &'static dyn Fact }
impl Entry { pub const fn of<F: Account>(at: &'static str, fact: &'static F) -> Self;
             pub const fn reads(self, reads: &'static [&'static str]) -> Self; }   // the only way for a fact to see another place
pub const fn trial_balance(journal: &[Entry]);                       // dangling read, two kinds at a place, a condition that reads a secret

impl Books { pub fn open(journal, doc) -> Self;                       // counts what must be posted: entries × rows that exist
             pub fn post(&mut self, entry, place, Outcome);
             pub fn close(self) -> Result<Closed, Trouble>; }         // Trouble { broken, unposted, strangers }
pub struct Closed { owed: Vec<..> }                                   // private field: `close` alone makes it. `owed` empty = may run
pub fn json_schema(journal) -> Result<Export { schema, looser, waived }, String>;
pub fn unexplained(old: &Sealed, new: &[Entry]) -> Vec<(place, id, Harm)>;
```
Full version adds to `Entry`: `Entry::sub("/message", MESSAGE)` (a sub-ledger; through a `fn` for recursion), a merge law per class (rules add up, `secret` sticks, the nearest label wins), and to `Fact`: `cases()`, a mandatory list of `(own, reads, outcome)` that is a test on the server and a file for client authors.

**The derive knows types and serde, and no fact.** Every attribute is a Rust expression that makes a fact (`attr.rs` compiles this without a list of names):
```rust
#[label("Attempts"), max(5), default(3)] attempts: u32
// emits
Entry::of("/attempts", &Int {}), Entry::of("/attempts", &label("Attempts")), Entry::of("/attempts", &max(5)), Entry::of("/attempts", &default(3)),
```

## Code
```rust
// T1
#[derive(Journal)] pub struct RequestInput {
    #[label("Method"), default(HttpMethod::Get)] pub method: HttpMethod,
    #[label("Path"), placeholder("/orders/42"), help("Added to the base URL of the resource.")] pub path: String,
    #[label("Query"), key_value()] pub query: Vec<Parameter>,
    #[label("Headers"), key_value(), unique_by("name")] pub headers: Vec<Parameter>,
    #[label("Body"), default(Body::None)] pub body: Body,
    #[label("Idempotency key")] pub idempotency_key: Option<String>,
    #[label("Return refusals"), default(false)] pub accept_rejections: bool,
    #[label("Attempts"), default(3), range(1, 10)] pub max_attempts: u32,
}
// T3. A choice is a carrier; every variant is a sub-ledger under `/auth/<variant>`. `SecretString` posts the fact `secret` by its type.
#[derive(Journal)] pub enum Auth { None, Basic { user: String, password: SecretString }, Bearer { token: SecretString }, ApiKey { place: KeyPlace, name: String, key: SecretString },
    OAuth2(Use<OAuthApp>), Digest { user: String, password: SecretString }, Aws { key_id: String, secret: SecretString, region: String }, Mtls { cert: String, key: SecretString } }
// T4. An address reaches anywhere, so "the outer record sets a condition on a field of a nested struct" is an ordinary entry. No `within` mechanism.
#[derive(Journal)]
#[post(reasoning.effort, when(starts_with("o")), reads(model))]
#[post(answer_schema, when(is(Answer::Json)), reads(answer))]
pub struct Chat { #[options(Models)] pub model: String, pub messages: Vec<Message>, #[unique_by("name")] pub tools: Vec<Tool>, pub reasoning: Reasoning, pub answer: Answer, pub answer_schema: Option<AnyJson> }
// T7. A sub-ledger that refers to itself through a function.
#[derive(Journal)] pub enum Filter { Test { column: String, op: Op, value: AnyJson }, All(#[sub(later)] Vec<Filter>), Any(#[sub(later)] Vec<Filter>) }
// T10
#[derive(Journal)] #[post(max, not_below(), reads(min))]
pub struct Pool { #[default(1)] pub min: u32, #[default(10)] pub max: u32, #[default(secs(30))] pub idle: Duration }
// T13. A journal is a list of rows, so a form made at run time, stored and read back is the same thing as a derived one.
let form = vec![row("/reason", text()), row("/reason", required()), row("/verdict", choice(["yes", "no"]))];
let journal = Journal::revive(&stored, &registry)?;      // id -> fact (Effect's revivers, schema-libs §2); an unknown id with `refuse` = no proof is possible for that form
let closed = Books::check(&journal, &answer)?;           // three weeks later, by the journal that was stored with the request
```
Others. **T2** `#[no_expression()] sql: String`, `Use<Postgres>` posts `need(postgres)`. **T5** `Patch<T>` carrier + `#[post("", at_least_one(), reads(title, body))]`. **T6** `#[options(Sheets), reads(book)]`: the loader gets exactly the entries it reads, as rules do; loaded columns = rows posted at run time.
**T8** address `/env/*key`, root carrier `list`. **T9** choice + `not_below`, `cron()`, `time_zone()` as facts. **T11** `secret` waives with "is it given". **T12** `date()`, `not_before() reads(..)`, `unique_by("id")`. **T14** output journal with one `Any` entry. **T15** the JSON Schema reader: its `looser` and `waived` lists go into the tool description.

## Stored document and editor document
```json
{"period": 2, "data": {"mode": null, "place": null, "attempts": 3, "rows": [{"iban": "DE1"}, {"iban": null}]}, "by_default": ["/attempts"],
 "sources": [{"kind": "expression", "path": "/mode", "text": "$input.mode"}, {"kind": "expression", "path": "/rows/1/iban", "text": "$input.iban"}]}
```
```json
{"period": 2, "journal": [["", "record"], ["/mode", "text"], ["/mode", "required"], ["/place", "text"], ["/place", "acme.map", {}], ["/place", "when", {"is": "cash"}, ["/mode"]],
   ["/attempts", "int"], ["/attempts", "max", 5], ["/attempts", "default", 3], ["/attempts", "label", "Attempts"]],
 "waive": {"acme.map": "a plain text box is shown", "label": "no label"}}
```
An id that the client does not know and that stands in `waive` is ignored, with the sentence shown to nobody but the log; one that is not there turns that address into a JSON box. The client's half is one rule instead of nine texts, and `cases()` are the shared vectors of P8.

## Scenarios
- **S1** History is made of entries too: `#[was("/subject", until(1))] title`, `#[was("/html", until(1)).reading([(true, "html"), (false, "text")])] format`, `#[closed("/preview", 1)]` on the struct. `unexplained(sealed, now)` is the admission test: a place of the closed period that no entry explains blocks the release.
  Weaker than A: forward only, a test and not rustc; an expression at the split flag is reported as owed to a person, as today.
- **S2** The difference is `("/attempts", "max", StoredValue)` (run below); a change that nobody is harmed by is not listed. On save, `Broken` on an unchanged entry of an unchanged value is posted as *grandfathered* (Kubernetes); `Closed` for a run does not accept that posting.
- **S3** Nothing happens to old nodes. The server writes the default into `data` when it saves and notes the address in `by_default` (accrual: post it when it is decided, not when it is asked). The editor can say "this is the older default 3; it is 5 now". The succession check has nothing to report.
- **S5** `/place when waits for $input.mode`. The proof exists, with a list of receivables; the run may start only when a second `close` has none. No rule can forget it: `check` is not called with an unknown.
- **S8** `Iban` and `Map` in the prototype live outside the core: the check runs, the export says `looser: checksum not said`, the old client shows a text box. No change to core code.
- **S14** `when` broken by presence = the entry decides: value kept in `data`, posted as *not given*, and the decoder leaves it out for the code.
- **S16** A renamed field = the sealed period has places that nobody explains (`gone` → `StoredValue`). Seen at admission or by the generated test, not by rustc.
- **S18** `use` = one file with one `impl Fact` + `Account`; the compiler lists the unanswered readers (below). A new *reader* adds a trait method and rustc lists every fact that has no answer. That is the price and the point: facts × readers is filled in completely, inside the core. A fact of a plug-in that predates the reader needs a default built from `Silent`.

## Output
```text
S5 closed, still owed: ["/mode text waits for $input.mode", "/mode required waits for $input.mode", "/place when waits for $input.mode", "/rows/1/iban text waits for $input.iban", …]
engine with the bug: no proof, 17 entries unposted, first ("/mode", "required")          <- Terraform's early `return`, put into the engine on purpose
typo: ["/plcae"]
export {"default":3,"maximum":5,"title":"Attempts","type":"integer"}
 looser ["/mode required: …", "/place when: condition is checked by the server", "/rows/*/iban required: …", "/rows/*/iban acme.iban: checksum not said"]
 waived ["/place acme.map: a plain text box is shown"]
S2/S10 against the sealed period: [("/attempts", "max", StoredValue), ("/place", "other.beta", Ask)]      <- the changed label is not in the list
b_dangling_read      error[E0080]: evaluation panicked: /mod
b_two_kinds          error[E0080]: evaluation panicked: two kinds or two fields at one place
b_reader_forgotten   error[E0046]: not all trait items implemented, missing: `change`, `gone`
```
Two honest accidents of the prototype. (1) My first `required` answered `Holds` for an expression. The books balanced, because a *wrong* posting is still a posting. The cure was structural: `Seen` lost its `Unknown`. (2) The first `trial_balance` compared all entries with all: 120 ms per struct in rustc. One pass over grouped entries costs about 3 ms.
Measured, 200 journals × 8 fields × 5 facts: 0.6 s debug, 1.1 s release, +0.3–0.8 s for the audit; the binary is 1.6 MB larger than an empty program (including serde_json and the demo facts). An entry is 88 bytes plus relocations.
**Not compiled:** the derive (`attr.rs` shows only the expansion by `macro_rules!`), sub-ledgers and recursion, merge laws, `revive`, `cases()`, `was`/`closed`, `by_default`, choice, typed decode. `Harm::Client` and `Meaning` exist but no demo fact uses them.

## C1–C18
Better: C1 (dictionary, recursion, unknown fact kept as a row), C5 (`within` is an ordinary entry), C7 and C3 (open to plug-ins), C10 (owed list is the proof's content), C13 (every export carries what it could not say), C14 (labels never alarm, a third-party fact is judged by itself), C16 (part in rustc), C17 (the error names the place *and* the entry that failed, as protovalidate does), C18 (derived and hand-made forms are one thing).
Same: C2, C4, C6, C8, C9, C11, C12. C15 same strength as today but for all stored forms. Lost: typed field structs (`StringField { min, .. }`) for code that builds forms by hand, since an impossible pair such as `max` on a text is no longer unrepresentable; it becomes an audit error (a fact would name the carriers it may stand on).

## Pain removed at the root, and the weak points
Root: **P1** (nobody matches on kinds; readers loop over entries), **P2** (equality per class of fact, not of one bag), **P9** (open sets), **P8** in part, and the common cause under P6: a check that was never made looks like a check that passed.
1. **Balance proves that nothing was skipped, not that the answer is right.** A fact may post `Holds` and lie. An accountant has the same limit. `cases()` narrows it and does not close it. The rows to be posted and the rows the engine walks also come from one function (`instances`), so a bug there balances with itself; only "strangers" is a separate walk.
2. **Flat and small-grained is dear.** About five entries a field; by my measure 1000 forms would add several MB, more than the const table in `rust-crates.md` (1.2 MB per 1000 types), so S13 needs a denser layout (label texts in one blob, `int + required` in one entry), which I did not try. A person who debugs a form reads 40 rows, not one struct, and reading a tree out of rows is work for each client.

---

# If only one thing is taken from each
- From A: `audit` + sealed edition (a rename that is not explained does not compile), and `speaks` on a source. Both work on top of any schema model.
- From B: `Closed` made only by a count, `Seen` without "unknown", and an export that returns `looser` and `waived`. Also independent of the flat journal.
- They fit together: A's edits work on addresses and B's schema is a list of addresses. I kept them apart because their units differ and each must stand alone in the tournament.
