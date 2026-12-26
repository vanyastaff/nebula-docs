# A, "Cases": the final

**The idea.** (1) A form is an ordinary Rust type: records, choices, leaves. (2) "Show this only if" is no property of a field: it is a choice whose arm is *computed* from the neighbours, so the code receives an enum and never an `Option` that should have been there. (3) A macro turns the type into one constant table; rustc checks the table while it builds, the server runs the same source lines over a form that came as a document. (4) One walk over (table, answers, sources) says everything about an answer: valid, wrong, waiting, set aside, secret. (5) Every released form is a few lines in a file `forms.lock`, and rustc refuses a build in which an old answer would be lost or would change its meaning without the author saying so.

Prototype: `prototypes/A3` (`core` = crate `form`, `macros`, `acme` = a stranger's plugin, `app` = forms and tests, `mistakes` = what rustc must refuse, `referee`, `before`, `scale`). Rust 1.101.0, offline.
**State:** `cargo test --workspace`: **120 green, 0 red**. `sh mistakes/run.sh`: **51 of 51** mistakes refused by rustc. `sh mistakes/run.sh` prints nothing when all is well; the sentences are in `mistakes/errors.txt`. `sh before/run.sh`: 12 tests in the words of round 2, 8 for demands of the verdict and 4 for holes I found, **12 of 12 fail** on the old prototype. Referee on five new seeds, all run again on the final code (12 500 pairs of forms, 75 000 documents, 59 261 judged across an upgrade): **0** broken. In this text *run* is followed by the name of the test.

## 1. The contract
```rust
pub trait Form: Sized + 'static {                        // "this type can stand in a form"; output: its table, and itself out of a checked value
    const KIND: Kind; const NAME: &'static str; const READS: &'static [(Str, Kind)]; const ABSENT: Absent;
    const SHAPE: &'static Shape;                         // address of ONE static: the address is the identity of the type
    fn take(n: Node) -> Result<Self, Defect>; }          // never reads JSON
pub trait Root: Form { const ID: &str; const RELEASES: &[Release]; }     // "this form is stored"; output: its past
pub trait Give { fn give(&self) -> Value; }              // "this is an output"; `Secret` does not have it, so a secret in an output does not compile
pub trait Component { const KEY: &str; }                 // "a saved thing of this type can be chosen here": Use<Database>
pub trait Loads { const ID: &str; type Query: Form; fn load(cx, q: Self::Query, page) -> Result<Got, Refusal>; }  // options, or fields, that a service knows

pub enum Shape { Text, Bool, Json, Secret, Float, Int{lo,hi}, Use(Str), File, Loaded, List{of,row}, Map{of,row}, Record(Record),
    Choice{name,wire,arms,gone} /* a person picks */, Cases{name,reads,arms,gone} /* the neighbours pick */,
    Named{id,over,unit,admit} /* a stranger's kind */, Unknown{kind,doc} /* from a newer server, kept as it came */ }
pub struct Ask { rust, key, kind, shape, absent: Absent, reads, by, also, was: Seq<Was>, outside: Outside, empty: bool, facts, each, from }
pub enum Absent { Refused, Null, Empty, Keep, Fill(Lit) }       // what "left out" means
pub enum Outside { Any, Data, Nothing }                         // what may come from outside of the document
pub enum Cond { Test{read,op,arg}, All, Any, Not, Is(bool), Strange(Str) }        // ten operators
pub struct Laws { test: fn(&Lit,&Node)->Option<bool>, implies: fn(&Lit,&Lit)->bool, schema: .., args: .. }   // a check; `None` = cannot tell yet
impl Word { pub const fn limit(id, fits: &[Kind], laws: Laws) -> Word; pub const fn view(id) -> Word; }      // anybody adds one: `acme.iban@1`

pub struct Draft { release, form: Option<String>, data: Value, sources: Vec<Source>, seen }                   // what is stored
pub enum Source { Expression{path,text,then}, Template{path,text}, Reference{path,node,output}, Use{path,id,of} }
pub struct Vault { .. }                                  // the kept secrets of one stored thing: keep, moved, sweep(kept versions), revoke(id)
```
| Function | One responsibility | Output |
|---|---|---|
| `check::<T>(Draft)`, `check_with(.., &Env)`, `check_shape(Ref, ..)` | judge one draft | `Report { notes, aside, cases, secrets, draft (sealed), valid: Option<Valid<T>> }` |
| `Valid::fill(results)`, `Valid::ready()`, `Ready::take()` | the run: put results in and judge again; the typed value | `Report<T>`, `Ready<T>`, `T` |
| `check_edit(shape, before, after, env)` | while editing: an old mistake warns, a new one stops | `Report` |
| `over(&stored, &edit)` | an update on a stored draft | `Draft`, which has to be checked as a whole |
| `covers` (rustc), `covers_now` (server) | does the form of today read everything of this release? | nothing, or a sentence with place and cure |
| `upgrade::<T>(Draft)`, `upgrade_from(releases, shape, draft)` | move a stored draft to the form of today | `(Draft, Vec<Change>)`; every place whose meaning may differ is named |
| `fits(Stored or Output, a, b)`, `reach`, `broken_by` | does every value of `a` pass `b` and mean the same | `Vec<Gap>`: `No`, `Unknown`, `Means`, with addresses |
| `lint(&Shape)`, `advice(&Shape)`, `Known::clashes()` | mistakes of a form (blocking); things to look at (not blocking); two plugins with one id | sentences; empty = good |
| `describe`, `parse(doc, &Known)`, `json_schema(shape, pins)` | the document of the editor, both ways; a schema for strangers and what it cannot say | `Value`, `Shape` |
| `load(form, draft, at, sources, cx, page, env)`, `since_seen` | rows or fields from a service | `Options`, `Fields`, `First{missing,computed}`, `Down` |
| `cases(shape, drafts)`, `recheck(file, known)` | this server's answers as a file; does another build answer the same | `Value`; the differing cases |
| `labels`, `Talk::say(&Note)` | texts in a language | table, sentence |

**Rules of the walk.** An error is an error now only if it stands on every way that is still open. A check or condition says *yes, no, waits* or *nobody here can judge*; the last one refuses the draft at its place. A value whose place does not apply is set aside: kept, sealed, reported, not given to the code. A rule between fields sees only the fields it names; one that looks for more is refused (`round3.rs: g1`).

## 2. Six forms as their authors write them
Copied from the compiled files; only `derive` lines and a few help comments are left out.
**http.request** (`app/src/forms.rs`, mod `t1`)
```rust
#[form(uppercase)] pub enum HttpMethod { Get, Post, Put, Patch, Delete, Head, Options }
#[form] pub struct Parameter { pub name: String, pub value: String }
#[form] pub enum Body {
    None,
    #[ask("JSON")] Json { #[ask("JSON")] json: Value },
    Form { #[ask(widget = "key_value")] fields: Vec<Parameter> },
    Text { #[ask(widget = "textarea")] text: String, #[ask(default = "text/plain; charset=utf-8", example = "application/xml")] content_type: String },
}
#[form("http.request")] pub struct RequestInput {
    #[ask(default = HttpMethod::Get)] pub method: HttpMethod,
    /// Starts with / and is added to the base URL of the resource.
    #[ask(example = "/orders/42")] pub path: String,
    #[ask(widget = "key_value")] pub query: Vec<Parameter>,
    #[ask(widget = "key_value", unique_by(name))] pub headers: Vec<Parameter>,
    #[ask(default = Body::None)] pub body: Body,
    #[ask(example = "order-42")] pub idempotency_key: Option<String>,
    #[ask("Return refusals")] pub accept_rejections: bool,
    #[ask("Attempts", default = 3, range = 1..=10)] pub max_attempts: u32,
}
```
**core.datetime**, its *second* release (`app/src/datetime.rs`; the three `was` are the whole price of the release)
```rust
#[form(by(op: Op))] pub enum DateTimeOp {
    #[when(op is Op::Format)] Format { input: String, format: String },
    #[when(op is Op::Parse)]  Parse { input: String, format: Option<String>, #[was(beyond = ask)] #[ask("UTC offset, seconds")] tz_offset_seconds: Option<i32> },
    #[when(op is Op::Add)]    Add { input: String, #[was("amount")] #[ask(range = 0..)] count: i64, #[ask(default = Unit::Days)] unit: Unit, format: Option<String> },
    #[when(op is Op::Subtract)] Subtract { input: String, #[was("amount")] #[ask(range = 0..)] count: i64, #[ask(default = Unit::Days)] unit: Unit },
    Diff { from: String, to: String, #[ask(default = Unit::Days)] unit: Unit },              // the last arm takes the rest
}
#[form("core.datetime")] pub struct DateTimeInput { #[ask("Operation")] pub op: Op, #[cases] pub args: DateTimeOp }
```
**postgres configuration** and, with one word, its **update form** (`app/tests/six.rs`)
```rust
#[form("postgres.database", patch = DatabaseEdit)] pub struct DatabaseConfig {
    #[ask(example = "db.example.com", pattern = r"^[^\s/@?#]+$")] pub host: String,
    #[ask(default = 5432, range = 1..)] pub port: u16,
    #[ask(example = "orders")] pub database: String,
    #[ask("TLS", default = TlsMode::Verify)] pub tls: TlsMode,
    #[ask("Extra root certificates (PEM)", widget = "textarea")] pub extra_root_certificates_pem: Vec<String>,
    #[ask("Statement timeout (ms)", default = 30_000, range = 1..=240_000)] pub statement_timeout_ms: u64,
}
```
**oauth2 login** (`app/tests/six.rs`): a kept client secret does not go to another server
```rust
#[form("oauth2")] pub enum OAuth2 {
    #[ask(given_for(client_secret, auth_url, token_url, redirect_uri))]
    AuthorizationCode { client_id: String, client_secret: Secret, #[ask(format = "url")] auth_url: String, #[ask(format = "url")] token_url: String,
        #[ask(format = "url")] redirect_uri: String, scopes: Vec<String>, #[ask(default = AuthStyle::Header)] auth_style: AuthStyle },
    #[ask(given_for(client_secret, token_url))]
    ClientCredentials { client_id: String, client_secret: Secret, #[ask(format = "url")] token_url: String, scopes: Vec<String>,
        #[ask(default = AuthStyle::Header)] auth_style: AuthStyle },
}
```
**An update written by hand** (`app/tests/six.rs`)
```rust
#[form("issue.edit", at_least_one(title, body, labels))] pub struct EditIssue {
    #[ask(range = 1..)] pub number: u32, #[ask(length = ..=80)] pub title: Patch<String>, pub body: Patch<String>, pub labels: Patch<Vec<String>> }
```
**A list whose rows have conditions**, one of them on the record around the list (`app/tests/six.rs`)
```rust
#[form(by(channel: Channel, strict: bool))] pub enum Way {
    #[when(channel is Channel::Mail)] Mail { #[ask(format = "email")] address: String, copy: Vec<String> },
    #[when(channel is Channel::Bank && strict)] Checked { #[ask(pattern = "^[A-Z]{2}[0-9]{2}")] iban: String, owner: String },
    #[when(channel is Channel::Bank)] Bank { #[ask(pattern = "^[A-Z]{2}[0-9]{2}")] iban: String },
    Hook { #[ask(format = "url")] url: String } }
#[form(by(strict: bool))] pub struct Payee { pub id: String, pub channel: Channel, #[cases] pub way: Way }
#[form("payout.send")] pub struct SendPayout { pub strict: bool, #[ask(items = 1.., unique_by(id), by(strict))] pub receivers: Vec<Payee> }
```
All six are checked by `six.rs: six_forms_answer`, `round2.rs`, `q1.rs`.

## 3. How a value moves from the editor to the code
1. `describe(T::SHAPE)` gives the editor a document. `limits` and `when` must be understood, `view` may be ignored, and an unknown word refuses: an old client never guesses. A client that cannot judge a rule reads `Report.cases`, which names the arms that can hold.
2. The person's answers are a `Draft`: `data` holds values, `sources` holds expressions, references and chosen components, each with its address; at that address `data` has `null`. Text that looks like a program is text (`q2` row 45).
3. `check` walks once. A **required text or secret refuses `""`**, unless the field says `#[ask(empty)]`; in an optional field `""` stays what was typed (`round3.rs: h1`). Three states of "from outside": nothing said = everything; `literal` = data of another node, no program; `fixed` = only what stands in the document. A ban covers all below it, also for the result of a source that stood above (`h2_three_states_of_from_outside`). A file is a link or `{"$type":"file","name":..,"data":..}` up to 512 KiB, one kind; an inline file is judged by its bytes at once, a link owes its limits until somebody calls `fetched(bytes)` (`h3`, `round2.rs: a_file_is_judged_by_its_content`).
4. `Report.draft` is sealed: each secret is gone from it, also from an arm that is not chosen, from a misspelt key, from an object where a text belongs (`y5`). In its place stands `{"held": "<random id>"}`. The vault opens an id only at the place *of the form* where it was given (`r3`), once, and, if the author wrote `given_for`, only beside the same address (`g2`). A result of a run never brings a secret (`r3`, `q2_the_hostile_documents`).
5. At the run, `valid.fill(results)` judges again with the same walk; `later()` lists the limits that had to wait, `ready()` refuses while something waits, `take()` gives the Rust value.
6. An update has its own spelling: key absent = keep, `{"mode":"clear"}`, `{"mode":"set","value":..}`. `null` is refused, and so is an expression that finds nothing: it never clears. `over(&stored, &edit)` gives a *draft*; the whole form has the last word (`h4_*`).

## 4. How a form changes over the years
`forms.lock` has one section for each release; the name of a release is a digest of its rows, so a number may come back and an old section that somebody edits stops the build (`mistakes/r_edited_lock`). A row per place, with the computed arm as a step of the path:
```
[core.datetime@1 …]
/?args/add          case  Eq("op", arm("add"))      @op=/op
/?args/add/amount   int   required   range=[0,null]  int=[-9223372036854775808,9223372036854775807]
/?args/add/unit     choice Unit  =arm("seconds")
```
| The author | What happens |
|---|---|
| adds an optional field, loosens a limit, changes a label or a default | nothing to write; an old default is written into old documents (`Change::OldDefault`) |
| renames | rustc: "nothing here reads it"; cure `#[was("old")]`. Rules that name the field follow (`y2`) |
| tightens a limit, `Any`→`Data`→`Nothing`, forbids `""`, adds a rule | rustc names it; cure `#[was(beyond = ask)]`, `nearest`, or `absent = ..` (`h1`, `h2_the_comparison_names_each_change_of_state`) |
| turns a text into a secret where an expression could stand | rustc names it (`r2`); a secret into anything else is always refused |
| changes a condition, moves a field between two arms | rustc names it (`y1`, `r_o3_becomes_o4`); then each document whose value goes aside is named (`Change::Aside`) |
| lets one more arm read a field | rustc is silent, the upgrade is not: a stale value is dropped by name (`WasAside`), an undecided one is reported (`NowRead`) |

A person who builds a form in the browser has the same past: `release`, `covers_now`, `upgrade_from` (`round2.rs: a_form_of_a_person_changes`, `y3`). A check whose meaning changes under one id is found by the files `app/cases/*.json` (`g4`).

## 5. Coverage of C1–C18
| | How | State |
|---|---|---|
| C1 kinds | text, secret, int with the bounds of the Rust type, float, bool, JSON, choice, file (link, inline), list, record, union, dictionary, component, date, instant, exact decimal, loaded record | run (`q2`, `h3`); a select with own values beside the options, notice: **lost** |
| C2 roots | record, `mode/value`, outer tag, scalar, any JSON, list, `()` | run (`q2` 46–48); serde's internal tag: **lost** |
| C3 presentation | label, help, example, widget, group, start, code; labels of arms; two languages | run (`labels_and_messages_in_two_languages`); `hint` is merged into help |
| C4 presence | five meanings of "left out"; `""`; two arms with one key | run (`h1`) |
| C5 conditions | ten operators, and/or/not; own row, row around, outer record, inside a neighbour, on `Option` | run (`h7`, `q2` 1–9); named conditions: **lost** (a `const fn` cannot be shared; one repeats the rule) |
| C6 rules between fields | at_least_one, at_most_one, ordered (numbers, dates, instants, decimals, a stranger's unit), given_for, a stranger's own | run (`r1`, `q3`); a message for *one use* of a rule: **lost** |
| C7 value rules | range, length, max_bytes, items, pattern, format (time, uuid, url, email, duration, int64), unique_by, accept, size, each | run (`q2` 19–24) |
| C8 structure | `Patch`, `#[flat]`, aliases, dictionaries, `gone` | run (`h4_*`, `walk.rs: aliases_flat_open_output_patch`); `emit_as`: **lost** |
| C9 loaders | typed query, search, pages, label of a stored value, fields that a service names | run (`options_through_a_connection_chosen_in_the_same_form`); async, cache, call budget: **paper**, main's registry stays |
| C10 expressions | any depth, three states of outside, needed on every way or not, results are data | run (`h2`); evaluation: main's; "must be an expression": **lost** |
| C11 phases | `Draft` → `Valid` → `Ready`, one walk; transformers | run; transformers: **lost**, the check never changes a value |
| C12 secrets | sealing, places, `given_for`, `sweep`, `revoke`, one use | run (`r3`, `g2`, `g3`); main's keyed commitment: **paper** |
| C13 projections | editor document both ways, JSON Schema with its losses, output, typed value | run (`the_document_and_back_is_the_same_form`) |
| C14 compatibility | `fits`, `reach`, `broken_by` | run (`every_form_fits_itself`, referee) |
| C15 upgrades | rows, sources, arms, secrets, recursion | run (`q1`, referee); a way back: **lost** |
| C16 mistakes | 51 by rustc; the same questions for documents; budgets | run (`mistakes/run.sh`, `the_same_lint_reads_forms_of_people`) |
| C17 errors | all at once; address, code, args, arm, place, label, sentence | run; cause chain: **paper** |
| C18 forms by hand | the editor document is the builder | run (`t13_*`); a typed builder in Rust, reading main's old wire: **paper** |

## 6. The demanded repairs
| Demand | Test, and in brackets the test of `before/before.rs` that is red on round 2 | |
|---|---|---|
| 1 H1 `""` | `round3.rs: h1` (before `h1`) | done |
| 2 H2 three states, each change of state named | `h2_*` (before `h2`) | done |
| 3 H3 files | `h3`, `kinds.rs: files_are_read_as_main_writes_them` (before `h3`) | done |
| 4 H7 conditions on `Option<bool>`, `Option<Enum>`, `Option<u32> > 5` | `h7`, main's three states (no recorded red run: round 2 did not compile such a condition, and `before` holds only what compiles) | done |
| 5 the form is asked, never the JSON or a name: R1, R2, R3, R9 | `r1`, `r2`, `r3`, `r9`; the probes `judge_att.rs`, `judge_rep.rs`; referee (before `r1 r2 r3`) | done |
| 6 H4 update | `h4_*`, `q2` 16–19 (before `h4_*`) | done |
| from B | rule reads what it names `g1`; `given_for` + `advice` `g2`; update gives a draft `h4_an_update_of_a_form_gives_a_draft`; `sweep`, `revoke` `g3`; cases per form `g4`; one address walked once `g5` | done |

**R4, plainly:** without `given_for`, whoever may edit a node can write another address beside a kept secret, and the secret goes there. The type cannot know which text is the address. `advice()` names every secret beside a component or a field called url, host, address, endpoint, server, domain, origin, proxy; a field with another name is not named, and nothing blocks.

**Found while repairing, not asked for** (`y3`, `y4`, `r9` and the grafts `g1`–`g5` have a green test now but *no recorded red run* on round 2; the others are in `before`): two rules with one word in a record: the document kept only the second (`before: a_document_forgets_…`; now `ordered#2`); a secret could become "any JSON" (`r2`); a field that left an arm was silent (`y1`); a rename under `ordered` was a false alarm (`y2`); a type in `defs` was not compared below its first use (`y3`); a rule could not name a field with another key (`y4`); an enum asked in two arms could not be released at all (found by `q1`, loud).

**The referee** (`python3 referee/fresh.py 2500 31337 24680`, seeds also 880011, 990022, 770033) is the judges' generator and their independent verdict. I extended it: `""`, open values with `null`, updates, rules over conditional fields with a computed decider. One rule of it I changed, and a judge should look at that: *a required record that is left out counts as the empty record*, so its own fields say what is missing. Main says `required` there.

## 7. The three questions
**q1**: `cargo test -p app --test q1 -- --nocapture`. `core.datetime` with `format` asked in one more operation, the offset moved from `format` to `parse`, `amount` renamed to `count`, `unit` with another default; 200 stored nodes, 62 with expressions (a third was meant to; some drew none).
| | |
|---|---|
| lines the author writes | 9 new or changed (3 are marks), 5 old lines go; form 45 → 49 lines |
| named by rustc if forgotten | 2 of 4: the rename, the move. Not by rustc: the default and `format` in one more operation; the upgrade of each document reports them |
| the same run as before | 175 |
| another run, and a `Change` says so at the address | 25 (the offset no longer applies) |
| another run in silence / a value gone in silence | **0 / 0** |
| way back | untouched nodes open in the old build: 200. Saved by the new build: **200 of 200 refused** by the old one, loudly, 0 misread, nothing lost. **There is no way back** |

**q2**: `cargo test -p app --test q2 -- --nocapture`. **S 39, D 4, W 0, I 5.** The mark is computed by comparing with main's answer; main's answers are written in the test by hand (from `attack-main.md` and main's tests, in this crate's codes), so they are to be checked too.
D: 31 an absent list is an answer (`items = 1..` if not); 32 `null` is a JSON value; 33 what does not apply goes aside whatever its kind; 36 old and new name together are an error. I: 12 a message for one use of a rule; 27 own values beside options; 37 `emit_as`; 40 "must be an expression"; 42 transformers. One more difference that is no row: a field *with a default* keeps `""` as typed, main says required.
Hostile documents: 29: 21 refused at their address, 2 by the reader, 6 right, 0 panics, 0 secrets shown.

**q3**: `sh q3.sh` (about two minutes).
| A stranger adds | Files | rustc | Silent |
|---|---|---|---|
| a base kind that hides a secret | 6, then 7 | 10 × E0004 in 6 files | 0 silent. 2 places that rustc does not name (reading a document; `fits`), both loud: "nobody here knows the kind", "sealed is not sealed" |
| from another crate, a rule that can wait | 1 | E0063 if a law is left out | 0: it waits, `later()` says so, it is judged at the run and may answer early |

| 300 structs of 8 fields, debug, leaf crate, 3 runs | time | binary, stripped |
|---|---|---|
| serde alone | 1.6–1.9 s (first run 11.3 s, a cold disk) | 5.7 MB |
| forms | 1.2–1.7 s | 2.6 MB |
| forms, two released editions each | 5.4–6.1 s | 2.6 MB |

Committed for those 300 forms: one `forms.lock`, 170 559 bytes, 6 899 lines. About 7 ms for each form and edition, and it grows with every edition that is kept: 300 forms with ten editions would be some 20 s in one crate (*reckoned, not run*). The binaries are not the same program, so the size says only that the table is no burden.

## 8. What is missing, and what will never be
**Missing now:** the way back (q1); a row of q2 with I; two *row types* of one crate with one name need `#[form(name = ..)]` as soon as one is in the lock (I walked into it in `six.rs`); in an update form the type inside `Patch` cannot change with a mark; an update cannot decide a rule that reads a kept answer, it waits until `over`; a group renamed together with its rule needs two marks; an old document that used an alias (`also`) is reported as `Left` by the upgrade, not carried over; no TypeScript client was run against `vectors.json`; the digest is FNV and the ids come from the hasher of the standard library: placeholders for SHA-256 and a real source of randomness.
**Never:** a check that changes a value; a condition over a secret other than "is it given"; a rule that calls a service; a rule in free Rust code that the editor can run; a guess when two readings are possible; certainty that a text is an address (R4); that a text which another node *outputs* is not empty (`fits` does not warn of it).
**Price:** 9.2k lines core and 1.7k lines macro after rustfmt (`crates/schema/src` of main has 31.0k with its tests; no fair comparison, it does more). `history.rs` and `walk.rs` are 1.8k and 1.9k: the two files somebody must understand. An error in a const check is one at a time for each field and calls itself "evaluation panicked".

## 9. The way from main, in pull requests
Not tried on main; read from its code. Main is green after each.
| PR | What it does | Deleted that day | Better that day |
|---|---|---|---|
| 1 | `form` beside `nebula-schema`; a function `Property → Shape`; all fixtures run through both walks, differences listed | nothing | the list of places where main disagrees with itself |
| 2 | JSON Schema and the editor document come from `Shape`; the editor reads both versions for one release | `json_schema.rs` (1017), `form.rs` (1207), `export_budget.rs` (476) | a schema says what it cannot say |
| 3 | `fits` and `covers` behind `plugin/{plan,succession}.rs` | `compat/` (993) | a changed output names the nodes that break |
| 4 | `forms.lock` with release 1 of every form as it is; `NodeParameters` gets `form` and `release` (absent = 1) | nothing | a renamed field without a mark no longer builds |
| 5 | `#[form]` beside `derive(Schema)`; forms move one crate at a time, `plugin-core` first | the `derive` uses and `Option` + `unwrap_or` of that crate | `core.datetime` gets an enum instead of optional fields |
| 6 | the walk replaces preparation and validation; limits call `nebula-validator` | `validated/{validation,preparation,scalar}.rs` (1846), `lint/` (~2.8k) | all mistakes at once also while something waits; `""` and `null` have one meaning |
| 7 | the vault; stored secrets get an id and a place when a document is next saved | `validated/disclosure.rs` (259), later `commitment.rs` | a kept secret does not open elsewhere |
| 8 | `#[was]` for `ParameterStep` | `workflow/src/upgrade.rs` (716), most of `action/src/upgrade.rs` (578) | the form and its past stand in one place |
| 9 | loaders: main's registry keeps cache and budgets and calls `Loads` | `source_request.rs` (575) | rustc checks what a loader needs |
| 10 | clean up | `Property`, `field.rs` (1940), the old derive | one model |

Before PR 5 the owner must have said yes to H1 and H2, because both change what old nodes may contain; `literal` keeps main's present meaning (data passes), so nothing stops on the day.

## 10. #1299 `Property::Use`, and `Component`
#1299 added the kind "a saved component" and touched 52 files, 24 of them sources of the schema, because every projection is a walk of its own. Here the same kind is `Shape::Use(key)`, one arm in the same table, and q3 measures the like: 6–7 files, 10 of the places named by rustc. `Use<C: Component>` stays what the author writes; `Component::KEY` is its only demand on this crate, and `Opens` adds the live client for loaders. The stored spelling is a `Source::Use { path, id, of }` beside the data, so an id never looks like a text, an expression can never produce a component (`q2`, hostile "result: a use"), and a component of another type is refused at its address. What the component *is*, who may use it and how it is opened stays in `nebula-resource` and `nebula-credential`: the form knows a key and an id, nothing more. PR 1 maps `Property::Use` one to one.
