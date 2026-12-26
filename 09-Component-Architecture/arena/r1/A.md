# A — Connection with methods

Code: `prototypes/A` (std only, real proc macros on `proc_macro` alone, 19 tests, 13 author mistakes with their real compiler output in
`mistakes/errors/`). Every block below marked **[c]** is copied from there and compiled; **[s]** is a sketch that was not compiled.

## 0. The judge's question

**What exactly is `&self`?** It is `&On<Github>`: a *line* to somebody's connection, lent for one call. It holds three private things: the live cell of the connection, its
stored id, and the ledger of this call. It has no `Deref`, no `Clone` and no client that a verb could reach. A verb can do two things with it:

- `self.read(request)`: as often as it likes;
- `self.send(step, request)`: one write, which **uses up** a `Step`.

A `Step<E>` is the right to write once. It is an *argument of the method*, so it has a name, stands in the catalog before any run, and is moved when it is used. `send` commits a row
`(call, step name)` "maybe" together with the printed request, and only then hands the request to the wire. This is all of it, in a crate that owns neither `Github` nor `On` **[c]**:

```rust
use nb_sdk::*; use plug_github::{Github, Issue}; use plug_http::post;

#[verbs]
impl Triage for On<Github> {
    /// Opens an issue, labels it and gives it to people.
    #[verb("open_triaged", "Open a triaged issue")]
    async fn open_triaged(&self, repo: String, title: String, labels: Vec<String>, people: Vec<String>,
        issue: Step<Write>, label: Step<Again>, assign: Step<Again>) -> Result<Issue>
    {
        let made: Issue = self.send(issue, post(format!("/repos/{repo}/issues")).json(Json::map([("title", title.write())]))).await?.json()?;
        let at = format!("/repos/{repo}/issues/{}", made.number);
        self.send(label, post(format!("{at}/labels")).json(labels.write())).await?;
        self.send(assign, post(format!("{at}/assignees")).json(people.write())).await?;
        Ok(made)
    }
}
```

There is **no second spelling for foreign crates** (the weakness author.md admitted): `#[verbs] impl Name for On<C>` emits `trait Name`, so the orphan rule is satisfied in any crate,
and the owner of `Github` writes exactly the same.

**The crash after the second call.** The process dies, a new one drives the call again, the body runs from the top. Test `crash_after_the_second_call`:

| Where it died | What the ledger says | What is sent after the restart | Requests at GitHub in total |
|---|---|---|---|
| after the answer of `label` was stored | issue done, label done | only `assign`; the other two are answered from their rows | 1 + 1 + 1 |
| after `label` was sent, before its answer was stored | issue done, label **maybe** | `label` again (`Again`: a repeat changes nothing), then `assign` | 1 + 2 + 1 |
| after `issue` was sent, before its answer was stored | issue **maybe** | nothing, however often it is started; a person decides (`Write`) | 1 + 0 + 0 |

**A new build arrives in between** (test `a_new_build_arrives_between_two_calls`). A step `milestone` was added between the old ones: works, because rows have names and not positions.
`label` was renamed: the card of the new build has no such step, so the engine stops *before anything is sent*. The unit that is run again is one short method, never a wait: a verb
cannot sleep, because every wait is a return type (§1). So no code is replaced under a run that sleeps for a week.

**Why no request can miss the ledger.**
1. A socket exists only inside a `Wire` (http, postgres, one per vendor SDK: about a dozen crates). `Wire::open` and `Wire::send` take a `&Pass`; its field is private and no function returns one.
2. A login opens only with a `&Pass` too: `On<dyn SignHttp>` in a verb can be held and cannot be used. So a second client would have no account.
3. The compiler counts the writes: a second write needs a second step, a loop needs `Steps<E>` with a key per item.

| The author tries | Real answer of the compiler (`mistakes/errors`) |
|---|---|
| two writes with one step; a write in a loop | `E0382 use of moved value: issue` / `value moved here, in previous iteration of loop` |
| a POST passed to `read` | `E0308 expected HttpRead, found HttpWrite` |
| `self.cell.now().client` | `E0616 field cell of struct On is private` |
| makes a `Pass` to open the login | `E0423 constructor is not visible here due to private fields` |
| takes `&self` along into a spawned task | `E0521 borrowed data escapes outside of method` |

**The exact size of the claim.** (a) Whoever writes a *wire* is trusted; a foreign wire is visible in the catalog, and a server can refuse unknown ones. (b) Plugins are native code: a crate can still
open its own socket with its own library, but without any account of the tenant. That is a `deny.toml` line (`reqwest`, `sqlx`, `tokio/net` only in wire crates), not a type. (c) A *second* connection
is an owned argument (`into: On<Postgres>`) and can be carried into a background task; that compiles. Its request then finds a closed call and is refused unsent (test `a_request_after_the_call_is_refused`).

The way out of the single-ledger-row hole is not new machinery. Main 0.47.0 already has it for one operation (`Operation<R>` is serialisable intent, `crates/resource/src/call/mod.rs:443`; the facade "has no `Deref`").
What is new is the **name**: today a unit is found by its position (`unit/v1/#000001`), most rules of `effect_driver/journal.rs` (4,215 lines) guard positions, and an effect added in the middle is a mismatch.

## 1. The core contract

**One rule for everything: a component is a function. Each argument has a type that says what it is, and the return type says what the component is.**

| Argument | Means | Stored in |
|---|---|---|
| any `Form` type | a field of the form, named like the argument | `args.data` + `args.sources` |
| `&self` = `On<C>`, more `On<T>`, `Option<On<T>>` | a need: a connection, a secret, or an ability `On<dyn SignHttp>` | `with` |
| `#[derive(Uses)]` enum or struct | a choice between needs, or a group; a variant may have data of its own | `with`, as `{is, with, args}` |
| `Step<Once \| Again \| Write>`, `Steps<..>` | the right to one write, or to one per key | nothing; it is on the card |
| `Act<I, O>`, `Tools` | calls that somebody else filled in, with holes | `with`, as calls |
| `Since<M>`, `AnswerAt<F>`, `Door` | what was left last time; where an answer or a letter arrives | engine rows |

| Hands back | Kind | | Hands back | Kind |
|---|---|---|---|---|
| a `Form` | value | | `Turn<S, T>` | "do these, then call me again": agents, fan-out, several phases |
| `Page<T, M>` | paged read | | `Hook<H>` | webhook; needs `Hears + Ends` |
| `Feed<E, M>` | poll trigger | | `Open<C>` | scope: a pinned connection for other nodes |
| `Ticket<J>` | long job; needs `Job + Ends` | | `Pick<P>` | ports: if, switch |
| `Question<F>` | person or callback, answer typed | | a wire's `Target` / `Leased<S>` | a **connection** / a **credential** |

`Page`, `Feed`, `Question` and `Turn::Ask` have private fields: they are made only *from* the matching argument (`since.feed(..)`, `answer.asked()`), so a mark of another type or a question without an address does not compile.

```rust
// nebula-component (Core) ──────────────────────────────────────────────────────────────────────  [c]
pub trait Wire: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    type Target: Target<Wire = Self>;  type Client: Send + Sync + 'static;     // where and as whom; the pool, never seen outside
    type Read: Ask;  type Write: Ask;  type Keyed: Ask;                        // Keyed: a write that says where the once-key goes
    type Answer: Form;
    fn open(to: Self::Target, pass: &Pass) -> impl Future<Output = Result<Self::Client>> + Send;
    fn send(client: &Self::Client, ask: Out<Self>, pass: &Pass) -> impl Future<Output = Result<Self::Answer, Miss>> + Send;
    const OFFERS: &'static [Ability<Self::Client>] = &[];                      // an SSH session offers `dyn Dial`
}
pub enum Miss { NotSent(String), Refused(String), Unknown(String) }            // the classes of today's OperationError
pub trait Connection: Sized + Send + Sync + 'static { const META: Meta; const ARGS: &'static [Named]; type Wire: Wire;
    fn reach(args: &mut Args) -> Result<<Self::Wire as Wire>::Target>; }       // pure: no I/O, no client
pub trait Credential: 'static { const META: Meta; const ARGS: &'static [Named]; type Secret: Secret;
    fn issue(args: Args) -> BoxFut<'static, Result<Leased<Self::Secret>>>; }
pub trait Verb: 'static { const ID: VerbId; const CARD: Card; fn call(args: Args) -> BoxFut<'static, Result<Settled>>; }

pub trait Arg: Sized + Send { const SPEC: Spec; fn take(from: &mut Args, name: &'static str) -> Result<Self>; }
pub trait Reply: Send + 'static { type Gives: Form; const KIND: Kind; fn settle(self) -> Settled; }
pub trait Reach: Send + Sync + 'static { const KEY: &'static str; type Live: ?Sized + Send + Sync + 'static; }   // every Connection; every Secret; `dyn SignHttp`
pub struct On<T: Reach + ?Sized> { cell: Arc<Cell<T::Live>>, id: String, cx: Arc<CallCx> }                       // all private
pub trait Effect { const CLASS: Class; type Ask<W: Wire>: Ask; .. }            // Write → W::Write, Again → W::Write, Once → W::Keyed
impl<C: Connection> On<C> {
    pub async fn read(&self, ask: <C::Wire as Wire>::Read) -> Result<..>;
    pub async fn send<E: Effect>(&self, step: Step<E>, ask: E::Ask<C::Wire>) -> Result<..>;
}
pub trait Ends: Form { type On: Connection; fn end(&self, on: &On<Self::On>, end: Step<Again>) -> ..; }          // graft from D: the book of open things
pub trait Job: Ends { type Gives: Form; fn check(&self, on: &On<Self::On>) -> ..Progress<Self::Gives>; }
```

Layers. The contract goes to `nebula-component` (Core), because a credential (Core) may stand on a connection. `nebula-resource` (Business) keeps the runtime: pools, limits, recovery, address policy, admission per attempt.
`nebula-schema` keeps `Form` (today's `Schema` + serde). `nebula-engine` implements the port `Host` (ledger, registry, nested calls) and one driver per kind. `nebula-sdk` re-exports all but `Host` and `CallCx`; a plugin that depends on
the inner crate is stopped by the layer list, as today. The short names `Meta`, `Card` stand for `Metadata` (authored) and `*Definition` (admitted).
`KEY` is written once, in the attribute, and becomes an associated const.

### What the macros emit, in full, for the foreign verb **[c]**, from `-Zunpretty=expanded`

```rust
pub trait Triage { const VERBS: &'static [Entry];  fn open_triaged(&self, repo: String, /* same list */) -> impl Future<Output = Result<Issue>> + Send; }
impl Triage for On<Github> { const VERBS: &'static [Entry] = &[verb::<open_triaged>()];  async fn open_triaged(&self, ..) -> Result<Issue> { /* untouched */ } }
pub struct open_triaged {}
impl Verb for open_triaged {
    const ID: VerbId = VerbId { key: <Self as Verb>::CARD.meta.key, on: <On<Github> as Receiver>::KEY };
    const CARD: Card = Card {
        meta: Meta { key: "open_triaged", name: "Open a triaged issue", doc: "Opens an issue, ..", version: 1, upgrades: Upgrades::none },
        args: &[ Named { name: "on",    spec: <On<Github> as Arg>::SPEC,   options: None },
                 Named { name: "repo",  spec: <String as Arg>::SPEC,       options: None },  /* title, labels, people */
                 Named { name: "issue", spec: <Step<Write> as Arg>::SPEC,  options: None },  /* label, assign */ ],
        gives: &<<<Result<Issue> as Outcome>::Ok as Reply>::Gives as Form>::SHAPE,
        kind: <<Result<Issue> as Outcome>::Ok as Reply>::KIND };
    fn call(mut __args: Args) -> BoxFut<'static, Result<Settled>> { Box::pin(async move {
        let __on = <On<Github> as Arg>::take(&mut __args, "on")?;
        let repo = <String as Arg>::take(&mut __args, "repo")?;  /* .. one line per argument .. */
        Ok(Reply::settle(<On<Github> as Triage>::open_triaged(&__on, repo, title, labels, people, issue, label, assign).await?)) }) }
}
```

The macro never looks inside a type: `SPEC` and `KIND` are decided by traits, so an alias works, and an error points at the author's own type
(`Result<Ticket<Export>>` → "a verb cannot hand back `Ticket<Export>` … not a kind of result … `Ends`"). `CARD` is a const: the catalog needs no instance. `verb::<V>()` runs a `const` law: a dropdown that asks a
connection the verb does not have, or two `Since`, fail in `cargo check`. `#[connection] fn Github(..) -> Result<HttpTarget>` emits `struct Github; impl Connection` with the same `ARGS`; `#[credential]` the same with `issue`;
`derive(Uses)` emits `impl Arg` with one arm per variant; `derive(Secret)` emits `Reach` and one `Gives<dyn SignHttp>` per listed ability.

## 2. The rows of the trial, with code

```rust
// N1 [c]  no connection, no `&self`: the same macro on a free function
#[verb("set", "Set fields")]
pub fn set(input: Json, fields: Json) -> Result<Json> { /* merge two maps */ }

// N2, S6 [c]
#[verbs]
impl Queries for On<Postgres> {
    /// Reads rows with one SQL statement.
    #[verb("query", "Query PostgreSQL", version = 2, upgrades = query_from)]
    async fn query(&self, sql: String, parameters: Option<Vec<Json>>) -> Result<Vec<Json>> { Ok(self.read(select(sql, parameters.unwrap_or_default())).await?.rows) }
    /// The tables of a schema: a dropdown, a node and a tool.
    #[verb("tables", "List tables")]
    async fn tables(&self, schema: Option<String>) -> Result<Vec<Choice>> { .. }
    // S2: two databases of one type are two names. S6: the loader is a verb of the same connection; its arguments are filled from fields of the same name.
    #[verb("copy_table", "Copy a table", version = 2, upgrades = copy_from)]
    async fn copy_table(&self, schema: Option<String>, #[options(tables)] table: String, into: On<Postgres>, write: Step<Again>) -> Result<u64> { .. }
}

// N3 [c]  `Step<Once>` takes only a request that says where the key goes. The author never sees the key.
async fn charge(&self, cents: u64, card: String, pay: Step<Once>) -> Result<Charge> {
    let ask = post("/v1/charges").json(Json::map([("amount", cents.write()), ("source", card.write())]));
    self.send(pay, ask.once_in("Idempotency-Key")).await?.json()
}

// N5 [c]  a fan-out is a plugin function over any call; 500 items, 3 fail, the rest is not lost
#[verb("each", "For each")]
pub fn each(items: Vec<Json>, at_once: u32, max_failed: Option<u32>, act: Tools, since: Since<u32>) -> Result<Turn<u32, Vec<Got>>> {
    let (asked, next) = since.into_mark();
    if asked.is_none() { /* one Wish per item */ return Ok(next.ask(n, wishes, at_once)) }
    let failed = act.got().iter().filter(|g| g.failed.is_some()).count() as u32;
    if max_failed.is_some_and(|m| failed > m) { return Err(Fault::new(Why::Refused, format!("{failed} items failed"))) }
    Ok(Turn::Done(act.got().to_vec()))
}

// N6 [c]
async fn run_notebook(&self, notebook: String, start: Step<Once>) -> Result<Ticket<SparkRun>> {
    Ok(Ticket(self.send(start, post("/jobs/runs/submit").json(..).once_in("idempotency_token")).await?.json()?))
}
impl Ends for SparkRun { type On = Databricks;
    async fn end(&self, on: &On<Databricks>, end: Step<Again>) -> Result<()> { on.send(end, post("/jobs/runs/cancel").json(self.write())).await.map(drop) } }
impl Job for SparkRun { type Gives = Json;
    async fn check(&self, on: &On<Databricks>) -> Result<Progress<Json>> { /* on.read(..) → Going { again_in } | Ended(v) | Died(why) */ } }

// N9 [c]
async fn ask_approval(&self, channel: String, text: String, tell: Step<Again>, answer: AnswerAt<Decision>) -> Result<Question<Decision>> {
    self.send(tell, post("/chat.postMessage").json(/* .. */ answer.url() /* .. */)).await?;
    Ok(answer.asked())                                       // the only way to make a Question<Decision>
}

// N13 [c]  the agent is a verb of a plugin, not a block of the engine
#[verb("agent", "Agent")]
pub async fn agent(goal: String, max_turns: u32, model: Act<Asked, Said>, tools: Tools, since: Since<Talk>) -> Result<Turn<Talk, String>> {
    let (talk, next) = since.into_mark();
    let mut talk = talk.unwrap_or(Talk { turns: 0, lines: vec![format!("goal: {goal}")] });
    for got in tools.got() { talk.lines.push(/* tool -> answer or failure */); }
    if talk.turns == max_turns { return Err(Fault::wrong("the agent used all its turns")) }
    talk.turns += 1;
    let said = model.run(Asked { talk: talk.lines.clone(), tools: tools.cards()? }).await?;      // any verb that turns Asked into Said (P10)
    if said.wishes.is_empty() { return Ok(Turn::Done(said.text)) }
    Ok(next.ask(talk, said.wishes, 4))                       // state and wishes are one commit; the engine runs the tools
}

// N15 [c]
async fn new_mail(&self, label: Option<String>, since: Since<u64>) -> Result<Feed<Mail, u64>> {
    let ask = get("/history").query("since", since.mark().copied().unwrap_or(0)).query("label", label.unwrap_or_else(|| "INBOX".into()));
    let news: History = self.read(ask).await?.json()?;
    Ok(since.feed(news.mails, news.at))                      // needs `Mail: Event`, whose `once()` is the dedupe key
}

// N16 [c]  written here by a foreign crate; `hear` is pure
async fn on_push(&self, repo: String, add: Step<Write>, door: Door) -> Result<Hook<RepoHook>> { .. Ok(Hook(RepoHook { repo, id: made.id })) }
impl Ends for RepoHook { /* DELETE /repos/{repo}/hooks/{id} */ }
impl Hears for RepoHook { type Event = Push;
    fn hear(&self, letter: &Letter) -> Result<Heard<Push>> { /* not signed → refused; ping → Nothing or Say(challenge); push → Events */ } }

// N18 [c]  the scope hands back the same connection, pinned: all verbs of Postgres, foreign ones too, work inside it unchanged
async fn transaction(&self) -> Result<Open<Postgres>> { self.begin().await }            // exists only if the wire is `Sessions`

// R2 [c]  eight optional slots and `takes_one_credential()` become one enum
#[derive(Uses)] pub enum SignIn { Public, Signed(On<dyn SignHttp>), Key { by: On<ApiKey>, header: Option<String> } }
/// Any HTTP API: its address and its account.
#[connection("http.api", "HTTP API", version = 2, upgrades = api_from)]
pub fn HttpApi(base_url: String, sign_in: SignIn) -> Result<HttpTarget> {
    let to = HttpTarget::to(base_url)?;
    Ok(match sign_in { SignIn::Public => to, SignIn::Signed(by) => to.signed(by), SignIn::Key { by, header } => to.keyed(by, header.unwrap_or_else(|| "X-API-Key".into())) })
}
// S3 [c]  a crate that knows only the ability: works in http.api at once
#[derive(Secret)] #[secret("linear.key", dyn SignHttp)] pub struct LinearKey { key: Sealed }
impl SignHttp for LinearKey { fn sign(&self, _host: &str, h: &mut Headers, pass: &Pass) -> Result<()> { h.set("Authorization", self.key.open(pass).to_owned()); Ok(()) } }
#[credential("linear.key", "Linear key")] pub fn Linear(key: Sealed) -> Result<Leased<LinearKey>> { Ok(Leased::for_good(LinearKey { key })) }

// R1, R3 [c]  a connection through a connection; any crate can bring another tunnel that offers `dyn Dial`
#[connection("postgres.database", "PostgreSQL")]
pub fn Postgres(host: String, database: String, login: On<BasicAuth>, via: Option<On<dyn Dial>>) -> Result<PgTarget> { .. }

// C2 [c]  a credential that stands on a connection that stands on a credential
#[credential("aws.role", "AWS role")]
pub async fn AwsRole(role_arn: String, base: On<Sts>, assume: Step<Again>) -> Result<Leased<AwsSession>> {
    let got: Assumed = base.send(assume, post("/assume").json(..)).await?.json()?;
    Ok(Leased::until(got.until, AwsSession { token: got.token }))
}

// S13 [c]  a need inside a union variant, next to the data of that variant
#[derive(Uses)] pub enum Sink { Table { db: On<Postgres>, table: String }, Sheet { account: On<Sheets>, sheet: String }, Nowhere }
#[verb("load", "Load rows")]
pub async fn load(rows: Vec<Json>, into: Sink, put_rows: Step<Again>) -> Result<u32> { match into { Sink::Table { db, table } => { db.send(put_rows, ..).await?; } .. } .. }
```

**What the merge had lost, taken back.** Foreign verbs: §0. Agent as a verb: N13; in the test it is also a tool of another agent, and a vendor with its own loop hands back a `Ticket` or its own `Turn`. Pure nodes: `#[verb] fn`. One secret, two services: the
credential is a row of its own; one `core.basic` signs `http.api`, opens the SSH tunnel and logs in to two databases in the same test. Two databases: `into: On<Postgres>`. Union variant: `Sink`. There are **no blocks** in the document (durability #2 had eleven);
the only new thing is that a call may contain calls.

| Row | Said as | Fit |
|---|---|---|
| N4 | `list_issues(&self, repo, since: Since<u32>) -> Page<Issue, u32>`; checkpoint per page **[c]** | good |
| N7 | `if`, `switch`: `Pick<P>` with the ports in the type **[c]**; for-each: `each` **[c]**; while: `Turn` over one `Act` **[s]**; merge: a join rule of the graph, as today | a loop over several nodes needs a sub-workflow |
| N8 | `delay(until) -> Sleep`, one more kind, engine timer **[s]** | plain; no connection, the idea adds nothing |
| N10 | `Question<Body>`; the address is public instead of a person's inbox **[s]**, same driver as N9 | good |
| N11 | `Act<I, O>` whose stored call is `{"workflow": id}`; same type check as for a verb **[s]** | good |
| N12 | an argument `Tokens<String>` and `self.stream(step, ask, …)`; the final value is an ordinary result **[s]**; the runtime has it (`call/stream.rs`) | good |
| N14 | a pure verb handing back a `Feed` plus the time of the next look **[s]** | works, reads oddly |
| N17 | `Live<L>`: the wire owns the loop (`trait Follows: Wire { follow, ack }`), the engine acks after the runs are committed **[s]** | **the weakest row**: one more wire trait, and one ledger row for a whole session |
| R1 | the wire owns the pool; the runtime of today (`Pooled`) stays under it; the prototype has only a stub | good |
| C1 | `github.oauth2 -> Leased<Token>`; the browser dance is a `Question` that the credential flow asks **[s]** | today's flow code stays |

## 3. What is stored

One record for everything: `v`, `with` (needs), `args` (`data` + `sources` by address, #1256 unchanged). An id is never in `data`, and `data` is never searched for references.

```json
{"id": "triage", "verb": "triage/open_triaged", "v": 1, "with": {"on": {"res": "res_gh"}},
 "args": {"data": {"repo": "acme/app", "title": null, "labels": ["bug"], "people": ["ann"]}, "sources": [{"at": "/title", "node": "hook", "take": "/body/title"}]}}

{"id": "inbox", "verb": "more/new_mail", "v": 1, "with": {"on": {"res": "res_box"}}, "args": {"data": {"label": "INBOX"}}, "every": "1m"}

{"id": "res_crm", "kind": "http.api", "v": 2, "args": {"data": {"base_url": "https://api.acme.io"}},
 "with": {"sign_in": {"is": "key", "with": {"by": {"cred": "cred_acme"}}, "args": {"data": {"header": "X-Acme"}}}}}

{"id": "cred_role", "kind": "aws.role", "v": 1, "with": {"base": {"res": "res_sts"}}, "args": {"data": {"role_arn": "arn:x"}}}      // sealed fields live in the encrypted column

{"id": "agent", "verb": "more/agent", "v": 1, "args": {"data": {"goal": "Who owns it?", "max_turns": 5}}, "with": {
  "model": {"call": {"verb": "more/chat", "v": 1, "with": {"on": {"res": "res_llm"}},
            "args": {"data": {"model": "gpt"}, "sources": [{"at": "/talk", "hole": "talk"}, {"at": "/tools", "hole": "tools"}]}}},
  "tools": [{"as": "tables", "call": {"verb": "more/tables", "v": 1, "with": {"on": {"res": "res_shop"}}, "args": {"data": {}, "sources": [{"at": "/schema", "hole": "schema"}]}}},
            {"as": "retrain", "approve": "role:ops", "call": {"verb": "more/run_notebook", "v": 1, "with": {"on": {"res": "res_dbx"}}, "args": {"data": {"notebook": "/etl"}}}}]}}
```

Engine rows: ledger `(run/triage, label) → {on, wire, class, request, maybe | done(answer) | refused}`; the book `run/job → {"run_id": 8841}`; a turn `{n, state, wishes}`; a trigger `{mark, tick}`.
Because a row of a list is a whole call and a variant has its own `args`, every address is local: a new tool in front of the others changes no line about them.
**Rows computed at run time** (S13): data may choose among pinned calls *by name* (`Wish.tool`), never by id. "A thousand tenants' databases from a table" is therefore not possible; that is wanted.

### S5: one upgrade for all records (test `upgrades`)

```rust
fn copy_from() -> Upgrades { Upgrades::none().from(1).value("/name", "/table").need("target", "into") }                  // node or trigger: a parameter and a need [c]
fn api_from()  -> Upgrades { Upgrades::none().from(1).value("/url", "/base_url")                                         // resource: one login, several alternatives [c]
    .into("bearer", "sign_in", "signed").into("basic", "sign_in", "signed").into("api_key", "sign_in", "key").value_into("/api_key_header", "sign_in", "/header") }
```

A step moves the value *and* every `sources` address below it. The header name stays in the record of the resource, because a variant can hold data (editor.md B lost it here). A credential and a trigger have the same record and go through the same function.
In an agent each tool is upgraded by the steps of its own verb, holes included; the agent's own version does not move. A missing step ("no way from version 1") is refused at activation, not at run time.

## 4. The scenarios

| | Solved by | Checked |
|---|---|---|
| S1 | `enum SignIn`: exactly one, no flag | compile (exhaustive `match`), activation |
| S2 | two named arguments of one type | compile; activation checks each id |
| S3 | the ability `dyn SignHttp`; `Thing::can` tells the catalog who fits, without an instance | compile (`E0277 AcmeKey: SignHttp is not satisfied`); test |
| S4 | new secret into the cells everybody holds, see §5 | test |
| S5 | one `Upgrades` for node, trigger, tool, resource, credential | activation, with a preview; test |
| S6 | `#[options(tables)]`: a verb of the same connection; opens the resource for somebody who fills in a form | compile: a loader of another connection fails in `cargo check` |
| S7 | a tool is a stored call with holes; the model sees names and shapes of holes only; anything else it fills is refused; the yes belongs to the exact call (from Solved Warrants) | test: a wish with `"on": "res_other"` is refused, the connection never shown |
| S8 | `missing(record)` walks card and record, tools and variants included, and returns the whole list; `used_by(id)` walks `with` | activation; delete; test |
| S9 | references exist only in `sources`, ids only in `with`; a webhook body with `{{ … }} $res:…` stays text | test |
| S10 | the row before the send, see §5 | test |
| S11 | export: ids in `with` become `{"needs": "postgres.database", "called": "Shop"}`; import asks once per id; secrets are in no record | activation; not built |
| S12 | a pure verb is a plain function; a verb on a line runs on the small engine with a fake server: that is how the 19 tests work | test |
| S13 | tools = list of calls; fan-out = `each` or named calls; variant = `derive(Uses)` | compile, activation; test |
| S14 | a new kind = a type that implements `Reply` and a driver in the engine; old plugins do not see it. It is an engine release, as today | compile |
| S15 | one future and one const card per verb, no factory, no instance. **Measured**: 1000 verbs on 100 connections in one crate, 4 cores: check 2.7 s, debug 26 s, release 59 s, 5.3 MB stripped, 2 ms to start | measured with stub JSON; real serde and HTTP will cost more |

## 5. Two walks

**S10, crash after the effect and before the commit** (`charge`, `Step<Once>`; test `a_card_is_charged_once`). 1. `send` prints the request without any secret and commits `(run/pay, pay) = maybe`. 2. The wire signs, puts the key `run/pay:pay` into the header and sends; the card is charged.
3. The process dies. 4. Another one takes the lease, finds no result for `run/pay`, opens the connections and runs the body from the top. 5. `send` finds "maybe". Is the request the same? If not: stop, nothing sent. If yes, the class decides:
`Once` → the same bytes with the same key (Stripe answers with the first charge); `Again` → sent again; `Write` → stop, a person says "it happened, this was the answer" or "it did not". 6. The row is settled, then the result of the call.
A body that swallows an unknown outcome does not get away: a call with a "maybe" row cannot finish. Honest price: a crash *between* the row and the first byte looks the same as one after it, so `Write` then asks a person for nothing.

**S4, rotation** (test `one_secret_two_services_and_a_rotation`). 1. `cred_one` is renewed; `issue` runs and gives a new secret. 2. The engine puts it into the cells of that credential: its own type and each ability it offers. 3. Nobody is reopened: the pool, the tunnel and
the HTTP client hold `On<…>` and not the secret, and only a wire can look inside, at the moment it signs or opens a physical connection. 4. A request on its way keeps the `Arc` it took. 5. The next request, the next physical connection and the tunnel use the new one. What must be closed because the old login was *revoked* stays today's decision of
`nebula-resource` (tainted row). Not in the prototype: today's pinning of slots per unit and the strict read.

## 6. Cost for the author

**To learn for everyday nodes (5):** a function with an attribute; plain arguments are the form; `On<_>`; `read` / `send`; `Step` with its three effects. **When needed (6):** `Since`; the return type of the kind you write, with its one trait; `Uses`; `Act` and `Tools`;
`Upgrades`; the `Plugin` const. **Once per protocol, for a dozen people:** `Wire`. Gone: 11 action traits, 7 handles, factories, slots, `ActionResult`, `dependencies()`, the determinism contract.

| Lines after `rustfmt` (width 120), with doc comments and forms, without `use` | here | main 0.47.0 |
|---|---:|---|
| N1 set fields | 9 | |
| N2 `postgres.query` | 8, plus 9 for the connection | 194 lines in `plugin-postgres/src/actions.rs` for `query` and `execute` together, plus the plugin file with 107 |
| N15 `gmail.new_mail` | 27 with three forms, plus 5 for the connection | |
| R2 `http.api` with three alternatives | 17, plus 9 for the upgrade | 319 lines in `plugin-http/src/api.rs` (real client included) |
| the judge's three calls | 29 | three `Operation` types and an action |

These are prototype lines: labels, placeholders and widgets of real forms come on top, as attributes on the arguments.

## 7. The way from 0.47.0

1. **component**: the contract of §1. **schema**: `OptionSource` by verb id. Nothing breaks yet.
2. **resource**: `On::send` over the existing unit and attempt runtime; `Provider` becomes `Wire` + `Connection`. **engine**: occurrence labels `step/v1/{name}` next to `unit/v1/#…`; the ledger key `(scope, execution, node, occurrence)` does not change.
3. **credential**: `issue` with needs, offers, rotation into cells; the sentence "a credential is a leaf" in `docs/INTEGRATION_MODEL.md` goes.
4. **workflow + storage**: one record `{verb | kind, v, with, args}` for nodes, triggers and resources, an index table of `with`; a migration folds `slot_bindings`, `credential_bindings` and `TriggerBinding.config` into it.
5. **plugin** compiler: one walk over card and record. **engine**: one driver per kind; a wait ends with the typed answer (today it goes to `Completed`, `frontier/heaps.rs:349`).
6. **plugin-http, -postgres, -services, -core** rewritten; then the **deletion**: the 11 traits and `ActionHandle`, `ActionResult`, all factories, `DeclaresDependencies`, `HasCredentialSlots`, `takes_one_credential`, `ActionKind::{Stream, Interactive, Resource}`,
   the string-keyed webhook factory, the positional rules of `journal.rs`. 7. **API and editor**: a call editor that nests.

Risk: steps 4 to 6 are one breaking release. Running executions must drain first, because an old positional row has no name. This is an expensive way, and I do not claim otherwise.

## 8. Compiled, not compiled, and what turned out false

**Compiled and tested:** the contract, all macros, three wires (http, postgres, ssh, with fake servers instead of sockets), 11 connections, 5 credentials, N1–N7 (without while and merge), N9, N13, N15, N16, N18, R1 as a stub, R2, R3, C2, S1–S10, S12, S13, 13 mistakes.
**Not compiled:** every line marked **[s]**, export and import (S11), leases and tenants, retry policy, timers, parallel `at_once` (the small engine runs wishes one after another), visibility conditions in forms, signature checks (`Letter.signed` is given), a hole inside a variant, `within` limits per tool (a counter over ledger rows, from Solved Warrants).

**False until a test said so:**
1. "Reads in a verb that writes are kept, so a second run sees the same." True for the body, wrong for `check`: a job then read "running" for ever. Now `check`, `end`, every page, every turn and every poll tick are calls of their own.
2. "The lent line cannot leave the call." True for `&self` only; see §0 (c).
3. "Errors point at the author's code." At first they pointed at `#[verbs]`; the macro now gives its words the place of the return type.

**Borrowed:** `Ends` and the book (D), the yes for the exact call and the host as a fact in `sign` (Solved Warrants; test `a_token_refuses_a_foreign_host`). Names in the ledger instead of positions are my own answer to the judge; the prototype of Named Stops goes further and stores the state as well.
`all_pages`, `watch` and `approve` over any verb (Rows and Facets) fit as wrappers over `Page` and are not claimed.

## 9. The three weakest points

1. **The body is run again after a crash.** Named steps, kept reads and the check of the request make that safe, not invisible: a clock or a random number in a request stops the run with "recorded with another request; nothing was sent" (test). It is a small determinism contract, for one short method, and the compiler does not see it.
   A `Step<Again>` that is really a `Write` is a lie nobody detects; it is the same attestation as `Effect::Idempotent` today.
2. **A wire is a gate with a dozen keepers.** A vendor SDK with 300 calls needs an enum of requests or a generic request type before anyone can write a verb. "Just give me the client" will be asked for, and has to be refused every time. N17 needs a further wire trait.
3. **Needs and data are two trees, and the document changes completely.** `Sink::Table` is stored as `{is, with, args}`, which a person reads less easily than B's one form; and visibility rules between a need and a field cross the border. The migration is one large release.
