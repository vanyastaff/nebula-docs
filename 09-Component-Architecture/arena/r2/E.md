# E, round 2 — a thin base, a trait per kind, needs in their own slots
Crate: `prototypes/E2` (14 crates, plugins depend on `sdk` only). `cargo test --offline`: **50 tests, 0 failures** (23 of round 1 in `trial.rs`, 26 new in `round2.rs`, 1 in `foreign/`).
25 deliberate faults put into the core were all caught; 15 mistakes an author can make do not compile. Marks: `test_name` = compiled and run · **[built]** = compiled only · **[paper]** = text only.

**The contract in five lines**
1. A component is a type with a `Kind`, a `Config` (the form a person fills), `Needs` (named slots for connections) and a `KEY`. Everything else belongs to one trait per kind.
2. What leaves the machine is an `Operation`: a form with a type that says what it does (`Read`, `RecordedRead`, `Idempotent`, `Write`). It can be a node by itself.
3. `send` ends in an answer, `NotSent`, `Refused` or `Unknown`. The answer is stored before anybody reads it.
4. `Fault::Bad` may become data (a failed item, a line for a model). `Fault::Stop` never does: the node stays open until the other side, a better build or a person settles it.
5. Kinds meet in one place: a node runs *members*, and a member is a whole node with its own rows, wait and end.

The one law, unchanged since round 1: **whatever carries authority or identity has a name that a person or an author wrote; nothing is found by where it stands.**

## 1. The core contract
```rust
pub trait Component: Sized + Send + Sync + 'static {
    type Kind: Kind; type Config: Form; type Needs: Needs; const KEY: &'static str;
    fn metadata() -> Metadata;  fn upgrades() -> Vec<Upgrade> { vec![] }
}
pub enum Fault { Bad(String), Stop(Stop) }
pub enum Stop { Unsettled { key, again: bool }, Unread { key, why }, Revoked(id), Held(why), Halted }   // the sdk shows it, authors pass it on with `?`

// needs: On<T> · Option<On<T>> · Many<T> (names a person gave) · Only<T> (one connection, its slot is called `on`)
// Pick<T> is a form field: the name of one member of a Many<T>. Plain text; it can choose only among what a person bound.

// ── resources ──
pub trait Resource: Component<Kind = kind::Resource> { type Live: Send + Sync + 'static;
    async fn open(c: &Self::Config, n: &Self::Needs, cx: &Inside) -> Result<Self::Live, Fault>;             // `Inside` = `Inside<does::Read>`: opening cannot write
    async fn rotated(live: &Self::Live, n: &Self::Needs, slot: &str) -> Result<Rotation, Fault> { Ok(Rotation::Replace) }
    async fn cut(live: &Self::Live) {}                                                                       // revoked: drop connections, also under running calls
    fn gives() -> Gives<Self::Live> { Gives::none() } }                                                      // abilities: .ability::<dyn Dial>(|live| live)
pub enum Miss { NotSent(String), Refused(String), Unknown(String) }                                          // `?` on any other error makes Unknown: the lazy way is the safe way
pub trait Operation<T: ?Sized + Callable>: Form { type Does: Does; type Output: Form; const KEY: &'static str;
    fn once_key(&self) -> Option<String> { None }                                                            // default: made from the place in the run; the tenant is always in front
    async fn send(&self, live: &T::Live, cx: &Inside<Self::Does>) -> Result<Json, Miss>;                      // the raw answer, stored as it came
    fn answer(raw: &Json) -> Result<Self::Output, Fault> { Self::Output::read(raw) } }                       // read afterwards; unreadable = Stop::Unread, the row stays
impl<T> Run<T> for On<T> { async fn run(&self, op) -> Result<Output, Fault>; async fn run_as(&self, name: &str, op) -> … }

// ── credentials ──
pub trait Credential: Component<Kind = kind::Credential> { type Live; type State: Form;
    async fn obtain(setup: &Self::Config, n: &Self::Needs) -> Result<Self::State, Fault>;
    fn live(state: &Self::State) -> Self::Live;  fn gives() -> Gives<Self::Live> { Gives::none() } }
pub trait SignIn: Credential {                                                                               // a person is needed once
    fn ask(setup: &Self::Config, back: &Back) -> String;                                                     // Back { url, state }: made by the engine, works once, for one row of one tenant
    async fn agreed(setup, needs, back: &Back, code: &str) -> Result<Self::State, Miss>;
    async fn renew(setup, needs, old: &Self::State) -> Result<Self::State, Miss>;                            // Refused = the row closes and waits for the person; else the old one stays
    fn until(state: &Self::State) -> Option<i64>; }

// ── nodes: one trait per kind ──
Operation  no extra trait: `Config = Self`, `Needs = Only<T>`; the request is the node
Call       { type Output; async fn run(form, needs, cx) }
Paged      { type Item, Cursor; const MAX_PAGES = 100; async fn page(form, needs, from: Option<Cursor>, cx) -> Page { items, next } }     // output { items, next }; at the limit `next` is set
Batch      { type One: a node with the same Needs; fn items(form) -> Vec<(String, One::Config)>; fn at_once(form) -> usize { 10 } }      // output Report { done, failed, unknown }
Job        { type Ticket, Output; submit; poll -> Progress::{Running { again_in }, Moved(Ticket), Done(O), Failed(String)}; cancel(ticket, needs) }
Wait       { type Event, Output; ask -> Asked::{Done(O), Wait(Until)}; woke(form, needs, Woken::{Event(E), TimedOut}, cx) -> O }         // Until::{In, Answer, Post, Child}
Choose     { type Port; fn choose(form) -> Vec<(Port, Json)> }
Repeat     { type State, Output; fn round(form, Option<State>, last: Vec<Fate>) -> Round::{Body { state, items, at_once }, End(O)} }
Agent      { type Turn, Output; begin; think -> Thought::{Answer(O), Use(Vec<ToolCall>)}; learn(turn, Vec<ToolResult>) }
Scope      { type Held, Lends; enter; lend; leave(End::{Commit, Undo}) }
Schedule { next } · Poll { type Event, Cursor; id; poll } · Hook { type Event, Registration; register; verify; receive; unregister } · Listen { open; next; ack }
pub enum Fate { Done { out }, Failed { why, did }, Unknown { key }, Cancelled { why } }

// ── not in the sdk: what every node kind is reduced to ──
pub enum Step { Done(Json), Failed(String), Ports(..), Again(Json), Sleep { state, until }, Members { state, asks: Vec<Ask>, at_once, unknown: bool } }
pub trait NodeKind<C: Component>: Kind { const ENDS: bool = false; fn output() -> Shape; fn step(form, bound, state, wake, cx) -> Result<Step, Fault>;
    fn cancel(bound, state) -> Result<(), Fault> {..}  fn reads(state) -> Result<(), Fault> {..}  /* + event, ports, one */ }
```
**Rules of the book** (one row per request: place in the run, step number, connection, operation, name; request; `Maybe | Done(raw) | Refused`)
1. The filled record of a node is stored before its first step. Later lives and cancel use it, never a new evaluation.
2. After `Maybe`, the *stored* request is sent again (`Idempotent`, same key) or a person is asked (`Write`). It is never rebuilt from code, so a clock in a request does no harm.
3. A new name beside an open row of the same step stops: a build that renamed an operation cannot send twice.
4. When the body ends, the book is asked. A swallowed `Stop` does not finish the node, and after a `Stop` nothing more is sent in that step.
5. Cancel = replay only. Known names give their recorded answers, a new name gives `Halted`. Children first, deepest first; then `Job::cancel`. It returns `{ ended, open }`: what nobody can end is named, not hidden.
6. Before a new build takes traffic, `held()` lists everything at rest that it cannot read.

**Tenant.** First part of every stored key and of every idempotency key. No author sees it, and no document can say it: a `Ref` has no field for it (`g_tenants_never_meet`).

## 2. What the macros emit
`#[component(Call, key = "…", name = "…", about = "…", config = F, needs = N, version = .., upgrades = ..)]` writes one `impl Component` of 9 lines and nothing else. With `on = Postgres` in place of `key/config/needs` it writes
`type Config = Self; type Needs = Only<Postgres>; const KEY = <Self as Operation<Postgres>>::KEY`. `form!` (in the product `#[derive(Form)]`): the struct plus `shape/read/write`. `needs!`: the struct plus `const SLOTS` and `take`.
No macro reads a function body, invents a name or hides a check; every example works without the attribute (+8 lines). `plugin-acme` is written that way.

## 3. The components
**N1, pure** — `n7_n8_n10_n14_n17_the_rest`
```rust
form! { pub struct SetForm { item: Json, set: Vec<Field> } }   form! { pub struct Field { name: String, value: Json } }
#[component(Call, key = "core.set_fields", name = "Set fields", about = "Sets fields", config = SetForm)] pub struct SetFields;
impl Call for SetFields { type Output = Json;
    async fn run(f: SetForm, _: &(), _: &Cx) -> Result<Json, Fault> { let mut item = f.item; for x in f.set { item.set(&format!("/{}", x.name), x.value); } Ok(item) } }
```
**N2, through a shared resource** — the whole node, operation included
```rust
form! { #[component(Operation, on = Postgres, name = "Query", about = "Reads rows")] pub struct Query { sql: String, args: Vec<Json> } }
impl Operation<Postgres> for Query { type Does = does::Read; type Output = Json; const KEY: &'static str = "postgres.query";
    async fn send(&self, db: &Pg, cx: &Inside) -> Result<Json, Miss> { let (host, line) = db.line(&self.sql)?; net::look(cx, host, line) } }
```
**N3, an effect with identity** — `s10_…`, `a_three_ends_without_an_answer`
```rust
form! { #[component(Operation, on = Service, name = "Charge a card", about = "Once per order")] pub struct Charge { order: i64, cents: i64 } }
impl Operation<Service> for Charge { type Does = does::Idempotent; type Output = String; const KEY: &'static str = "demo.charge";
    fn once_key(&self) -> Option<String> { Some(format!("order-{}", self.order)) }
    async fn send(&self, host: &String, cx: &Inside<does::Idempotent>) -> Result<Json, Miss> { net::call(cx, host, format!("charge {} key={}", self.cents, cx.once())) } }
```
**N6, a long job** — `n6_…`, `c_cancel_reaches_the_job_of_a_tool_…`. `Moved` lets a job write in parts: an upload is `submit` = open, `poll` = next part, `cancel` = abort (`c_an_upload_is_aborted_wherever_it_stops`).
```rust
impl Job for Spark { type Ticket = String; type Output = String;
    async fn submit(f: Submit, n: &Only<Service>, _: &Cx) -> Result<String, Fault> { n.on.run(f).await }
    async fn poll(job: &String, n: &Only<Service>, _: &Cx) -> Result<Progress<String, String>, Fault> { Ok(match n.on.run(Status { job: job.clone() }).await?.as_str() {
        "running" => Progress::Running { again_in: 30 }, "failed" => Progress::Failed("the job failed".into()), done => Progress::Done(done.into()) }) }
    async fn cancel(job: &String, n: &Only<Service>) -> Result<(), Fault> { n.on.run(Kill { job: job.clone() }).await } }
```
**N9, a person answers** — `n7_n9_…`. A call that only *sometimes* waits returns `Asked::Done` (`t_a_call_that_sometimes_waits`: a charge with 3-D Secure).
```rust
impl Wait for Approval { type Event = Decision; type Output = Decision;
    async fn ask(q: &Question, _: &(), _: &Cx) -> Result<Asked<Decision>, Fault> { Ok(Asked::Wait(Until::Answer { who: q.who.clone(), title: q.text.clone() })) }
    async fn woke(_: Question, _: &(), how: Woken<Decision>, _: &Cx) -> Result<Decision, Fault> { match how { Woken::Event(d) => Ok(d), Woken::TimedOut => Ok(Decision { yes: false, note: None }) } } }
```
**N13, an agent** — any node is a tool; the author of the agent sees names, texts and results, never a connection. One row of a tool that nobody can settle stops the agent; the model is not told. (`Prompt::of` and `calls` are shortened; the prototype parses a text protocol.)
```rust
impl Agent for Assistant { type Turn = Talk; type Output = String;
    fn begin(f: &Goal) -> Talk { Talk { lines: vec![f.goal.clone()] } }
    async fn think(_: &Goal, n: &Brain, t: &mut Talk, cx: &Cx) -> Result<Thought<String>, Fault> {        // cx.tools: name, about, the places the model fills
        let said = n.model.run(Prompt::of(&cx.tools, t)).await?;  if said.calls.is_empty() { Ok(Thought::Answer(said.text)) } else { Ok(Thought::Use(said.calls)) } }
    fn learn(t: &mut Talk, results: Vec<ToolResult>) { for r in results { t.lines.push(line(r)) } } }
```

**N15, a poll trigger** — `n15_no_event_lost_none_twice`; this version is in `foreign/src/n15.rs` [built]
```rust
#[component(Poll, key = "gmail.new_mail", name = "New mail", about = "Starts a run per mail", config = Inbox, needs = Only<Api>)] pub struct NewMail;
impl Poll for NewMail { type Event = Mail; type Cursor = i64;  fn id(m: &Mail) -> String { m.id.clone() }
    async fn poll(f: &Inbox, n: &Only<Api>, after: Option<i64>) -> Result<Found<Mail, i64>, Fault> {
        let after = after.map(|a| a.to_string()).unwrap_or("now".into());
        let page: Mails = n.on.run(Get::to(format!("/mails?label={}&after={after}", f.label))).await?;     // Get is an operation of the sdk for every resource whose Live is Http
        Ok(Found { events: page.mails, next: page.cursor }) } }
```
**N16, a webhook** — `n16_…`, `g_a_trigger_is_switched_on_twice`. The secret and the address are made by the engine; `verify` must return a `Verified`, which only a check can make.
```rust
impl Hook for OnPush { type Event = Push; type Registration = String;
    async fn register(f: &Repo, n: &Only<Service>, at: &Hooked) -> Result<String, Fault> { n.on.run(HookOn { url: at.url.clone(), repo: f.repo.clone() }).await }
    fn verify(r: &Request, at: &Hooked) -> Result<Verified, Fault> { Verified::signature(r, "x-signature", at) }
    fn receive(_: &Repo, r: &Request) -> Result<Received<Push>, Fault> { Ok(match r.body.strip_prefix("challenge ") { Some(c) => Received::Reply(c.into()), None => Received::Events(vec![Push { text: r.body.clone() }]) }) }
    async fn unregister(id: &String, n: &Only<Service>) -> Result<(), Fault> { n.on.run(HookOff { id: id.clone() }).await } }
```
**N18, a transaction around nodes** — `n18_…`. `postgres.query` is not changed; its slot points at the scope. After a crash the session is gone, so rows written *through it* are void and the members run again; rows to other services are replayed. A member that waits inside a scope is refused.
```rust
impl Scope for Transaction { type Held = Held; type Lends = Postgres;
    async fn enter(_: &(), n: &Only<Postgres>) -> Result<Held, Fault> { let at = n.on.run(Begin {}).await?; Ok(Held { db: n.on.clone(), session: Arc::new(Pg { tx: true, ..Pg::direct(&at[0], &at[1]) }) }) }
    fn lend(h: &Held) -> Arc<Pg> { h.session.clone() }
    async fn leave(h: &Held, end: End) -> Result<(), Fault> { h.db.run(Close { commit: matches!(end, End::Commit) }).await } }
```
**R1 + R3, a pooled database, perhaps through a tunnel** — `s4_…`, `r3_…`, `g_a_revoked_credential_is_cut_everywhere`. Pooling stays main's `Topology` [paper].
```rust
needs! { pub struct DatabaseNeeds { login: On<Login>, via: Option<On<dyn Dial>> } }
impl Resource for Postgres { type Live = Pg;
    async fn open(c: &DatabaseConfig, n: &DatabaseNeeds, cx: &Inside) -> Result<Pg, Fault> {
        let via = n.via.as_ref().map(|t| t.reach(cx)).transpose()?.map(|t| t.through(&c.host));  let l = n.login.now()?;
        Ok(Pg { via, ..Pg::direct(&c.host, &format!("{}:{}", l.user, l.password)) }) }
    async fn cut(pool: &Pg) { pool.closed.store(true, SeqCst) } }
impl Resource for Tunnel { type Live = Ssh; async fn open(..) {..}  fn gives() -> Gives<Ssh> { Gives::none().ability::<dyn Dial>(|live| live) } }      // `Dial` is defined by a plugin, not by the core
```
**R2, `http.api`** — eight slots become one; a foreign crate adds a sign-in with `impl HttpAuth` + `gives()` (`s1_s3_…`)
```rust
form! { pub struct ApiConfig { base_url: String, api_key_header: Option<String>, request_timeout_ms: Option<i64> } }        // main's other fields stay the same way
needs! { pub struct ApiNeeds { login: Option<On<dyn HttpAuth>> } }
impl Resource for Api { type Live = Http;
    async fn open(c: &ApiConfig, n: &ApiNeeds, _: &Inside) -> Result<Http, Fault> { Ok(Http { base: c.base_url.clone(), login: n.login.clone(), key_header: c.api_key_header.clone().unwrap_or("X-API-Key".into()) }) }
    async fn rotated(_: &Http, _: &ApiNeeds, _: &str) -> Result<Rotation, Fault> { Ok(Rotation::Applied) } }               // every request reads the login anew
pub trait HttpAuth { fn sign(&self, to: &Signing<'_>, head: &mut Vec<(String, String)>); }                                   // Signing { method, host, path, key_header }
```
**C1, OAuth2** — `g_a_person_signs_in_once_and_the_engine_renews`: a wrong word, a word of another row or tenant and a used word reach nobody; a renewal that was not sent keeps the old token; a refused one closes the row, the nodes wait, and signing in again lets them go on.
```rust
impl Credential for Github { type Live = Access; type State = Tokens;  async fn obtain(_: &App, _: &()) -> Result<Tokens, Fault> { bad("a person signs in first") }
    fn live(t: &Tokens) -> Access { Access(t.access.clone()) }  fn gives() -> Gives<Access> { Gives::none().ability::<dyn HttpAuth>(|live| live) } }
impl SignIn for Github {
    fn ask(a: &App, back: &Back) -> String { format!("https://github.com/login/oauth/authorize?client_id={}&scope={}&redirect_uri={}&state={}", a.client_id, a.scopes.join("+"), back.url, back.state) }
    async fn agreed(a: &App, _: &(), back: &Back, code: &str) -> Result<Tokens, Miss> { tokens(format!("code {code} for {} back={}", a.client_id, back.url)) }
    async fn renew(a: &App, _: &(), old: &Tokens) -> Result<Tokens, Miss> { tokens(format!("refresh {} for {}", old.refresh, a.client_id)) }
    fn until(t: &Tokens) -> Option<i64> { Some(t.until) } }
```
Not modelled: PKCE, a random word (the prototype counts), the timer that reads `until`, main's lease against two workers renewing at once (it stays), and a token spent by a renewal whose answer was lost.

**C2, a credential from a credential** — `s1_s3_…`; revoking the base closes the derived one and the API on top of it
```rust
needs! { pub struct RoleNeeds { base: On<AcmeKey> } }
impl Credential for AcmeRole { type Live = Signer; type State = KeySetup;
    async fn obtain(s: &RoleSetup, n: &RoleNeeds) -> Result<KeySetup, Fault> { assume(&s.role, &n.base.now()?.key).await }  /* live, gives as above */ }
```
**S13, computed rows over many databases** — `s13_rows_move_connections_do_not`, `d_one_database_becomes_many`; and a union with a connection in one branch
```rust
form! { pub struct Row { db: Pick<Postgres>, sql: String } }  form! { pub struct Rows { rows: Vec<Row> } }  needs! { pub struct Databases { dbs: Many<Postgres> } }
impl Call for OnRow { type Output = Json; async fn run(r: Row, n: &Databases, _: &Cx) -> Result<Json, Fault> { n.dbs.at(&r.db)?.run(Execute { sql: r.sql, args: vec![] }).await } }
impl Batch for FanOut { type One = OnRow; fn items(f: &Rows) -> Vec<(String, Row)> { f.rows.iter().map(|r| (format!("{}:{}", r.db.name(), r.sql), r.clone())).collect() } }
form! { pub enum To { Table = "table" { db: Pick<Postgres>, table: String }, File = "file" { path: String } } }
```

| Other row | How |
|---|---|
| N4 paged | `Paged`; a stored cursor per page. 150 pages end after 100 with `next = 101`, nothing is lost |
| N5 batch | `Batch { One = SendMail }`; a row per item, three ends: done, failed, unknown |
| N7 flow | `Choose` with a `ports!` enum; `Repeat` for for-each and while: it gets the `Fate` of each item, so a failure ends nothing. Merge is an edge rule of the engine, no component |
| N8 timer, N10 callback | `Wait` with `Until::In`; `Wait`: `ask` sends `cx.callback_url`, `Until::Post`, `woke` gets the typed body |
| N11 sub-workflow | `Wait` with `Until::Child { workflow, input }` [built]; the prototype has no workflows |
| N12 stream | `cx.piece(text)` in `send`; pieces are for the screen, the final answer is durable |
| N14 cron, N17 stream | `Schedule::next(form, after)`; `Listen`: `ack` only after the run is stored |

## 4. The attack nobody had tried: two kinds at once
200 Spark jobs, ten at a time, three fail, cancel in the middle. The whole component, with `Spark` from above unchanged:
```rust
#[component(Batch, key = "demo.spark_many", name = "Spark jobs", about = "…", config = Jars, needs = Only<Service>)] pub struct SparkMany;
impl Batch for SparkMany { type One = Spark;
    fn items(f: &Jars) -> Vec<(String, Submit)> { f.jars.iter().map(|j| (j.clone(), Submit { jar: j.clone() })).collect() }
    fn at_once(f: &Jars) -> usize { usize::try_from(f.at_once).unwrap_or(1) } }
```
`t_200_jobs_ten_at_a_time_three_fail`: 7 process deaths, never more than 10 open at the cluster, 200 submits by key, 197 done, 3 failed. `t_200_jobs_cancel_in_the_middle_at_every_point`: 12 stop points, the cancel itself dies once; nothing keeps running, no job without an earlier row, everything killed or ended.
In round 1 this was impossible (an item could not give a ticket). **No trait per pair was needed:** `Batch`, `Repeat` and `Agent` all become `Step::Members`, and a member is a node of any kind. Also run: a question per item, a batch of batches, a job as an agent's tool, 10,000 items (0.44 s, debug).
**What still does not fit:** a trigger that is hook *and* poll (a backlog after downtime) is two components; the body of `Repeat` is one node, not a piece of the canvas; an item in `again` state keeps its seat until the next life.

## 5. Stored JSON
```jsonc
{ "id": "fan", "uses": "postgres.fan_out", "form_version": "3.0.0",                              // node; a trigger, a resource row and a credential row have the same shape
  "parameters": { "data": { "rows": null }, "sources": [ { "kind": "reference", "path": "/rows", "node": "list", "output": "/rows" } ] },
  "slot_bindings": { "dbs": { "each": { "eu": { "to": "resource", "id": "res_7", "is": "postgres.database" }, "us": { "to": "resource", "id": "res_9", "is": "postgres.database" } } } } }
{ "id": "help", "uses": "ai.agent", "form_version": "1.0.0", "parameters": { "data": { "goal": "…" } }, "slot_bindings": { "model": { "to": "resource", "id": "res_5", "is": "openai.chat" } },
  "members": [ { "name": "refund", "about": "Pays money back", "approve": true, "node": { "uses": "stripe.refund", "form_version": "1.0.0",      // a tool is a whole node inside: one record to copy or delete
      "parameters": { "data": { "order": 7, "cents": null }, "sources": [ { "kind": "model", "path": "/cents", "about": "how much" } ] },
      "slot_bindings": { "on": { "to": "resource", "id": "res_6", "is": "stripe.account" } } } } ] }
{ "slot_bindings": { "on": { "to": "scope", "is": "postgres.database" } } }                      // a member of a transaction: no id, so a copy needs no repair
{ "data": { "to": { "mode": "table", "value": { "db": "eu", "table": "t" } } } }                 // unions as in main
```
**Who uses X.** `World::who_uses` walks slots and members and gives `help.refund.on`; `remove` refuses while somebody stands on the row. In SQL this is no longer one flat path (see weak points): an index table written with the document.
**Export** strips ids and keeps `is`; import asks once per connection (`d_an_agent_is_one_thing`). **Rename of a need** (`MoveNeed`): identities are tenant + row id, never the slot, so an open row is found again and nothing is sent twice. If a person changes the *address* of a connection while a request is open, the request is not repeated to the new address (`g_a_renamed_need_keeps_…`).

## 6. S5 on main's real `http.api` v1 records (`d_the_real_http_api_records_of_main`)
```jsonc
// main, table `resources`: kind, config, credential_bindings = { slot: credential id }; no version → 1.0
{ "kind": "http.api", "config": { "base_url": "https://api.acme.io", "api_key_header": "X-Acme" }, "credential_bindings": { "api_key": "cred_9" } }
// after
{ "uses": "http.api", "form_version": "2.0.0", "data": { "base_url": "https://api.acme.io", "api_key_header": "X-Acme" }, "slot_bindings": { "login": { "to": "credential", "id": "cred_9", "is": "http.api_key" } } }
```
```rust
Upgrade::from(1, 0).join_needs(&["bearer_token", "api_key", "basic_auth", "oauth2", "github", "google", "microsoft", "slack"], "login")
```
The config is not touched and **no sealed credential is opened**: the header name is a fact about the API, it stays with the API, and one key serves two APIs with two headers. Run with five records: no login, bearer, key without header (`X-API-Key`), key with `X-Acme`, basic; the headers on the wire are the same as before.
Two bound slots, which main refuses at run time, stay at 1.0 with a message. `is` is looked up in the credential row once, in step 4 below. My credential keys (`http.bearer`, …) are invented names. S5 on a node: `Upgrade::from(1, 0).move_value("/statements", "/rows").wrap_items("/rows", "sql").group_need("db", "dbs", "main")`; a row without a name takes the only member, and is refused as soon as there are two.

## 7. Every hit on E
| Hit | State | Where |
|---|---|---|
| Judge 1, engine E3: `send` cannot say "unknown"; bad answer deletes the row | repaired | `a_three_ends_without_an_answer`, `a_unreadable_answer_is_kept_and_sent_once` |
| Judge 2, author E4: cancel performs the writes | repaired | `c_cancel_starts_nothing_new` |
| Engine E4, X1, 3c: kill of 0 jobs with a source; a tool's job; an answer after cancel | repaired | `c_cancel_reaches_the_job_of_a_tool_and_a_submit_nobody_heard_of` |
| Engine E1: renamed operation wires twice; judge 2: the scope needs its own rule | repaired | `a_new_name_beside_an_open_row_stops`; `n18_a_crash_inside_and_a_crash_at_the_commit` |
| Judge 3, data 5: header name moves into a sealed row | repaired | `d_the_real_http_api_records_of_main` |
| Judge 3, data 6: one database to many; data 12: an agent is four records | repaired | `d_one_database_becomes_many`; `d_an_agent_is_one_thing` |
| Engine E2: a swallowed unknown is "done" | repaired | `a_swallowed_unknown_does_not_finish_the_node_…` |
| Engine X2, 4a: clock in a request, model pays twice | repaired | `a_the_committed_request_is_sent_again_and_a_model_never_sees_an_unknown` |
| Engine X3, 6b: revoke | repaired | `g_a_revoked_credential_is_cut_everywhere`; a resource must write `cut`, the default does nothing |
| Engine X4: trigger on, off, on; E5: a batch rewrites its report | repaired | `g_a_trigger_is_switched_on_twice` (keys `id@2/on/…`); `t_ten_thousand_items_are_rows_not_reports` |
| Engine 2b: another build, another ticket | repaired | `g_a_build_says_what_it_cannot_read_before_traffic`; "can this build read it" is all it says |
| Author E3, attack 3: POST as a read | repaired | m12: `this request changes something, and the operation says it only looks` |
| Author E1, attack 14: a failed item ends the loop; E2, attack 15: 100 pages | repaired | `t_unknown_is_a_third_end_and_a_failed_item_ends_no_loop` |
| Author 7: cancel undoes nothing | repaired for `Job` | upload test. A `Call` with three writes still has no undo |
| Data 15: a slot name inside an identity | repaired | `g_a_renamed_need_keeps_the_identity_and_a_new_address_does_not` |
| Data 7 to 11 (export, taken name, missing plugin, revoked below, missing value); unions in main's form | repaired | `d_an_agent_…`, `d_one_database_…`, `d_seen_before_the_run`; `mode`/`value` in `form!` |
| Author 4: `Idempotent` on a creating POST compiles | not repaired | the word is the author's; the sdk makes him choose `Post` (Write) or `PostOnce` |
| Author 10, engine 5: vendor SDK without a pass in `send`; `reqwest` in a `Call` | not repaired; [paper] | no type can see into a foreign client; a ban in `deny.toml` for plugin crates |
| Author E5: one name twice in a loop | not repaired | run-time error in the first test run; use `run_as` |
| Author §8: file bytes in the ledger; data 13: a model writes a binding | [paper] | large bodies by digest and reference; bindings from a machine are proposals that a person confirms |
| Engine 6a, 7a: base rotated; foreign host | not run | the chain exists in code; main's `credential_hosts` stays |
| Data 16: steps 5 + 7 are one big step | [paper] + one test | section 9 |

## 8. Lines and concepts
One rule for both rounds: rustfmt width 100, one form field per line, no blanks, comments, `use`. The round 1 column is rewritten by me from its code; round 1 published 22 / 12 / 38 / 26 and left the operations of N2 and N15 out.

| | N1 | N2 | N15 | R2 | | six foreign components of the author attack (width 140) | |
|---|---:|---:|---:|---:|---|---|---:|
| round 1 | 24 | 27 | 62 | 24 | | upsert 133, upload 82, listing 60, AWS S3 51, looping 19, memory 51 | **396** |
| now | 24 | 15 | 35 | 27 | | 20, 29, 33, 40, 24, 32 | **178** |
| by hand, no attribute (reckoned) | +8 | +8 | +8 | +8 | | (A 264, B 338, C 458 in round 1; the others were not re-measured) | |

Most of the saving comes from generic HTTP requests in the sdk (`Get`, `Put`, `PostOnce`, …) and from using `http.api` instead of an own resource; round 1's upsert carried a whole GitHub resource. AWS S3 and memory are run, the other four ports are [built].
**The core grew:** 2916 lines in round 1, **4276** now (same formatting, prototype engine included).

**Concepts.** First node with a service: **6** (`#[component]`, the form, `Operation::send`, `Does`, `Miss`, `Inside`). A plugin with its own service: **21** (17 in round 1): `Call::run`, `.run`, `Needs`, `On`, `Only`, `Option`/`Many`, `Pick`, `Options`, `Upgrade`, `Resource`, `run_as`, `Credential`, `gives`, `Stop`, the HTTP requests. Everything: **34** (29): `SignIn`, 8 more node kinds, 4 trigger kinds. The repairs were not free: +4 and +5.

**S15.** 1000 `Call`s with own forms and needs: 12.1 KB each, 58 s release build, registered in 1.5 ms (round 1: 10.5 KB, 52 s). 1000 nodes that are their own *operation*: **20.1 KB each and 150 s**. The booking code is copied for every operation type; an erased inner function should remove that [paper].

## 9. From main 0.47.0, main green after every step
The round 1 plan had one step that replaced the dispatch of every node. The way out is E's own claim: **main's old action is one more kind.** `kind::Old` turns `ActionResult` into `Step`. In the prototype this is one short `NodeKind` impl over a stand-in for `StatefulAction` and runs on the unchanged driver (`o_an_old_action_is_one_more_kind`: Success, Continue, Branch, Wait).

| Step | Crates | Comes in, beside the old | Goes out in the same step |
|---|---|---|---|
| 1 | core, component | `Slot`, `Needs`, `On`, `Many`, `Only`, `Pick`, `Gives`, `Fault`, `Miss`; `Dependencies` is computed from `SLOTS` | nothing |
| 2 | credential | needs in `resolve`, `gives`, `dyn HttpAuth`; `SignIn` over today's `Interactive` + `Refreshable` | nothing |
| 3 | resource, resource plugins | `Resource` with an adapter to `Provider`; the 18 `Provider`s outside tests move one by one; `cut` = today's `on_credential_revoke` | `HasCredentialSlots` (51 places), `no_credential_slots!`, `takes_one_credential`; the 166 test `Provider`s move or stay on the adapter |
| 4 | workflow, storage | new optional fields `is`, `each`, `members`, `form_version`, source `model`; one migration per dialect; an index table for "who uses"; triggers get `parameters` + `slot_bindings` | `TriggerBinding.config`. Old node documents still read (33 files with `slot_bindings`, 27 with `credential_bindings`) |
| 5a | engine | the driver for `Step` and `kind::Old`, behind a switch per workflow; the journal gets a name column and the raw answer. The engine's test suite runs twice, old way and through `Old` | nothing |
| 5b | engine | the switch is on for new runs; old runs end on the old way | later, when no old run is left: the old dispatch |
| 6 | action, then one plugin per pull request | the author traits; `plugin.node::<Query>()` beside the factories | per plugin its `impl Action`s (211 in all), http loses 7 slots, core loses 12 copies of `dependencies()` |
| 7 | action, plugin, engine | — | `Old`, `Action`, `ActionResult` (163 files), `ActionHandle`, `FromWorkflowNode` (51), the generic factories, the string-keyed webhook factory; 286 impls of the twelve kind traits are gone by now |

**Holes in this plan, said now.** (1) `Terminate` ends a whole execution; `Step` has no word for it and needs one more variant. `Skip`, `Drop`, `Route`, `MultiOutput`, `Break` should map to `Ports` and `Done`, which I read in `result.rs` and did not build; progress and partial output are lost on the way. (2) Agents and triggers of main need an adapter of their own; I built none. (3) Two drivers live side by side from 5a to 7, over one journal. (4) `journal.rs` has 4,215 lines, and main's reconciliation with a provider after a crash is not in my contract. I call the cost "middle to high", not "middle".

## 10. Grafts, and why this is still E
- From **A**: three outcomes in the signature; separate read and write request types; one connection called `on`. From **B**: a row per item.
- From **C**: the filled record is frozen before the first step; the committed request is sent again, never rebuilt; the operation is the node; `unknown` as a third end; a verdict before traffic.
- From **A and B**: nested nodes. I gave up my flat tool nodes, a claim of round 1, for a copy that needs no repair.
- From the **judge**: ask the book after the body; a new name beside an open row stops. From **main**: revoke hook, `KeepReason`, `Interactive`.

**The core claim stands:** thin base, a trait per kind, needs outside the form, choice by name. No trait per pair of kinds was added, `kinds2028` (a kind nobody planned) runs with its source unchanged, and the base trait has not changed since round 1. **What moved:** the judge is right that durability is now largely the answer of others. E's own part is `Bad`/`Stop`, `Does` as a type on the pass, `Moved`, `Old` as a kind, and members as the only meeting place.

## 11. Not in the prototype
`Topology`, expressions, a real store and real crashes (a "crash" is a fault that kills the prototype's process state), the deadline of a wait (only the wake-up `TimedOut` exists), `Until::Child` and cancel of a child run, HMAC (a stub), access rights, dedupe windows, provider reconciliation, `every` and filters of a trigger beside `data`, cycles between rows.

## 12. The three weakest points
1. **The honest answer often is a question to a person.** `PATCH` is a `Write`; any edit of a connection, even a timeout, makes its open rows a question; an unreadable answer waits for a build. That is right for money and tiresome for a comment on an issue. How many such questions a real week brings, I do not know.
2. **Two places for one connection, and nested records.** `Pick` + `Many` is one entry too many for a single database in a union, and computed rows cannot follow a renamed member. Since tools are nested, "who uses this" is no longer a flat query, which was a strong point of round 1.
3. **Much to learn and a dear path from main.** 13 kinds and 34 names; `send` returns untyped JSON, so a wrong `Output` shows only at run time; an operation as a node costs twice the code size of a `Call`. `Scope` stays outside the protocol and repeats its members after a crash. The plan of section 9 rests on an adapter that I tested on a stand-in, not on main.
