# E — Thin base, a trait per kind, separate slots

**One law: whatever carries authority or identity has a name that a person or an author wrote. Nothing is found by where it stands.**
Slots, members of a group, tools, items of a batch, rows of the operation book: all by name, none by position.

The contract in five lines:
1. `Component { Kind, Config, Needs, KEY, metadata(), upgrades() }` is the whole base, for nodes, triggers, resources and credentials.
2. `type Kind = kind::Job` names the one author trait to implement; the kind also picks the driver, so there is no factory to choose.
3. `Needs` is a struct of `On<T>`, `Option<On<T>>`, `Many<T>`; `T` is a component (`Postgres`) or an ability (`dyn HttpAuth`). It is the only report of a need.
4. A form never holds a connection. A row or a variant that must choose one holds a *name*, `Pick<T>`, from the table a person bound.
5. Every node kind reduces to one engine protocol, `Step`. The engine knows five steps, not eleven kinds.

Code: `prototypes/E` (13 crates, std only). 23 tests pass, 11 author mistakes fail to build. What is *not* compiled is in §11.

## 1. The judge's question: why are you not B?

**Because B's need has an address, and an address exists only where the form already exists.**

**The scenario where E wins: S13 with rows that are computed.** An upstream node (or a webhook) returns `[{"db":"eu","sql":"…"}, {"db":"us","sql":"…"}]`; each row goes to its own database.
At activation there is no row 0, so B has no place to attach a connection to. B can refuse (a hole in S13), put an id into `data` (breaks the invariant that data never
becomes a reference), or keep a table of names beside the form. The third is E's `Many<T>`. In E it is the only spelling, for fixed and computed rows alike:

```rust
needs! { pub struct Databases { dbs: Many<Postgres> } }                 // bound by a person, frozen before the run
form!  { pub struct Row { db: Pick<Postgres>, sql: String } }           // plain text in `data`: "eu"
n.dbs.at(&row.db)?.run(Sql { .. }).await                                // a choice among what was bound, no more
```
Test `s9_…`: rows from a webhook body name `s9.secret`, a database that exists in the workspace. Answer: `/rows/0/db picks "s9.secret"; "dbs" has: eu`; nothing is sent.
Test `s13_…`: reorder, copy and insert of rows; every row keeps its database, because the name is part of the row and the authority is not.

**S13 has three shapes; none needs an address.**

| shape | how | checked |
|---|---|---|
| N rows of one kind (fan-out) | `Many<T>` + `Pick<T>` in the row | fixed rows: activation; computed rows: before the step, nothing sent |
| a need in a union variant | `Pick<T>` inside the variant; the other variant asks for nothing | activation |
| N different things (agent with tools) | each tool is an ordinary node with `"in": "agent"` and its own flat slots | activation, like any node |

**Is a `Pick` an address in disguise?** The test: can an edit that does not mention a connection change which connection a row gets? With an address yes (the bug the judge found in B's source:
a row inserted in front of `data`, table `a` went to the database of table `b`). With a name no: the worst an edit can do is name something that is not there, and that is refused.
**Does it break "data never becomes a reference"?** It is as much a reference as a select option is: the legal values are the keys of a table a person wrote on this very node. An attacker who
controls the row can choose *among those*, if the author of the workflow wired the row to him. The editor should show "chosen by data" on such a slot.

**What this costs, honestly.** One need of one fixed row is two entries (name in the row, name in the table) where B has one. The editor writes both. A name can dangle; that is an activation error.

**Where a trait per kind wins: N6 and N16.** `Job` without `cancel` does not compile (`E0046: missing cancel`, mistake m1); `Hook` without `verify` or `unregister` neither. B's unit is one `run`
whose return type is the kind; the qualifying judge notes that "webhook and remote job need a second shape beside `run`". In E the second, third and fourth function *are* the trait.

## 2. Core contract, by crate

| crate (layer) | holds |
|---|---|
| `component` (Core) | `Component`, `Kind`, `Needs`/`Slot`/`On`/`Many`/`Pick`, `Target`, `Gives`, `Options`, `Placed` + `Upgrade`, `admit` |
| `credential` (Core) | `kind::Credential`, `Credential`, `Reveal::now()`, `dyn HttpAuth` |
| `resource` (Business) | `kind::Resource`, `Resource`, `Operation`, `Run::run()`, the operation book |
| `action` (Business) | 9 node kinds, 4 trigger kinds, `NodeKind` → `Step` |
| `engine` (Exec) | drives `Step`; seats, rotation, activation |
| `sdk` | re-exports author items; **not** `NodeKind`, `Step`, `Grip`, `Seat` |

```rust
// component
pub trait Component: Sized + Send + Sync + 'static {
    type Kind: Kind;                    // which author trait must be implemented
    type Config: Form;                  // what a person fills in (HasSchema + DeserializeOwned today)
    type Needs: Needs;                  // () = none
    const KEY: &'static str;
    fn metadata() -> Metadata;
    fn upgrades() -> Vec<Upgrade> { Vec::new() }
}
pub trait Target: 'static { const KEY: &'static str; const FAMILY: Family; const ABILITY: bool; }
impl<C: Component<Kind: Needable>> Target for C { .. }          // every resource and credential; an action is not `Needable`
impl Target for dyn HttpAuth { const KEY: &'static str = "http.auth@1"; .. }   // compiles next to the blanket impl, also from a foreign crate
pub trait Needs { const SLOTS: &'static [Slot]; fn take(from: &Bound) -> Result<Self, Fault>; }
pub struct Slot { name, count: One | Maybe | Many, family, target: &'static str, ability: bool, of: TypeId }

// resource
pub trait Resource: Component<Kind = kind::Resource> {
    type Live: Send + Sync + 'static;                          // `type Topology` stays as today
    async fn open(config: &Self::Config, needs: &Self::Needs, cx: &Inside) -> Result<Self::Live>;
    async fn rotated(live: &Self::Live, needs: &Self::Needs, slot: &str) -> Result<Rotation> { Ok(Rotation::Replace) }
    fn gives() -> Gives<Self::Live> { Gives::none() }
}
pub trait Operation<T: ?Sized + Callable>: Form { type Output: Form; const KEY; const EFFECT: Effect = Effect::Write;
    fn once_key(&self) -> Option<String> { None }
    async fn send(self, live: &T::Live, cx: &Inside) -> Result<Self::Output>; }
// credential
pub trait Credential: Component<Kind = kind::Credential> { type Live; type State: Form;
    async fn obtain(setup: &Self::Config, needs: &Self::Needs) -> Result<Self::State>;
    fn live(state: &Self::State) -> Self::Live;
    fn gives() -> Gives<Self::Live> { Gives::none() } }
```
(In traits these are `-> impl Future<Output = …> + Send`; authors write `async fn`. `Result` is `Result<_, Fault>`.)

Behaviour has no `self`: a component is a name, not an object; needs arrive as an argument. That removes `FromWorkflowNode`, `dependencies()` with its `OnceLock` (P4) and the instance factories,
and a unit test is a function call: `Query::run(form, &QueryNeeds { db: On::fake(live) }, &Cx::default())` (S12).

**What a holder may do** follows from the family: `On<credential>` has `.now()`; `On<resource>` has only `.run(operation)`. `Inside`, which opens a live resource, exists only in `open` and `send`.

**The one protocol** (engine side; plugin authors never see it):
```rust
pub enum Step { Done(Json), Ports(Vec<(&'static str, Json)>), Again(Json), Sleep { state: Json, until: Until }, Members { state: Json, calls: Vec<ToolCall> } }
pub trait NodeKind<C: Component>: Kind { fn output() -> Shape; fn step(form: C::Config, bound: &Bound, state: Json, wake: Wake, cx: &Cx) -> BoxFut<Result<Step>>; /* ports, event, cancel: defaults */ }
impl<C: Call> NodeKind<C> for kind::Call { .. }     impl<C: Job> NodeKind<C> for kind::Job { .. }     // no overlap: the kind is `Self`
world.node::<Query>()?;                              // where C: Component, C::Kind: NodeKind<C>. No factory type anywhere
```
`Step` replaces `ActionResult`, seven `dyn` handles and `enum ActionHandle`. Each author trait has its own return type, so a `Call` cannot branch and a `Paged` cannot wait. A kind without a
driver cannot be written (P3). A new kind is a marker, a trait and one impl.

## 3. What the macros emit: `postgres.query` in full

```rust
form!  { pub struct Sql { sql: String, args: Vec<Json> } }        // #[derive(Schema, Serialize, Deserialize)] in the real crates
needs! { pub struct QueryNeeds { db: On<Postgres> } }             // #[derive(Needs)]
#[component(Call, key = "postgres.query", name = "Query", about = "Runs one statement", config = Sql, needs = QueryNeeds)]
pub struct Query;
impl Call for Query { type Output = Json;
    async fn run(form: Sql, needs: &QueryNeeds, _: &Cx) -> Result<Json, Fault> { needs.db.run(form).await } }
```
emits, and nothing else:
```rust
impl Form for Sql { fn shape() -> Shape { Shape::Record(vec![("sql", String::shape()), ("args", Vec::<Json>::shape())]) }  fn read(j) ..  fn write(&self) ..  fn loaders(at, out) .. }
impl Needs for QueryNeeds {
    const SLOTS: &'static [Slot] = &[component::needs::slot::<On<Postgres>>("db")];     // a const: the catalog needs no instance
    fn take(from: &Bound) -> Result<Self, Fault> { Ok(Self { db: <On<Postgres> as Need>::take("db", from)? }) }
}
impl ::sdk::Component for Query { type Kind = ::sdk::kind::Call; type Config = Sql; type Needs = QueryNeeds;
    const KEY: &'static str = "postgres.query";
    fn metadata() -> ::sdk::Metadata { let (major, minor) = (1, 0); ::sdk::Metadata::new("Query", "Runs one statement").version(major, minor) } }
```
`form!` and `needs!` are `macro_rules`; `#[component]` is a 28-line proc macro without `syn`. `SLOTS` replaces `declares_credential_slots()`, `credential_slot_names()` and `dependencies()` (P5).

## 4. The kinds

| kind | the author writes | the engine owns |
|---|---|---|
| `Call` | `run` | – |
| `Paged` | `page(from) -> Page { items, next }` | a checkpoint per page |
| `Batch` | `items`, `name(item)`, `one(item)` | the report, `AT_ONCE`, a checkpoint per chunk |
| `Job` | `submit`, `poll`, **`cancel`** | the ticket, the timer |
| `Wait` | `ask -> Until`, `woke(Event or TimedOut)` | the wait; `Event` is checked before it wakes the node |
| `Choose` | `enum` of ports, `choose` | routing |
| `Repeat` | `round(state, last) -> Body or End` | runs the members |
| `Agent` | `begin`, `think -> Answer or Use(calls)`, `learn` | stores the calls, runs the tools |
| `Scope` | `enter`, `lend`, `leave(Commit or Undo)` | one worker, repeat as a whole |
| triggers: `Schedule`, `Poll`, `Hook`, `Listen` | §5 | cursors, ids, registrations, acks |

90 % of nodes are `Call`; nobody learns the rest before he needs it. `type Kind` without the trait says: ``error[E0277]: `Forgot` says `type Kind = kind::Call`, but does not implement `Call` ``.

## 5. The trial, row by row

Code is from the prototype; where a helper replaces its stand-in for a network or a parser (`page.mails`, `parse`, `talk`, `assume`), only that line differs.

**N1** `Call` with `Needs = ()`; `demo.set` compiles. **N2** is §3; `http.request` is the same with `On<Api>`.

**N3 — charge a card.** The operation says what a repeat does; the node is one line.
```rust
impl Operation<Service> for Charge { type Output = String; const KEY: &'static str = "charge"; const EFFECT: Effect = Effect::Idempotent;
    fn once_key(&self) -> Option<String> { Some(format!("order-{}", self.order)) }
    async fn send(self, host: &String, cx: &Inside) -> Result<String, Fault> { net::call(host, format!("charge {} key={}", self.cents, cx.once())) } }
impl Call for ChargeCard { type Output = String; async fn run(f: Charge, n: &Remote, _: &Cx) -> Result<String, Fault> { n.service.run(f).await } }
```
**N4** `Paged`; pages 1–3 tested. Also the answer for hand-made checkpoints (upload parts: cursor = part number).

**N5 — 500 mails, 3 fail.** Each item gets its own named rows in the book; after a crash only the unsettled mail is sent again, with its old key (tested with 25 mails, and 3 with a crash).
```rust
impl Batch for SendMails { type Item = String; type Done = String;
    fn items(f: &Mails) -> Vec<String> { f.to.clone() }
    fn name(to: &String) -> String { to.clone() }          // two items of one name: refused before anything is sent
    async fn one(to: String, n: &Remote, _: &Cx) -> Result<String, Fault> { n.service.run(SendMail { to }).await } }
```
**N6 — Spark.**
```rust
impl Job for Spark { type Ticket = String; type Output = String;
    async fn submit(f: Submit, n: &Remote, _: &Cx) -> Result<String, Fault> { n.service.run(f).await }
    async fn poll(job: &String, n: &Remote, _: &Cx) -> Result<Progress<String>, Fault> { Ok(match n.service.run(Status { job: job.clone() }).await?.as_str() {
        "running" => Progress::Running { again_in: 30 }, "failed" => Progress::Failed("the job failed".into()), done => Progress::Done(done.into()) }) }
    async fn cancel(job: &String, n: &Remote) -> Result<(), Fault> { n.service.run(Kill { job: job.clone() }).await } }
```
**N7** if/switch: `Choose` (`ports! { enum Side { Yes = "true", No = "false" } }`); for-each: `Repeat`, tested with one member node; while: the same, not written. Merge is a join rule of the graph, no kind: **E has nothing to say about it.**
**N8** `Wait` with `Until::In(secs)`; tested.

**N9 — a typed human answer.** `{"yes": "maybe"}` is refused to its sender (`/yes does not fit`), the node keeps waiting. Today a resolved wait goes straight to `Completed`
(`engine/frontier/heaps.rs:346`); E needs that changed to "wake the node".
```rust
form! { pub struct Decision { yes: bool, note: Option<String> } }
impl Wait for Approval { type Event = Decision; type Output = Decision;
    async fn ask(q: &Question, _: &(), _: &Cx) -> Result<Until, Fault> { Ok(Until::Answer { who: q.who.clone(), title: q.text.clone() }) }
    async fn woke(_: Question, _: &(), how: Woken<Decision>, _: &Cx) -> Result<Decision, Fault> { match how {
        Woken::Event(d) => Ok(d), Woken::TimedOut => Ok(Decision { yes: false, note: Some("nobody answered".into()) }) } } }
```
**N10** `Wait` with `Until::Post`; `ask` mails `cx.callback_url` first; tested. An answer that arrives before the wait is stored must be kept by the engine: not in the prototype.
**N11** `Wait` with `Until::Child { workflow, input }`, `Event` = its result; the type compiles, no test starts a child.
**N12** not a kind: `cx.piece(token)` inside `Operation::send`, for any node; the returned value is durable, a replay shows no tokens. Tested.

**N13 — agent.** Tools are asked for, never called: `think` returns data, the engine stores it, then runs each tool as a node. After a crash in a tool the model is not asked again (tested).
```rust
needs! { pub struct Brain { model: On<dyn Chat> } }                                       // P10: any chat model
impl Agent for Assistant { type Turn = Talk; type Output = String;
    fn begin(f: &Goal) -> Talk { Talk { lines: vec![f.goal.clone()] } }
    async fn think(_: &Goal, n: &Brain, t: &mut Talk, cx: &Cx) -> Result<Thought<String>, Fault> {
        let said = n.model.run(Prompt { text: talk(&cx.tools, t) }).await?;               // Effect::RecordedRead
        Ok(match parse(&said) { Some(calls) => Thought::Use(calls), None => Thought::Answer(said) }) }
    fn learn(t: &mut Talk, results: Vec<ToolResult>) { t.lines.extend(results.iter().map(line)) } }
```
**N14** `fn next(form, after) -> Option<u64>`; pure, one test.

**N15 — new mail.** Same base, form, needs and upgrades as a node (P2). The cursor, the seen ids and the new runs are one commit; tested with a crash before it.
```rust
impl Poll for NewMail { type Event = Mail; type Cursor = i64;
    fn id(m: &Mail) -> String { m.id.clone() }
    async fn poll(f: &Inbox, n: &Remote, after: Option<i64>) -> Result<Found<Mail, i64>, Fault> {
        let page = n.service.run(Since { label: f.label.clone(), after }).await?;
        Ok(Found { events: page.mails, next: page.cursor }) } }          // after = None: "from now on"
```
**N16 — push at GitHub.** `Verified` has no public constructor except `signature(..)` and `unsigned("why")`; the driver calls `verify` before `receive`.
```rust
impl Hook for OnPush { type Event = Push; type Registration = String;
    async fn register(_: &Repo, n: &Remote, at: &Hooked) -> Result<String, Fault> { n.service.run(HookOn { url: at.url.clone() }).await }
    fn verify(r: &Request, at: &Hooked) -> Result<Verified, Fault> { Verified::signature(r, "x-signature", at) }
    fn receive(_: &Repo, r: &Request) -> Result<Received<Push>, Fault> { Ok(match r.body.strip_prefix("challenge ") {
        Some(c) => Received::Reply(c.into()), None => Received::Events(vec![Push { text: r.body.clone() }]) }) }
    async fn unregister(id: &String, n: &Remote) -> Result<(), Fault> { n.service.run(HookOff { id: id.clone() }).await } }
```
**N17** `Listen { open, next, ack }`; `ack` runs after the run is stored; crash between them gives one run, not two. Tested.

**N18 — several nodes in one transaction.** `postgres.query` is not changed: its slot `db` is bound to the scope node instead of a database.
```rust
impl Scope for Transaction { type Held = Held; type Lends = Postgres;
    async fn enter(_: &(), n: &QueryNeeds) -> Result<Held, Fault> { n.db.run(Begin {}).await?; .. }
    fn lend(h: &Held) -> Arc<Pg> { h.session.clone() }
    async fn leave(h: &Held, end: End) -> Result<(), Fault> { h.db.run(Close { commit: matches!(end, End::Commit) }).await } }
```
**Fits with a price:** the held session cannot be stored, so `Scope` is the one kind outside `Step`; after a crash the members run again. Calls of members to *other* services are replayed from the book,
not sent again; a crash during COMMIT stops the run as "unsettled" (both tested). `Pg` must be written so that a session can stand in for a pool.

**R1** `postgres.database`: config, `login: On<Login>`, `via: Option<On<dyn Dial>>`; pooling stays `Topology`, not in the prototype.

**R2 — `http.api`.** Eight optional slots, an `if/else` chain and `takes_one_credential()` become one line (P1):
```rust
needs! { pub struct ApiNeeds { login: Option<On<dyn HttpAuth>> } }
impl Resource for Api { type Live = Http;
    async fn open(c: &ApiConfig, n: &ApiNeeds, _: &Inside) -> Result<Http, Fault> { Ok(Http { base: c.base_url.clone(), login: n.login.clone() }) }
    async fn rotated(_: &Http, _: &ApiNeeds, _: &str) -> Result<Rotation, Fault> { Ok(Rotation::Applied) } }   // login.now()?.sign(..) on each request
```
A third party (`plugin-acme`, sdk only): `impl HttpAuth for Signer` and `fn gives() -> Gives<Signer> { Gives::none().ability::<dyn HttpAuth>(|live| live) }`. A live type that cannot sign does not compile (m6).

**R3** `via.reach(cx)?.through(&host)` in `open`; the tunnel says `gives().ability::<dyn Dial>(..)`. A new tunnel replaces the pool of its users (tested). Cycles between rows must be refused when a row is saved: not in the prototype.
**C1** `Credential` with today's interactive flow; the consent step is **not redesigned here** and not compiled.

**C2 — a credential from a credential.** The rule "a credential is a leaf" (INTEGRATION_MODEL.md) goes.
```rust
needs! { pub struct RoleNeeds { base: On<AcmeKey> } }
impl Credential for AcmeRole { type Live = Signer; type State = KeySetup;
    async fn obtain(s: &RoleSetup, n: &RoleNeeds) -> Result<KeySetup, Fault> { assume(&s.role, &n.base.now()?.key).await }
    fn live(s: &KeySetup) -> Signer { Signer { key: s.key.clone() } }
    fn gives() -> Gives<Signer> { Gives::none().ability::<dyn HttpAuth>(|live| live) } }
```
**S6 — tables of the chosen database and schema** (P7). A loader names the slots and the neighbour fields it reads; both are checked against its component at plugin admission.
It gets no operation book, and without one everything but `Effect::Read` is refused: a dropdown cannot write.
```rust
impl Options for Tables { type Needs = QueryNeeds; type Seen = InSchema;
    async fn list(seen: InSchema, n: &QueryNeeds) -> Result<Vec<String>, Fault> {
        Ok(n.db.run(Look { sql: format!("tables of {}", seen.schema) }).await?.split(',').map(Into::into).collect()) } }
form! { pub struct InsertForm { schema: String, table: OneOf<Tables>, row: Json } }
```
**S13** is §1; the union variant: `enum To { Table = "table" { db: Pick<Postgres>, table: String }, File = "file" { path: String } }`.

## 6. Stored data

One record for all four families: what it uses, for which version it was written, data, slots.
```jsonc
// node                                                                 // trigger: the same record; `config: Value` is gone
{ "id": "fan", "plugin_key": "postgres", "action_key": "postgres.fan_out", "form_version": "2.0.0",
  "parameters": { "data": { "rows": null }, "sources": [ { "kind": "reference", "path": "/rows", "node": "list", "output": "/rows" } ] },
  "slot_bindings": { "dbs": { "each": { "eu": { "to": "resource", "id": "res_7", "is": "postgres.database" },
                                        "us": { "to": "resource", "id": "res_9", "is": "postgres.database" } } } } }
{ "id": "mail", "plugin_key": "gmail", "action_key": "gmail.new_mail", "form_version": "2.0.0",
  "parameters": { "data": { "label": "inbox" } }, "slot_bindings": { "service": { "to": "resource", "id": "res_3", "is": "gmail.account" } } }
// resource row and credential row (the credential's `data` and `state` are encrypted, its slots are not)
{ "id": "res_4", "uses": "http.api", "form_version": "2.0.0", "data": { "base_url": "https://api.acme.io" },
  "slot_bindings": { "login": { "to": "credential", "id": "cred_2", "is": "acme.role" } } }
{ "id": "cred_2", "uses": "acme.role", "form_version": "1.0.0", "data": "<sealed>", "state": "<sealed>",
  "slot_bindings": { "base": { "to": "credential", "id": "cred_1", "is": "acme.key" } } }
// agent with tools: three flat nodes
{ "id": "help", "action_key": "ai.agent", "parameters": { "data": { "goal": "…" } }, "slot_bindings": { "model": { "to": "resource", "id": "res_5", "is": "openai.chat" } } }
{ "id": "find", "in": "help", "action_key": "shop.find_order", "tool": { "about": "Finds an order" },
  "parameters": { "data": { "email": null }, "sources": [ { "kind": "model", "path": "/email", "about": "the customer's address" } ] }, "slot_bindings": { "shop": { … } } }
{ "id": "refund", "in": "help", "action_key": "stripe.refund", "tool": { "about": "Pays money back", "approve": true, "within": { "times": 1, "sum": { "/cents": 5000 } } },
  "parameters": { "data": { "order": 7, "cents": null }, "sources": [ { "kind": "model", "path": "/cents", "about": "how much" } ] },
  "slot_bindings": { "stripe": { "to": "resource", "id": "res_6", "is": "stripe.account" } } }
// a query inside a transaction
{ "id": "q", "in": "tx", "action_key": "postgres.query", "slot_bindings": { "db": { "to": "scope", "id": "tx", "is": "postgres.database" } } }
```
`is` repeats the kind of the target on purpose: a diff, an export and an upgrade can be read without the database (OTel's `basicauth/client` does the same). Activation refuses a wrong `is`.
`model` is one more `ValueSource`: it is a source of a *value*, by the addresses that exist since #1256. `within` is a graft from Solved Warrants, not compiled.

**S5 for all of them**, declarative steps, one implementation; each line below is a test in the prototype:
```rust
Upgrade::from(1, 0).move_value("/statements", "/rows").group_need("db", "dbs", "main")                       // node: one database became many
Upgrade::from(1, 0).move_value("/folder", "/label").move_need("gmail", "service")                            // trigger
Upgrade::from(1, 0).move_value("/url", "/base_url").move_need("auth", "login")                               // resource. Basic → 2 alternatives: nothing to do, one ability slot takes both
Upgrade::from(1, 0).move_value("/server", "/host").split_need("auth", &[("acme.password", "password"), ("acme.key", "token")])   // two that share no ability: `is` decides
Upgrade::from(1, 0).move_value("/login", "/user")                                                            // credential setup, run inside the credential service
```
A step that writes a need which does not exist is refused at admission; a bound kind the split does not mention stops that record with its name. `replace_value` and `/*/` paths of #1292 stay; the prototype has neither.

## 7. S1–S15

| | solved by | checked |
|---|---|---|
| S1 | one slot of an ability; "exactly one" is what a slot is. Fields of an alternative (header name) live in that credential's own form | activation (`… does not give http.auth@1`) |
| S2 | two slots `from: On<Postgres>, to: On<Postgres>`, or two names in `Many` (tested) | compile (types), activation |
| S3 | `gives()` in the foreign crate; it depends on the sdk | compile; two types under one ability key: plugin admission |
| S4 | seat with a generation; `rotated` → `Applied` or `Replace` | run |
| S5 | `Upgrade` on the base | plugin admission; preview, then apply |
| S6 | `Options { Needs, Seen }` | plugin admission |
| S7 | tool = node with `model` places; the approval holds the exact act | the call: `/order is not yours to fill` |
| S8 | `problems()` returns all; `who_uses(id)` is one walk over `slot_bindings`, no schema needed | activation, delete |
| S9 | `data` is never read as anything but data; a name only selects | activation, before the step |
| S10 | the book, §8 | run |
| S11 | strip `id`, keep `is` and the name; import asks once per connection, not once per row. Not compiled | import |
| S12 | `On::fake`, a function call | – |
| S13 | §1 | activation / before the step |
| S14 | crate `kinds2028`: a vote with 3 ballots, built and run with no change to `action`, `engine` or a plugin | compile |
| S15 | 1000 `Call`s with own forms and needs: +10.5 KB each (release), registered in 1.1 ms, 52 s release build of that crate on 4 cores, 3.5 s debug rebuild (measured before `OneOf` and tokens were added). Real serde and schema derives will add to this | measured |

## 8. Two walks

**S10, crash after the effect, before the commit** (book row = `run/node/step/connection/operation#name`):
1. `run(Charge)` writes `s10/c/0/s10/charge` = *maybe*, with the request. 2. The provider charges. 3. The process dies.
4. The new life runs step 0 again; the same row is found by its name. Another request under that name → refused, nothing sent. Same request, `Idempotent` → sent with the **same key** `order-1`; `Write` → `Unsettled`, a person decides.
5. *done* rows give their recorded output. A second call of one operation in one step without a name is an error in the first test run (`name the second one: run_as("…")`), so a row never depends on call order.
A `Job` cancelled between the call and its ticket first finishes `submit` with the same key, then kills. (My first version leaked the job.)

**S4, rotation.** 1. The credential service stores the new value and asks the engine to replace `pg_login`. 2. Its seat gets generation 2; every `On` to it sees it at the next `.now()`.
3. Each user of the credential is asked: `http.api` says `Applied`; `postgres.database` says nothing, so the default `Replace` opens a new pool. 4. The seat of the database is swapped, then *its* users are asked (tunnel → database → …).
5. A call that runs holds an `Arc` of the old pool, which closes when the last such call ends. Tested: `u:p one`, `u:NEW two`, the running call still on `u:p`.

## 9. What an author learns, and what he types

First node, **6**: `#[component]`, the form, `Needs`, `On<T>`, `Call::run`, `.run(operation)`.
A plugin with its own service, **+11 = 17**: `Option`/`Many`, `Pick`, `Options`, `Upgrade`, `Resource`, `Operation`, `Effect`, `run_as`, `Inside`, `Credential`, `gives`.
Everything, **+12 = 29**: the other 8 node kinds and 4 trigger kinds, each one trait, learned when needed.

| rustfmt, no blank lines | N1 | N2 | N15 | R2 |
|---|---:|---:|---:|---:|
| with `#[component(..)]` (the attribute is one long line) | 22 | 12 | 38 | 26 |
| by hand, no attribute | 30 | 20 | 46 | 34 |

Longer than the numbers the judge gives for A except at N2, and longer than B at N1, N15 and R2. N2 leaves out `impl Operation<Postgres> for Sql` (about 10 lines), which belongs to the resource.
The extra lines are the forms and the needs struct, each a named type.

**Compile errors** (real, `cargo build -p mistakes --features mN`): m1 `not all trait items implemented, missing: cancel` · m2 kind says Paged, code says Call: `type mismatch resolving <Issues as Component>::Kind == Call`
· m3 a connection in a form: `On<Postgres> is not something a person can fill in … a connection is never a parameter: declare On<T> in Needs … or hold its name, Pick<T>` · m4 missing trait (§4) · m5 `a component of kind kind::Call cannot be needed`
· m6 `the trait bound Plain: HttpAuth is not satisfied` · m7 name of another group: `expected &Pick<Postgres>, found &Pick<Login>` · m8, m10 around the book: `private field` / `argument of type &Grip is missing` · m9 `Component::KEY must look like postgres.query` · m11 attribute without `key`.
Weak: m2 is rustc's own wording; m9 appears in `cargo build`, not in `cargo check`; m3 also prints two errors about `Debug` and `PartialEq` before the useful one.

## 10. From main 0.47.0

1. **`core`, `component`**: `Slot`, `Needs`, `On`, `Many`, `Pick`, `Gives` in; `Dependencies`, `SlotField`, `SlotKind`, `DeclaresDependencies` out. `ComponentKind` is unsealed, the markers move next to their traits.
2. **`credential`**: `resolve` takes needs; `gives()`; `dyn HttpAuth`.
3. **`resource`**: `Provider` → `Resource` without `self`; `HasCredentialSlots` (10 methods), `no_credential_slots!`, the cross-check in `registration.rs:766-820`, `takes_one_credential` deleted. The fan-out of rotated credentials stays and drives seats.
4. **`workflow`, `storage`**: bindings get `is` and `each`; `TriggerBinding.config` → `parameters` + `slot_bindings` + `form_version`; `in`, `tool`, source `model`; `form_version` on resource and credential rows. One document migration.
5. **`action`**: author traits + `NodeKind`. Deleted: `Action`, `ActionMetadata`, `ActionKind`, `ActionResult`, `ActionHandle` and its handles, the generic factories, `FromWorkflowNode`, `ResourceAction`, the string-keyed webhook factory.
6. **`plugin`**: `plugin.node::<Query>()`; triggers compile bindings like nodes; the recorded plan stores the kind's name.
7. **`engine`**: the frontier drives `Step`; a resolved wait wakes its node; cursors commit with runs; members and scopes. The operation journal stays; rows get names instead of occurrence numbers.
8. **plugins**: http loses 7 slots and its dependency on plugin-services; postgres; core loses 12 copies of `dependencies()`.

Steps 1–4 are incremental. **5 and 7 are not**: they replace the dispatch of every node, and frozen plans of old runs must end on the old build. The qualifying score of 9 for cost was for today's shape; 5–6 is fairer.

## 11. What was compiled

**Compiled and tested (23 tests):** all of N1–N10, N12–N18, R2, R3, C2, S1, S3–S10, S12–S14 as shown, through erased dispatch, across real crate borders (13 crates; plugins see only the sdk, plus `plugin-postgres` for the demo). 8 mutations of the engine and the drivers
(repeat a write, skip the pick check, let the model fill any place, ack first, …) each broke a test.
**Compiled, not tested:** `Until::Child`. **Not compiled:** C1's consent flow, `Topology`, expressions, S11, a real store, timeouts of a wait, `within`, hosts of a credential (today's `credential_hosts` stays), dedupe windows, access rights.
The engine is a stand-in in memory; "crash" is a fault that skips the commit. HMAC is a stub. S2 is only shown through `Many`.

**What turned out false while building, and is fixed:** a public `peek` let an action around the book (now needs a `Grip` the sdk does not export); two crates could claim one ability key and meet at run time (now refused at admission by `TypeId`);
a crash during COMMIT repeated the transaction; cancel after a lost `submit` leaked the job; tokens could not be shown from `cx` because they are born inside the operation; polls wrote without a book.

**Grafts:** row before the call, an end for everything open (`cancel`, `unregister`, `leave`): the book of open things, from D. Approval bound to the exact act, `within`: Solved Warrants. The `once` key and "same key after a crash" exist in Nebula's `Operation` today.

## 12. The three weakest points

1. **Two places for one fixed need.** `Pick` + `Many` is right for computed rows and one entry too many for a single variant with a single database. Without an editor that writes both, people will hate it; renaming a member must rewrite the rows, and computed rows cannot be rewritten.
2. **Fifteen author traits.** Each is small and has its own errors, but a component that is *almost* another kind (a call that sometimes must wait) has to be rewritten, not extended. A by its return types is more elastic here.
3. **`Scope` stands outside the protocol**, repeats its members after a crash, pins them to one worker and asks the resource author to plan for it. It works for a transaction; for a browser session of an hour "repeat everything" is a poor answer.
