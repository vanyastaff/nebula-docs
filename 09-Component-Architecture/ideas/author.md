# Three component contracts, from the plugin author's chair

The author writes about 300 integrations a year in Rust and wants to write the service logic and nothing else.

| | 1. Service With Verbs | 2. Wire Exchange | 3. All Needs Are Fields |
|---|---|---|---|
| What is the unit? | a **service**: one connection and everything it can do | one **request and its reply** | one **form struct** |
| Where does a need live? | in the **receiver**, `&self` / `&mut self` | in the **type of the message**; the author never holds a connection | in a **field**, at any depth of the form |
| What makes a kind? | the type of the method's last argument, or the object it returns | an extra pure question about the same exchange | which fields the struct has, and what it gives back |
| What disappears from today's Nebula | separate resource and actions, slots, factories | `async`, handles and secrets in action code | slots, the 11 action traits, the resource/credential/action/trigger split |

**What an author's day looks like, in numbers** (my own regex counts over `rival-sources/pipedream/components`; read them as proportions):
- 11,383 actions have an inline `run`. In 10,190 of them (90%) `run` contains exactly one `await`; 299 (3%) contain three or more; 650 (6%) have a loop as well as an `await`. An app method may hide a second call.
- 2,011 app files contain any client code. 1,868 (93%) speak plain HTTP only, 104 use a vendor SDK, 39 use both.
- Only 2 of ~15,246 components use two services (`notes/pipedream.md:95`). In Windmill it is 6 of 132 scripts (`notes/windmill.md:18`).

So the everyday component is: one service, one call, one small form. Ideas 1 and 2 are built for that case and pay in the rare ones. Idea 3 treats all cases alike.

**What was checked.** The core of all three (contract, N2, N15, R2, and N9 for ideas 2 and 3) compiles on rustc 1.100.1, std only, with stub types for JSON, HTTP and SQL: `/tmp/author-check/src/{service,exchange,field}.rs` (a scratch directory). Macro and derive output is written there by hand, so no macro exists yet. Not checked: option loaders, upgrades, phased kinds, extra services, and whatever is described only in prose. The error texts quoted below are real compiler output. Compile time and binary size for 1000 components were **not** measured.

In the sketches `Form` stands for today's `Schema` + `Deserialize`. Error types, tracing and doc comments are left out.

---

## Idea 1 — Service With Verbs

**Core claim.** The unit is a service: one type that knows how to connect, and an impl block whose methods are everything a workflow can do with that connection. The need is the receiver, so it is never declared.

**Grows from**
- Restate: one macro on an inherent impl gives a manifest and a dispatcher together (`restate src/service.rs:29-41`). They got there by *deprecating* a trait-based API in which each signature was written twice (`macros/src/generator.rs:60-100`; `notes/restate.md` §11.1).
- Temporal: a method becomes a typed value and one call registers the whole group (`crates/macros/src/activities_definitions.rs:361-365, 706-715`).
- Pipedream: field definitions and option loaders belong to the app and are reused 26,413 times (`C/postgresql/postgresql.app.mjs:21-28`; `notes/pipedream.md:44`).

**Scars avoided**
- Connect per call, repeated in every action (Activepieces `postgres/src/lib/actions/run-query.ts:63-77`; Pipedream `postgresql.app.mjs:197-211`).
- 571 files with "abstract methods" that throw (`notes/pipedream.md:30`).
- Dependencies that the engine cannot see (`notes/temporal.md` §4).
- Contexts recognised by the *spelling* of the type, so an alias breaks (Restate `struct_ast.rs:660-677`). Here the role is found through a trait (`Cue`).

**The Rust idea that carries it.** Borrowing already says what the pool must do: `&mut self` means "lease me one connection alone", `&self` means "share one".

```rust
// ── contract, in the SDK ─────────────────────────────────────────────
pub trait Service: Sized + Send + Sync + 'static {      // Self is the live connection
    const KEY: &'static str;
    type Settings: Form;                                // the connection's form
    type Login: Login;                                  // (), One<BasicAuth>, Any<dyn SignHttp>
    type Through: Login;                                // (), Any<dyn Dial>: reached through another service
    fn metadata() -> Metadata;
    fn connect(to: &Self::Settings, with: With<Self>) -> impl Future<Output = Result<Self>> + Send;
}
pub trait Verb: 'static {                               // never written by hand
    const KEY: &'static str;
    type On: Service;  type Hold: Hold;  type Role: Role;  type In: Form;  type Out: Form;
    fn metadata() -> Metadata;
    fn call<'a>(on: <Self::Hold as Hold>::Of<'a, Self::On>, input: Self::In, cx: <Self::Role as Role>::Cx)
        -> BoxFut<'a, Result<<Self::Role as Role>::Gives<Self::Out>>>;
}
pub trait Role { type Cx: Send; type Gives<T: Form>: Send; const NAME: &'static str; }
pub trait Cue  { type Role: Role; }                     // last argument → role, resolved by type
impl Cue for Call               { type Role = Once; }
impl<C: Form> Cue for Since<C>  { type Role = Watch<C>; }     // Gives<T> = Found<T, C>

// ── N2 ───────────────────────────────────────────────────────────────
pub struct Postgres { conn: PgConn }
impl Service for Postgres {
    const KEY: &'static str = "postgres";
    type Settings = DatabaseSettings;
    type Login = One<BasicAuth>;
    type Through = Any<dyn Dial>;                       // R3: an SSH tunnel, or nothing
    fn metadata() -> Metadata { Metadata::new("PostgreSQL", "A database, its limits and its login") }
    async fn connect(to: &DatabaseSettings, with: With<Self>) -> Result<Self> {
        Ok(Self { conn: PgConn::open(to, with.login.now(), with.through).await? })
    }
}
#[derive(Form)] pub struct Statement { #[form(options = Postgres::tables)] table: Option<String>, sql: String, parameters: Vec<Value> }
#[derive(Form)] pub struct Rows { rows: Vec<Value> }

#[verbs]
impl Postgres {
    /// Reads rows with one SQL statement.
    #[verb(key = "query", name = "Query PostgreSQL", effect = read, version = 2, upgrade = query_from_v1)]
    async fn query(&mut self, input: Statement, _: Call) -> Result<Rows> {
        Ok(Rows { rows: self.conn.read(&input).await? })
    }
    #[options]                                          // S6: a loader is a verb, so it has the connection
    async fn tables(&mut self, given: InSchema, page: Page) -> Result<Vec<Choice>> { self.conn.tables(&given, page).await }
}
// what #[verbs] emits for `query`
pub struct query;
impl Verb for query {
    const KEY: &'static str = "query";
    type On = Postgres;  type Hold = Exclusive;         // from `&mut self`
    type Role = <Call as Cue>::Role;  type In = Statement;  type Out = <Rows as Gave>::Out;
    fn metadata() -> Metadata { Metadata::new("Query PostgreSQL", "Reads rows with one SQL statement.") }
    fn call<'a>(on: <Exclusive as Hold>::Of<'a, Postgres>, input: Statement, cx: Call)
        -> BoxFut<'a, Result<Rows>> { Box::pin(on.query(input, cx)) }
}
impl Postgres { pub const VERBS: &'static [VerbEntry] = &[entry::<query>()]; }  // catalog, no instance

// ── N15 ──────────────────────────────────────────────────────────────
pub struct Gmail { http: Http }                         // its `Service` impl is 7 lines, Login = Any<dyn SignHttp>
#[verbs]
impl Gmail {
    #[verb(key = "new_mail", name = "New mail", every = "1m")]
    async fn new_mail(&self, only: MailFilter, since: Since<u64>) -> Result<Found<Mail, u64>> {
        let ask = HttpRequest::get("/history").query("startHistoryId", since.0.unwrap_or(0));
        let page: History = self.http.send(ask).await?.json()?;
        Ok(Found::new(page.mails, page.id))             // needs Mail: Event, so an id for dedupe
    }
}

// ── R2 ───────────────────────────────────────────────────────────────
pub struct Api { http: Http }
impl Service for Api {
    const KEY: &'static str = "http";
    type Settings = ApiSettings;                        // base_url, limits
    type Login = Any<dyn SignHttp>;                     // one or none, of any plugin
    type Through = Any<dyn Dial>;
    fn metadata() -> Metadata { Metadata::new("HTTP API", "Any HTTP API: address, limits, account") }
    async fn connect(to: &ApiSettings, with: With<Self>) -> Result<Self> { Ok(Self { http: Http::new(to, with.login)? }) }
}
// plugin: Plugin::new("postgres").service::<Postgres>(Postgres::VERBS)
```

**More than one phase, more than one service**
- A verb either does the thing (`async fn`) or returns the thing that does it in phases: `fn push(&self, on: PushEvents) -> impl Hook<Event = Push>`, `fn submit(&self, spec: Spark) -> impl Job<Out = Report>`. A missing phase does not compile.
- A second service is a named argument: `async fn copy(&mut self, input: Copy, to: On<Postgres>, _: Call)`.
- The engine is itself a service. Plugin `core` writes verbs on `Engine`: if, for-each, delay, approval, call a workflow.
- A credential is `trait Credential { type Asks: Form; type From: Login; type Secret; async fn issue(asks, from); fn offers(..) }`. `type From = One<AwsKeys>` is AssumeRole (C2).

**Versions.** The settings of a service and each verb have their own version and use the declarative steps of #1292. The main need has no name, so it can never be renamed. Splitting one login into two alternatives changes nothing that is stored when both offer `SignHttp`.

**In the document**
```json
{ "id": "load", "verb": "postgres.query", "v": 2, "on": "svc_orders",
  "data": { "sql": "SELECT * FROM orders WHERE id = $1", "parameters": [null] },
  "sources": [ { "kind": "reference", "path": "/parameters/0", "node": "order", "output": "/id" } ] }
```
A trigger has the same shape. An extra service goes to `"with": { "to": "svc_archive" }`. A saved service is `{ "service": "http", "v": 1, "settings": {…}, "login": "cred_…", "through": null }`. "Who uses this?" is one column, `on`.

**Strongest argument.** It has the lowest cost *per operation*. The connection is written once; the 2nd to the 40th operation costs one form and one short method. Pool semantics, option loaders and agent tools (the model never sees `on`) come from the same method signature.

**Most dangerous weakness.** Everything hangs on "one node belongs to one service".
- Agents, fan-out to N databases and a service inside a union variant do not fit. They fall back to `with` lists, so S13 is solved for lists and **not** for unions.
- A macro over a whole impl block is load-bearing. A wrong return type is reported inside generated code: `expected Result<Found<Mail, u64>, Fault>, found Result<Vec<Mail>, Fault>`. It is correct, but it depends on the macro keeping the author's spans.
- Another crate cannot add methods to `Postgres` (E0116, checked), so third-party verbs need a second spelling: `#[verbs(on = Postgres)] impl Listen { async fn channels(pg: &mut Postgres, ..) }`.
- The author's client may do I/O the engine does not see. The operation ledger then depends on `Call` being used honestly (N3, S10).

**Constraints touched.** `KEY` of a verb is written once, in the attribute, and becomes a const. The full identity is the pair (service, verb).

---

## Idea 2 — Wire Exchange

**Core claim.** A component does no I/O. It is a form that turns into a request and turns the reply into an output. The engine sends, signs, retries, pages, polls and journals. The need is the wire the request is written for.

**Grows from**
- n8n: 132 files already describe requests declaratively, and ~200 credentials carry their own request signing, which "lets the HTTP node reuse any service credential" (`nodes-base/credentials/MetabaseApi.credentials.ts:67-81`; `notes/n8n.md:29,135`).
- OpenTelemetry: the author writes a scraper, the engine owns interval, timeout and shutdown (`receiver/httpcheckreceiver/factory.go:44-56`; `notes/otel-collector.md:212`).
- Obelisk: a component never sees a secret, because the host owns HTTP (`crates/wasm-workers/src/http_request_policy.rs:831-842`).
- Temporal: one contract for instant and remote-completed work (`sdk/src/nexus.rs:97-114`).

**Scars avoided**
- The n8n version is a data language and got stuck on expressiveness: "`paginate?` … Where should this life?" (IF:3197). Here the same thing is ordinary Rust functions.
- n8n engine v2: "The graph does not mark a step as a wait … the engine cannot make start-time checks" (`notes/n8n.md:187`). Here it is `type Waits`.
- 45 Pipedream apps copied, once per auth method (`notes/pipedream.md:117`).
- Cursor committed before the query (Windmill `hub:28410:25-34`; Activepieces `polling/index.ts:83-86`). The author never stores a cursor.

```rust
// ── contract, in the SDK ─────────────────────────────────────────────
pub trait Wire: Send + Sync + 'static {                 // http, sql.postgres, kafka, chat, engine: a dozen in total
    const KEY: &'static str;
    type Request: Serialize + DeserializeOwned + Send;  // what the journal and the dry run show; holds no secret
    type Reply: Send;
    type Opening: Send;                                 // the part only a credential may write
}
pub trait Exchange: Form {
    const KEY: &'static str;
    const EFFECT: Effect;                               // Read | SameKeyTwiceIsOnce | Unknown
    type Kind: Kind<Self>;                              // Once | Watched | Pages | RemoteJob | Items | Hooked…
    type Over: Wire;
    type Out: Form;
    fn metadata() -> Metadata;
    fn request(&self, op: &OperationId) -> Result<<Self::Over as Wire>::Request>;
    fn reply(&self, reply: <Self::Over as Wire>::Reply) -> Result<Self::Out>;
}
pub trait Kind<E: Exchange> { const NAME: &'static str; }
impl<E: Exchange> Kind<E> for Once    { const NAME: &'static str = "once"; }
impl<E: Watch>    Kind<E> for Watched { const NAME: &'static str = "watched"; }   // no E0119: one marker per kind
pub trait Watch: Exchange {
    type Cursor: Form;  type Event: Event;
    fn since(&self, request: &mut <Self::Over as Wire>::Request, at: Option<&Self::Cursor>);
    fn found(&self, out: Self::Out) -> (Vec<Self::Event>, Self::Cursor);
}
/// Several calls, a wait or a tool call: an explicit state machine with durable state.
pub trait Script: Form {
    const KEY: &'static str;
    type State: Form;  type Over: Wire;  type Waits: Waits;  type Out: Form;     // Waits = Never | Person<T> | Callback<T>
    fn step(&self, state: Self::State, got: Got<Self>) -> Result<Next<Self>>;    // Send | Wait | Sleep | Done
}
pub trait Connection: Form { const KEY: &'static str; type Speaks: Wire; fn metadata() -> Metadata; fn at(&self) -> Address; }
pub trait Unlocks<W: Wire>: Credential { fn unlock(&self, opening: &mut W::Opening) -> Result<()>; }

// ── N2 ───────────────────────────────────────────────────────────────
#[derive(Form)] pub struct Query { sql: String, parameters: Vec<Value> }
#[derive(Form)] pub struct Rows { rows: Vec<Value> }
impl Exchange for Query {
    const KEY: &'static str = "postgres.query";
    const EFFECT: Effect = Effect::Read;
    type Kind = Once;
    type Over = Sql;
    type Out = Rows;
    fn metadata() -> Metadata { Metadata::new("Query PostgreSQL", "Reads rows with one SQL statement") }
    fn request(&self, _: &OperationId) -> Result<Statement> { Ok(Statement::read(&self.sql, &self.parameters)) }
    fn reply(&self, reply: Fetched) -> Result<Rows> { Ok(Rows { rows: reply.rows }) }
}

// ── N15 ──────────────────────────────────────────────────────────────
#[derive(Form)] pub struct NewMail { label: Option<String> }
impl Exchange for NewMail {
    const KEY: &'static str = "gmail.new_mail";
    const EFFECT: Effect = Effect::Read;
    type Kind = Watched;                                // without `impl Watch` this line does not compile
    type Over = Http;
    type Out = History;
    fn metadata() -> Metadata { Metadata::new("New mail", "Starts a run for each new message") }
    fn request(&self, _: &OperationId) -> Result<HttpRequest> {
        Ok(HttpRequest::get("/gmail/v1/users/me/history").query("labelId", self.label.as_deref().unwrap_or("INBOX")))
    }
    fn reply(&self, reply: HttpReply) -> Result<History> { reply.json() }
}
impl Watch for NewMail {
    type Cursor = u64;
    type Event = Mail;
    fn since(&self, request: &mut HttpRequest, at: Option<&u64>) { if let Some(at) = at { request.set_query("startHistoryId", at) } }
    fn found(&self, out: History) -> (Vec<Mail>, u64) { (out.mails, out.id) }
}

// ── R2 ───────────────────────────────────────────────────────────────
#[derive(Form)] pub struct Api { base_url: Url }
impl Connection for Api {
    const KEY: &'static str = "http.api";
    type Speaks = Http;                                 // alternative auth: nothing to write
    fn metadata() -> Metadata { Metadata::new("HTTP API", "Any HTTP API: its address, limits and account") }
    fn at(&self) -> Address { Address::of(&self.base_url) }
}
// S3: a third-party plugin that has never heard of http.api
#[derive(Form)] pub struct LinearKey { #[form(secret)] key: Secret }
impl Unlocks<Http> for LinearKey { fn unlock(&self, o: &mut HttpHeaders) -> Result<()> { o.set("Authorization", &self.key) } }
// plugin: Plugin::new("linear").exchange::<ListIssues>().connection::<Linear>().unlocks::<Http, LinearKey>()
```

**The rest of the kinds**
- Each kind is one more pure trait: `Paged` (where the cursor goes, what comes next), `Job` (look, state, cancel), `Items` (one result per item), `Hooked` (leave, event; the signature rule is data), `Streamed` (delta from a chunk).
- `Next::Wait` holds a question that cannot be built when `Waits = Never`, so an undeclared wait does not compile.
- The engine is a wire. If, for-each and "call a workflow" are requests to it.
- **Who writes I/O?** The owner of a wire, once: open, send, reset, close. That holds the pool (R1) and the tunnel (R3).
- A credential minted from a credential (C2) is an exchange signed by its parent. OAuth2 refresh is the same thing.

**Versions.** The exchange, the connection and the credential form each have a version and the same declarative steps. The need is one unnamed `via`, so there is nothing to rename. New duty: `Request` is stored in the journal, so a wire's request type must stay readable across deployments.

**In the document**
```json
{ "id": "load", "do": "postgres.query", "v": 2, "via": "conn_orders",
  "data": { "sql": "SELECT * FROM orders WHERE id = $1", "parameters": [null] },
  "sources": [ { "kind": "reference", "path": "/parameters/0", "node": "order", "output": "/id" } ] }
```
A connection is `{ "connection": "http.api", "v": 1, "data": { "base_url": "…" }, "login": "cred_…", "behind": null }`. `login` accepts any credential that unlocks the `http` wire. Example journal entry: `{ "op": "01J…", "over": "http", "request": { "method": "GET", "path": "/history" }, "signed_by": "cred_…#7" }`.

**Strongest argument.** Most of what an author gets wrong cannot be written: a leaked secret, a cursor saved too early, an unjournaled effect, a retry of a payment, a pool per call.
- A test of an action needs no async runtime and no mock: call `request`, call `reply` (checked).
- A person who approves an agent's tool call can be shown the exact request.
- Async code exists once per wire and not once per component (`dyn Erased<W>`, checked). That is the best starting point for S15.

**Most dangerous weakness.** Inversion of control.
- As soon as an action needs two dependent calls, the author leaves the pleasant contract and writes a `Script` by hand. By the counts above about 1 action in 10 has two or more `await`s, and those are often the valuable ones (chunked upload, create then attach).
- Two connections on one node (S2) need a compound wire. Nothing in the simple contract covers it.
- Vendor SDKs that own their transport (AWS, gRPC clients, `rdkafka`) can only live inside a wire. An integration with an unusual protocol waits until somebody writes one.
- If authors push for "just give me the client", the escape hatch destroys every guarantee above.

**Constraints touched.** "Every external effect goes through a resource handle" becomes stronger: the author does not get the handle. `docs/INTEGRATION_MODEL.md` changes, because a credential may have a parent.

---

## Idea 3 — All Needs Are Fields

**Core claim.** A component is the struct the user fills in. Whatever it needs is a field, at any depth: a database, an account, another workflow, and also the clock, the durable cursor, the webhook address and a person's answer. One trait serves actions, triggers, resources and credentials; they differ only in what `run` gives back.

**Grows from**
- Pipedream: "Everything it needs is a prop": the account, the timer (904 uses), the HTTP endpoint (479), the key-value store (1,230), in "one list of declared needs, visible before the run" (`notes/pipedream.md:7,94`).
- OpenTelemetry: the field type names a *capability*, not a component (`config/configdbauth/configdbauth.go:40-80`; `notes/otel-collector.md` §4b).
- Prefect: "the annotation *is* the slot", stored as rows apart from the payload (`notes/prefect.md` §4).
- Terraform: the only real upgrades of stored state (`resource/resource.go:176-185`).

**Scars avoided**
- Vector: one role per component, then one component needed three (`src/config/enrichment_table.rs:59-71`).
- Prefect: references in lists and unions are not stored as references (bdocs:158-160). Here a reference has an address, not a field name.
- Windmill: references inside data needed an injection defence (`backend/windmill-common/src/variables.rs:32-236`).
- OpenTelemetry: references typed in the config but checked only at `Start` (`otelcol/collector.go:391-418`).
- Terraform: capabilities found by down-cast break under wrapping (`[A] wrap.go:701-797`).

```rust
// ── contract, in the SDK ─────────────────────────────────────────────
pub trait Form: Send + Sync + Sized + 'static { const NEEDS: &'static [Need]; /* schema, decode */ }   // derived
pub struct Need { pub at: &'static str, pub what: What }
pub enum What { Data, Component(&'static str), Engine(Give), Inside(&'static [Need]) }
pub enum Give { Clock, Endpoint, Kept, Answer, Operation, Output }      // a new kind in 2028 = one more line here

pub trait Component: Form {
    const KEY: &'static str;
    type Out: Outcome;
    fn metadata() -> Metadata;
    fn upgrades() -> Upgrades { Upgrades::none() }
    fn offers(_: &mut Offers<Self::Out>) {}                             // capabilities others may ask for
    fn run(self) -> impl Future<Output = Result<Self::Out>> + Send;
}
pub trait Outcome { const TAKES: &'static [Give] = &[]; const NAME: &'static str; }
impl<T: Form> Outcome for T { .. }                                      // a plain result: an action
impl<E: Event, C> Outcome for Each<E, C> { TAKES = [Clock, Endpoint] }  // starts runs: a trigger
impl<T: Form> Outcome for Step<T> { TAKES = [Clock, Endpoint, Answer] } // Done(T) | Again(Pause)
// Open<L> shared, Pooled<L> leased, Grant<S> a secret with an end date: others may refer to these
pub struct Ref<T: Target + ?Sized>(..);                                 // derefs to the live thing
impl<C: Component> Target for C where C::Out: Lends { .. }              // Ref<Query> does not compile

pub const fn entry<C: Component>() -> Entry {                           // the whole registry is a const
    const { assert!(fits::<C>(), "this outcome needs a field that can bring it about") }
    Entry { key: C::KEY, out: <C::Out as Outcome>::NAME, needs: C::NEEDS }
}

// ── N2, and the resource it needs ────────────────────────────────────
#[derive(Form)] pub struct Database { host: String, login: Ref<BasicAuth>, tunnel: Option<Ref<dyn Dial>> }
impl Component for Database {
    const KEY: &'static str = "postgres.database";
    type Out = Pooled<Connection>;
    fn metadata() -> Metadata { Metadata::new("PostgreSQL database", "Its address, limits and login") }
    async fn run(self) -> Result<Pooled<Connection>> {
        Ok(Pooled(Connection::login(&self.host, &self.login, self.tunnel.as_deref()).await?))
    }
}
#[derive(Form)] pub struct Query { db: Ref<Database>, #[form(expressions = forbidden)] sql: String, parameters: Vec<Value> }
impl Component for Query {
    const KEY: &'static str = "postgres.query";
    type Out = Rows;
    fn metadata() -> Metadata { Metadata::new("Query PostgreSQL", "Reads rows with one SQL statement") }
    async fn run(self) -> Result<Rows> { Ok(Rows { rows: self.db.lease().await?.read(&self.sql, &self.parameters).await? }) }
}
// what #[derive(Form)] emits for the needs of `Query`
impl Form for Query { const NEEDS: &'static [Need] = &[
    Need { at: "db", what: Ref::<Database>::WHAT }, Need { at: "sql", what: String::WHAT }, Need { at: "parameters", what: Vec::<Value>::WHAT }]; }

// ── N15 ──────────────────────────────────────────────────────────────
#[derive(Form)] pub struct NewMail { gmail: Ref<Api>, label: Option<String>, every: Every, seen: Kept<u64> }
impl Component for NewMail {
    const KEY: &'static str = "gmail.new_mail";
    type Out = Each<Mail, u64>;
    fn metadata() -> Metadata { Metadata::new("New mail", "Starts a run for each new message") }
    async fn run(self) -> Result<Each<Mail, u64>> {
        let ask = HttpRequest::get("/history").query("startHistoryId", self.seen.or(0));
        let page: History = self.gmail.send(ask).await?.json()?;
        Ok(Each::new(page.mails).keep(&self.seen, page.id))             // events and cursor: one commit
    }
}

// ── R2 ───────────────────────────────────────────────────────────────
#[derive(Form)] pub enum Auth {
    Nobody,
    Key { header: String, key: Ref<ApiKey> },                           // `header` exists only where it means something
    Basic { login: Ref<BasicAuth> },
    Account { account: Ref<dyn SignHttp> },                             // S3: whatever offers it
}
#[derive(Form)] pub struct Api { base_url: Url, auth: Auth }
impl Component for Api {
    const KEY: &'static str = "http.api";
    type Out = Open<HttpClient>;
    fn metadata() -> Metadata { Metadata::new("HTTP API", "Any HTTP API: its address, limits and account") }
    async fn run(self) -> Result<Open<HttpClient>> { Ok(Open(HttpClient::new(self.base_url, self.auth)?)) }
}
// in a credential: fn offers(o: &mut Offers<Self::Out>) { o.put::<dyn SignHttp>(|login| login) }
```

**Kinds without kind traits**
- `Pause` can only be made by a field (`self.verdict.ask(..)`, `self.clock.after(..)`), so a component without such a field cannot wait.
- `Each` without a clock or an endpoint stops the build: `error[E0080]: evaluation panicked: this outcome needs a field that can bring it about: Each a clock or an endpoint …` (checked).
- Phases arrive as a value: `match self.hook.moment() { Attach => .., Delivery(d) => .., Detach => .. }`, checked for completeness by the compiler.

**Versions.** One mechanism for actions, triggers, stored resources and credentials, because all four are forms. References have addresses, so the same steps move them: `Upgrades::to(2).rename("/database", "/db").rename("/statement", "/sql")`. For `http.api`: `.nest("/token", "/auth/account/account")`. This is all of S5.

**In the document**
```json
{ "id": "load", "use": "postgres.query", "v": 2,
  "data": { "db": null, "sql": "SELECT * FROM orders WHERE id = $1", "parameters": [null] },
  "sources": [ { "kind": "reference", "path": "/parameters/0", "node": "order", "output": "/id" } ],
  "refs": [ { "path": "/db", "to": "cmp_orders" } ] }
```
A trigger, a saved database and a saved credential have the same shape: `{ "use": "http.api", "v": 2, "data": { "base_url": "…", "auth": { "account": { "account": null } } }, "refs": [ { "path": "/auth/account/account", "to": "cred_…" } ] }`. `Kept` fields never appear in a document. A reference is never a string inside `data`, so S9 holds.

**Strongest argument.** One concept to learn. The answers to "what does it need", "what is in the form", "what must exist before the run", "who uses this credential" and "what may a model fill in" all come from one walk over one type. Needs inside lists and union variants (S13), alternative auth (S1), two of a kind (S2) and resource → resource (R3) are not features; they are what a struct can already say.

**Most dangerous weakness.** One `run` for everything hides the phases.
- A webhook, a remote job or an approval is a `run` that is *entered again*, and the author must look at the fields to learn why. It is Activepieces' BEGIN/RESUME (`wait-for-approval.ts:29-44`) with better types. Two waits in one component is a hand-written state machine.
- The kind emerges from the fields. A harmless-looking edit (removing `every`) changes what the component *is*. The compiler reports it at the registry, not at the edited line.
- Moving a field is now a data migration for bindings too. Addresses in lists (`/tools/3/account`) shift when the user reorders the list.
- In the checked sketch a `Ref` is a snapshot. For S4 a grant held by a live client must be read per use (`account.now()`); otherwise every token refresh rebuilds the client. The type has to force this, and the sketch does not yet do it.

**Constraints touched.** `Component::Kind`, `Action`, `Provider`, `Credential` and `ActionResult` are replaced. `const KEY`, `*Metadata` → `*Definition` and "`data` never becomes a reference" stay.

---

## How each idea says every kind

"Weak" means it can be said, but the contract stops helping.

| | 1. Service With Verbs | 2. Wire Exchange | 3. All Needs Are Fields |
|---|---|---|---|
| N1 pure | verb on a service that connects to nothing | small separate trait `Pure` | no refs, plain `Out` |
| N3 effect once | `call.effect(key, ..)`; **weak**: a hidden call is possible | request stored before it is sent; `EFFECT`; optional `Settles` question | field `op: Operation` + the journaled handle, as today |
| N4 paged | last argument `Paging<C>` | `Paged` | `at: Kept<C>` + `Step` |
| N5 batch | gives `Items<T>` | `Items` | gives `Items<T>` |
| N6 remote job | returns `impl Job` | `Job` (look, state, cancel) | `job: Kept<Id>`, `clock: Clock`; cancel is a moment; **weak** |
| N7 flow | verbs on `Engine` | requests on the engine wire | field `body: Body<Item>` + `Step` |
| N8, N9, N10 waits | verbs on `Engine`; last argument `Answered<T>` | `Script`, `Waits = Person<T>` or `Callback<T>` | fields `Clock`, `Answer<T>`, `Callback<T>` |
| N11 sub-workflow | verb on `Engine` | exchange on the engine wire | `flow: Ref<Workflow<In, Out>>` |
| N12 stream | gives `Streamed<Delta, T>` | `Streamed` | field `tokens: Output<Delta>` |
| N13 agent | `with` list of (verb, service); **weak** for unions | `Script` on the chat wire; tools are engine commands | `tools: Vec<Tool>`, each tool with its own refs |
| N14 schedule | verb on `Engine` | built into the engine | `every: Cron`, gives `Each` |
| N16 webhook | returns `impl Hook` | `Hooked`; the subscription id is the first `Out` | field `Endpoint` with three moments |
| N17 stream trigger | returns `impl Feed` | wire with a stream reply; the engine acks | `Endpoint` over `Ref<Kafka>`; the engine acks |
| N18 scope | hold the `&mut` lease for the body | send the whole body down one session (needs nothing from authors) | `Body` field; the scope replaces the refs inside |
| R1, R3 | `&mut self`; `Through` | owner of the wire; `behind` | `Pooled<L>`; a `Ref` field |
| C1, C2 | `issue` / `renew`; `From` | the token call is an exchange; signed by the parent | gives `Grant { until }`; field `parent: Ref<AwsKeys>` |

## Lines the author writes

Counted after `rustfmt` on code with the macros and derives in place, without comments and without the shared `Mail` / `History` types. The service logic is identical in all three.

| | 1. Service With Verbs | 2. Wire Exchange | 3. All Needs Are Fields |
|---|---:|---:|---:|
| N1 set fields | 12 | 15 | 15 |
| N2 `postgres.query` | 18 | 25 | 28 |
| N15 `gmail.new_mail` | 13 | 33 | 19 |
| R2 `http.api`, any account | 21 | 14 | 22 |
| the database behind N2, once per service | 21 + the driver | 14; the wire's owner writes the driver | 18 + the driver |

## Where the three differ under stress

| | 1. Service With Verbs | 2. Wire Exchange | 3. All Needs Are Fields |
|---|---|---|---|
| S2 two databases on one node | named extra argument `On<Postgres>` | **weak**: a compound wire | two fields |
| S4 rotation | shared: read per call (`login.now()`); pooled: new connections get the new login | best: HTTP is signed per request; in SQL new connections get the new login | open question, see the weakness |
| S5 upgrade | versions per verb and per settings; main need has no name | the same, plus stored requests must stay readable | one mechanism for everything |
| S7 agent tool | the model sees the method's input, never `on` | the same, and approval shows the exact request | form minus refs minus filled fields |
| S10 crash after the effect | depends on the author using `Call` | best: request and key are stored before sending | depends on the handle, as today |
| S13 need in a list or union | list only | **weak**: tools yes, connections no | both |
| Cost from 0.47.0 | medium: resources become services, a large new macro | high: every action is rewritten, wires for HTTP and SQL come first | high: one trait replaces four families, new `refs` in stored documents |

## Considered and rejected — the function signature as the contract

`async fn query(db: On<Database>, input: Input<Statement>) -> Result<Rows>` in the style of axum handlers, Windmill's `main(args…)` and Sayiir's `#[inject]`. It is the shortest N2 of all and needs no macro. Rejected for three reasons:

1. **A function argument has a type but no name that Rust can read.** Two `On<Database>` arguments cannot be told apart in the form, in the document or in an upgrade. Sayiir has exactly this limit: dependencies are keyed by `TypeId`, so two Postgres connections need two newtypes (`sayiir-core/src/deps.rs`; `notes/rust-engines.md` §4). A macro that reads the names turns it into Idea 1 without the shared connection.
2. **A need inside a list or a union (S13, S1) has no place in a signature.** Auth alternatives would become N optional arguments, which is pain P1 again.
3. **Arity becomes API.** Handler traits are implemented per tuple length. Temporal paid with 76 overloads in Python and `MultiArgs2..6` in Rust (`notes/temporal.md` §11.1), and one wrong argument type gives "trait `Handler<_>` is not implemented for fn item" with no hint which argument.
