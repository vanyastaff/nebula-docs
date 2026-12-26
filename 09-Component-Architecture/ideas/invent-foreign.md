# Two inventions brought in from other fields

Lens: structures that solved the same problem elsewhere and have not been used for the component contract of a workflow engine.

| | 1. Solved Warrants | 2. Rows and Facets |
|---|---|---|
| Comes from | object capabilities (attenuation, powerbox), type-class resolution, `Cargo.lock` | the entity-component-system of games |
| What is a component? | a form plus the **acts** it may perform | nothing: there are rows, **facets** on them, and rules |
| Unit of authoring | the form, a struct of warrants, one `run` | one facet (a struct) and one `async fn` |
| Where do parameters live? | in the form | in the facets of the row |
| How is a need declared? | "I will do this act, for this host"; the engine **finds** who can | an argument `On<Pool>` of the rule; a link on the row |
| What makes a kind? | the warrants it holds from the engine (start a run, wake me) | the **adjectives** on the row: `watch`, `all_pages`, `approve` |
| How do versions move? | the form has steps; bindings are never migrated, they are solved again | each facet has its own version and steps, for nodes, connections and credentials alike |
| Stored | workflow without ids, plus a lock with reasons | one table: row, facet, version, data |
| Bug class it removes | the confused deputy: a node acts with an authority that was meant for something else | the twin: the same operation written again as trigger, tool or paged version, then drifting |

**What was checked.** Both compile and run in `/tmp/invent-foreign` (rustc 1.100.0, edition 2024, std only; stubs for JSON, serde, HTTP, SQL and the
model): `src/warrant.rs` + `warrant_plugins.rs`, `src/facet.rs` + `facet_plugins.rs`, 16 tests pass. Covered with code: the contracts, N2, N3, N13, N15, R2, S13 for both, and also
R3, S2, S3 for idea 1 and N4, N6, S3, S4 for idea 2. The solver of idea 1 and the dry walk of idea 2 are real code, not prose. Derive output is written by hand or by a
`macro_rules!` stand-in; no proc macro exists. The sketches below are shortened from that crate; `metadata()`, `Fixed<T>`, `Mail`/`History` and the HTTP client are only in the
sketches. Not built: storage, a real crash, parking a turn that waits for a yes, upgrade steps, option loaders, C2, rules for the end of a row (`Leaves`, cancel), and the kinds that appear only in the table at the end. Compiler messages quoted here are real.

**Prior art I had to concede.** I searched the rival sources for these concepts instead of assuming they are absent:
- *Attenuation exists, in small pieces.* Inngest's experimental agents carry a macaroon-style grant with a function `attenuate`, but it can narrow only `exp`, `depth` and `idle` (`inngest-js … experimental/agents/agent/grant.ts:69,364`).
  Windmill caps the API token of a step and of an agent tool with scope strings, "on top of the agent step's own restriction" (`windmill-types/src/flows.rs:795, 1120`). n8n limits a credential to domains. Obelisk comes closest to a real cut: the operator lists host, method
  and a URL pattern for each component in the deployment file (`rust/obelisk/app-help.toml:65-92`). All of these are written by hand beside the component, for HTTP or for the engine's own API. In none does the component say what it is going to do, none reaches a field such as an amount,
  none counts uses, and only Windmill's is set per node (and limits what the step may ask of Windmill, not of the service).
- *Solving exists once, crudely.* Camel fills an option when "exactly one instance of type" is in the registry; with two it returns null and says nothing (`LifecycleStrategySupport.java:253-267`, `BeanRepository.java:95-107`).
  35 Airflow provider classes in the checkout fall back to a default connection *name* that the author of the DAG never sees (`default_conn_name = …`).
- *ECS exists in Reflow*, for the data of a game: "Entities are data, not actors … Systems are DAG actors" (`rust/reflow/docs/architecture/asset-db.md`). The workflow node itself stays an ordinary actor with ports; nobody makes the *node* the entity.

---

## 1. Solved Warrants

**Core claim.** A component never says which connection it needs, only which acts it will perform and for whom; a small solver finds the one saved connection that can do it, and the component receives not
the connection but a warrant: a narrowed, countable right to perform that act, with the reason written down.

**The field, and where the analogy breaks**
- *Object capabilities*: authority is an object you hold; you can hand on less, never more; the powerbox is the dialog where the user's click *creates* the authority. **Breaks:** a capability system needs a language without ambient
  authority. A Rust plugin in our process can open a socket by itself. So a warrant is a discipline with an audit trail and a lint (`disallowed_methods`), not a sandbox; that is the same trust as today (canon §12.6).
- *Type-class resolution with dictionary passing*: "I need `Show [a]`" is answered by exactly one chain of instances, or by an error that names both. **Breaks:** instances are fixed when you compile; connections change every day. Hence the lock.
- *Cargo*: requirements in one file, the answer in another. **Breaks:** our problem is easier. There is no version search and no backtracking: one candidate or a refusal, so the errors stay readable.

**Why no rival has it.** Apart from Camel's autowiring, all store an id or a name, chosen for each node. The cost is visible: n8n's AI builder writes credential names, the SDK turns them into `undefined`, and 844 lines in a separate channel put ids back
(`resolve-credentials.ts`, quoted in `ideas/editor.md`); in Activepieces a Slack connection can be given to a Sheets step, and the check is behind a flag that is off (`notes/activepieces.md:109`).

```rust
// ── contract (Core) ──────────────────────────────────────────────────────────────────────────────
/// One thing that can be done, as plain data. Owned by the crate of the protocol. Today's `Operation<R>` without the `R`.
pub trait Act: Data { const KEY: &'static str; const POWER: Power; type Where: Where; type Reply: Data; }
pub enum Power { Read, Idempotent, Write, Start, Wake }
/// The right to perform one act. No public constructor, no way to the connection behind it.
pub struct Warrant<A: Act> { /* chain of ids, performer, cuts, who must say yes, ledger */ }
impl<A: Act> Warrant<A> {
    pub async fn perform(&self, act: A) -> Result<A::Reply> {
        let shown = act.write();
        for cut in &self.within { cut.admits(&shown)?; }            // /cents <= 5000, /path starts with …
        if let Some(role) = &self.yes { self.books.said_yes(&self.chain[0], role, &shown)?; }   // a yes is for exactly this act
        let op = self.books.open(self, A::KEY, shown)?;             // the ledger row is written before the call; a spent `times` is refused here
        let reply = self.by.go(act, op).await;
        self.books.close(op, reply.is_ok());
        reply
    }
}
pub trait Component: Form { const KEY: &'static str; type May: May; fn metadata() -> Metadata; fn asks() -> <Self::May as May>::Asks; }
/// A node that ends in one turn; and a node that rests between turns. `impl<T: Once> Turns for T` connects them.
pub trait Once: Component  { type Out: Data; fn run(&self, may: &Self::May) -> impl Future<Output = Result<Self::Out>> + Send; }
pub trait Turns: Component { type Keep: Data; type Out: Data; fn turn(&self, keep: Option<Self::Keep>, may: &Self::May) -> impl Future<Output = Result<Next<Self>>> + Send; }
pub enum Next<C: Turns> { Done(C::Out), Again(C::Keep, Woken) }     // `Woken` is made only by a warrant of the engine: Clock, Asking<T>, Door<T>, Tools
/// A resource or a credential: there is no difference between them.
pub trait Opens: Component { type Live: Send + Sync + 'static; const DOES: &'static [Does]; fn open(&self, may: Self::May) -> impl Future<Output = Result<Self::Live>> + Send; }
pub trait Covers<A: Act>: Opens<Live: Perform<A>> { fn covers(&self, at: &A::Where) -> bool; }       // the head of the "instance"
pub trait Perform<A: Act>: Send + Sync { fn perform(&self, act: A, op: OpId) -> impl Future<Output = Result<A::Reply>> + Send; }

// ── R2: http.api. No sign-in in the form, no list of eight slots ─────────────────────────────────
#[derive(Form)] pub struct Api { base_url: Fixed<Url> }             // `Fixed`: no expression, because an account is chosen by it
#[derive(May)]  pub struct ApiMay { sign: Option<Warrant<http::Sign>>, dial: Option<Warrant<net::Dial>> }
impl Component for Api {
    const KEY: &'static str = "http.api"; type May = ApiMay;
    fn metadata() -> Metadata { Metadata::new("HTTP API", "Any HTTP API: its address and limits") }
    fn asks() -> ApiAsks { ApiAsks { sign: Ask::at(Host::field("/base_url")), dial: Ask::at(Host::field("/base_url")) } }   // data, read without an instance
}
impl Opens for Api {
    type Live = Client; const DOES: &'static [Does] = &[Does::of::<Self, http::Get>(), Does::of::<Self, http::Send>()];
    async fn open(&self, may: ApiMay) -> Result<Client> { Client::new(&self.base_url, may) }        // signs per request, so a rotated login needs no hook
}
impl Covers<http::Get> for Api { fn covers(&self, at: &Host) -> bool { self.base_url.host() == at.host } }
// S3, a plugin that never heard of http.api:  impl Covers<http::Sign> for AcmeKey { fn covers(&self, at: &Host) -> bool { at.host == "api.acme.io" } }

// ── N2 and N3 ────────────────────────────────────────────────────────────────────────────────────
#[derive(Form)] pub struct Query { sql: Fixed<String>, parameters: Vec<Value> }
#[derive(May)]  pub struct QueryMay { db: Warrant<pg::Read> }
impl Component for Query { const KEY: &'static str = "postgres.query"; type May = QueryMay; /* metadata */ fn asks() -> QueryAsks { QueryAsks { db: Ask::any() } } }
impl Once for Query { type Out = Rows;
    async fn run(&self, may: &QueryMay) -> Result<Rows> { Ok(Rows { rows: may.db.perform(pg::Read { sql: self.sql.clone(), parameters: self.parameters.clone() }).await? }) }
}
impl Once for GiveBack { type Out = String;                         // May { money: Warrant<stripe::Refund> }; `op` becomes the Idempotency-Key in `Perform<Refund> for Stripe`
    async fn run(&self, may: &GiveBackMay) -> Result<String> { may.money.perform(Refund { charge: self.charge.clone(), cents: self.cents }).await }
}
// what #[derive(May)] emits: it never looks at the name of a type, every field type implements `Held`
pub struct QueryAsks { pub db: <Warrant<pg::Read> as Held>::Ask }   // a forgotten ask is E0063 "missing field"
impl May for QueryMay {
    const CARD: &'static [Slot] = &[Slot { name: "db", act: <Warrant<pg::Read> as Held>::ACT, power: <Warrant<pg::Read> as Held>::POWER, how: <Warrant<pg::Read> as Held>::HOW }];
    type Asks = QueryAsks;
    fn wants(a: QueryAsks) -> Vec<Want> { vec![<Warrant<pg::Read> as Held>::want("db", a.db)] }
    fn take(hand: &Hand) -> Result<Self> { Ok(Self { db: Held::take("db", hand)? }) }
}
pub static QUERY: Kind = node::<Query>();                           // const; `read_only` and `trigger` are computed from CARD, nobody declares them

// ── N15 ──────────────────────────────────────────────────────────────────────────────────────────
#[derive(May)] pub struct NewMailMay { gmail: Warrant<http::Get>, start: Starts<Mail>, clock: Clock }
//  asks: gmail: Ask::at(Host::is("gmail.googleapis.com")).only(starts("/path", "/gmail/v1/users/me/history"))   ← in the catalog, and enforced
impl Turns for NewMail { type Keep = u64; type Out = ();
    async fn turn(&self, seen: Option<u64>, may: &NewMailMay) -> Result<Next<Self>> {
        let page: History = may.gmail.perform(history(&self.label, seen)).await?.json()?;
        if seen.is_some() { for mail in page.mails { may.start.run(&mail.id.clone(), mail); } }
        Ok(Next::Again(page.id, may.clock.after(MINUTE)))           // mark and started runs: one commit
    }
}

// ── N13. The agent decides nothing about permission, so there is nothing to forget ───────────────
#[derive(May)] pub struct AgentMay { model: Warrant<chat::Say>, tools: Tools }
impl Turns for Agent { type Keep = Vec<Message>; type Out = String;
    async fn turn(&self, keep: Option<Vec<Message>>, may: &AgentMay) -> Result<Next<Self>> {
        let mut log = keep.unwrap_or_else(|| vec![Message::user(&self.goal)]);
        log.extend(may.tools.answers());                            // also "refused: the warrant is spent: 2 of 2 used"
        let said = may.model.perform(chat::Say { log: log.clone(), tools: may.tools.cards() }).await?;
        if said.wishes.is_empty() { return Ok(Next::Done(said.text)) }
        log.push(said.clone().into());
        Ok(Next::Again(log, may.tools.run(&said.wishes).await))     // child nodes, each with warrants cut from the agent's
    }
}

// ── S13 and S2. Writing through `from` does not compile: E0308, expected `Read`, found `Write` ──
#[derive(May)] pub struct CopyMay { from: Warrant<pg::Read>, into: BTreeMap<String, Warrant<pg::Write>> }      // named rows, never numbered
```

**How the solver answers** (one function of 27 long lines in the scratch crate). For an act and its facts it takes the saved connections whose kind does this act, asks `covers`, applies the name if a person gave one, and drops those that grant this holder nothing.
Exactly one must remain; its own asks are solved the same way. Real results: `postgres.read` → *orders*, whose host `db.internal` made it also find `ssh.tunnel` *bastion*, though nobody wired a tunnel. The host `api.github.com` with only a Slack token
saved → "nobody signs", not "the Slack token". Two databases → `Which { act: "postgres.read", names: ["orders", "warehouse"] }`. An account that exists but is closed to this workflow → `till fits but grants other nothing`.

**Narrowing has three sources and one direction.** The author (`only`), the person who builds the workflow (`within`), and the owner of the connection (`grants`). The first matching grant opens the door; every further one that matches applies as well, so it can only narrow.
The number of uses is **counted in the operation ledger**, not kept in a counter, so it cannot drift from what was really sent; an effect with an unknown end counts as used. The test: a model wishes for refunds of 30, 90, 20 and 1 euro
under "at most 50, twice"; the ledger has two rows and the model reads the two refusals.

**An approval is a missing grant.** A grant may say `"yes": "role:support-lead"`. Then the solver binds everything and leaves one thing open: the person sees the act itself (`refund ch_81, 90.00`) and the answer *is* the authority, for this act only. The same
charge with one cent more needs a new yes (tested).

**Stored.** The workflow holds words, never ids. Most nodes have no `asks` at all.
```json
{ "id": "load", "do": "postgres.query", "v": 2, "asks": { "db": { "name": "orders" } },
  "data": { "sql": "SELECT id FROM orders WHERE customer = $1", "parameters": [null] },
  "sources": [ { "kind": "reference", "path": "/parameters/0", "node": "hook", "output": "/body/customer" } ] }
{ "id": "triage", "do": "agent.loop", "v": 1, "data": { "goal": "Answer the customer" },
  "tools": { "refund": { "do": "stripe.give_back", "v": 1, "data": { "charge": null, "cents": null },
      "sources": [ { "kind": "model", "path": "/charge" }, { "kind": "model", "path": "/cents" } ],
      "within": { "money": [ { "at": "/cents", "max": 5000 }, { "times": 2, "per": "run" } ] } } } }
```
```json
// a saved connection: its owner says who may do what with it
{ "id": "con_till", "is": "stripe.account", "v": 1, "name": "Till", "data": {}, "sealed": "v3:9f0c…",
  "grants": [ { "act": "stripe.refund", "to": "support/*", "within": [ { "at": "/cents", "max": 20000 } ], "yes": "role:support-lead" } ] }
// the lock, written at activation, one per workspace; also the index "who uses this?"
{ "workflow": "wf_orders", "revision": 12, "workspace": "acme-prod", "warrants": [
  { "holder": "load", "ask": "db", "act": "postgres.read", "by": "con_orders", "because": "named orders", "uses": [
    { "ask": "route", "act": "net.dial", "by": "con_bastion", "because": "the only one that can net.dial for host = db.internal" } ] } ] }
```

**Versions.** The form has a version and declarative steps, as in #1292. A binding is an *output*, so there is nothing to migrate: rename the act's slot, or split one login into two alternatives (S5), and the next activation solves again and shows
the difference to the old lock. Only a name that a person wrote under `asks` has to move, with one step `rename_ask`. A running workflow keeps its lock; nothing changes under it until somebody activates or asks for a new solution, and then sees a diff.

**Strongest argument.** Here the answer to "what is this agent able to do, at most?" is a stored list with amounts and counts, and not a prompt. And the everyday work disappears: connect a Google account once and every Google node of every
workflow finds it; import a workflow into another workspace and it finds the accounts there or lists, in one go, what is missing and what almost fits (S8, S11). A person and a model write the same words, so there is no second channel for ids.

**Most dangerous weakness.** **Whether a workflow can be activated depends on the workspace, not only on the workflow.** Today there is one Google account and nothing needs saying; tomorrow somebody connects a second one, and every *new* activation stops with "which
one?". Running locks are safe, but the author who changed one line of SQL is asked about Gmail. The refusal is honest and still feels like a defect, and the tempting repair ("take the newest", "take the default") is exactly Airflow's hidden default name. Three more:
- *An act is a question and an answer.* `COPY`, `LISTEN`, gRPC streams and a borrowed transaction do not fit; they need live acts that the ledger cannot replay.
- *A cut sees fields, not meaning.* `/cents <= 5000` works; "only SELECT from `orders`" on SQL text does not. That limit belongs in the database role, and the UI must not suggest otherwise.
- *It is the longest to write* (table below), and somebody has to own `http::Sign` and `Host` like a public API, as in Contract Exchange.

**Not one of the 12.** Contract Exchange also separates the act from the supplier, but a person picks the supplier, and its author names the hole: "a contract says *shape*, not *sense*: a Slack token fits". Here the host is part of the need. Wire Exchange also makes
the request data, but the engine owns every protocol; here any plugin performs acts. Nobody else narrows, counts, or lets an approval create the right.

**What to graft if it loses**
1. *Facts in the need.* `Need<dyn HttpAuth>` plus `host` from the form removes the wrong choices from the picker of ideas 3, 7, 9 and 10, even if a person still picks.
2. *`within` on a tool, counted in the ledger.* Works on any design with a journaled handle: about 30 lines at the handle.
3. *A yes that is bound to the exact act* instead of a flag on the tool.
4. *`because` in the binding manifest.* The frozen manifest exists; the reason is one more column.
5. *Flags computed from the type list* (`read_only`, `trigger`, `can wait`), so a card cannot claim what the code does not hold (P3).

---

## 2. Rows and Facets

**Core claim.** A kind is an adjective, not a noun: a node, a pool and a credential are all rows with small typed facets on them, a plugin ships facets and rules, a rule is an `async fn` whose arguments say when it applies, and "trigger", "paged", "approved" or
"tool" are facets that anybody may put on any row.

**The field, and where the analogy breaks**
- *ECS*: an entity is an id, a component is data on it, a system is a function whose parameters are a query (`Query<(&A, &mut B), Without<C>>`). A game adds "burning" to a tree without a class `BurningTree`. Bevy shows that the queries work as ordinary function parameters on stable Rust.
- **Breaks in three places.** (1) A game runs *every* matching system on *every* entity each frame; we run exactly one rule on one row and then commit. (2) A game shrugs at a nonsensical combination; we must refuse it before the run, so there is a dry walk. (3) ECS is
  loved for memory layout; with a handful of rows and a database that argument is worth nothing here. What is taken is open composition, not speed.

**Why no rival has it.** Everywhere the kind is the noun, so every crossing is a new component or a new field in a closed struct:
- 11 of 18 Kestra polling triggers build one of their own tasks inside; the Postgres one copies 20 fields into `Query.builder()` (`plugin-jdbc-postgres/…/Trigger.java:76-98`). That copying has already drifted in AWS (`notes/kestra.md:58`).
- Activepieces has 7,559 actions only for models, and 236 of 750 pieces have them *next to* human ones for the same operation (`notes/activepieces.md:208`). Pipedream has 1,644 actions that expose one option loader (`notes/pipedream.md:159`).
- n8n makes a tool by copying a node's description and adding `Tool` to its name, a type without an implementation (`notes/n8n.md:152`).
- Windmill comes closest: `retry`, `suspend`, `cache_ttl`, `sleep`, `mock` wrap any step. But they are among the 19 optional fields of one closed struct (`windmill-types/src/flows.rs:749-796`). A plugin cannot add a twentieth, and a trigger is not among them: there are 11 crates, one for each kind of trigger.

```rust
// ── contract (Core) ──────────────────────────────────────────────────────────────────────────────
pub trait Facet: Sized + Send + Sync + 'static { const KEY: &'static str; fn open(cell: &Cell) -> Result<Arc<Self>>; fn cell(self) -> Cell; /* metadata, version, steps */ }
pub enum Cell { Data(Json), Live(Arc<dyn Any + Send + Sync>) }      // live values (a pool) sit on rows too and are never stored
/// An argument of a rule. All arguments together are the condition under which the rule applies.
pub trait Take: Sized + Send { fn wants(w: &mut Wants); fn take(world: &World, row: &str) -> Result<Self>; }
//   F            the row has it              Option<F>    may have it
//   No<F>        the row lacks it            On<F, Name>  a need: F on this row, or on the row the link leads to
//   Each<F, N>   links with names (S13)      Kids<F>      what finished child rows left
//   Op           the identity of one effect; not Clone, so using it twice is E0382 "use of moved value"
/// What a rule leaves on the row. One rule, one commit.
pub trait Leave: Send + 'static { fn leaves() -> Vec<Vec<Change>>; fn leave(self) -> Vec<(Change, Option<Cell>)>; }
//   a facet, `Out<T>`, `Wake`, `Drop<F>`, a tuple of those, `Either<A, B>`; `leaves()` tells the possible results without running anything
pub fn rule<A, R: Leave, F: RuleFn<A, R>>(when: When, key: &'static str, f: F) -> Rule;      // RuleFn is implemented for functions of 1 to 6 arguments
pub enum When { Before, Act, After }                                // adjectives stand before or after the verb, in the order in which the row lists them

// ── N2 and N3 ────────────────────────────────────────────────────────────────────────────────────
#[derive(Facet)] #[facet(key = "postgres.query", name = "Query PostgreSQL", about = "Reads rows with one SQL statement")]
pub struct Query { sql: Fixed<String>, parameters: Vec<Value> }
async fn query(ask: Query, db: On<Pool>) -> Result<Out<Rows>> { Ok(Out(Rows { rows: db.read(&ask.sql, &ask.parameters).await? })) }

async fn refund(r: Refund, on: On<Stripe>, op: Op) -> Result<Out<String>> { Ok(Out(on.refund(op, &r.charge, r.cents).await?)) }

// ── R2. A way to sign in is whatever leaves `http.signs` on a row ────────────────────────────────
#[derive(Facet)] #[facet(key = "http.api", name = "HTTP API", about = "Any HTTP API: its address and limits")]
pub struct Api { base_url: Fixed<Url> }
#[derive(Live)] #[live(key = "http.client")] pub struct Client { http: Http }
async fn open_api(api: Api, signs: Option<On<Signs>>, route: Option<On<Route>>) -> Result<Client> { Ok(Client { http: Http::new(api.base_url, signs, route)? }) }
// S3, the whole plugin-acme:
#[derive(Facet)] #[facet(key = "acme.key", name = "Acme key")] pub struct AcmeKey { key: Secret }
async fn acme(k: AcmeKey) -> Result<Signs> { Ok(Signs::header("X-Acme-Key", k.key)) }
// C2: async fn assume(role: AssumeRole, base: On<AwsKeys, Base>) -> Result<(AwsKeys, Until)>

// ── one verb. N2, N4, N13 and N15 come out of it, and the author writes nothing more ─────────────
#[derive(Facet)] #[facet(key = "gmail.messages", name = "Messages", preset = "New mail: watch")] pub struct Messages { label: Option<String> }
async fn messages(ask: Messages, gmail: On<Client>, mark: Option<Mark<u64>>) -> Result<Out<Page<Mail>>> {
    let page: History = gmail.send(history(&ask.label, mark)).await?.json()?;
    Ok(Out(Page::since(page.mails, page.id)))
}
// plugin-core, once for every verb of every plugin:
async fn watch(w: Watch, page: Out<Page<Json>>, seen: Option<Mark>) -> Result<(Starts, Mark, Wake, Drop<Out<Page<Json>>>)> {
    let new = if seen.is_some() { page.0.items } else { vec![] };   // the first look only sets the mark
    Ok((Starts::once_each(new), page.0.next, Wake { after: w.every }, Drop::it()))       // starts, mark and next look: one commit
}
async fn all_pages(all: AllPages, page: Out<Page<Json>>, pile: Option<Pile>) -> Result<Either<(Pile, Mark, Drop<Out<Page<Json>>>), Out<Vec<Json>>>> { .. }
async fn approve(a: Approve, said: Option<Answer>) -> Result<Either<Go, Wake>> { .. }    // stands before the verb

// ── N13 ──────────────────────────────────────────────────────────────────────────────────────────
async fn think(a: Agent, model: On<Model>, talk: Option<Talk>, _: No<Wishes>) -> Result<Either<Out<String>, (Talk, Wishes)>> {
    let log = talk.map_or_else(|| vec![Message::user(a.goal)], |t| t.log);
    let (text, list) = model.say(&log).await?;
    Ok(if list.is_empty() { Either::This(Out(text)) } else { Either::That((Talk { log }, Wishes { list })) })
}
async fn gather(_: Wishes, mut talk: Talk, done: Kids<Out<Json>>) -> Result<(Talk, Drop<Wishes>)> { talk.log.extend(done.answers()); Ok((talk, Drop::it())) }
// the engine turns each wish into a child row: a copy of the tool's row, adjectives included, with only its empty places filled in

// ── S13, and N6: a rule for each situation instead of a position in the code ─────────────────────
async fn copy(c: Copy, from: On<Pool>, into: Each<Pool, Into_>) -> Result<Out<Report>> { .. }
async fn submit(job: RunJob, on: On<Databricks>, _: No<Submitted>, op: Op) -> Result<Submitted> { .. }
async fn look(at: Submitted, on: On<Databricks>) -> Result<Either<Out<Report>, Wake>> { .. }
pub fn plugin() -> Vec<Rule> { vec![rule(Act, "postgres.query", query), rule(Act, "gmail.messages", messages).gives(Shape::Page), rule(After, "watch", watch), /* … */] }
```
What `#[derive(Facet)]` emits for `Query`: the serde and schema code of today, and
```rust
impl Facet for Query { const KEY: &'static str = "postgres.query";
    fn open(c: &Cell) -> Result<Arc<Self>> { match c { Cell::Data(j) => from_json(j).map(Arc::new), Cell::Live(_) => Err(Fault::live()) } }
    fn cell(self) -> Cell { Cell::Data(to_json(&self)) } }
```

**The loop.** One function settles a node, a pool and a token: *apply the one rule that fits, commit what it leaves, until the row has the facet that was asked for* (`core.out` for a node, `postgres.pool` for a database). Whoever makes a facet comes before whoever may use it. Two
rules fit → error with both names. There is no resume path: after a crash the row has the facets it has, and they decide what comes next.

**Refreshing and paying twice are kept apart**, the objection that sank "one graph of derivations" (`ideas/operations.md`). A *lasting* row (connection, credential) makes a facet again when what it was made from has changed: rotating `acme.key` makes the client stale, with no hook written
(S4, tested). A row of a *run* never makes anything again: what it has is history. A rule that takes `Op` is refused on a lasting row (tested).

**Installing a plugin cannot change other rows.** A rule must ask for a facet of its own plugin, which is Rust's orphan rule, checked at admission (tested). Otherwise a stranger's rule on `postgres.query` would make every such node ambiguous.

**The dry walk.** `leaves()` is known without running, so activation walks every set of facets that a row can reach (2 to 6 states for the rows in the tests) with the same `pick` function that runs it. Real output:
```
`watch` needs pages and this row gives a value                                   postgres.query + watch
both `postgres.query` and `stripe.refund` apply to {"postgres.query", "stripe.refund"}
stuck at {"databricks.run_job", "databricks.submitted"}                          a job without a rule that looks at it
```

**Stored.** One shape for everything. `facets` is a list because the order of the adjectives has a meaning.
```json
{ "id": "load", "facets": [ { "postgres.query": { "v": 2, "sql": "SELECT …", "parameters": [null] } } ], "on": { "postgres.pool": "row_orders" }, "sources": [ … ] }
{ "id": "inbox", "facets": [ { "gmail.messages": { "v": 1, "label": "INBOX" } }, { "watch": { "v": 1, "every": "1m" } } ], "on": { "http.client": "row_gmail" } }
{ "id": "triage.refund", "facets": [ { "stripe.refund": { "v": 1, "charge": null, "cents": null } }, { "approve": { "v": 1, "by": "role:lead" } }, { "core.tool": { "v": 1, "of": "triage", "name": "refund" } } ],
  "on": { "stripe.client": "row_till" }, "sources": [ { "kind": "model", "path": "/stripe.refund/charge" }, { "kind": "model", "path": "/stripe.refund/cents" } ] }
{ "id": "row_crm", "facets": [ { "http.api": { "v": 2, "base_url": "https://api.acme.io" } } ], "on": { "http.signs": "row_acme_key" } }
{ "id": "row_acme_key", "facets": [ { "acme.key": { "v": 1, "sealed": "v3:9f0c…" } } ] }
```
The state of a run is the same table: `run_42/inbox | core.mark | {"at": 88213}`. The two rows of the CRM may also be one row with both facets: `On<Signs>` looks at the row itself first. So "is the login inside the connection or shared?", which divides Connector Packs from
the rest, is a choice of the tenant and not of the plugin (tested both ways).

**Versions.** Each facet has its version and steps, so nodes, triggers, resources and credentials move by one mechanism (P2, P6). An adjective never touches the version of the verb. A step may lift fields into another facet of the row: `Steps::to(2).rename("/dbname", "/database").lift("/token", "acme.key", "/key")`
is the split of S5. A renamed link is `rename_link`.

**Strongest argument.** V verbs and A adjectives cost V + A, not V × A. One short function (`messages`) is an action, a paged read, a poll trigger and an agent tool, and the 2028 idea "run it in shadow mode" is one more adjective that works on verbs that were written in 2026 and never heard
of it (S14). Everybody else needs either the author or the engine to foresee the crossing. It is also the shortest to write of the two, by half.

**Most dangerous weakness.** **What a row means is not written anywhere.** A reader of `messages` does not see that `watch` will drop its output, and a reader of `watch` does not see which mark it will get. `rustc` checks each rule and no combination; the dry walk finds stuck, ambiguous and wrong shape, but
not wrong meaning: `[messages, all_pages, cached]` and `[messages, cached, all_pages]` both pass, and one of them caches a single page. For the person who asks "why did this node do that?" the answer is a trace of rules, not a function to read. ECS games live with this; people who refund money may not. Three more:
- An adjective sees `Json`, not `Mail`. Its fit is a shape checked at activation, weaker than a type.
- A poll needs a mark that stays valid for ever, a page token does not. `Page::since` and `Page::token` must differ, or `watch` on a token loses mail quietly.
- With a wrong argument the message is `fn(Query, u8) -> … is not a rule`, and a note that lists what is allowed. It does not say *which* argument; axum needed `debug_handler` for the same reason.

**Not one of the 12.** Named Stops also lets data decide what comes next, but in one closed enum of one author. Connector Packs also has `poll(..)`, `pages(..)`, but the plugin's author chooses the wrapper once. Wired Parts composes parts with wires; here nothing is wired, the facets are on the same row.

**What to graft if it loses**
1. *`watch`, `all_pages`, `approve`, `batch` as engine adjectives over any verb that returns a `Page`.* This is the best piece and fits Service With Verbs and Receipts and Blocks as it is: the author's twin of each list operation disappears.
2. *The dry walk*: any design whose steps declare their possible results can be walked before activation.
3. *A need that looks at the row itself first*, so a login can be private to a connection or shared.
4. *The orphan rule for extensions*, wherever a plugin may extend another one (ideas 10 and 11).
5. *Lasting against run*: one line that keeps "make it again" away from effects.

---

## How each says every kind

"Weak" means it can be said but the contract stops helping.

| | 1. Solved Warrants | 2. Rows and Facets |
|---|---|---|
| N1 pure | `May = ()`: pure by construction, may run in the editor | a verb without `On` |
| N3, S10 | `Power::Idempotent`; ledger row before the call; unknown end → a person | takes `Op`; the ledger as today |
| N4, N5 | `Keep` = page; one `perform` per item, `Out = Items<T>` | adjectives `all_pages`, `batch` (a child row per item, failures stay on it) |
| N6 | `Keep` = run id, `Clock`; a component that leaves something running must also `impl Leaves` | `submit`, `look` (the dry walk refuses a row without `look`), and a rule for the end |
| N7 | `Out` is an enum (ports); a loop holds `Tools`-like `Body` | facets `if`, `each`, `while` with child rows |
| N8, N9, N10 | engine warrants `Clock`, `Asking<T>`, `Door<T>` | facets `wait`, `ask`, `door`; the engine leaves `Answer` or `Delivery` |
| N11 | an act `workflow.run`, performed by a workflow | child row |
| N12 | engine warrant `Tokens` | argument `Tokens`; only `Out` is kept |
| N14, N15 | `Starts` + `Clock` | adjectives `cron`, `watch` |
| N16 | `Starts` + `Door` + `Warrant<github::Hooks>` | `register` (`No<HookId>`), `event` (`Delivery`), a rule for the end |
| N17 | act "take up to n from offset", acknowledged in the next turn; **weak** for `LISTEN` | live facet `Consumer` + `watch` |
| N18 | the transaction performs `pg::Read` and `pg::Write` for the nodes inside, innermost wins; **weak**: a session behind an act | a row that leaves `postgres.session`; links inside lead to it |
| R1–R3, C1, C2 | all `Opens`; chains are found | all rules that leave a live or sealed facet |

## Under stress, and in numbers

| | 1. Solved Warrants | 2. Rows and Facets |
|---|---|---|
| S1 one of 8 logins | none in the form; the host decides, a name if two fit | one link `http.signs`; two logins on one row → refused |
| S6 table of the chosen database | loader holds `Warrant<pg::Read>`, solved for the person who edits | loader is a rule with `On<Pool>` on the unfinished row |
| S7 agent tool | **best**: own warrants, counted, a yes per act | adjectives `core.tool`, `approve` |
| S8 missing, where used | **best**: refusals with near misses; the lock is the index | links; dry walk |
| S9 text like a reference | nothing in `data` names a connection; a webhook body cannot become an `ask` | links are outside facets |
| S11 other workspace | **best**: solve again | ask once for each linked row |
| S12 unit test | hand in a warrant over a fake `Perform` | call the function; `On::fake(..)` |
| S13 union variant | **weak**: a variant can only make a warrant `Option` | the variant *is* a choice of facet |
| S14 new kind in 2028 | a new engine warrant | **best**: a new adjective, also for old verbs |
| Cost from 0.47.0 | high: `Operation<R>` becomes `Act`, solver and lock replace the resolver, actions rewritten; ledger and manifest stay | highest: one table and one loop replace actions, resource manager, credential refresh and triggers |

Lines an author writes, counted as in `ideas/author.md` (rustfmt with the repository's settings, derives in place, `metadata` included):

| | N1 | N2 | N15 | R2 |
|---|---:|---:|---:|---:|
| Solved Warrants | 18 | 35 | 42 | 37 |
| Rows and Facets | 12 | 19 | 18, and it is N2, N4 and a tool as well | 19 |
| *for comparison, author.md: Service With Verbs / Wire Exchange / All Needs Are Fields* | *12 / 15 / 15* | *18 / 25 / 28* | *13 / 33 / 19* | *21 / 14 / 22* |

S15, measured: 1000 different components in one crate, 4 cores, **stub** serde and no schema, so read them as a floor and as a comparison of the two. Idea 1: debug rebuild 6.3 s, release 94 s, binary +4.6 MB; the registry is a `const`. Idea 2: 7.1 s, 63 s, +6.6 MB; the registry is built at start in 1 ms.
Solving 100 nodes against 3,006 saved connections takes 0.28 s without any index.

**Together?** They answer different questions and do not exclude each other: idea 2 says what a node is made of, idea 1 who gives it the right. `On<Pool>` could be filled by the solver, and `within` would then be one more adjective.

## Considered and rejected

- **Double-entry books.** Every step posts a balanced entry (500 mails = 497 sent + 3 failed; a poll moves its mark only against runs started), and a node cannot finish while its books do not balance. It catches lost items, which nothing else here does. But it says nothing about needs, forms or versions, so
  it is a check and not a contract. Its useful part, "a limit is a sum over the ledger and never a counter", is in idea 1.
- **Open holes, from proof assistants.** A node is a term with typed holes; person, model, workspace and upstream node are untrusted tactics that fill them, and a small kernel checks each filling and records who did it. It fits "a human and a model fill the form together" best of all. Once written down it became *All Needs
  Are Fields* with the model source of *Needs at Addresses*. Worth keeping from it: store **who** filled a value (`"by": "model"`) beside the value.
- **A component as a language server** (diagnose, complete, offer a fix for a half-filled form). Good for editing, but the catalog must know schema and needs without running code, and this is the "form as a conversation" that `ideas/editor.md` has already refused.
