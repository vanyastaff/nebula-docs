# B — One form, needs at addresses

Prototype: `prototypes/B` (std only, edition 2024, rustc 1.100.1). `cargo test`: 25 tests pass. `mistakes/run.sh <target dir>`: 12 author mistakes, all refused; real output in
`mistakes/OUTPUT.txt`. *Compiled* below means: in that crate. *Not compiled* is said each time.

## 1. The judge's question

> What makes it impossible that a reorder, a copy, an upgrade or a model's edit gives a row the connection of another row?

**The address of a connection is made only of Rust field and variant names. Everything a user can add, order, name or copy is a record of its own, and carries its own sources.**

The source idea put rows into `data` and connections into one list beside it, and joined the two by address. Its repair was named rows. I built both and attacked them: 100,000 documents of three rows, 1–5 random
edits each (swap, copy, delete, insert a blank row, rename) by a tool that moves rows and knows nothing of connections (`tests/rows.rs`):

| Stored form | Accepted | Accepted with a row on a wrong connection |
|---|---:|---:|
| numbered rows in `data`, under the rules of today's `NodeParameters` | 27,572 | **18,599** |
| named rows in `data` (`Keyed`, the repair in editor.md) | 8,259 | **1,468** |
| rows as records (this design) | 48,906 | **0** |

So `Keyed` was not the answer: delete row `a`, add a new row `a`, and the new row owns the old one's database. What holds instead, by construction:

1. **There is nothing to join.** `Row { name, record: { data, sources } }` is one value. Moving or copying a row moves or copies its connections, in Rust and in JSON text.
2. **The wrong thing has no spelling.** `/to` is `null` in the outer `data`, and under `null` there is no place; so `/to/0/db` and `/to/a/db` are refused by `Record::new`, the only constructor, also when read from JSON.
   For a connection `Record::new` does not walk through lists at all. `Vec<T>` with a need in `T` does not compile.
3. **Variants too.** A union is stored as `{"key": {…}}`, so the address `/auth/key/key` names the variant. Switch the variant, leave the source: refused.
4. **Binding makes no second list.** `bind: Record<Chosen> -> Record<Pinned>` puts the live cell where the id stood. Today's manifest, a list joined by slot name, becomes a report of this walk.
5. **An upgrade** is applied to one record at a time. A step whose two addresses do not go through the same `*` is a compile error (`mistakes/06`).
6. **A model's edit** is a list of `Edit`s, and no variant of `Edit` carries a connection; `connect` is another method, which the server lets only a person call. A machine that copies a row gets the row with its needs *open*;
   a person's copy keeps the connection, as people expect. A model's *tool call* fills only the places marked `model`; anything else is refused (tested: `"db": "wh"` in the arguments).
7. **A tool call finds its row by the row itself.** `Wish` has private fields and is made only by `Rows<Tool>::wish(name, args)`. The plan is frozen, names are unique.

**What it does not stop** (test `swapping_only_the_values…`): typing row b's *values* into row a. That is an edit of values; no stored form can tell it from a wanted one.
A whole document rewritten as text (git, import) can also name another id openly. `Record::uses` lists every row, place and id; showing its difference to the last active version before activation is designed, not built.

**Rows computed at run time** bring values, never connections. A person writes one template row; `each` fills it per item. If rows need different databases, `pick` takes a *name* from the row and looks it up in a closed list written by a person:

```json
{ "use": "postgres.copy_rows", "v": 2,
  "data": { "from": { "db": null, "table": "src" }, "to": null },
  "sources": [
    { "kind": "use", "path": "/from/db", "id": "res_EU", "of": "postgres.database" },
    { "kind": "each", "path": "/to", "over": "$node.tenants", "name": "$row.id",
      "row": { "data": { "db": null, "table": null },
               "sources": [
                 { "kind": "expression", "path": "/table", "text": "$row.table" },
                 { "kind": "pick", "path": "/db", "by": "$row.region",
                   "among": { "eu": { "id": "res_EU", "of": "postgres.database" }, "us": { "id": "res_US", "of": "postgres.database" } } } ] } } ] }
```
All connections in `among` are bound before the run and visible to where-used. An unknown name stops the node before its first effect. A row holding an id gains nothing: names are looked up, not ids. The computed list is frozen in the journal
before the first row is used, so a retry sees the same rows even if the expression now gives another order (tested). Data does choose *among listed* connections, like a `switch` before two nodes.

**An agent with N tools** (compiled and run; `find` and `stats` are the same action on two databases):

```json
{ "use": "ai.agent", "v": 1, "data": { "model": null, "goal": "Answer the customer", "tools": null },
  "sources": [
    { "kind": "use", "path": "/model", "id": "res_LLM", "of": "openai.chat" },
    { "kind": "rows", "path": "/tools", "rows": [
      { "name": "find", "data": { "call": null }, "sources": [ { "kind": "call", "path": "/call", "call":
        { "use": "postgres.query", "v": 2, "data": { "db": null, "sql": "SELECT * FROM customers WHERE email = $1", "parameters": [null] },
          "sources": [ { "kind": "use", "path": "/db", "id": "res_SHOP", "of": "postgres.database" },
                       { "kind": "model", "path": "/parameters/0", "about": "E-mail of the customer" } ] } } ] },
      { "name": "stats", "data": { "call": null }, "sources": [ { "kind": "call", "path": "/call", "call":
        { "use": "postgres.query", "v": 2, "data": { "db": null, "sql": "SELECT * FROM kpi", "parameters": [] },
          "sources": [ { "kind": "use", "path": "/db", "id": "res_DWH", "of": "postgres.database" } ] } } ] },
      { "name": "refund", "data": { "approve": true, "times": 2, "call": null }, "sources": [ { "kind": "call", "path": "/call", "call":
        { "use": "stripe.charge", "v": 1, "data": { "api": null, "card": null, "cents": null },
          "sources": [ { "kind": "use", "path": "/api", "id": "res_TILL", "of": "http.api" },
                       { "kind": "model", "path": "/card", "about": "Card" }, { "kind": "model", "path": "/cents", "about": "Amount" } ] } } ] } ] } ] }
```

## 2. Core contract (compiled)

```rust
// ── nebula-schema (Core): what a form looks like, without an instance ──
pub enum Shape { Value(&'static str), Need(Want), Group(&'static [Spot]), Choice(&'static [Spot]), Maybe(&'static Shape), List(&'static Shape), Rows(&'static Shape), Call }
pub trait Field: Sized + Send + Sync + 'static { const SHAPE: Shape; fn read(at: Filled) -> Result<Self, Fault>; fn absent() -> Option<Self> { None } }
pub trait Form: Field {}                                  // derive(Form): may hold needs
pub trait Data: Field { fn write(&self) -> Json; }        // derive(Data): plain; outputs, events, tickets, marks
pub enum Filled { Data(Json), Group(..), List(..), Live(Link), Rows(..), Call(..) }   // only the engine makes the last three

// ── nebula-component (Core): needs ──
pub struct Use<A: ?Sized + Ability> { /* private */ }     // `Field::read` accepts `Filled::Live` and nothing else; there is no `Deserialize`
impl<A: ?Sized + Ability> Use<A> { pub fn now(&self) -> Now<'_, A::Live>; }          // .await -> Held<'_, A::Live>: a borrow of the need
pub struct Rows<T> { pub rows: Vec<Row<T>> }              // Row { name, is: T }: the only list that may hold a need
pub struct Call(/* private */);                           // another component, filled in; its holder sees name, text and holes

pub trait Ability: 'static { type Live: ?Sized + Send + Sync + 'static; const KEY: &'static str; const MAJOR: u32; type Before: Before<Self>; }
impl<C: Component> Ability for C where C::Gives: Lends<C> { .. }                     // Use<Database>; `Use<Query>` does not compile
pub struct First; pub struct Lifts<Old: ?Sized>(..); pub struct Cuts<Old: ?Sized>(..);
pub trait Lift<Old: ?Sized + Ability>: Ability { fn lift(old: Arc<Old::Live>) -> Arc<Self::Live>; }

// ── nebula-component: one trait for actions, triggers, resources and credentials ──
pub trait Component: Form {
    const KEY: &'static str;
    const VERSION: u32 = 1;
    type Gives: Kind<Self>;                               // decides the kind, and which later phases must exist
    const OFFERS: &'static [Offer<LiveOf<Self>>] = &[];
    const UPGRADES: &'static [Upgrade] = &[];
    fn metadata() -> Metadata;
    fn run(self, cx: Cx<Self>) -> impl Future<Output = Result<Self::Gives, Fault>> + Send;   // the first phase
}
pub trait Kind<C>: Sized + Send + 'static { type From: Send; type Live: Send + Sync + 'static; const NAME: &'static str; const PHASES: Phases; }  // sealed in the SDK
pub struct Cx<C: Component> { pub from: FromOf<C>, .. }   // what the engine kept since the last time; `cx.op(name)` is the right to one effect
pub const fn entry<C: Component>() -> Entry;              // a plugin is `&'static [Entry]`; upgrades are checked here

// ── nebula-workflow (Core): what is stored ──
pub struct Record<P = Chosen> { /* private: data, sources */ }    pub struct Chosen { pub id: String, pub of: String }
pub struct Row<P> { pub name: String, pub record: Record<P> }     pub struct Call<P> { pub key: String, pub v: u32, pub record: Record<P> }
pub enum Source<P> { Expression, Reference, Model,  Use, Open, Scope, Pick,  Rows, Each, Call }  // values | connections | records inside
pub enum Step { Move { from, to }, MoveIf { from, of, to }, Set { at, json }, Remove { at } }
```

`Phases` is an enum of plain function pointers; the drivers (one per kind) live in `nebula-engine`. Template sources (#1256) stay; the prototype leaves them out.

### Three things the merge had lost

**(a) One `run` hid the phases.** Now `run` is only the first phase, and the type it gives names the rest. The trait of the rest is a bound on `Kind`, so a job without `cancel` does not compile:

| `type Gives =` | `cx.from` | Phases that must exist | Kind |
|---|---|---|---|
| any `Data` type | `()` | – | action |
| `Page<T, M>` | `Option<M>` | – (called per page) | paged read |
| `Batch<I>` | `()` | `PerItem::one` | batch |
| `Pick<P>` | `()` | `P: Ports` | flow |
| `Started<T>` | `()` | `Job::look`, `Job::cancel` | remote job |
| `Ask<F>` | `()` | – (the answer `F` is the output) | approval |
| `Turn<S, T>` | `Option<Back<S>>` | – (called per turn) | agent, loop |
| `New<E, M>` | `Option<M>` | `E: Event` | poll trigger |
| `Attached<S>` | the reserved URL | `Hook::accept`, `Hook::detach` | webhook trigger |
| `Open<L>` / `Pooled<L>` / `Grant<S>` | `()` | – | resource, credential |
| `Scope<L>` | `()` | `Ends::close` | scope |

The kind is written in one line and no longer emerges from the fields, which was the second weakness of the source idea. Same rule, *not compiled*: `Callback<B>` (N10), `Streamed<D, T>` (N12), `Child<T>` (N11), `Feed<E, M>` + `Acks` (N17), `Consented<S>` + `Consent` (C1).

**(b) An ability in versions.** AWS SigV4 needs method and body, `http.sign@1` sees only headers. The owner of the protocol writes, once:

```rust
pub trait SignHttp:  Send + Sync { fn sign(&self, headers: &mut Vec<(String, String)>); }
impl Ability for dyn SignHttp  { type Live = dyn SignHttp;  const KEY: &'static str = "http.sign"; const MAJOR: u32 = 1; type Before = First; }
pub trait SignHttp2: Send + Sync { fn sign(&self, request: &mut Wire<'_>); }
impl Ability for dyn SignHttp2 { type Live = dyn SignHttp2; const KEY: &'static str = "http.sign"; const MAJOR: u32 = 2; type Before = Lifts<dyn SignHttp>; }
impl Lift<dyn SignHttp> for dyn SignHttp2 { fn lift(old: Arc<dyn SignHttp>) -> Arc<dyn SignHttp2> { Arc::new(Old(old)) } }
```
`Before` has no default: major 2 does not compile until its owner says `Lifts` or `Cuts` (`mistakes/08`). The way up is a `const` inside the type of the asking field, so there is no registry of bridges to forget. Chains `@1 → @2 → @3` follow from `older`
(only one step is tested). Compiled and run: `acme.login`, which knows only `@1`, signs for `http.api`, which asks `@2`. An old client with a new supplier is not repaired by magic: the supplier offers both (`offers![dyn SignHttp2; dyn SignHttp]`,
`core.basic_auth` does) or activation says "`x` gives http.sign@2, but http.sign@1 is asked for". Nothing stored names a major, so no document moves. From: Contract Exchange (operations.md #1); that the lift travels in the type is new.

**(c) A live client sees a rotated credential.** `now()` lends `Held<'_, L>`, a borrow of the need. A client that lives longer than the call cannot keep it (`mistakes/03`, E0597); it keeps the `Use` and asks again per request. The second half is for what `run` itself reads:

> What a `run` read while it ran is recorded with its generation. When a later generation appears, an `Open` or `Grant` runs again, and a `Pooled` connection is closed when it comes back.

No hook, nothing to declare. The hole: `held.password.clone()` in a *later* call copies bytes, and no type sees that. In the real crate secrets are `SecretString`; a lint has to guard `expose`.

### What the macros emit

`#[derive(Form)]` on `Query`, in full (`rustc -Zunpretty=expanded`, crate paths shortened):

```rust
pub struct Query { db: Use<dyn Sql>, sql: String, parameters: Vec<Json> }
impl Field for Query {
    const SHAPE: Shape = Shape::Group(&[
        Spot { name: "db",         shape: <Use<dyn Sql> as Field>::SHAPE, options: None, host: "" },
        Spot { name: "sql",        shape: <String as Field>::SHAPE,       options: None, host: "" },
        Spot { name: "parameters", shape: <Vec<Json> as Field>::SHAPE,    options: None, host: "" }]);
    fn read(at: Filled) -> Result<Self, Fault> {
        let mut at = at.group()?;
        let it = Self { db: at.take("db")?, sql: at.take("sql")?, parameters: at.take("parameters")? };
        at.done()?;                                       // an unknown field is an error
        Ok(it)
    }
}
impl Form for Query {}
const _: () = <Query as Field>::SHAPE.check();            // options and host facts name fields that stand beside; reported at this struct
```
The derive never looks at the *name* of a type: an alias of `Use<..>` works. `#[form(options = Tables)]` fills `options` with `options::<Tables>()`; `#[form(host = "base_url")]` fills `host`. On an enum it emits `Shape::Choice` and a `read` that wants exactly one key.
`#[derive(Data)]` emits the same plus `write`. `offers![dyn Sql]` emits one row, where a promise the live type does not keep is E0277:
```rust
&[Offer { key: <dyn Sql as Ability>::KEY, major: <dyn Sql as Ability>::MAJOR, only: &[], cast: |live| Erased::new::<<dyn Sql as Ability>::Live>(live) }]
```
`impl Component` is not touched by any macro. In the prototype these are `macro_rules`; the proc-macros do not exist yet. In Nebula a plain leaf keeps `HasSchema + serde`; only structs that can hold needs get `read`. So the two limits of the serde route
(`flatten`, content before tag) do not arise, but `Form` has its own small decoder.

## 3. The rows of TRIAL §A

`Mail`, `History`, `Letter`, … are `#[derive(Data)]` structs. `metadata()` is left out below. This code is compiled in `src/nodes.rs`; here it is shortened where `..` or an invented helper stands (`with_answers`, `sts`, `tables_of`, `names`, `Tx::new`, `tx.say`).

```rust
// ── N2 ──
#[derive(Form)] pub struct Query { db: Use<dyn Sql>, sql: String, parameters: Vec<Json> }
impl Component for Query {
    const KEY: &'static str = "postgres.query";
    type Gives = Found;
    async fn run(self, _: Cx<Self>) -> Result<Found, Fault> {
        Ok(Found { rows: self.db.now().await?.read(&self.sql, &self.parameters).await? })
    }
}
// ── N3: `effect` takes an `Op` by value; `get` does not take a `Send_`. A write without a ledger row is E0061 / E0308 ──
#[derive(Form)] pub struct Charge { api: Use<Api>, card: String, cents: i64 }
impl Component for Charge {
    const KEY: &'static str = "stripe.charge";
    type Gives = Charged;
    async fn run(self, cx: Cx<Self>) -> Result<Charged, Fault> {
        let body = Json::obj([("card", self.card.into()), ("cents", self.cents.into())]);
        let reply = self.api.now().await?.effect(cx.op("charge"), Send_ { verb: "POST", path: "/charges".into(), body }).await?;
        Ok(Charged { id: reply.get("id").str().unwrap_or("").into() })
    }
}
// ── N5: the engine freezes the list, commits per item ──
impl Component for SendMails { const KEY: &'static str = "mail.send_many"; type Gives = Batch<Letter>;
    async fn run(self, _: Cx<Self>) -> Result<Batch<Letter>, Fault> { Ok(Batch { items: self.mails, at_once: 10 }) } }
impl PerItem for SendMails { type Item = Letter; type Out = String;
    async fn one(&self, m: Letter, cx: &Ops) -> Result<String, Fault> {
        if !m.to.contains('@') { return Err(Fault::bad(format!("{} is no address", m.to))) }          // this item fails, the others go on
        self.smtp.now().await?.effect(cx.op("send"), Send_ { verb: "POST", path: "/send".into(), body: m.to.clone().into() }).await?; Ok(m.to) } }
// ── N6 ──
#[derive(Form)] pub struct SparkJob { spark: Use<Api>, jar: String }
impl Component for SparkJob { const KEY: &'static str = "spark.run_job"; type Gives = Started<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Started<String>, Fault> {
        let r = self.spark.now().await?.effect(cx.op("submit"), Send_ { verb: "POST", path: "/jobs".into(), body: self.jar.into() }).await?;
        Ok(Started(r.get("id").str().unwrap_or("").into())) } }
impl Job for SparkJob { type Ticket = String; type Out = String;
    async fn look(&self, id: &String) -> Result<Look<String>, Fault> {
        let r = self.spark.now().await?.get(Get(format!("/jobs/{id}"))).await?;
        Ok(match r.get("state").str() { Some("done") => Look::Done(..), Some("failed") => Look::Failed(..), _ => Look::Running { again_in_s: 30 } }) }
    async fn cancel(&self, id: &String, cx: &Ops) -> Result<(), Fault> {
        self.spark.now().await?.effect(cx.op("kill"), Send_ { verb: "DELETE", path: format!("/jobs/{id}"), body: Json::Null }).await.map(drop) } }
// ── N9: the answer is checked against `Verdict` when the person sends it, not when the node wakes ──
#[derive(Data)] pub struct Verdict { pub yes: bool, pub why: Option<String> }
#[derive(Form)] pub struct Approve { text: String }
impl Component for Approve { const KEY: &'static str = "core.approve"; type Gives = Ask<Verdict>;
    async fn run(self, _: Cx<Self>) -> Result<Ask<Verdict>, Fault> { Ok(Ask::new(self.text)) } }
// ── N13: any step is a tool; the agent never holds a tool's connection ──
#[derive(Form)] pub struct Agent { model: Use<dyn Chat>, goal: String, tools: Rows<Tool> }   // SDK: Tool { approve, times, call: Call }
impl Component for Agent { const KEY: &'static str = "ai.agent"; type Gives = Turn<Vec<String>, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Turn<Vec<String>, String>, Fault> {
        let mut log = match cx.from { None => vec![self.goal.clone()], Some(b) => with_answers(b) };
        Ok(match self.model.now().await?.chat(&log, self.tools.cards()).await? {
            Said::Text(t) => Turn::Done(t),
            Said::Calls(c) => { log.push(format!("{} calls", c.len()));
                Turn::Calls { keep: log, wishes: c.into_iter().map(|(t, a)| self.tools.wish(&t, a)).collect::<Result<_, _>>()? } }
        }) } }
// ── N15 ──
#[derive(Form)] pub struct NewMail { gmail: Use<Api>, label: Option<String> }
impl Component for NewMail { const KEY: &'static str = "gmail.new_mail"; type Gives = New<Mail, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<New<Mail, i64>, Fault> {
        let ask = Get(format!("/history?label={}&since={}", self.label.as_deref().unwrap_or("INBOX"), cx.from.unwrap_or(0)));
        let page = History::read(Filled::of(self.gmail.now().await?.get(ask).await?))?;
        Ok(New { events: page.mails, mark: page.id }) } }          // runs and mark: one commit; the first poll only sets the mark
// ── N16: `raw.signed` is the only way to the body besides `raw.unsigned("reason")`; before it there is no body (E0616) ──
#[derive(Form)] pub struct GithubPush { github: Use<Api>, repo: String, secret: Use<ApiKey> }
impl Component for GithubPush { const KEY: &'static str = "github.push"; type Gives = Attached<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Attached<String>, Fault> {                       // attach; `cx.from` is the reserved URL
        let body = Json::obj([("url", cx.from.clone().into()), ("secret", self.secret.now().await?.clone().into())]);
        let r = self.github.now().await?.effect(cx.op("attach"), Send_ { verb: "POST", path: format!("/repos/{}/hooks", self.repo), body }).await?;
        Ok(Attached(r.get("id").str().unwrap_or("").into())) } }
impl Hook for GithubPush { type Sub = String; type Event = Push;
    async fn accept(&self, _: &String, raw: Raw) -> Result<Heard<Push>, Fault> {
        let kind = raw.header("x-github-event").to_string();
        let body = raw.signed("x-hub-signature-256", &self.secret.now().await?)?;
        Ok(match kind.as_str() { "ping" => Heard::Reply("pong".into()), "push" => Heard::Events(vec![Push::read(Filled::of(body))?]), _ => Heard::Nothing }) }
    async fn detach(&self, sub: &String, cx: &Ops) -> Result<(), Fault> { /* DELETE /repos/{repo}/hooks/{sub} with cx.op("detach") */ } }
// ── N18: `Query` above runs unchanged inside; its need is filled by {"kind":"scope","path":"/db","node":"tx","of":"postgres.transaction"} ──
impl Component for Transaction { const KEY: &'static str = "postgres.transaction"; type Gives = Scope<Tx>;
    const OFFERS: &'static [Offer<Tx>] = offers![dyn Sql];
    async fn run(self, _: Cx<Self>) -> Result<Scope<Tx>, Fault> { let c = Connection::login(self.host, &*self.login.now().await?)?; c.say("begin", &[]); Ok(Scope(Tx::new(c))) } }
impl Ends<Tx> for Transaction { async fn close(tx: Arc<Tx>, good: bool) -> Result<(), Fault> { tx.say(if good { "commit" } else { "rollback" }); Ok(()) } }
// ── R2, S1, S3 ──
#[derive(Form)] pub enum Auth { Nobody, Key { header: String, key: Use<ApiKey> }, Basic { login: Use<BasicAuth> }, Account { account: Use<dyn SignHttp2> } }
#[derive(Form)] pub struct Api { base_url: String, #[form(host = "base_url")] auth: Auth }
impl Component for Api { const KEY: &'static str = "http.api"; type Gives = Open<HttpClient>;
    async fn run(self, _: Cx<Self>) -> Result<Open<HttpClient>, Fault> { Ok(Open(HttpClient { base: self.base_url, auth: self.auth })) } }
// in HttpClient, for every request:  Auth::Account { account } => account.now().await?.sign(&mut Wire { host, line, body, headers }),
// S3, a crate that knows http.sign@1 and nothing of http.api; `only` is a fact, checked against `host` when the resource is saved:
impl Component for AcmeLogin { const KEY: &'static str = "acme.login"; type Gives = Grant<AcmeKey>;
    const OFFERS: &'static [Offer<AcmeKey>] = offers![dyn SignHttp, only "api.acme.io"]; .. }
// ── R1, R3: `run` makes ONE connection; the engine owns the pool and runs it again for the next ──
#[derive(Form)] pub struct Database { host: String, login: Use<BasicAuth>, via: Option<Use<dyn Dial>> }
impl Component for Database { const KEY: &'static str = "postgres.database"; type Gives = Pooled<Connection>;
    const OFFERS: &'static [Offer<Pool<Connection>>] = offers![dyn Sql];
    async fn run(self, _: Cx<Self>) -> Result<Pooled<Connection>, Fault> {
        let at = match &self.via { Some(route) => route.now().await?.dial(&self.host), None => self.host };
        Ok(Pooled(Connection::login(at, &*self.login.now().await?)?)) } }
// ── C2: asks for and offers the same ability, so roles chain; reads `base` in `run`, so a rotated base runs it again ──
#[derive(Form)] pub struct AssumeRole { base: Use<dyn Aws>, role: String }
impl Component for AssumeRole { const KEY: &'static str = "aws.assume_role"; type Gives = Grant<AwsKeys>;
    const OFFERS: &'static [Offer<AwsKeys>] = offers![dyn Aws];
    async fn run(self, _: Cx<Self>) -> Result<Grant<AwsKeys>, Fault> { let base = self.base.now().await?.keys(); Ok(Grant { secret: sts(&base, &self.role).await?, until: Some(3600) }) } }
// ── S6: the question is a form of the fields beside it, in the same record; a missing neighbour does not compile ──
#[derive(Form)] pub struct InDatabase { db: Use<dyn Sql>, schema: Option<String> }
impl Options for Tables { const KEY: &'static str = "postgres.tables"; type Reads = InDatabase;
    async fn load(r: InDatabase) -> Result<Vec<String>, Fault> { r.db.now().await?.read(&tables_of(r.schema), &[]).await.map(names) } }
#[derive(Form)] pub struct TableRef { db: Use<dyn Sql>, schema: Option<String>, #[form(options = Tables)] table: String }
// ── S13, S2 ──
#[derive(Form)] pub struct CopyRows { from: TableRef, to: Rows<TableRef> }
        for row in &self.to.rows { row.is.db.now().await?.write(cx.op(&row.name), format!("insert {n} into {}", row.is.table)).await?; }
```

| Row | How | State |
|---|---|---|
| N1 | a form without needs, gives plain data | compiled |
| N4 | `Gives = Page<Json, i64>`; every page is committed with its mark | compiled, run |
| N7 | `if`/`switch`: `Pick<P>` with `P: Ports`. **Fits badly:** merge, for-each and while are regions of the workflow document; this contract only gives them the frozen list | `if` compiled |
| N8 | `Gives = Until`: a time; the engine wakes the node | not compiled |
| N10 | `Gives = Callback<B>`: `cx.from` is the URL, `run` sends it out, the output is the typed body `B` | not compiled |
| N11 | `Gives = Child<T>`, the workflow is a need `Use<dyn Flow>`. **Fits badly:** `T` is compared with the other workflow's output at activation, not by rustc | not compiled |
| N12 | `Gives = Streamed<D, T>`: `cx.from` is the sender for deltas, `T` is durable | not compiled |
| N14 | `Gives = New<Tick, Time>`; the plan (`cron`, zone) belongs to the engine's trigger row, as the poll interval does | not compiled |
| N17 | `Gives = Feed<E, M>`, phase `Acks::ack`, called after the run is created | not compiled |
| C1 | `Gives = Consented<S>`, phases `page`, `trade`, `renew`; `S` is sealed. A plain `Grant` cannot say "needs a consent page" | not compiled |

Scope rule for N18: it lives in memory, so its nodes run on one worker, nothing in it may wait (refused; the prototype refuses when the wait is reached, the design at activation, from `Kind`), and a crash rolls back and runs the region again from its start.
**Free grafts used:** `times` per tool and an approval bound to the exact act and connection (Solved Warrants); host as a fact in a need (Solved Warrants); the ledger's maybe row (Owned Things). Not taken: `watch`, `all_pages`.

## 4. Stored records and S5

One shape for all: `{use, v, data, sources}`. Rows add `name`; the database row adds id, owner and revision.

```json
// node
{ "id": "load", "use": "postgres.query", "v": 2, "data": { "db": null, "sql": "SELECT * FROM orders WHERE id = $1", "parameters": [null] },
  "sources": [ { "kind": "use", "path": "/db", "id": "res_SHOP", "of": "postgres.database" }, { "kind": "reference", "path": "/parameters/0", "node": "hook", "output": "/body/id" } ] }
// trigger: the engine's own settings (`every`) stand outside the form
{ "id": "mail", "every": "5m", "use": "gmail.new_mail", "v": 2, "data": { "gmail": null, "label": "INBOX" }, "sources": [ { "kind": "use", "path": "/gmail", "id": "res_GMAIL", "of": "http.api" } ] }
// resource
{ "id": "res_CRM", "use": "http.api", "v": 2, "data": { "base_url": "https://api.acme.io", "auth": { "key": { "header": "X-Acme-Key", "key": null } } },
  "sources": [ { "kind": "use", "path": "/auth/key/key", "id": "cred_KEY", "of": "core.api_key" } ] }
// credential; tokens live encrypted beside the record, never in `data`
{ "id": "cred_PROD", "use": "aws.assume_role", "v": 1, "data": { "base": null, "role": "arn:aws:iam::1:role/x" }, "sources": [ { "kind": "use", "path": "/base", "id": "cred_ROOT", "of": "aws.access_key" } ] }
```
The agent with tools is in section 1. The same four steps upgrade all of them (all five tested):

```rust
// node: rename a parameter and a need
&[Step::Move { from: "/database", to: "/db" }, Step::Move { from: "/statement", to: "/sql" }]
// rows of a node: `*` is the same row on both sides
&[Step::Move { from: "/to/*/database", to: "/to/*/db" }]
// resource: one token becomes two alternatives; `of` in the source decides, nobody asks the database
&[Step::Move { from: "/url", to: "/base_url" }, Step::MoveIf { from: "/token", of: "core.api_key", to: "/auth/key/key" },
  Step::Move { from: "/token", to: "/auth/account/account" }, Step::Set { at: "/auth", json: r#"{"nobody":{}}"# }]
// trigger                                                                    credential
&[Step::Move { from: "/account", to: "/gmail" }, ..]                          &[Step::Move { from: "/source", to: "/base" }]
// agent: its own places only; a tool is moved by the steps of the tool, because `Call` ends the way of an address
&[Step::Move { from: "/llm", to: "/model" }, Step::Move { from: "/tools/*/ask_first", to: "/tools/*/approve" }]
```
Checked by the compiler: versions go up by one, `VERSION` has its upgrade, both ends are in the same rows, the last upgrade ends at places that the form has. Told, not hidden: `moved /to[one]/database to /db`, `kept …: … is taken`. A value that the old version
did not have (`header` in the `key` variant) is not invented: `bind` accepts the record and decoding says `/auth: /key: /header: missing`; saving must therefore decode, too (the prototype decodes only when it opens). Kept state is not moved (weak point 2).

## 5. Stress table

| | Solved by | Checked when |
|---|---|---|
| S1 | `enum Auth`; exactly one variant can be stored | compile (type), save |
| S2 | two fields | compile |
| S3 | `Use<dyn SignHttp2>` + `offers!`; the host fact refuses "acme.login serves api.acme.io, not api.github.com" | save of the resource; tested |
| S4 | `Held` is a borrow; generations; section 7 | compile + run; tested |
| S5 | one `Step` list | registration (compile); the upgraded record at preview |
| S6 | `Options::Reads` from the fields beside, also in a row | compile that the neighbours exist; tested with `/from/table` |
| S7 | `Call` with `model` places; pinned connection; `approve` for one act | save; tested with a forged argument and one cent more |
| S8 | `bind` returns every refusal at once with row and place; `used_by` walks the sources | before the run; tested |
| S9 | a value enters as `Filled::Data`; `Use` reads only `Filled::Live`; no expression may stand at or above a need | compile + save; tested with a body that imitates a source |
| S10 | ledger row before the send, section 6 | run; tested |
| S11 | `Record::open`: every `use` becomes `open` with a hint (`postgres.database #1`), no id leaves; the import lists all, and one answer per hint is designed, not built | export; tested |
| S12 | build the form as a literal: `Query { db: Use::fake(sql), .. }.run(..)` | – |
| S13 | `Rows<T>`, `each`, `pick`, variants | compile, save, run; tested |
| S14 | one more `impl Kind` and one driver; `Kind` is sealed, so no plugin can invent a kind the engine does not honour | old plugins compile unchanged |
| S15 | measured: 1000 generated components (4 fields, one effect) in one crate, 4 cores: check 14 s, debug build 26 s, release 107 s, 7.2 MB stripped (1 component: 0.55 MB), registry in 0.2 ms | without serde, schemas and real clients, so a lower bound |

## 6. Crash walk (S10, `stripe.charge`; tested with a new `Engine` on the same store, except the first and the last line)

| Point | On disk | After the restart |
|---|---|---|
| before the ledger row | nothing | the node runs; first send |
| row written, not sent, or sent and no answer | `r1/charge:charge` = Maybe(act) | same key again: Stripe replies with the first charge; the log shows one `POST`, then `again` |
| the same, service without idempotency (`Repeats::Never`) | Maybe(act) | not sent again: `unknown end: insert 0 into t_one`; a person decides |
| answer recorded, node not committed | Done(act, reply) | `run` is called again, `effect` returns the recorded reply, nothing is sent |
| node committed | `r1/charge/done` | not entered |

The key is run, node, turn, row or item, and the name in `cx.op(..)`; never the attempt. If the second `run` asks for a *different* act under the same key, it is refused (tested). In a computed fan-out the rows are frozen first, so keys cannot shift.
A job adds one line: the ticket is committed after the submit; between the two the ledger answers with the same job id.

## 7. Rotation walk (S4)

1. `HttpClient` holds `Use<ApiKey>`. Request 1 signs with generation 1. A long request holds its `Held` of generation 1.
2. The key is rotated: `cell.publish` makes generation 2. The client had not read the key in `run`, so it is **not** opened again (tested: `rotate` returns `["k"]`).
3. Request 2 calls `now()` and signs with generation 2 on the same live client. The long request ends with generation 1.
4. The old generation is revoked at the provider when nobody holds it (`strong_count == 1`, tested) or after the grace period.
5. Pool: a connection made by `run` recorded that it read the login at generation 1. When it comes back it is closed, and the next is made with generation 2. Log: `login u:one, u:one, u:one, login u:two, u:two`.
6. Chain: `role2 → role1 → root`. Both roles read `base` in `run`, so a new root runs both again, in this order; the node's next `now()` sees the new session (tested).

The prototype runs step 6 synchronously; the real `now()` waits while a supplier is being opened again, and gives a typed refusal if that fails.

## 8. What an author learns

1 `Component` (`KEY`, `metadata`, `run`) · 2 `#[derive(Form)]` / `#[derive(Data)]` · 3 `Use<T>` and `.now()` · 4 `type Gives` with its table · 5 `cx.op(name)` for a write · 6 `Rows<T>` · 7 `Step` · 8 `dyn` abilities and `offers!`.
N1 needs two of them (1, 2), N2 three, N3 and N15 four; eight in all.

| Lines after `rustfmt`, no comments, no blank lines, `Mail`/`History`/`HttpClient` not counted | N1 | N2 | N15 | R2 |
|---|---:|---:|---:|---:|
| with `metadata()` as a struct literal (5–6 lines) | 17 | 30 | 27 | 29 |

**Mistakes, as rustc says them** (12 in `mistakes/`):
```text
01 error[E0080]: evaluation panicked: rows that hold a need are `Rows<_>`, not `Vec<_>`: a counted row must never decide about a connection
02 error[E0277]: `Started<String>` is nothing that `Export` can give … a kind with later phases needs them: Started -> impl Job … unsatisfied requirement introduced here: `Export: Job`
03 error[E0597]: `self.key` does not live long enough                      (a client that wants to keep the secret)
04 error[E0277]: a component that gives `Found` cannot fill a need … only `Open`, `Pooled` and `Grant` live longer than one call
06 error[E0080]: evaluation panicked: a step may not carry anything from one row to another: both addresses must go through the same rows
08 error[E0277]: `dyn SignHttp3` does not say how a `dyn SignHttp2` becomes one … implement `Lift<..>` for it, or say `type Before = Cuts<..>`
12 error[E0080]: evaluation panicked: the options of a field read a field that does not stand beside it with the same name and type
```

**What turned out false while building:**
- `async fn now()` over `A` fails in every author's `run`: "implementation of `Ability` is not general enough". The future must be a named type over the live thing.
- The good message on `Job` ("does not say how to look at it and how to cancel it") is never shown, because the message of `Kind` wins; 02 is the best I got.
- Mistakes 06 and 07 are reported at the registry line, not at the step.
- `Use::fake(Arc::new(Fake))` needs `let fake: Arc<dyn Sql> = ..` first.

## 9. The way from main 0.47.0

| | Crate | Change | Deleted |
|---|---|---|---|
| 1 | `schema` | property kinds `need`, `rows`, `call`; `Field::read` beside the typed decoder (`validated/typed.rs`); a stored union becomes `{"<variant>": {..}}` (10 files use the `{mode, value}` keys) | the envelope |
| 2 | `workflow` | `NodeParameters` → `Record`; new kinds in `ValueSource`; `ParameterStep` gains `MoveIf`; `TriggerBinding.config` (`definition.rs:89`) → `Record`. One rewrite of stored rows: slot `x` → `{"kind":"use","path":"/x"}`, `of` looked up once | `slot_bindings` (`node.rs:77`), `UpgradeFault::Trigger` |
| 3 | `component` | `Use`, `Rows`, `Call`, `Ability`, `Kind`, `Watch`; protocol traits (`dyn SignHttp`, `dyn Sql`, `dyn Dial`, `dyn Chat`) in a new Core crate that the SDK exports | `ComponentKind` |
| 4 | `resource`, `credential` | `Open` / `Pooled` / `Grant` on today's manager; table `resources`: `form_version` in, `credential_bindings` out (`0007_resources.sql`) | the three self-reports (P5), `takes_one_credential` |
| 5 | `action` | the drivers take over the bodies of today's 7 handles; `Operation<R>` and its ledger stay under `cx.op` | 11 kind traits, factories, `ActionHandle`, `FromWorkflowNode`, hand-written `dependencies()`, `Stream`/`Interactive`/`Resource` kinds (P3) |
| 6 | `plugin`, `engine`, server resolver | the compiler walks one record for nodes and triggers; the manifest becomes a report of `Record<Pinned>` | `compile_bindings_for_trigger`, the string-keyed webhook factory |
| 7 | `plugin-*` | rewritten kind by kind; `http.api`: eight slots → `Auth`, and plugin-http no longer depends on plugin-services | the if/else chain (P1) |
| 8 | `api`, editor | errors by `/tools[find]/call/db`; a control for `rows` and `call`; machines get `Edit`, not whole documents | – |

Steps 1–3 can land beside the old traits; 5 and 7 are one long breaking change. Changed against FACTS: `Component::Kind`, `Action`, `ActionResult` and the union envelope. Kept: `const KEY`, `*Metadata` → `*Definition`, `data` never becomes code or a reference, everything bound before the start.

## 10. My three weakest points

1. **Depth.** The safe place for rows is a record in a record. A tool's connection stands at `sources[1].rows[0].sources[0].call.sources[0]`; errors, JSON paths, the editor and every tool that reads documents must learn it. I moved work from the author to the platform.
   And the rule is only for connections: a *value* source may still count into a plain list (`/parameters/0`), so a reorder can still give an SQL parameter the wrong value, as today.
2. **Kept state has no upgrade.** Tickets, marks, `keep` and `Sub` are `Data` that the author must keep readable. `Step` moves forms only. If v3 changes the type of a ticket, sleeping jobs of v2 cannot be read;
   the only answers I have are "finish them on the old build" or a refusal at deployment that lists them. Neither is built.
3. **Trust ends at the client.** The ledger, the host fact and the per-request login hold because the *client* takes `Op`, asks `now()` per request and does not copy the secret. A careless resource author can break all three for everybody behind the connection, and only review or a lint will see it.
   In the same way `Sql` and `SignHttp` are public promises: a lift softens a new major, but it cannot invent what version 1 never carried.
