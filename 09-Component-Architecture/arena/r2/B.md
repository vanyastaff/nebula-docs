# B, round 2 — One form, needs at addresses; and what rests is a document

Crate: `prototypes/B2` (std only, edition 2024, rustc 1.100.1). `cargo test`: **67 pass** (20 claims of round 1, 7 mid-run, 35 repairs, 4 row tests, 1 unit). `sh mistakes/run.sh "$PWD/target"` (absolute path!):
**21 of 21** author mistakes refused, output in `mistakes/OUTPUT.txt`. *Tested* = there is a test with that name. *Paper* = designed, not built. The macros are `macro_rules` stand-ins for the derives shown here.

## 1. The design in five lines
1. **One trait.** A node, trigger, resource, credential is a form with `run`; `type Gives` names the kind and forces the phases the kind needs (a job without `cancel` does not compile).
2. **A connection stands in the form where it is used**, at an address made only of Rust field and variant names. Everything a user can add, order, name or copy is a record of its own with its own sources. Nothing is joined by position.
3. **New: what rests is a document.** When a step begins, its record is filled (expressions done, computed rows written out, picks resolved) and stored whole: `{use, v, data, sources}`. A restart, a cancel, an approval, a newer build read *that* and move it by the same upgrade steps as a saved workflow.
4. **New: nobody gets a client.** A raw SDK client is locked in a `Gate`. Out of it lead a named write (ledger row first, then the send) and a read. A foreign client type cannot leave a connection: that is a compile error.
5. **New: three ends, not two.** A call is done, refused, or *unknown*. Unknown never becomes data: not for a model, not for a batch, not for a cancel.

Is the core claim kept? Yes. Round 1 broke it in one place: the frozen rows of a run were kept under an *address* (`{who}/rows/to`). Line 3 applies the claim to runs too, and that key is gone.

## 2. Core contract (compiled; some signatures shortened)
```rust
// ── one trait ──
pub trait Component: Form {
    const KEY: &'static str;  const VERSION: u32 = 1;
    type Gives: Kind<Self>;                                    // decides the kind
    const OFFERS: &'static [Offer<LiveOf<Self>>] = &[];        // abilities, `offers![dyn Sql, only "api.github.com"]`
    const UPGRADES: &'static [Upgrade] = &[];
    fn metadata() -> Metadata;
    fn run(self, cx: Cx<Self>) -> impl Future<Output = Result<Self::Gives, Fault>> + Send;
}
pub struct Cx<C> { pub from: FromOf<C>, .. }                   // what the engine kept since the last time
impl Cx { fn op(&self, name) -> Op; fn fix<T: Data>(&self, name, make: impl FnOnce() -> T) -> Result<T, Fault>; }   // right to one write | a clock that every life sees alike
// ── the form ──
pub struct Use<A: ?Sized + Ability>;   impl Use<A> { fn now(&self) -> Now<'_, A::Live>; }     // `.await?` lends the live thing; a newer secret arrives by itself
pub struct Rows<T> { pub rows: Vec<Row<T>> }                   // Row { name, is: T }: the only list that may hold a need
pub struct Call;    impl Call { fn wish(&self, args: Json) -> Wish }                          // another component, filled in
pub struct Secret;  impl Secret { fn expose(&self) -> &str; fn seal(&self) -> Json }          // a form field, never `Data`; prints "<secret>"
pub trait Ability: 'static { type Live: ?Sized; const KEY: &'static str; const MAJOR: u32; type Before: Before<Self>; }     // First | Lifts<Old> | Cuts<Old>
// ── the gate ──
pub enum Repeats { Keyed, Same, Never }                        // no default: what does this service do with a second attempt?
pub enum Miss { NotSent(String), Refused(String), Unknown(String) }
pub struct Act;     impl Act { fn of(line: impl Into<String>, body: &Json) -> Self }          // kept: the line, the size, a digest; never the body
impl<R> Gate<R> {                                              // no getter, no Deref, no Clone; T is `Data`, so the client itself cannot come out
    pub fn new(raw: R) -> Self;                                // belongs to the connection that is being opened
    pub async fn read <T: Data>(&self, ask: impl Into<String>, call: impl FnOnce(&R) -> F) -> Result<T, Fault>;
    pub async fn write<T: Data>(&self, op: Op, act: Act, repeats: Repeats, call: impl FnOnce(&R, String /* key */) -> F) -> Result<T, Fault>;
    pub async fn under<T>(&self, call: impl FnOnce(&R) -> F) -> Result<T, Fault>;             // for a connection that stands on it, or a commit; refused in a step
}
pub trait Gated {}                                             // Gate<R>, plain values, Use, and structs of these: `#[derive(Gated)]`
pub enum Fault { At(..), NotData, Bad(..), Unknown(..), Revoked(..), Closed(..) }             // only the first three may become an answer
// ── what is stored, saved or running ──
pub struct Call<P = Chosen>   { key: String, v: u32, record: Record<P> }      pub struct Row<P> { name: String, record: Record<P> }
pub struct Record<P = Chosen> { /* private: data, sources */ }                pub struct Chosen { id: String, of: String }     // `Record::new` refuses an address through a row or list
pub enum Source<P> { Expression, Reference, Model,   Use, Open, Scope, Pick,   Rows, Each, Call }                              // values | connections | records inside
pub enum Step { Move { from, to }, Set { at, json }, Swap { at, was, now }, Remove { at }, If(On, &[Step]), Rows { from, to, name, fields }, Into { from, to } }
pub enum On { Is(at, json), Has(at), Not(at) }
Upgrade::to(2, &[..]).kept(&[..])                              // `kept`: /ticket /mark /keep /sub /open /item, what sleeps in the journal
```
| `type Gives =` | `cx.from` | phases that must exist |
|---|---|---|
| any `Data` · `Pick<P>` · `Until` · `Ask<F>` | – | – (`F` is the form of the answer) |
| `Page<T, M>` · `Turn<S, T>` · `New<E, M>` | the mark · the state and the answers · the mark | – |
| `Batch<I>` · `Started<T>` · `Undoable<T, O>` | – · – · `keep(&open)` | `PerItem::one` · `Job::look, cancel` · `Undo::undo` |
| `Callback<B>` · `Attached<S>` · `Feed<E, M>` | `Address { url, secret }` twice · the mark | – · `Hook::accept, detach` · `Acks::ack` |
| `Open<L>` · `Pooled<L>` · `Grant<S>` · `Consented<S>` · `Scope<L>` | the tokens for `Consented` | `Consent::page, trade, renew` · `Ends::close` |

**Engine:** `bind` (all refusals at once, opens nothing), `step`, `say`, `answer`, `settle`, `cancel`, `poll`, `hook`, `region`, `rotate`, `revoke`, `used_by`, `resting`. An engine is made for one tenant: `Engine::of(entries, store, tenant)`.

### Rules of a run
- **A life** is one attempt of one phase. The gate asks which life it is polled in (`tokio::task_local!`; here a guard around `poll`). A call from a spawned task that outlived it is refused: *a call outside of a run*.
- **Identity** of a write: tenant, run, node, turn, row or item, name; never the attempt. The provider gets a digest of it. Two writes with one name in a life: refused.
- **Second life:** `Done` → the recorded answer; open and `Keyed`/`Same` → sent again under the same key, *only if the connection still leads to the same place*; open and `Never` → a person. Another act under an old name, or a *new* name while an old one was not asked for → a person, nothing sent.
- **Reads** ride in the commit of the next ledger row, so an upsert does not take the other branch after a crash. A body that only reads keeps nothing. An answer above 16 KB is kept as a digest; if it changed, a person decides.
- **Cancel:** no new names are allowed; what was begun is asked for once more under its key; then the ticket or open thing is ended. Goes through all children, deepest first. **Revoke:** every client that was opened with the credential is shut, also through a chain; a write on the wire is cut and is *unknown*.
- **A yes** is for one call of one turn of one run, for the filled record, the version and the connections as shown. After the call has begun a new version goes on under it; a changed connection does not.

## 3. What the macros emit
```rust
#[derive(Form)] pub struct Query { db: Use<dyn Sql>, sql: String, parameters: Vec<Json> }        // =>
impl Field for Query {
    const SHAPE: Shape = Shape::Group(&[Spot { name: "db", shape: <Use<dyn Sql> as Field>::SHAPE, options: None, host: "" }, /* sql, parameters: the same line */ ]);
    fn read(at: Filled) -> Result<Self, Fault> { let mut at = at.group()?; let it = Self { db: at.take("db")?, sql: at.take("sql")?, parameters: at.take("parameters")? }; at.done()?; Ok(it) }
}
impl Form for Query {}   impl Gated for Query {}   const _: () = <Query as Field>::SHAPE.check();   // options and host name a field that stands beside
#[derive(Gated)] pub struct Connection { pg: Gate<Pg> }                                           // =>
impl Gated for Connection {}   const _: () = { const fn field<T: Gated>() {} field::<Gate<Pg>>(); };          // a raw `Pg` here: E0277 `Pg` may not leave a connection as it is
```
On an enum: `Shape::Choice` and a `read` that wants exactly one key. `#[derive(Data)]` adds `write`. `offers![dyn Sql]` is one row `Offer { key, major, only, cast: |live| .. }`; an ability that the live type lacks is E0277. No macro touches `impl Component`, and none looks at the *name* of a type.

## 4. Code (all of it is compiled in `src/nodes.rs`; `metadata()` and `KEY` are left out, `text(..)` stands for `.str().unwrap_or("").into()`)
```rust
// ── N1 ──
#[derive(Form)] pub struct SetFields { fields: Json }
impl Component for SetFields { type Gives = Json;  async fn run(self, _: Cx<Self>) -> Result<Json, Fault> { Ok(self.fields) } }
// ── N2 ──
#[derive(Form)] pub struct Query { db: Use<dyn Sql>, sql: String, parameters: Vec<Json> }
impl Component for Query { type Gives = Found;
    async fn run(self, _: Cx<Self>) -> Result<Found, Fault> { Ok(Found { rows: self.db.now().await?.read(&self.sql, &self.parameters).await? }) } }
// ── N3 ──
#[derive(Form)] pub struct Charge { api: Use<Api>, card: String, cents: i64 }
impl Component for Charge { type Gives = Charged;
    async fn run(self, cx: Cx<Self>) -> Result<Charged, Fault> {
        let body = Json::obj([("card", self.card.into()), ("cents", self.cents.into())]);
        let r = self.api.now().await?.effect(cx.op("charge"), Send_ { verb: "POST", path: "/charges".into(), body, repeat: Repeats::Keyed }).await?;     // no `repeat`: E0063; no op: E0061
        Ok(Charged { id: text(r.get("id")) }) } }
// ── N6 ──
#[derive(Form)] pub struct SparkJob { spark: Use<Api>, jar: String }
impl Component for SparkJob { type Gives = Started<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Started<String>, Fault> {
        let r = self.spark.now().await?.effect(cx.op("submit"), Send_ { verb: "POST", path: "/jobs".into(), body: self.jar.into(), repeat: Repeats::Keyed }).await?;  Ok(Started(text(r.get("id")))) } }
impl Job for SparkJob { type Ticket = String; type Out = String;
    async fn look(&self, id: &String) -> Result<Look<String>, Fault> { let r = self.spark.now().await?.get(Get(format!("/jobs/{id}"))).await?;
        Ok(match r.get("state").str() { Some("done") => Look::Done(text(r.get("result"))), Some("failed") => Look::Failed("the job failed".into()), _ => Look::Running { again_in_s: 30 } }) }
    async fn cancel(&self, id: &String, cx: &Ops) -> Result<(), Fault> {
        self.spark.now().await?.effect(cx.op("kill"), Send_ { verb: "DELETE", path: format!("/jobs/{id}"), body: Json::Null, repeat: Repeats::Same }).await.map(drop) } }
// ── N9: the answer is checked against `Verdict` when it is sent ──
#[derive(Data)] pub struct Verdict { pub yes: bool, pub why: Option<String> }
#[derive(Form)] pub struct Approve { text: String }
impl Component for Approve { type Gives = Ask<Verdict>;  async fn run(self, _: Cx<Self>) -> Result<Ask<Verdict>, Fault> { Ok(Ask::new(self.text)) } }
// ── N13: any step is a tool. SDK: `Tool { approve, times, call: Call }`. A wish stores the whole filled call, not an address ──
#[derive(Form)] pub struct Agent { model: Use<dyn Chat>, goal: String, tools: Rows<Tool> }
impl Component for Agent { type Gives = Turn<Vec<String>, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Turn<Vec<String>, String>, Fault> {
        let mut log = match cx.from { None => vec![self.goal.clone()], Some(b) => { let mut l = b.keep; l.extend(b.answers.iter().map(|(t, a)| format!("{t}: {a}"))); l } };
        Ok(match self.model.now().await?.chat(&log, self.tools.cards()).await? { Said::Text(t) => Turn::Done(t),
            Said::Calls(c) => { log.push(format!("{} calls", c.len())); Turn::Calls { keep: log, wishes: c.into_iter().map(|(t, a)| self.tools.wish(&t, a)).collect::<Result<_, _>>()? } } }) } }
// ── N15: runs and mark are one commit; the first poll only sets the mark ──
#[derive(Form)] pub struct NewMail { gmail: Use<Api>, label: Option<String> }
impl Component for NewMail { type Gives = New<Mail, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<New<Mail, i64>, Fault> {
        let ask = Get(format!("/history?label={}&since={}", self.label.as_deref().unwrap_or("INBOX"), cx.from.unwrap_or(0)));
        let page = History::read(Filled::of(self.gmail.now().await?.get(ask).await?))?;  Ok(New { events: page.mails, mark: page.id }) } }
// ── N16: address and secret are made by the engine for this one activation; there is no body before `signed` (E0616) ──
#[derive(Form)] pub struct GithubPush { github: Use<Api>, repo: String }
impl Component for GithubPush { type Gives = Attached<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Attached<String>, Fault> {
        let body = Json::obj([("url", cx.from.url.clone().into()), ("secret", cx.from.secret.seal())]);          // the ledger sees "<secret>"
        let r = self.github.now().await?.effect(cx.op("attach"), Send_ { verb: "POST", path: format!("/repos/{}/hooks", self.repo), body, repeat: Repeats::Never }).await?;  Ok(Attached(text(r.get("id")))) } }
impl Hook for GithubPush { type Sub = String; type Event = Push;
    async fn accept(&self, _: &String, raw: Raw) -> Result<Heard<Push>, Fault> { let kind = raw.header("x-github-event").to_string();  let body = raw.signed("x-hub-signature-256")?;
        Ok(match kind.as_str() { "ping" => Heard::Reply("pong".into()), "push" => Heard::Events(vec![Push::read(Filled::of(body))?]), _ => Heard::Nothing }) }
    async fn detach(&self, sub: &String, cx: &Ops) -> Result<(), Fault> { /* as `kill` above: DELETE /repos/{repo}/hooks/{sub}, Repeats::Same */ } }
// ── R1, R3: `run` makes one connection; the engine owns the pool ──
#[derive(Form)] pub struct Database { host: String, login: Use<BasicAuth>, via: Option<Use<dyn Dial>> }
#[derive(Gated)] pub struct Connection { pg: Gate<Pg> }                                                          // `Pg` stands for tokio_postgres::Client
impl Component for Database { type Gives = Pooled<Connection>;  const OFFERS: &'static [Offer<Pool<Connection>>] = offers![dyn Sql];
    async fn run(self, _: Cx<Self>) -> Result<Pooled<Connection>, Fault> {
        let at = match &self.via { Some(route) => route.now().await?.dial(&self.host), None => self.host };
        Ok(Pooled(Connection { pg: Gate::new(Pg::login(at, &*self.login.now().await?)?) })) } }
impl Connection { async fn write(&self, op: Op, sql: String) -> Result<Json, Fault> {
        self.pg.write(op, Act::of(sql.clone(), &Json::Null), Repeats::Never, |c, _| async move { c.say(sql, vec![]).await.map(|_| Json::Bool(true)) }).await } }
// ── N18: `Query` runs unchanged inside; its need is {"kind":"scope","path":"/db","node":"tx","of":"postgres.transaction"}. The commit has the one ledger row ──
#[derive(Form)] pub struct Transaction { host: String, login: Use<BasicAuth> }                                   #[derive(Gated)] pub struct Tx { conn: Connection }
impl Component for Transaction { type Gives = Scope<Tx>;  const OFFERS: &'static [Offer<Tx>] = offers![dyn Sql];
    async fn run(self, _: Cx<Self>) -> Result<Scope<Tx>, Fault> { let pg = Gate::new(Pg::login(self.host, &*self.login.now().await?)?);
        pg.under(|c| c.say("begin".into(), vec![])).await?;  Ok(Scope(Tx { conn: Connection { pg } })) } }
impl Ends<Tx> for Transaction { async fn close(tx: Arc<Tx>, good: bool) -> Result<(), Fault> { tx.conn.pg.under(|c| c.say(if good { "commit" } else { "rollback" }.into(), vec![])).await.map(drop) } }
// ── R2, S1, S3 ── (`Api` also has five optional limits of main: timeouts, size, user agent, root certificates)
#[derive(Form)] pub enum Auth { Nobody, Bearer { token: Use<BearerToken> }, Key { header: Option<String>, key: Use<ApiKey> }, Basic { login: Use<BasicAuth> }, Account { account: Use<dyn SignHttp2> } }
#[derive(Form)] pub struct Api { base_url: String, #[form(host = base_url)] auth: Auth }
impl Component for Api { type Gives = Open<HttpClient>;  async fn run(self, _: Cx<Self>) -> Result<Open<HttpClient>, Fault> { Ok(Open(HttpClient::new(self.base_url, self.auth))) } }
#[derive(Gated)] pub struct HttpClient { base: String, auth: Auth, net: Gate<Net> }                              // keeps the need and asks it for every request
// ── C1: tokens are sealed beside the record; `renew` is a write, because a refresh token is spent by it ──
#[derive(Form)] pub struct GithubAccount { host: String, app: String, app_secret: Secret }
impl Component for GithubAccount { type Gives = Consented<Access>;  const OFFERS: &'static [Offer<Access>] = offers![dyn SignHttp, only "api.github.com"];
    async fn run(self, cx: Cx<Self>) -> Result<Consented<Access>, Fault> { Ok(Consented { until: Some(cx.from.until), secret: Access { token: cx.from.access } }) } }
impl Consent for GithubAccount { type Tokens = GithubTokens;                                                     // { access: Secret, refresh: Secret, until: i64 }
    fn page(&self, back_to: &str) -> String { format!("https://{}/login/oauth/authorize?client_id={}&redirect_uri={back_to}", self.host, self.app) }
    async fn trade(&self, code: Secret, _: String, op: Op) -> Result<GithubTokens, Fault> { self.tokens(op, "code", code.seal()).await }
    async fn renew(&self, old: GithubTokens, op: Op) -> Result<GithubTokens, Fault> { self.tokens(op, "refresh", old.refresh.seal()).await } }  // `tokens`: one POST, its answer sealed in the ledger
// ── C2: asks for what it offers, so roles chain; a rotated or revoked base goes through the chain ──
#[derive(Form)] pub struct AssumeRole { base: Use<dyn Aws>, role: String }
impl Component for AssumeRole { type Gives = Grant<AwsKeys>;  const OFFERS: &'static [Offer<AwsKeys>] = offers![dyn Aws];
    async fn run(self, _: Cx<Self>) -> Result<Grant<AwsKeys>, Fault> { let base = self.base.now().await?.keys();  Ok(Grant { secret: AwsKeys { id: format!("{} as {}", base.id, self.role) }, until: Some(3600) }) } }
// ── S13, S2, S6 ──
#[derive(Form)] pub struct TableRef { db: Use<dyn Sql>, schema: Option<String>, #[form(options = Tables)] table: String }
#[derive(Form)] pub struct CopyRows { from: TableRef, to: Rows<TableRef> }
impl Component for CopyRows { type Gives = Vec<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Vec<String>, Fault> {
        let n = self.from.db.now().await?.read(&format!("select * from {}", self.from.table), &[]).await?.len();  let mut done = vec![];
        for row in &self.to.rows { row.is.db.now().await?.write(cx.op(&row.name), format!("insert {n} into {}", row.is.table)).await?;  done.push(row.name.clone()) }  Ok(done) } }
// ── a vendor SDK, the case that broke round 1: the shortest way that compiles is the right one ──
impl Component for Bucket { type Gives = Open<Gate<S3Client>>;                                                   // `Open<S3Client>`: E0277
    async fn run(self, _: Cx<Self>) -> Result<Open<Gate<S3Client>>, Fault> { connect(self.login.now().await?.expose()).await.map(|c| Open(Gate::new(c))).map_err(Fault::Bad) } }
//  in a node: me.s3.now().await?.write(cx.op("put"), Act::of("put o", &body), Repeats::Keyed, |s3, key| async move { s3.put_object(name, bytes, Some(key)).await.map_err(Miss::Unknown) }).await
```
| Other row | How | State |
|---|---|---|
| N4 | `Page<Json, i64>`: every page is one commit with its mark | tested |
| N5 | `Batch<Letter>` + `PerItem`: a row per item; an unknown end is not "failed" and stops for a person | tested |
| N7 | `if`/`switch`: `Pick<P>`. for-each and while: `Turn` with a `Call` field as the body, `at_once` items together. Merge is a rule of the graph, no component | tested (merge: none) |
| N8 · N10 · N14 · N17 | `Until(t)` · `Callback<B>` · `New<Tick, i64>` · `Feed<E, M>` + `Acks`, the ack comes after the runs are committed | tested |
| N11 | `Child<T>` with a need `Use<dyn Flow>`; `T` is compared with the other workflow at activation, not by rustc | paper |
| N12 | `Streamed<D, T>`: `cx.from` sends deltas, only `T` is durable | paper |

## 5. Stored JSON
```json
// resource                                                                      // credential: tokens lie sealed beside the record, never in data
{ "use": "http.api", "v": 2, "data": { "base_url": "https://api.acme.io", "auth": { "key": { "header": "X-Acme", "key": null } } },
  "sources": [ { "kind": "use", "path": "/auth/key/key", "id": "k1", "of": "core.api_key" } ] }
{ "use": "github.oauth2", "v": 1, "data": { "host": "github.com", "app": "Iv1", "app_secret": "<sealed>" }, "sources": [] }
// trigger: the engine's own settings stand outside of the form
{ "id": "mail", "every": "5m", "use": "gmail.new_mail", "v": 1, "data": { "gmail": null, "label": "INBOX" }, "sources": [ { "kind": "use", "path": "/gmail", "id": "g1", "of": "http.api" } ] }
// node with a computed fan-out: data chooses a NAME out of a closed list that a person wrote; after an import a name stays and is asked for: "eu": { "open": "export: postgres.database #1" }
{ "use": "postgres.copy_rows", "v": 2, "data": { "from": { "db": null, "table": "src" }, "to": null }, "sources": [
  { "kind": "use", "path": "/from/db", "id": "EU", "of": "postgres.database" },
  { "kind": "each", "path": "/to", "over": "$node.tenants", "name": "$row.id", "row": { "data": { "db": null, "table": null }, "sources": [ { "kind": "expression", "path": "/table", "text": "$row.id" },
      { "kind": "pick", "path": "/db", "by": "$row.region", "among": { "eu": { "id": "EU", "of": "postgres.database" }, "us": { "id": "US", "of": "postgres.database" } } } ] } } ] }
// agent: a tool is a row, its call a record in it; `find` and `stats` can be one action on two databases
{ "use": "ai.agent", "v": 1, "data": { "model": null, "goal": "g", "tools": null }, "sources": [ { "kind": "use", "path": "/model", "id": "m", "of": "openai.chat" },
  { "kind": "rows", "path": "/tools", "rows": [ { "name": "refund", "data": { "approve": true, "times": 2, "call": null }, "sources": [ { "kind": "call", "path": "/call", "call":
      { "use": "stripe.charge", "v": 1, "data": { "api": null, "card": null, "cents": 5 }, "sources": [ { "kind": "use", "path": "/api", "id": "a", "of": "http.api" }, { "kind": "model", "path": "/card", "about": "Card" } ] } } ] } ] } ] }
```
What lies in the journal and the ledger while that agent works (printed by the crate, tenant `home`, shortened):
```text
home|r/a/filled          {"use":"ai.agent","v":1,"data":{..},"sources":[..]}                                   the step's own document
home|r/a/turn/0          {"v":1,"keep":["g","2 calls"],"calls":[{"tool":"refund","approve":true,"times":2,"call":{"use":"stripe.charge","v":1,"data":{"api":null,"card":"c1","cents":5},"sources":[..]}}, ..]}
home|r/a/turn/0/0/yes    {"token":"r/a/turn/0/0#6a72716d084de597-39a547efc2e7e928","yes":true}                  digest of the act - digest of the places
home|r/a/turn/0/1/ticket {"v":1,"ticket":"j1"}
ledger home|r/a/turn/0/0:charge   Maybe | Done | Refused | Left { act: "POST /charges (23 bytes)" + digest, repeats, to, reply }
```
The approver reads: `refund: {"data":{"api":"-> till","card":"c1","cents":5},"use":"stripe.charge","v":1} with till = {"data":{"auth":{"nobody":{}},"base_url":"https://yes"},..}`; rows and inner calls are shown in their places, secrets as `<secret>`.

## 6. S5 on main's `http.api` v1
```rust
Upgrade::to(2, &[Step::Move { from: "/bearer_token", to: "/auth/bearer/token" }, Step::Move { from: "/api_key", to: "/auth/key/key" }, Step::Move { from: "/basic_auth", to: "/auth/basic/login" },
    /* /oauth2, /github, /google, /microsoft, /slack: five times */ Step::Move { from: "/oauth2", to: "/auth/account/account" },
    Step::If(On::Has("/auth/key"), &[Step::Move { from: "/api_key_header", to: "/auth/key/header" }]), Step::Remove { at: "/api_key_header" }, Step::Set { at: "/auth", json: r#"{"nobody":{}}"# }])
```
`Call::from_main(key, data, slots, of)` reads main's two columns (`config`, `credential_bindings`). Eleven records in main's v1 shape: each of the eight slots, a key with a header name, and a public API with and without a header name. **All 11 survive** (round 1: 1 of 4), test `m5_the_records_of_main_survive`:
```text
{api_key:k} + api_key_header X-Acme -> "auth":{"key":{"header":"X-Acme","key":null}} + use /auth/key/key k | moved /api_key to /auth/key/key; moved /api_key_header to /auth/key/header
{} + api_key_header (public)        -> "auth":{"nobody":{}}                                                | removed /api_key_header; set /auth
```
They are written after main's struct, not taken from a real database. A record with **two** filled slots, where main's if/else chain takes the first, does not survive by itself: `bind` refuses it with the place and a person chooses (`m5_two_filled_slots_are_told_and_not_guessed`).
**One need becomes many** (S5 + S13), refused in round 1: `Step::Rows { from: "/targets", to: "/to", name: "table", fields: &["table", "note"] }, Step::Into { from: "/db", to: "/to/*/db" }`. Tested for a written list (names `a`, `2`, `a-2`; order kept), for a list computed by an expression, and with the run already begun.

## 7. The attack nobody had tried: a new build in the middle of a computed fan-out
Run `a → eu`, `b → us`; crash after `a`; the source now answers in another order; the new build renames things (tests in `tests/midrun.rs`):

| New build | Round 1 | Now |
|---|---|---|
| the same / list renamed / need renamed / both | rows computed anew under the new address | a person is asked first whether `a` arrived (SQL knows no key); then eu `[a]`, us `[b]`, each once |
| author forgot the version | – | `resting()` reports it before traffic: *this build cannot go on with what was begun: /to the form has no such field*; nothing sent |
| the write has a new name | second insert | stops: *`r/fan:copy-a` is new, but `a` was begun by an earlier life and has not been asked for* |
| a person edits `among` or the list during the run | – | the run goes on with its own document |
| one need → many; agent's `/tools` → `/helpers` and a new state form while a tool waits for a yes | – | goes on |
| an old worker picks up a step that a newer build began | not looked at (my first repair handed it to the model as an answer) | stops with *unknown*, the new worker finishes it |

3,000 random runs (rows, names, crash points, builds, reordered sources): 0 rows at a wrong database, 0 twice, 0 missing; 1,954 asked a person first, because `insert` is `Never`. That number is the honest price of a service without keys.
**Found by attacking my own repairs, fixed:** a lost answer was asked for again under its key *at the new address* when somebody had edited the connection: a second charge. The open row now holds a digest of where it was sent (a rotated secret is no new place). A yes for a call that had begun was asked for again and could not be given. The approver was shown the text of a directly pinned credential, and `null` where rows stood; and a worker with an open client could send to the old address after the person had read the new one. A step now compares the open client with the saved row.

## 8. Hit table
Tests are in `tests/repairs.rs` unless said. S = serious, M = minor.

| Hit on B | State |
|---|---|
| **Judge 1**, author B4 S: raw SDK behind `Open<L>` | **repaired** `gate_the_shortest_way_to_a_vendor_sdk_goes_through_the_ledger`, mistakes 13–16 |
| **Judge 2**, engine B4 S: one yes for two calls, other runs, other amounts | **repaired** `b4_a_yes_is_for_one_call…`, `b4_a_yes_goes_along_with_a_new_version_but_not_to_a_new_address`, `b4_the_person_sees_every_row_and_no_secret`, `b4_the_call_goes_where_the_person_read_it_would_go` |
| **Judge 2**, engine B3 S: batch writes "failed" for an unknown end | **repaired** `b3_an_unknown_end_is_never_a_failed_item` |
| **Judge 3**, data 5 S: main's records · data 6 S: need into rows | **repaired** `m5_the_records_of_main_survive` · midrun `one_need_becomes_many…` |
| **Judge, new**: rename during a computed fan-out | **repaired** midrun `a_new_build_in_the_middle_of_a_computed_fan_out`, `random_lists_crashes_and_builds…` |
| Data 7 S, 13 M: import gives all tenants one database | **repaired** `m7_an_import_keeps_the_names_of_a_pick` |
| Author B6 S: the branch flips after a crash | **repaired** `b6_reads_are_kept_with_the_next_write…`, `b6_a_long_answer_is_kept_as_a_digest…` |
| Data 15 S, all: a rename changes identities | **repaired for the contract**: identity is the id of the saved row, `m15_a_renamed_need_changes_no_stored_identity`; moving main's identity tables: paper |
| X1 S, all: cancel does not reach a tool's job · engine B6 S: nor a lost submit | **repaired** `x1_two_hundred_jobs_ten_at_a_time_and_cancel_goes_down`, `b6_cancel_after_a_lost_submit_kills_the_job` |
| X2 S: a clock in a tool is paid twice | **repaired** `x2_a_clock_in_a_tool_is_paid_once`: a mismatch is *unknown*; `cx.fix` avoids it |
| X3 S, all: revoke | **repaired in one process** `x3_a_stolen_secret_stops_everything…`, `x3_a_write_on_the_wire_is_cut…`; telling the other workers: paper |
| X4 S: a trigger goes on once in its life | **repaired** claims `n16_attach_accept_detach_and_on_again`; `x4_off_after_a_crash_in_on_leaves_no_hook`: the crash is found and off says *unknown* instead of `Ok` |
| Engine B1 S: a renamed write is a second charge · B2 S: a swallowed unknown is Done | **repaired** `b1_a_renamed_write…`, `b1_two_writes_at_once…` · `b2_a_swallowed_unknown_end…` |
| Engine B5 S: the host check is skipped for a computed address | **repaired** `b5_the_host_is_checked_where_the_address_comes_from`: a source there is refused for a fixed host, checked again when filled; user info in an URL too |
| Engine B7 S: webhook secret in the ledger | **repaired**: sealed, and made by the engine; mistake 18 |
| Author B5 S: cancel of a several-write upload | **repaired** `b5_an_upload_that_is_cancelled_or_fails_is_aborted_once` (`Undoable`) |
| Author B1 S: "this service has no keys" · B2 S: one name twice | **repaired** `author_b1_a_service_that_does_not_know…`, mistake 17; also `a_lost_answer_is_not_asked_for_at_another_address` · `b2_one_name_for_two_writes…`, mistake 21 |
| Author B3 M: `Call` alone was dead · B7 M: an engine type in the form crate | **repaired** (N7) · `CallCard` is a trait now; not compiled as two crates |
| Engine 2b, my weak point 2: tickets have no version | **repaired** `a5_a_ticket_moves_with_its_component_or_is_reported_before_traffic`, mistake 20 |
| Engine 3c: an answer after a cancel | **repaired** `n9_an_answer_after_a_cancel_is_refused` |
| Tenant's place, all | **repaired** `tenants_share_nothing_not_even_the_key_at_the_provider` |
| Data 9, 10, 11 M: missing plugin, dead credential below, missing value | **repaired** `m9_m10_m11_found_before_the_run` |
| Data 14 M: where-used needs a walk | **paper**: table `connection_uses(owner_kind, owner_id, place, connection_id)`, written in the commit that saves; `used_by` walks |
| Data 16 S: two steps of the plan are one release | **partly**: section 10; one step stays large |
| File bytes in the ledger M | **repaired for requests** (digest). A recorded *answer* of a write is kept whole |
| **Not repaired**: a ticket does not know its address | if a person points the connection at another host while a job runs, `look` and `cancel` ask the new host about the old number (read from the code, not run). The check of open writes could be reused, but it would also stop on a changed timeout |

## 9. Size
rustfmt, no comments, no blank lines, `metadata()` as a struct literal, helper types and clients not counted (the rule of round 1):

| | N1 | N2 | N15 | R2 | N3 | SDK bucket + put node |
|---|---:|---:|---:|---:|---:|---:|
| lines | 17 | 30 | 27 | **36** (round 1: 29) | 36 | 51 |

R2 grew: a fifth way to sign in, and rustfmt breaks all variants when one is long; with main's five limits it is 41. **Concepts:** an author of steps and triggers learns **10** (round 1: 8): `Component`, `Form`/`Data`, `Use`+`now`, `Gives`, `cx.op`, `Rows`, `Step`, abilities; new `Repeats`, `cx.fix`.
N1 needs 2, N2 3, N15 4, N3 5. **The author of a client learns 5 more**, 15 in all: `Gate`, `Act`, `Miss`, `Gated`, `Secret`. That is the price of the first repair; I moved the work to the people who wrap SDKs.
S15, 1000 generated components, 4 cores: check 15.3 s, release 112 s, 7.1 MB (one component: 0.63 MB), registry 0.29 ms; round 1: 14 s, 107 s, 7.2 MB. Without serde and real clients, so a lower bound.
**Compiler messages, unchanged weakness:** for `Open<S3Client>` rustc prints "`Open<S3Client>` is nothing that `Bucket` can give" three times; the useful words ("lock it in: `Gate::new(client)`") come only in the note.

## 10. The way from main 0.47.0
Counts from the data attack of round 1: 286 impls of kind traits (148 of them in `crates/engine`, 178 `StatelessAction`), 211 `impl Action`, 184 `impl Provider` (18 outside of tests), 51 `FromWorkflowNode`, `ActionResult` in 163 files, `{mode, value}` in 69 files, 54 tables.

| Step | Crates | What, and why main stays green | Deleted |
|---|---|---|---|
| 1 | `schema` | shapes `need`, `rows`, `call`; `Field::read` beside the typed decoder. Only additions | – |
| 2 | `workflow` | `Record`, `Source`, the 3 new steps and `If` beside `NodeParameters`; `Call::from_main` in both directions; old `workflow_versions` are read through it and never rewritten | – |
| 3 | `workflow`, `engine` | new saves write records. **Adapter `/x` → slot `x`** gives the old traits their slots; a record with rows or variants is refused for an old trait | – |
| 4 | `storage`, `resource` | migration 0019: `form_version` for `resources`, `connection_uses`, `revoked`. `SlotIdentity` from the id of the row; old rows of `shared_resources` keep their value until their run has ended, both are compared | – |
| 5 | `component`, `resource` | `Gate`, `Life`, `Repeats` on top of today's `Operation<R>` ledger; the clients in plugins move behind a gate one by one | getters of raw clients |
| 6 | `component`, `engine` | `Component`/`Kind`; one adapter makes an `Entry` out of any old `Action`. New kinds are drivers beside the old handles; a filled document is stored for new-style steps only | – |
| 7 | `plugin-*`, `engine` | component by component: an old trait impl becomes a `run`. **Large:** 211 actions, most of them test code in `engine`; every single one is green | per kind: its trait, handle, factory once nobody is left |
| 8 | all | when the last old impl is gone. **This is a breaking release for plugin authors** | 11 kind traits, `ActionHandle`, `FromWorkflowNode`, `HasCredentialSlots`, `slot_bindings`, `credential_bindings`, the adapters, the union envelope |

None of this has been tried on main. Steps 1–6 only add; 7 is the long one; two worlds live side by side from 3 to 8, and that is a cost.

## 11. Grafts, and why this is still B
- **From A:** three outcomes of a call; nobody gets a client without a right. **From A and E:** the engine makes the webhook secret. **From E:** cancel first asks for the lost answer; an act includes run and record. **From C:** the verdict before traffic; *unknown* as a third state of an item. **From main:** nothing new after a divergence (rule S2). **From the attackers:** activation number, mismatch as *unknown*, check before the commit.
- **Own:** the filled step as a document moved by upgrade steps; the ambient life; reads that ride with the next row; the closed book for a cancel; a place digest on open rows.
- **Where it stays different from A:** one `Gate` for every SDK and closures over the SDK's own methods; no request types and no wire per protocol. I pay for it: writes are not known before the run, the row holds a digest and not the request, so a body that builds another request stops for a person where A sends the stored one.
- **The core claim was not given up.** It is wider than in round 1.

## 12. My three weakest points
1. **It stops where others go on.** A new build that changes the body of an open write, or its name, ends at a person. So does an edited connection with an open write. Nothing wrong is sent, but someone is woken up, and a team that deploys daily will meet it.
2. **Trust did not vanish, it got smaller.** A `read` closure can send a POST. A hand-written `impl Gated` can lie. A body can open its own socket. `Act::of` believes the text it is given; leave the body out and a changed body is not noticed. The refusal of `under` in a step and of calls outside of a run come at run time, not from rustc.
3. **Weight.** Records in records, 7 steps with 3 conditions, 18 kinds of output, every step stored once more in filled form, a loop that writes all its results again in each turn; 15 concepts for whoever wraps a client. N11, N12, several workers and the revoke notice are on paper, and the prototype's store has no real transactions. A *value* source may still count into a plain list (`/parameters/0`), so an SQL parameter can still get its neighbour's value after a reorder, as today.
