# B, the final: one form, needs at addresses, requests as data
A component is a form (a struct) and one trait. A connection is an ordinary field at any depth of the form. What a component may change outside stands above its form, and rustc checks it. Everything that rests, also a request that was begun, is a document that a newer build can move.

**Words used here.** *Tested*: a test in `proto/B3` runs it and checks the result. *Compiled*: in the crate, no test of its own. *Paper*: not built. Run: `cd proto/B3 && cargo test --workspace` (88 tests, all pass), `mistakes/run.sh $PWD/target` (28 wrong programs, 28 refused, messages in `mistakes/OUTPUT.txt`). The prototype has a fake network, a fake store without real transactions and one process; its lines are long. Nothing here was tried inside `nebula`.

**Whose ideas.** From E: `Operation` with a `Does` type, *unread is not refused*, `woke`, *what is done already*, the proof of a letter. From A and E: writes that are declared; the end of a thing as a stored request. From judge 1 (`/tmp/judge2-one`): the request kept in the ledger row. From main: asking the service what became of a call, the lease number. New in this round: the `Sends` list with a bound on `cx.send`; a client view that can only look; `found = ".."`; a renamed write that is recognised by its content; `tuning` fields.

## 1. The two questions of the judges
### 1a. The catalog names every write before the run, and rustc checks it — tested
```rust
#[derive(Data)] pub struct Charged { pub id: Option<String> }
/// Charge a card
/// Takes money once
#[derive(Form, Write)] #[sends(Charge)] #[http(POST "/charges", keyed, gives = Charged)]
pub struct Charge { #[on] api: Use<Api>, card: String, cents: i64 }
impl Component for Charge { const KEY: &'static str = "stripe.charge"; type Gives = Charged; async fn run(self, cx: Cx<Self>) -> Result<Charged> { cx.send(&self.api, &self).await } }
```
`#[sends(Charge)]` becomes `type Sends = (Charge, ());`. There are three ways to a changing request, `cx.send`, `cx.send_each`, `cx.later`, and all have the bound `C::Sends: Covers<W, _>`. Leave the line out and you get:
```text
error[E0277]: this component does not say that it sends `Charge`
   | cx.send(&self.api, &self).await        ^^^^^ not in its `#[sends(..)]`
   = note: write `#[sends(Charge)]` above its form: the catalog tells every person and every model what a component may change, before it runs
```
The catalog is a `const`; this is what it prints for two components of the calendar plugin:
```text
CATALOG "gcal.create_event" sends [{"call":"POST /calendars/{calendar}/events","does":"changes; the service knows a key","name":"CreateEvent"}]
CATALOG "gcal.on_change" sends [{"call":"POST /calendars/{calendar}/events/watch","does":"changes; a second attempt is a second effect","name":"Watch"},{"call":"POST /channels/stop","does":"changes; a second attempt changes nothing more","name":"Stop"}]
```
`engine.may_send(&document)` adds up a filled-in component with the body of its loop and the steps of a saved workflow (tested). The person who approves a tool reads the same list: `.. with till = {..}; it can send POST /charges (changes; the service knows a key)`.
**Reading cannot hide a write.** A question (`cx.look`) needs `Does = Looks`, and such a pass opens only the *view* that the owner of the client has made for looking: for HTTP a type that has only GET, for PostgreSQL a read-only session. An SDK without a view can still be read, but as `Claims` ("could change something, its author says it only looks"), and then it stands in the catalog. So the list is: every write, *or what could be one*.
**Where this ends.** rustc knows the types and not the world. The `send` of an operation can do more than its line says; any Rust code can open a socket; an owner can make a view that lies; a connection may talk while it is being opened (`cx.opening()`), and that is not listed. The old actions of main say "not known".

### 1b. A request is data in the ledger — tested
Row before the send: `{act: {line, digest, op: "http.keyed", v: 1, ask: {verb, path, body, key_in, found}}, class: Keyed, on: "till", to: <place>, at}`.
- After a crash or a lost answer the engine sends the **stored** request again, under the same key, before the body runs. The body may have changed, and so may its clock (`x2_a_clock_in_a_tool..`). `cx.send` then returns that answer. `cx.send_each` (one of many) also compares the request.
- What is stored for HTTP is `http::Request`, a type of the HTTP crate. It changes when HTTP does and not when a plugin does; `Operation::VERSION` and `UPGRADES` move it.
- **How long:** `ask` is there only while the row is open; when the row closes it is set to null. **Secrets:** a request that holds a `Secret`, or is longer than 64 KB, is never stored, only its digest. Then the body has to make the same request again, and if it does not, a person is asked (tested with a password in the body). Answers lie whole under the seal. Main says "digest it, never store it" (`crates/resource/src/call/journal.rs:335`): this rule has to be changed, on purpose, for open rows without secrets.
- Refused repeat, forgotten key, or `Never`: `find` asks the service. `#[http(POST "/orders", never, found = "/orders/by-ref/{reference}")]` is enough. Without `find` a person is asked.
- The connection was edited meanwhile: the row holds the *place*, the saved form without secrets and without fields marked `tuning`. Another header name or time limit stops nobody; another address does, and so does "this is another account".

### 1c. Google Calendar — tested (`gcal/src/lib.rs`, `gcal/tests/live.rs`)
| lines, counted by the attackers' script | A2 | B2 | **B3** | E2 |
|---|---|---|---|---|
| width 140 | 221 | 356 | **257** | 282 |
| width 100 | 296 | 427 | **315** | 325 |

Nine components: account, connection, list, create, free/busy over several accounts, delete after a yes, find a slot, poll, push channel. It is still 36 lines longer than A2 at width 140. Some of that is because it does more than the attackers' versions of all three: nested times, the real shape of `freeBusy`, the 409 of a repeated id. The test plays what Google does: unknown fields everywhere; a sync token that is too old (410); an edited calendar, where the old mark is never sent to the new one; a forged letter (refused before the author's code sees it); a channel that is made anew before it expires; a lost answer to `create`. For the last one Google does not give the first answer again, it says 409: `keyed = "id", found = "/calendars/{calendar}/events/{key}"` fetches the event, so there is one event and nobody is asked.

### 1d. People woken in a week with daily deploys — simulated (`tests/weeks.rs`)
36,400 writes go through the real engine: 7 deploys a week, each cuts 100 writes whose answer is lost, for 52 weeks. The same dice are thrown at the engine of B2 (`compare/weeks_b2.rs`). **The mix is my assumption:** the service knows a key 60 %, repeat is harmless 25 %, neither 10 %, neither but it can be looked up 5 %. In the new build: unchanged 87 %, one more field in the request 6 %, a renamed form field 4 %, a renamed write 2 %, component gone 1 %. The connection: unchanged 95 %, header or time limit edited 4 %, address edited 1 %.

| of 700 cut writes a week | B2 | B3 |
|---|---|---|
| end at a person | 185.2 | **82.6** |
| sent twice | 0 | 0 |
| the largest causes (a week) | never 57.5; never but findable 28.8; one more field 23.7 + 9.9; header edited 13.8 + 6.3 | never 57.5 (+10 in rarer mixes); component gone 5.8; address edited 5.4 |

What is left is mostly SQL and services without keys: no design can know the end of those. It grows with the number of cut writes: 118 of 1,000 against 265. A worker that drains before it stops cuts far fewer than 100; I have no number from production.

## 2. The grafts
| Graft | State | Where, and how |
|---|---|---|
| unread is not refused | tested | `unread_is_not_refused`: the payment went through and `Out` does not fit. *Unknown*, the row is done and holds the whole answer, the next build reads it. One POST |
| a refused repeat stays open | tested | `a_refused_repeat_stays_open`: it says nothing about the first attempt |
| a failure names the writes already done | tested | `422 no; already done: POST /a`. Also in what `cancel` returns (`did`) |
| a letter must be proved | tested | `const PROOF: Proof` on `Hook`, no default: `Token`, `Hmac`, or `Nothing("why")`. The catalog shows it; `accept` gets only a letter that has passed |
| the component goes on after an answer | tested | `Wait<F, T>`: `cx.from()` is `First(address)`, `Said(answer)` or `Late`. It replaces three kinds |
| a person can take back any open or refused row | tested | `settle(row, Arrived / NeverArrived / GoOnWithoutKnowing)`; a finished row is not changed |
| hooks that expire | tested | `until` on `Attached`: first the new channel, then the end of the old one |
| a poll that notices an edit | tested | the frozen form is compared, both moved to this build. An edit is a new activation with a new mark. An edited hook is attached anew first, then the old one is taken off |
| an alias for a renamed component | tested | `const WAS`: saved records, open runs, one POST. A renamed *write* is found by its content, no alias needed |
| the output shape in the catalog | tested | `Kind::OUT`. `Call<T>` is also checked against it when a workflow is opened |
| the end of a thing as a stored request | tested | `cx.later(..)` gives a `Later`. Cancel ends a job after its plugin was removed; a refused end is tried again by the next cancel. It has to bear a repeat (`Repeats`), checked by rustc |
| `aprove` and every other unknown key refused | tested | `/tools[pay]/aprove the form has no such field`. A misspelt `#[form(hots = ..)]` does not compile |
| the old action as one more kind | tested, on a stand-in | `old::<A>()`: one row for the whole body, never run twice by itself, "not known" in the catalog. The real `StatelessAction` was not wrapped |
| also: lease number, forgotten keys, secrets of a form under the seal, no secret in `Debug` | tested | `a_worker_that_lost_its_lease..`, `clock.rs`, `a_secret_of_a_form..` |

## 3. All kinds, with the code that runs
What a component gives decides its kind; there are 15, down from 18, and saved workflows and old actions beside them. After each block: what the engine does, and **what is stored between two steps** (besides the filled form under `<step>/filled` and the rows of the ledger). `///` name lines are left out.
```rust
// N1 value
#[derive(Form)] pub struct SetFields { fields: Json }
impl Component for SetFields { const KEY: &'static str = "core.set_fields"; type Gives = Json; async fn run(self, _: Cx<Self>) -> Result<Json> { Ok(self.fields) } }
// N2 value, reads only: `sends` is empty. N3 is `Charge` in 1a.
#[derive(Form)] pub struct Query { db: Use<dyn Sql>, sql: String, parameters: Vec<Json> }
#[derive(Data)] pub struct Table { pub rows: Vec<Json> }
impl Component for Query {
    const KEY: &'static str = "postgres.query"; const VERSION: u32 = 2; type Gives = Table;
    const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Move { from: "/database", to: "/db" }, Step::Move { from: "/statement", to: "/sql" }])];
    async fn run(self, cx: Cx<Self>) -> Result<Table> { Ok(Table { rows: cx.look(&self.db, Select { sql: self.sql, with: self.parameters }).await? }) }
}
// N4 page
#[derive(Data)] pub struct IssuePage { items: Vec<Json>, next: Option<i64> }
#[derive(Form)] pub struct Issues { github: Use<Api>, repo: String }
impl Component for Issues { const KEY: &'static str = "github.issues"; type Gives = Page<Json, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<Page<Json, i64>> { let p: IssuePage = cx.look(&self.github, Get::to(format!("/repos/{}/issues", self.repo)).query("page", cx.from().unwrap_or(1))).await?; Ok(Page { items: p.items, next: p.next }) } }
// N5 batch
#[derive(Write)] #[http(POST "/send", keyed)] pub struct Post { #[body] to: String }
#[derive(Form)] #[sends(Post)] pub struct SendMails { smtp: Use<Api>, mails: Vec<Envelope> }
impl Component for SendMails { const KEY: &'static str = "mail.send_many"; type Gives = Batch<Envelope>; async fn run(self, _: Cx<Self>) -> Result<Batch<Envelope>> { Ok(Batch { items: self.mails, at_once: 10 }) } }
impl PerItem for SendMails {
    type Item = Envelope; type Out = String;
    async fn one(&self, m: Envelope, cx: &Ops<Self>) -> Result<String> { if !m.to.contains('@') { return Err(Fault::bad(format!("{} is no address", m.to))) } cx.send(&self.smtp, &Post { to: m.to.clone() }).await?; Ok(m.to) }
}
// N6 job
#[derive(Write)] #[http(POST "/jobs", keyed, gives = Made)] pub struct Submit { #[body] jar: String }
#[derive(Write)] #[http(DELETE "/jobs/{id}", same)] pub struct Kill { id: String }
#[derive(Form)] #[sends(Submit, Kill)] pub struct SparkJob { spark: Use<Api>, jar: String }
impl Component for SparkJob {
    const KEY: &'static str = "spark.run_job"; type Gives = Started<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Started<String>> {
        let id = cx.send(&self.spark, &Submit { jar: self.jar }).await?.id;
        Ok(Started { end: cx.later(&self.spark, &Kill { id: id.clone() })?, ticket: id })
    }
}
impl Job for SparkJob {
    type Ticket = String; type Out = String;
    async fn look(&self, id: &String, cx: &Ops<Self>) -> Result<Look<String>> {
        let s: State = cx.look(&self.spark, Get::to(format!("/jobs/{id}"))).await?;
        Ok(match s.state.as_deref() { Some("done") => Look::Done(s.result.unwrap_or_default()), Some("failed") => Look::Failed("the job failed".into()), _ => Look::Running { again_in_s: 30 } })
    }
}
```
- **N1–N3**: one call; **stored:** the result. Reads are kept only together with the next write, so a second life takes the same branch.
- **N4**: page after page; **stored:** each page with its mark. **N5**: the list is frozen, then `one` for each (one after another in the prototype); **stored:** items, and each as `ok`, `failed` or `unknown`.
- **N6**: `run` once, `look` until it is done; a look that fails is no failed job; **stored:** `{v, ticket, end: [request], ..}`.
```rust
// N7 pick, and loops as turns
#[derive(Ports)] pub enum Side { Yes(Json), No(Json) }
#[derive(Form)] pub struct If { test: bool, value: Json }
impl Component for If { const KEY: &'static str = "core.if"; type Gives = Pick<Side>; async fn run(self, _: Cx<Self>) -> Result<Pick<Side>> { Ok(Pick(if self.test { Side::Yes(self.value) } else { Side::No(self.value) })) } }
#[derive(Form)] pub struct ForEach { items: Vec<Json>, at_once: i64, body: Call }
#[derive(Data)] pub struct Walk { pub next: i64, pub out: Vec<Json> }
impl Component for ForEach {
    const KEY: &'static str = "core.for_each"; type Gives = Turn<Walk, Vec<Json>>;
    async fn run(self, cx: Cx<Self>) -> Result<Turn<Walk, Vec<Json>>> {
        let mut at = match cx.from() { None => Walk { next: 0, out: vec![] }, Some(b) => { let mut at = b.keep; at.out.extend(b.answers.into_iter().map(|a| a.1)); at } };
        let part: Vec<Wish> = self.items.iter().skip(at.next as usize).take(self.at_once.max(1) as usize).map(|i| self.body.wish(i.clone())).collect();
        if part.is_empty() { return Ok(Turn::Done(at.out)) } at.next += part.len() as i64; Ok(Turn::Calls { keep: at, wishes: part })
    }
}
// N8 wait, N9 wait for a person, N10 wait for a service
#[derive(Form)] pub struct WaitUntil { at: i64 }
impl Component for WaitUntil { const KEY: &'static str = "core.wait_until"; type Gives = Wait<(), ()>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<(), ()>> { Ok(match cx.from() { Woke::First(_) => Wait::until(self.at), _ => Wait::Done(()) }) } }
#[derive(Form)] pub struct Approve { text: String }
impl Component for Approve { const KEY: &'static str = "core.approve"; type Gives = Wait<Verdict, Verdict>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Verdict, Verdict>> { Ok(match cx.from() { Woke::Said(v) => Wait::Done(v), _ => Wait::person(self.text) }) } }
#[derive(Form)] #[sends(Question)] pub struct AskOutside { api: Use<Api>, question: String }
impl Component for AskOutside {
    const KEY: &'static str = "http.ask_and_wait"; type Gives = Wait<Verdict, Verdict>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Verdict, Verdict>> { Ok(match cx.from() {
        Woke::First(me) => { cx.send(&self.api, &Question { question: self.question, answer_to: me.url }).await?; Wait::callback() }
        Woke::Said(v) => Wait::Done(v), Woke::Late => return Err(Fault::bad("nobody answered")) }) }
}
// N11: no code. A published workflow is the component `flow:<id>`; its form and its output are shapes
{"use":"flow:pay","v":1,"data":{"cents":9}}
// N12 stream
#[derive(Form)] pub struct WriteText { api: Use<Api>, prompt: String }
impl Component for WriteText { const KEY: &'static str = "ai.write"; type Gives = Streamed<String, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Streamed<String, String>> { let mut all = String::new(); for n in 0.. {
        let c: Chunk = cx.look(&self.api, Get::to("/words").query("of", self.prompt.clone()).query("n", n)).await?; cx.from().say(&c.text); all += &c.text; if c.last { break } } Ok(Streamed::done(all)) } }
// N13 turn
#[derive(Form)] #[sends(AskModel)] pub struct Agent { model: Use<dyn Chat>, goal: String, tools: Rows<Tool> }
impl Component for Agent {
    const KEY: &'static str = "ai.agent"; type Gives = Turn<Vec<String>, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Turn<Vec<String>, String>> {
        let mut log = match cx.from() { None => vec![self.goal.clone()], Some(b) => { let mut l = b.keep; l.extend(b.answers.iter().map(|(t, a)| format!("{t}: {a}"))); l } };
        Ok(match cx.send(&self.model, &AskModel { log: log.clone(), tools: self.tools.cards() }).await? {
            Json::Str(t) => Turn::Done(t),
            calls => { log.push(format!("{} calls", calls.list().len())); Turn::Calls { keep: log, wishes: calls.list().iter().map(|c| self.tools.wish(c.get("tool").str().unwrap_or(""), c.get("args").clone())).collect::<Result<_>>()? } }
        })
    }
}
```
- **N7**: `Pick` gives one port. A loop asks the engine for calls; **stored:** each turn with its state and its calls, filled in. **N8–N10**: **stored:** each question with its time limit, each answer in the form `F`; an answer to an older question is refused.
- **N11** (paper in B2, now tested): **stored:** the steps as they were at the start, then each step like any other. A question inside it reaches the outside, and a cancel goes down to it. A `Call<T>` accepts it if its output fits.
- **N12** (paper in B2, now tested): the words go to a screen and are **not stored**, the text is; a new life begins with an empty screen. **Paper:** a real SSE body. This one asks for piece after piece, because an operation returns one answer; it would need a `Voice` in `send`.
- **N13**: a tool is a row with its own connections; the model fills only the places left open. A yes is for one call of one turn with these connections.
```rust
// N14 and N15 poll, N17 poll with an acknowledgement
#[derive(Form)] pub struct NewMail { gmail: Use<Api>, label: Option<String> }
impl Component for NewMail {
    const KEY: &'static str = "gmail.new_mail"; type Gives = New<Mail, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<New<Mail, i64>> {
        let h: History = cx.look(&self.gmail, Get::to("/history").query("label", self.label.unwrap_or("INBOX".into())).query("since", cx.from().unwrap_or(0))).await?;
        Ok(New::of(h.mails, h.id))
    }
}
#[derive(Form)] #[sends(Ack)] pub struct Topic { log: Use<Api>, topic: String }
impl Component for Topic {
    const KEY: &'static str = "log.messages"; type Gives = New<Message, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<New<Message, i64>> { let from = cx.from().unwrap_or(0);
        let events: Vec<Message> = cx.look(&self.log, Get::to(format!("/topics/{}", self.topic)).query("after", from)).await?; let mark = events.last().map_or(from, |m| m.offset);
        Ok(New { ack: if events.is_empty() { Later::nothing() } else { cx.later(&self.log, &Ack { topic: self.topic, mark })? }, events, mark }) }
}
// N16 hook
#[derive(Write)] #[http(POST "/repos/{+repo}/hooks", never, gives = Made)] pub struct AddHook { repo: String, url: String, secret: Secret }
#[derive(Write)] #[http(DELETE "/repos/{+repo}/hooks/{id}", same)] pub struct RemoveHook { repo: String, id: String }
#[derive(Form)] #[sends(AddHook, RemoveHook)] pub struct GithubPush { github: Use<Api>, repo: String }
impl Component for GithubPush {
    const KEY: &'static str = "github.push"; type Gives = Attached<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Attached<String>> {
        let Address { url, secret } = cx.from(); let sub = cx.send(&self.github, &AddHook { repo: self.repo.clone(), url, secret }).await?.id;
        Ok(Attached { end: cx.later(&self.github, &RemoveHook { repo: self.repo, id: sub.clone() })?, sub, until: None })
    }
}
impl Hook for GithubPush {
    const PROOF: Proof = Proof::Hmac("x-hub-signature-256"); type Sub = String; type Event = Push;
    async fn accept(&self, _: &String, letter: Letter, _: &Ops<Self>) -> Result<Heard<Push>> {
        Ok(match letter.header("x-github-event") { "ping" => Heard::Reply("pong".into()), "push" => Heard::Events(vec![letter.read()?]), _ => Heard::Nothing })
    }
}
// N18 scope
#[derive(Form)] pub struct Transaction { host: String, login: Use<BasicAuth> }
impl Component for Transaction {
    const KEY: &'static str = "postgres.transaction"; type Gives = Scope<Tx>; const OFFERS: &'static [Offer<Tx>] = offers![dyn Sql];
    async fn run(self, cx: Cx<Self>) -> Result<Scope<Tx>> { let pg = Gate::new(Pg::login(self.host, &*self.login.now().await?)?); pg.raw(&cx.opening()).say("begin", &[]).await?; Ok(Scope(Tx { conn: Connection { pg } })) }
}
impl Ends<Tx> for Transaction { async fn close(tx: Arc<Tx>, good: bool, pass: &Pass<Opening>) -> Result<()> { Ok(tx.conn.pg.raw(pass).say(if good { "commit" } else { "rollback" }, &[]).await.map(drop)?) } }
```
- **N14, N15**: runs and mark are one commit; the first poll only sets the mark; **stored:** `{v, mark, tick, ack}`. **N17**: the acknowledgement goes out after the commit and is repeated. **N16**: **stored:** the secret (sealed), `{v, sub, end, until}` under a number for each activation.
- **N18**: nodes inside take `Use<dyn Sql>` as always; nothing is stored before the commit, a crash runs the region again, mails sent inside are not sent again.
```rust
// R1 pooled, R2 open (version 2 moves the eight slots of main; its steps are left out here), R3 open
#[derive(Form)] pub struct Database { host: String, login: Use<BasicAuth>, via: Option<Use<dyn Dial>> }
impl Component for Database {
    const KEY: &'static str = "postgres.database"; type Gives = Pooled<Connection>; const OFFERS: &'static [Offer<Pool<Connection>>] = offers![dyn Sql];
    async fn run(self, _: Cx<Self>) -> Result<Pooled<Connection>> { // one connection; the engine runs it again for the next one
        let at = match &self.via { Some(route) => route.now().await?.dial(&self.host), None => self.host };
        Ok(Pooled(Connection { pg: Gate::new(Pg::login(at, &*self.login.now().await?)?) }))
    }
}
#[derive(Form)] pub struct Api { base_url: String, #[form(host = "base_url")] auth: Auth, #[form(tuning)] request_timeout_ms: Option<i64>, .. }
    async fn run(self, _: Cx<Self>) -> Result<Open<HttpClient>> { Ok(Open(HttpClient::new(self.base_url, self.auth))) }
#[derive(Form)] pub struct Tunnel { jump: String, login: Use<BasicAuth> }
#[derive(Gated)] pub struct Route { via: String }
impl Dial for Route { fn dial(&self, host: &str) -> String { format!("{host} via {}", self.via) } }
impl Component for Tunnel {
    const KEY: &'static str = "ssh.tunnel"; type Gives = Open<Route>; const OFFERS: &'static [Offer<Route>] = offers![dyn Dial];
    async fn run(self, _: Cx<Self>) -> Result<Open<Route>> { let l = self.login.now().await?; Ok(Open(Route { via: format!("{}@{}", l.user, self.jump) })) }
}
// C1 consented, C2 grant
impl Component for GithubAccount { const KEY: &'static str = "github.oauth2"; type Gives = Consented<Bearer>; const OFFERS: &'static [Offer<Bearer>] = offers![dyn SignHttp, only "api.github.com", only "gh.test"];
    async fn run(self, cx: Cx<Self>) -> Result<Consented<Bearer>> { Ok(cx.from().bearer()) } }
impl Consent for GithubAccount { .. GITHUB.page(..) .. GITHUB.trade(..) .. GITHUB.renew(..) .. }
#[derive(Form)] pub struct AssumeRole { base: Use<dyn Aws>, role: String }
impl Component for AssumeRole {
    const KEY: &'static str = "aws.assume_role"; type Gives = Grant<AwsKeys>; const OFFERS: &'static [Offer<AwsKeys>] = offers![dyn Aws]; // so roles chain
    async fn run(self, _: Cx<Self>) -> Result<Grant<AwsKeys>> { let base = self.base.now().await?.keys(); Ok(Grant { secret: AwsKeys { id: format!("{} as {}", base.id, self.role) }, until: Some(3600) }) }
}
```
- **R1**: `run` makes one connection, the engine owns the pool. **R2**: the client keeps the need and asks for the secret at each request, so a rotation needs no reopening. **R3**: a role between two connections (`dyn Dial`). **C1**: **stored:** the tokens under the seal. **C2**: `until` opens it again; roles chain, a circle is found before the run.

## 4. The contract
What the derives write (from `rustc -Zunpretty=expanded`, shortened): `Form` writes `impl Field { const SHAPE = Group(&[Spot {..}, ..]); fn read(at) { Self { api: at.take("api")?, .. } } }`, `impl Form { NAME, ABOUT, type Sends }` and `const _: () = SHAPE.check()`. `Data` writes `Field`, `fn write(&self)`, `Clone`, and with `#[id]` an `impl Event`. `Write` writes `impl Write { NAME = "Charge"; LINE = "POST /charges"; type Op = Request<Keyed>; type Out = Charged; fn op(&self) { Request::new("POST", format!("/charges"), fields([..])).key_in("") } }`. `Gated` checks each field. `Ports` writes the names. `oauth2!` writes the three functions of `Consent` that call `OAuth2`.
```rust
// ═══ nebula-schema (Core): the form ═══
pub trait Field { const SHAPE: Shape; fn read(at: Filled) -> Result<Self, Fault>; fn absent() -> Option<Self>; } // can be a field
pub trait Data: Field + Clone { fn write(&self) -> Json; }      // plain: outputs, marks, tickets. No need and no secret fits in
pub trait Form: Field { const NAME; const ABOUT; type Sends: SendList; } // what a person fills in
pub struct Secret;                                               // expose(), seal(); prints as <secret>
pub struct Rows<T> { pub rows: Vec<Row<T>> }  pub struct Row<T> { pub name: String, pub is: T } // rows that hold needs, by name
pub struct Call<T = Json>;                                       // another component, filled in, that has to give a T: wish(args), asks()
pub trait Options { const KEY; type Reads: Form; async fn load(reads: Self::Reads, cx: &Ops<Self::Reads>) -> Result<Vec<String>>; } // a list to choose from
// attributes: #[form(name, camel, host = "field or address", options = T, tuning)]
// ═══ nebula-workflow (Core): what is stored ═══
pub struct Record { data, sources: Vec<Source> }                 // sources: Reference, Expression, Model, Use, Scope, Pick, Rows, Each, Call, Open; addresses are names, never numbers
pub enum Step { Move, Copy, Set, Swap, Remove, Into, Rows, If }  pub struct Upgrade; // Upgrade::to(2, steps).kept(steps), checked against the form by rustc
// ═══ nebula-component (new, Business): one trait ═══
pub trait Component: Form {
    const KEY: &'static str; const WAS: &'static [&'static str] = &[]; const VERSION: u32 = 1; const UPGRADES: &'static [Upgrade] = &[];
    const OFFERS: &'static [Offer<LiveOf<Self>>] = &[];          // abilities it serves, with the hosts it may serve
    type Gives: Kind<Self>;                                      // decides the kind
    async fn run(self, cx: Cx<Self>) -> Result<Self::Gives>;
}
// kinds: any Data | Streamed<D,T> | Page<T,M> | Batch<I> | Pick<P> | Started<T> | Wait<F,T> | Turn<S,T> | New<E,M> | Attached<S> | Open<L> | Pooled<L> | Grant<S> | Consented<S> | Scope<L>
pub trait Job: Form { type Ticket: Data; type Out: Data; async fn look(&self, t: &Self::Ticket, cx: &Ops<Self>) -> Result<Look<Self::Out>>; }          // with Started
pub trait PerItem: Form { type Item: Data; type Out: Data; async fn one(&self, i: Self::Item, cx: &Ops<Self>) -> Result<Self::Out>; }                   // with Batch
pub trait Hook: Form { const PROOF: Proof; type Sub: Data; type Event: Event; fn secret(&self) -> Option<&Secret>; async fn accept(&self, s: &Self::Sub, l: Letter, cx: &Ops<Self>) -> Result<Heard<Self::Event>>; }
pub trait Consent: Form { type Tokens: Tokens; fn page(&self, back_to: &str) -> String; async fn trade(..); async fn renew(..); }                       // with Consented
pub trait Ends<L>: Form { async fn close(live: Arc<L>, good: bool, pass: &Pass<Opening>) -> Result<()>; }                                              // with Scope
pub trait Event: Data { fn id(&self) -> String; }                // one run for each id
pub trait Ports { const NAMES; fn out(self) -> (&'static str, Json); }                                                                                  // with Pick
pub struct Cx<C>;                                                // is an Ops<C>; from(): last mark, answer, address; opening(): only in a connection
pub struct Ops<C>;                                               // the hands of a component:
//  look(&on, question)            cannot change anything; fields that are not named are left out
//  send(&on, &request)            one request, stored before it goes; has to stand in #[sends(..)]
//  send_each(key, &on, &request)  one of many
//  later(&on, &request) -> Later  made now, sent by the engine: `end` of Started and Attached, `ack` of New
//  hold(later)                    something is open; sent if this step fails or is cancelled
//  fix(name, || value)            a clock or a random number, the same in each life
pub struct Use<A: ?Sized>;                                       // a need. now(): the live thing, for one call
pub trait Ability { type Live: ?Sized; const KEY; const MAJOR: u32; type Before; }  // `dyn SignHttp2`; Before = First, Lifts<dyn Old> or Cuts<dyn Old>
pub trait Lift<Old: ?Sized> { fn lift(old: Arc<..>) -> Arc<..>; }                   // old suppliers serve a new major
pub struct Entry;  pub const fn entry<C: Component>() -> Entry;  // one row of the registry; entries![A, B]
pub enum Fault { At, NotData, Bad, Gone, Unknown, Revoked, Closed, Crash }          // an answer: At, NotData, Bad, Gone. The others stop the step
// ═══ nebula-component: for whoever makes a connection or adds a request ═══
pub trait Operation: Data {                                      // ANY crate can add one to any connection whose live type it can name (tested: strange/)
    const KEY: &'static str; const VERSION: u32 = 1; const UPGRADES: &'static [Upgrade] = &[]; const KEY_LASTS_S: i64 = 86_400;
    type Live: ?Sized; type Does: Does; type Out: Field;
    fn line(&self) -> String;                                    // for people
    async fn send(self, live: &Self::Live, pass: &Pass<Self::Does>) -> Result<Answer<Self::Out>, Miss>;
    async fn find(self, live: &Self::Live, pass: &Pass<Claims>) -> Result<Found<Self::Out>, Miss>; // did it arrive? pass.lost_key()
}
pub enum Looks {} pub enum Claims {} pub enum Same {} pub enum Keyed {} pub enum Never {} // Does: what a second attempt does
pub trait Write { const NAME; const LINE; type Op: Operation; type Out: Field; fn op(&self) -> Self::Op; } // each Operation is one; derive(Write) makes one
pub struct Pass<D>;                                              // only the engine makes one, after the row is written
pub struct Gate<R>;                                              // Gate::new(client): raw(&Pass<all but Looks>), view(&Pass<Looks>)
pub trait OnlyLooks { type View<'a>; fn view(&self) -> Self::View<'_>; }            // one impl for each protocol
pub trait Gated {}                                               // may leave a connection; a foreign client can never be it
pub enum Miss { NotSent, Refused, Gone, Unknown }                // only Unknown leaves a first attempt open
// ═══ protocol crate for HTTP ═══
pub trait SignHttp; pub trait SignHttp2;                         // a credential signs, it is not read
pub struct HttpClient;  pub enum Auth;  pub struct Get<T>;  pub struct Request<D>;  pub struct OAuth2;  oauth2!{ Account: CONST }
// #[http(POST "/a/{field}/{+raw}", keyed[ = "body field"] | same | never | claims, found = "/a/{key}", gives = T)]
```
**Rules of a run.** The row stands before the request leaves. Open requests go first, then the body. What an earlier life began must be asked for again before anything new begins. An unknown end is never data for a model or a branch. A new life reads what the old one read. A yes never goes to another address. A worker without the lease begins nothing.
**Can still be deleted:** `Page` and `Batch`, as cases of `Turn` (they are loops with a fixed state; kept, because they are shorter to write). `Claims`, if each SDK gets a view. `Ports`, if a pick gives a name and data. `Step::Swap`, one use. `Consent::page/trade/renew`, if OAuth 2 is the only consent. `Open` could be a `Grant` without an end. Gone since B2: `Until`, `Ask`, `Callback`, `Feed`, `Acks`, `Undoable`, `Undo`, `Raw`, `Op`, `fn metadata`, `Job::cancel`, `Hook::detach`.

## 5. The way from main 0.47.0
Counted there: 286 impls of kind traits (148 in `crates/engine`), 211 `impl Action`, 184 `impl Provider` (18 outside of tests), 51 `FromWorkflowNode`, 54 tables. All of this is a plan; none of it was tried.

| PR | Crates | What, and what stays green | Deleted | Stored data |
|---|---|---|---|---|
| 0 | `resource`, `engine` | **#1227: use.** It puts `Action` on `Component` and `Input` into `Component::Config`, which PR 6 needs in one place. Rebase on 0.47 | `ActionMetadata` | none |
| 1 | `schema` | shapes need, rows, call; `Field`, `Data`, derive `Form`/`Data`. Only additions. Three new `Property` variants broke 33 matches when the attackers tried it: so a new enum beside it | – | none |
| 2 | `workflow` | `Record`, `Source`, `Upgrade` beside `NodeParameters`; old versions are read through them and never rewritten | – | none |
| 3 | `storage`, `resource` | ledger: `ask`, `op`, `op_version`, `on`, `place` as new columns that may be null; the fingerprint stays. The version of the action leaves the row identity: old rows keep theirs until their run has ended, both are looked up | rule "never store it", for open rows without secrets | **migration**, only adds; a rollback loses `ask`, not rows |
| 4 | `component` (new), `resource` | `Operation`, `Does`, `Gate`, `Pass`, `Sends` over today's ledger calls. Private (canon 4.5) until PR 6 drives it | – | none |
| 5 | `plugin-*` | clients go behind a gate, one crate at a time | getters of raw clients | none |
| 6 | `component`, `engine` | `Component`/`Kind`, first drivers: value, poll, hook. `old::<A>()` makes an `Entry` out of each `Action` of today | – | the filled form of a step, for new steps only |
| 7 | `resource`, `credential` | `Provider` becomes `Open`/`Pooled`, `Credential` becomes `Grant`/`Consented`; an adapter each for the old traits. **#1228: redo.** Its deletions are right; its list of `Slot`s has one name for each field, and a need in a row or a variant has an address. Take its tests, close it | `DeclaresDependencies`, `SlotField`, `SlotKind` | `slot_bindings` read by address, written anew at the next save |
| 8 | `engine`, `plugin-*` | the other kinds; then component by component. **The long one:** 211 actions, most in tests | per kind: trait, handle, factory, when nobody uses them | `ActionResult` envelopes stay readable |
| 9 | all | the last old impl is gone. **Breaking for plugin authors** | `Action`, 11 kind traits, `Provider`, `Credential`, `ActionHandle`, `FromWorkflowNode`, the adapters | open runs of old actions must have ended |

From PR 6 to 9 two worlds live side by side, and that is a cost. #1227 and #1228 were read (description and diff through the API), not built.

## 6. Three weakest points
1. **The list of writes is as honest as its operations.** `cx.send` is checked; what stands inside `Operation::send` is not, nor a socket that somebody opens, nor what a connection says while it opens. `Claims` is a word of its author. Rust 1.100 has no way to say "this crate may not reach the network"; that needs a sandbox (WASM) or a lint on dependencies.
2. **It is longer than A and heavier to compile.** 257 lines against 221. A one-request node is 20 lines, a poll 33, a hook 50 (width 140, output types included). 300 small components: check 3.8 s, debug build 12.5 s, 136 KB each in debug and 10.8 KB in release; the attackers measured 3.5 s, 7.2 s, 71 KB and 7.7 KB for B2 on a crate of their own, so typed requests and derives have a price. Rust stands in the way at three places: a blanket `impl Consent` for all OAuth accounts breaks the orphan rule, so `oauth2!` is a macro; `async fn` in traits is not object-safe, so each kind is erased by hand; macros cannot see types, so a field `on` has to be marked `#[on]`.
3. **Writes without a key still end at a person**, 57 to 68 of the 83 a week in 1d, and the numbers rest on my mix. A request with a secret is not stored and falls back to the rule of B2. `Never` for all SQL is strict: an upsert would be `Same`, and nobody but its author can know that. Several workers exist only as one lease number that is checked before a write, not inside a transaction; how `at_once` runs in parallel, a real SSE body and the notice of a revoke between processes are paper.
