# C — Named Stops with rehearsal

A node is a pure function from (form, place, answer) to (next place, one request as data). The engine commits the place and the request before anything is sent.
Because the places are types and the functions are pure, the engine can say before the run what a node may do (from the types, complete) and show examples with
arguments (by trying the functions with made-up values). Prototype: `prototypes/C` (std only, about 2,100 lines, 18 tests, 5 author mistakes with real errors).
**[c]** = compiled and tested there, **[t]** = only the types compiled, **[s]** = sketch, not compiled.

## 1. The judge's question

500 mails known only at run time, 3 fail, ten in parallel, a new build after mail 250. The output below is real [c], shortened where `..` stands (`q1`..`q4` in `src/tests.rs`).

**The node.** The number of mails and the width are data inside one stop. No path exists per mail.
```rust
form!  { pub struct SendAll { mailer: Use<Mailer>, mails: Vec<SendMail>, at_most: u32 } }
stops! { pub enum SendAllStops / SendAllAt for SendAll { Sending => Each<Call<SendMail>> } }
fn next(&self, at: SendAllAt) -> Next<Self> { match at {
    SendAllAt::Begin => wait(Each::of(self.mails.iter().map(|m| self.mailer.call(m.clone()))).at_most(self.at_most as usize), Sending {}),
    SendAllAt::Sending(_, got) => done(report(&self.mails, got)),          // got: Vec<Result<Accepted, Fault>>, one per mail
} }
```
**Before the run.** Five places are walked, whatever the length of the list:
```
may (complete)
  [write] mail.send@1 on res_mail, many
seen (examples, 5 places)
  sending: mail.send@1 on res_mail × ⟨how many in people./list⟩, 10 at a time {method: "POST", path: "/messages", .., body: {to: "⟨people./list/*/to⟩", subject: "⟨people./list/*/subject⟩"}}
  ends: gives {sent: ⟨computed from how many in people./list⟩, failed: []}
  ends: gives {sent: .., failed: [{to: "⟨people./list/*/to⟩", why: "⟨answer of sending/refused/text⟩", unknown: false}]}
```
It does not know how many, to whom, or which will fail. It says so by name.

**During the run.** One commit holds the stop and all 500 requests. Ten are marked `sent`, then sent. 3 refusals are three results, not a failed node: `{"sent":497,"failed":[p3, p77, p400]}`.

**The new build.** The old process stops after mail 250: what is in flight is settled, 250 rows are `ready`. The database holds `stop {"sending":{}}` and 250 requests as they will go out
(`{"call":"mail.send@1","on":"res_mail","request":{..,"to":"p250@x"}}`, once-key `run7/mails/1#250`). The new process decodes this row with its own types and walks its own functions from that stop.
It sends nothing and writes nothing. Where the new call stands decides:

| the new build adds | verdict before traffic (real) | what the run does |
|---|---|---|
| a call after the wave (`close_campaign`) | `GoesOn { left: 250, new_ahead: ["closing: mail.close_campaign@1"] }` | sends 251–500, then makes the new call once |
| a call before the wave (`check_quota`) | `GoesOn`, `passed_by: ["checked: mail.check_quota@1"]` | goes on without it; the report names it |
| another call at the same stop, for each mail | `Held("it rests at sending for mail.send@1, this build waits there for mail.send_checked@1")` | nothing is sent |
| a call on a connection this run never had | `Held("this build cannot read it: /crm: a chosen connection is needed")` | nothing is sent |

In a `Steps` line (section 2) there is one difference: a new step *before* an answered one is `Held` ("this build has a new step `new` before `two`, which is already answered"), because a line reads all its answers
from the top and could only make the call late. A new step after the resting place is `new_ahead`, as here [c].

In the test the run finishes under the new build: 500 mails, 500 different keys, `close_campaign` once, `check_quota` never. Rules: `new_ahead` writes wait for a yes unless the workflow
allows new builds to add writes [s]. The remedy for a held run is a build that keeps the old stop beside a new one, or cancel. A committed request is never rebuilt by new code.
Main today cannot do this: `check_continuation_of` (`crates/plugin/src/succession.rs:220`) refuses *any* new version of a node that has begun: "let the build that began the node finish it".

**A crash instead of a clean stop** (dies just after the provider took mail 255) [c]: no mail goes twice. 6 of the window of ten are reported `unknown`, because `mail.send` is `Write`:
one of them arrived, five never left, and nobody can tell. At most one window is ever unknown. For a `Keyed` operation the same rows are sent again with the same key and nothing is unknown.

### What rehearsal can and cannot know when the stops are types

| | from the types: complete, enforced | by trying the functions: examples | never |
|---|---|---|---|
| **operations** | every `op@version`, its effect, one or many, every kind of wait, and what a cancel sends | which of them a probe met; the others are marked "not met by a probe" | what is done outside a wire |
| **connections** | the saved connections of this form that fit the operation (`res_a or res_b` when two are of one kind) | the exact one for each example | – |
| **arguments** | nothing | known text; every hole by name; `⟨computed from order./total⟩` | the values |
| **order** | nothing: a set of places has no edges | the walked order, and which hole decides the way | "an approval always comes before the charge" is shown, not proven |
| **number, time** | one or many; "waits for a person / a timer / a post" | width, "as many as ⟨..⟩", literal deadlines | the count |

- *Complete* means: `wait` and `step` only take a stop of the node's own list (E0277), the pairing of stop and request is checked (E0271), and the engine compares the operation with the card once more at commit.
  It is complete for what goes through a wire. I/O that an author hides in a pure function, or five calls inside one wire's `send`, are on no list (section 10).
- *Trying* works without sealed values. Every hole gets a marked text or a rare number. Then one hole at a time is altered and the request compared. What moved depends on that hole.
- *Missed*: a branch on a value no probe hits. `if (500..600).contains(&cents)` hides an approval from the walk; `may` still lists it, "not met by a probe" [c, tested].
- *Cost*: places × holes, not paths. 13 collected failures took the old Rehearsal to its limit of 4,096 walks; here 13 rows are 11 places and 500 rows are 8 places, cut after 64, `may` still complete [c].

**On the user's screen** [s, from the data above]
```
Send mails                                                    New build: 1 run rests in a node that changed
  Will do   mail.send on "Company mail"                         Send mails, run 7: 250 of 500 answered
            once per row of people./list, 10 at a time          goes on from `sending`
            a crash can leave up to 10 mails unclear            then, new: mail.close_campaign   [allow] [hold]
  Known at run time only: how many, to whom, the subject        not made for this run: mail.check_quota (it stands before `sending`)
```
**An AI agent** gets the same as JSON from a tool that has no effect, or the list of everything missing at once:
```json
{ "may": [ { "does": "mail.send@1", "effect": "write", "on": ["res_mail"], "many": true, "seen": true } ],
  "seen": [ { "stop": "sending", "does": "mail.send@1", "times": "× ⟨how many in people./list⟩, 10 at a time", "with": { "to": "⟨people./list/*/to⟩" } } ], "decides": [] }
{ "wrong": [ "/github: choose a connection (github.api)", "/slack: res_gh is github.api, slack.api is needed", "/repo: is empty" ] }
```
It writes a node, rehearses, compares with what it was asked ("one mail per customer", but the list shows `× 1`), and repairs. As a tool caller it never sees connections; its approver sees the committed request, not the model's summary.

## 2. The everyday node, and ten steps

90 % of actions are one request. Here **the request is the node**: no stop, no async, no handle. The engine's own stop `called` is the only stored place, so the author stores nothing.
```rust
/// Reads rows with one SQL statement.                      // N2, 15 lines after rustfmt; A needs 18
#[derive(Data)] pub struct Query { sql: String, parameters: Vec<Value> }
#[derive(Data)] pub struct Rows { rows: Vec<Value> }
#[operation(key = "postgres.query", name = "Query PostgreSQL", effect = Read, on = Database, output = Rows)]
impl Query { fn request(&self, _: &Once) -> Result<Statement, Fault> { Ok(Statement::read(&self.sql, &self.parameters)) } }
```
The attribute emits exactly this, which is also the way to write it by hand (21 lines) [c]:
```rust
impl Operation for Query {
    const KEY: &'static str = "postgres.query";  const EFFECT: Effect = Effect::Read;  type On = Database;  type Output = Rows;
    fn metadata() -> Metadata { Metadata::new("Query PostgreSQL", "Reads rows with one SQL statement.") }
    fn request(&self, _: &Once) -> Result<Statement, Fault> { Ok(Statement::read(&self.sql, &self.parameters)) }
}   // `reply` has a default: the wire's usual reading (HTTP: refuse >= 300, body as JSON). Override it for the odd API.
```
| lines, counted by the rule of author.md | C with attribute [s] | C by hand | shortest rival (A) |
|---|---:|---:|---:|
| N1 set fields | 11 | 15 | 12 |
| N2 postgres.query | 15 | 21 | 18 |
| N15 gmail.new_mail | 13 | 20 | 13 |
| R2 http.api, any account | – | 18 | 21 (Wire Exchange: 14) |

The counted snippets are in `proto/C/lines`; they were formatted, not compiled (small helpers like `Statement::read` differ from the crate). The trait forms are compiled in `src/nodes.rs`. By hand, N1 and N2 are 3 lines longer than A;
only with the attribute, which A has too, are they shorter. The attribute macros do not exist yet.

One `Operation` is four things without more code: a node, an agent tool, a batch item, a step of a longer node. A single `Read` needs no commit before it is sent, as today [s: the toy always commits].
Price of longer nodes: *n* steps are *n* + 1 commits (an answer, the next stop and its request share one) plus a grant before each write, as in today's ledger.

**Ten steps** [c, `ten_steps_no_storage_format`]. A line of requests is an ordinary function; the stops are names without fields:
```rust
stops! { pub enum IncidentStops / IncidentAt for Incident {
    Created => Call<CreateIssue>, Labelled => Call<AddLabels>, Assigned => Call<Assign>, Followed => Call<CreateIssue>, /* .. ten names */ } }
fn run(&self, past: &mut Past<Self>) -> Result<Issue, Halt> {
    let gh = &self.github;
    let issue = past.step::<Created>(|| gh.call(CreateIssue { repo: self.repo.clone(), title: self.title.clone() }))??;
    past.step::<Labelled>(|| gh.call(AddLabels { issue: issue.number, labels: vec!["incident".into()] }))??;       // .. eight more
    Ok(issue)
}
```
`step` gives the stored answer, or parks the node with this request. First `?`: parked. Second: refused; leave it out to handle the refusal. Stored: `{"at":"assigned","done":{"created":{"ok":{"number":7}},"labelled":{"ok":null}}}`.
So ten steps are **zero** hand-written formats: the stored things are the operations' outputs, which are versioned on the operation (`VERSION`, as today) and reused by every node.
- The answers are looked up **by name, not by position**. A second use of a name in one pass is an error. The request already sent is a row and is not rebuilt.
- An author stores a value himself in one case only: a loop without a bound (N6: the run id). Of the 11 kinds coded here, only N6 and N16 have a field in a stop, one each.
- The rehearsal of the line shows the data flow: `linked: github.comment@1 .. path: "/issues/⟨answer of created/number⟩/comments", body: "follow-up: #⟨answer of followed/number⟩"`.

## 3. Contract

One rule picks the shape: one request → `Operation` / `Listing`; none → `Transform`; several in a row → `Steps`; an endless loop or a cancel → `Node`. All become one `dyn AnyNode`.
```rust
// nebula-component (Core)
pub trait Wire { const KEY; type Request: Data; type Reply: Data; type Opening; type Live;                 // http, sql, smtp, chat: its owner writes the only async
    fn decode<T: Data>(got: Self::Reply) -> Result<T, Fault>;
    fn send(live: &Self::Live, sign: &dyn Fn(&mut Self::Opening) -> Result<(), Fault>, request: Self::Request, once: &Once) -> impl Future<..> + Send; }
// nebula-resource (Business)
pub trait Resource: Component<Kind = IsResource> { type Wire: Wire; fn address(&self) -> Address<Self::Wire>; }     // pure: where to, who signs, through what
pub trait Operation: Data { const KEY; const VERSION: u32 = 1; const EFFECT: Effect; type On: Target; type Output: Data; fn metadata() -> Metadata;
    fn request(&self, once: &Once) -> Result<RequestOf<Self>, Fault>;   fn reply(got: ReplyOf<Self>) -> Result<Self::Output, Fault> { /* Wire::decode */ } }
pub trait Listing: Data { const KEY; type On; type Item; type Mark; type Page; fn metadata(); fn request(&self, since: Option<&Mark>); fn found(page: Page) -> Found<Item, Mark>; }
// nebula-credential (Core)
pub trait Credential: Component<Kind = IsCredential> { type Secret; }
pub trait Signs<W: Wire>: Credential { const HOSTS: &'static [&'static str]; fn sign(secret: &Self::Secret, opening: &mut W::Opening) -> Result<(), Fault>; }
pub trait Minted: Credential { type By: Operation; fn mint(&self) -> Call<Self::By>; fn secret(got: ..) -> (Self::Secret, u64); }
// nebula-schema (Core)
pub trait Form { .. }  pub trait Data: Form {}      // Form may hold needs; Data may not. `Vec<T: Data>`, `Named<T: Form>`
pub struct Use<T>(..);                              // T = a resource, a credential, Any<Wire>, Signer<Wire>. `use_.call(op)` needs `Op::On == T`
// nebula-action (Business)
pub trait Node: Form { const KEY; type Stops: Stops<Self>; type Output: Data; fn metadata() -> Metadata;
    fn next(&self, at: <Self::Stops as Stops<Self>>::At) -> Next<Self>;   fn cancel(&self, at: Self::Stops) -> Option<Cleanup<Self>> { None } }
pub fn wait<N: Node, S: Stop<N>>(on: S::Awaits, stop: S) -> Next<N> where N::Stops: From<S>;     pub fn done<N: Node>(out: N::Output) -> Next<N>;
pub trait Steps: Form { const KEY; type Stops; type Output; fn metadata() -> Metadata; fn run(&self, past: &mut Past<Self>) -> Result<Self::Output, Halt>; }
pub trait Transform: Data { const KEY; type Output; fn metadata() -> Metadata; fn make(self) -> Result<Self::Output, Fault>; }
pub trait Wait { type Got: Data; fn cards() -> Vec<Card>; fn open(self, once: &Once) -> Result<Open, Fault>; }   // Call Each Ask Timer RunTool Deliveries  [s]: Child Held
// what the engine holds: key, shape, cards, step(form, (stop, answer), once) -> Moved, cancel, reads. No future, no generic.
pub trait AnyNode: Send + Sync { .. }
```
`Wire` is in Core because `nebula-credential` (Core) must name it in `Signs`, and it may not look up at `nebula-resource` (Business). `nebula-action` already depends on both; no other edge changes.

### What the macros emit, for N6 in full [c: they are `macro_rules!`, their output is what the compiler saw]
`form!` / `data!` (`#[derive(Form)]`, `#[derive(Data)]`): `shape()`, `to_json`, `from_json`, field by field; `data!` also a line per field that demands `Data`. `stops!` for
`{ Submitted => Call<Submit>, Watching { run: String } => Call<GetRun> | Call<Kill> }` (waits for | is undone by):
```rust
data! { pub struct Submitted {} }    impl Stop<RunJob> for Submitted { type Awaits = Call<Submit>; type Undo = NoUndo;     fn name() -> String { "submitted".into() } }
data! { pub struct Watching { run: String } } impl Stop<RunJob> for Watching { type Awaits = Call<GetRun>; type Undo = Call<Kill>; fn name() -> String { "watching".into() } }
pub enum RunJobStops { Submitted(Submitted), Watching(Watching) }                                              // stored: {"watching":{"run":"8841"}}
pub enum RunJobAt { Begin, Submitted(Submitted, Result<Job, Fault>), Watching(Watching, Result<RunState, Fault>) }     // what `next` matches on
impl From<Submitted> for RunJobStops { .. }   impl From<Watching> for RunJobStops { .. }   impl Form for RunJobStops { /* {"name": fields} */ }
impl Stops<RunJob> for RunJobStops {
    type At = RunJobAt;
    fn begin() -> RunJobAt { RunJobAt::Begin }
    fn answered(self, got: &Json) -> Result<RunJobAt, Fault> { Ok(match self { Self::Submitted(s) => RunJobAt::Submitted(s, Form::from_json(got)?), Self::Watching(s) => RunJobAt::Watching(s, Form::from_json(got)?) }) }
    fn cards() -> Vec<Card> { /* Call::<Submit>::cards(), Call::<GetRun>::cards(), Call::<Kill>::cards() marked `undo`, each with its stop */ }
    fn got(stop: &Json) -> Option<Shape> { /* the shape of the answer at this stop, for the probes */ }
}
```
Real errors (`mistakes/run.sh`): `Watching` paired with `Submit` → E0271 "expected `Call<Submit>`, found `Call<GetRun>`"; a forgotten stop → E0004 "pattern `JobAt::Watching(_, _)` not covered"; a stop of
another list → E0277 "`From<Extra>` is not implemented for `PayStops`"; `Vec<Use<Database>>` → E0277 "can hold a connection, so it cannot be stored here .. rows with a connection go into `Named<T>`";
an SQL operation on Databricks → E0271 "expected `Databricks`, found `Database`".

## 4. The kinds

**N3** [c] The key is minted from (run, node, move, item). Admission runs `request` with two keys and refuses the operation if nothing moves: "says Keyed, but its request does not carry the key".
```rust
impl Operation for Charge { const EFFECT: Effect = Effect::Keyed; type On = Stripe; type Output = Charged; /* KEY, metadata */
    fn request(&self, once: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post("/v1/charges").header("Idempotency-Key", once.key()).json([("customer", ..), ("amount", ..)])) } }
```
**N5** above. **N6** [c] A failed look is not a failed job. Cancel settles the open call first, then sends `Kill`, which is on the card.
```rust
fn look(&self, run: String) -> Next<Self> { wait(self.cluster.call(GetRun { run: run.clone() }).after(self.every), Watching { run }) }
fn next(&self, at: RunJobAt) -> Next<Self> { match at {
    RunJobAt::Begin => wait(self.cluster.call(Submit { notebook: self.notebook.clone() }), Submitted {}),
    RunJobAt::Submitted(_, job) => self.look(job?.run),
    RunJobAt::Watching(at, state) => match state { Ok(RunState::Ended { out }) => done(out), Ok(RunState::Going) | Err(_) => self.look(at.run) } } }
fn cancel(&self, at: RunJobStops) -> Option<Cleanup<Self>> { match at { RunJobStops::Watching(w) => undo(&w, self.cluster.call(Kill { run: w.run.clone() })), _ => None } }
```
**N9** [c] `stops! { .. for Approve { Asked => Ask<Decision, Call<PostCard>> } }`. The address is committed first; `{reply-address}` is filled in when the card is sent and never stored.
```rust
fn run(&self, past: &mut Past<Self>) -> Result<Verdict, Halt> {
    let card = |reply: &str| self.slack.call(PostCard { to: self.who.clone(), text: self.text.clone(), reply: reply.into() });
    Ok(match past.step::<Asked>(|| Ask::of(&self.who, self.hours, card))? {
        Answered::Said { by, form } if form.ok => Verdict::Approved { by, limit: form.limit },  Answered::Said { .. } => Verdict::Refused,  Answered::Nobody => Verdict::Expired }) }
```
**N13, S7, S13** [c] Tools are rows with names; each holds any component, its form with its own connection, the fields left `open` and an approver. The log is rebuilt from the answers, so no stop carries it.
```rust
form!  { pub struct Agent { model: Use<Any<Chat>>, goal: String, tools: Named<Tool>, turns: u32 } }
stops! { pub enum AgentStops / AgentAt for Agent { Thinking => Call<Turn>, Acting => Each<RunTool> } }
fn run(&self, past: &mut Past<Self>) -> Result<String, Halt> {
    let mut log = vec![Message::User { text: self.goal.clone() }];
    for turn in 0..self.turns {
        let reply = past.step_for::<Thinking>(turn, || self.model.call(Turn { log: log.clone(), tools: self.tools.names() }))??;
        if reply.wishes.is_empty() { return Ok(reply.text) }
        let got = past.step_for::<Acting>(turn, || Each::of(reply.wishes.iter().map(|w| self.tools.run(w))).at_most(4))?;       // Ran | Denied | Failed | NoSuchTool
        log.push(Message::Model { reply });  log.extend(got.into_iter().map(|got| Message::Tool { got }));
    }
    Err(Fault::new("turn limit").into()) }
```
**N15, N4** [c] One `Listing`; `plugin.watch::<NewMail>()` makes the trigger, `plugin.list::<ListIssues>()` the paged node (adjectives from Rows and Facets). New mark and new runs are one commit. The first poll starts nothing.
```rust
impl Listing for NewMail { const KEY: &'static str = "gmail.new_mail"; type On = Gmail; type Item = Mail; type Mark = u64; type Page = History; /* metadata */
    fn request(&self, since: Option<&u64>) -> Result<HttpRequest, Fault> { Ok(HttpRequest::get("/history").query("startHistoryId", since.copied())) }
    fn found(h: History) -> Found<Mail, u64> { Found::by(h.mails, |m| m.id.clone(), h.id) } }
```
**N16** [c, without a real signature check] `stops! { .. for OnPush { Registering => Call<CreateHook>, Listening { hook: u64 } => Deliveries<Push> | Call<DeleteHook> } }`
```rust
OnPushAt::Begin => wait(self.github.call(CreateHook { repo: .., url: REPLY_HERE.into() }), Registering {}),        // the address exists from this commit on, so GitHub's ping finds it
OnPushAt::Registering(_, hook) => self.listen(hook?.id),                                                           // wait(Deliveries::signed("X-Hub-Signature-256", "sha256="), Listening { hook })
OnPushAt::Listening(at, posts) => Ok(self.listen(at.hook)?.rows(posts.items)),                                     // runs and the next listening: one commit
```
**N18** [s] fits badly: a transaction cannot survive a crash, so the author must handle `Lost`. A gain: the cards say at activation that a node inside the body would wait for a person, and that is refused.
```rust
stops! { pub enum TransactionStops / TransactionAt for Transaction { Inside => Held<Database, Body> } }
match past.step::<Inside>(|| self.db.hold(&self.body))? { Held::Ended { out } => Ok(out), Held::Lost => Err(Fault::new("nothing was written, run it again").into()) }
```
**R2, S1, S3** [c] `takes_one_credential` disappears; a third plugin's `impl Signs<Http> for LinearKey` is enough. **R1, R3** [t] `tunnel: Option<Use<Any<Ssh>>>` and `.through(self.tunnel.as_ref())`.
```rust
form! { pub struct Api { base_url: String, auth: Auth }
        pub enum Auth { Nobody, Header { name: String, key: Use<ApiKey> }, Account { account: Use<Signer<Http>> } } }
impl Resource for Api { type Wire = Http; fn address(&self) -> Address<Http> { let to = Address::to(&self.base_url);
    match &self.auth { Auth::Nobody => to, Auth::Header { name, key } => to.signed_in(name, key), Auth::Account { account } => to.signed(account) } } }
```
**C2** [t] `impl Minted for Role { type By = Assume; fn mint(&self) -> Call<Assume> { self.sts.call(Assume { role: self.role.clone() }) } .. }`, where `sts: Use<Sts>` is signed by the base account. The answer goes to the vault, not to the ledger.
**S6** [t] An option list is an operation on the connection chosen in the same form: `impl Choices for Tables { fn ask(form: &Partial) -> Option<Self> { Some(Tables { schema: form.text("/schema")? }) } }`. `None` = "choose a schema first".

| other rows | how | state |
|---|---|---|
| N1 | `Transform::make`, no stop | c |
| N7 | `if`, `switch`: `Transform` with an enum output = ports [c]. for-each, while: `Each<Body>` / a `Node` over `Body` [s]. **merge fits badly**: it is a rule of the graph (when to start), not a component | c / s |
| N8 | stop on `Timer`; the answer is the moment it woke, so a clock is an answer and is never read | t |
| N10 | `Ask<Body, D>` without a person: `D` is the call that hands the address out | c as N9 |
| N11 | `Child<Workflow<In, Out>>`: the same row as a tool run, with a typed answer | s |
| N12 | `Call::streamed()`: deltas over `nebula-eventbus`, lost on a crash; the reply is the durable answer | s |
| N14 | a node that rests on `Timer` and gives `Runs<Tick>` | s |
| N17 | `watch` over a wire that long-polls: the next request carries the mark, so the ack comes after the commit of the runs. Postgres `LISTEN` has no mark: what is said while we are down is lost | s |
| C1 | credential with today's OAuth flow; the refresh call is an `Operation` | s |

## 5. Stored

Node, trigger, resource and credential are one record. A need sits in `sources` at its address, never in `data`. Rows that hold a need have a name, so the address does not move when rows move (named rows: idea `Keyed` of editor.md A).
```json
{ "id": "load", "component": "postgres.query", "v": 2, "data": { "connection": null, "sql": "select * from orders where id = $1", "parameters": [null] },
  "sources": [ { "path": "/connection", "connection": "res_orders" }, { "path": "/parameters/0", "from": "order./id" } ] }
{ "id": "mail_in", "component": "gmail.new_mail", "v": 1, "data": { "connection": null, "label": "INBOX", "every": 60 }, "sources": [ { "path": "/connection", "connection": "res_gmail" } ] }
{ "resource": "res_linear", "component": "http.api", "v": 2, "data": { "base_url": "https://api.linear.app", "auth": { "account": { "account": null } } }, "sources": [ { "path": "/auth/account/account", "connection": "cred_lin" } ] }
{ "credential": "cred_role", "component": "aws.role", "v": 1, "data": { "sts": null, "role": "arn:..:deploy" }, "sources": [ { "path": "/sts", "connection": "res_sts" } ], "secret": "vault:71" }
{ "id": "helper", "component": "ai.agent", "v": 1, "data": { "model": null, "goal": "fix it", "turns": 20, "tools": {
    "new_issue": { "component": "github.create_issue", "v": 1, "form": { "connection": null, "repo": "acme/app" }, "open": ["/title"], "approver": null },
    "refund":    { "component": "stripe.charge", "v": 1, "form": { "connection": null, "customer": "c1" }, "open": ["/cents"], "approver": "role:ops" } } },
  "sources": [ { "path": "/model", "connection": "res_llm" }, { "path": "/tools/new_issue/form/connection", "connection": "res_gh" }, { "path": "/tools/refund/form/connection", "connection": "res_stripe" } ] }
{ "run": "r7", "node": "job", "rev": 2, "stop": { "watching": { "run": "8841" } }, "items": [ { "call": "databricks.get_run@1", "on": "res_dbx", "request": { "method": "GET", "path": "/runs/8841" }, "after": 30, "once": "r7/job/2", "state": "sent" } ] }
```
**S5** [s: the steps are those of #1292, now over `data`, `sources` and `open` together]
```rust
postgres.query    Upgrades::to(2).rename("/database", "/connection").rename("/statement", "/sql")
http.api          Upgrades::to(2).case("/auth", "header", &[("/api_key", "/key")]).case("/auth", "account", &[("/bearer", "/account"), ("/github", "/account"), ..]).otherwise("/auth", "nobody")
gmail.new_mail    Upgrades::to(2).rename("/folder", "/label")                    // a trigger is a node
http.api_key      Upgrades::to(2).rename("/header_name", "/name")                // the secret itself is not touched
ai.agent          its own steps for its own fields; each tool row by the steps of *its* component, at its address, `open` included
```
A sleeping run keeps its form as it began and reads it through the same steps in memory. Stops: a new optional field needs nothing; a renamed stop is a new stop (keep the old name while runs rest there).

## 6. Scenarios

| | solved by | checked when |
|---|---|---|
| S1 | enum `Auth` with needs in its variants | compile, form, activation ("choose one of nobody, header, account") |
| S2 | two fields `from: Use<Database>, to: Use<Database>`; a call names the field | compile |
| S3 | `Signs<Http>` + `Use<Signer<Http>>`; `HOSTS` stops a Slack token on a GitHub address (idea: Solved Warrants) | c; host at activation [s] |
| S4 | signing happens at the moment of sending, see below | – |
| S5 | one set of steps for all records | plugin admission, preview |
| S6 | `Choices` on the chosen connection | compile, in the form |
| S7 | tool = component + form + `open` + approver; the approver sees the committed request | c |
| S8 | all missing needs, wrong kinds and empty fields in one list [c]; where-used = one query over `sources` | activation, delete |
| S9 | the link is a value without a text form and with private fields; `{{ $secret }}` in a post or from a model stays a text | c |
| S10 | request and key committed first, see below | c |
| S11 | replace the ids in `sources`; `data` holds no id and no secret | import |
| S12 | call `request`, `reply`, `next`: no engine, no async, no mock | c |
| S13 | `Named<T>` rows and enum variants | c |
| S14 | a new kind is a new `Wait`, a new wire or an adapter; `Node` does not change. `Open` needs an engine that knows it: older engines refuse at admission | compile |
| S15 | measured: 1,000 operations, 4 cores: debug build 7.7 s, release 85 s, 13.7 MB, catalog 0.6 ms, rehearsal of all at start 65 ms. With my `data!`, not with serde and Nebula's `Schema`, which will be slower | c |

**Crash walk (S10), charge a card** [c].
1. Before the commit: nothing left; the pure function runs again. 2. After the commit, before sending: another worker sends the row. 3. Charged, answer lost: `Keyed` → the *same stored request* with the same key, Stripe gives the same charge
(one charge, two identical requests in the test). Even a new build with another `request` sends the old bytes, so Stripe does not refuse the key. `Write` → a single call stops for a person, an item of `Each` gets `unknown: true`.
4. Answer stored, move not committed: the pure function runs again with the stored answer. A second worker loses on `rev`. The commit is today's `TransitionBatch` with the ledger's `prepare` rows in it.

**Rotation walk (S4).** 1. The vault gets secret 8. 2. HTTP: `Signs::sign` runs per send, so the next request carries 8. No request, stop or form changes. 3. A pool (`Wire::Live`) opens new connections with 8 and lets old ones finish their call. 4. A call in flight keeps 7.
5. A 401 on 7 after the switch is signed again once. 6. A `Role` is minted again from its base. Not built: the prototype's wires are stubs.

## 7. What an author learns

1. `Data` / `Form` and `Use<T>`. 2. `Operation` (request, reply, effect). *This is all for 90 %.* 3. `Transform`. 4. `Listing` with `watch` / `list`. 5. `stops!` and `past.step`. 6. Waits: `Each`, `Ask`, `Timer`, `Deliveries`, tools. 7. `Node`: `next`, `cancel`.
8. `Named` rows. 9. `Resource::address`. 10. `Signs`. Ten; two for the everyday node. Writing a wire (async, pool, session) is for a dozen owners.

## 8. From main 0.47.0

1. `nebula-schema`: `Use` leaf, `Named`, the `Form`/`Data` split, probes from a schema. `nebula-component`: `Wire`.
2. `nebula-resource`: `Operation::run` becomes `request` + `reply`; the call runtime, limits and sessions stay and move under `Wire::send`. HTTP and SQL wires.
3. `nebula-workflow`: `slot_bindings` → `sources` with a connection; triggers become nodes in front of runs. One data migration.
4. `nebula-action`: the contract and adapters; an adapter keeps old `StatelessAction`s running as "one opaque call" until they are moved.
5. `nebula-engine`: one driver; the commit carries stop + requests; waits come back to the node; the verdict goes into `check_continuation_of`.
6. Plugins: core (about 12 actions, mostly `Transform`), postgres (2), http (1 + the credential chain), services. 7. API: rehearsal, sleeping-run report.

Deleted: 11 action traits, 7 handles and their factories, `ActionResult`, the iteration and turn loops (`runtime/mod.rs:1008, 1321`), the positional rules in `effect_driver/journal.rs` (4,215 lines; slots, grants and recovery stay), the determinism contracts in prose,
`slot_bindings`, `credential_bindings`, `takes_one_credential`, the string-keyed webhook factory, `Stream`/`Interactive`/`Resource` kinds. Every action is rewritten; this is the most expensive way of the five.

## 9. What was compiled, and what turned out false

Compiled and run: contract, macros, adapters, a toy engine (rows go through JSON text between moves), rehearsal, admission, deploy verdict; N1–N6, N9, N13, N15, N16, If, the ten-step line, R2, S1, S3, S7–S10, S12, S13. Types only: R1, R3, C2, S6, N8, `Wire::send` (an async trait function with stub bodies).
Not compiled: the attribute macros (`#[operation]` etc.; what they emit was), upgrades, N7 loops, N11, N12, N14, N17, N18, rotation, pools, `HOSTS`, all screens, and obeying a verdict: `after_deploy` returns it, the toy's `drive` does not ask for it. The toy sends in windows of ten, not in a sliding ten, and runs one after another.

False at first, found while building:
- **"The card is complete" was wrong for cancel**: `Kill` and `DeleteHook` were on no card. Hence `| Call<Kill>` in the list, and only that call can be made in `cancel`.
- **A stop of a second list for the same node got through** `past.step`. Now `L::Stops: From<S>` is demanded and the engine compares at commit.
- **The walk ended a loop too early** and never showed the call after it. Now rows are followed up to 64; after that the call is only in `may`.
- **"New ahead" compared operations only**, so a second `create_issue` in a new build was reported as nothing new. Now stop and operation are compared.
- **For an agent the walk is weak**: made-up tool names give `NoSuchTool`, so no tool is ever "met". Tools, connections and approvers are listed from the form.

Taken from others: named rows (editor.md A), adjectives and `HOSTS` (invent-foreign.md), the approval of the exact act (Solved Warrants), the undo beside a stop (the `Ends` of D). Requests as data, pure functions and engine signing: author.md #2, my assigned source.

## 10. The three weakest points

1. **Purity is a promise.** Rust does not stop `std::fs` or `reqwest::blocking` in `request` or `next`, and it would run for real at admission, activation and deploy. Admission runs every place twice and finds clocks, random numbers and counters that change the move; an effect that does
   not change it goes unnoticed [tested]. Only a clippy ban list in the SDK template and review help.
2. **The unit is a request, so anything that is not a request must be made into one.** Vendor SDKs that own their transport (AWS, `rdkafka`) need a wire with a request enum. The lazy way out is a fat wire that makes five calls in one `send`; it compiles, the ledger sees one row,
   and the crash windows are hidden again. In a line there is no `cancel`: a saga that must release a hold when cancelled has to be a `Node` with fields in its stops.
3. **Examples can be mistaken for proof.** `may` is complete, but the walk misses value branches, order is not proven, and a hasty reader sees a tidy list. And a verdict `GoesOn` says that the types and places fit, not that the new meaning is right for a half-finished run:
   a new check that stands before the resting place is skipped, which for a consent check may be exactly what must not happen. The report names it; a person has to read it.
