# Durability viewpoint: three component contracts

Viewpoint: the engine must survive a crash at any instruction. Waits, retries, loops, long jobs, agents, trigger cursors, effects that may not
happen twice.

Paths: `[N]` = `nebula`, rival paths are relative to `rival-sources/<repo>` as in the notes. Rival facts come from
`rivals/*.md`. I re-read in the source the ones marked †.

## 0. Where today's contract puts progress

Today progress is **the position of the author's code**, and the engine guards that position from outside:

- The effect journal matches a replay by ordinal (`it{n}/unit/v1/#{k}`). `[N] crates/engine/src/effect_driver/journal.rs` is 4,215 lines, much of it the rules themselves, and authors carry a
  "determinism contract" (`[N] crates/action/src/stateful.rs:38-70`, `agent.rs` module doc) that no compiler checks.
- `ActionResult::Wait` does not come back to the author. When a wait ends the engine moves the node straight to `Completed` with the partial output
  (`[N] crates/engine/src/engine/frontier/heaps.rs:349`), and the answer itself is not stored (`[N] crates/execution/src/state.rs:105`). An approval cannot return a typed form.
- An agent that waits is an error (`AgentWaitNotSupported`, `[N] crates/engine/src/runtime/runtime/mod.rs:1335`).
- The delay between iterations or turns is `tokio::time::sleep` inside the running attempt (same file `:1008`, `:1321`), so a one-hour poll of a Spark job keeps the attempt, and the run's lease, open for an hour.
- Poll cursors live in memory (`[N] crates/action/src/poll/mod.rs:8`).

The three ideas answer "who owns progress?" in three different ways:

| | 1. Named Stops | 2. Receipts and Blocks | 3. Look Before Act |
|---|---|---|---|
| Unit of authoring | a pure `Node` plus its `Stop` structs | one method on a connection | a goal: `look`, and sometimes `act` |
| What is a kind of node? | nothing; read from what its stops wait for | the return type of the method | how long the goal must stay true |
| Who owns progress? | the author's stop, committed by the engine | an engine driver written once per return type | the outside world, asked again by name |
| What is stored | the stop and the one open request | the receipt | the name and a bookmark |
| Where loops, agents, batches live | in stops | in the workflow document | in child goals |
| Where a need is declared | a `Ref<T>` field, anywhere in the form | an argument `On<T>` | a `Need<T>` field, anywhere in the goal |

**What was checked.** The Rust below is shortened from a scratch crate (rustc 1.100, serde). The traits, all four required nodes per idea and the quoted compiler errors were compiled
against stub clients. Two tests ran: idea 1 written to JSON and read back between every two moves, and idea 3 with a crash between "job submitted" and "id saved". The macros
do not exist: their output was written by hand, and it is shown where it matters. Not compiled: capability needs (`Ref<dyn ..>`, `On<dyn ..>`), `OnceKey`, and the kinds listed only in prose.

**What none of them fixes.** If the provider has no idempotency key and no way to look the effect up, a crash after sending and before the answer leaves an unknown outcome (S10). All three stop
and ask a person there. They differ in how small they make that case.

---

## 1. Named Stops

**Core claim.** A node is a pure, synchronous function between named, serialisable *stops*. Every call, wait, timer, question and tool run is a value it returns, and the engine commits
the stop and the outgoing request in one transaction before anything is sent.

An `async fn` hides its state behind each `.await`. Here every `.await` becomes a small struct with a name, and the struct *is* the checkpoint.

**Grows from**
- Inngest's stateful object: state and collected commands are committed together by compare-and-set, a throw commits nothing, "block for calls, return for waits" (`packages/inngest/src/components/execution/object.md:70-72, 123-131` †).
- n8n engine v2: a step returns exactly one of `outputs | wait | subExecution | actions` (`packages/@n8n/engine/src/dependencies/external-dependencies.ts:148-173` †).
- Cano's typed resume input, decoded before the task is resumed (`cano/src/task/suspend.rs:144-185`).

**Scars avoided**
- n8n re-runs a node from the top after a sub-workflow, which "is safe only for a node whose work before the call has no side effect" (`packages/@n8n/node-engine-compatibility/src/errors.ts:149-160` †). Here nothing runs before the call: the call is the return value.
- n8n: "The graph does not mark a step as a wait", so no start-time checks (`packages/@n8n/engine/docs/adr/ADR-20260902-steps-declare-waits.md:150-156` †). Here the set of stops is a type, so the catalog lists every possible wait.
- Airflow resumes by a method *name* in a string (`task-sdk/src/airflow/sdk/bases/operator.py:1712-1751`).

### Contract

```rust
/// Pure and synchronous. `Self` is the form: data fields and `Ref<T>` needs in one struct.
pub trait Node: Data {
    type Stops: StopSet<Self>;               // enum of every place this node can rest
    type Output: Data;                       // a value; an enum = output ports
    type Starts: Data;                       // `Nothing` inside a run; the event type on a trigger
    const KEY: &'static str;
    fn begin(&self, now: Now) -> Step<Self>;
}
pub trait Stop<N: Node>: Data {
    type Awaits: Wait;                       // Call<R, Op> | All<W> | Ask<Form> | RunTool | Timer | Child<Workflow> | ...
    fn resume(self, form: &N, got: <Self::Awaits as Wait>::Got, now: Now) -> Step<N>;
    fn cancel(self, _form: &N) -> Cleanup { Cleanup::nothing() }
}
pub trait Wait: Send { const CARD: WaitCard; type Got: Data; fn request(self) -> Value; }
pub type Step<N> = Result<Move<N>, Fault>;
pub enum Move<N: Node> { Park(Parked<N>), Done(N::Output) }
impl<N: Node> Move<N> {
    pub fn wait<S>(request: S::Awaits, stop: S) -> Self where S: Stop<N>, N::Stops: From<S> { .. }
    pub fn start(self, runs: impl IntoIterator<Item = (String, N::Starts)>) -> Self { .. }  // (once-key, event)
}
```

### N6 long remote job

```rust
pub struct RunJob { cluster: Ref<Databricks>, notebook: String, every: Duration }
#[derive(Stops)] pub enum RunJobStops { Submitted(Submitted), Watching(Watching) }
pub struct Submitted;
pub struct Watching { run: String }

impl Node for RunJob {
    type Stops = RunJobStops; type Output = String; type Starts = Nothing;
    const KEY: &'static str = "databricks.run_job";
    fn begin(&self, _: Now) -> Step<Self> {
        Ok(Move::wait(self.cluster.call(Submit { notebook: self.notebook.clone() }), Submitted))
    }
}
impl RunJob {
    fn look_later(&self, run: String) -> Move<Self> {
        Move::wait(self.cluster.call(GetRun(run.clone())).after(self.every), Watching { run })
    }
}
impl Stop<RunJob> for Submitted {
    type Awaits = Call<Databricks, Submit>;
    fn resume(self, form: &RunJob, run: Result<String, Fault>, _: Now) -> Step<RunJob> { Ok(form.look_later(run?)) }
}
impl Stop<RunJob> for Watching {
    type Awaits = Call<Databricks, GetRun>;
    fn resume(self, form: &RunJob, state: Result<RunState, Fault>, _: Now) -> Step<RunJob> {
        Ok(match state? { RunState::Going => form.look_later(self.run), RunState::Ended(out) => Move::Done(out) })
    }
    fn cancel(self, form: &RunJob) -> Cleanup { Cleanup::call(form.cluster.call(Kill(self.run))) }
}
// #[derive(Stops)] emits: `From<Submitted>`, `From<Watching>`, the list of `Awaits::CARD`, and
//   fn resume(self, form, got: Value, now) { match self { Self::Submitted(s) => go(s, form, got, now), Self::Watching(s) => .. } }
//   where `go` decodes `got` into `S::Awaits::Got` and calls `s.resume`.
```

`Submit`, `GetRun` and `Kill` are `Operation`s on the resource. That trait exists today with an effect class, a version and an idempotency key (`[N] crates/resource/src/call/mod.rs:443`), and it
is the only place with `async` code.

### N9 human answer

```rust
pub struct Approve { slack: Ref<Slack>, who: String, text: String, within: Duration }
#[derive(Stops)] pub enum ApproveStops { Asked(Asked) }
impl Node for Approve { /* .. */
    fn begin(&self, _: Now) -> Step<Self> {
        let ask = Ask::<Decision>::of(&self.who, self.within)            // the reply address is committed first,
            .deliver(|reply| self.slack.call(PostCard { to: self.who.clone(), text: self.text.clone(), reply })); // then the card goes out
        Ok(Move::wait(ask, Asked))
    }
}
impl Stop<Approve> for Asked {
    type Awaits = Ask<Decision>;                                          // `Decision` is a form: { ok: bool, limit: u32 }
    fn resume(self, _: &Approve, got: Answered<Decision>, _: Now) -> Step<Approve> {
        Ok(Move::Done(match got {
            Answered::Said(said) if said.form.ok => Verdict::Approved { by: said.by, limit: said.form.limit },
            Answered::Said(_) => Verdict::Refused,
            Answered::Nobody => Verdict::Expired,                         // the deadline is a value, not an error
        }))
    }
}
```

`reply` is a placeholder. The real secret URL is put in when the operation is sent, so it never reaches the stored state. The answer is checked against `Decision` when it is posted, before the node resumes.

### N13 agent with tools

```rust
pub struct Agent { model: Ref<dyn ChatModel>, goal: String, tools: Tools, max_turns: u32 }   // Tool = any node + fixed values + approval
#[derive(Stops)] pub enum AgentStops { Thinking(Thinking), Acting(Acting) }
pub struct Thinking { turn: u32, log: Vec<Message> }
pub struct Acting   { turn: u32, log: Vec<Message> }
impl Agent {
    fn think(&self, turn: u32, log: Vec<Message>) -> Step<Self> {
        if turn == self.max_turns { return Err(Fault("turn limit".into())); }
        Ok(Move::wait(self.model.call(Chat { log: log.clone(), tools: self.tools.cards() }), Thinking { turn, log }))
    }
}
impl Node for Agent { /* .. */ fn begin(&self, _: Now) -> Step<Self> { self.think(0, vec![Message::User(self.goal.clone())]) } }
impl Stop<Agent> for Thinking {
    type Awaits = Call<dyn ChatModel, Chat>;                              // checked with a concrete model type
    fn resume(mut self, form: &Agent, got: Result<Reply, Fault>, _: Now) -> Step<Agent> {
        let Reply { text, wishes } = got?;
        if wishes.is_empty() { return Ok(Move::Done(text)); }
        let calls = All(wishes.iter().map(|w| form.tools.run(w)).collect());
        self.log.push(Message::Model { text, wishes });
        Ok(Move::wait(calls, Acting { turn: self.turn, log: self.log }))
    }
}
impl Stop<Agent> for Acting {
    type Awaits = All<RunTool>;                                           // each: Ran | Denied(by) | Failed | NoSuchTool
    fn resume(mut self, form: &Agent, got: Vec<ToolGot>, _: Now) -> Step<Agent> {
        self.log.extend(got.into_iter().map(Message::Tool));
        form.think(self.turn + 1, self.log)
    }
}
```

A tool is a child node with its own stops, so a two-hour Spark job or an approval works as a tool. The approval on one tool is part of the `Tool` record. The engine asks before it starts the child.

### N15 poll trigger

```rust
pub struct NewMail { gmail: Ref<Gmail>, every: Duration }                 // `Starts = Mail`, `Output = Nothing`: it never ends
impl NewMail { fn list(&self, since: String) -> Move<Self> {
    Move::wait(self.gmail.call(History { since: Some(since.clone()) }).after(self.every), Listing { since }) } }
impl Stop<NewMail> for Listing {                                          // stop `First` asks for the current mark, no flood on day one
    type Awaits = Call<Gmail, History>;
    fn resume(self, form: &NewMail, got: Result<Changes, Fault>, _: Now) -> Step<NewMail> {
        let new = got.unwrap_or(Changes { mail: vec![], mark: self.since });   // a failed poll keeps the cursor
        Ok(form.list(new.mark).start(new.mail.into_iter().map(|m| (m.id.clone(), m))))
    }
}
```

The new cursor and the started runs are one commit. A trigger has the same form, refs, upgrades and tests as any other node.

### What is stored

Workflow document. Refs sit beside the data by address, like `sources` do today, so a ref can be inside a list or a union variant (S13), and text in `data` can never become one (S9):

```json
{ "id": "train", "component": "databricks.run_job", "form": "1.2.0",
  "data": { "cluster": null, "notebook": "/etl/daily", "every": "30s" },
  "refs": { "/cluster": { "resource": "res_7f3" } } }
```

Execution state, one row per node. This row alone is enough to continue:

```json
{ "node": "train", "rev": 7, "stop": { "watching": { "run": "8841" } }, "stop_version": 1,
  "open": { "id": "train/7", "op": "databricks.get_run@1", "on": "/cluster", "args": "8841", "not_before": "2026-12-25T10:04:30Z" } }
```

**Versions.** The form moves with declarative steps over `data` and `refs` together, so a renamed need is an ordinary move (S5, P6). A stop has its own version and a `From<WatchingV1>`.
Because parked stops are rows, a starting server can compare them with the binary and say "3 runs rest at `databricks.run_job/watching` v1, which this build cannot read" **before** it takes traffic.

**Crash walk (S10).** Before the commit: nothing was sent, run the pure function again. After the commit: another worker sends the request. After sending: the operation's effect class decides,
as in today's ledger. After the answer: run `resume` again; a second result loses on `rev`.
*Cancel* during an open effect: the engine settles that call, runs `resume` once without sending anything, and calls `cancel` on the stop it reached. This is only possible because `resume` is pure.

**Other kinds.** N1: `begin` returns `Done`. N2: a derive for one call (`#[node(call = Query, on = database)]`, about 9 lines) emits one stop `Called`. N4: a stop holding the page mark. N5: `All` with a result per item.
N8 `Timer`, N10 `Ask<Body>` without a person, N11 `Child<Workflow>`, N12 a call marked `.stream()` with the final value durable. N14, N16, N17: nodes on a binding. N18: a stop that awaits `Body` of an open session, whose answer is
`Ended | Lost`, because a transaction cannot survive a crash and the author must say what then. R and C kinds stay on today's `Component`; `Ref<dyn HttpAuth>` accepts any credential that can authorise HTTP (P1, P10).

**Strongest argument.** The hardest code in the engine today exists to recognise which effect a re-run program is asking for. If a request is committed before it is sent, nobody has to recognise anything: the id is `(node, rev)`, the
determinism contract disappears, and there is no order to restore, because a node has one open wait at a time (the calls inside an `All` are concurrent by declaration). The compiler checks the pairing of question and answer. These are real messages:
`expected Call<Databricks, GetRun>, found Call<Databricks, Submit>` and `the trait From<Lost> is not implemented for RunJobStops`. A unit test is a plain function call with no engine, no async and no mocks (S12).

**Cost from main 0.47.0.** Kept: `Operation`, the operation ledger, atomic trigger starts (`materialize_start`), resume tokens minted inside the state commit. Replaced: the action traits and handles, the iteration and agent loops, and the
positional part of the journal. Every action is rewritten, mostly to the one-call derive.

**Most dangerous weakness.** It turns code inside out. A ten-step saga is ten structs instead of ten lines, and every one of those structs is a storage format its author must keep readable. The likely reaction is to put five provider
calls into one `Operation` and return to a single stop; that compiles, looks fine, and moves the crash windows to where the engine cannot see them. A second cost: each call is a commit, and the agent sketch rewrites its whole log
on every turn, so `log` would have to be an append-only list type.

---

## 2. Receipts and Blocks

**Core claim.** An author writes only one-shot methods on a connection. The method's *return type* names the protocol (value, page, ticket, question, feed), the engine has one driver per protocol, and everything longer than one call is a block in
the workflow document. No plugin code is ever suspended.

This breaks today's model hardest: `Action`, its 11 traits and 7 handles disappear. A plugin is connections with methods.

**Grows from**
- Temporal Nexus: `Sync(T) | Async(Token<T>)`, one contract for immediate and remote completion (`temporal-sdk-core/crates/sdk/src/nexus.rs:97-114` †).
- Restate and Temporal: a macro on an ordinary `impl` produces a data half and a behaviour half (`restate-sdk-rust/src/service.rs:29-51`; `crates/macros/src/activities_definitions.rs:361-365, 581-590`). Restate deprecated its trait-based form for this one (`macros/src/generator.rs:60-100`).
- Windmill: retry, suspend, cache and mock wrap *any* step and no integration author implements them; approval sits on the tool wrapper (`backend/windmill-types/src/flows.rs:748-796, 1110-1134`).
- Flow-Like: loop counters live in a `DriveState` that the engine keeps, "not in Rust locals" (`packages/core/runtime/src/flow/execution/drive.rs:1-12`).

**Scars avoided**
- 33 of 34 Windmill hub triggers keep their own cursor, and one commits it *before* the query and loses events (`hub:28410:25-34`). Here a method returns the mark and cannot save it.
- Trigger.dev's `ChannelConnector` grew to 29 members, most of them optional, with rules only in comments (`packages/trigger-sdk/src/v3/ai.ts:7536+`).
- Restate and Temporal recognise argument types by the last path segment of the text (`macros/src/struct_ast.rs:660-677`; `activities_definitions.rs:208-214`). Here a trait on the argument type decides, so aliases work.

### Contract

```rust
pub trait Reply: Send + 'static { type Out; const PROTOCOL: Protocol; fn erase(self) -> Settled; }     // sealed
impl<T: Data>            Reply for T              { /* a plain value: done now */ }
impl<T: Data, C: Data>   Reply for Page<T, C>     { /* { items, next: Option<C> }: call again with `next` */ }
impl<J: Job>             Reply for Ticket<J>      { /* stored first, then `check` until it ends */ }
impl<F: Data>            Reply for Question<F>    { /* wait for `F` at the reply address */ }
impl<E: Data, M: Data>   Reply for Feed<E, M>     { /* { events: [(once-key, E)], mark: M } */ }

pub trait Job: Data {                                  // no `check` or no `cancel`: `Ticket<J>` is not a Reply, the build fails
    type On: Connection; type Out: Data;
    fn check(&self, on: &Self::On)  -> impl Future<Output = Result<Progress<Self::Out>, Fault>> + Send;
    fn cancel(&self, on: &Self::On) -> impl Future<Output = Result<(), Fault>> + Send;
}
/// A need is an argument. `Form<T>`, `On<R>`, `Since<Mark>`, `ReplyTo<F>`, `OnceKey` implement this.
pub trait Arg: Sized { fn declare(card: &mut Card, name: &'static str); fn take(args: &Args, name: &'static str) -> Result<Self, Fault>; }

/// Everything the engine keeps for a method: data and two function pointers, no instance.
pub struct Entry { key: &'static str, version: u32, card: fn() -> Card, call: fn(Args) -> BoxFuture<Result<Settled, Fault>> }
```

### N6 long remote job

```rust
#[connection(key = "databricks")]
impl Databricks {
    async fn connect(form: Form<Workspace>, login: On<dyn HttpAuth>) -> Result<Self, Fault> { .. }   // R1/R2: the same argument rule

    #[op(key = "databricks.run_job", effect = keyed)]
    async fn run_job(&self, p: Form<RunForm>, once: OnceKey) -> Result<Ticket<JobRun>, Fault> {
        Ok(Ticket(JobRun { run: self.submit(&p.notebook, &once).await? }))
    }
}
#[derive(Serialize, Deserialize)] pub struct JobRun { run: String }
impl Job for JobRun {
    type On = Databricks; type Out = String;
    async fn check(&self, on: &Databricks) -> Result<Progress<String>, Fault> { on.state(&self.run).await }
    async fn cancel(&self, on: &Databricks) -> Result<(), Fault> { on.kill(&self.run).await }
}
// the macro emits, per method (compiled by hand for `run_job` without `once`):
const RUN_JOB: Entry = Entry { key: "databricks.run_job", version: 1,
    card: || { let mut c = Card::default(); <On<Databricks> as Arg>::declare(&mut c, "on"); <Form<RunForm> as Arg>::declare(&mut c, "p");
               c.protocol = Some(protocol_of(Databricks::run_job)); c },      // the compiler reads the return type, not the macro
    call: |a| Box::pin(async move { let on = <On<Databricks> as Arg>::take(&a, "on")?; let p = <Form<RunForm> as Arg>::take(&a, "p")?;
               Ok(on.0.run_job(p).await?.erase()) }) };
```

One driver per protocol. This one serves every method that returns a `Ticket`:

```rust
async fn drive_job<J: Job>(row: &mut JobRow<J>, on: &J::On, start: impl AsyncFnOnce() -> Result<Ticket<J>, Fault>) -> Drive<J::Out> {
    let Some(job) = &row.ticket else {                   // `start` runs under a ledger grant with the once-key, as today
        return match start().await {
            Ok(Ticket(job)) => { row.ticket = Some(job); Drive::Later(Duration::ZERO) }
            Err(why) => Drive::Failed(why),
        };
    };
    if row.cancelled { return match job.cancel(on).await { Ok(()) => Drive::Cancelled, Err(_) => Drive::Later(RETRY) } }
    match job.check(on).await {
        Ok(Progress::Going { again }) => Drive::Later(again),
        Ok(Progress::Ended(out)) => Drive::Done(out),
        Ok(Progress::Died(why)) => Drive::Failed(why),
        Err(_) => Drive::Later(RETRY),                   // a failed check is not a failed job
    }
}
```

### N9 human answer

```rust
#[op(key = "slack.ask_approval", effect = write)]
async fn ask_approval(&self, p: Form<AskForm>, reply: ReplyTo<Decision>) -> Result<Question<Decision>, Fault> {
    self.post(&p.channel, &p.text, &reply).await?;       // the engine committed the reply address before this call
    Ok(Question::sent())
}   // deadline, reminder, escalation, who may answer: settings of the step, the same for Slack, mail and web
```

### N13 agent with tools

```rust
#[op(key = "openai.turn", effect = recorded, fits = ModelTurn)]                         // all a model plugin writes: one turn
async fn turn(&self, q: Form<Asked>) -> Result<Turn, Fault> { .. }                      // Turn { text, wishes }

/// Engine code, written once.
fn agent_next(row: &mut AgentRow, said: Option<Turn>, max: u32) -> Next {
    match said {
        Some(t) if t.wishes.is_empty() => Next::Finish(t.text),
        Some(t) => { row.log.push(to_value(&t)); Next::RunTools(t.wishes) }             // any op or block can be a tool
        None if row.turn + 1 == max => Next::Stop(Fault("turn limit".into())),
        None => { row.turn += 1; row.log.append(&mut row.got); Next::AskModel }         // all tools of the turn answered
    }
}
```

### N15 poll trigger

```rust
#[op(key = "gmail.new_mail", effect = read, every = "1m")]
async fn new_mail(&self, f: Form<Filter>, since: Since<HistoryId>) -> Result<Feed<Mail, HistoryId>, Fault> {
    let Some(HistoryId(from)) = since.0 else { return Ok(Feed { events: vec![], mark: self.latest().await? }) };
    let (mail, mark) = self.history(from, f.label.as_deref()).await?;
    Ok(Feed { events: mail.into_iter().map(|m| (m.id.clone(), m)).collect(), mark })
}   // the driver commits { mark, runs started under the once-keys } in one transaction
```

### What is stored

The workflow document carries the composition. Needs are named by argument:

```json
{ "id": "triage", "agent": {
    "model": { "op": "openai.turn", "on": "res_llm" }, "limits": { "turns": 20 },
    "tools": [
      { "name": "find_issue", "op": "github.search_issues@2", "uses": { "on": "res_gh" }, "fixed": { "repo": "acme/app" } },
      { "name": "retrain", "op": "databricks.run_job@1", "uses": { "on": "res_7f3" }, "fixed": { "notebook": "/etl" }, "approve": { "by": "role:ops" } } ] } }
```

Execution state is the driver's row and never holds author state: `{ "op": "databricks.run_job@1", "ticket": { "run": "8841" }, "checks": 12, "next": "…" }`,
`{ "each": { "at": 41, "failed": [7] } }`, `{ "agent": { "turn": 3, "log": "log_91", "open": ["retrain"] } }`, and for a trigger `{ "mark": 88213 }`.

**Versions.** A method has a version and its form has upgrade steps. Methods hold no state, so `run_job@1` and `run_job@2` can live side by side in one binary, and a ticket is finished by the version that issued it (duroxide keeps its handlers this way, `src/runtime/registry.rs:26-39`).

**Blocks.** Engine-owned: `each`, `while`, `if`, `merge`, `batch`, `race`, `try`, `wait`, `scope`, `agent`, `workflow`. A plugin ships larger units as *fragments*: a form plus a piece of document, expanded at activation into the frozen plan
(Redpanda templates do this, with tests in the same file: `benthos/internal/template/config.go:50-61`).

**Other kinds.** N1: `#[function]`, a free function, 3 lines. N2: one method, about 4 lines plus the form. N3: `effect = keyed`; admission refuses it without an `OnceKey` argument. N4 `Page`, N5 block `batch`, N7 and N8 blocks, N10 `Question<Body>`, N11 block `workflow`,
N12 protocol `Tokens<T>`, N14 a document trigger, N16 protocol `Hook<E>` (`check`, `remove` and `verify` required, like `Job`), N17 protocol `Live<E>` with an ack after the commit, N18 block `scope` over a connection's `Session` type. R3 and C2: `connect` and
`authorise` take `On<..>` arguments, so a tunnel or a base credential is one more argument.

**Strongest argument.** Durability is proved once per protocol, not once per component. About eight drivers get the crash tests, and a plugin method has no progress of its own to lose. It
is also the smallest thing to learn (a method, a form, a return type), and since every wait is visible in the document, "this workflow can wait for a person" and "this step may run for hours" are known at activation (S8). A missing
`cancel` on a long job is a compile error, checked: `Ticket<J>: Reply is not satisfied … unsatisfied requirement introduced here: J: Job`.

**Cost from main 0.47.0.** Kept: the resource call runtime, the ledger, trigger starts, resume tokens. New: the drivers, and blocks in the workflow document, the plan compiler and the editor. The Rust side shrinks; the document side grows a lot.

**Most dangerous weakness.** It has a ceiling, and plugin authors will hit it. "Upload, wait until processed, publish, roll back if refused" is not a method, so it becomes a fragment: a program written in JSON that `rustc` never checks. A vendor
with its own agent loop cannot ship one. Each new protocol is an engine release, which is Windmill's closed list of step kinds again (`flows.rs:1252-1401`, plus the hand-written deserialiser at `:1407-1594`). And one method with two provider calls
inside still compiles and brings back the crash window between them.

---

## 3. Look Before Act

**Core claim.** A component is a goal with a name that the engine mints and commits before any component code runs. `look` asks the outside world what is true under that name; `act` makes it true. There is no resume path: a timer, a crash, a retry and a redeploy
all do the same thing, which is look again.

Everything becomes a goal, and the only "kind" is how long it must stay true: `Once` (an action), `WhileUsed` (a pool, a tunnel, a token), `WhileOn` (a trigger, a registered webhook).

**Grows from**
- Airflow's `ResumableJobMixin` decides between submit, reconnect and already succeeded by asking the remote job (`task-sdk/src/airflow/sdk/bases/resumablejobmixin.py` †).
- n8n's webhook methods `checkExists / create / delete` (`packages/nodes-base/nodes/Github/GithubTrigger.node.ts:641, 676, 831` †) are exactly this contract, for one kind only.
- Terraform `Read` and its lease for short-lived values, `Open → RenewAt → Renew → Close` (`ephemeral/open.go:48-65`).
- Nebula already has the idea as a side door: `RemoteDestinationGuarantee::Reconcilable` and `ReadOnlyEffectQuery` (`[N] crates/action/src/effect/mod.rs:66-73`, `effect/adapter.rs`). This makes it the front door.

**Scars avoided**
- Airflow writes that the gap between submitting and saving the id cannot be closed: "atomic 'submit + persist' … is not possible across an external system boundary" (`resumablejobmixin.py:155-159` †). True for an id the *provider* invents. If *we* invent the name first, there is nothing to save.
- Terraform: "The resource may have been successfully created, but Terraform is not tracking it" (`internal/fwserver/server_createresource.go:137` †).
- Kestra's fat base, where 12 of 21 model providers throw from `imageModel` (`kestra-plugin-ai/.../ai/domain/ModelProvider.java:115-127`). Here a goal that only reads has no `act` to throw from.

### Contract

```rust
pub trait Life<T> { const NAME: &'static str; }
impl<T: Data>                      Life<T>        for Once      {}   // stored: the node's output
impl<T: Send + Sync + 'static>     Life<T>        for WhileUsed {}   // live: never stored, looked at again before it expires
impl<E: Data>                      Life<Fresh<E>> for WhileOn   {}   // each fresh item starts a run

pub trait Goal: Data {                                    // Self = the form: data fields and `Need<T>` fields
    type Life: Life<Self::Truth>;
    type Truth: Send;
    type Mark: Data;                                      // a bookmark the outside gave us: job id, page token, history id
    const KEY: &'static str;
    const HANDS: Option<Hands<Self>> = None;              // `Some(Hands::of())` needs `Self: Act`
    fn look(&self, at: &Name, mark: Option<Self::Mark>, cx: &Eyes) -> impl Future<Output = Result<Seen<Self>, Fault>> + Send;
}
pub trait Act: Goal {                                     // only for goals that change something
    const AGAIN: Again;                                   // SafeFor(window) | IfAbsentFor(settling time) | Never
    fn act(&self, at: &Name, cx: Hand) -> impl Future<Output = Result<Self::Mark, Sent>> + Send;
    fn undo(&self, at: &Name, mark: Option<Self::Mark>, cx: Hand) -> impl Future<Output = Result<(), Sent>> + Send;
}
pub enum Sent { NotSent(Fault), Refused(Fault), NobodyKnows }
pub enum Seen<G: Goal> {
    Holds { truth: G::Truth, mark: Option<G::Mark>, again: Option<Duration> },
    Underway { mark: G::Mark, again: Duration },
    Absent(Missing<G>),                                   // built by `Seen::absent()`, which exists only for `G: Act`
    CannotTell(Duration),                                 // no answer or a stale one: look later, never act
    Wants(Vec<Child>),                                    // true once these named goals are
    Broken(Fault),
}
/// The whole engine side. `row` is the durable record of one goal. (Lease and commits left out.)
async fn drive<G: Goal>(goal: &G, at: &Name, row: &mut Row<G::Mark>) -> Next<G::Truth> {
    loop { match goal.look(at, row.mark(), &Eyes).await {
        Err(_) | Ok(Seen::CannotTell(_))   => return Next::Sleep(RETRY),
        Ok(Seen::Holds { truth, mark, .. }) => { row.keep(mark); return Next::Settled(truth) }
        Ok(Seen::Underway { mark, again }) => { row.keep(Some(mark)); return Next::Sleep(again) }
        Ok(Seen::Wants(children))          => return Next::Children(children),
        Ok(Seen::Broken(why))              => return Next::Failed(why),
        Ok(Seen::Absent(_)) => {
            let Some(hands) = G::HANDS else { return Next::Failed(cannot_act()) };
            if row.granted && !row.may_repeat(&hands.again) { return row.wait_or_ask_a_person(&hands.again) }
            row.granted = true;                           // committed before the call
            row.record((hands.act)(goal, at, Hand::one()).await);   // then look again
        }
    } }
}
```

### N6 long remote job

```rust
pub struct RunJob { cluster: Need<Databricks>, notebook: String }
impl Goal for RunJob {
    type Life = Once; type Truth = String; type Mark = String;
    const KEY: &'static str = "databricks.run_job";
    const HANDS: Option<Hands<Self>> = Some(Hands::of());
    async fn look(&self, at: &Name, mark: Option<String>, cx: &Eyes) -> Result<Seen<Self>, Fault> {
        let db = cx.on(&self.cluster);                    // `Eyes` gives a read-only client
        let run = match mark { Some(id) => db.run(&id).await?, None => db.find_run(at.text()).await? };
        Ok(match run {
            None => Seen::absent(),
            Some(Run { id, state: Going }) => Seen::Underway { mark: id, again: Duration::from_secs(30) },
            Some(Run { state: Done(out), .. }) => Seen::holds(out),
            Some(Run { state: Failed(why), .. }) => Seen::Broken(Fault(why)),
        })
    }
}
impl Act for RunJob {
    const AGAIN: Again = Again::SafeFor(Duration::from_hours(24));                      // example window: a second submit with our token returns the first run
    async fn act(&self, at: &Name, cx: Hand) -> Result<String, Sent> { cx.on(&self.cluster).submit(&self.notebook, at.text()).await }
    async fn undo(&self, at: &Name, _: Option<String>, cx: Hand) -> Result<(), Sent> { cx.on(&self.cluster).kill(at.text()).await }
}
```

### N9 human answer

```rust
impl Goal for Approve {                                   // { slack: Need<Slack>, channel, text }; Truth = Said<Decision>
    async fn look(&self, at: &Name, _: Option<String>, cx: &Eyes) -> Result<Seen<Self>, Fault> {
        if let Some(said) = cx.answer::<Decision>(at) { return Ok(Seen::holds(said)); }
        Ok(match cx.on(&self.slack).find_message(&self.channel, at.text()).await? {     // the name is in the message metadata
            Some(ts) => Seen::Underway { mark: ts, again: Duration::from_hours(1) },    // an answer wakes the goal sooner
            None => Seen::absent(),
        })
    }
}
impl Act for Approve {
    const AGAIN: Again = Again::IfAbsentFor(Duration::from_secs(60));
    async fn act(&self, at: &Name, cx: Hand) -> Result<String, Sent> {
        let url = cx.reply_url();
        cx.on(&self.slack).post(&self.channel, &self.text, at.text(), &url).await
    }
    async fn undo(..) { /* retract the message */ }
}
```

### N13 agent with tools

```rust
impl Goal for Agent {                                     // { model, task, tools, max_turns }; no `Act`: an agent only wants other goals
    async fn look(&self, at: &Name, _: Option<()>, cx: &Eyes) -> Result<Seen<Self>, Fault> {
        let kin = cx.family();                            // every child ever named under `at`, settled ones with their truth
        if kin.any_open() { return Ok(Seen::Wants(vec![])) }
        let Some((turn, text, wishes)) = kin.last_model_turn() else { return Ok(Seen::Wants(vec![self.ask(at, 0, &kin)])) };
        if wishes.is_empty() { return Ok(Seen::holds(text)) }
        if kin.tools_of(turn) == wishes.len() {
            if turn + 1 == self.max_turns { return Ok(Seen::Broken(Fault("turn limit".into()))) }
            return Ok(Seen::Wants(vec![self.ask(at, turn + 1, &kin)]));
        }
        wishes.iter().enumerate()
            .map(|(n, w)| self.tools.goal(at.child(format!("tool-{turn}-{n}")), w))     // approval: the engine wraps this child
            .collect::<Result<_, _>>().map(Seen::Wants)
    }
}
```

### N15 poll trigger, and a credential for comparison

```rust
impl Goal for NewMail {
    type Life = WhileOn; type Truth = Fresh<Mail>; type Mark = u64;
    async fn look(&self, _: &Name, mark: Option<u64>, cx: &Eyes) -> Result<Seen<Self>, Fault> {
        let gmail = cx.on(&self.gmail);
        let (mail, mark) = match mark { None => (vec![], gmail.latest().await?), Some(since) => gmail.since(since).await? };
        Ok(Seen::Holds { truth: Fresh::by(mail, |m| m.id.clone()), mark: Some(mark), again: Some(self.every) })
    }
}
impl Goal for AssumeRole {                                // C2: the same trait, another life
    type Life = WhileUsed; type Truth = AwsKeys; type Mark = ();
    async fn look(&self, _: &Name, _: Option<()>, cx: &Eyes) -> Result<Seen<Self>, Fault> {
        let keys = cx.on(&self.base).assume(&self.role).await?;
        Ok(Seen::Holds { again: Some(keys.expires_in()), truth: keys, mark: None })     // looked at again = refreshed
    }
}
```

### What is stored

Workflow document. A node, a stored resource and a trigger have the same shape, so upgrades and "who uses this?" are one mechanism:

```json
{ "id": "train", "goal": "databricks.run_job", "version": "1.2.0",
  "data": { "cluster": null, "notebook": "/etl/daily" }, "needs": { "/cluster": { "id": "res_7f3" } } }
```

Execution state, one row per goal. Children are rows too:

```json
{ "name": "run_42/train", "goal": "databricks.run_job@1.2.0", "asked": "sha256:9c1…", "granted": true, "mark": "8841", "next_look": "…" }
{ "name": "run_42/triage/tool-3-0", "parent": "run_42/triage", "settled": { "issue": 812 } }
```

`asked` is a digest of the resolved form. The same name with another digest is refused, so a changed program cannot quietly take over an old job.

**Versions.** There is no saved program state to migrate. A new build looks with new code. Two things must stay stable: how the name is written into the provider, and the shape of `Mark`.

**Other kinds.** N1 and N2-read: `look` returns `holds`, nothing else. N3: `look` finds the payment by our key. N4: each page is a child named by its token. N5: a child per item, failures stay on the child. N7: children are the bodies. N8: `Underway` until the instant.
N10 as N9 without a person. N11: the child is a run. N12: `look` may stream, only the final truth is stored. N14, N15, N17: `WhileOn`, where the mark is acknowledged after the runs are stored. N16: `look` lists the hooks, `act` creates, `undo` deletes. N18: a `WhileUsed` goal shared by a
group of nodes. R1, R2, R3, C1, C2: `WhileUsed`. A resource that needs a resource, or a credential that needs a credential, is just a goal with a `Need`, and rotation is "a need changed, look again". `Need<dyn HttpAuth>` accepts any credential that can authorise HTTP (P1, P10).

**Strongest argument.** The recovery path is the normal path. Other designs have code that runs only after a crash, so it is the least tested code in the product; here every ordinary wake-up runs it. It is also the only one of the three that shrinks the
unknown-outcome gap instead of managing it: in the scratch test the process dies after the provider accepted the job and before the id was saved, the next `look` finds the job by name, and the provider has one job. And it is one contract for
actions, resources, credentials and triggers, with reading and changing separated by type: a goal without `Act` cannot say "absent" (`the trait bound B: Act is not satisfied`), and `Hand` is spent by its first use (`use of moved value`).

**Cost from main 0.47.0.** The highest of the three. Actions, the resource manager and the credential refresh schedule become one goal table with one loop, so three working subsystems move at once.

**Most dangerous weakness.** It trusts `Absent`, and nothing checks that an author earned it. Many APIs cannot be asked "did you get the thing I called X?" (plain SMS, SMTP, many small SaaS), and many that can are eventually consistent. An author who turns a 404, an empty search
page or a wrong filter into `absent()` has written a double charge that passes every test. Nebula's own adapter says the opposite today: "Ordinary not-found and transport failures belong here", under *inconclusive* (`[N] crates/action/src/effect/adapter.rs:287`). `IfAbsentFor` only
makes the mistake slower. The model also costs a read before each write, which rate limits will punish, and `postgres.execute` falls to `Again::Never`, so after a badly timed crash a person has to decide. Last, `look` for an agent must rebuild its position from its
children each time, which is harder to write than idea 1's stops.

---

## Considered and rejected: the replayed async function

One component kind: `async fn run(form, cx)`, where `cx.call(..)`, `cx.sleep(..)`, `cx.ask::<Decision>(..)` are durable futures. After a crash the function runs again from the top and recorded answers are returned until it reaches new work. This is Restate, Temporal, Inngest
and Windmill's workflow-as-code. It has the best author experience of anything I looked at: the agent is a 15-line loop. I rejected it for four reasons that are specific to Nebula:

1. **It is where today's trouble comes from.** The journal already replays by position, and needed 4,215 lines and a determinism contract written in prose. Naming the steps removes some mismatches, but not the contract: a clock or a `HashMap` order still changes the path.
2. **One binary holds one version of the code.** Plugins are linked statically, so a redeploy replaces the function under every sleeping run. Trigger.dev pays for this by keeping every old image runnable (`docs/versioning.mdx`, notes §8), Temporal by `patched("id")` branches in author
   code (`crates/workflow/src/workflow_context.rs:2155-2243`), Inngest by failing with `step-not-found` (`packages/inngest/src/components/execution/engine.ts:1420-1433`). A stop, a receipt or a name is data and can be checked against the new binary; a code position cannot.
3. **The catalog cannot see inside.** Which waits, effects and tools a function may use is known only by running it, so checks before the start (S8) and an honest card for the editor are lost. That is n8n's ADR problem again.
4. **Rust cannot save a half-run future,** so replay is the only way to do it, and an agent that has run for a week replays a week of steps on every wake-up unless a second checkpoint mechanism is added. Nebula has already had to add one.

If a judge weighs author experience far above everything else, this is the idea to bring back, as a front end that compiles into idea 1's stops.
