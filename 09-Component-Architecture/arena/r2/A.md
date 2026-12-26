# A — "Connection with methods", round 2

**A component is a function. Each argument's type says what it is, the return type says the kind. Only a wire holds a client; the author holds a line, `&self`, and may write once per right in the signature.**

Crate: `prototypes/A2` (std only, own macros on `proc_macro`, edition 2024). Fake servers stand in for sockets, serde and tokio.
**49 tests pass** (`cargo test`: 19 from r1 in `claims.rs`, edited where names or rules changed: "a changed request is refused" became `the_first_filling_counts`; 30 new in `round2.rs`), **16 mistakes do not compile** (`mistakes/bad`, messages in `mistakes/errors`).
I broke 26 rules of engine and wires one at a time: 25 were noticed at once. The 26th (a new consumer starts behind the broker's mark) was noticed only after I had written its test twice; the first version proved nothing.
Marks: **[t]** a test runs it, **[c]** compiled only, **[p]** on paper.

## 0. What of round 1 is no longer true
1. "Nobody is reopened on rotation" is gone. A client that read a login while it was opened is opened again; its users keep their line.
2. "A changed request stops the run" is gone. The committed request is sent, the new one is thrown away (graft from C).
3. r1's rule for a scope, "do it all again in a new session", would have bought twice in a browser. A wire now says whether ending a session undoes it.
4. r1's ledger held STS tokens in clear text; nobody had noticed. Calls that make secrets now write no ledger rows, and `Step<Write>` in a credential is a compile error.
5. `Wire` grew from two functions to four, the price of the judge's repairs. `On::now` takes the host, and only the line makes a `Ticket`.
6. `Ends::end` was code and is now **one request as data**, so that a cancel needs no old build. Something that takes two requests to end no longer fits.

## 1. The contract
`ReadOf`, `WriteOf`, `TargetOf` and a bare `Answer` are short here for the associated types.
```rust
// ── author side ────────────────────────────────────────────────────────────────
pub struct On<T: Reach + ?Sized> { /* private; no Deref, no Clone */ }          // T = a connection, a secret, or an ability (dyn SignHttp)
impl<C: Connection> On<C> {
    pub async fn read(&self, ask: ReadOf<C>) -> Result<Answer>;                 // free; in a verb that writes, the answer *or refusal* is kept
    pub async fn send<E: Effect>(&self, step: Step<E>, ask: E::Ask<C::Wire>) -> Result<Answer>;   // one write, uses up the right
    pub fn keep<X: Ends<On = C>>(&self, hold: Hold<X>, open: X) -> Result<Kept<X>>;               // something is open while the body goes on
    pub fn ticket<J: Job<On = C>>(&self, job: J) -> Ticket<J>;                  // the only way to a Ticket; it knows its connection
    pub fn hook<H: Hears<On = C>>(&self, hook: H) -> Hook<H>;
}
pub struct Step<E>;  pub struct Steps<E>;                                       // Steps::at(key): one right per key from the data
pub struct Write; pub struct Again; pub struct Once;                            // after a lost answer: a person decides | send again | same key again
pub struct Hold<X>;  pub struct Kept<X>;                                        // Kept: Deref to X, closed()
pub struct Among<T>;                                                            // connections a person bound, each under a name: get(Some("eu"))
pub struct Since<M>; pub struct AnswerAt<F>; pub struct Door; pub struct Back;  // mark or state | address of an answer | of a webhook | of a login
pub struct Act<I, O>; pub struct Tools;                                         // a call somebody else filled in | named calls with holes
pub struct Blob { pub id: String, pub from: u64, pub len: u64 }                 // a file that no memory and no ledger holds; parts(size)
/// Two families of arguments. The marker answers E0119: `Form` lives in nebula-schema, `Arg` in nebula-component. Nobody writes it, macros say `Arg<_>`.
pub enum AsData {}  pub enum AsNeed {}
pub trait Arg<Half>: Sized + Send { const SPEC: Spec; fn take(from: &mut Args, name: &'static str) -> Result<Self>; }
impl<T: Form> Arg<AsData> for T {..}      impl<T: Reach + ?Sized> Arg<AsNeed> for On<T> {..}      impl<T: Reach + ?Sized> Arg<AsNeed> for Option<On<T>> {..}
// ── what comes back is the kind ────────────────────────────────────────────────
pub trait Reply { type Gives: Form; const KIND: Kind; fn settle(self) -> Settled; }
// impl for: T: Form | Page<T, M> | Feed<T, M> (.ack(on, ask)) | Ticket<J> | Question<F> | Hook<H> | Turn<S, T> | Open<C> | Pick<P> | Sleep
pub trait Ends: Form { type On: Connection; fn end(&self) -> WriteOf<Self::On>; }                 // printed when the thing is opened; must bear a repeat
pub trait Job: Ends  { type Gives: Form; async fn check(&self, on: &On<Self::On>) -> Result<Progress<Self::Gives>>; }
pub trait Hears: Ends { type Event: Event; fn hear(&self, letter: &Letter) -> Result<Heard<Self::Event>>; }
// ── protocol side: about a dozen people ────────────────────────────────────────
pub trait Ask: Form { type Answer: Form; }                                      // a request is data: stored, approved, compared, sent again
pub trait Wire: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    type Target: Target<Wire = Self>;  type Client: Send + Sync + 'static;      // the client never leaves this trait
    type Read: Ask;  type Write: Ask;  type Keyed: Ask<Answer = <Self::Write as Ask>::Answer>;     // NoKey<_>: Step<Once> cannot be sent here
    async fn open(to: Self::Target, pass: &Pass) -> Result<Self::Client>;       // each login read in here is noted: it changes -> open again
    async fn read(client: &Self::Client, ask: Self::Read, pass: &Pass) -> Result<Answer, Miss>;
    async fn write(client: &Self::Client, ask: Put<Self>, pass: &Pass) -> Result<Answer, Miss>;    // Put::{Write(w), Keyed(k, key)}
    fn shut(client: &Self::Client);                                             // required. A login below was revoked: drop all sockets now
    const OFFERS: &'static [Ability<Self::Client>] = &[];                       // what it can do for others: an SSH session dials (R3)
}
pub trait Sessions: Wire { const UNDOES: bool; async fn begin(..) -> Result<Self::Client>; async fn end(s: &Self::Client, keep: bool, ..) -> Result<(), Miss>; }
pub enum Miss { NotSent(Fault), Refused(String), Unknown(String) }
pub struct Pass { /* private, engine only */ }                                  // bytes(blob, at, buf), store(blob, more), show(token), reveal(name)
impl<T: Reach + ?Sized> On<T> { pub fn now(&self, host: &str, _: &Pass) -> Result<Arc<T::Live>>; }  // the owner's host list is compared here
pub trait Connection { const META: Meta; const ARGS: &'static [Named]; type Wire: Wire; fn reach(args: &mut Args) -> Result<TargetOf<Self>>; }
pub trait Credential { const META: Meta; const ARGS: &'static [Named]; type Secret: Secret; fn issue(args: Args) -> BoxFut<'static, Result<Issued<Self::Secret>>>; }
pub enum Login<S, M> { Ask(String), Have(Leased<S>, M) }                        // a person must go there first | the secret, and what the next refresh needs
```
`Host`, the engine's port (13 functions), is for the engine only and not in the SDK. One `Host` belongs to one tenant; no function takes a tenant, so none can take a wrong one.

**What the macros emit.** `#[verbs] impl Triage for On<Github>` gives (from `-Zunpretty=expanded`, shortened) a trait, so any crate may add verbs to a foreign connection, and one type per verb:
```rust
pub trait Triage { const VERBS: &'static [Entry]; fn open_triaged(&self, repo: String, .., issue: Step<Write>, ..) -> impl Future<Output = Result<Issue>> + Send; }
impl Triage for On<Github> { const VERBS: &'static [Entry] = &[verb::<Triage_open_triaged>(), ..]; async fn open_triaged(..) { /* as written */ } }
pub struct Triage_open_triaged {}
impl Verb for Triage_open_triaged {
    const ID: VerbId = ..;
    const CARD: Card = Card { meta: Meta { key, name, doc, version, upgrades, hosts }, kind: <Issue as Reply>::KIND, gives: ..,
        args: &[Named { name: "on", spec: <On<Github> as Arg<_>>::SPEC, .. }, Named { name: "issue", spec: <Step<Write> as Arg<_>>::SPEC, options, doc, show }, ..] };
    fn call(mut args: Args) -> BoxFut<..> { /* takes each argument by name, calls the method, settle() */ }
}
```
So key, name, needs, form, number, name and class of all writes stand in the catalog without an instance. `#[connection]`, `#[credential]` emit the same card and `reach` / `issue`. Checked while compiling: one `Since`; a dropdown asks a connection the verb has; no `Write` in a credential; only data and needs in a choice.

## 2. The trial rows in code
All of it compiles in `A2`; `#[verbs] impl Name for On<X> { .. }` around single verbs is left out here.
```rust
/// N1 Adds fields to an object.
#[verb("set", "Set fields")] pub fn set(input: Json, fields: Json) -> Result<Json> {
    let (Json::Map(mut a), Json::Map(b)) = (input, fields) else { return Err(Fault::wrong("two objects are needed")) }; a.extend(b); Ok(Json::Map(a)) }
/// N2 Reads rows with one SQL statement.
#[verb("query", "Query PostgreSQL")]
async fn query(&self, sql: String, parameters: Option<Vec<Json>>) -> Result<Vec<Json>> { Ok(self.read(select(sql, parameters.unwrap_or_default())).await?.rows) }
/// N3 Charges a card, never twice.
#[verb("charge", "Charge a card")]
async fn charge(&self, cents: u64, card: String, pay: Step<Once>) -> Result<Charge> {
    let ask = post("/v1/charges").json(Json::map([("amount", cents.write()), ("source", card.write())]));
    self.send(pay, ask.once_in("Idempotency-Key")).await?.json() }              // the author never sees the key
/// N6 Starts a notebook and waits for its result, for days if it must.
#[derive(Form)] pub struct SparkRun { run_id: u64 }
#[verb("run_notebook", "Run a notebook")]
async fn run_notebook(&self, notebook: String, start: Step<Once>) -> Result<Ticket<SparkRun>> {
    let run = self.send(start, post("/jobs/runs/submit").json(Json::map([("notebook", notebook.write())])).once_in("idempotency_token")).await?.json()?;
    Ok(self.ticket(run)) }
impl Ends for SparkRun { type On = Databricks; fn end(&self) -> HttpWrite { post("/jobs/runs/cancel").json(self.write()) } }
impl Job for SparkRun { type Gives = Json;
    async fn check(&self, on: &On<Databricks>) -> Result<Progress<Json>> {
        let now: RunState = on.read(get("/jobs/runs/get").query("run_id", self.run_id)).await?.json()?;
        Ok(match now.state.as_str() { "SUCCESS" => Progress::Ended(now.output.unwrap_or_default()), "FAILED" => Progress::Died("the notebook failed".into()), _ => Progress::Going { again_in: 30 } }) } }
/// N9 Asks a person and waits for the form.
#[verb("ask_approval", "Ask for approval")]
async fn ask_approval(&self, channel: String, text: String, tell: Step<Again>, answer: AnswerAt<Decision>) -> Result<Question<Decision>> {
    self.send(tell, post("/chat.postMessage").json(Json::map([("channel", channel.write()), ("text", text.write()), ("open", Json::text(answer.url()))]))).await?;
    Ok(answer.asked()) }                                                        // without an address there is no Question: compile error
/// N13 Lets a model work with tools until it has an answer.
#[verb("agent", "Agent")]
pub async fn agent(goal: String, max_turns: u32, model: Act<Asked, Said>, tools: Tools, since: Since<Talk>) -> Result<Turn<Talk, String>> {
    let (talk, next) = since.into_mark();
    let mut talk = talk.unwrap_or(Talk { turns: 0, lines: vec![format!("goal: {goal}")] });
    for got in tools.got() { talk.lines.push(format!("{} -> {}", got.tool, got.ok.as_ref().map_or_else(|| got.failed.clone().unwrap_or_default(), Json::to_string))) }
    if talk.turns == max_turns { return Err(Fault::wrong("the agent used all its turns")) }
    talk.turns += 1;
    let said = model.run(Asked { talk: talk.lines.clone(), tools: tools.cards()? }).await?;
    if said.wishes.is_empty() { return Ok(Turn::Done(said.text)) }
    Ok(next.ask(talk, said.wishes, 4)) }                                        // the engine runs them, four at a time, and calls again
/// N15 Starts a run for each new message.
#[verb("new_mail", "New mail")]
async fn new_mail(&self, label: Option<String>, since: Since<u64>) -> Result<Feed<Mail, u64>> {
    let ask = get("/history").query("since", since.mark().copied().unwrap_or(0)).query("label", label.unwrap_or_else(|| "INBOX".into()));
    let news: History = self.read(ask).await?.json()?;
    Ok(since.feed(news.mails, news.at)) }                                       // impl Event for Mail { fn once(&self) -> String { self.id.clone() } }
/// N16 Starts a run for each push.
#[verb("on_push", "On push")]
async fn on_push(&self, repo: String, add: Step<Write>, door: Door) -> Result<Hook<RepoHook>> {
    let made: Made = self.send(add, post(format!("/repos/{repo}/hooks")).json(Json::map([("url", Json::text(door.url())), ("secret", door.secret())]))).await?.json()?;
    Ok(self.hook(RepoHook { repo, id: made.id })) }                             // door.secret() is a name; only the wire puts the secret there
impl Ends for RepoHook { type On = Github; fn end(&self) -> HttpWrite { delete(format!("/repos/{}/hooks/{}", self.repo, self.id)) } }
impl Hears for RepoHook { type Event = Push;
    fn hear(&self, l: &Letter) -> Result<Heard<Push>> { /* signed? ping -> Nothing; else Events(vec![Push { delivery, branch }]) */ } }
/// N18 One transaction for the nodes that stand on it.
#[verb("transaction", "Transaction")] async fn transaction(&self) -> Result<Open<Postgres>> { self.begin().await }   // inner nodes: "on": {"node": "r/tx"}
/// R1, R3 A database, its login, and perhaps a tunnel. The pool is the wire's `Client`; size and health belong to the row, as in main.
#[connection("postgres.database", "PostgreSQL")]
pub fn Postgres(host: String, database: String, login: On<BasicAuth>, via: Option<On<dyn Dial>>) -> Result<PgTarget> { Ok(PgTarget { host: format!("{host}/{database}"), login, via }) }
#[connection("ssh.bastion", "SSH tunnel")] pub fn Bastion(host: String, login: On<BasicAuth>) -> Result<SshTarget> { Ok(SshTarget { host, login }) }
impl Wire for Ssh { ..; const OFFERS: &'static [Ability<SshSession>] = &[ability::<SshSession, dyn Dial>()]; }
/// R2 Exactly one way in, of any plugin; then main's real seven fields of `http.api`.
#[derive(Uses)] pub enum SignIn { Public, Signed(On<dyn SignHttp>), Key { by: On<ApiKey>, #[show(label = "Header", default = "X-API-Key")] header: Option<String> } }
#[connection("http.api", "HTTP API", version = 2, upgrades = api_from)]
pub fn HttpApi(#[show(label = "Base URL", placeholder = "https://api.example.com/v1")] base_url: String, sign_in: SignIn,
    #[show(label = "Request timeout (ms)", default = "30000")] request_timeout_ms: Option<u64>, /* four more */) -> Result<HttpTarget> {
    let to = HttpTarget::to(base_url)?.within(Limits { .. });
    Ok(match sign_in { SignIn::Public => to, SignIn::Signed(by) => to.signed(by), SignIn::Key { by, header } => to.keyed(by, header.unwrap_or_else(|| "X-API-Key".into())) }) }
/// C1 An account somebody signed in to. One function sends the person away, takes the code, and refreshes.
#[credential("github.oauth2", "GitHub account", hosts = ["api.github.com"])]
pub async fn Account(client_id: String, scopes: Vec<String>, app: On<OAuthApp>, back: Back, since: Since<Renewal>, swap: Step<Again>) -> Result<Login<Token, Renewal>> {
    let body = match (since.mark(), back.code()) {
        (Some(old), _) => Json::map([("grant_type", Json::text("refresh_token")), ("refresh_token", old.refresh_token.write())]),
        (None, Some(code)) => Json::map([("grant_type", Json::text("authorization_code")), ("code", Json::text(code)), ("redirect_uri", Json::text(back.url()))]),
        (None, None) => return Ok(Login::Ask(format!("https://github.com/login/oauth/authorize?client_id={client_id}&scope={}&redirect_uri={}", scopes.join("+"), back.url()))) };
    let got: Tokens = app.send(swap, post("/login/oauth/access_token").json(body)).await?.json()?;
    Ok(Login::Have(Leased::until(got.expires_at, Token { token: got.access_token }), Renewal { refresh_token: got.refresh_token })) }
/// C2 Takes on a role with another login. It is made again when its lease ends or its base changes.
#[credential("aws.role", "AWS role")] pub async fn AwsRole(role_arn: String, base: On<Sts>, assume: Step<Again>) -> Result<Leased<AwsSession>> {
    let got: Assumed = base.send(assume, post("/assume").json(Json::map([("role", role_arn.write())]))).await?.json()?; Ok(Leased::until(got.until, AwsSession { token: got.token })) }
/// S13 A need in a variant beside its own data; and a fan-out whose rows choose by name.
#[derive(Uses)] pub enum Sink { Table { db: On<Postgres>, table: String }, Sheet { account: On<Sheets>, sheet: String }, Nowhere }
#[verb("spread", "Write to several databases", version = 2, upgrades = spread_from)]
pub async fn spread(rows: Vec<RowFor>, table: String, dbs: Among<Postgres>, put_row: Steps<Again>) -> Result<u32> {
    let sql = format!("INSERT INTO {} VALUES ($1, $2) ON CONFLICT DO NOTHING", ident(&table)?);
    for r in &rows { dbs.get(r.to.as_deref())?; }                               // all names first: nothing is sent if one is wrong
    for r in &rows { dbs.get(r.to.as_deref())?.send(put_row.at(r.id)?, execute(&sql, vec![r.id.write(), r.text.write()])).await?; }
    Ok(rows.len() as u32) }
fn spread_from() -> Upgrades { Upgrades::none().from(1).many("db", "dbs", "main") }
```

| Row | One line | |
|---|---|---|
| N4 | `Page<Issue, u32>` from `since.page(items, next)`; one committed result and mark per page | [t] |
| N5 | `each(items, at_once, max_failed, act: Tools, since)`: a `Turn`; 500 mails, 3 fail, the failures stand in the result. All results in one row: 10,000 items are 906 KB | [t] |
| N7 | `if` = `Pick<Way>`, for-each = `each`, `while` = a `Turn` in 20 lines of foreign code. Merge is the engine's, not a component | [t], merge [p] |
| N8 | `Result<Sleep>` | [t] |
| N10 | the driver of N9 with a letter instead of a form | [p] |
| N11 | `Act<I, O>` whose record says `{"workflow": id}` instead of a verb | [p] |
| N12 | `pass.show(piece)` in the wire; pieces may be lost, the answer is what counts | [t] |
| N14 | cron as a `Feed` whose mark is the last second | [p] |
| N17 | a long poll that is a `read`, and `Feed::ack`, committed with runs and mark, sent afterwards; no `Follows` trait | [t] |

## 3. The attack nobody had tried: Kafka, 5 GB, a browser
**All three fit into `Wire`; the trait was not changed for them.** What they needed is `Feed::ack`, `Blob` with `Pass::bytes/store`, `Hold`, and `Sessions::UNDOES`. Wire with its forms / rest, in lines (rustfmt 140): 124 / 28, 92 / 79, 120 / 33.
```rust
async fn on_message(&self, topic: String, group: String, batch: u32, since: Since<Vec<Place>>) -> Result<Feed<Message, Vec<Place>>> {            // Kafka
    let got = self.read(Pull { topic, group: group.clone(), from: since.mark().cloned().unwrap_or_default(), max: batch, wait_ms: 30_000 }).await?;
    Ok(since.feed(got.messages, got.at.clone()).ack(self, Say::Commit { group, generation: got.generation, at: got.at })) }
async fn upload(&self, name: String, file: Blob, part_mb: u64, begin: Step<Again>, open: Hold<Upload>, part: Steps<Again>, complete: Step<Again>) -> Result<u64> {
    let id = self.send(begin, Change::Create { name: name.clone() }).await?.id.unwrap_or_default();
    let up = self.keep(open, Upload { id })?;                                   // cancel, failure or crash from here on: S3 is told to forget the parts
    let mut tags = vec![];
    for (n, bytes) in file.parts(part_mb << 20) { tags.extend(self.send(part.at(n)?, Change::Part { id: up.id.clone(), n, bytes }).await?.tag) }
    self.send(complete, Change::Complete { id: up.id.clone(), name, tags }).await?; up.closed()?; Ok(file.len) }
```
- **Kafka** [t] `a_consumer_group_with_a_rebalance`: a worker dies after the runs are stored and before the ack; the group is rebalanced; the late ack is refused by the broker; ten messages start ten runs. *Cost:* one seat is one member and the number of seats is fixed by the trigger, so scaling means editing it. After a rebalance messages come again; the list of seen events must outlive the broker's window. If a topic is deleted and made anew, our old mark is beyond its end and **the trigger is silent for ever**: not handled. `LISTEN` of Postgres: [p].
- **5 GB** [t] `five_gigabytes_through_an_sdk`: through a vendor SDK, a crash in the middle; 48 parts, buffer 1 MiB, ledger 50 rows with 4,699 bytes of requests, one part sent twice. The file is a made-up one, so this shows who holds what, not a speed. *Cost:* the file has to rest in the file store first, so a pipe from one connection to another, or a body of unknown length, is not possible. Parts belong to the verb: one PUT of 5 GB is one row and starts from zero after a crash. Parts go one after another.
- **Browser** [t] `a_browser_session_cannot_be_undone`: two nodes in one window, a screenshot as a `Blob`; after a crash behind the click a person decides. *Cost:* a ledger row per click and a key per click in a loop. Event handlers (`on_dialog`, intercepting requests) are closures and **cannot cross a wire at all**. `evaluate(js)` is a read or a write by the author's word. The window dies with the process, so no human answer inside a session; a rented browser with an id outside could be a `Hold` [p].

## 4. Stored JSON
One shape for nodes, triggers, connections, credentials, tools and variants. Ids only in `with`; values and sources only in `args`. An unknown key in `with` is refused, a double `as` too.
```json
{"verb":"more/spread","v":2,"with":{"dbs":{"among":[{"as":"eu","res":"r_eu"},{"as":"us","res":"r_us"}]}},
 "args":{"data":{"table":"orders","rows":null},"sources":[{"at":"/rows","node":"list","take":"/rows"}]}}
{"verb":"more/each","v":1,"with":{"act":[{"as":"write","call":{"verb":"more/execute","v":1,
   "with":{"on":{"hole":"item","take":"/to","among":[{"as":"eu","res":"r_eu"},{"as":"us","res":"r_us"}]}},
   "args":{"data":{"sql":"INSERT .."},"sources":[{"at":"/parameters","hole":"item","take":"/values"}]}}}]},"args":{"data":{"at_once":2,"items":null},"sources":[..]}}
{"verb":"more/agent","v":1,"with":{"model":{"call":{"verb":"more/chat","v":1,"with":{"on":{"res":"llm"}},"args":{..}}},
   "tools":[{"as":"tables","call":{..}},{"as":"helper","approve":"role:ops","call":{"verb":"more/agent",..}}]},"args":{"data":{"goal":"..","max_turns":5}}}
{"verb":"more/load","v":1,"with":{"into":{"is":"table","with":{"db":{"res":"r1"}},"args":{"data":{"table":"orders"}}}},"args":{..}}
{"kind":"github.oauth2","v":1,"hosts":["api.github.com"],"with":{"app":{"res":"app"}},"args":{"data":{"client_id":"..","scopes":["repo"]}}}
```
The second document is any verb over N databases with the SQL once. A row that says `"mars"`, or the id `"r_eu"` itself, is refused and never goes to "the first one" [t]. Between two builds rest: `begun` (the call as filled, plus its steps), rows, marks and turn state with the record they belong to, and the book.

**S5 on main's real `http.api` v1**, `config` and `credential_bindings` as the table `resources` holds them [t] `the_four_documents_of_main`:
```rust
fn api_from() -> Upgrades {
    ["bearer_token", "basic_auth", "oauth2", "github", "google", "microsoft", "slack"].into_iter().fold(Upgrades::none().from(1), |u, slot| u.into(slot, "sign_in", "signed"))
        .into("api_key", "sign_in", "key").choose("sign_in", "public").value_into("/api_key_header", "sign_in", "key", "/header") }
```
| v1 `config` (besides `base_url`), bindings | v2 `with.sign_in` | Sent, and said |
|---|---|---|
| `api_key_header` = default, `{}` | `{"is":"public"}` | no header; "left out /args/data/api_key_header = "X-API-Key": it has no use here" |
| `api_key_header` = default, `bearer_token: t` | `{"is":"signed","with":{"by":{"cred":"t"}}}` | `Authorization: Bearer T` |
| no header, `api_key: k` | `{"is":"key","with":{"by":{"cred":"k"}}}` | `X-API-Key: K` |
| `X-Acme`, `api_key: k` | `{"is":"key","with":{"by":{"cred":"k"}},"args":{"data":{"header":"X-Acme"}}}` | `X-Acme: K` |

Two logins in one old row: the first moves, "kept /with/api_key: /with/sign_in is taken", and the check holds the row until a person chooses. An old row works without being rewritten: it is read through the same steps. Steps: `value`, `need`, `into`, `choose`, `value_into`, `many`, `set`, `kept` (for tickets, marks and turn state).

## 5. The hits
Tests are in `mistakes/tests/round2.rs` unless `claims`. **R** repaired and tested, **P** on paper, **N** not repaired.

| Hit | | |
|---|---|---|
| **Judge 1** rotation reaches SDK clients | R | `a_new_key_reaches_the_sdk_and_the_call_on_its_way_ends_with_the_old_one`: engine notes what `open` looked at, opens again from below upwards |
| ..and derived roles | R | `a_role_follows_its_base_and_its_lease` |
| ..revoke of a stolen login (gap iii, X3) | R | `a_stolen_key_stops_everything_now`: nothing new is sent with it or a role made from it, `shut` on every wire, what was on its way is Unknown. `shut` does nothing in the http, postgres and ssh fakes; proven for Kafka and S3 only. **A role that AWS already gave out lives on at AWS** until its lease ends |
| **Judge 2** kept ticket, mark, turn state under a new build | R | `a_new_build_under_a_sleeping_job`, `a_new_build_under_a_body_and_under_a_turn`: verdict `GoesOn(what moved)` or `Held(why)` before traffic; cancel works even when held |
| **Judge 3** unknown needs, double names, dangling ids, `Act` that does not fit | R | `what_does_not_belong_there_is_refused` (author A4, data 2, 3, 10). The row generator with 11,227 documents was not run again |
| ..real `http.api` records (data 5) | R | `the_four_documents_of_main` |
| author A1 E0119 | R | `Form` in crate `schema`, `Arg<_>` in `core`; `Option<On<T>>` stays |
| author A2 ticket of another connection | R | `a_ticket_knows_its_connection`; on the wrong line: compile error `m14` |
| author A5 cancel between writes | R | `an_upload_that_fails_or_is_cancelled_leaves_nothing` (`Hold`) |
| author A6 `Step<Again>` on a POST that creates | **N** | attestation, like `Effect::Idempotent` in main; stands on the card for a reviewer |
| author A7 refused read is not kept | R | `a_refused_read_is_kept_like_an_answer` |
| author m7 two verbs of one name, E0428 | R | `two_sets_may_use_one_verb_name` |
| judge: labels, docs, placeholders of forms | R | `the_catalog_shows_real_forms`. Visibility rules between a need and a field: **N** |
| engine A1 model repeats an id, second tool lost | R | `two_wishes_with_one_id_are_two_calls`: the engine counts |
| engine A2, X2 clock in a request, model pays twice | R | `the_committed_request_wins_and_a_refused_replay_is_no_answer` |
| engine A3 cancel after a lost submit | R | `cancel_after_a_lost_submit_kills_too`; if the submit was a `Write`, cancel answers Unknown, not Ok |
| engine A6 login sent to a foreign host | R | `a_secret_goes_only_to_the_hosts_on_its_list`; before the first byte, main also checks when saving: P |
| cancel reaches a tool's running job (X1) | R | `cancel_goes_down_to_the_running_job_of_a_tool`; 200 jobs, ten at a time, cancel ends the ten: `two_kinds_at_once_..` |
| activation number in trigger keys (X4, 10b) | R | `a_trigger_can_be_switched_on_again`. Lost answer of a registration (10c): "off" says Unknown |
| late answer to a closed question (3c) | R | `tokens_a_delay_a_loop_and_a_closed_question` |
| rename of a need keeps identities (data 15) | R / P | `a_renamed_need_is_the_same_connection`: identity is row id and a revision a person gives, no need name in it. Moving main's stored identities: P, §8 step 7 |
| tenant | R / P | `two_tenants_see_nothing_of_each_other`: one `Host` per tenant, tenant in the once-key. Real tables, `(org, workspace)` first in every key: P |
| data 1 SQL once in a computed fan-out | R | `a_fan_out_says_its_sql_once_and_rows_choose_by_name` |
| data 6 one need becomes many | R | `one_database_became_many`, fixed and computed rows |
| data 7 import | R | `export_and_import_ask_once_and_keep_the_names` |
| data 8, 9 taken name, missing tool plugin | R | `claims::upgrades` |
| data 13 a model edits a workflow and writes an id | **N** | ids stand only in `with`, so an edit API can refuse them; not built |
| data 14 who uses it | R / P | `used_by` walks also downwards; the index table: P |
| data 16 one large release | P | §8, nine steps |
| engine 9: 10,000 items in one row | **N** | a `Turn` gets all results at once; it needs `Got` in pages |
| found by me: secrets of `issue` in the ledger | R | `a_secret_cannot_be_written_into_the_ledger`, `m15` |

Not covered: leases, retry policy, real sockets, pools under load. If a process dies between the swap of a refresh token and its storing, the account is lost and a person signs in again (main records this as "refresh unknown" since migration 0017).

## 6. Lines and concepts, by the rules of round 1
| rustfmt width 120, with docs and forms, without `use` | r1 | now | | rustfmt width 140, foreign author (six components, crate `six`) | r1 | now |
|---|---:|---:|---|---|---:|---:|
| N1 | 9 | 9 | | upsert | 34 | 34 |
| N2, verb + connection | 8 + 9 | 8 + 9 | | upload with parts | 43 | **40** |
| N15, verb and forms + connection | 27 + 5 | 27 + 5 | | paged list + trigger | 29 | 29 |
| R2, connection + upgrade | 17 + 9 | **39 + 16** (main's real 7 fields, 8 slots) | | vendor SDK, new wire | 86 | **79** |
| three calls | 29 | 29 | | while | 20 | 20 |
| N6 / N16 / C1 with forms and app | – | 46 / 64 / 59 | | memory, new wire | 52 | **64** |
| | | | | **sum** | **264** | **266** |

I ported those six myself, so the number is mine, not an attacker's. Raw lines, r1 to now: core with schema 596 to 765, macros 257 to 280, small engine 310 to 583. **The repairs went into the engine, not into the author's code, but the engine nearly doubled.**

**Concepts.** Every day (5, unchanged): a function with an attribute; plain arguments are the form; `On<_>`; `read`/`send`; `Step` with three effects. When needed (**10, was 6**): `Since`; the return type of the kind with its one trait; `Uses`; `Act`/`Tools`; `Upgrades`; the `Plugin` const; new `Hold`, `Among`, `Blob`, and for credentials `hosts` with `Back`/`Login`. Once per protocol: `Wire`, `Sessions`.

**S15** measured again with a new generator (1000 verbs with 4 values each, 100 connections, 4 cores, so not comparable to r1 to the second): check 3.4 s, debug 24 s, release 74 s, 7.2 MB stripped, registry built in 0.4 ms. Std only: serde and HTTP will cost more.

**Compiler messages.** The 16 stand in `mistakes/errors`. One became worse: a ticket for a job nobody can end (`m07`) now says first "cannot find value `Ticket`" and only then "a verb cannot hand back". `m15` is a const panic with the reason in its text, not at the author's argument.

## 7. Grafts, and is this still A?
From **C**: the committed request is re-sent; the verdict before traffic. From **B**: who looked at what while opening, open again. From **B and E**: names bound by a person, rows choose by name (`Among`). From **D**: `Ends` and the book (already r1). From **Solved Warrants**: the yes for the exact call. From **main**: the owner's host list. From the author attacker: `while`.
The core claim stands: nobody but a wire holds a client, a write needs a right in the signature, a request is data, a verb is a function. Three signatures changed for the grafts and repairs (§0, 5 and 6), none in a way that gives an author a client. What I refused: B's live client in the author's hand (its judge's hit is a write past the ledger), and C's running of bodies with holes.

## 8. The way from main (1b7ee9e), main green after each step
Repairs r1's "one breaking release". The lever: `ActionFactory` is one sealed trait object per component (`definition`, `dependencies`, `loaders`, `instantiate(&NodeDefinition, ..)`), so a new verb can stand in the old registry behind **one** adapter. All of this is **[p]**; the counts are from main, most by the data attacker (plain grep).

1. **schema, component** (30,469 and 188 lines today). `Shape` over the existing schema, `Blob`, `Arg`, `On`, `Step`, `Reply`, macros. Data unions keep main's `{"mode","value"}`; only choices of needs are new. Nobody uses it yet. New: about 1,000 lines.
2. **action**: `VerbFactory` makes an `Entry` an `ActionFactory`. It reads the *old* document (`config`, `slot_bindings`) as `{verb, v, with, args}`. First verb: `set`, as the next version of the same key (#1292 moves nodes). 81 files name `ActionFactory`; none changes.
3. **resource** (86,401): `Wire` + `Connection` behind one `Provider`. `send` uses the existing journal; the occurrence label is `step/v1/{name}` beside `unit/v1/#n`, so old rows keep their meaning. Then the 18 providers outside tests one by one, `http.api` and `postgres` first.
4. **credential** (36,859): `issue` with needs behind `AnyCredential`; what `open` looked at is noted; `shut` on revoke. "A credential is a leaf" leaves `docs/INTEGRATION_MODEL.md`.
5. **engine** (73,234): one driver per `Kind`, chosen by the card, beside `ActionHandle`; the book; activation numbers. Runs that began under an old handle end under it. Plugins move verb by verb: `plugin-core`, `-http`, `-postgres`, `-services`.
6. **storage, workflow**: record format `graph_v2` beside `graph_v1_json` (the check on `executable_plan_revisions` allows both). New versions are written in v2. Old `workflow_versions` are **not rewritten**, because frozen plans name them; they are read through the reader of step 2, which stays. The table `needs(owner, path, id)` is filled by both.
7. **storage**: identity. `slot_identity` and `configuration_identity` (migration 0007) contain slot names today. A second column gets `row id : revision`; both are written for one release, new work asks the new one; the old one goes when no lease and no subscription holds it.
8. **Deletion**, when no open run needs an old handle: the action traits and `ActionHandle`, `ActionResult` (163 files), all factories but one, `DeclaresDependencies`, `HasCredentialSlots` (51 impls), `FromWorkflowNode` (51), positional rules in `journal.rs` (4,215 lines). Of 286 implementations of the kind traits all but 5 are in tests; 148 are in `engine`. They are the real work, and most can go through one test helper. The only step that breaks foreign plugins.
9. **api, editor**: a need panel, nested calls, named rows. Until then the old forms show verbs without choices.

Steps 1–7 can each be stopped or taken back. Honest: two paths live side by side from step 2 to 8, and step 8 waits for the longest open run.

## 9. The three weakest points
1. **The body still runs again, and the wrong word for a write is not found.** The committed request wins, reads and refusals are kept; so a clock no longer hurts the request. It can still choose another *branch*, and then a second write goes out beside the first; the call cannot end while a row is "maybe", but the write has happened. `Step<Again>` on a POST that creates makes doubles after a lost answer, and nothing notices.
2. **A wire is a gate, and it got heavier: four functions, five types, everything a request needs as data.** Callbacks cannot pass it, a stream from one connection to another cannot, and `shut` and `Miss` are only as true as their author. If a dozen good wires are not written by us, authors will ask for the client, and that would be the end of this design.
3. **Needs and data are two trees, and a run's state is many small tables.** Conditions between a field and a need have no place; a fan-out keeps all results in one row; the marks, turns, book, acks and rows are each simple, but the engine that keeps them true is the largest new thing here, tested against a map in memory and not against Postgres with two workers.
