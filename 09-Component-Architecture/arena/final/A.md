# A, the final: a component is a function

**A component is a function. The type of each argument says what it is, the return type says the kind. A request is data in a ledger, and each write needs a right (`Step`) that stands in the signature.**

Crate: `proto/A3` (std only, own macros, edition 2024, rustc 1.100.1). Servers, SDKs, disk and clock are fakes; the engine is one process in memory. Nothing here was tried inside `nebula`.
Run: `cargo test -p nb-mistakes`. **69 tests pass**, **21 wrong programs do not compile** (`mistakes/bad`, messages in `mistakes/errors`), and **27 rules of engine, wires and lock, broken one at a time, are all noticed** (the first run missed two; I strengthened their tests).
Marks: **T** a test runs it, **C** compiled only, **P** paper. Test names are in `mistakes/tests`.

Two sentences of round 2 are no longer true. "Nobody but a wire holds a client" is now "**no component body ever holds a client; a request type may be lent one**" (§1.3). "Ids in one tree, values in another" is gone: the stored form is B's (§1.1).

## 1. Answers to the judges

### 1.1 B's stored form, natively **T**
One document for a node, a trigger, a tool, a connection and a credential. What a person typed stands in `data`; what comes from elsewhere stands in `sources`, with the address it fills. (The form is B's; judge 2 showed that A's cards fit into it. My parser is written anew, `engine/src/check.rs`, 166 lines.)
```json
{"use":"http.api","v":2,"data":{"base_url":"https://x.test","sign_in":{"key":{"header":"X-Acme"}}},
 "sources":[{"kind":"use","path":"/sign_in/key/by","id":"cred_7"}]}
{"use":"more/agent","v":1,"data":{"goal":"..","max_turns":5},"sources":[
  {"kind":"call","path":"/model","call":{"use":"more/chat","v":1,"data":{"model":"m"},"sources":[{"kind":"use","path":"/on","id":"llm"}]}},
  {"kind":"calls","path":"/tools","rows":[{"name":"pay","approve":"role:ops","call":{"use":"more/charge","v":1,"data":{},"sources":[
     {"kind":"use","path":"/on","id":"stripe"},{"kind":"hole","path":"/cents","hole":"cents","about":"in cents"},{"kind":"hole","path":"/card","hole":"card"}]}}]}]}
```
Kinds of source: `use{id}`, `scope{node}`, `among{rows}`, `pick{hole,take,rows}`, `value{node,take}`, `hole{hole,take,about}`, `call{call}`, `calls{rows}`. Nothing else exists.

- **Closed parser.** A misspelt key `aprove` was put into every object of four documents, 29 places: 29 refusals, each with an address (`an_unknown_key_is_refused_wherever_it_stands`). Ten typical mistakes of a model are refused too (`mistakes_of_a_machine`). Still accepted on purpose: a writing tool without `approve`; the card shows that it writes, and a policy may refuse it. Refused only in the run: an id where a *name* belongs, and the body of a loop that has no place for the item.
- **A condition between a need and a field**, possible because both have addresses in one document (`a_rule_between_a_connection_and_a_field`): `fn copy(#[when(via)] #[must(via)] host_key: Option<String>, via: Option<On<HttpApi>>, mode: String, #[must(mode = "slow")] pause: Option<u32>)`. A rule that names nothing does not compile (m21).
- **Upgrades with cursors.** One list of steps moves values, connections, computed values and what rests (tickets, marks, turn state). A step never overwrites and never drops anything silently: it returns the words.
```rust
fn api_from() -> Upgrades {                                     // main 0.47.0's real http.api, seven fields and eight slots, to version 2
    ["/bearer_token", "/basic_auth", "/oauth2", "/github", "/google", "/microsoft", "/slack"].into_iter()
        .fold(Upgrades::none().from(1), |u, slot| u.moved(slot, "/sign_in:signed/by"))
        .moved("/api_key", "/sign_in:key/by").set("/sign_in", public()).moved("/api_key_header", "/sign_in:key/header") }
Upgrades::none().from(1).listed("/db", "/dbs", "main")          // one connection becomes a named list
    .from(2).kept("", "/sync")                                  // a cursor that was a plain text becomes a record
```
Tests: `the_four_documents_of_main`, `one_database_became_many`, `three_versions_later_under_another_name`.

### 1.2 Is the function signature the wrong place for names that live ten years? Yes, alone it was. Solved for published versions **T**
A name is *written* in the signature and *lives* in a file beside the plugin, `contract.lock`, one line per name:
```text
gcal/create_event@1 /summary: text
gcal/create_event@1 /create: step once
gcal/on_change@1 /(rests)/resource: text        <- a ticket or hook at rest
gcal/create_event@1 =/id: text                  <- the output
```
`plugin! { key: "gcal", lock: "contract.lock", .. }` makes rustc print the names from the types and compare. Renaming a parameter of a published version is error E0080 (m18):
`a published name does not change by itself. In contract.lock, and not in the code: m/news@1 /label: text. Give it its old name with #[name = ".."], or write a new version with an upgrade.`
Allowed in a published version: a new optional field, a new step, a new output, required to optional. When a plugin is admitted, `Registry::try_plug` also checks its upgrades against the old lines, before any user document exists: a wrong old name, a target that does not exist, a field that goes nowhere, a component that vanished without `was` (`a_name_lives_in_the_lock_and_not_in_the_signature`).
**Admitted:** before the first release, or if the author never writes the lock, nothing protects him; a hub must refuse a plugin without one. Names of request types sent by `Bring` are not in the lock (§6). A form struct has the same silent rename, so this file would help B too.
**Cost:** 300 components, `cargo check`, 4 cores, best of 3: 5.47 s without lock, 5.50 s as one plugin, 5.61 s as ten plugins. 419 lock lines for all plugins of the prototype.

### 1.3 Three strangers, and a fourth: nobody waits **T** (`strangers_wait_for_nobody`)
A crate may **bring** a request type to a wire of somebody else (idea from E, narrowed). It is data like every request, it stands on the card of each verb that may send it, its class is said once, and only its `go` is lent the client. Real code, crate `strange`:
```rust
#[derive(Form)] pub struct CopyObject { from: String, to: String }
impl Ask for CopyObject { type Answer = Copied; }
impl Bring for CopyObject { type Wire = S3; const KEY: &'static str = "strange.copy_object"; const CLASS: Class = Class::Again;
    async fn go(self, sdk: &S3Client, _: &str, _: &Pass) -> Result<Copied, Miss> { Ok(Copied { etag: sdk.copy_object(&self.from, &self.to).await.map_err(miss)? }) } }
#[verb("copy", "Copy an object")]                                                  // on the S3 connection of another plugin
async fn copy(&self, from: String, to: String, copy: Step<CopyObject>) -> Result<u64> { self.send(copy, CopyObject { from, to: to.clone() }).await?; self.look(HeadObject { name: to }).await }
```
| Request | What he does | Waits for us? |
|---|---|---|
| a key in the body | `post(..).once_at("/id")`, or `Bring` if the key needs a form of its own (path *and* body) | no |
| a push channel that ends after 7 days | `fn until(&self)` in `Hears`; the engine registers anew a day before, then ends the old one | no |
| an answer that is a stream | `.events("/delta")` for server-sent events; `Bring` for any other form, with `pass.show(piece)` | no |
| an SDK operation on somebody else's connection | `Bring`, as above; the user has one connection, not two | no |
| a login that signs method, path and body | `SignHttp` sees all three | no |

So **0 of 4 asked cases wait** (0 of 5 with mine). Still waiting or impossible: the request that *ends* a thing must be in the wire's own language, because it must work without the stranger's code; event handlers and pipes from one connection into another cannot pass a wire at all.

**The Google Calendar plugin** of the people attacker, now with a proved letter, renewal, a key in the body and ask-then-delete: **221 lines** at width 140 (his A version 221), 287 at width 100. Unknown fields of an answer are ignored; unknown keys of a document are refused.

### 1.4 Where a request lives, how long, and its secrets
Main says "digest it, never store it" (`crates/resource/src/call/journal.rs`, `canonical_request`); `operation_ledger` has a 32-byte fingerprint and no request column. That rule must be changed on purpose:
- **Where:** a nullable column in the row of `operation_ledger`, sealed with the tenant's key, written in the same commit as the intent. **P** in Postgres, **T** in the prototype.
- **How long:** from that commit until the row is settled; the same update sets it to NULL and the digest stays. A row that nobody can settle keeps it until a person decides. The request that ends a thing lives in the book until the thing is ended. (`requests_live_until_they_are_settled_and_never_hold_a_secret`)
- **Secrets:** a request with a secret in clear is refused before it is written. Only names stand there (`door:..`, `of:cred_7/password`); the wire turns them into the secret while sending, and only for a host on the owner's list. An answer that contains a secret names the place (`.secret_answer("/token")`) and is sealed. Calls inside a credential write no rows at all, therefore `Step<Write>` there does not compile (m15).
- Why store it at all: a repeat must send the *same* request; a person must see what he approves; a cancel must work without the build that opened the thing.

## 2. The grafts
| Graft | | How, and the test |
|---|---|---|
| Unread is not refused | T | `Why::Unread`. After a write the call is `Held`, the answer stays in the row for a build that can read it. Agent, payment, unreadable answer: paid **1** time (A2 paid 6) `an_agent_pays_once_when_the_answer_cannot_be_read_and_the_person_sees_the_address` |
| A refused repeat stays open | T | only a *first* attempt can be refused; after that the row is unknown `a_refused_repeat_stays_open_until_a_person_decides` |
| A failure names the writes done | T | `.. ; already done: begin, part[1]` in the fault; `Engine::did(id)` |
| A letter must be proved | T | `const PROOF` in `Hears` has no default (m19). `Token`, `Hmac`, or `Nobody("why")`, which stands on the card. The engine checks before `hear` runs |
| Goes on after an answer (`woke`) | T | same body, no second function: `person.said()`, `.late()`, `.wait()`, `.wait_until(t)` (from judge 1) `ask_then_act_in_one_component` |
| A person can take back any open or refused row | T | `decide(call, step, Again \| Happened(answer))`; a refused end stays in the book `a_refused_end_keeps_the_job_in_the_book` |
| Hooks that expire | T | `until()`; `a_channel_is_proved_renewed_and_ended`. A durable timer that calls `renew`: P |
| A poll that notices an edit | T | the mark belongs to its settings; edited means a new activation without the old mark `a_poll_notices_an_edit_and_an_expired_cursor` |
| An alias for a renamed component | T | `#[verb("news", "News", was = ["m/old"])]`; the lock refuses a component that vanishes without one |
| Output shape in the catalog | T | `Card.gives`; also in the lock, and compared when a call is put into a slot |
| The end as a stored request | T | written when the thing opens; cancel needs the plugin of the *connection*, not the verb or the build that opened it. If that plugin is gone too, the row stays in the book |
| Every unknown key refused | T | §1.1 |
| The old action as one more kind | T, on a stand-in | `Kind::Old`: run whole as one row; after a crash it is unknown, not run again. On main's real `Action`: P, §5 |

Refused, with a reason: B's client in the hand of the author (a write past the ledger); upgrades for *brought* requests in the ledger (they live for minutes; an unreadable one is `Held`, said before traffic).

## 3. The map of kinds
Every row runs in a test. In the catalog each stands as a `Card { meta, args, gives, kind }`, a constant that needs no instance. Bodies are cut at `..`; around verbs on `&self` stands `#[verbs] impl Name for On<X>`.
```rust
/* N1  */ #[verb("set", "Set fields")] pub fn set(input: Json, fields: Json) -> Result<Json> { .. }
/* N2  */ async fn query(&self, sql: String, parameters: Option<Vec<Json>>) -> Result<Vec<Json>> { Ok(self.read(select(sql, parameters.unwrap_or_default())).await?.rows) }
/* N3  */ async fn charge(&self, cents: u64, card: String, pay: Step<Once>) -> Result<Charge> {
              let ask = post("/v1/charges").json(Json::map([("amount", cents.write()), ("source", card.write())]));
              self.send(pay, ask.once_in("Idempotency-Key")).await?.json() }                              // the author never sees the key
/* N4  */ async fn list_issues(&self, repo: String, since: Since<u32>) -> Result<Page<Issue, u32>> {
              let page = since.mark().copied().unwrap_or(1);
              let issues: Vec<Issue> = self.read(get(format!("/repos/{repo}/issues")).query("page", page)).await?.json()?;
              let next = (!issues.is_empty()).then_some(page + 1); Ok(since.page(issues, next)) }
/* N5  */ pub fn each(items: Vec<Json>, at_once: u32, max_failed: Option<u32>, act: Tools, since: Since<u32>) -> Result<Turn<u32, Vec<Got>>> { .. }
/* N6  */ async fn run_notebook(&self, notebook: String, start: Step<Once>) -> Result<Ticket<SparkRun>> { let run = self.send(start, ..).await?.json()?; Ok(self.ticket(run)) }
          impl Ends for SparkRun { type On = Databricks; fn end(&self) -> HttpWrite { post("/jobs/runs/cancel").json(self.write()) } }
          impl Job for SparkRun { type Gives = Json; async fn check(&self, on: &On<Databricks>) -> Result<Progress<Json>> { .. Progress::Going { again_in: 30 } .. } }
/* N7  */ pub fn when(input: Json, test: bool) -> Result<Pick<Way>> { Ok(Pick(if test { Way::Yes(input) } else { Way::No(input) })) }        // while: a Turn, 12 lines; merge: see N11
/* N8  */ pub fn delay(until: u64) -> Result<Sleep> { Ok(Sleep(until)) }
/* N9  */ async fn delete_series(&self, calendar: String, series: String, person: AnswerAt<Decision>, remove: Step<Again>) -> Result<Asks<Decision, bool>> {
              let Some(yes) = person.said().map(|d| d.yes) else { return Ok(person.wait()) };
              if yes { self.send(remove, delete(format!("/calendars/{calendar}/events/{series}"))).await?; } Ok(Asks::Done(yes)) }
/* N10 */ if person.late() { return Ok(Asks::Done("nobody answered".into())) }                            // the same kind; `person.url()` goes out, a typed body comes by POST
/* N11 */ {"kind":"call","path":"/act","call":{"use":"flow/grade","v":1,"data":{},"sources":[..]}}         // a flow stands wherever a call stands; two ways meet by `when` on nodes
/* N12 */ self.send(tell, post("/story").events("/delta")).await?                                         // the wire says pass.show(piece); the answer is the whole
/* N13 */ pub async fn agent(goal: String, max_turns: u32, model: Act<Asked, Said>, tools: Tools, since: Since<Talk>) -> Result<Turn<Talk, String>> {
              .. let said = model.run(Asked { talk: talk.lines.clone(), tools: tools.cards()? }).await?;
              if said.wishes.is_empty() { return Ok(Turn::Done(said.text)) } Ok(next.ask(talk, said.wishes, 4)) }
/* N14 */ pub fn every(seconds: u64, now: Now, since: Since<u64>) -> Result<Feed<Tick, u64>> { .. let due = now.0 - now.0 % seconds;
              let new = since.mark().is_some_and(|last| due > *last); Ok(since.feed(if new { vec![Tick { at: due }] } else { vec![] }, due)) }
/* N15 */ async fn new_mail(&self, label: Option<String>, since: Since<u64>) -> Result<Feed<Mail, u64>> { .. Ok(since.feed(news.mails, news.at)) }
/* N16 */ async fn on_push(&self, repo: String, add: Step<Write>, door: Door) -> Result<Hook<RepoHook>> { .. Ok(self.hook(RepoHook { repo, id: made.id })) }
          impl Hears for RepoHook { type Event = Push; const PROOF: Proof = Proof::hmac("X-Hub-Signature-256", "sha256="); fn hear(&self, l: &Letter) -> Result<Heard<Push>> { .. } }
/* N17 */ async fn on_message(&self, topic: String, group: String, batch: u32, since: Since<Vec<Place>>) -> Result<Feed<Message, Vec<Place>>> {
              .. Ok(since.feed(got.messages, got.at.clone()).ack(self, Say::Commit { group, generation: got.generation, at: got.at })) }
/* N18 */ async fn transaction(&self) -> Result<Open<Postgres>> { self.begin().await }                    // inner nodes: {"kind":"scope","path":"/on","node":"tx"}
/* R1 R3 */ #[connection("postgres.database", "PostgreSQL")]
          pub fn Postgres(host: String, database: String, login: On<BasicAuth>, via: Option<On<dyn Dial>>) -> Result<PgTarget> { .. }
/* R2  */ #[derive(Uses)] pub enum SignIn { Public, Signed(On<dyn SignHttp>), Key { by: On<ApiKey>, header: Option<String> } }
          #[connection("http.api", "HTTP API", version = 2, upgrades = api_from)] pub fn HttpApi(base_url: String, sign_in: SignIn, ..) -> Result<HttpTarget> { .. }
/* C1  */ #[credential("github.oauth2", "GitHub account", hosts = ["api.github.com"])]
          pub async fn Account(client_id: String, scopes: Vec<String>, app: On<OAuthApp>, back: Back, since: Since<Renewal>, swap: Step<Again>) -> Result<Login<Token, Renewal>> { .. }
/* C2  */ #[credential("aws.role", "AWS role")] pub async fn AwsRole(role_arn: String, base: On<Sts>, assume: Step<Again>) -> Result<Leased<AwsSession>> { .. }
```
What rests everywhere: `begun` (the document as it was filled, so an edit or upgrade of the workflow does not touch a started call), one ledger row per step, and in a verb that writes the answers of its reads.

| Row | Kind on the card | What the engine does | Rests between two steps, besides the above |
|---|---|---|---|
| N1, N2, R/W calls | `Value` | runs the body; after a crash runs it again, finished steps answer from the ledger | nothing |
| N3 | `Value`, arg `step once` | row "maybe" before the first byte; after a crash same request, same key, same address, inside the key's time | the request, its address, its birth |
| N4 | `Page` | one committed result per page | mark |
| N5, N7 while, N13 | `Turn` | runs the wishes, `at_once` at a time, each a call of its own; asks for a yes where `approve` stands; calls the body again | state, results, frozen wish and yes |
| N6 | `Job` | sleeps, calls `check`; cancel sends the end | ticket and end, in the book |
| N7 if | `Pick(ports)` | takes one way | the port |
| N8 | `Sleep` | sleeps | the second |
| N9, N10 | `Asks(form)`, `Question` | opens an address nobody can guess, checks the form, takes one answer; runs the body again with it, or with "late" | address, form, until, answer |
| N11 | none: `use: flow/..` | freezes the flow when the call begins; nodes are calls below it; a node waits for all it reads from or whose way was not taken | the flow, the nodes' results |
| N12 | `Value` | pieces go to watchers and may be lost | nothing |
| N14, N15, N17 | `Feed` | runs, mark and ack in one commit; the ack goes out afterwards | mark with its settings, seen events, ack |
| N16 | `Hook(proof, until)` | registers on "on", proves, starts a run per `once`, renews, ends on "off" | hook and end, in the book; number of the activation |
| N18 | `Open` | pins one client, lends it to the nodes, keeps or drops it at the end. After a crash the whole scope starts anew if `UNDOES`, else a person decides | that it was open |
| R1–R3 | `Thing` | opens when first needed, notes which logins `open` read, opens again from below when one changes, `shut` on revoke | document, revision |
| C1, C2 | `Thing` | sends a person away and compares `state`; renews before the lease ends | secret, lease, renewal: sealed |
| old action | `Old` | runs it whole as one row | the row |

On paper, because one process in memory cannot show them: leases and fencing between two workers, the durable timer, transactions of Postgres, `LISTEN`, real sockets and back pressure.

## 4. The contract
Crate `nebula-schema` (main's layer Core):
```rust
pub trait Form { const SHAPE: Shape; fn read(from: &Json) -> Result<Self, Fault>; fn write(&self) -> Json; }   // derived; #[name = ".."] keeps a stored name
pub enum Shape { Any, Text, Num, Flag, Sealed, Blob, List(..), Maybe(..), Fields(..), OneOf(..) }              // known without an instance
pub struct Blob { pub id: String, pub from: u64, pub len: u64 }                  // a file that stands in no memory and in no ledger; .parts(size)
pub struct Fault { pub why: Why, pub text: String }                              // one error type
pub enum Why { Wrong, Refused, Gone, Unread, Later, Unknown, Held, Over, Crash } // what may happen next hangs on this
```
Crate `nebula-component` (Core, one step above), what an **author** sees:
```rust
// arguments. Plain data (T: Form) is the form of the user; everything else:
pub struct On<T: Reach + ?Sized>;    // a line to a connection, a secret, or an ability (dyn SignHttp). No Deref, no Clone
impl<C: Connection> On<C> {
    async fn read(&self, ask: ReadOf<C>) -> Result<Answer>;                      // cannot change anything; in a verb that writes the answer is kept
    async fn send<E: Right<C::Wire>>(&self, step: Step<E>, ask: E::Ask) -> Result<Answer>;   // one write; uses the right up
    async fn look<R: Bring<Wire = C::Wire>>(&self, ask: R) -> Result<R::Answer>; // a read that another crate brings
    fn ticket / hook / keep(..);  async fn begin(&self) -> Result<Open<C>>; }    // the only ways to a Ticket, a Hook, a Kept, an Open
impl<S: Secret> On<S> { fn name(&self, field: &str) -> Json; }                   // the *name* of a secret for a body, never the secret
pub struct Step<E>;  pub struct Steps<E>;                                        // the right to write once | once per key from the data: .at(key)
pub struct Write; pub struct Again; pub struct Once;                             // after a lost answer: a person decides | send again | same key again
pub struct Hold<X>;  pub struct Kept<X>;                                         // something is open while the body goes on; the engine ends it
pub struct Among<T>; pub struct Since<M>; pub struct Now(pub u64);               // connections by name | mark or state | the clock, frozen
pub struct AnswerAt<F>; pub struct Door; pub struct Back;                        // address for a person | for a service | for a sign-in
pub struct Act<I, O>; pub struct Tools;                                          // one typed call | named calls with holes
// results: the type is the kind. T: Form | Page<T,M> | Feed<T,M> | Sleep | Question<F> | Asks<F,T> | Ticket<J> | Hook<H> | Turn<S,T> | Open<C> | Pick<P>
pub trait Ends: Form { type On: Connection; fn end(&self) -> WriteOf<Self::On>; }               // how it is ended, as data; must bear a repeat
pub trait Job: Ends { type Gives: Form; async fn check(&self, on: &On<Self::On>) -> Result<Progress<Self::Gives>>; }
pub trait Hears: Ends { type Event: Event; const PROOF: Proof; fn until(&self) -> Option<u64>; fn hear(&self, l: &Letter) -> Result<Heard<Self::Event>>; }
pub trait Event: Form { fn once(&self) -> String; }                              // two deliveries with one text are one event
pub trait Ports { const PORTS: &'static [&'static str]; type Gives: Form; fn port(self) -> (&'static str, Self::Gives); }
pub struct Upgrades;                                                             // .from(v).moved .copied .listed .set .kept .kept_set
pub struct Plugin { pub key, pub lock, pub verbs, pub things }                   // written by plugin!, compared with contract.lock
```
The same crate, what the **owner of a connection, a credential or a wire** sees:
```rust
pub trait Connection { const META; const ARGS; type Wire: Wire; fn reach(args: &mut Args) -> Result<TargetOf<Self>>; }          // from #[connection]: form and logins to an address
pub trait Credential { const META; const ARGS; type Secret: Secret; fn issue(args: Args) -> BoxFut<Result<Issued<Self::Secret>>>; } // from #[credential]
pub struct Leased<S>; pub enum Login<S, M> { Ask(String), Have(Leased<S>, M) }   // a secret and its end | go there first
pub struct Sealed;                                                               // a secret in a form; no Debug; opened only with a Pass
pub trait Secret { const OFFERS: &'static [Ability<Self>]; }                     // #[secret("aws.role", dyn SignHttp)]: what it can do for others
pub trait Ask: Form { type Answer: Form; fn good_for(&self) -> Option<u64>; }    // a request is data; how long the other side knows its key
pub trait Wire { const KEY; type Target: Target<Wire = Self>; type Client; type Read: Ask; type Write: Ask; type Keyed: Ask;    // NoKey<_>: Step<Once> does not compile
    async fn open(to: Self::Target, pass: &Pass) -> Result<Self::Client>;        // each login read here is noted; it changes: open again
    async fn read(c: &Self::Client, ask: Self::Read, pass: &Pass) -> Result<.., Miss>;
    async fn write(c: &Self::Client, ask: Put<Self>, pass: &Pass) -> Result<.., Miss>;           // Put::{Write(w), Keyed(k, key)}
    fn shut(c: &Self::Client);                                                   // a login was revoked: drop every socket now
    const OFFERS: &'static [Ability<Self::Client>] = &[]; }                      // an SSH session dials
pub trait Target { type Wire; fn place(&self) -> String; }                       // where it goes, for a person; an open write is never repeated elsewhere
pub trait Sessions: Wire { const UNDOES: bool; async fn begin(..); async fn end(s, keep: bool, ..); }
pub trait Bring: Ask { type Wire: Wire; const KEY; const CLASS: Class; async fn go(self, c: &ClientOf<Self>, key: &str, pass: &Pass) -> Result<Self::Answer, Miss>; }
pub enum Miss { NotSent(Fault), Refused(String), Gone(String), Unknown(String) } // the wire must say which
pub struct Pass;                                                                 // engine only makes it: bytes, store, show, reveal(name, host)
```
Engine only, not in the SDK: `Host` (13 functions; one per tenant, none takes a tenant), `CallCx`, `Args`, `Settled`, `Intent`, `Opening`, `Ended`, `Opened`, `Live`, `Card`, `Entry`, `Thing`. Wires live in plugins (Business and Surfaces on main), which see all this only through `nebula-sdk`: `plug-http` (`Http`, `HttpTarget`, `SignHttp`, `get`, `post`, `once_in`, `once_at`, `for_hours`, `events`, `secret_answer`), Postgres and SSH, Kafka, S3, browser.

**What the catalog says about writes before a run, and who guarantees it.** Name, number and class of every write, and the shape of every brought request, are read from the signature. rustc guarantees that a body cannot send what is not there and cannot send it twice. The author of the wire guarantees that `Read` changes nothing. The *class* (`Again` on a POST) is the author's word; nobody can check it.

**What can still be deleted:** `Question` (it is `Asks` with one line more); `Sleep` (an `Asks` that nobody is told of); `Mint` (only stops a `Turn` without `Since`); `Kind::Old` with its four types in the last PR; `Steps`, if `Step::at(key)` is allowed to make many from one, at the price of the word "once" on the card. I would delete `Question` and `Mint` now.
**What an author learns.** Every day, 5: function with attribute, plain arguments, `On`, `read`/`send`, `Step`. When needed: `Since`, the kinds, `Uses`, `Act`/`Tools`, `Upgrades`, `plugin!` with its lock, `Hold`, `Among`, `Blob`, `Login`, `#[when]`/`#[must]`, `Bring`. That is 12, two more than in round 2.
**Size:** 2,006 dense lines without plugins; the engine has 701 of them.

## 5. The way from main 0.47.0 (1b7ee9e)
All **P**; facts read in the repository. On main `Provider` and `Credential` already stand on `Component`; `Action` has its own `KEY`, `Input`, `metadata`. `ActionFactory` is sealed and is what registry, plugins and API know. By grep there are 278 `impl .. Action for ..` lines of all kinds, 15 of them in plugin crates; the rest is tests and engine.

| PR | Crates | Added / deleted | Stays green, and what rests |
|---|---|---|---|
| 1 Contract | schema, component, new macros, sdk | §4 and `contract.lock`, private in the SDK until PR 4 (canon §4.5) / nothing | all; nobody uses it |
| 2 Ledger reader | storage, storage-port, resource | columns `request` (sealed, NULL), `place`, `key_until` in `operation_ledger`; `Position::parse` learns `step/v1/{name}` / the sentence "never store it" | all. One release *before* anybody writes such rows, or an older server cannot read them |
| 3 Wires | resource, plugin-http, plugin-postgres | `Wire`, one adapter `WireProvider<C>: Provider` / two hand-written providers | tests of both plugins. `http.api` rows stay v1 and are read through `api_from`; written as v2 when next saved |
| 4 First verbs | action, engine, plugin-core, -http | `VerbFactory: ActionFactory`, `ActionHandle::Verb`, driver for `Value`; row identity without the action version / the old actions it replaces | old nodes keep their version and handle; a new version of a key is a verb (#1292 moves nodes). From here on a server can go back only as far as the release of PR 2 |
| 5 Waiting | engine, storage, api | drivers `Page`, `Sleep`, `Asks`, `Job`; the book; `decide`; verdict before traffic / nothing | old waits end under old handles |
| 6 Logins | credential, resource | `issue` behind `Credential`, `Bring`, hosts, "who looked at what", `shut` / "a credential is a leaf" in `INTEGRATION_MODEL.md` | sealed columns keep their form; one more for `left` |
| 7 Triggers | engine, storage, api, worker | `Feed`, `Hook`, renewal timer, activation number / nothing | `triggers`, `webhook_activations`: new columns; a trigger that is on stays old until switched on again |
| 8 Documents | workflow, storage, api, schema | §1.1 as `graph_v2`, closed parser, table `needs(owner, path, id)`, rules in the form / nothing | **breaks downgrade**: an older server cannot read `graph_v2`. Old versions are not rewritten, frozen plans name them |
| 9 Calls in calls | engine, api | `Turn`, `Tools`, `Act`, flows, scopes, `Kind::Old` / nothing | runs begun before end under the old driver |
| 10 End | action, resource, credential, engine | nothing / action traits, `ActionHandle`, all factories but one, `ActionResult`, positional rules of `journal.rs`, `HasCredentialSlots`, `FromWorkflowNode`, adapters | **breaks foreign plugins**; only when no open run needs an old handle |

PRs 1–7 can each be the last for a while. Two paths live side by side from 4 to 10; that is the price of a green main. The largest work is not the engine but the tests: about 260 test actions, most through one helper.

**The traits of today.** `Component`: stays as the source of key, config and metadata for old things; the card replaces it, deleted in PR 10. `Provider`: one adapter implements it (PR 3), then deleted. `Credential`: the same (PR 6). `Action`: runs as `Kind::Old` from PR 9; only stateless and control actions fit that kind (one row, a branch, a wait). Stateful, trigger and agent actions must be ported by hand or end under the old driver.

**#1227** (Action onto `Component`; open, in conflict with main, 179 files, +3,893 −2,470): **close.** It moves every action by hand onto a trait that PR 10 deletes. Worth keeping from it: ports, isolation and effect contract are said by the type and not by a value; `Kind::Old` needs exactly that, for the actions it covers.
**#1228** (one list of slots; stacked on #1227, 257 files, +4,180 −5,620): **redo, small.** Its idea is right and early: `Slot` is my `Named` with `On`. Redone on main without #1227, as a constant list on the three traits of today, it gives the first lock lines of old components and the `SLOTS` of `Kind::Old`. As it stands it cannot be merged without #1227.

## 6. The three weakest points
1. **The body runs again, and two words rest on trust.** The stored request wins over a new one and reads are kept, so a clock or a random number no longer hurts a *request*. But a body may still take another *branch* and send a second write beside a finished one. `Step<Again>` on a POST that creates makes doubles after a lost answer, and `Class::Read` on a `Bring` that writes is a write without a right. *Rust:* there are no effects in types; nothing says "this async fn is deterministic" or "this call does not write".
2. **`Bring` opens the gate for strangers, and their requests age badly.** The name of a brought request is on the card, but its fields are not in the lock and have no upgrade. A build that changed one cannot repeat an open row: it is `Held` until a person decides. A `go` that sends two requests is one row, and no reviewer sees that from the catalog. *Rust:* a wire cannot be asked "lend a client that sends once": `&Client` can be used any number of times, and there is no linear type.
3. **What the engine keeps is many small things, tested in one process.** Rows, book, marks, turns, acks, doors, activations. No test has two workers, a lease or a real transaction. All results of a fan-out stand in one row (10,000 items about 0.9 MB). While a hook is renewed, one change can come twice, because Google numbers messages per channel. The approval of a call opens its connections before the yes, to show the address.

**What stands in the way in Rust 1.100, beyond that.** A macro sees names, not types: so `Arg<_>` needs a hidden marker, or E0119 (two blanket impls across crates) returns. Attributes on parameters exist only inside a macro. Traits in constants are not callable, so `Upgrades` runs when a plugin is admitted and not in rustc. A const panic points to `plugin!`, not to the argument; the text must carry the name. `impl Future` in traits is not `dyn`, so each call costs a boxed future, and a component about 6.9 KB of release binary (838,776 bytes with none, 2,894,904 with 300; debug builds not measured).

**From others:** stored form, address-based upgrades, "who looked at what": B. Committed request, verdict before traffic: C. `Bring`, old action as a kind, writes named in a failure, unread: E. `Ends` and the book: D. `said`/`Asks`: judge 1. Translation to B's form, the proof of a letter: judge 2. `while`, the calendar plugin: the attackers. Lock file, the lent client only in `go`: new here.
