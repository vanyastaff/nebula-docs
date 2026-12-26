//! The components of the trial, as an author writes them. Five "crates" in one file; HTTP itself is in `http.rs`.
use crate::{prelude::*, world};
use std::sync::Arc;

// ═════════ plugin-core ═════════
/// Set fields
/// Builds an object
#[derive(Form)] pub struct SetFields { fields: Json }                                                            // N1
impl Component for SetFields { const KEY: &'static str = "core.set_fields"; type Gives = Json; async fn run(self, _: Cx<Self>) -> Result<Json> { Ok(self.fields) } }
#[derive(Ports)] pub enum Side { Yes(Json), No(Json) }                                                           // N7
/// If
/// Two ways
#[derive(Form)] pub struct If { test: bool, value: Json }
impl Component for If { const KEY: &'static str = "core.if"; type Gives = Pick<Side>; async fn run(self, _: Cx<Self>) -> Result<Pick<Side>> { Ok(Pick(if self.test { Side::Yes(self.value) } else { Side::No(self.value) })) } }
/// Merge
/// Lays several objects over each other
#[derive(Form)] pub struct Merge { parts: Vec<Json> }
impl Component for Merge { const KEY: &'static str = "core.merge"; type Gives = Json;
    async fn run(self, _: Cx<Self>) -> Result<Json> { Ok(Json::Obj(self.parts.into_iter().flat_map(|p| if let Json::Obj(o) = p { o } else { Default::default() }).collect())) } }
/// For each
/// Calls a step for every item, some at a time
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
/// While
/// Calls a step again with its own answer, until the answer says `done`
#[derive(Form)] pub struct While { start: Json, body: Call, at_most: i64 }
impl Component for While {
    const KEY: &'static str = "core.while"; type Gives = Turn<i64, Json>;
    async fn run(self, cx: Cx<Self>) -> Result<Turn<i64, Json>> {
        let (n, last) = cx.from().map_or((0, self.start), |mut b| (b.keep, b.answers.pop().map_or(Json::Null, |a| a.1)));
        if *last.get("done") == Json::Bool(true) { return Ok(Turn::Done(last)) } if n >= self.at_most { return Err(Fault::bad(format!("not done after {n} rounds"))) }
        Ok(Turn::Calls { keep: n + 1, wishes: vec![self.body.wish(Json::Obj(self.body.asks().into_iter().map(|k| { let v = last.get(&k).clone(); (k, v) }).collect()))] })
    }
}
#[derive(Data)] pub struct Verdict { pub yes: bool, pub why: Option<String> }                                     // N9
/// Ask a person
/// Waits for a yes or a no
#[derive(Form)] pub struct Approve { text: String }
impl Component for Approve { const KEY: &'static str = "core.approve"; type Gives = Wait<Verdict, Verdict>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Verdict, Verdict>> { Ok(Wait::done(cx.ask(self.text).answer().await?)) } }
/// Wait
/// Until a time
#[derive(Form)] pub struct WaitUntil { at: i64 }                                                                 // N8
impl Component for WaitUntil { const KEY: &'static str = "core.wait_until"; type Gives = Wait<(), ()>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<(), ()>> { cx.sleep_until(self.at).await?; Ok(Wait::done(())) } }
/// Schedule
/// Starts a run every so often
#[derive(Form)] pub struct Schedule { every_s: i64 }                                                              // N14
#[derive(Data)] pub struct Tick { pub at: i64 }
impl Event for Tick { fn id(&self) -> String { self.at.to_string() } }
impl Component for Schedule {
    const KEY: &'static str = "core.schedule"; type Gives = Polled<Tick, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<Polled<Tick, i64>> {
        let now = cx.fix("now", world::now)?; let last = now - now % self.every_s; // only the last one that was missed
        Ok(Polled::of(if cx.from().is_some_and(|m| m < last) { vec![Tick { at: last }] } else { vec![] }, last))
    }
}
#[derive(Gated)] pub struct Login { pub user: String, pub password: Secret }
/// User name and password
#[derive(Form)] pub struct BasicAuth { user: String, password: Secret }
impl Component for BasicAuth {
    const KEY: &'static str = "core.basic_auth"; type Gives = Grant<Login>; const OFFERS: &'static [Offer<Login>] = offers![dyn SignHttp2; dyn SignHttp]; // serves old and new clients
    async fn run(self, _: Cx<Self>) -> Result<Grant<Login>> { Ok(Grant { secret: Login { user: self.user, password: self.password }, until: None }) }
}
impl SignHttp for Login { fn sign(&self, h: &mut Headers) { h.push(("authorization".into(), format!("basic {}:{}", self.user, self.password.expose(h)))) } }
impl SignHttp2 for Login { fn sign(&self, r: &mut Wire<'_>) { SignHttp::sign(self, r.headers) } }
/// API key
#[derive(Form)] pub struct ApiKey { key: Secret }
impl Component for ApiKey { const KEY: &'static str = "core.api_key"; type Gives = Grant<Secret>; async fn run(self, _: Cx<Self>) -> Result<Grant<Secret>> { Ok(Grant { secret: self.key, until: None }) } }
/// Bearer token
#[derive(Form)] pub struct BearerToken { token: Secret }
impl Component for BearerToken { const KEY: &'static str = "core.bearer_token"; type Gives = Grant<Secret>; async fn run(self, _: Cx<Self>) -> Result<Grant<Secret>> { Ok(Grant { secret: self.token, until: None }) } }

// ═════════ plugin-http ═════════
/// HTTP API
/// Any HTTP API: its address and account
#[derive(Form)] pub struct Api { base_url: String, #[form(host = "base_url")] auth: Auth, #[form(tuning)] request_timeout_ms: Option<i64>, #[form(tuning)] connect_timeout_ms: Option<i64>, #[form(tuning)] max_response_bytes: Option<i64>, #[form(tuning)] user_agent: Option<String>, extra_root_certificates_pem: Option<Vec<String>> }
impl Component for Api {
    const KEY: &'static str = "http.api"; const VERSION: u32 = 2; type Gives = Open<HttpClient>;
    const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[                                                     // S5, for the eight slots of main 0.47
        Step::Move { from: "/bearer_token", to: "/auth/bearer/token" }, Step::Move { from: "/api_key", to: "/auth/key/key" }, Step::Move { from: "/basic_auth", to: "/auth/basic/login" },
        Step::Move { from: "/oauth2", to: "/auth/account/account" }, Step::Move { from: "/github", to: "/auth/account/account" }, Step::Move { from: "/google", to: "/auth/account/account" }, Step::Move { from: "/microsoft", to: "/auth/account/account" }, Step::Move { from: "/slack", to: "/auth/account/account" },
        Step::If(On::Has("/auth/key"), &[Step::Move { from: "/api_key_header", to: "/auth/key/header" }]), Step::Remove { at: "/api_key_header" }, // the header goes along only with a key
        Step::Set { at: "/auth", json: r#"{"nobody":{}}"# },
    ])];
    async fn run(self, _: Cx<Self>) -> Result<Open<HttpClient>> { Ok(Open(HttpClient::new(self.base_url, self.auth))) }
}

// ═════════ plugin-postgres ═════════
pub trait Dial: Send + Sync { fn dial(&self, host: &str) -> String; }
impl Ability for dyn Dial { type Live = dyn Dial; const KEY: &'static str = "net.dial"; const MAJOR: u32 = 1; type Before = First; const HOLDS: Holds = Holds::Passes; }
/// Whatever takes a statement: a database, or a transaction around some nodes.
pub trait Sql: Send + Sync { fn rows<'a>(&'a self, pass: &'a Pass<Looks>, sql: &'a str, with: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>>; fn change<'a>(&'a self, pass: &'a Pass<Never>, sql: &'a str, with: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>>; }
impl Ability for dyn Sql { type Live = dyn Sql; const KEY: &'static str = "sql.session"; const MAJOR: u32 = 1; type Before = First; const HOLDS: Holds = Holds::Passes; } // a read takes `Pass<Looks>`, a change `Pass<Never>`
#[derive(Data)] pub struct Select { pub sql: String, pub with: Vec<Json> }
impl Operation for Select { const KEY: &'static str = "sql.select"; type Live = dyn Sql; type Does = Looks; type Out = Vec<Json>;
    async fn send(self, db: &Self::Live, pass: &Pass<Looks>) -> Result<Answer<Vec<Json>>, Miss> { db.rows(pass, &self.sql, &self.with).await.map(Answer::of) } }
/// SQL knows no key: after a lost answer a person looks.
#[derive(Data)] pub struct Execute { pub sql: String, pub with: Vec<Json> }
impl Operation for Execute { const KEY: &'static str = "sql.execute"; type Live = dyn Sql; type Does = Never; type Out = Json;
    fn line(&self) -> String { self.sql.clone() }
    async fn send(self, db: &Self::Live, pass: &Pass<Never>) -> Result<Answer<Json>, Miss> { db.change(pass, &self.sql, &self.with).await.map(|_| Answer::raw(Json::Bool(true))) } }

/// The raw client: stands for `tokio_postgres::Client`.
pub struct Pg { at: String, user: String }
impl Pg {
    fn login(at: String, l: &Login, by: &Pass<Opening>) -> Result<Self> { let word = l.password.expose(by); world::at(&at, |s| { if s.accepts.is_empty() || s.accepts.iter().any(|a| a == word) { s.log.push(format!("login {}:{}", l.user, word)); Ok(()) } else { Err(Fault::bad("wrong password")) } })?; Ok(Self { user: format!("{}:{}", l.user, word), at }) }
    async fn say(&self, sql: &str, with: &[Json]) -> Result<Vec<Json>, Miss> { world::at(&self.at, |s| { s.log.push(format!("{} {sql} {}", self.user, Json::List(with.to_vec()))); if let Some(why) = s.refuse.get(sql) { return Err(Miss::Refused(why.clone())) } Ok(s.replies.get(sql).cloned().unwrap_or_default()) }) }
}
/// `begin read only`: the server itself refuses a change.
pub struct ReadOnly<'a>(&'a Pg);
impl OnlyLooks for Pg { type View<'a> = ReadOnly<'a>; fn view(&self) -> ReadOnly<'_> { ReadOnly(self) } }
#[derive(Gated)] pub struct Connection { pg: Gate<Pg> }
impl Connection {
    async fn rows(&self, pass: &Pass<Looks>, sql: &str, with: &[Json]) -> Result<Vec<Json>, Miss> { self.pg.view(pass).0.say(sql, with).await }
    async fn change(&self, pass: &Pass<Never>, sql: &str, with: &[Json]) -> Result<Vec<Json>, Miss> { self.pg.raw(pass).say(sql, with).await }
}
/// PostgreSQL database
/// Its address and login
#[derive(Form)] pub struct Database { host: String, login: Use<BasicAuth>, via: Option<Use<dyn Dial>> }           // R1, R3
impl Component for Database {
    const KEY: &'static str = "postgres.database"; type Gives = Pooled<Connection>; const OFFERS: &'static [Offer<Pool<Connection>>] = offers![dyn Sql];
    async fn run(self, cx: Cx<Self>) -> Result<Pooled<Connection>> { // one connection; the engine runs it again for the next one
        let at = match &self.via { Some(route) => route.now().await?.dial(&self.host), None => self.host };
        Ok(Pooled(Connection { pg: Gate::new(Pg::login(at, &*self.login.now().await?, &cx.opening())?) }))
    }
}
impl Resets<Connection> for Database { async fn reset(one: &Connection, pass: &Pass<Opening>) -> Result<(), Miss> { one.pg.raw(pass).say("discard all", &[]).await.map(drop) } }
impl Checks for Database { async fn check(live: Arc<Pool<Connection>>, pass: &Pass<Looks>) -> Result<String, Miss> { live.rows(pass, "select version()", &[]).await.map(|r| r.first().and_then(Json::str).unwrap_or("it answers").to_string()) } }
fn away(e: Fault) -> Miss { Miss::NotSent(e.to_string()) }
impl Sql for Pool<Connection> {
    fn rows<'a>(&'a self, pass: &'a Pass<Looks>, sql: &'a str, with: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>> { Box::pin(async move { self.lease().await.map_err(away)?.rows(pass, sql, with).await }) }
    fn change<'a>(&'a self, pass: &'a Pass<Never>, sql: &'a str, with: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>> { Box::pin(async move { self.lease().await.map_err(away)?.change(pass, sql, with).await }) }
}
/// Query PostgreSQL
/// Reads rows with one SQL statement
#[derive(Form)] pub struct Query { db: Use<dyn Sql>, sql: String, parameters: Vec<Json> }                          // N2
#[derive(Data)] pub struct Table { pub rows: Vec<Json> }
impl Component for Query {
    const KEY: &'static str = "postgres.query"; const VERSION: u32 = 2; type Gives = Table;
    const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Move { from: "/database", to: "/db" }, Step::Move { from: "/statement", to: "/sql" }])];
    async fn run(self, cx: Cx<Self>) -> Result<Table> { Ok(Table { rows: cx.look(&self.db, Select { sql: self.sql, with: self.parameters }).await? }) }
}
#[derive(Form)] pub struct InDatabase { db: Use<dyn Sql>, schema: Option<String> }                                // S6
pub struct Tables;
impl Options for Tables {
    const KEY: &'static str = "postgres.tables"; type Reads = InDatabase;
    async fn load(r: InDatabase, cx: &Ops<InDatabase>) -> Result<Vec<String>> { let sql = format!("tables of {}", r.schema.as_deref().unwrap_or("public")); Ok(cx.look(&r.db, Select { sql, with: vec![] }).await?.iter().filter_map(|t| t.str().map(str::to_string)).collect()) }
}
#[derive(Form)] pub struct TableRef { db: Use<dyn Sql>, schema: Option<String>, #[form(options = Tables)] table: String }
/// Copy rows
/// Copies a table into many databases
#[derive(Form)] pub struct CopyRows { from: TableRef, to: Rows<TableRef>, execute: May<Execute> }                       // S13, S2
impl Component for CopyRows {
    const KEY: &'static str = "postgres.copy_rows"; const VERSION: u32 = 2; type Gives = Vec<String>;
    const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Move { from: "/to/*/database", to: "/to/*/db" }, Step::Move { from: "/source_db", to: "/from/db" }])];
    async fn run(self, cx: Cx<Self>) -> Result<Vec<String>> {
        let n = cx.look(&self.from.db, Select { sql: format!("select * from {}", self.from.table), with: vec![] }).await?.len(); let mut done = vec![];
        for row in &self.to.rows { cx.send_each(&self.execute, &row.name, &row.is.db, &Execute { sql: format!("insert {n} into {}", row.is.table), with: vec![] }).await?; done.push(row.name.clone()); }
        Ok(done)
    }
}
#[derive(Gated)] pub struct Tx { conn: Connection }                                                              // N18
/// Transaction
/// All nodes inside commit together
#[derive(Form)] pub struct Transaction { host: String, login: Use<BasicAuth> }
impl Component for Transaction {
    const KEY: &'static str = "postgres.transaction"; type Gives = Scope<Tx>; const OFFERS: &'static [Offer<Tx>] = offers![dyn Sql];
    async fn run(self, cx: Cx<Self>) -> Result<Scope<Tx>> { let pg = Gate::new(Pg::login(self.host, &*self.login.now().await?, &cx.opening())?); pg.raw(&cx.opening()).say("begin", &[]).await?; Ok(Scope(Tx { conn: Connection { pg } })) }
}
impl Ends<Tx> for Transaction { async fn close(tx: Arc<Tx>, good: bool, pass: &Pass<Opening>) -> Result<()> { Ok(tx.conn.pg.raw(pass).say(if good { "commit" } else { "rollback" }, &[]).await.map(drop)?) } }
impl Sql for Tx { // the same calls; the engine knows that they stand in a scope, and keeps no row
    fn rows<'a>(&'a self, pass: &'a Pass<Looks>, sql: &'a str, with: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>> { Box::pin(self.conn.rows(pass, sql, with)) }
    fn change<'a>(&'a self, pass: &'a Pass<Never>, sql: &'a str, with: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>> { Box::pin(self.conn.change(pass, sql, with)) }
}
/// SSH tunnel
#[derive(Form)] pub struct Tunnel { jump: String, login: Use<BasicAuth> }                                         // R3
#[derive(Gated)] pub struct Route { via: String }
impl Dial for Route { fn dial(&self, host: &str) -> String { format!("{host} via {}", self.via) } }
impl Component for Tunnel {
    const KEY: &'static str = "ssh.tunnel"; type Gives = Open<Route>; const OFFERS: &'static [Offer<Route>] = offers![dyn Dial];
    async fn run(self, _: Cx<Self>) -> Result<Open<Route>> { let l = self.login.now().await?; Ok(Open(Route { via: format!("{}@{}", l.user, self.jump) })) }
}

// ═════════ plugin-services ═════════
#[derive(Data)] pub struct Charged { pub id: Option<String> }
/// Charge a card
/// Takes money once
#[derive(Form, Write)] #[http(POST "/charges", keyed, gives = Charged)]
pub struct Charge { #[on] api: Use<Api>, card: String, cents: i64 }                                              // N3
impl Component for Charge { const KEY: &'static str = "stripe.charge"; type Gives = Charged; async fn run(self, cx: Cx<Self>) -> Result<Charged> { cx.send_form(self).await } }
#[derive(Data)] pub struct Made { pub id: String }
#[derive(Write)] #[http(POST "/jobs", keyed, gives = Made)] pub struct Submit { #[body] jar: String }
#[derive(Write)] #[http(DELETE "/jobs/{id}", same)] pub struct Kill { id: String }
#[derive(Data)] pub struct State { state: Option<String>, result: Option<String> }
/// Run a Spark job
#[derive(Form)] pub struct SparkJob { spark: Use<Api>, jar: String, submit: May<Submit>, kill: May<Kill> }                        // N6
impl Component for SparkJob {
    const KEY: &'static str = "spark.run_job"; type Gives = Started<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Started<String>> {
        let id = cx.send(self.submit, &self.spark, &Submit { jar: self.jar }).await?.id;
        Ok(Started { end: cx.later(&self.kill, &self.spark, &Kill { id: id.clone() })?, ticket: id })
    }
}
impl Job for SparkJob {
    type Ticket = String; type Out = String;
    async fn look(self, id: &String, cx: &Ops<Self>) -> Result<Look<String>> {
        let s: State = cx.look(&self.spark, Get::to("/jobs/{}").at(&id)).await?;
        Ok(match s.state.as_deref() { Some("done") => Look::Done(s.result.unwrap_or_default()), Some("failed") => Look::Failed("the job failed".into()), _ => Look::Running { again_in_s: 30 } })
    }
}
#[derive(Data)] pub struct Mail { pub id: String, pub subject: String }                                           // N15
impl Event for Mail { fn id(&self) -> String { self.id.clone() } }
#[derive(Data)] pub struct History { pub mails: Vec<Mail>, pub id: i64 }
/// New mail
/// Starts a run for each new message
#[derive(Form)] pub struct NewMail { gmail: Use<Api>, label: Option<String> }
impl Component for NewMail {
    const KEY: &'static str = "gmail.new_mail"; type Gives = Polled<Mail, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<Polled<Mail, i64>> {
        let h: History = cx.look(&self.gmail, Get::to("/history").query("label", self.label.unwrap_or("INBOX".into())).query("since", cx.from().unwrap_or(0))).await?;
        Ok(Polled::of(h.mails, h.id))
    }
}
#[derive(Write)] #[http(POST "/repos/{+repo}/hooks", never, gives = Made)] pub struct AddHook { repo: String, url: String, secret: Secret }
#[derive(Write)] #[http(DELETE "/repos/{+repo}/hooks/{id}", same)] pub struct RemoveHook { repo: String, id: String }
#[derive(Data)] pub struct Push { pub id: String, pub branch: String }
impl Event for Push { fn id(&self) -> String { self.id.clone() } }
/// Push
/// Starts a run for each push
#[derive(Form)] pub struct GithubPush { github: Use<Api>, repo: String, add_hook: May<AddHook>, remove_hook: May<RemoveHook> }             // N16
impl Component for GithubPush {
    const KEY: &'static str = "github.push"; type Gives = Webhook<String>;
    async fn run(self, cx: Cx<Self>) -> Result<Webhook<String>> {
        let Address { url, secret } = cx.from(); let sub = cx.send(self.add_hook, &self.github, &AddHook { repo: self.repo.clone(), url, secret }).await?.id;
        let end = cx.later(&self.remove_hook, &self.github, &RemoveHook { repo: self.repo, id: sub.clone() })?; Ok(Webhook::to(sub, end))
    }
}
impl Hook for GithubPush {
    const PROOF: Proof = Proof::hmac("x-hub-signature-256"); type Sub = String; type Event = Push;
    async fn accept(self, _: &String, letter: Letter, _: &Ops<Self>) -> Result<Heard<Push>> {
        Ok(match letter.header("x-github-event") { "ping" => Heard::Reply("pong".into()), "push" => Heard::Events(vec![letter.read()?]), _ => Heard::Nothing })
    }
}
#[derive(Write)] #[http(POST "/questions", keyed)] pub struct Question { question: String, answer_to: String }
/// Ask a service and wait
/// Gives an address out and waits for the answer
#[derive(Form)] pub struct AskOutside { api: Use<Api>, question: String, question_: May<Question> }                      // N10
impl Component for AskOutside {
    const KEY: &'static str = "http.ask_and_wait"; type Gives = Wait<Verdict, Verdict>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Verdict, Verdict>> { cx.send(self.question_, &self.api, &Question { question: self.question, answer_to: cx.address().url }).await?; Ok(Wait::done(cx.callback().answer().await?)) }
}
#[derive(Write)] #[http(POST "/uploads", keyed, gives = Made)] pub struct StartUpload {}
#[derive(Write)] #[http(PUT "/uploads/{id}/{n}", same)] pub struct PutPart { id: String, n: i64, #[body] data: Json }
#[derive(Write)] #[http(POST "/uploads/{id}/complete", keyed)] pub struct Complete { id: String, #[body] parts: i64 }
#[derive(Write)] #[http(DELETE "/uploads/{id}", same)] pub struct Abort { id: String }
#[derive(Data)] pub struct Part { data: Json, last: bool }
/// Upload a file
/// In parts
#[derive(Form)] pub struct Upload { store: Use<Api>, file: String, start_upload: May<StartUpload>, put_part: May<PutPart>, complete: May<Complete>, abort: May<Abort> } // several writes, one open thing
impl Component for Upload {
    const KEY: &'static str = "store.upload"; type Gives = i64;
    async fn run(self, cx: Cx<Self>) -> Result<i64> {
        let id = cx.send(self.start_upload, &self.store, &StartUpload {}).await?.id; cx.hold(cx.later(&self.abort, &self.store, &Abort { id: id.clone() })?); let mut n = 0;
        loop { let part: Part = cx.look(&self.store, Get::to("/files/{}").at(&self.file).query("part", n)).await?;
            cx.send_each(&self.put_part, n, &self.store, &PutPart { id: id.clone(), n, data: part.data }).await?; n += 1;
            if part.last { cx.send(self.complete, &self.store, &Complete { id, parts: n }).await?; return Ok(n) } }
    }
}
#[derive(Write)] #[http(PUT "/topics/{topic}/ack", same)] pub struct Ack { topic: String, #[body] mark: i64 }
#[derive(Data)] pub struct Message { pub offset: i64, pub text: String }                                          // N17
impl Event for Message { fn id(&self) -> String { self.offset.to_string() } }
/// New messages
/// Starts a run for each message of a topic
#[derive(Form)] pub struct Topic { log: Use<Api>, topic: String, ack: May<Ack> }
impl Component for Topic {
    const KEY: &'static str = "log.messages"; type Gives = Polled<Message, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<Polled<Message, i64>> { let from = cx.from().unwrap_or(0);
        let events: Vec<Message> = cx.look(&self.log, Get::to("/topics/{}").at(&self.topic).query("after", from)).await?; let mark = events.last().map_or(from, |m| m.offset);
        let ack = if events.is_empty() { Later::nothing() } else { cx.later(&self.ack, &self.log, &Ack { topic: self.topic, mark })? }; Ok(Polled::of(events, mark).ack(ack)) }
}
const GITHUB: OAuth2 = OAuth2 { authorize: "https://gh.test/login/oauth/authorize", token: "https://gh.test/login/oauth/access_token", scope: "repo" };
/// GitHub account
#[derive(Form)] pub struct GithubAccount { app: String, app_secret: Secret, token_request: May<TokenRequest> }                // C1
impl Component for GithubAccount { const KEY: &'static str = "github.oauth2"; type Gives = Consented<Bearer>; const OFFERS: &'static [Offer<Bearer>] = offers![dyn SignHttp, only "api.github.com", only "gh.test"];
    async fn run(self, cx: Cx<Self>) -> Result<Consented<Bearer>> { Ok(cx.from().bearer()) } }
impl Consent for GithubAccount { type Tokens = OAuthTokens;
    fn page(&self, back_to: &str) -> String { GITHUB.page(&self.app, back_to) }
    async fn trade(self, code: Secret, back_to: &str, cx: &Ops<Self>) -> Result<OAuthTokens> { GITHUB.trade(self.token_request, &self.app, &self.app_secret, code, back_to, cx).await }
    async fn renew(self, old: OAuthTokens, cx: &Ops<Self>) -> Result<OAuthTokens> { GITHUB.renew(self.token_request, &self.app, &self.app_secret, old, cx).await } }
#[derive(Data)] pub struct Envelope { pub to: String }                                                            // N5
#[derive(Write)] #[http(POST "/send", keyed)] pub struct Post { #[body] to: String }
/// Send mails
#[derive(Form)] pub struct SendMails { smtp: Use<Api>, mails: Vec<Envelope>, post: May<Post> }
impl Component for SendMails { const KEY: &'static str = "mail.send_many"; type Gives = Batch<Envelope>; async fn run(self, _: Cx<Self>) -> Result<Batch<Envelope>> { Ok(Batch { items: self.mails, at_once: 10 }) } }
impl PerItem for SendMails {
    type Item = Envelope; type Out = String;
    async fn one(self, m: Envelope, cx: &Ops<Self>) -> Result<String> { if !m.to.contains('@') { return Err(Fault::bad(format!("{} is no address", m.to))) } cx.send(self.post, &self.smtp, &Post { to: m.to.clone() }).await?; Ok(m.to) }
}
#[derive(Data)] pub struct IssuePage { items: Vec<Json>, next: Option<i64> }
/// List issues
/// All pages
#[derive(Form)] pub struct Issues { github: Use<Api>, repo: String }                                              // N4
impl Component for Issues { const KEY: &'static str = "github.issues"; type Gives = Page<Json, i64>;
    async fn run(self, cx: Cx<Self>) -> Result<Page<Json, i64>> { let p: IssuePage = cx.look(&self.github, Get::to("/repos/{+}/issues").at(&self.repo).query("page", cx.from().unwrap_or(1))).await?; Ok(Page { items: p.items, next: p.next }) } }
#[derive(Gated, Clone)] pub struct AwsKeys { pub id: String }                                                     // C2
pub trait Aws: Send + Sync { fn keys(&self) -> AwsKeys; }
impl Ability for dyn Aws { type Live = dyn Aws; const KEY: &'static str = "aws.keys"; const MAJOR: u32 = 1; type Before = First; const HOLDS: Holds = Holds::Login; }
impl Aws for AwsKeys { fn keys(&self) -> AwsKeys { self.clone() } }
/// AWS access key
#[derive(Form)] pub struct AwsRoot { id: String }
impl Component for AwsRoot { const KEY: &'static str = "aws.access_key"; type Gives = Grant<AwsKeys>; const OFFERS: &'static [Offer<AwsKeys>] = offers![dyn Aws]; async fn run(self, _: Cx<Self>) -> Result<Grant<AwsKeys>> { Ok(Grant { secret: AwsKeys { id: self.id }, until: None }) } }
/// AWS role
#[derive(Form)] pub struct AssumeRole { base: Use<dyn Aws>, role: String }
impl Component for AssumeRole {
    const KEY: &'static str = "aws.assume_role"; type Gives = Grant<AwsKeys>; const OFFERS: &'static [Offer<AwsKeys>] = offers![dyn Aws]; // so roles chain
    async fn run(self, _: Cx<Self>) -> Result<Grant<AwsKeys>> { let base = self.base.now().await?.keys(); Ok(Grant { secret: AwsKeys { id: format!("{} as {}", base.id, self.role) }, until: Some(3600) }) }
}

// ═════════ plugin-ai ═════════
/// `Str`: an answer. A list of `{tool, args}`: calls.
pub trait Chat: Send + Sync { fn chat<'a>(&'a self, pass: &'a Pass<Claims>, log: &'a [String], tools: &'a [Card]) -> Fut<'a, Result<Json, Miss>>; }
impl Ability for dyn Chat { type Live = dyn Chat; const KEY: &'static str = "ai.chat"; const MAJOR: u32 = 1; type Before = First; const HOLDS: Holds = Holds::Passes; }
#[derive(Data)] pub struct AskModel { pub log: Vec<String>, pub tools: Vec<Card> }
impl Operation for AskModel { const KEY: &'static str = "ai.ask"; type Live = dyn Chat; type Does = Claims; type Out = Json;
    async fn send(self, m: &Self::Live, pass: &Pass<Claims>) -> Result<Answer<Json>, Miss> { m.chat(pass, &self.log, &self.tools).await.map(Answer::raw) } }
/// Agent
/// Works with tools until it has an answer
#[derive(Form)] pub struct Agent { model: Use<dyn Chat>, goal: String, tools: Rows<Tool>, ask_model: May<AskModel> }      // N13
impl Component for Agent {
    const KEY: &'static str = "ai.agent"; type Gives = Turn<Vec<String>, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Turn<Vec<String>, String>> {
        let mut log = match cx.from() { None => vec![self.goal.clone()], Some(b) => { let mut l = b.keep; l.extend(b.answers.iter().map(|(t, a)| format!("{t}: {a}"))); l } };
        Ok(match cx.send(self.ask_model, &self.model, &AskModel { log: log.clone(), tools: self.tools.cards() }).await? {
            Json::Str(t) => Turn::Done(t),
            calls => { log.push(format!("{} calls", calls.list().len())); Turn::Calls { keep: log, wishes: calls.list().iter().map(|c| self.tools.wish(c.get("tool").str().unwrap_or(""), c.get("args").clone())).collect::<Result<_>>()? } }
        })
    }
}
#[derive(Data)] pub struct Chunk { text: String, last: bool }
/// Write a text
/// Shows the words while they come
#[derive(Form)] pub struct WriteText { api: Use<Api>, prompt: String }                                            // N12
impl Component for WriteText { const KEY: &'static str = "ai.write"; type Gives = Streamed<String, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Streamed<String, String>> { let mut all = String::new(); for n in 0.. {
        let c: Chunk = cx.look(&self.api, Get::to("/words").query("of", self.prompt.clone()).query("n", n)).await?; cx.from().say(&c.text); all += &c.text; if c.last { break } } Ok(Streamed::done(all)) } }
/// Script
/// A model that says what the test wrote down
#[derive(Form)] pub struct Scripted { host: String }
#[derive(Gated)] pub struct Script { net: Gate<String> }
impl Chat for Script { fn chat<'a>(&'a self, pass: &'a Pass<Claims>, log: &'a [String], tools: &'a [Card]) -> Fut<'a, Result<Json, Miss>> { Box::pin(async move {
    let saw = format!("saw {} | {}", log.join(" / "), tools.iter().map(|c| format!("{}({})", c.name, c.asks.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(" "));
    world::at(self.net.raw(pass), |s| { s.log.push(saw); s.replies.get_mut("chat").filter(|r| !r.is_empty()).map(|r| r.remove(0)).ok_or(Miss::Refused("silent".into())) }) }) } }
impl Component for Scripted { const KEY: &'static str = "test.model"; type Gives = Open<Script>; const OFFERS: &'static [Offer<Script>] = offers![dyn Chat]; async fn run(self, _: Cx<Self>) -> Result<Open<Script>> { Ok(Open(Script { net: Gate::new(self.host) })) } }

// ═════════ a third party: knows http.sign@1 and nothing else ═════════
/// Acme
#[derive(Form)] pub struct AcmeLogin { key: Secret }                                                              // S3
#[derive(Gated)] pub struct AcmeKey { key: Secret }
impl SignHttp for AcmeKey { fn sign(&self, h: &mut Headers) { h.push(("x-acme".into(), self.key.expose(h).into())) } }
impl Component for AcmeLogin { const KEY: &'static str = "acme.login"; type Gives = Grant<AcmeKey>; const OFFERS: &'static [Offer<AcmeKey>] = offers![dyn SignHttp, only "api.acme.io", only "shop.test"];
    async fn run(self, _: Cx<Self>) -> Result<Grant<AcmeKey>> { Ok(Grant { secret: AcmeKey { key: self.key }, until: None }) } }

pub const CATALOG: &[ComponentDefinition] = &[entry::<SetFields>(), entry::<If>(), entry::<Merge>(), entry::<While>(), entry::<Approve>(), entry::<BasicAuth>(), entry::<ApiKey>(), entry::<BearerToken>(), entry::<GithubAccount>(), entry::<WaitUntil>(), entry::<ForEach>(), entry::<Schedule>(), entry::<AskOutside>(), entry::<Upload>(), entry::<Topic>(), entry::<Api>(), entries![Database][0], entry::<Query>(), entry::<CopyRows>(), entry::<Transaction>(), entry::<Tunnel>(),
    entry::<Charge>(), entry::<SparkJob>(), entry::<NewMail>(), entry::<GithubPush>(), entry::<SendMails>(), entry::<Issues>(), entry::<AwsRoot>(), entry::<AssumeRole>(), entry::<Agent>(), entry::<WriteText>(), entry::<Scripted>(), entry::<AcmeLogin>()];
