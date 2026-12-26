//! One small component per hard row of the trial.
use plugin_postgres::{Dial, Execute, Postgres};
use sdk::*;
use std::sync::Arc;
form! { pub struct Host { host: String } }
/// Some remote service; the demo operations go to it.
#[component(Resource, key = "demo.service", name = "Service", about = "demo", config = Host)] pub struct Service;
impl Resource for Service { type Live = String; async fn open(c: &Host, _: &(), _: &Inside) -> Result<String, Fault> { Ok(c.host.clone()) } }
/// `node "Name"`: this request is also a node. (The macro only saves room here; `Charge` below is written out.)
macro_rules! op { ($n:ident { $($f:ident : $t:ty),* } -> $o:ty, $k:literal, $d:ident $via:ident, |$me:ident, $cx:ident| $line:expr $(, node $name:literal)?) => {
    form! { $(#[component(Operation, on = Service, name = $name, about = "demo")])? pub struct $n { $($f: $t),* } }
    impl Operation<Service> for $n { type Does = does::$d; type Output = $o; const KEY: &'static str = $k;
        async fn send(&self, host: &String, $cx: &Inside<does::$d>) -> Result<Json, Miss> { let $me = self; net::$via($cx, host, $line) } } } }
// N3
form! { #[component(Operation, on = Service, name = "Charge a card", about = "Once per order")] pub struct Charge { order: i64, cents: i64 } }
impl Operation<Service> for Charge {
    type Does = does::Idempotent; type Output = String; const KEY: &'static str = "demo.charge";
    fn once_key(&self) -> Option<String> { Some(format!("order-{}", self.order)) }
    async fn send(&self, host: &String, cx: &Inside<does::Idempotent>) -> Result<Json, Miss> { net::call(cx, host, format!("charge {} key={}", self.cents, cx.once())) }
}
op!(Wire { cents: i64 } -> String, "demo.wire", Write call, |w, cx| format!("wire {}", w.cents), node "Wire money");
op!(Submit { jar: String } -> String, "submit", Idempotent call, |s, cx| format!("submit {} key={}", s.jar, cx.once()));
op!(Status { job: String } -> String, "status", Read look, |s, cx| format!("status {}", s.job));
op!(Kill { job: String } -> (), "kill", Idempotent call, |s, cx| format!("kill {}", s.job));
op!(SendMail { to: String } -> String, "demo.mail", Idempotent call, |m, cx| format!("mail {} key={}", m.to, cx.once()), node "Send a mail");
op!(Since { after: Option<i64> } -> String, "list", Read look, |s, cx| format!("since {:?}", s.after));
op!(HookOn { url: String, repo: String } -> String, "hook.on", Idempotent call, |h, cx| format!("hook on {} {} key={}", h.repo, h.url, cx.once()));
op!(HookOff { id: String } -> (), "hook.off", Idempotent call, |h, cx| format!("hook off {}", h.id));

form! { pub struct SetForm { item: Json, set: Vec<Field> } } form! { pub struct Field { name: String, value: Json } }                                     // N1
#[component(Call, key = "demo.set", name = "Set fields", about = "Sets fields", config = SetForm)] pub struct SetFields;
impl Call for SetFields { type Output = Json; async fn run(f: SetForm, _: &(), _: &Cx) -> Result<Json, Fault> { let mut item = f.item; for x in f.set { item.set(&format!("/{}", x.name), x.value); } Ok(item) } }
#[component(Call, key = "demo.twice", name = "Two mails", about = "A mistake", config = SendMail, needs = Only<Service>)] pub struct Twice;
impl Call for Twice { type Output = (); async fn run(f: SendMail, n: &Only<Service>, _: &Cx) -> Result<(), Fault> { n.on.run(f.clone()).await?; n.on.run(f).await.map(drop) } }
#[component(Paged, key = "demo.issues", name = "List issues", about = "demo", config = Many2, needs = Only<Service>)] pub struct ListIssues;              // N4
form! { pub struct Many2 { pages: i64 } }
impl Paged for ListIssues { type Item = String; type Cursor = i64;
    async fn page(f: &Many2, n: &Only<Service>, from: Option<i64>, _: &Cx) -> Result<Page<String, i64>, Fault> { let at = from.unwrap_or(1); let a = n.on.run(Since { after: Some(at) }).await?; Ok(Page { items: vec![a], next: (at < f.pages).then_some(at + 1) }) } }

form! { pub struct Mails { to: Vec<String> } }                                                                                                             // N5
#[component(Batch, key = "demo.mails", name = "Send mails", about = "demo", config = Mails, needs = Only<Service>)] pub struct SendMails;
impl Batch for SendMails { type One = SendMail; fn items(f: &Mails) -> Vec<(String, SendMail)> { f.to.iter().map(|to| (to.clone(), SendMail { to: to.clone() })).collect() } }
#[component(Batch, key = "demo.wires", name = "Wire many", about = "demo", config = Amounts, needs = Only<Service>)] pub struct WireMany; form! { pub struct Amounts { cents: Vec<i64> } }
impl Batch for WireMany { type One = Wire; fn items(f: &Amounts) -> Vec<(String, Wire)> { f.cents.iter().map(|c| (c.to_string(), Wire { cents: *c })).collect() } }

#[component(Job, key = "demo.spark", name = "Spark job", about = "demo", config = Submit, needs = Only<Service>)] pub struct Spark;                       // N6
impl Job for Spark { type Ticket = String; type Output = String;
    async fn submit(f: Submit, n: &Only<Service>, _: &Cx) -> Result<String, Fault> { n.on.run(f).await }
    async fn poll(job: &String, n: &Only<Service>, _: &Cx) -> Result<Progress<String, String>, Fault> { Ok(match n.on.run(Status { job: job.clone() }).await?.as_str() { "running" => Progress::Running { again_in: 30 }, "failed" => Progress::Failed("the job failed".into()), done => Progress::Done(done.into()) }) }
    async fn cancel(job: &String, n: &Only<Service>) -> Result<(), Fault> { n.on.run(Kill { job: job.clone() }).await } }
// Two kinds at once: many jobs, a question per item, a batch of batches. No new trait.
form! { pub struct Jars { jars: Vec<String>, at_once: i64 } }
#[component(Batch, key = "demo.spark_many", name = "Spark jobs", about = "demo", config = Jars, needs = Only<Service>)] pub struct SparkMany;
impl Batch for SparkMany { type One = Spark;
    fn items(f: &Jars) -> Vec<(String, Submit)> { f.jars.iter().map(|j| (j.clone(), Submit { jar: j.clone() })).collect() }
    fn at_once(f: &Jars) -> usize { usize::try_from(f.at_once).unwrap_or(1) } }
form! { pub struct AskMany { who: Vec<String>, text: String } }
#[component(Batch, key = "demo.ask_many", name = "Ask many", about = "demo", config = AskMany)] pub struct Poll3;
impl Batch for Poll3 { type One = Approval; fn items(f: &AskMany) -> Vec<(String, Question)> { f.who.iter().map(|w| (w.clone(), Question { who: w.clone(), text: f.text.clone() })).collect() } }
form! { pub struct Lists { lists: std::collections::BTreeMap<String, Mails> } }
#[component(Batch, key = "demo.mail_lists", name = "Mail lists", about = "demo", config = Lists, needs = Only<Service>)] pub struct MailLists;
impl Batch for MailLists { type One = SendMails; fn items(f: &Lists) -> Vec<(String, Mails)> { f.lists.clone().into_iter().collect() } fn at_once(_: &Lists) -> usize { 1 } }
// A call in several writes with an undo: a job whose look does the next part.
op!(Open { file: String } -> String, "up.open", Idempotent call, |o, cx| format!("open {}", o.file)); op!(Part { id: String, n: i64 } -> (), "up.part", Idempotent call, |p, cx| format!("part {} {}", p.id, p.n)); op!(Close { id: String } -> String, "up.close", Idempotent call, |c, cx| format!("close {}", c.id)); op!(Abort { id: String } -> (), "up.abort", Idempotent call, |a, cx| format!("abort {}", a.id));
form! { pub struct File { file: String, parts: i64 } } form! { pub struct Sent { id: String, part: i64, of: i64 } }
#[component(Job, key = "demo.upload", name = "Upload", about = "demo", config = File, needs = Only<Service>)] pub struct Upload;
impl Job for Upload { type Ticket = Sent; type Output = String;
    async fn submit(f: File, n: &Only<Service>, _: &Cx) -> Result<Sent, Fault> { Ok(Sent { id: n.on.run(Open { file: f.file }).await?, part: 0, of: f.parts }) }
    async fn poll(t: &Sent, n: &Only<Service>, _: &Cx) -> Result<Progress<Sent, String>, Fault> {
        if t.part == t.of { return Ok(Progress::Done(n.on.run(Close { id: t.id.clone() }).await?)) }
        n.on.run(Part { id: t.id.clone(), n: t.part }).await?; Ok(Progress::Moved(Sent { part: t.part + 1, ..t.clone() })) }
    async fn cancel(t: &Sent, n: &Only<Service>) -> Result<(), Fault> { n.on.run(Abort { id: t.id.clone() }).await } }

ports! { pub enum Side { Yes = "true", No = "false" } } form! { pub struct Test { value: i64, over: i64 } }                                                  // N7
#[component(Choose, key = "demo.if", name = "If", about = "demo", config = Test)] pub struct If;
impl Choose for If { type Port = Side; fn choose(t: Test) -> Result<Vec<(Side, Json)>, Fault> { Ok(vec![(if t.value > t.over { Side::Yes } else { Side::No }, json!(t.value))]) } }
form! { pub struct Each { items: Vec<Json>, at_once: i64 } }
#[component(Repeat, key = "demo.for_each", name = "For each", about = "demo", config = Each)] pub struct ForEach;
impl Repeat for ForEach { type State = (); type Output = Vec<Fate>;
    fn round(f: Each, s: Option<()>, last: Vec<Fate>) -> Result<Round<(), Vec<Fate>>, Fault> { Ok(match s { None => Round::Body { state: (), items: f.items, at_once: usize::try_from(f.at_once).unwrap_or(1) }, Some(()) => Round::End(last) }) } }

form! { pub struct Question { who: String, text: String } } form! { pub struct Decision { yes: bool, note: Option<String> } }                                // N9
#[component(Wait, key = "demo.approval", name = "Approval", about = "demo", config = Question)] pub struct Approval;
impl Wait for Approval { type Event = Decision; type Output = Decision;
    async fn ask(q: &Question, _: &(), _: &Cx) -> Result<Asked<Decision>, Fault> { Ok(Asked::Wait(Until::Answer { who: q.who.clone(), title: q.text.clone() })) }
    async fn woke(_: Question, _: &(), how: Woken<Decision>, _: &Cx) -> Result<Decision, Fault> { match how { Woken::Event(d) => Ok(d), Woken::TimedOut => Ok(Decision { yes: false, note: Some("nobody answered".into()) }) } } }
/// A call that sometimes must wait: the bank asks the holder, or it does not.
#[component(Wait, key = "demo.secure_charge", name = "Charge, 3-D Secure", about = "demo", config = Charge, needs = Only<Service>)] pub struct SecureCharge;
impl Wait for SecureCharge { type Event = Decision; type Output = String;
    async fn ask(f: &Charge, n: &Only<Service>, _: &Cx) -> Result<Asked<String>, Fault> { let said = n.on.run(f.clone()).await?; Ok(if said == "ask the holder" { Asked::Wait(Until::Post) } else { Asked::Done(said) }) }
    async fn woke(_: Charge, _: &Only<Service>, how: Woken<Decision>, _: &Cx) -> Result<String, Fault> { match how { Woken::Event(d) if d.yes => Ok("paid".into()), _ => bad("the holder said no") } } }

// C1. OAuth2: the person agrees once, the engine renews.
form! { pub struct App { client_id: String, client_secret: String, scopes: Vec<String> } } form! { pub struct Tokens { access: String, refresh: String, until: i64 } }
#[component(Credential, key = "github.oauth2", name = "GitHub sign-in", about = "Acts for a person", config = App)] pub struct Github; pub struct Access(String);
impl HttpAuth for Access { fn sign(&self, _: &Signing<'_>, h: &mut Vec<(String, String)>) { h.push(("authorization".into(), format!("bearer {}", self.0))) } }
fn tokens(line: String) -> Result<Tokens, Miss> { let said = net::wire("github.com", line)?; let w: Vec<&str> = said.text().unwrap_or_default().split(' ').collect();
    if let [access, refresh] = w[..] { Ok(Tokens { access: access.into(), refresh: refresh.into(), until: 100 }) } else { Err(Miss::Unknown("no tokens in the answer".into())) } }
impl Credential for Github { type Live = Access; type State = Tokens;
    async fn obtain(_: &App, _: &()) -> Result<Tokens, Fault> { bad("a person signs in first") }
    fn live(t: &Tokens) -> Access { Access(t.access.clone()) }
    fn gives() -> Gives<Access> { Gives::none().ability::<dyn HttpAuth>(|live| live) } }
impl SignIn for Github {
    fn ask(a: &App, back: &Back) -> String { format!("https://github.com/login/oauth/authorize?client_id={}&scope={}&redirect_uri={}&state={}", a.client_id, a.scopes.join("+"), back.url, back.state) }
    async fn agreed(a: &App, _: &(), back: &Back, code: &str) -> Result<Tokens, Miss> { tokens(format!("code {code} for {} back={}", a.client_id, back.url)) }
    async fn renew(a: &App, _: &(), old: &Tokens) -> Result<Tokens, Miss> { tokens(format!("refresh {} for {}", old.refresh, a.client_id)) }
    fn until(t: &Tokens) -> Option<i64> { Some(t.until) } }

/// Any chat model. An ability whose calls are journaled like any other.
pub trait Chat: Send + Sync { fn host(&self) -> &str; }
resource_ability!(dyn Chat = "ai.chat@1");
form! { pub struct Prompt { text: String } }
impl Operation<dyn Chat> for Prompt { type Does = does::RecordedRead; type Output = String; const KEY: &'static str = "chat";
    async fn send(&self, m: &(dyn Chat + 'static), cx: &Inside<does::RecordedRead>) -> Result<Json, Miss> { let said = net::look(cx, m.host(), self.text.clone())?; for w in said.text().unwrap_or_default().split(' ') { cx.piece(w) } Ok(said) } }
#[component(Resource, key = "demo.model", name = "A model", about = "demo", config = Host)] pub struct Model; pub struct Client(String); impl Chat for Client { fn host(&self) -> &str { &self.0 } }
impl Resource for Model { type Live = Client; async fn open(c: &Host, _: &(), _: &Inside) -> Result<Client, Fault> { Ok(Client(c.host.clone())) } fn gives() -> Gives<Client> { Gives::none().ability::<dyn Chat>(|live| live) } }
form! { pub struct Goal { goal: String } } form! { pub struct Talk { lines: Vec<String> } }
needs! { pub struct Brain { model: On<dyn Chat> } }
#[component(Agent, key = "demo.agent", name = "Agent", about = "demo", config = Goal, needs = Brain)] pub struct Assistant;                                 // N13
impl Agent for Assistant { type Turn = Talk; type Output = String;
    fn begin(f: &Goal) -> Talk { Talk { lines: vec![f.goal.clone()] } }
    async fn think(_: &Goal, n: &Brain, t: &mut Talk, cx: &Cx) -> Result<Thought<String>, Fault> {
        let tools: Vec<_> = cx.tools.iter().map(|c| format!("{}{:?}", c.name, c.fills)).collect();
        let said = n.model.run(Prompt { text: format!("{} | {}", tools.join(" "), t.lines.join(" / ")) }).await?;
        // `use refund /cents 500; use find` stands for structured tool calls.
        if !said.starts_with("use ") { return Ok(Thought::Answer(said)) }
        Ok(Thought::Use(said.split("; ").map(|one| { let w: Vec<&str> = one.split(' ').collect(); let mut args = json!({}); if let [_, _, place, v] = w[..] { args.set(place, v.parse::<i64>().map_or_else(|_| Json::from(v), Json::from)); } ToolCall { tool: w.get(1).copied().unwrap_or_default().into(), args } }).collect()))
    }
    fn learn(t: &mut Talk, results: Vec<ToolResult>) { for r in results { t.lines.push(format!("{}: {:?} {:?}", r.tool, r.ok.map(|j| j.to_string()), r.error)) } } }

form! { pub struct Inbox { label: String } } form! { pub struct Mail { id: String } }                                                                        // N15
#[component(Poll, key = "demo.new_mail", name = "New mail", about = "demo", config = Inbox, needs = Only<Service>, version = (2, 0), upgrades = vec![Upgrade::from(1, 0).move_value("/folder", "/label").move_need("gmail", "on")])] pub struct NewMail;
impl Poll for NewMail { type Event = Mail; type Cursor = i64; fn id(m: &Mail) -> String { m.id.clone() }
    async fn poll(_: &Inbox, n: &Only<Service>, after: Option<i64>) -> Result<Found<Mail, i64>, Fault> {
        let ids: Vec<i64> = n.on.run(Since { after }).await?.split(',').filter_map(|s| s.parse().ok()).collect();
        let next = ids.iter().copied().max().or(after).unwrap_or(0);
        Ok(Found { events: if after.is_none() { vec![] } else { ids.iter().map(|i| Mail { id: i.to_string() }).collect() }, next }) } }

form! { pub struct Repo { repo: String } } form! { pub struct Push { text: String } }                                                                        // N16
#[component(Hook, key = "demo.on_push", name = "Push", about = "demo", config = Repo, needs = Only<Service>)] pub struct OnPush;
impl Hook for OnPush { type Event = Push; type Registration = String;
    async fn register(f: &Repo, n: &Only<Service>, at: &Hooked) -> Result<String, Fault> { n.on.run(HookOn { url: at.url.clone(), repo: f.repo.clone() }).await }
    fn verify(r: &Request, at: &Hooked) -> Result<Verified, Fault> { Verified::signature(r, "x-signature", at) }
    fn receive(_: &Repo, r: &Request) -> Result<Received<Push>, Fault> { Ok(match r.body.strip_prefix("challenge ") { Some(c) => Received::Reply(c.into()), None => Received::Events(vec![Push { text: r.body.clone() }]) }) }
    async fn unregister(id: &String, n: &Only<Service>) -> Result<(), Fault> { n.on.run(HookOff { id: id.clone() }).await } }

// S13. The rows may be computed; the connections may not. v1 had one database and a plain list of statements.
form! { pub struct Row { db: Pick<Postgres>, sql: String } } form! { pub struct Rows { rows: Vec<Row> } } needs! { pub struct Databases { dbs: Many<Postgres> } }
#[component(Call, key = "demo.on_row", name = "One row", about = "demo", config = Row, needs = Databases)] pub struct OnRow;
impl Call for OnRow { type Output = Json; async fn run(r: Row, n: &Databases, _: &Cx) -> Result<Json, Fault> { n.dbs.at(&r.db)?.run(Execute { sql: r.sql, args: vec![] }).await } }
#[component(Batch, key = "demo.fan_out", name = "Query many databases", about = "demo", config = Rows, needs = Databases, version = (3, 0), upgrades = vec![Upgrade::from(1, 0).move_value("/statements", "/rows").wrap_items("/rows", "sql").group_need("db", "dbs", "main"), Upgrade::from(2, 0).move_value("/statements", "/rows").group_need("db", "dbs", "main")])] pub struct FanOut;
impl Batch for FanOut { type One = OnRow; fn items(f: &Rows) -> Vec<(String, Row)> { f.rows.iter().map(|r| (format!("{}:{}", r.db.name(), r.sql), r.clone())).collect() } }
form! { pub enum To { Table = "table" { db: Pick<Postgres>, table: String }, File = "file" { path: String } } } form! { pub struct Save { to: To } }
#[component(Call, key = "demo.save", name = "Save", about = "demo", config = Save, needs = Databases)] pub struct Saver;
impl Call for Saver { type Output = String; async fn run(f: Save, n: &Databases, _: &Cx) -> Result<String, Fault> { match f.to {
    To::Table { db, table } => { n.dbs.at(&db)?.run(Execute { sql: format!("insert into {table}"), args: vec![] }).await?; Ok(table) } To::File { path } => Ok(path) } } }

#[component(Resource, key = "demo.ssh", name = "SSH tunnel", about = "demo", config = Host)] pub struct Tunnel; pub struct Ssh(String); impl Dial for Ssh { fn through(&self, host: &str) -> String { format!("{}>{host}", self.0) } }  // R3
impl Resource for Tunnel { type Live = Ssh; async fn open(c: &Host, _: &(), _: &Inside) -> Result<Ssh, Fault> { Ok(Ssh(c.host.clone())) } fn gives() -> Gives<Ssh> { Gives::none().ability::<dyn Dial>(|live: Arc<Ssh>| live) } }

form! { pub struct Seconds { seconds: i64 } }                                                                                                                // N8
#[component(Wait, key = "demo.delay", name = "Delay", about = "demo", config = Seconds)] pub struct Delay;
impl Wait for Delay { type Event = (); type Output = (); async fn ask(f: &Seconds, _: &(), _: &Cx) -> Result<Asked<()>, Fault> { Ok(Asked::Wait(Until::In(u64::try_from(f.seconds).unwrap_or(0)))) } async fn woke(_: Seconds, _: &(), _: Woken<()>, _: &Cx) -> Result<(), Fault> { Ok(()) } }
#[component(Wait, key = "demo.ask_by_mail", name = "Ask by mail", about = "demo", config = SendMail, needs = Only<Service>)] pub struct AskByMail;             // N10
impl Wait for AskByMail { type Event = Decision; type Output = Decision;
    async fn ask(f: &SendMail, n: &Only<Service>, cx: &Cx) -> Result<Asked<Decision>, Fault> { n.on.run(SendMail { to: format!("{} {}", f.to, cx.callback_url) }).await?; Ok(Asked::Wait(Until::Post)) }
    async fn woke(_: SendMail, _: &Only<Service>, how: Woken<Decision>, _: &Cx) -> Result<Decision, Fault> { match how { Woken::Event(d) => Ok(d), Woken::TimedOut => bad("no answer") } } }
#[component(Schedule, key = "demo.every", name = "Every", about = "demo", config = Seconds)] pub struct Interval;                                               // N14
impl Schedule for Interval { fn next(f: &Seconds, after: u64) -> Option<u64> { let s = u64::try_from(f.seconds).ok().filter(|s| *s > 0)?; Some((after / s + 1) * s) } }
#[component(Listen, key = "demo.topic", name = "Topic", about = "demo", needs = Only<Service>)] pub struct Topic;                                                // N17
fn heard(r: Result<Json, Miss>) -> Result<String, Fault> { match r { Ok(j) => Ok(j.text().unwrap_or_default().into()), Err(e) => bad(format!("{e:?}")) } }
impl Listen for Topic { type Event = Mail; type Conn = Arc<String>; type Mark = String; fn id(m: &Mail) -> String { m.id.clone() }
    async fn open(_: &(), n: &Only<Service>, cx: &Inside) -> Result<Arc<String>, Fault> { n.on.reach(cx) }
    async fn next(c: &mut Arc<String>) -> Result<Option<(Mail, String)>, Fault> { let id = heard(net::wire(c, "next"))?; Ok((id != "ok").then(|| (Mail { id: id.clone() }, id))) }
    async fn ack(c: &mut Arc<String>, id: String) -> Result<(), Fault> { heard(net::wire(c, format!("ack {id}"))).map(drop) } }
