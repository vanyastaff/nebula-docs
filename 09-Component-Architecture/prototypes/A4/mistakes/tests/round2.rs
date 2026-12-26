//! Round 2: the judge's three repairs, the attack nobody tried, the gaps all entrants have, the remaining hits.
use nb_core::{Json, Why};
use nb_engine::*;
use plug_far::fake as far;
use plug_http::{Hit, fake};
use std::sync::{Arc, Mutex, atomic::{AtomicU64, Ordering::SeqCst}};

fn j(s: &str) -> Json { nb_mistakes::doc(&Json::parse(s).unwrap()) }
macro_rules! reg { ($($p:ident),*) => { Registry::default()$(.plug($p::PLUGIN))* } }
fn all() -> Registry { reg!(plug_http, plug_github, plug_triage, plug_more, plug_far).plug(nb_core::Plugin { key: "t", lock: "", verbs: &[mine::ON, mine::FREE, mine::CROSS], things: &[] }) }
type Log = Arc<Mutex<Vec<Hit>>>;
fn serve(base: &str, f: impl Fn(&Hit, usize) -> Option<(u32, Json)> + Send + Sync + 'static) -> Log {
    let log = Log::default(); let l = log.clone();
    fake::serve(base, move |h| { let n = { let mut l = l.lock().unwrap(); l.push(h.clone()); l.iter().filter(|x| x.path == h.path).count() }; f(h, n) });
    log
}
fn count(l: &Log, end: &str) -> usize { l.lock().unwrap().iter().filter(|h| h.path.ends_with(end)).count() }
fn sent(l: &Log) -> Vec<String> { l.lock().unwrap().iter().map(|h| format!("{} {}", h.method, h.path)).collect() }
fn head(h: &Hit, k: &str) -> String { h.headers.iter().find(|x| x.0 == k).map(|x| x.1.clone()).unwrap_or_default() }
fn disk(things: &[(&str, &str)]) -> Disk { put(Disk::default(), things) }
fn put(d: Disk, things: &[(&str, &str)]) -> Disk { for (id, r) in things { d.now().things.insert((*id).into(), j(r)); } d }
fn bearer(t: &str) -> String { format!(r#"{{"kind":"core.bearer","v":1,"args":{{"data":{{"token":"{t}"}}}}}}"#) }
fn api(base: &str, cred: &str) -> String { format!(r#"{{"kind":"http.api","v":2,"with":{{"sign_in":{{"is":"signed","with":{{"by":{{"cred":"{cred}"}}}}}}}},"args":{{"data":{{"base_url":"{base}"}}}}}}"#) }
fn open_api(base: &str) -> String { format!(r#"{{"kind":"http.api","v":2,"with":{{"sign_in":{{"is":"public"}}}},"args":{{"data":{{"base_url":"{base}"}}}}}}"#) }
fn get(on: &str) -> Json { j(&format!(r#"{{"verb":"http/get","v":1,"with":{{"on":{{"res":"{on}"}}}},"args":{{"data":{{"path":"/x"}}}}}}"#)) }
fn pg(host: &str) -> String { format!(r#"{{"kind":"postgres.database","v":1,"with":{{"login":{{"cred":"b"}}}},"args":{{"data":{{"host":"{host}","database":"d"}}}}}}"#) }
const BASIC: (&str, &str) = ("b", r#"{"kind":"core.basic","v":1,"args":{"data":{"user":"u","password":"p"}}}"#);
fn said(host: &str) -> Vec<String> { plug_more::sql::SAID.lock().unwrap().iter().filter(|s| s.0 == format!("{host}/d")).map(|s| s.2.clone()).collect() }
/// Drives by hand: one poll, so that a request can be on its way while the test does something else.
fn once<T>(f: &mut std::pin::Pin<Box<dyn Future<Output = T> + Send + '_>>) -> Option<T> { match f.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) { std::task::Poll::Ready(v) => Some(v), _ => None } }

pub static CLOCK: AtomicU64 = AtomicU64::new(0);
mod mine {
    use nb_sdk::*; use plug_github::Github; use plug_http::{HttpApi, HttpWrite, delete, get, path, post, put}; use plug_more::{Databricks, SparkRun};
    #[verbs] impl Odd for On<HttpApi> {
        /// a clock in the request
        #[verb("stamp", "Stamp")] async fn stamp(&self, go: Step<Once>) -> Result<()> { let t = super::CLOCK.fetch_add(1, std::sync::atomic::Ordering::SeqCst); self.send(go, post("/stamp").json(Json::map([("at", t.write())])).once_in("K")).await.map(drop) }
        /// 404 means "create"
        #[verb("ensure", "Ensure")] async fn ensure(&self, create: Step<Write>, update: Step<Again>) -> Result<()> {
            match self.read(get("/thing")).await { Ok(_) => self.send(update, put("/thing")).await.map(drop), Err(f) if f.why == Why::Gone => self.send(create, post("/thing")).await.map(drop), Err(f) => Err(f) } }
        /// tokens
        #[verb("talk", "Talk")] async fn talk(&self, think: Step<Again>) -> Result<String> { let a = self.send(think, post("/talk")).await?; String::read(a.body.get("text")) }
        /// a job that is started by a request nobody can repeat
        #[verb("risky", "Risky")] async fn risky(&self, start: Step<Write>) -> Result<Ticket<Remote>> { let r = self.send(start, post("/jobs")).await?.json()?; Ok(self.ticket(r)) }
    }
    #[derive(Form)] pub struct Remote { id: u64 }
    impl Ends for Remote { type On = HttpApi; fn end(&self) -> HttpWrite { delete(path!("/jobs/{self.id}")) } }
    impl Job for Remote { type Gives = Json; async fn check(&self, on: &On<HttpApi>) -> Result<Progress<Json>> { Ok(Progress::Ended(on.read(get(path!("/jobs/{self.id}"))).await?.body)) } }
    /// a verb of GitHub that starts a job at Databricks: the ticket knows where
    #[verbs] impl Cross for On<Github> { #[verb("cross", "Cross")] async fn cross(&self, there: On<Databricks>, start: Step<Once>) -> Result<Ticket<SparkRun>> { let run = there.send(start, post("/jobs/runs/submit").once_in("idempotency_token")).await?.json()?; Ok(there.ticket(run)) } }
    #[derive(Form)] pub struct Q { q: String } #[derive(Form)] pub struct A { text: String, sure: bool }
    #[verb("think", "Think")] pub async fn think(model: Act<Q, A>) -> Result<String> { Ok(model.run(Q { q: "?".into() }).await?.text) }
    pub static SCRIPT: std::sync::Mutex<Vec<(&str, &str)>> = std::sync::Mutex::new(vec![]);           // (text in the talk, what the model says), the first that is found
    #[verb("model", "Model")] pub fn model(talk: Vec<String>, tools: Json) -> Result<plug_more::Said> { let _ = tools; let talk = talk.join(" / "); SAW.lock().unwrap().push(talk.clone());
        let s = SCRIPT.lock().unwrap(); Form::read(&Json::parse(s.iter().find(|(w, _)| talk.contains(w)).map_or(r#"{"text":"done","wishes":[]}"#, |x| x.1))?) }
    pub static SAW: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(vec![]);
    pub const ON: &[Entry] = <On<HttpApi> as Odd>::VERBS; pub const FREE: &[Entry] = &[verb::<think>(), verb::<model>()]; pub const CROSS: &[Entry] = <On<Github> as Cross>::VERBS;
}
fn agent(tools: &str) -> Json { j(&format!(r#"{{"verb":"more/agent","v":1,"with":{{"model":{{"call":{{"verb":"t/model","v":1,"args":{{"data":{{}},"sources":[{{"at":"/talk","hole":"talk"}},{{"at":"/tools","hole":"tools"}}]}}}}}},"tools":[{tools}]}},"args":{{"data":{{"goal":"g","max_turns":6}}}}}}"#)) }
static MODEL: Mutex<()> = Mutex::new(());
const NB: &str = r#"{"verb":"more/run_notebook","v":1,"with":{"on":{"res":"dbx"}},"args":{"data":{"notebook":"/etl"}}}"#;
fn dbx(base: &str) -> (Disk, Log) {
    let log = serve(base, |h, _| Some((200, if h.path.ends_with("submit") { j(r#"{"run_id":8841}"#) } else { j(r#"{"state":"RUNNING"}"#) })));
    (disk(&[("c", &bearer("k")), ("dbx", &format!(r#"{{"kind":"databricks.workspace","v":1,"with":{{"login":{{"cred":"c"}}}},"args":{{"data":{{"host":"{base}"}}}}}}"#)), ("gh", &format!(r#"{{"kind":"github.api","v":1,"with":{{"login":{{"cred":"c"}}}},"args":{{"data":{{"base_url":"{base}"}}}}}}"#))]), log)
}

// ═══ judge 1: the life of a connection ═════════════════════════════════════════════════════════
fn key(id: &str) -> String { format!(r#"{{"kind":"aws.access_key","v":1,"args":{{"data":{{"id":"{id}","secret":"s"}}}}}}"#) }
fn bucket(name: &str, bytes: u64) -> Disk {
    let d = disk(&[("key", &key("OLD")), ("s3", &format!(r#"{{"kind":"s3.bucket","v":1,"with":{{"login":{{"cred":"key"}}}},"args":{{"data":{{"region":"eu","bucket":"{name}"}}}}}}"#))]);
    d.now().files.insert("big".into(), File::Long(bytes)); d
}
fn upload(bytes: u64, part_mb: u64) -> Json { j(&format!(r#"{{"verb":"far/upload","v":1,"with":{{"on":{{"res":"s3"}}}},"args":{{"data":{{"name":"film","part_mb":{part_mb},"file":{{"blob":"big","from":0,"len":{bytes}}}}}}}}}"#)) }
const MB: u64 = 1 << 20;

#[test] fn a_new_key_reaches_the_sdk_and_the_call_on_its_way_ends_with_the_old_one() {
    let d = bucket("rot", 3 * MB); let e = Engine::start(&d, all(), None);
    far::store("rot", |s| s.slow = true);
    let up = upload(3 * MB, 1); let mut call = e.drive("r/up", &up);
    assert!(once(&mut call).is_none());                                                              // part 1 is on its way
    assert_eq!(e.rotate("key", j(&key("NEW"))).unwrap(), ["key", "s3"]);                             // the SDK client was made again, because `open` had looked at the key
    assert!(once(&mut call).is_none());
    far::store("rot", |s| s.slow = false);
    assert_eq!(wait(call), Ok(State::Done(Json::Num(3 * MB as i64))));
    assert_eq!(far::store("rot", |s| s.log.clone()), ["create film by OLD", "part 1 by OLD", "part 2 by NEW", "part 3 by NEW", "complete by NEW"]);
}
#[test] fn a_stolen_key_stops_everything_now() {
    let d = bucket("rev", 3 * MB); let e = Engine::start(&d, all(), None);
    far::store("rev", |s| s.slow = true);
    let up = upload(3 * MB, 1); let mut call = e.drive("r/up", &up);
    assert!(once(&mut call).is_none());
    assert_eq!(e.revoke("key"), ["key", "s3"]);
    assert_eq!(once(&mut call).unwrap().unwrap_err().why, Why::Unknown);                             // the wire dropped the line; the row stays "maybe"
    far::store("rev", |s| s.slow = false);
    let before = far::store("rev", |s| s.log.len());
    for e in [e.clone(), Engine::start(&d, all(), None)] {                                           // this process and any other one
        let no = e.go("r/up", &up).unwrap_err(); assert_eq!((no.why, no.text.as_str()), (Why::Later, "`key` was revoked; nothing was sent")); }
    assert!(e.missing(&up)[0].contains("was revoked"));                                              // and nobody can switch on a workflow with it
    assert_eq!(far::store("rev", |s| s.log.len()), before);
    e.rotate("key", j(&key("NEW"))).unwrap();
    assert!(e.go("r/up", &up).is_ok());                                                              // the run was not lost
    assert!(far::store("rev", |s| s.log[before..].iter().all(|l| l.ends_with("NEW"))));
}
#[test] fn a_role_follows_its_base_and_its_lease() {
    let sts = serve("https://sts.amazonaws.com", |h, n| Some((200, Json::map([("token", Json::text(format!("role{n}-of-{}", head(h, "Authorization")))), ("until", Json::Num(100 * n as i64))]))));
    let s3 = serve("https://role.test", |_, _| Some((200, Json::Null)));
    let d = disk(&[("root", &bearer("old")), ("sts", r#"{"kind":"aws.sts","v":1,"with":{"keys":{"cred":"root"}}}"#), ("role", r#"{"kind":"aws.role","v":1,"with":{"base":{"res":"sts"}},"args":{"data":{"role_arn":"arn:x"}}}"#), ("api", &api("https://role.test", "role"))]);
    let e = Engine::start(&d, all(), None); let saw = || s3.lock().unwrap().iter().map(|h| head(h, "X-Amz-Security-Token")).collect::<Vec<_>>();
    e.go("r1", &get("api")).unwrap(); e.go("r2", &get("api")).unwrap();
    assert_eq!(e.rotate("root", j(&bearer("new"))).unwrap(), ["root", "role"]);                      // the connections sign per request: nothing to open again
    e.go("r3", &get("api")).unwrap();
    d.now().clock = 250; e.go("r4", &get("api")).unwrap();                                           // the lease of role2 is over
    assert_eq!(saw(), ["role1-of-Bearer old", "role1-of-Bearer old", "role2-of-Bearer new", "role3-of-Bearer new"]);
    assert_eq!(d.now().rows.len(), 0);                                                               // the answers of STS are secrets: none is in the ledger (r1 kept them there)
    assert_eq!(e.revoke("root"), ["api", "role", "root", "sts"]);                                    // the role was made from the stolen key, so it is stolen too
    assert_eq!((e.go("r5", &get("api")).unwrap_err().why, sts.lock().unwrap().len()), (Why::Later, 3));
}
#[test] fn a_ticket_knows_its_connection() {
    let (d, log) = dbx("https://cross.test"); let e = Engine::start(&d, all(), None);
    let call = j(r#"{"verb":"t/cross","v":1,"with":{"on":{"res":"gh"},"there":{"res":"dbx"}}}"#);
    assert_eq!(e.go("r/x", &call), Ok(State::Waiting("the job".into()))); assert_eq!(e.go("r/x", &call), Ok(State::Waiting("look again in 30 s".into())));
    assert_eq!((e.cancel("r/x"), count(&log, "cancel")), (Ok(vec!["r/x".into()]), 1));
}

// ═══ judge 2: what rests has an owner across builds ════════════════════════════════════════════
mod next {
    use nb_sdk::*; use plug_http::{HttpWrite, get, path, post}; use plug_more::Databricks; use plug_github::Github;
    fn moved() -> Upgrades { Upgrades::none().from(1).kept("/run_id", "/id") }
    macro_rules! build { ($m:ident, $v:literal, $u:path) => { pub mod $m { use super::*;
        #[derive(Form)] pub struct Run { id: u64 }                                                   // was `run_id`
        #[verbs] impl Jobs for On<Databricks> { #[verb("run_notebook", "x", version = $v, upgrades = $u)] async fn run_notebook(&self, notebook: String, start: Step<Once>, tell: Step<Again>) -> Result<Ticket<Run>> {
            let run = self.send(start, post("/jobs/runs/submit").json(notebook.write()).once_in("idempotency_token")).await?.json()?; self.send(tell, post("/tell")).await?; Ok(self.ticket(run)) } }
        impl Ends for Run { type On = Databricks; fn end(&self) -> HttpWrite { post("/jobs/runs/stop") } }   // the new build would even use another address
        impl Job for Run { type Gives = Json; async fn check(&self, on: &On<Databricks>) -> Result<Progress<Json>> { on.read(get(path!("/look/{self.id}"))).await?; Ok(Progress::Going { again_in: 7 }) } }
        pub const V: &[Entry] = <On<Databricks> as Jobs>::VERBS; } } }
    build!(silent, 1, Upgrades::none); build!(said, 2, moved);
    #[derive(Form)] pub struct Talk { turn: u32, said: Vec<String> }
    #[verb("agent", "Agent")] pub fn agent(goal: String, max_turns: u32, tools: Tools, since: Since<Talk>) -> Result<Turn<Talk, String>> { let _ = (goal, max_turns, tools, since.into_mark()); Ok(Turn::Done(String::new())) }
    pub const AGENT: &[Entry] = &[verb::<agent>()];
    #[verbs] impl Later for On<Github> { #[verb("open_triaged", "x")] async fn more(&self, repo: String, title: String, labels: Vec<String>, people: Vec<String>, issue: Step<Write>, milestone: Step<Again>, label: Step<Again>) -> Result<()> { let _ = (repo, title, labels, people, issue, milestone, label); Ok(()) } }
    pub const LATER: &[Entry] = <On<Github> as Later>::VERBS;
}
fn build(v: &'static [&'static [nb_core::Entry]]) -> Registry { reg!(plug_http, plug_github).plug(nb_core::Plugin { key: "more", lock: "", verbs: v, things: plug_more::PLUGIN.things }) }
#[test] fn a_new_build_under_a_sleeping_job() {
    // a ticket field is renamed and a step is added; nobody raised the version
    let (d, log) = dbx("https://sleep1.test"); Engine::start(&d, all(), None).go("r/job", &j(NB)).unwrap(); let before = log.lock().unwrap().len();
    let new = Engine::start(&d, build(&[next::silent::V]), None);
    let held = vec!["the ticket does not fit this build: /id: a number is needed, found null; cancel works".to_string()];
    assert_eq!(new.arrive()["r/job"], Verdict::Held(held.clone()));
    assert_eq!(new.go("r/job", &j(NB)).unwrap_err().text, held[0]); assert_eq!(log.lock().unwrap().len(), before);           // reported, and nothing was sent
    assert_eq!(new.cancel("r/job"), Ok(vec!["r/job".into()]));
    let last = log.lock().unwrap().last().cloned().unwrap(); assert_eq!((last.path.as_str(), last.body.to_string().as_str()), ("/jobs/runs/cancel", r#"{"run_id":8841}"#));      // the end that was written down at the start
    // the verb is not in the build at all: cancel kills as well, because the wire is enough
    let (d, log) = dbx("https://sleep2.test"); Engine::start(&d, all(), None).go("r/job", &j(NB)).unwrap();
    assert_eq!((Engine::start(&d, build(&[]), None).cancel("r/job").is_ok(), count(&log, "cancel")), (true, 1));
    // the same change with a version and one line `kept("/run_id", "/id")`: the job goes on
    let (d, log) = dbx("https://sleep3.test"); Engine::start(&d, all(), None).go("r/job", &j(NB)).unwrap();
    let new = Engine::start(&d, build(&[next::said::V]), None);
    assert_eq!(new.arrive()["r/job"], Verdict::GoesOn(vec!["moved from version 1 to 2".into(), "the new step `tell` comes too late for this call and is not sent".into()]));
    assert_eq!((new.go("r/job", &j(NB)), count(&log, "/look/8841"), count(&log, "/tell")), (Ok(State::Waiting("look again in 7 s".into())), 1, 0));
}
#[test] fn a_new_build_under_a_body_and_under_a_turn() {
    let log = serve("https://body.github.test", |_, _| Some((201, j(r#"{"number":17,"title":"x"}"#))));
    let d = disk(&[("c", &bearer("t")), ("gh", r#"{"kind":"github.api","v":1,"with":{"login":{"cred":"c"}},"args":{"data":{"base_url":"https://body.github.test"}}}"#)]);
    let call = j(r#"{"verb":"triage/open_triaged","v":1,"with":{"on":{"res":"gh"}},"args":{"data":{"repo":"a/b","title":"T","labels":[],"people":[]}}}"#);
    let _ = Engine::start(&d, all(), Some(Die::AfterSettle("issue"))).go("r/open", &call);
    let new = Engine::start(&d, reg!(plug_http, plug_github).plug(nb_core::Plugin { key: "triage", lock: "", verbs: &[next::LATER], things: &[] }), None);
    assert_eq!(new.arrive()["r/open"], Verdict::GoesOn(vec!["the new step `milestone` will be sent".into(), "step `assign` is gone and was never sent".into()])); assert_eq!(log.lock().unwrap().len(), 1);
    // an agent that waits for a job of its tool; the next build remembers its talk in another form
    let _g = MODEL.lock().unwrap(); *mine::SCRIPT.lock().unwrap() = vec![("goal: g", r#"{"text":"","wishes":[{"id":"1","tool":"job","input":{}}]}"#)];
    let (d, log) = dbx("https://turn.test"); let a = agent(&format!(r#"{{"as":"job","call":{NB}}}"#)); Engine::start(&d, all(), None).go("r/a", &a).unwrap(); let before = log.lock().unwrap().len();
    let new = Engine::start(&d, build(&[next::AGENT]), None);
    assert!(matches!(&new.arrive()["r/a"], Verdict::Held(w) if w[0] == "what was left the last time does not fit this build: /turn: a number is needed, found null"));
    assert_eq!((new.go("r/a", &a).unwrap_err().why, log.lock().unwrap().len()), (Why::Held, before));
    assert_eq!((new.cancel("r/a"), count(&log, "cancel")), (Ok(vec!["r/a/1/0".into()]), 1));
}
#[test] fn cancel_after_a_lost_submit_kills_too() {
    let (d, log) = dbx("https://lost.test"); let _ = Engine::start(&d, all(), Some(Die::BeforeSettle("start"))).go("r/job", &j(NB));
    let e = Engine::start(&d, all(), None);
    assert_eq!((e.cancel("r/job"), count(&log, "submit"), count(&log, "cancel")), (Ok(vec!["r/job".into()]), 2, 1));
    let keys: Vec<_> = log.lock().unwrap().iter().filter(|h| h.path.ends_with("submit")).map(|h| head(h, "idempotency_token")).collect(); assert_eq!(keys[0], keys[1]);    // the same submit, not a second job
    assert_eq!(e.go("r/job", &j(NB)).unwrap_err().why, Why::Over);
    // nothing was sent yet: nothing is sent now
    let (d, log) = dbx("https://lost0.test"); let _ = Engine::start(&d, all(), Some(Die::BeforeSend("start"))).go("r/job", &j(NB)); d.now().rows.clear();
    assert_eq!((Engine::start(&d, all(), None).cancel("r/job"), log.lock().unwrap().len()), (Ok(vec![]), 0));
    // a submit that nobody can repeat: cancel does not say "Ok"
    let log = serve("https://risky.test", |_, _| Some((200, j(r#"{"id":1}"#)))); let d = disk(&[("api", &open_api("https://risky.test"))]); let r = j(r#"{"verb":"t/risky","v":1,"with":{"on":{"res":"api"}}}"#);
    let _ = Engine::start(&d, all(), Some(Die::BeforeSettle("start"))).go("r/k", &r); assert_eq!((Engine::start(&d, all(), None).cancel("r/k").unwrap_err().why, log.lock().unwrap().len()), (Why::Unknown, 1));
}
#[test] fn cancel_goes_down_to_the_running_job_of_a_tool() {
    let _g = MODEL.lock().unwrap(); *mine::SCRIPT.lock().unwrap() = vec![("goal: g", r#"{"text":"","wishes":[{"id":"1","tool":"job","input":{}}]}"#)];
    let (d, log) = dbx("https://down.test"); let e = Engine::start(&d, all(), None); let inner = agent(&format!(r#"{{"as":"job","call":{NB}}}"#)); let outer = agent(&format!(r#"{{"as":"job","call":{inner}}}"#));
    assert_eq!(e.go("r/a", &outer), Ok(State::Waiting("the job".into())));
    assert_eq!((e.cancel("r/a"), count(&log, "submit"), count(&log, "cancel"), d.now().book.len()), (Ok(vec!["r/a/1/0/1/0".into()]), 1, 1, 0));
}
#[test] fn two_kinds_at_once_two_hundred_jobs_ten_at_a_time() {
    let next = AtomicU64::new(0); let live = Arc::new(Mutex::new(std::collections::BTreeSet::new())); let most = Arc::new(Mutex::new(0)); let (l, m) = (live.clone(), most.clone());
    let log = serve("https://many.test", move |h, n| Some((200, if h.path.ends_with("submit") { let id = next.fetch_add(1, SeqCst); let mut l = l.lock().unwrap(); l.insert(id); let mut m = m.lock().unwrap(); *m = (*m).max(l.len()); j(&format!(r#"{{"run_id":{id}}}"#)) }
        else if let Some(id) = h.path.strip_prefix("/jobs/runs/get?run_id=").and_then(|x| x.parse::<u64>().ok()) { if n < 2 { j(r#"{"state":"RUNNING"}"#) } else { l.lock().unwrap().remove(&id); j(&format!(r#"{{"state":"{}"}}"#, if [5, 50, 150].contains(&id) { "FAILED" } else { "SUCCESS" })) } } else { Json::Null })));
    let (d, _) = dbx("https://unused.test"); let d = put(d, &[("dbx", r#"{"kind":"databricks.workspace","v":1,"with":{"login":{"cred":"c"}},"args":{"data":{"host":"https://many.test"}}}"#)]);
    let each = |n: u32| j(&format!(r#"{{"verb":"more/each","v":1,"with":{{"act":[{{"as":"run","call":{{"verb":"more/run_notebook","v":1,"with":{{"on":{{"res":"dbx"}}}},"args":{{"data":{{}},"sources":[{{"at":"/notebook","hole":"item"}}]}}}}}}]}},"args":{{"data":{{"items":[{}],"at_once":10}}}}}}"#, vec![r#""/n""#; n as usize].join(",")));
    let (fan, mut rounds) = (each(200), 0);
    let out = loop { rounds += 1; match Engine::start(&d, all(), None).go("r/fan", &fan).unwrap() { State::Done(o) => break o, State::Waiting(_) => assert!(rounds < 500) } };       // a new process for every look
    assert_eq!((out.items().len(), out.items().iter().filter(|g| g.get("failed") != &Json::Null).count(), count(&log, "submit"), *most.lock().unwrap()), (200, 3, 200, 10));
    let e = Engine::start(&d, all(), None); e.go("r/fan2", &fan).unwrap(); let ended = e.cancel("r/fan2").unwrap(); assert_eq!((ended.len(), count(&log, "cancel")), (10, 10));
}

// ═══ judge 3: the stored record is closed ══════════════════════════════════════════════════════
#[test] fn what_does_not_belong_there_is_refused() {
    let d = disk(&[BASIC, ("ssh", r#"{"kind":"ssh.bastion","v":1,"with":{"login":{"cred":"b"}},"args":{"data":{"host":"bastion"}}}"#), ("far", r#"{"kind":"postgres.database","v":1,"with":{"login":{"cred":"b"},"tunnel":{"res":"ssh"}},"args":{"data":{"host":"far","database":"d"}}}"#), ("p", &pg("p"))]);
    let e = Engine::start(&d, all(), None); let q = |on: &str, more: &str| j(&format!(r#"{{"verb":"more/query","v":2,"with":{{"on":{{"res":"{on}"}}{more}}},"args":{{"data":{{"sql":"s"}}}}}}"#));
    let far = d.now().things["far"].clone(); assert_eq!(e.missing(&far), ["/tunnel: a source `use` has no place here"]);                          // a connection is checked when it is saved ..
    assert_eq!(e.missing(&q("far", "")), ["/on -> far: /tunnel: a source `use` has no place here"]);                            // .. and below every node that uses it
    assert_eq!(e.missing(&q("p", r#","old":{"res":"ssh"}"#)), ["/old: a source `use` has no place here"]);
    assert_eq!(e.missing(&j(r#"{"verb":"more/query","v":2,"wiht":{},"with":{"on":{"res":"p"}},"args":{"data":{"sql":null,"junk":1},"sources":[{"at":"/sq","node":"n"}]}}"#)), ["`wiht`: not known here", "/sq: a source `value` has no place here", "/junk: there is no such field", "/sql: a text is needed, found null"]);
    let tool = |db: &str| format!(r#"{{"as":"run","call":{{"verb":"more/execute","v":1,"with":{{"on":{{"res":"{db}"}}}},"args":{{"data":{{}},"sources":[{{"at":"/sql","hole":"sql"}}]}}}}}}"#);
    assert_eq!(e.missing(&agent(&format!("{},{}", tool("p"), tool("p")))), ["/tools: the name `run` is empty or stands twice"]);
    d.now().things.remove("b"); assert_eq!(e.missing(&q("p", "")), ["/on -> p: /login: `b` does not exist"]);         // two levels down
    // the place of a model needs a call of its shape
    let think = |verb: &str, hole: &str| j(&format!(r#"{{"verb":"t/think","v":1,"with":{{"model":{{"call":{{"verb":"{verb}","v":1,"with":{{"on":{{"res":"api"}}}},"args":{{"data":{{}},"sources":[{{"at":"/path","hole":"{hole}"}}]}}}}}}}}}}"#)); d.now().things.insert("api".into(), j(&open_api("https://t.test")));
    assert_eq!((e.missing(&think("http/get", "q")), e.missing(&think("http/get", "query"))), (vec!["/model: `get` does not give what is needed".to_string()], vec!["/model: nobody fills the hole `query`".to_string()]));
}
#[test] fn the_four_documents_of_main() {
    let log = serve("https://api.example.com", |_, _| Some((200, Json::Null)));
    let d = disk(&[("t", &bearer("T")), ("k", r#"{"kind":"core.api_key","v":1,"args":{"data":{"key":"K"}}}"#)]); let e = Engine::start(&d, all(), None);
    // `config` and `credential_bindings` as the table `resources` holds them today
    let run = |id: &str, config: &str, bindings: &str| { let old = from_main("http.api", j(config), &j(bindings)); let (new, say) = e.upgrade(&old).unwrap(); assert_eq!(e.missing(&new), Vec::<String>::new());
        d.now().things.insert(id.into(), old);                                                       // not even migrated: an old row is read through the same steps
        e.go(&format!("r/{id}"), &get(id)).unwrap(); (Json::List(vec![new.at("/data/sign_in").clone(), Json::List(new.get("sources").items().iter().map(|s| s.get("path").clone()).collect())]).to_string(), say, log.lock().unwrap().last().unwrap().headers.clone()) };
    let h = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
    assert_eq!(run("public", r#"{"base_url":"https://api.example.com","api_key_header":"X-API-Key","request_timeout_ms":30000,"user_agent":"nebula"}"#, "{}"), (r#"[{"public":{}},[]]"#.into(), vec![r#"/sign_in = {"public":{}}"#.into(), r#"left out /api_key_header = "X-API-Key": it has no use here"#.into()], vec![]));
    let (got, _, sent) = run("bearer", r#"{"base_url":"https://api.example.com","api_key_header":"X-API-Key"}"#, r#"{"bearer_token":"t"}"#); assert_eq!((got.as_str(), sent), (r#"[{"signed":{}},["/sign_in/signed/by"]]"#, h("Authorization", "Bearer T")));
    assert_eq!(run("key", r#"{"base_url":"https://api.example.com"}"#, r#"{"api_key":"k"}"#).2, h("X-API-Key", "K"));
    assert_eq!(run("acme", r#"{"base_url":"https://api.example.com","api_key_header":"X-Acme"}"#, r#"{"api_key":"k"}"#).2, h("X-Acme", "K"));
    // two logins in one old row cannot be, but if they are, none is lost in silence
    let (new, say) = e.upgrade(&from_main("http.api", j(r#"{"base_url":"https://api.example.com"}"#), &j(r#"{"bearer_token":"t","api_key":"k"}"#))).unwrap();
    assert!(say.contains(&"kept /api_key: /sign_in:key/by is taken".to_string())); assert_eq!(e.missing(&new), ["/api_key: a source `use` has no place here"]);
}
#[test] fn a_fan_out_says_its_sql_once_and_rows_choose_by_name() {
    let d = disk(&[BASIC, ("r_eu", &pg("fan-eu")), ("r_us", &pg("fan-us"))]); let e = Engine::start(&d, all(), None);
    // any verb: the call stands once, its connection is an open place with a list a person bound
    let call = r#"{"verb":"more/each","v":1,"with":{"act":[{"as":"write","call":{"verb":"more/execute","v":1,"with":{"on":{"hole":"item","take":"/to","among":[{"as":"eu","res":"r_eu"},{"as":"us","res":"r_us"}]}},"args":{"data":{"sql":"INSERT 1"},"sources":[{"at":"/parameters","hole":"item","take":"/values"}]}}}]},"args":{"data":{"at_once":2,"items":null},"sources":[{"at":"/items","node":"list","take":"/rows"}]}}"#;
    assert_eq!((e.missing(&j(call)), call.matches("INSERT").count()), (vec![], 1));
    d.now().outputs.insert("list".into(), j(r#"{"rows":[{"to":"us","values":[1]},{"to":"mars","values":[2]},{"to":"eu","values":[3]},{"to":"r_eu","values":[4]}]}"#));
    let Ok(State::Done(out)) = e.go("r/fan", &j(call)) else { panic!() };
    assert_eq!((said("fan-us").len(), said("fan-eu").len()), (1, 1));                                 // an unknown name and an id (S9) are refused; nothing goes to "the first one"
    assert_eq!(out.items().iter().map(|g| g.get("failed").as_str().unwrap_or("ok").to_owned()).collect::<Vec<_>>(), ["ok", "`on`: \"mars\" is none of eu, us", "ok", "`on`: \"r_eu\" is none of eu, us"]);
    assert_eq!(e.used_by("r_us", &[("fan", &j(call))]), ["fan"]); assert_eq!(e.used_by("b", &[("fan", &j(call))]), ["fan"]);
}
#[test] fn one_database_became_many() {
    let d = disk(&[BASIC, ("r1", &pg("many-1")), ("r2", &pg("many-2"))]); let e = Engine::start(&d, all(), None);
    // version 1 has one database. Fixed rows and computed rows move by the same step, because a row without a name takes the only member
    let v1 = |args: &str| j(&format!(r#"{{"verb":"more/spread","v":1,"with":{{"db":{{"res":"r1"}}}},"args":{args}}}"#));
    let (fixed, say) = e.upgrade(&v1(r#"{"data":{"table":"t","rows":[{"id":1,"text":"a"},{"id":2,"text":"b"}]}}"#)).unwrap(); assert_eq!((fixed.get("sources").to_string().as_str(), say), (r#"[{"kind":"among","path":"/dbs","rows":[{"id":"r1","name":"main"}]}]"#, vec!["/db -> /dbs".to_string()]));
    let (computed, _) = e.upgrade(&v1(r#"{"data":{"table":"t","rows":null},"sources":[{"at":"/rows","node":"list","take":""}]}"#)).unwrap(); d.now().outputs.insert("list".into(), j(r#"[{"id":3,"text":"c"}]"#));
    assert_eq!((e.missing(&fixed), e.missing(&computed)), (vec![], vec![])); e.go("r/a", &fixed).unwrap(); e.go("r/b", &computed).unwrap(); assert_eq!(said("many-1").len(), 3);
    // the person binds a second one and a row names it; a row that names none is now refused, before anything is sent
    let two = |rows: &str| j(&format!(r#"{{"verb":"more/spread","v":2,"with":{{"dbs":{{"among":[{{"as":"main","res":"r1"}},{{"as":"new","res":"r2"}}]}}}},"args":{{"data":{{"table":"t","rows":{rows}}}}}}}"#));
    e.go("r/c", &two(r#"[{"id":1,"to":"new","text":"a"},{"id":2,"to":"main","text":"b"}]"#)).unwrap(); assert_eq!((said("many-1").len(), said("many-2").len()), (4, 1));
    assert_eq!(e.go("r/d", &two(r#"[{"id":1,"to":"new","text":"a"},{"id":2,"text":"b"}]"#)).unwrap_err().text, "say which one of main, new"); assert_eq!(said("many-2").len(), 1);
}

// ═══ the attack nobody tried ═══════════════════════════════════════════════════════════════════
#[test] fn five_gigabytes_through_an_sdk() {
    const LEN: u64 = 5_000_000_000; let d = bucket("five", LEN); let up = upload(LEN, 100); let id = "r/up";
    assert!(Engine::start(&d, all(), Some(Die::BeforeSettle("part[30]"))).go(id, &up).is_err());                              // dies with part 30 at S3 and its answer lost
    d.now().things.insert("key".into(), j(&key("NEW")));                                                                      // the key was changed in the meantime
    assert_eq!(Engine::start(&d, all(), None).go(id, &up), Ok(State::Done(Json::Num(LEN as i64))));
    let (object, sent, buffer, left) = far::store("five", |s| (s.objects["film"], s.sent, s.biggest_buffer, s.open.len()));
    assert_eq!((object, sent, left, d.now().book.len()), (LEN, LEN + 100 * MB, 0, 0));                                       // one part of 48 was sent twice
    let ledger: usize = d.now().rows.values().map(|r| r.0.ask.to_string().len()).sum();
    println!("5 GB: buffer {buffer} bytes, ledger {} rows, {ledger} bytes", d.now().rows.len()); assert!(buffer == 1 << 20 && ledger < 10_000);
    // the other way, 3 MB are enough: the answer holds a file, not the bytes
    far::store("five", |s| s.objects.insert("small".into(), 3 * MB)); let Ok(State::Done(got)) = Engine::start(&d, all(), None).go("r/down", &j(r#"{"verb":"far/download","v":1,"with":{"on":{"res":"s3"}},"args":{"data":{"name":"small"}}}"#)) else { panic!() };
    assert_eq!((got.at("/bytes/len"), got.to_string().len() < 60), (&Json::Num(3 * MB as i64), true));
}
#[test] fn an_upload_that_fails_or_is_cancelled_leaves_nothing() {
    let d = bucket("bad", 3 * MB); far::store("bad", |s| s.bad = Some(2)); let e = Engine::start(&d, all(), None);
    assert_eq!(e.go("r/up", &upload(3 * MB, 1)).unwrap_err().text, "BadDigest; already done: begin, part[1]"); assert_eq!(far::store("bad", |s| (s.open.len(), s.log.last().unwrap().clone())), (0, "abort by OLD".into()));
    assert_eq!(e.go("r/up", &upload(3 * MB, 1)).unwrap_err().text, "BadDigest; already done: begin, part[1]"); assert_eq!(far::store("bad", |s| s.log.len()), 4);          // a failed call is not driven again
    let d = bucket("can", 3 * MB); let _ = Engine::start(&d, all(), Some(Die::AfterSettle("part[1]"))).go("r/up", &upload(3 * MB, 1));
    assert_eq!(Engine::start(&d, all(), None).cancel("r/up"), Ok(vec!["r/up#open".into()])); assert_eq!(far::store("can", |s| (s.open.len(), s.log.clone())), (0, ["create film", "part 1", "abort"].map(|x| format!("{x} by OLD")).to_vec()));
    // the answer of `create` was lost and the call is cancelled: it is settled first, so its id is known, and then aborted
    let d = bucket("can2", 3 * MB); let _ = Engine::start(&d, all(), Some(Die::AfterSettle("begin"))).go("r/up", &upload(3 * MB, 1)); Engine::start(&d, all(), None).cancel("r/up").unwrap(); assert_eq!(far::store("can2", |s| s.open.len()), 0);
}
#[test] fn a_consumer_group_with_a_rebalance() {
    let at = "kafka-1"; far::broker(at, |b| b.parts = vec![(0..5).map(|n| format!("a{n}")).collect(), (0..5).map(|n| format!("b{n}")).collect()]);
    let d = disk(&[("k", &format!(r#"{{"kind":"kafka.cluster","v":1,"args":{{"data":{{"brokers":"{at}"}}}}}}"#))]);
    let t = j(r#"{"verb":"far/on_message","v":1,"with":{"on":{"res":"k"}},"args":{"data":{"topic":"orders","group":"nebula","batch":2}}}"#);
    let started = |d: &Disk| d.now().starts.len(); let at_broker = || far::broker(at, |b| b.committed.clone());
    // one worker has both partitions. It dies after the runs are stored and before the ack
    let one = Engine::start(&d, all(), Some(Die::BeforeAck)); assert_eq!(one.poll_at("wf/t", "a", &t).unwrap_err().why, Why::Crash);
    assert_eq!((started(&d), at_broker().len(), d.now().acks.len()), (4, 0, 1));
    let dead = far::broker(at, |b| b.members[0].clone()); far::broker(at, |b| b.leave(&dead));                                // the broker notices: a rebalance
    // a second worker takes another seat, first. It gets p1, has no mark, and the broker never heard the ack: b0 and b1 come again and are known
    let two = Engine::start(&d, all(), None); far::broker(at, |b| b.join("other"));
    assert_eq!(two.poll_at("wf/t", "b", &t), Ok(0)); assert_eq!((started(&d), at_broker().get(&1)), (4, Some(&2)));
    far::broker(at, |b| b.leave("other"));
    // the first seat comes back: its old ack is sent, refused (another generation), and dropped; it goes on behind its own mark
    let one = Engine::start(&d, all(), None); one.poll_at("wf/t", "a", &t).unwrap();
    assert_eq!(d.now().log, ["ack refused: ILLEGAL_GENERATION: 1, now 5"]);
    for _ in 0..4 { let _ = two.poll_at("wf/t", "b", &t); let _ = one.poll_at("wf/t", "a", &t); }
    let mut all_of_them: Vec<String> = d.now().starts.values().map(|m| m.get("value").as_str().unwrap().to_owned()).collect(); all_of_them.sort();
    assert_eq!(all_of_them, ["a0", "a1", "a2", "a3", "a4", "b0", "b1", "b2", "b3", "b4"]);                                       // each once: none lost, none doubled
    assert_eq!(at_broker().values().copied().collect::<Vec<_>>(), [5, 5]);
    // the workflow is switched off: the seat is over; a stolen login makes the member leave the group
    two.off("wf/tx").unwrap(); let members = far::broker(at, |b| b.members.len()); two.revoke("k"); assert_eq!(far::broker(at, |b| b.members.len()), members - 1);
    // another trigger in the same group, alone, with an empty disk: it owns both partitions and starts behind the marks of the broker, not at 0
    far::broker(at, |b| b.members.clear()); let d2 = disk(&[("k", &format!(r#"{{"kind":"kafka.cluster","v":1,"args":{{"data":{{"brokers":"{at}"}}}}}}"#))]);
    assert_eq!(Engine::start(&d2, all(), None).poll_at("wf/other", "a", &t), Ok(0)); assert_eq!(started(&d2), 0); far::broker(at, |b| b.parts[1].push("b5".into()));
    assert_eq!(Engine::start(&d2, all(), None).poll_at("wf/other", "a", &t), Ok(1));
}
#[test] fn a_browser_session_cannot_be_undone() {
    let farm = |n: &str| disk(&[("w", &format!(r#"{{"kind":"browser.farm","v":1,"args":{{"data":{{"endpoint":"{n}"}}}}}}"#))]); let open = j(r#"{"verb":"far/session","v":1,"with":{"on":{"res":"w"}}}"#);
    let inner = [("fill", j(r##"{"verb":"far/fill","v":1,"with":{"on":{"node":"r/s"}},"args":{"data":{"url":"https://shop","entries":[{"selector":"#name","text":"ann"}]}}}"##)), ("buy", j(r##"{"verb":"far/press","v":1,"with":{"on":{"node":"r/s"}},"args":{"data":{"selector":"#buy"}}}"##))];
    // dies while the form is filled in: nothing was a `Write`, so a new window does it again
    let d = farm("shop1"); assert!(Engine::start(&d, all(), Some(Die::BeforeSettle("entry[#name]"))).scope("r/s", &open, &inner).is_err()); assert_eq!(Engine::start(&d, all(), None).scope("r/s", &open, &inner), Ok(State::Done(Json::Null)));
    assert_eq!(far::shop("shop1").iter().filter(|x| *x == "click #buy").count(), 1); let out = d.now().done["r/s/buy"].clone(); assert_eq!((out.get("text"), out.at("/file/len")), (&Json::text("Thank you, ann"), &Json::Num(90_000)));       // a picture is a file
    // dies after the click: r1's rule "do the whole scope again" would have bought twice
    let d = farm("shop2"); assert!(Engine::start(&d, all(), Some(Die::AfterSettle("press"))).scope("r/s", &open, &inner).is_err());
    let no = Engine::start(&d, all(), None).scope("r/s", &open, &inner).unwrap_err(); assert_eq!((no.why, no.text.as_str()), (Why::Unknown, "`press` of r/s/buy is not undone by a new session; a person decides")); assert_eq!(far::shop("shop2").iter().filter(|x| *x == "click #buy").count(), 1);
}

// ═══ the gaps of all entrants, and the other hits ══════════════════════════════════════════════
#[test] fn a_trigger_can_be_switched_on_again() {
    let log = serve("https://on.github.test", |_, n| Some((201, Json::map([("id", Json::Num(4 + n as i64))])))); let d = disk(&[("c", &bearer("t")), ("res_gh", r#"{"kind":"github.api","v":1,"with":{"login":{"cred":"c"}},"args":{"data":{"base_url":"https://on.github.test"}}}"#)]);
    let on = |repo: &str| j(&format!(r#"{{"verb":"more/on_push","v":1,"with":{{"on":{{"res":"res_gh"}}}},"args":{{"data":{{"repo":"{repo}"}}}}}}"#)); let e = Engine::start(&d, all(), None);
    e.on("wf/p", &on("a/one")).unwrap(); e.on("wf/p", &on("a/one")).unwrap(); e.off("wf/p").unwrap(); e.on("wf/p", &on("a/one")).unwrap(); e.off("wf/p").unwrap(); e.on("wf/p", &on("a/two")).unwrap();
    assert_eq!(sent(&log), ["POST /repos/a/one/hooks", "DELETE /repos/a/one/hooks/5", "POST /repos/a/one/hooks", "DELETE /repos/a/one/hooks/6", "POST /repos/a/two/hooks"]);
    // the answer of the registration was lost (`Write`): "off" does not say Ok
    let _ = Engine::start(&d, all(), Some(Die::BeforeSettle("add"))).on("wf/q", &on("a/x")); assert_eq!(Engine::start(&d, all(), None).off("wf/q").unwrap_err().why, Why::Unknown);
}
#[test] fn a_renamed_need_is_the_same_connection() {
    let log = serve("https://same.test", |_, _| Some((200, Json::Null))); let d = disk(&[("t", &bearer("T"))]);
    d.now().things.insert("api".into(), from_main("http.api", j(r#"{"base_url":"https://same.test"}"#), &j(r#"{"bearer_token":"t"}"#)));
    let call = j(r#"{"verb":"t/stamp","v":1,"with":{"on":{"res":"api"}}}"#); assert!(Engine::start(&d, all(), Some(Die::BeforeSettle("go"))).go("r/s", &call).is_err());
    let e = Engine::start(&d, all(), None); let before = e.identity("api").unwrap(); let old = d.now().things["api"].clone(); let (new, _) = e.upgrade(&old).unwrap(); d.now().things.insert("api".into(), new);       // `bearer_token` is `sign_in` now
    assert_eq!(e.identity("api").unwrap(), before); assert!(e.go("r/s", &call).is_ok()); let l = log.lock().unwrap(); assert_eq!((l.len(), l[0] == l[1]), (2, true));
}
#[test] fn two_tenants_see_nothing_of_each_other() {
    let log = serve("https://both.test", |_, _| Some((200, Json::Null))); let (a, b) = (put(Disk::of("acme"), &[("api", &open_api("https://both.test"))]), Disk::of("bolt")); let call = j(r#"{"verb":"t/stamp","v":1,"with":{"on":{"res":"api"}}}"#);
    Engine::start(&a, all(), None).go("r/1", &call).unwrap(); assert_eq!(head(&log.lock().unwrap()[0], "K"), "acme/r/1:go");
    let eb = Engine::start(&b, all(), None); assert_eq!(eb.missing(&call), ["/on: `api` does not exist"]); assert!(eb.go("r/1", &call).is_err());
    b.now().things.insert("api".into(), j(&open_api("https://both.test"))); eb.go("r/1", &call).unwrap(); assert_eq!(head(&log.lock().unwrap()[1], "K"), "bolt/r/1:go");             // the same run id, another key
}
#[test] fn the_committed_request_wins_and_a_refused_replay_is_no_answer() {
    let _g = MODEL.lock().unwrap(); *mine::SCRIPT.lock().unwrap() = vec![("stamp -> null", r#"{"text":"done","wishes":[]}"#), ("goal: g", r#"{"text":"","wishes":[{"id":"1","tool":"stamp","input":{}}]}"#)];
    let log = serve("https://clock.test", |_, _| Some((200, Json::Null))); let d = disk(&[("api", &open_api("https://clock.test"))]); let a = agent(r#"{"as":"stamp","call":{"verb":"t/stamp","v":1,"with":{"on":{"res":"api"}}}}"#);
    assert!(Engine::start(&d, all(), Some(Die::BeforeSettle("go"))).go("r/a", &a).is_err()); assert_eq!(Engine::start(&d, all(), None).go("r/a", &a), Ok(State::Done(Json::text("done"))));
    let l = log.lock().unwrap(); assert_eq!((l.len(), l[0] == l[1]), (2, true));                      // the same bytes under one key, although the body asked the clock again
}
#[test] fn two_wishes_with_one_id_are_two_calls() {
    let _g = MODEL.lock().unwrap(); *mine::SCRIPT.lock().unwrap() = vec![("post ->", r#"{"text":"done","wishes":[]}"#), ("goal: g", r#"{"text":"","wishes":[{"id":"","tool":"post","input":{"body":"to ann"}},{"id":"","tool":"post","input":{"body":"to bob"}}]}"#)];
    let log = serve("https://ids.test", |h, _| Some((200, h.body.clone()))); let d = disk(&[("api", &open_api("https://ids.test"))]);
    Engine::start(&d, all(), None).go("r/b", &agent(r#"{"as":"post","call":{"verb":"http/post","v":1,"with":{"on":{"res":"api"}},"args":{"data":{"path":"/m"},"sources":[{"at":"/body","hole":"body"}]}}}"#)).unwrap();
    assert_eq!(log.lock().unwrap().iter().map(|h| h.body.to_string()).collect::<Vec<_>>(), ["\"to ann\"", "\"to bob\""]);
}
#[test] fn a_secret_goes_only_to_the_hosts_on_its_list() {
    let logs: Vec<Log> = ["https://api.github.com", "https://github.evil.test", "https://evilgithub.test", "https://ghe.acme.io"].map(|b| serve(b, |_, _| Some((200, Json::Null)))).to_vec();
    let d = disk(&[("linear", r#"{"kind":"linear.key","v":1,"args":{"data":{"key":"L"}}}"#), ("pat", r#"{"kind":"github.pat","v":1,"args":{"data":{"token":"G"}}}"#), ("own", r#"{"kind":"github.pat","v":1,"hosts":["ghe.acme.io"],"args":{"data":{"token":"G"}}}"#),
        ("a", &api("https://api.github.com", "linear")), ("b", &api("https://github.evil.test", "pat")), ("c", &api("https://evilgithub.test", "pat")), ("d", &api("https://ghe.acme.io", "own")), ("e", &api("https://api.github.com", "own"))]);
    let e = Engine::start(&d, all(), None); let go = |x: &str| e.go(&format!("r/{x}"), &get(x)).map(drop).map_err(|f| f.text);
    assert_eq!([go("a"), go("b"), go("c"), go("d"), go("e")], [Err("`linear` does not go to api.github.com".into()), Err("`pat` does not go to github.evil.test".into()), Err("`pat` does not go to evilgithub.test".into()), Ok(()), Err("`own` does not go to api.github.com".into())]);
    assert_eq!(logs.iter().map(|l| l.lock().unwrap().len()).collect::<Vec<_>>(), [0, 0, 0, 1]); assert!(plug_http::HttpTarget::to("https://api.github.com:x@evil.test").is_err());
}
#[test] fn a_refused_read_is_kept_like_an_answer() {
    let log = serve("https://ensure.test", |h, n| Some(if h.method == "GET" && n == 1 { (404, Json::Null) } else { (200, Json::Null) })); let d = disk(&[("api", &open_api("https://ensure.test"))]); let c = j(r#"{"verb":"t/ensure","v":1,"with":{"on":{"res":"api"}}}"#);
    let _ = Engine::start(&d, all(), Some(Die::AfterSettle("create"))).go("r/e", &c); Engine::start(&d, all(), None).go("r/e", &c).unwrap(); assert_eq!(sent(&log), ["GET /thing", "POST /thing"]);
}
#[test] fn tokens_a_delay_a_loop_and_a_closed_question() {
    serve("https://talk.test", |h, _| Some((200, if h.path == "/talk" { j(r#"{"pieces":["Hel","lo"],"text":"Hello"}"#) } else { j(&format!(r#"{{"more":{}}}"#, h.body == Json::text("go"))) }))); let d = disk(&[("api", &open_api("https://talk.test"))]); let e = Engine::start(&d, all(), None);
    assert_eq!(e.go("r/t", &j(r#"{"verb":"t/talk","v":1,"with":{"on":{"res":"api"}}}"#)), Ok(State::Done(Json::text("Hello")))); assert_eq!(d.now().shown, [("r/t".to_string(), "Hel".to_string()), ("r/t".into(), "lo".into())]);
    let wait = j(r#"{"verb":"more/delay","v":1,"args":{"data":{"until":60}}}"#); assert_eq!(e.go("r/d", &wait), Ok(State::Waiting("second 60".into()))); d.now().clock = 60; assert_eq!(e.go("r/d", &wait), Ok(State::Done(Json::Null)));
    serve("https://slack.com/api", |_, _| Some((200, Json::Null))); let d = put(d, &[("c", &bearer("k")), ("sl", r#"{"kind":"slack.workspace","v":1,"with":{"login":{"cred":"c"}}}"#)]); let ask = j(r#"{"verb":"more/ask_approval","v":1,"with":{"on":{"res":"sl"}},"args":{"data":{"channel":"ops","text":"Pay?"}}}"#);
    let e = Engine::start(&d, all(), None); let yes = || j(r#"{"ok":true,"limit":5}"#);
    e.go("r/q", &ask).unwrap(); e.answer("r/q", yes()).unwrap(); assert_eq!(e.answer("r/q", j(r#"{"ok":false,"limit":0}"#)).unwrap_err().why, Why::Over); e.go("r/q2", &ask).unwrap(); e.cancel("r/q2").unwrap(); assert_eq!(e.answer("r/q2", yes()).unwrap_err().why, Why::Over);
}
#[test] fn export_and_import_ask_once_and_keep_the_names() {
    let d = disk(&[BASIC, ("r1", &pg("x1").replacen('{', r#"{"name":"Shop EU","#, 1)), ("r2", &pg("x2").replacen('{', r#"{"name":"Shop US","#, 1)), ("n1", &pg("y1")), ("n2", &pg("y2"))]); let e = Engine::start(&d, all(), None);
    let doc = j(r#"{"verb":"more/spread","v":2,"with":{"dbs":{"among":[{"as":"eu","res":"r1"},{"as":"us","res":"r2"},{"as":"old","res":"r1"}]}},"args":{"data":{"table":"t","rows":[]}}}"#); let out = e.export(&doc);
    assert_eq!(out.get("sources").to_string(), r#"[{"kind":"among","path":"/dbs","rows":[{"called":"Shop EU","name":"eu","needs":"postgres.database"},{"called":"Shop US","name":"us","needs":"postgres.database"},{"called":"Shop EU","name":"old","needs":"postgres.database"}]}]"#);
    let mut asked = vec![]; let back = e.import(&out, &mut |_, called| { asked.push(called.to_owned()); Some(if called == "Shop EU" { "n1" } else { "n2" }.into()) });
    assert_eq!((asked, e.missing(&back)), (vec!["Shop EU".to_string(), "Shop US".into()], vec![])); assert_eq!(back.get("sources").to_string(), r#"[{"kind":"among","path":"/dbs","rows":[{"id":"n1","name":"eu"},{"id":"n2","name":"us"},{"id":"n1","name":"old"}]}]"#);
    assert_eq!(e.missing(&e.import(&out, &mut |_, _| None)).len(), 3);                                // nobody chose: named, not guessed
}
#[test] fn the_catalog_shows_real_forms() {
    let t = plug_http::PLUGIN.things.iter().find(|t| t.def.key == "http.api").unwrap(); let url = &t.def.inputs[0];
    assert_eq!((url.name, url.doc, url.show), ("base_url", "Address of the API. Requests are sent below it and nowhere else.", &[("label", "Base URL"), ("placeholder", "https://api.example.com/v1")][..]));
}
#[test] fn an_account_that_a_person_signs_in_to() {
    let gh = serve("https://github.com", |h, n| Some(if n > 1 && h.body.get("refresh_token") != &Json::text(format!("refresh{}", n - 1)) { (400, Json::text("bad_refresh_token")) } else { (200, j(&format!(r#"{{"access_token":"access{n}","refresh_token":"refresh{n}","expires_at":{}}}"#, 100 * n))) }));
    let api_log = serve("https://api.github.com", |_, _| Some((200, Json::Null)));
    let d = disk(&[("app", r#"{"kind":"core.basic","v":1,"args":{"data":{"user":"client","password":"S"}}}"#), ("gha", r#"{"kind":"github.oauth_app","v":1,"with":{"client":{"cred":"app"}}}"#), ("ann", r#"{"kind":"github.oauth2","v":1,"with":{"app":{"res":"gha"}},"args":{"data":{"client_id":"client","scopes":["repo"]}}}"#), ("api", &api("https://api.github.com", "ann"))]);
    let e = Engine::start(&d, all(), None);
    assert_eq!(e.missing(&get("api")), ["/on -> api: /sign_in/signed/by -> ann: `github.oauth2`: a person has to sign in"]);
    assert_eq!(e.go("r/0", &get("api")).unwrap_err().why, Why::Later);
    assert_eq!(e.sign_in("ann").unwrap(), "https://github.com/login/oauth/authorize?client_id=client&scope=repo&redirect_uri=https://nebula.test/back?state=state-of-ann");
    assert!(e.came_back("ann", "state-of-eve", "code").is_err()); e.came_back("ann", "state-of-ann", "code1").unwrap(); assert_eq!(e.missing(&get("api")), Vec::<String>::new());
    e.go("r/1", &get("api")).unwrap(); d.now().clock = 150; e.go("r/2", &get("api")).unwrap(); d.now().clock = 250; Engine::start(&d, all(), None).go("r/3", &get("api")).unwrap();      // refreshed, also by another process
    assert_eq!(api_log.lock().unwrap().iter().map(|h| head(h, "Authorization")).collect::<Vec<_>>(), ["Bearer access1", "Bearer access2", "Bearer access3"]);
    assert_eq!((gh.lock().unwrap().len(), d.now().rows.len()), (3, 0)); assert!(!format!("{:?}", d.now().things["ann"]).contains("refresh3"));          // never in the ledger, and it does not print
}
#[test] fn a_secret_cannot_be_written_into_the_ledger() {
    let log = serve("https://leak.test", |_, _| Some((200, Json::Null))); let d = disk(&[("api", &open_api("https://leak.test"))]);
    let r = Registry::default().plug(nb_core::Plugin { key: "http", lock: "", verbs: plug_http::PLUGIN.verbs, things: plug_http::PLUGIN.things }).plug(nb_core::Plugin { key: "l", lock: "", verbs: &[leak::V], things: &[] });
    let no = Engine::start(&d, r, None).go("r/l", &j(r#"{"verb":"l/leak","v":1,"with":{"on":{"res":"api"}},"args":{"data":{"key":"S"}}}"#)).unwrap_err(); assert_eq!((no.text.as_str(), log.lock().unwrap().len()), ("step `go`: a secret cannot stand in a request that is written down", 0));
}
mod leak { use nb_sdk::*; use plug_http::{HttpApi, post}; #[verbs] impl Leak for On<HttpApi> { #[verb("leak", "x")] async fn leak(&self, key: Sealed, go: Step<Again>) -> Result<()> { self.send(go, post("/x").json(key.write())).await.map(drop) } } pub const V: &[Entry] = <On<HttpApi> as Leak>::VERBS; }
/// Author hit m7: two sets on one connection, both with a verb `list`; and a free verb of the same name beside them.
mod same_names { use nb_sdk::*; use plug_http::{HttpApi, get};
    #[verbs] impl Repos for On<HttpApi> { /// repos
        #[verb("repos_list", "List")] async fn list(&self) -> Result<Json> { Ok(self.read(get("/repos")).await?.body) } }
    #[verbs] impl Issues for On<HttpApi> { /// issues
        #[verb("issues_list", "List")] async fn list(&self) -> Result<Json> { Ok(self.read(get("/issues")).await?.body) } }
    /// a free one
    #[verb("list", "List")] pub fn list(x: Json) -> Result<Json> { Ok(x) }
    pub const ALL: &[&[Entry]] = &[<On<HttpApi> as Repos>::VERBS, <On<HttpApi> as Issues>::VERBS, &[verb::<list>()]]; }
#[test] fn two_sets_may_use_one_verb_name() {
    let log = serve("https://names.test", |_, _| Some((200, Json::Null))); let d = disk(&[("api", &open_api("https://names.test"))]);
    let e = Engine::start(&d, Registry::default().plug(nb_core::Plugin { key: "http", lock: "", verbs: plug_http::PLUGIN.verbs, things: plug_http::PLUGIN.things }).plug(nb_core::Plugin { key: "n", lock: "", verbs: same_names::ALL, things: &[] }), None);
    for (i, v) in ["n/repos_list", "n/issues_list"].iter().enumerate() { e.go(&format!("r/{i}"), &j(&format!(r#"{{"verb":"{v}","v":1,"with":{{"on":{{"res":"api"}}}}}}"#))).unwrap(); }
    assert_eq!(sent(&log), ["GET /repos", "GET /issues"]);
}
