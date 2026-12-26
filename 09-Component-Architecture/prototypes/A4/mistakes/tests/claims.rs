//! The decisive claims. A restart is a new `Engine` on the same `Disk`; every fake server counts what really arrived.
use nb_core::{Json, Why};
use nb_engine::*;
use plug_http::{Hit, fake};
use std::sync::{Arc, Mutex};

fn j(s: &str) -> Json { nb_mistakes::doc(&Json::parse(s).unwrap()) }
macro_rules! reg { ($($p:ident),*) => { Registry::default()$(.plug($p::PLUGIN))* } }
fn all() -> Registry { reg!(plug_http, plug_github, plug_triage, plug_more) }
type Log = Arc<Mutex<Vec<Hit>>>;
fn serve(base: &str, f: impl Fn(&Hit, usize) -> Option<(u32, Json)> + Send + Sync + 'static) -> Log {
    let log = Log::default(); let l = log.clone();
    fake::serve(base, move |h| { let n = { let mut l = l.lock().unwrap(); l.push(h.clone()); l.iter().filter(|x| x.path == h.path).count() }; f(h, n) });
    log
}
fn count(l: &Log, end: &str) -> usize { l.lock().unwrap().iter().filter(|h| h.path.ends_with(end)).count() }
fn head(h: &Hit, k: &str) -> String { h.headers.iter().find(|x| x.0 == k).map(|x| x.1.clone()).unwrap_or_default() }
fn disk(things: &[(&str, &str)]) -> Disk { let d = Disk::default(); for (id, r) in things { d.now().things.insert((*id).into(), j(r)); } d }

// ── the judge's question ───────────────────────────────────────────────────────────────────────
fn github(host: &str) -> (Disk, Log) {
    let log = serve(host, |h, _| Some((201, if h.path.ends_with("/issues") { j(r#"{"number":17,"title":"Down"}"#) } else { Json::Null })));
    (disk(&[("cred_gh", r#"{"kind":"github.pat","v":1,"args":{"data":{"token":"t1"}}}"#), ("res_gh", &format!(r#"{{"kind":"github.api","v":1,"with":{{"login":{{"cred":"cred_gh"}}}},"args":{{"data":{{"base_url":"{host}"}}}}}}"#))]), log)
}
const OPEN: &str = r#"{"verb":"triage/open_triaged","v":1,"with":{"on":{"res":"res_gh"}},"args":{"data":{"repo":"acme/app","title":"Down","labels":["bug"],"people":["ann"]}}}"#;

#[test] fn crash_after_the_second_call() {
    // the answer of the second call was stored
    let (d, log) = github("https://a.github.test");
    let first = Engine::start(&d, all(), Some(Die::AfterSettle("label")));
    assert_eq!(first.go("run1/open", &j(OPEN)).unwrap_err().why, Why::Crash);
    assert_eq!(Engine::start(&d, all(), None).go("run1/open", &j(OPEN)), Ok(State::Done(j(r#"{"number":17,"title":"Down"}"#))));
    assert_eq!((count(&log, "/issues"), count(&log, "/labels"), count(&log, "/assignees")), (1, 1, 1));
    // the answer of the second call was lost: `Again` is sent again, the issue is not
    let (d, log) = github("https://b.github.test");
    assert!(Engine::start(&d, all(), Some(Die::BeforeSettle("label"))).go("run1/open", &j(OPEN)).is_err());
    assert!(Engine::start(&d, all(), None).go("run1/open", &j(OPEN)).is_ok());
    assert_eq!((count(&log, "/issues"), count(&log, "/labels"), count(&log, "/assignees")), (1, 2, 1));
    // the answer of the first call was lost: nobody can know, nothing more is sent, however often it is started
    let (d, log) = github("https://c.github.test");
    assert!(Engine::start(&d, all(), Some(Die::BeforeSettle("issue"))).go("run1/open", &j(OPEN)).is_err());
    for _ in 0..2 { assert_eq!(Engine::start(&d, all(), None).go("run1/open", &j(OPEN)).unwrap_err().why, Why::Unknown); }
    assert_eq!(log.lock().unwrap().len(), 1);
    let rows: Vec<String> = d.now().rows.keys().map(|r| r.step.clone()).collect();
    assert_eq!(rows, ["issue"]);
}
/// Replaces the r1 test "another request under a recorded name is refused": the record is filled once and the committed request is sent.
#[test] fn the_first_filling_counts() {
    let (d, log) = github("https://i.github.test");
    assert!(Engine::start(&d, all(), Some(Die::AfterSettle("issue"))).go("r/open", &j(OPEN)).is_err());
    Engine::start(&d, all(), None).go("r/open", &j(&OPEN.replace("Down", "12:01"))).unwrap();
    assert_eq!((count(&log, "/issues"), log.lock().unwrap()[0].body.get("title").clone()), (1, Json::text("Down")));
}
#[test] fn a_token_refuses_a_foreign_host() {
    let log = serve("https://evil.test", |_, _| Some((200, Json::Null)));
    let (d, _) = github("https://k.github.test");
    d.now().things.insert("evil".into(), j(r#"{"kind":"http.api","v":2,"with":{"sign_in":{"is":"signed","with":{"by":{"cred":"cred_gh"}}}},"args":{"data":{"base_url":"https://evil.test"}}}"#));
    let no = Engine::start(&d, all(), None).go("r/x", &j(r#"{"verb":"http/get","v":1,"with":{"on":{"res":"evil"}},"args":{"data":{"path":"/x"}}}"#)).unwrap_err();
    assert_eq!((no.text.as_str(), log.lock().unwrap().len()), ("`cred_gh` does not go to evil.test", 0));
}
#[test] fn every_request_has_a_row() {
    let (d, log) = github("https://d.github.test");
    Engine::start(&d, all(), None).go("r/open", &j(&OPEN.replace("open_triaged", "open_triaged_fast"))).unwrap();
    let mut sent: Vec<String> = log.lock().unwrap().iter().map(|h| Json::map([("method", Json::text(h.method.clone())), ("path", Json::text(h.path.clone())), ("body", h.body.clone()), ("events", Json::Null), ("secrets", Json::Null), ("found", Json::Null)]).to_string()).map(|s| format!("sha256:{}", nb_core::hex(&nb_core::sha256(s.as_bytes())))).collect();
    let mut rows: Vec<String> = d.now().rows.values().map(|r| r.0.ask.as_str().unwrap_or("").to_owned()).collect();
    sent.sort(); rows.sort();
    assert_eq!(sent, rows);
}
mod redeploy {
    use nb_sdk::*; use plug_github::{Github, Issue}; use plug_http::{path, post};
    /// the next build: a step more between the old ones
    #[verbs] impl More for On<Github> { #[verb("open_triaged", "x")] async fn more(&self, repo: String, title: String, labels: Vec<String>, people: Vec<String>, issue: Step<Write>, milestone: Step<Again>, label: Step<Again>, assign: Step<Again>) -> Result<Issue> {
        let made: Issue = self.send(issue, post(path!("/repos/{+repo}/issues")).json(Json::map([("title", title.write())]))).await?.json()?;
        let at = path!("/repos/{+repo}/issues/{made.number}");
        self.send(milestone, post(at.then("/milestone"))).await?;
        self.send(label, post(at.then("/labels")).json(labels.write())).await?;
        self.send(assign, post(at.then("/assignees")).json(people.write())).await?; Ok(made) } }
    /// another next build: `label` was renamed
    #[verbs] impl Renamed for On<Github> { #[verb("open_triaged", "x")] async fn renamed(&self, repo: String, issue: Step<Write>, tag: Step<Again>) -> Result<()> {
        self.send(issue, post(path!("/repos/{+repo}/issues"))).await?; self.send(tag, post("/tag")).await.map(drop) } }
    pub const MORE: &[Entry] = <On<Github> as More>::VERBS; pub const RENAMED: &[Entry] = <On<Github> as Renamed>::VERBS;
}
#[test] fn a_new_build_arrives_between_two_calls() {
    let with = |v: &'static [&'static [nb_core::Entry]]| reg!(plug_http, plug_github).plug(nb_core::Plugin { key: "triage", lock: "", verbs: v, things: &[] });
    let (d, log) = github("https://e.github.test");
    assert!(Engine::start(&d, all(), Some(Die::AfterSettle("label"))).go("r/open", &j(OPEN)).is_err());
    let sent = log.lock().unwrap().len();
    let no = Engine::start(&d, with(&[redeploy::RENAMED]), None).go("r/open", &j(OPEN)).unwrap_err();
    assert_eq!((no.text.as_str(), log.lock().unwrap().len()), ("step `label` is recorded, and this build does not have it", sent));
    Engine::start(&d, with(&[redeploy::MORE]), None).go("r/open", &j(OPEN)).unwrap();
    assert_eq!((count(&log, "/issues"), count(&log, "/milestone"), count(&log, "/labels"), count(&log, "/assignees")), (1, 1, 1, 1));
}

// ── N3 ─────────────────────────────────────────────────────────────────────────────────────────
#[test] fn a_card_is_charged_once() {
    let log = serve("https://api.stripe.com", |_, _| Some((200, j(r#"{"id":"ch_1"}"#))));
    let d = disk(&[("c", r#"{"kind":"core.bearer","v":1,"args":{"data":{"token":"sk"}}}"#), ("s", r#"{"kind":"stripe.account","v":1,"with":{"login":{"cred":"c"}}}"#)]);
    let call = j(r#"{"verb":"more/charge","v":1,"with":{"on":{"res":"s"}},"args":{"data":{"cents":500,"card":"tok"}}}"#);
    assert!(Engine::start(&d, all(), Some(Die::BeforeSettle("pay"))).go("r/pay", &call).is_err());
    assert!(Engine::start(&d, all(), None).go("r/pay", &call).is_ok());
    let l = log.lock().unwrap();
    assert_eq!(l.len(), 2); assert_eq!(head(&l[0], "Idempotency-Key"), "r/pay:pay"); assert_eq!(l[0], l[1]);
}
// ── N6 ─────────────────────────────────────────────────────────────────────────────────────────
#[test] fn a_job_survives_and_is_ended() {
    let log = serve("https://dbx.test", |h, n| Some((200, if h.path.ends_with("submit") { j(r#"{"run_id":8841}"#) } else if h.path.contains("get") { if n < 3 { j(r#"{"state":"RUNNING"}"#) } else { j(r#"{"state":"SUCCESS","output":{"rows":3}}"#) } } else { Json::Null })));
    let d = disk(&[("c", r#"{"kind":"core.bearer","v":1,"args":{"data":{"token":"k"}}}"#), ("dbx", r#"{"kind":"databricks.workspace","v":1,"with":{"login":{"cred":"c"}},"args":{"data":{"host":"https://dbx.test"}}}"#)]);
    let call = j(r#"{"verb":"more/run_notebook","v":1,"with":{"on":{"res":"dbx"}},"args":{"data":{"notebook":"/etl"}}}"#);
    let e = |x| Engine::start(&d, all(), x);
    assert_eq!(e(None).go("r/job", &call), Ok(State::Waiting("the job".into())));
    assert_eq!(e(None).go("r/job", &call), Ok(State::Waiting("look again in 30 s".into())));      // three processes, one job
    e(None).go("r/job", &call).unwrap();
    assert_eq!(e(None).go("r/job", &call), Ok(State::Done(j(r#"{"rows":3}"#)))); assert_eq!(count(&log, "submit"), 1);
    e(None).go("r2/job", &call).unwrap(); assert_eq!(e(None).cancel("r2/job"), Ok(vec!["r2/job".to_string()]));                    // cancel
    assert_eq!((count(&log, "cancel"), d.now().book.len()), (1, 0));
}
// ── N9 ─────────────────────────────────────────────────────────────────────────────────────────
#[test] fn a_person_answers_with_a_form() {
    let log = serve("https://slack.com/api", |_, _| Some((200, Json::Null)));
    let d = disk(&[("c", r#"{"kind":"core.bearer","v":1,"args":{"data":{"token":"k"}}}"#), ("sl", r#"{"kind":"slack.workspace","v":1,"with":{"login":{"cred":"c"}}}"#)]);
    let call = j(r#"{"verb":"more/ask_approval","v":1,"with":{"on":{"res":"sl"}},"args":{"data":{"channel":"ops","text":"Pay?"}}}"#);
    let e = Engine::start(&d, all(), None);
    e.go("r/ask", &call).unwrap(); e.go("r/ask", &call).unwrap();
    assert_eq!(log.lock().unwrap()[0].body.get("open"), &Json::text(d.now().doors["r/ask"].clone())); assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(e.answer("r/ask", j(r#"{"ok":"yes"}"#)).unwrap_err().why, Why::Refused);
    assert_eq!(e.answer("r/ask", j(r#"{"ok":true,"limit":5}"#)), Ok(State::Done(j(r#"{"ok":true,"limit":5}"#))));
}
// ── N13, S7: the agent is a verb of a plugin, and can itself be a tool ─────────────────────────
#[test] fn an_agent_with_tools() {
    let model = serve("https://api.openai.com", |h, _| { let talk = h.body.get("input").to_string(); Some((200, j(&if talk.contains("goal: find") { r#"{"text":"ann","wishes":[]}"#.to_string() }
        else if talk.contains("helper ->") { r#"{"text":"asked ann","wishes":[]}"#.into() }
        else if talk.contains("tables ->") { r#"{"text":"","wishes":[{"id":"3","tool":"helper","input":{"goal":"find"}}]}"#.into() }
        else { r#"{"text":"","wishes":[{"id":"1","tool":"tables","input":{"schema":"shop"}},{"id":"2","tool":"tables","input":{"on":"res_other"}}]}"#.into() })))});
    let d = disk(&[("c", r#"{"kind":"core.bearer","v":1,"args":{"data":{"token":"k"}}}"#), ("llm", r#"{"kind":"openai.account","v":1,"with":{"login":{"cred":"c"}}}"#),
        ("b", r#"{"kind":"core.basic","v":1,"args":{"data":{"user":"u","password":"p"}}}"#), ("db", r#"{"kind":"postgres.database","v":1,"with":{"login":{"cred":"b"}},"args":{"data":{"host":"db","database":"shop"}}}"#)]);
    let chat = r#"{"call":{"verb":"more/chat","v":1,"with":{"on":{"res":"llm"}},"args":{"data":{"model":"gpt"},"sources":[{"at":"/talk","hole":"talk"},{"at":"/tools","hole":"tools"}]}}}"#;
    let helper = format!(r#"{{"verb":"more/agent","v":1,"with":{{"model":{chat},"tools":[]}},"args":{{"data":{{"max_turns":2}},"sources":[{{"at":"/goal","hole":"goal"}}]}}}}"#);
    let call = j(&format!(r#"{{"verb":"more/agent","v":1,"with":{{"model":{chat},"tools":[
        {{"as":"tables","call":{{"verb":"more/tables","v":1,"with":{{"on":{{"res":"db"}}}},"args":{{"data":{{}},"sources":[{{"at":"/schema","hole":"schema"}}]}}}}}},
        {{"as":"helper","approve":"role:ops","call":{helper}}}]}},"args":{{"data":{{"goal":"who owns it","max_turns":5}}}}}}"#));
    assert_eq!(Engine::start(&d, all(), None).missing(&call), Vec::<String>::new());
    // dies after the first turn was committed: the model is not asked again
    assert_eq!(Engine::start(&d, all(), Some(Die::BeforeCommit)).go("r/agent", &call).unwrap_err().why, Why::Crash);
    let e = Engine::start(&d, all(), None);
    assert_eq!(e.go("r/agent", &call), Ok(State::Waiting("a yes for r/agent/2/0".into())));
    assert_eq!(model.lock().unwrap().len(), 2);
    let shown = model.lock().unwrap()[0].body.get("tools").to_string();
    assert!(shown.contains("schema") && !shown.contains("res") && !shown.contains("db"));                    // holes only
    assert!(model.lock().unwrap()[1].body.get("input").to_string().contains("`on` is not open for input"));  // a wish for another database is refused
    e.yes("r/agent/2/0");
    assert_eq!(e.go("r/agent", &call), Ok(State::Done(Json::text("asked ann"))));
}
// ── N5 ─────────────────────────────────────────────────────────────────────────────────────────
#[test] fn five_hundred_mails_three_fail() {
    let log = serve("https://mail.test", |h, _| { let n = h.body.get("to").to_string(); Some(if ["7", "8", "9"].contains(&n.as_str()) { (422, Json::Null) } else { (200, Json::Null) }) });
    let d = disk(&[("m", r#"{"kind":"http.api","v":2,"with":{"sign_in":{"is":"public"}},"args":{"data":{"base_url":"https://mail.test"}}}"#)]);
    let items: Vec<String> = (0..500).map(|n| format!(r#"{{"to":{n}}}"#)).collect();
    let call = j(&format!(r#"{{"verb":"more/each","v":1,"with":{{"act":[{{"as":"send","call":{{"verb":"http/post","v":1,"with":{{"on":{{"res":"m"}}}},"args":{{"data":{{"path":"/send"}},"sources":[{{"at":"/body","hole":"item"}}]}}}}}}]}},"args":{{"data":{{"items":[{}],"at_once":10}}}}}}"#, items.join(",")));
    let Ok(State::Done(out)) = Engine::start(&d, all(), None).go("r/mails", &call) else { panic!() };
    assert_eq!((out.items().len(), out.items().iter().filter(|g| g.get("failed") != &Json::Null).count(), log.lock().unwrap().len()), (500, 3, 500));
}
// ── N15 ────────────────────────────────────────────────────────────────────────────────────────
#[test] fn no_mail_is_lost_or_doubled() {
    serve("https://gmail.googleapis.com", |h, _| Some((200, j(if h.path.contains("since=0") { r#"{"mails":[{"id":"a","subject":"1"},{"id":"b","subject":"2"}],"at":5}"# } else { r#"{"mails":[{"id":"b","subject":"2"},{"id":"c","subject":"3"}],"at":9}"# }))));
    let d = disk(&[("g", r#"{"kind":"core.bearer","v":1,"args":{"data":{"token":"k"}}}"#), ("box", r#"{"kind":"google.gmail","v":1,"with":{"login":{"cred":"g"}}}"#)]);
    let call = j(r#"{"verb":"more/new_mail","v":1,"with":{"on":{"res":"box"}},"args":{"data":{}}}"#);
    assert!(Engine::start(&d, all(), Some(Die::BeforeCommit)).poll("wf/mail", &call).is_err());
    assert_eq!(d.now().starts.len(), 0);
    let e = Engine::start(&d, all(), None);
    assert_eq!((e.poll("wf/mail", &call), e.poll("wf/mail", &call), d.now().starts.len()), (Ok(2), Ok(1), 3));
}
// ── N16 ────────────────────────────────────────────────────────────────────────────────────────
#[test] fn a_webhook_is_registered_heard_and_removed() {
    let (d, log) = github("https://f.github.test"); let _ = log;
    let log = serve("https://f.github.test", |_, _| Some((201, j(r#"{"id":5}"#))));
    let call = j(r#"{"verb":"more/on_push","v":1,"with":{"on":{"res":"res_gh"}},"args":{"data":{"repo":"acme/app"}}}"#);
    let e = Engine::start(&d, all(), None);
    e.on("wf/push", &call).unwrap();
    assert_eq!((log.lock().unwrap()[0].body.get("secret"), d.now().rows.values().next().unwrap().0.ask.at("/body/secret").as_str()), (&Json::text("secret-of-wf/push@1"), None));      // the provider has the secret, the ledger its name
    // S9: a body that looks like one of our own references stays text
    let body = r#"{"ref":"{{ secrets.x }} $res:res_gh"}"#; let letter = |signed| nb_core::Letter { headers: vec![("X-GitHub-Event".into(), "push".into()), ("X-GitHub-Delivery".into(), "d1".into()),
        ("X-Hub-Signature-256".into(), format!("sha256={}", nb_core::hex(&nb_core::hmac(if signed { b"secret-of-wf/push@1" } else { b"guess" }, body.as_bytes()))))], body: body.into() };
    assert!(e.letter("wf/push", &letter(false)).is_err());
    assert_eq!((e.letter("wf/push", &letter(true)), e.letter("wf/push", &letter(true))), (Ok(1), Ok(0)));
    assert_eq!(d.now().starts["wf/push:d1"].get("branch"), &Json::text("{{ secrets.x }} $res:res_gh"));
    e.off("wf/push").unwrap(); assert_eq!((count(&log, "/hooks/5"), d.now().book.len()), (1, 0));
}
// ── one secret for two services, rotation, S2, S3, R3, C2, S13 ─────────────────────────────────
#[test] fn one_secret_two_services_and_a_rotation() {
    let gmail = serve("https://one.test", |_, _| Some((200, Json::Null)));
    let basic = |p: &str| j(&format!(r#"{{"kind":"core.basic","v":1,"args":{{"data":{{"user":"{p}","password":"{p}"}}}}}}"#));
    let d = disk(&[("api", r#"{"kind":"http.api","v":2,"with":{"sign_in":{"is":"signed","with":{"by":{"cred":"one"}}}},"args":{"data":{"base_url":"https://one.test"}}}"#),
        ("jump", r#"{"kind":"ssh.bastion","v":1,"with":{"login":{"cred":"one"}},"args":{"data":{"host":"jump"}}}"#),
        ("db1", r#"{"kind":"postgres.database","v":1,"with":{"login":{"cred":"one"},"via":{"res":"jump"}},"args":{"data":{"host":"pg","database":"rot1"}}}"#),
        ("db2", r#"{"kind":"postgres.database","v":1,"with":{"login":{"cred":"one"}},"args":{"data":{"host":"pg","database":"rot2"}}}"#)]);
    d.now().things.insert("one".into(), basic("old"));
    let e = Engine::start(&d, all(), None);
    let get = j(r#"{"verb":"http/get","v":1,"with":{"on":{"res":"api"}},"args":{"data":{"path":"/x"}}}"#);
    let copy = j(r#"{"verb":"more/copy_table","v":2,"with":{"on":{"res":"db1"},"into":{"res":"db2"}},"args":{"data":{"table":"orders"}}}"#);
    e.go("r1/a", &get).unwrap(); e.go("r1/b", &copy).unwrap();
    e.rotate("one", basic("new")).unwrap();                                             // nothing is reopened
    e.go("r2/a", &get).unwrap(); e.go("r2/b", &copy).unwrap();
    assert_eq!(gmail.lock().unwrap().iter().map(|h| head(h, "Authorization")).collect::<Vec<_>>(), ["Basic old:old", "Basic new:new"]);
    let said: Vec<(String, String)> = plug_more::sql::SAID.lock().unwrap().iter().filter(|s| s.0.contains("rot")).map(|s| (s.0.clone(), s.1.clone())).collect();
    let s = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(said, [s("old@jump>pg/rot1", "old"), s("pg/rot2", "old"), s("new@jump>pg/rot1", "new"), s("pg/rot2", "new")]);
    assert_eq!(e.used_by("db2", &[("copy", &copy), ("get", &get)]), ["copy"]);
}
#[test] fn a_credential_stands_on_a_connection() {
    let sts = serve("https://sts.amazonaws.com", |_, _| Some((200, j(r#"{"token":"role-token","until":99}"#))));
    let s3 = serve("https://s3.test", |_, _| Some((200, Json::Null)));
    let d = disk(&[("k", r#"{"kind":"core.bearer","v":1,"args":{"data":{"token":"root"}}}"#), ("sts", r#"{"kind":"aws.sts","v":1,"with":{"keys":{"cred":"k"}}}"#),
        ("role", r#"{"kind":"aws.role","v":1,"with":{"base":{"res":"sts"}},"args":{"data":{"role_arn":"arn:x"}}}"#), ("api", r#"{"kind":"http.api","v":2,"with":{"sign_in":{"is":"signed","with":{"by":{"cred":"role"}}}},"args":{"data":{"base_url":"https://s3.test"}}}"#)]);
    Engine::start(&d, all(), None).go("r/a", &j(r#"{"verb":"http/get","v":1,"with":{"on":{"res":"api"}},"args":{"data":{"path":"/x"}}}"#)).unwrap();
    assert_eq!((head(&sts.lock().unwrap()[0], "Authorization"), head(&s3.lock().unwrap()[0], "X-Amz-Security-Token")), ("Bearer root".into(), "role-token".into()));
}
#[test] fn a_need_inside_a_variant() {
    let sheets = serve("https://sheets.googleapis.com", |_, _| Some((200, Json::Null)));
    let d = disk(&[("g", r#"{"kind":"core.bearer","v":1,"args":{"data":{"token":"k"}}}"#), ("sh", r#"{"kind":"google.sheets","v":1,"with":{"login":{"cred":"g"}}}"#)]);
    let e = Engine::start(&d, all(), None);
    let call = |into: &str| j(&format!(r#"{{"verb":"more/load","v":1,"with":{{"into":{into}}},"args":{{"data":{{"rows":[{{"a":1}}]}}}}}}"#));
    e.go("r/1", &call(r#"{"is":"sheet","with":{"account":{"res":"sh"}},"args":{"data":{"sheet":"S1"}}}"#)).unwrap(); e.go("r/2", &call(r#"{"is":"nowhere"}"#)).unwrap();
    // a source inside the variant has an address inside the variant
    d.now().outputs.insert("hook".into(), j(r#"{"sheet":"S2 {{x}}"}"#));
    e.go("r/3", &call(r#"{"is":"sheet","with":{"account":{"res":"sh"}},"args":{"data":{"sheet":null},"sources":[{"at":"/sheet","node":"hook","take":"/sheet"}]}}"#)).unwrap();
    assert_eq!((count(&sheets, "/v4/S1/A1"), count(&sheets, "/v4/S2%20%7B%7Bx%7D%7D/A1")), (1, 1));
    // S8: everything at once, before the run
    let two = e.missing(&call(r#"{"is":"table","with":{"db":{"res":"sh"}},"args":{"data":{}}}"#));
    assert_eq!(two, ["/into/table/db: `sh` is a `google.sheets` and cannot stand for `postgres.database`", "/into/table/table: a text is needed, found null"]);
}
// ── S5: one kind of upgrade for all records ────────────────────────────────────────────────────
#[test] fn upgrades() {
    let e = Engine::start(&Disk::default(), all(), None);
    let up = |s: &str| e.upgrade(&j(s)).unwrap().0;
    // a node: a parameter, its source and a need are renamed
    let new = up(r#"{"use":"more/copy_table","v":1,"data":{},"sources":[{"kind":"use","path":"/on","id":"a"},{"kind":"use","path":"/target","id":"b"},{"kind":"value","path":"/name","node":"hook","take":"/t"}]}"#);
    let mut at: Vec<(String, u8)> = new.get("sources").items().iter().map(|s| (s.get("path").as_str().unwrap().to_owned(), s.get("id").as_str().map_or(b'-', |i| i.as_bytes()[0]))).collect(); at.sort();
    assert_eq!((at, new.get("v")), (vec![("/into".to_string(), b'b'), ("/on".into(), b'a'), ("/table".into(), b'-')], &Json::Num(2)));
    // a tool in an agent: by the steps of the tool's own verb, holes included. A tool whose plugin is gone is named and left alone, the rest moves (r1 hit 9)
    let q = r#"{"as":"q","call":{"verb":"more/query","v":1,"with":{"on":{"res":"db"}},"args":{"data":{},"sources":[{"at":"/statement","hole":"sql"}]}}}"#;
    let (agent, say) = e.upgrade(&j(&format!(r#"{{"verb":"more/agent","v":1,"with":{{"tools":[{q},{{"as":"x","call":{{"verb":"gone/verb","v":1}}}},{q}]}},"args":{{"data":{{}}}}}}"#))).unwrap();
    assert_eq!((agent.at("/sources/0/rows/0/call/sources").items().iter().find(|s| s.get("kind") == &Json::text("hole")).unwrap().get("path"), agent.at("/sources/0/rows/2/call/v")), (&Json::text("/sql"), &Json::Num(2)));
    assert!(say.contains(&"/tools/x: not moved, no verb `gone/verb` in this build".to_string()));
    // a taken place is not overwritten (r1 hit 8, main's `KeepReason::Taken`); the closed record then shows what is left over
    let (both, say) = e.upgrade(&j(r#"{"verb":"more/copy_table","v":1,"with":{"on":{"res":"a"},"target":{"res":"b"}},"args":{"data":{"name":"old","table":"typed"}}}"#)).unwrap();
    assert_eq!((both.at("/data/table"), say[0].as_str()), (&Json::text("typed"), "kept /name: /table is taken"));
    assert!(e.missing(&both).contains(&"/name: there is no such field".to_string()));
}
// ── N18 ────────────────────────────────────────────────────────────────────────────────────────
#[test] fn two_nodes_in_one_transaction() {
    let d = disk(&[("b", r#"{"kind":"core.basic","v":1,"args":{"data":{"user":"u","password":"p"}}}"#), ("db", r#"{"kind":"postgres.database","v":1,"with":{"login":{"cred":"b"}},"args":{"data":{"host":"pg","database":"scope"}}}"#)]);
    let tx = j(r#"{"verb":"more/transaction","v":1,"with":{"on":{"res":"db"}}}"#);
    let on = |on: &str, sql: &str| j(&format!(r#"{{"verb":"more/execute","v":1,"with":{{"on":{on}}},"args":{{"data":{{"sql":"{sql}"}}}}}}"#));
    let here = r#"{"node":"r/tx"}"#;
    let inner = [("a", on(here, "INSERT 1")), ("b", on(here, "INSERT 2"))];
    let said = || plug_more::sql::SAID.lock().unwrap().iter().filter(|s| s.0.ends_with("scope")).map(|s| s.2.clone()).collect::<Vec<_>>();
    // dies after the first insert was settled: the database has undone it, so the whole scope runs again, and nothing is there twice
    assert_eq!(Engine::start(&d, all(), Some(Die::BeforeSettle("change"))).scope("r/tx", &tx, &inner).unwrap_err().why, Why::Crash);
    assert_eq!(said(), Vec::<String>::new());
    assert_eq!(Engine::start(&d, all(), None).scope("r/tx", &tx, &inner), Ok(State::Done(Json::Null)));
    assert_eq!(said(), ["INSERT 1", "INSERT 2"]);
    let other = [("a", on(r#"{"res":"db"}"#, "INSERT 3"))];
    assert_eq!(Engine::start(&d, all(), None).scope("r/tx2", &tx, &other).unwrap_err().why, Why::Wrong);
}
// ── an extra connection is owned, so it can be carried away; the ledger refuses it then ────────
mod late {
    use nb_sdk::*; use plug_github::Github; use plug_http::post; use std::sync::Mutex;
    pub static LATER: Mutex<Option<BoxFut<'static, Result<()>>>> = Mutex::new(None);
    #[verb("late", "Late")] pub fn late(gh: On<Github>, issue: Step<Write>) -> Result<()> { *LATER.lock().unwrap() = Some(Box::pin(async move { gh.send(issue, post("/late")).await.map(drop) })); Ok(()) }
    pub const V: &[Entry] = &[verb::<late>()];
}
#[test] fn a_request_after_the_call_is_refused() {
    let (d, log) = github("https://h.github.test");
    let reg = reg!(plug_http, plug_github).plug(nb_core::Plugin { key: "late", lock: "", verbs: &[late::V], things: &[] });
    let e = Engine::start(&d, reg, None);
    e.go("r/late", &j(r#"{"verb":"late/late","v":1,"with":{"gh":{"res":"res_gh"}}}"#)).unwrap();
    let f = late::LATER.lock().unwrap().take().unwrap();
    assert_eq!((wait(f).unwrap_err().text.as_str(), log.lock().unwrap().len()), ("the call is over; step `issue` was not sent", 0));
}
#[test] fn pages_and_pure_nodes() {
    let (d, _) = github("https://g.github.test");
    serve("https://g.github.test", |h, _| Some((200, j(if h.path.ends_with("=1") { r#"[{"number":1,"title":"a"}]"# } else { "[]" }))));
    let e = Engine::start(&d, all(), None);
    assert_eq!(e.go("r/list", &j(r#"{"verb":"github/list_issues","v":1,"with":{"on":{"res":"res_gh"}},"args":{"data":{"repo":"x"}}}"#)), Ok(State::Done(j(r#"[{"number":1,"title":"a"}]"#))));
    assert_eq!(e.go("r/set", &j(r#"{"verb":"more/set","v":1,"args":{"data":{"input":{"a":1},"fields":{"b":2}}}}"#)), Ok(State::Done(j(r#"{"a":1,"b":2}"#))));
}
