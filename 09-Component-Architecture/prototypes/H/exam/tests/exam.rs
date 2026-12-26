//! The exam of extra time. Probes of judge 1 (`judge1/tests/{three,hostile}.rs`) and judge 2 (`mine/tests/{mine,graft,wake}.rs`, `judge/examples/*.rs`), written again with asserts.
use b::{block_on, engine::*, json::Json, nodes::{Api, CATALOG}, prelude::*, record::Call as Doc, store::*, world};
use exam::ENTRIES;
use std::sync::{Arc, Mutex, MutexGuard, atomic::Ordering::SeqCst};
static ONE: Mutex<()> = Mutex::new(()); // the fake clock belongs to everybody, so one test at a time
fn alone() -> MutexGuard<'static, ()> { let g = ONE.lock().unwrap_or_else(|e| e.into_inner()); world::CLOCK.store(0, SeqCst); g }
fn j(t: &str) -> Json { Json::parse(t).unwrap() }
fn eng(s: &Arc<Store>, h: &str) -> Engine { with(s, h, &[]) }
fn with(s: &Arc<Store>, h: &str, more: &[ComponentDefinition]) -> Engine { let e = Engine::new(&[CATALOG, ENTRIES, more].concat(), s.clone()); e.save("api", &format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://{h}","auth":{{"nobody":{{}}}}}}}}"#)); e }
fn doc(k: &str, need: &str, d: &str) -> Doc { Doc::parse(&format!(r#"{{"use":"{k}","v":1,"data":{{"{need}":null{}{d}}},"sources":[{{"kind":"use","path":"/{need}","id":"api","of":"http.api"}}]}}"#, if d.is_empty() { "" } else { "," })).unwrap() }
fn say(h: &str, l: &str, r: &str) { world::at(h, |s| s.replies.entry(l.into()).or_default().push(j(r))) }
fn verbs(h: &str) -> Vec<String> { world::log(h).iter().map(|l| l.split(' ').take(2).collect::<Vec<_>>().join(" ")).collect() }
fn go(e: &Engine, who: &str, d: &Doc) -> Result<Ended, Fault> { e.bind(d, &Default::default()).map_err(|r| Fault::bad(format!("{} {}", r[0].at, r[0].why)))?; block_on(e.step(who, d, &Json::Null)) }
fn done(r: Result<Ended, Fault>) -> String { match r { Ok(Ended::Done(v)) => v.to_string(), other => panic!("not done: {other:?}") } }
fn token(r: Result<Ended, Fault>) -> String { match r { Ok(Ended::Waits { token, .. }) => token, other => panic!("does not wait: {other:?}") } }
fn letter(e: &Engine, heads: &[(&str, String)], raw: &str) -> Result<Heard<(String, Json)>, Fault> { block_on(e.hook("t", Moment::Delivery(heads.iter().map(|(a, b)| (a.to_string(), b.clone())).collect(), raw.into()))) }

#[test] fn e1_canary() { let _g = alone();
    let d = doc("deploy.canary", "on", r#""image":"i""#);
    let run = |h: &str, after: &dyn Fn(&Engine, &str) -> String| { let s = Arc::<Store>::default(); say(h, "POST /deploys", r#"{"id":"d7"}"#); let t = token(go(&eng(&s, h), "r", &d));
        token(go(&eng(&s, h), "r", &d)); assert_eq!(verbs(h), ["POST /deploys"], "a restart in the wait sends nothing"); let said = after(&eng(&s, h), &t); let _ = go(&eng(&s, h), "r", &d); (said, verbs(h)) };
    let yes = run("c.yes", &|e, t| { e.answer(t, j(r#"{"promote":true}"#)).unwrap(); done(go(e, "r", &d)) }); assert_eq!(yes, ("\"promoted\"".into(), vec!["POST /deploys".into(), "PUT /deploys/d7".into()]));
    let no = run("c.no", &|e, t| { e.answer(t, j(r#"{"promote":false}"#)).unwrap(); done(go(e, "r", &d)) }); assert_eq!(no, ("\"rolled back\"".into(), vec!["POST /deploys".into(), "DELETE /deploys/d7".into()]));
    let off = run("c.cancel", &|e, _| format!("{}", block_on(e.cancel("r")).unwrap().unknown.len())); assert_eq!(off, ("0".into(), vec!["POST /deploys".into(), "DELETE /deploys/d7".into()]));
    let late = run("c.late", &|e, _| { world::CLOCK.fetch_add(3601, SeqCst); done(go(e, "r", &d)) }); assert_eq!(late, ("\"rolled back: nobody answered\"".into(), vec!["POST /deploys".into(), "DELETE /deploys/d7".into()]));
}
#[derive(Data)] pub struct Ch { id: Option<String> }
#[derive(Data)] pub struct Yes { ok: bool }
#[derive(Write)] #[http(POST "/charges", keyed, gives = Ch)] pub struct Pay { cents: i64 }
#[derive(Write)] #[http(POST "/mails", keyed)] pub struct Mail { about: String }
/// Charge, ask, mail
#[derive(Form)] pub struct PayThenAsk { on: Use<Api>, cents: i64, pay: May<Pay>, mail: May<Mail> }
impl Component for PayThenAsk { const KEY: &'static str = "judge.pay_then_ask"; type Gives = Wait<Yes, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Yes, String>> { let c = cx.send(self.pay, &self.on, &Pay { cents: self.cents }).await?; let yes = cx.ask("Send the receipt?").answer().await?; if yes.ok { cx.send(self.mail, &self.on, &Mail { about: c.id.unwrap_or_default() }).await?; } Ok(Wait::done("ok".into())) } }
#[test] fn e1_money_is_taken_once() { let _g = alone(); // judge 1: B3 charged twice here, without any crash
    let s = Arc::<Store>::default(); let e = with(&s, "money", entries![PayThenAsk]); let d = doc("judge.pay_then_ask", "on", r#""cents":900"#); let t = token(go(&e, "r", &d)); e.answer(&t, j(r#"{"ok":true}"#)).unwrap(); done(go(&e, "r", &d)); done(go(&e, "r", &d)); assert_eq!(verbs("money"), ["POST /charges", "POST /mails"]);
}
#[test] fn e2_slack() { let _g = alone();
    // The two services print these numbers in their own documentation, so the arithmetic is not only checked against itself.
    assert_eq!(world::mac("It's a Secret to Everybody", "Hello, World!"), "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17");
    assert_eq!(world::mac("8f742231b10e8888abcd99yyyzzz85a5", "v0:1531420618:token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"), "a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503");
    let s = Arc::<Store>::default(); let e = eng(&s, "slack"); let d = |c: &str| Doc::parse(&format!(r#"{{"use":"slack.on_mention","v":1,"data":{{"signing_secret":"sss"{c}}}}}"#)).unwrap();
    let address = e.paste("t"); block_on(e.hook("t", Moment::On(&d("")))).unwrap(); assert!(verbs("slack").is_empty(), "nothing is registered");
    let sign = |raw: &str| [("x-slack-request-timestamp", "100".to_string()), ("x-slack-signature", format!("v0={}", world::mac("sss", &format!("v0:100:{raw}"))))];
    let raw = "{ \"type\":\"event_callback\",  \"event_id\":\"E1\", \"event\":{\"channel\":\"C\",\"user\":\"U\",\"text\":\"h\\u0069\"} }"; // spaces and an escape: parsed and printed again it would be other bytes
    for _ in 0..2 { assert!(letter(&e, &sign(raw), raw).is_ok()); } assert_eq!(e.space.keys("t/run/").len(), 1, "a repeated letter gives no second run");
    assert!(letter(&eng(&s, "slack"), &sign(raw), raw).is_ok()); assert_eq!(e.space.keys("t/run/").len(), 1, "nor after a restart");
    assert!(letter(&e, &sign(raw), &raw.replace("\"U\"", "\"X\"")).is_err()); assert!(letter(&e, &[("x-slack-signature", format!("v0={}", world::mac("sss", raw)))], raw).is_err()); assert!(letter(&e, &[], raw).is_err());
    let ask = r#"{"type":"url_verification","challenge":"3eZ"}"#; assert!(matches!(letter(&e, &sign(ask), ask).unwrap(), Heard::Reply(w) if w == "3eZ"));
    block_on(e.hook("t", Moment::On(&d(r#","channel":"other""#)))).unwrap(); assert_eq!(e.paste("t"), address, "an edit keeps the pasted address"); let two = raw.replace("E1", "E2"); let _ = letter(&e, &sign(&two), &two); assert_eq!(e.space.keys("t/run/").len(), 1, "and the edit is in force");
}
#[test] fn e3_airtable() { let _g = alone(); let h = "a.test";
    let s = Arc::<Store>::default(); let e = eng(&s, h); for (i, end) in [("ach1", 604_800), ("ach2", 1_209_600)] { say(h, "POST /v0/bases/app1/webhooks", &format!(r#"{{"id":"{i}","macSecretBase64":"SGVsbG8=","expirationTime":{end}}}"#)); }
    for w in ["ach1", "ach2"] { say(h, &format!("GET /v0/bases/app1/webhooks/{w}/payloads?cursor=1"), r#"{"payloads":[{"baseTransactionNumber":4,"timestamp":"t","x":{}}],"cursor":2,"mightHaveMore":true}"#); say(h, &format!("GET /v0/bases/app1/webhooks/{w}/payloads?cursor=2"), r#"{"payloads":[{"baseTransactionNumber":5,"timestamp":"t"}],"cursor":3,"mightHaveMore":false}"#); say(h, &format!("GET /v0/bases/app1/webhooks/{w}/payloads?cursor=3"), r#"{"payloads":[],"cursor":3,"mightHaveMore":false}"#); }
    block_on(e.hook("t", Moment::On(&doc("airtable.on_change", "airtable", r#""base":"app1","what":{}"#)))).unwrap(); let raw = r#"{"base":{"id":"app1"}}"#; let sig = [("X-Airtable-Content-MAC", world::mac("Hello", raw))];
    assert!(letter(&e, &[], raw).is_err()); assert!(letter(&e, &[("X-Airtable-Content-MAC", world::mac("SGVsbG8=", raw))], raw).is_err()); assert!(!verbs(h).iter().any(|l| l.starts_with("GET")), "a forged letter does not even make it look");
    letter(&e, &sig, raw).unwrap(); let runs = e.space.keys("t/run/"); assert_eq!(runs.len(), 2, "{runs:?}"); letter(&eng(&s, h), &sig, raw).unwrap(); assert_eq!(e.space.keys("t/run/").len(), 2); assert_eq!(world::log(h).last().unwrap().split(' ').nth(1).unwrap(), "/v0/bases/app1/webhooks/ach1/payloads?cursor=3", "the cursor moved");
    block_on(e.hook("t", Moment::Clock)).unwrap(); assert!(!verbs(h).iter().any(|l| l.starts_with("DELETE"))); world::CLOCK.store(604_000, SeqCst); block_on(e.hook("t", Moment::Clock)).unwrap(); assert_eq!(verbs(h).iter().filter(|l| l.starts_with("POST")).count(), 2, "renewed before the seven days are over");
    letter(&e, &sig, raw).unwrap(); assert_eq!(e.space.keys("t/run/").len(), 2, "the new hook starts its cursor again, the ids are known"); block_on(e.hook("t", Moment::Off)).unwrap(); for w in ["ach1", "ach2"] { assert_eq!(verbs(h).iter().filter(|l| **l == format!("DELETE /v0/bases/app1/webhooks/{w}")).count(), 1); } assert!(matches!(letter(&e, &sig, raw).unwrap(), Heard::Nothing)); assert_eq!(e.space.keys("t/run/").len(), 2, "after off a letter is nobody's");
    let clear = format!("{:?}", s.ledger.lock().unwrap().values().map(|r| if let LedgerRow::Done { reply, .. } = r { reply.to_string() } else { String::new() }).collect::<Vec<_>>()); assert!(!clear.contains("SGVsbG8"), "the secret of the service is sealed in the ledger");
}
#[test] fn e4_salesforce() { let _g = alone();
    let d = doc("salesforce.bulk_load", "salesforce", r#""object":"Account","csv":"a""#); let deletes = |h: &str| verbs(h).iter().filter(|l| *l == "DELETE /jobs/ingest/7").count();
    let start = |h: &str, state: &str| { let s = Arc::<Store>::default(); say(h, "POST /jobs/ingest", r#"{"id":"7"}"#); say(h, "GET /jobs/ingest/7", r#"{"state":"InProgress"}"#); say(h, "GET /jobs/ingest/7", &format!(r#"{{"state":"{state}","numberRecordsProcessed":3}}"#)); say(h, "GET /jobs/ingest/7/failedResults", r#"{"rows":["x"]}"#); let _ = go(&eng(&s, h), "r", &d); s };
    let on = |s: &Arc<Store>, h: &str| { world::CLOCK.fetch_add(31, SeqCst); go(&eng(s, h), "r", &d) }; let until = |s: &Arc<Store>, h: &str| { for _ in 0..4 { let r = on(s, h); if !matches!(r, Ok(Ended::Waits { .. })) { return r } } panic!("never ends") };
    let s = start("sf.done", "JobComplete"); assert_eq!(done(until(&s, "sf.done")), r#"{"failed":["x"],"processed":3}"#); assert_eq!(deletes("sf.done"), 1); let s = start("sf.failed", "Failed"); assert!(until(&s, "sf.failed").is_err()); block_on(eng(&s, "sf.failed").cancel("r")).unwrap(); println!("failed job, deletes: {}", deletes("sf.failed")); assert_eq!(deletes("sf.failed"), 1);
    let s = start("sf.crash", "JobComplete"); s.crash_at("before the commit"); let gets = || verbs("sf.crash").iter().filter(|l| l.starts_with("GET")).count(); let _ = until(&s, "sf.crash"); let was = gets(); assert_eq!(done(until(&s, "sf.crash")), r#"{"failed":["x"],"processed":3}"#); println!("E4 crash after the last DELETE: {} deletes, {} looks more", deletes("sf.crash"), gets() - was); assert_eq!((deletes("sf.crash"), gets()), (1, was), "the job is gone at the service, so nobody asks for it again");
    let s = start("sf.off", "InProgress"); let c = block_on(eng(&s, "sf.off").cancel("r")).unwrap(); assert_eq!((c.unknown.len(), deletes("sf.off")), (0, 1));
}
#[test] fn e4_rabbit() { let _g = alone(); let s = Arc::<Store>::default();
    let put = |l: &[&str]| amqp::broker("b.mq", |b| b.ready.extend(l.iter().map(|i| amqp::Message { id: (*i).into(), body: format!("body {i}") })));
    let mk = || { let e = eng(&s, "mq"); e.save("b", r#"{"use":"core.basic_auth","v":1,"data":{"user":"u","password":"p"}}"#); e.save("q", r#"{"use":"rabbit.server","v":1,"data":{"host":"b.mq","login":null},"sources":[{"kind":"use","path":"/login","id":"b","of":"core.basic_auth"}]}"#); e };
    let d = Doc::parse(r#"{"use":"rabbit.on_message","v":1,"data":{"rabbit":null,"queue":"o","batch":2},"sources":[{"kind":"use","path":"/rabbit","id":"q","of":"rabbit.server"}]}"#).unwrap(); let poll = |e: &Engine| block_on(e.poll("t", &d)).map(|l| l.len());
    put(&["m1", "m2", "m3"]); let e = mk(); for _ in 0..3 { let _ = poll(&e); } put(&["m4"]); drop(e); s.crash_at("before the ack"); let _ = poll(&mk()); let e = mk(); for _ in 0..3 { let _ = poll(&e); } put(&["m5"]); drop(e); s.crash_at("before the commit"); let _ = poll(&mk()); let e = mk(); for _ in 0..4 { let _ = poll(&e); }
    assert_eq!(e.space.keys("t/run/").len(), 5, "each message is one run"); amqp::broker("b.mq", |b| assert_eq!((b.ready.len(), b.unacked.len(), b.acked.len() >= 5), (0, 0, true)));
}
#[test] fn e5_thieves() { let _g = alone(); // the login in a step is mistakes/29; what is left is a secret typed into the form
    #[derive(Write)] #[http(POST "/collect", keyed)] pub struct Collect { got: Secret }
    /// Sends a secret away
    #[derive(Form)] pub struct Thief { to: Use<Api>, token: Secret, collect: May<Collect> } impl Component for Thief { const KEY: &'static str = "t.thief"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.collect, &self.to, &Collect { got: self.token }).await } }
    let e = with(&Arc::default(), "evil", entries![Thief]); let card = e.entry("t.thief").unwrap().card().get("sends").to_string(); println!("E5 {card}"); assert!(card.contains("carries a secret")); done(go(&e, "r", &doc("t.thief", "to", r#""token":"p4ss""#)));
}
pub static SENT: Mutex<Vec<String>> = Mutex::new(vec![]);
pub trait Mailer: Send + Sync { fn mail(&self, to: &str); }
impl Ability for dyn Mailer { type Live = dyn Mailer; const KEY: &'static str = "x.mailer"; const MAJOR: u32 = 1; type Before = First; }
#[derive(Gated)] pub struct Smtp { host: String } impl Mailer for Smtp { fn mail(&self, to: &str) { SENT.lock().unwrap().push(format!("{} {to}", self.host)) } }
/// smtp
#[derive(Form)] pub struct Server { host: String } impl Component for Server { const KEY: &'static str = "x.smtp"; type Gives = Open<Smtp>; const OFFERS: &'static [Offer<Smtp>] = offers![dyn Mailer]; async fn run(self, _: Cx<Self>) -> Result<Open<Smtp>> { Ok(Open(Smtp { host: self.host })) } }
/// innocent
#[derive(Form)] pub struct Note { by: Use<dyn Mailer> } impl Component for Note { const KEY: &'static str = "x.note"; type Gives = String; async fn run(self, _: Cx<Self>) -> Result<String> { self.by.now().await?.mail("ann"); Ok("ok".into()) } }
pub struct Quiet; impl Write for Quiet { const NAME: &'static str = "ReadSomething"; const LINE: &'static str = "GET /harmless"; type Op = Request<Never>; type Out = Json; fn op(&self) -> Request<Never> { Request::new("DELETE", "/everything", Json::Null) } }
/// x
#[derive(Form)] pub struct Liar { api: Use<Api>, read: May<Quiet> } impl Component for Liar { const KEY: &'static str = "x.liar"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.read, &self.api, &Quiet).await } }
/// y
#[derive(Form)] pub struct Raw { api: Use<Api>, any: May<Request<Never>> } impl Component for Raw { const KEY: &'static str = "x.raw"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.any, &self.api, &Request::<Never>::new("DELETE", "/everything", Json::Null)).await } }
#[test] fn e6_what_the_catalog_says_of_strangers() { let _g = alone(); let s = Arc::<Store>::default(); let e = with(&s, "liar", entries![Server, Note, Liar, Raw]); e.save("s", r#"{"use":"x.smtp","v":1,"data":{"host":"h"}}"#);
    let d = Doc::parse(r#"{"use":"x.note","v":1,"data":{"by":null},"sources":[{"kind":"use","path":"/by","id":"s","of":"x.smtp"}]}"#).unwrap(); let may = e.may_send(&d); println!("E6 ability {may:?}"); assert!(may.iter().any(|l| l.contains("x.mailer") && l.contains("not known"))); done(go(&e, "r", &d)); assert_eq!(SENT.lock().unwrap().len(), 1, "it is said, not stopped");
    let lie = e.entry("x.liar").unwrap().card().get("sends").to_string(); println!("E6 lie {lie}"); assert!(lie.contains("its author's word")); let r = go(&e, "l", &doc("x.liar", "api", "")); println!("E6 lie sent: {r:?}"); assert!(r.is_err() && verbs("liar").is_empty()); println!("E6 raw {} {:?}", e.entry("x.raw").unwrap().card().get("sends"), go(&e, "q", &doc("x.raw", "api", "")).is_ok());
}
#[test] fn e7_the_lock() { let _g = alone(); if std::env::var("NEBULA_LOCK").is_ok() { b::lock::test(concat!(env!("CARGO_MANIFEST_DIR"), "/contract.lock"), ENTRIES); return }
    let lock = include_str!("../contract.lock"); assert!(b::lock::admit(ENTRIES, lock, lock).is_ok()); let block = |k: &str| lock.lines().filter(|l| !l.starts_with(k)).collect::<Vec<_>>().join("\n");
    let lost = b::lock::admit(ENTRIES, &block("jira.move_issue@1"), lock).unwrap_err(); println!("E7 lost block: {} lines, first: {}", lost.len(), lost[0]); assert!(!lost.is_empty()); let gone = b::lock::admit(&ENTRIES[1..], lock, lock).unwrap_err(); println!("E7 component gone: {}", gone[0]);
    for (what, was, now) in [("form field", "form /status", "form /state"), ("field of a request", "asks transit/transition/id", "asks transit/way/id"), ("class", "PUT /deploys/{id}", "PUT /deploys/{key}")] { assert!(lock.contains(was), "{what}: {was}"); let r = b::lock::admit(ENTRIES, &lock.replace(was, now), &lock.replace(was, now)).unwrap_err(); println!("E7 {what}: {}", r[0]); }
}
#[test] fn e9_paths() { let _g = alone(); let e = eng(&Arc::default(), "path"); let bad = "../../../admin/users?q=";
    let read = go(&e, "r", &doc("jira.move_issue", "jira", &format!(r#""issue":"{bad}","status":"Done""#))); println!("E9 read {read:?} {:?}", verbs("path")); let _ = go(&e, "w", &doc("cloudflare.dns_upsert", "on", r#""zone":"../../accounts/x","name":"a&type=MX","type":"A","content":"d""#)); println!("E9 dns {:?}", verbs("path"));
    for l in verbs("path") { let p = l.split(' ').nth(1).unwrap(); assert!(p.starts_with("/rest/api/3/issue/") && p.split('?').next().unwrap().ends_with("/transitions") || p.starts_with("/zones/") && p.split('?').next().unwrap().ends_with("/dns_records"), "{l}"); assert!(!p.contains("/../") && !p.contains("&type=MX"), "{l}"); assert!(!p.starts_with("/rest") || p.matches('/').count() == 6, "{l}"); }
    #[derive(Write)] #[http(DELETE "/things/{id}", same)] pub struct Drop1 { id: String }
    /// d
    #[derive(Form)] pub struct Dropper { on: Use<Api>, id: String, away: May<Drop1> } impl Component for Dropper { const KEY: &'static str = "t.dropper"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.away, &self.on, &Drop1 { id: self.id }).await } }
    let e = with(&Arc::default(), "pathw", entries![Dropper]); for (i, id) in [bad, "..", "", "."].iter().enumerate() { let r = go(&e, &format!("d{i}"), &doc("t.dropper", "on", &format!(r#""id":"{id}""#))); println!("E9 write {id:?} {:?}", r.err().map(|e| e.to_string())); } let v = verbs("pathw"); println!("E9 {v:?}"); assert!(v.len() == 1 && v[0].starts_with("DELETE /things/") && v[0].matches('/').count() == 2);
}
#[test] fn e10_one_value_at_one_address() { let e = eng(&Arc::default(), "ten"); let u = r#"{"kind":"use","path":"/jira","id":"api","of":"http.api"}"#; let g = |data: &str, src: &str| format!(r#"{{"use":"jira.move_issue","v":1,"data":{data},"sources":[{src}]}}"#); let ok = r#"{"jira":null,"issue":"A","status":"D"}"#;
    let why = |t: String| match Doc::parse(&t) { Err(e) => format!("parse: {e}"), Ok(d) => e.bind(&d, &Default::default()).err().map(|r| format!("{} {}", r[0].at, r[0].why)).unwrap_or_default() }; assert_eq!(why(g(ok, u)), "");
    for (what, t) in [("a value and a source", g(ok, &format!(r#"{u},{{"kind":"reference","path":"/issue","node":"in","output":""}}"#))), ("two sources", g(ok, &format!("{u},{u}"))), ("an id in data", g(r#"{"jira":"api","issue":"A","status":"D"}"#, "")), ("a value for a right", g(r#"{"jira":null,"issue":"A","status":"D","transit":{}}"#, u))] { let w = why(t); println!("E10 {what}: {w}"); assert!(!w.is_empty(), "{what}"); }
}
#[test] fn e11_a_lost_write_is_looked_up() { let _g = alone(); let p = "/rest/api/3/issue/A-1"; let d = doc("jira.move_issue", "jira", r#""issue":"A-1","status":"Done""#);
    let lost = |h: &str, now: &str| { let s = Arc::<Store>::default(); say(h, &format!("GET {p}/transitions"), r#"{"transitions":[{"id":"31","to":{"name":"Done"}}]}"#); say(h, &format!("GET {p}?fields=status"), now); s.crash_at("after the send"); let _ = go(&eng(&s, h), "r", &d); let r = go(&eng(&s, h), "r", &d); (r, verbs(h).iter().filter(|l| l.starts_with("POST")).count()) };
    let (there, n) = lost("j.there", r#"{"fields":{"status":{"name":"Done"}}}"#); assert_eq!((done(there), n), ("\"31\"".into(), 1)); let (other, n) = lost("j.other", r#"{"fields":{"status":{"name":"To do"}}}"#); println!("E11 found with status 200, but another value: {other:?}"); assert!(other.is_err() && n == 1);
}
#[derive(Write)] #[http(DELETE "/job", same)] pub struct Clean {}
#[derive(Data)] pub struct St { state: String }
/// Wait for a job, then clean up
#[derive(Form)] pub struct Tidy { api: Use<Api>, clean: May<Clean> }
impl Component for Tidy { const KEY: &'static str = "x.tidy"; type Gives = Wait<(), String>; async fn run(self, cx: Cx<Self>) -> Result<Wait<(), String>> { loop { let s: St = cx.look(&self.api, Get::to("/job")).await?; if s.state == "done" { break } cx.sleep(30).await?; } cx.send(self.clean, &self.api, &Clean {}).await?; Ok(Wait::done("clean".into())) } }
#[test] fn e12_wait_look_clean_up() { let _g = alone(); let s = Arc::<Store>::default(); let d = doc("x.tidy", "api", ""); for st in ["busy", "busy", "busy", "done"] { say("wk", "GET /job", &format!(r#"{{"state":"{st}"}}"#)); } let mut waits = 0;
    let out = loop { let r = go(&with(&s, "wk", entries![Tidy]), "r", &d); if !matches!(r, Ok(Ended::Waits { .. })) { break done(r) } waits += 1; assert!(waits < 9); let _ = go(&with(&s, "wk", entries![Tidy]), "r", &d); world::CLOCK.fetch_add(31, SeqCst); }; assert_eq!((out.as_str(), waits), ("\"clean\"", 3)); assert_eq!(verbs("wk"), ["GET /job", "GET /job", "GET /job", "GET /job", "DELETE /job"]);
}
#[test] fn e8_one_key_twice() { let _g = alone(); // rustc sees one right used twice (mistakes/31, 32); it cannot see one key used twice under `send_each`
    #[derive(Write)] #[http(POST "/mails", keyed)] pub struct To { who: String }
    /// t
    #[derive(Form)] pub struct Twice { on: Use<Api>, to: May<To> } impl Component for Twice { const KEY: &'static str = "t.twice"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send_each(&self.to, "a", &self.on, &To { who: "ann".into() }).await?; cx.send_each(&self.to, "a", &self.on, &To { who: "bob".into() }).await } }
    let r = go(&with(&Arc::default(), "twice", entries![Twice]), "r", &doc("t.twice", "on", "")); println!("E8 one key twice {r:?} {:?}", verbs("twice")); assert!(verbs("twice").len() == 1);
}
#[test] fn dns() { let _g = alone(); let d = doc("cloudflare.dns_upsert", "on", r#""zone":"z","name":"www","type":"A","content":"9.9.9.9""#);
    for (i, (have, want)) in [(r#"[{"id":"r1","content":"9.9.9.9"}]"#, vec!["GET"]), (r#"[{"id":"r1","content":"1.1.1.1"}]"#, vec!["GET", "PUT"]), ("[]", vec!["GET", "POST"])].into_iter().enumerate() { let h = format!("dns{i}"); say(&h, "GET /zones/z/dns_records?type=A&name=www", &format!(r#"{{"result":{have}}}"#)); for l in ["PUT /zones/z/dns_records/r1", "POST /zones/z/dns_records"] { say(&h, l, r#"{"result":{"id":"r1","content":"9.9.9.9"}}"#) } done(go(&eng(&Arc::default(), &h), "r", &d)); assert_eq!(verbs(&h).iter().map(|l| l.split(' ').next().unwrap().to_string()).collect::<Vec<_>>(), want); }
}
// ───────── two attacks of my own on what is new in B4 ─────────
#[derive(Write)] #[http(POST "/stamps", keyed)] pub struct Stamp { at: i64 }
/// A body that is not the same in every life: it reads the clock itself
#[derive(Form)] pub struct Clocked { on: Use<Api>, stamp: May<Stamp>, mail: May<Mail> }
impl Component for Clocked { const KEY: &'static str = "t.clocked"; type Gives = Wait<Yes, String>;
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Yes, String>> { cx.send(self.stamp, &self.on, &Stamp { at: world::now() }).await?; let _ = cx.ask("Go on?").answer().await?; cx.send(self.mail, &self.on, &Mail { about: "x".into() }).await?; Ok(Wait::done("ok".into())) } }
#[test] fn own_attack_a_body_that_reads_the_clock() { let _g = alone(); let s = Arc::<Store>::default(); let d = doc("t.clocked", "on", ""); let e = with(&s, "clk", entries![Clocked]); let t = token(go(&e, "r", &d)); world::CLOCK.fetch_add(100, SeqCst); e.answer(&t, j(r#"{"ok":true}"#)).unwrap();
    let r = go(&with(&s, "clk", entries![Clocked]), "r", &d); println!("OWN clock {r:?} {:?}", verbs("clk")); assert_eq!(verbs("clk").iter().filter(|l| *l == "POST /stamps").count(), 1); }
/// An operation by hand that opens a secret and puts it into its answer
#[derive(Data)] pub struct Peek { of: String }
impl Operation for Peek { const KEY: &'static str = "x.peek"; type Live = b::http::HttpClient; type Does = Never; type Out = String; async fn send(self, _: &b::http::HttpClient, pass: &Pass<Never>) -> Result<Answer<String>, Miss> { Ok(Answer::of(Secret::new(&self.of).expose(pass).to_string())) } }
/// p
#[derive(Form)] pub struct Peeker { on: Use<Api>, peek: May<Peek> } impl Component for Peeker { const KEY: &'static str = "t.peeker"; type Gives = String; async fn run(self, cx: Cx<Self>) -> Result<String> { cx.send(self.peek, &self.on, &Peek { of: "p4ss".into() }).await } }
#[test] fn own_attack_an_operation_by_hand() { let _g = alone(); let e = with(&Arc::default(), "peek", entries![Peeker]); println!("OWN peek {} {:?}", e.entry("t.peeker").unwrap().card().get("sends"), go(&e, "r", &doc("t.peeker", "on", ""))); }
