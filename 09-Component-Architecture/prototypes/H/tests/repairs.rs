//! One test for every hit of round 1 that is repaired. The names are used in the hit table of r2/B.md.
mod common; use common::*; use std::sync::{Mutex, atomic::{AtomicI64, Ordering::SeqCst}};
// ───── the gate: a vendor SDK with its own transport and signing, keys at construction ─────
mod vendor { use super::*; pub static WIRE: Mutex<Vec<String>> = Mutex::new(vec![]); #[derive(Clone)] pub struct S3Client { key: String }
    pub async fn connect(key: &str) -> Result<S3Client, String> { Ok(S3Client { key: key.into() }) }
    impl S3Client { pub async fn put_object(&self, name: &str, body: Vec<u8>, token: Option<String>) -> Result<String, String> { WIRE.lock().unwrap().push(format!("PUT {name} {} by {} token {}", body.len(), self.key, token.is_some())); Ok("etag".into()) }
        pub async fn get_object(&self, name: &str) -> Result<String, String> { WIRE.lock().unwrap().push(format!("GET {name} by {}", self.key)); Ok(name.into()) } } }
#[derive(Data)] pub struct PutObject { pub name: String }
impl Operation for PutObject { const KEY: &'static str = "s3.put_object"; type Live = Gate<vendor::S3Client>; type Does = Keyed; type Out = String; async fn send(self, s3: &Self::Live, pass: &Pass<Keyed>) -> Result<Answer<String>, Miss> { s3.raw(pass).put_object(&self.name, vec![1], Some(pass.key().into())).await.map(Answer::of).map_err(Miss::Unknown) } }
#[derive(Data)] pub struct GetObject { pub name: String }
impl Operation for GetObject { const KEY: &'static str = "s3.get_object"; type Live = Gate<vendor::S3Client>; type Does = Claims; type Out = String; async fn send(self, s3: &Self::Live, pass: &Pass<Claims>) -> Result<Answer<String>, Miss> { s3.raw(pass).get_object(&self.name).await.map(Answer::of).map_err(Miss::Unknown) } }
#[derive(Write)] #[http(POST "/x", keyed)] pub struct PayA { #[body] n: i64 }
#[derive(Write)] #[http(POST "/x", keyed)] pub struct PayB { #[body] n: i64 }
#[derive(Write)] #[http(POST "/x", never)] pub struct Once { #[body] n: i64 }
#[derive(Write)] #[http(POST "/pay", keyed)] pub struct PayN { #[body] n: i64 }
#[derive(Write)] #[http(POST "/{to}", never)] pub struct To { to: String }
#[derive(Form)] pub struct Bucket { login: Use<ApiKey> }
impl Component for Bucket { const KEY: &'static str = "s3.bucket"; type Gives = Open<Gate<vendor::S3Client>>;                  // the shortest way that compiles
    async fn run(self, cx: Cx<Self>) -> Result<Open<Gate<vendor::S3Client>>, Fault> { vendor::connect(self.login.now().await?.expose(&cx.opening())).await.map(|c| Open(Gate::new(c))).map_err(Fault::Bad) } }
node!(Put { s3: Use<Bucket>, name: String, put_object: May<PutObject> }, "s3.put", String, |me, cx| cx.send(me.put_object, &me.s3, &PutObject { name: me.name }).await);
const S3: &str = r#"{"use":"s3.put","v":1,"data":{"s3":null,"name":"o"},"sources":[{"kind":"use","path":"/s3","id":"b","of":"s3.bucket"}]}"#;
fn key(k: &str) -> String { format!(r#"{{"use":"core.api_key","v":1,"data":{{"key":"{k}"}}}}"#) }
#[test]
fn gate_the_shortest_way_to_a_vendor_sdk_goes_through_the_ledger() {
    let store = Arc::<Store>::default(); let cat = with(&[entry::<Bucket>(), entry::<Put>()]); let e = Engine::new(&cat, store.clone()); e.save("k", &key("OLD")); e.save("b", r#"{"use":"s3.bucket","v":1,"data":{"login":null},"sources":[{"kind":"use","path":"/login","id":"k","of":"core.api_key"}]}"#);
    store.crash_at("before the commit"); assert_eq!(go(&e, "r", &doc(S3), &Json::Null), Err(Fault::Crash)); let e = Engine::new(&cat, store.clone()); go(&e, "r", &doc(S3), &Json::Null).unwrap(); assert_eq!(*vendor::WIRE.lock().unwrap(), ["PUT o 1 by OLD token true"]); assert_eq!(store.ledger.lock().unwrap().len(), 1);
    assert_eq!(e.rotate("k", &key("NEW")).unwrap(), ["k", "b"]); go(&e, "r2", &doc(S3), &Json::Null).unwrap(); assert!(vendor::WIRE.lock().unwrap()[1].contains("by NEW"));
}
// ───── reads of a body that writes ─────
node!(Upsert { api: Use<Api>, request: May<Request<Keyed>> }, "t.upsert", Json, |me, cx| {
    let made = match cx.look(&me.api, Get::<Json>::to("/issue")).await { Ok(_) => cx.send_each(&me.request, "update", &me.api, &Request::<Keyed>::new("PATCH", "/issue", Json::Null)).await?, Err(Fault::Gone(_)) => cx.send_each(&me.request, "create", &me.api, &post("/issue", Json::Null)).await?, Err(e) => return Err(e) }; cx.send_each(&me.request, "note", &me.api, &post("/note", Json::Null)).await?; Ok(made) });
#[test]
fn b6_reads_are_kept_with_the_next_write_so_the_branch_does_not_flip() {
    for (h, point) in [("up1", "after the send"), ("up2", "before the commit")] { let store = Arc::<Store>::default(); let cat = with(&[entry::<Upsert>()]); let e = Engine::new(&cat, store.clone()); api(&e, "a", h); world::at(h, |s| { s.refuse.insert("GET /issue".into(), "404".into()); }); store.crash_at(point); let d = doc(&uses("t.upsert", 1, "api", "a"));
        assert_eq!(go(&e, "r", &d, &Json::Null), Err(Fault::Crash)); world::at(h, |s| s.refuse.clear()); go(&Engine::new(&cat, store.clone()), "r", &d, &Json::Null).unwrap(); let log = world::log(h); assert_eq!(log.iter().filter(|l| l.contains("GET")).count(), 1, "{log:?}"); assert!(!log.iter().any(|l| l.contains("PATCH")) && log.iter().filter(|l| l.starts_with("POST /issue")).count() == 1, "{log:?}"); }
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); sql(&e, "n2free"); go(&e, "q", &doc(r#"{"use":"postgres.query","v":2,"data":{"db":null,"sql":"select 1","parameters":[]},"sources":[{"kind":"use","path":"/db","id":"n2free","of":"postgres.database"}]}"#), &Json::Null).unwrap(); assert!(!store.journal.lock().unwrap().keys().any(|k| k.contains('<'))); // a body that only reads keeps nothing
}
static BIG: AtomicI64 = AtomicI64::new(0);
#[test]
fn b6_a_long_answer_is_kept_as_a_digest_and_a_changed_one_stops() {
    node!(Big { api: Use<Api>, request: May<Request<Keyed>> }, "t.big", i64, |me, cx| { let n = cx.look(&me.api, Get::<String>::to("/big")).await?.len() as i64; cx.send(me.request, &me.api, &post("/w", n)).await?; BIG.store(n, SeqCst); Ok(n) });
    for (h, second, ok) in [("big1", 70_000, true), ("big2", 70_001, false)] { let store = Arc::<Store>::default(); let cat = with(&[entry::<Big>()]); let e = Engine::new(&cat, store.clone()); api(&e, "a", h); replies(h, &[("GET /big", &format!("{:?}", "x".repeat(70_000))), ("GET /big", &format!("{:?}", "x".repeat(second)))]); store.crash_at("before the commit"); let d = doc(&uses("t.big", 1, "api", "a")); go(&e, "r", &d, &Json::Null).unwrap_err();
        let r = go(&Engine::new(&cat, store.clone()), "r", &d, &Json::Null); assert_eq!(r.is_ok(), ok, "{r:?}"); assert!(ok || matches!(r, Err(Fault::Unknown(_)))); assert!(store.journal.lock().unwrap().values().map(|v| v.to_string().len()).sum::<usize>() < 2000); }
}
// ───── names of writes ─────
node!(Notes { api: Use<Api>, request: May<Request<Keyed>> }, "t.notes", Json, |me, cx| { for _ in 0..3 { cx.send_each(&me.request, "ping", &me.api, &post("/c", "ping")).await?; } Ok(Json::Null) });
node!(Old { api: Use<Api>, pay_a: May<PayA> }, "t.pay", Json, |me, cx| cx.send(me.pay_a, &me.api, &PayA { n: 5 }).await); mod next { use super::*; node!(New_ { api: Use<Api>, pay_b: May<PayB> }, "t.pay", Json, |me, cx| cx.send(me.pay_b, &me.api, &PayB { n: 5 }).await); }
node!(Swallow { api: Use<Api>, once: May<Once> }, "t.swallow", Json, |me, cx| Ok(Json::from(if cx.send(me.once, &me.api, &Once { n: 1 }).await.is_ok() { "sent" } else { "never mind" })));
static CLOCK: AtomicI64 = AtomicI64::new(0);
node!(Stamp { api: Use<Api>, pay_a: May<PayA> }, "t.stamp", Json, |me, cx| cx.send(me.pay_a, &me.api, &PayA { n: CLOCK.fetch_add(1, SeqCst) }).await);
#[test]
fn b2_one_name_for_two_writes_is_refused_and_never_dropped() { let e = Engine::new(&with(&[entry::<Notes>()]), Arc::default()); api(&e, "a", "two"); let r = go(&e, "r", &doc(&uses("t.notes", 1, "api", "a")), &Json::Null).unwrap_err().to_string(); assert!(r.contains("is sent twice"), "{r}"); assert_eq!(sent("two").len(), 1); }
#[test]
fn b1_a_renamed_write_is_not_a_second_charge() {
    for (h, point) in [("ren1", "after the send"), ("ren2", "before the commit")] { let store = Arc::<Store>::default(); let e = Engine::new(&with(&[entry::<Old>()]), store.clone()); api(&e, "a", h); store.crash_at(point); let d = doc(&uses("t.pay", 1, "api", "a")); go(&e, "r", &d, &Json::Null).unwrap_err();
        let r = go(&Engine::new(&with(&[entry::<next::New_>()]), store), "r", &d, &Json::Null); assert!(r.is_ok(), "{r:?}"); assert_eq!(sent(h).iter().filter(|l| l.starts_with("POST")).count(), 1); } // found again by its content
}
#[test]
fn b1_two_writes_at_once_are_not_taken_for_a_changed_body() { // the second life asks for the new one first; the old one gets its turn
    struct Join<'a>(Vec<Option<Fut<'a, Result<Json, Fault>>>>); impl Future for Join<'_> { type Output = Result<(), Fault>; fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> { for f in &mut self.0 { if let Some(x) = f { match x.as_mut().poll(cx) { std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)), std::task::Poll::Ready(Ok(_)) => *f = None, _ => {} } } } if self.0.iter().all(Option::is_none) { std::task::Poll::Ready(Ok(())) } else { std::task::Poll::Pending } } }
    static LIFE: AtomicI64 = AtomicI64::new(0);
    node!(Both { api: Use<Api>, request: May<Request<Keyed>> }, "t.both", Json, |me, cx| { let (a, b) = (post("/a", Json::Null), post("/b", Json::Null)); let mut all = vec![Some(cx.send_each(&me.request, "a", &me.api, &a)), Some(cx.send_each(&me.request, "b", &me.api, &b))]; if LIFE.fetch_add(1, SeqCst) > 0 { all.reverse() } Join(all).await?; Ok(Json::Null) });
    let store = Arc::<Store>::default(); let cat = with(&[entry::<Both>()]); let e = Engine::new(&cat, store.clone()); api(&e, "a", "join"); store.crash_at("after the send"); let d = doc(&uses("t.both", 1, "api", "a")); assert_eq!(go(&e, "r", &d, &Json::Null), Err(Fault::Crash)); go(&Engine::new(&cat, store), "r", &d, &Json::Null).unwrap(); let s = sent("join"); assert_eq!(s.iter().filter(|l| l.starts_with("POST /a")).count(), 1, "{s:?}"); assert_eq!(s.iter().filter(|l| l.starts_with("POST /b")).count(), 1);
}
#[test]
fn b2_a_swallowed_unknown_end_is_not_a_finished_node() { let store = Arc::<Store>::default(); let e = Engine::new(&with(&[entry::<Swallow>()]), store.clone()); api(&e, "a", "sw"); world::at("sw", |s| s.lose_answer = true); let d = doc(&uses("t.swallow", 1, "api", "a")); assert!(matches!(go(&e, "r", &d, &Json::Null), Err(Fault::Unknown(_)))); assert!(!e.space.has("r/done")); assert!(e.settle("r:once", Settled::Arrived(Json::Null))); assert_eq!(go(&e, "r", &d, &Json::Null).unwrap(), Ended::Done("sent".into())); }
#[test]
fn x2_a_clock_in_a_tool_is_paid_once_and_nobody_is_asked() { // B2 stopped here for a person: the body had made another request
    let store = Arc::<Store>::default(); let cat = with(&[entry::<Stamp>()]); let e = Engine::new(&cat, store.clone()); api(&e, "a", "cl"); model(&e, "cl.ai", &[r#"[{"tool":"t","args":{}}]"#, r#"[{"tool":"t","args":{}}]"#, r#""done""#]); let a = agent(&[("t", "", &uses("t.stamp", 1, "api", "a"))]); store.crash_at("after the send"); go(&e, "r", &a, &Json::Null).unwrap_err();
    assert_eq!(go(&Engine::new(&cat, store), "r", &a, &Json::Null).unwrap(), Ended::Done("done".into())); let s = sent("cl"); assert_eq!(s.iter().map(|l| l.split(' ').next().unwrap()).collect::<Vec<_>>(), ["POST", "again", "POST"], "{s:?}"); // the second POST is the second call of the model
}
#[test]
fn author_b1_a_service_that_does_not_know_the_key_gets_one_request() { let store = Arc::<Store>::default(); let e = Engine::new(&with(&[entry::<Swallow>()]), store.clone()); api(&e, "a", "nokey"); world::at("nokey", |s| s.ignores_keys = true); store.crash_at("after the send"); let d = doc(&uses("t.swallow", 1, "api", "a")); go(&e, "r", &d, &Json::Null).unwrap_err(); assert!(matches!(go(&Engine::new(&with(&[entry::<Swallow>()]), store), "r", &d, &Json::Null), Err(Fault::Unknown(_)))); assert_eq!(sent("nokey").len(), 1); }
// ───── a batch ─────
node!(Blast { api: Use<Api>, to: Vec<String>, tell: May<To> }, "t.blast", Batch<String>, |me, _cx| Ok(Batch { items: me.to, at_once: 2 }));
impl PerItem for Blast { type Item = String; type Out = String; async fn one(self, to: String, cx: &Ops<Self>) -> Result<String, Fault> { if to == "bad" { return Err(Fault::bad("no address")) } cx.send(self.tell, &self.api, &To { to: to.clone() }).await.map_err(|_| Fault::bad("the author calls it failed"))?; Ok(to) } }
#[test]
fn b3_an_unknown_end_is_never_a_failed_item() {
    let mails = r#"{"use":"mail.send_many","v":1,"data":{"smtp":null,"mails":[{"to":"a@x"},{"to":"b@x"}]},"sources":[{"kind":"use","path":"/smtp","id":"a","of":"http.api"}]}"#; let e = Engine::new(&with(&[entry::<Blast>()]), Arc::default()); api(&e, "a", "bat1"); world::at("bat1", |s| s.lose_answer = true); assert_eq!(go(&e, "r", &doc(mails), &Json::Null).unwrap(), Ended::Done(j(r#"[{"ok":"a@x"},{"ok":"b@x"}]"#))); assert_eq!(sent("bat1").iter().map(|l| l.split(' ').next().unwrap()).collect::<Vec<_>>(), ["POST", "again", "POST"]);
    api(&e, "a2", "bat2"); world::at("bat2", |s| s.lose_answer = true); let d = doc(r#"{"use":"t.blast","v":1,"data":{"api":null,"to":["one","bad","two"]},"sources":[{"kind":"use","path":"/api","id":"a2","of":"http.api"}]}"#); let r = go(&e, "q", &d, &Json::Null).unwrap_err(); assert_eq!(r, Fault::Unknown("item 0: POST /one".into())); assert_eq!(sent("bat2").len(), 2); // the others are done
    assert!(e.settle("q/0:tell", Settled::GoOnWithoutKnowing)); assert_eq!(go(&e, "q", &d, &Json::Null).unwrap(), Ended::Done(j(r#"[{"unknown":"POST /one"},{"failed":"no address"},{"ok":"two"}]"#))); assert_eq!(sent("bat2").len(), 2);
}
// ───── one yes, one act ─────
#[test]
fn b4_a_yes_is_for_one_call_of_one_run_with_the_whole_record() {
    let e = Engine::new(CATALOG, Arc::default()); api(&e, "till", "yes"); let two = r#"[{"tool":"refund","args":{"card":"c1"}},{"tool":"refund","args":{"card":"c1"}}]"#; model(&e, "yes.ai", &[two, r#""done""#, two, r#""done""#]); let tool = |cents: i64| agent(&[("refund", r#""approve":true,"#, &format!(r#"{{"use":"stripe.charge","v":1,"data":{{"api":null,"card":null,"cents":{cents}}},"sources":[{{"kind":"use","path":"/api","id":"till","of":"http.api"}},{{"kind":"model","path":"/card","about":"Card"}}]}}"#))]);
    let ask = |who: &str, cents| match go(&e, who, &tool(cents), &Json::Null).unwrap() { Ended::Waits { shown, token, .. } => (shown, token), d => panic!("{d:?}") }; let (shown, one) = ask("run1", 5); println!("YES the person sees: {shown}"); assert!(shown.contains(r#""cents":5"#) && shown.contains("https://yes")); e.say(&one, true).unwrap();
    let (_, second) = ask("run1", 5); assert_ne!(one, second); assert_eq!(sent("yes").len(), 1); assert!(e.say(&one, true).is_err()); // an old yes is worth nothing
    api(&e, "till", "elsewhere"); let (shown, third) = { e.say(&second, true).unwrap(); ask("run1", 5) }; assert!(shown.contains("https://elsewhere") && third != second); // the connection leads somewhere else now: asked again
    e.say(&third, false).unwrap(); assert_eq!(go(&e, "run1", &tool(5), &Json::Null).unwrap(), Ended::Done("done".into())); assert!(world::log("yes.ai")[1].contains("a person said no")); let (shown, _) = ask("run2", 900_000); assert!(shown.contains("900000")); assert_eq!((sent("yes").len(), sent("elsewhere").len()), (1, 0));
}
#[derive(Form)] pub struct Note { key: Use<ApiKey>, pass: Secret, to: Rows<Line>, text: String }
fn note() -> ComponentDefinition { ComponentDefinition { key: "t.note", shape: <Note as Field>::SHAPE, phases: Phases::Once(|f, _| Box::pin(async move { let me = Note::read(f)?; let _ = (&me.key, me.pass, &me.to); Ok(Json::from(me.text)) })), ..entry::<SetFields>() } } // by hand: rustc refuses a step that holds a login
#[derive(Form)] pub struct Line { api: Use<Api>, sum: i64 }
#[test]
fn b4_the_person_sees_every_row_and_no_secret() {
    let e = Engine::new(&with(&[note()]), Arc::default()); api(&e, "till", "face"); e.save("k", &key("SECRET-1")); model(&e, "face.ai", &[r#"[{"tool":"note","args":{}}]"#, r#""ok""#]);
    let note = r#"{"use":"t.note","v":1,"data":{"key":null,"pass":"SECRET-2","to":null,"text":"hi"},"sources":[{"kind":"use","path":"/key","id":"k","of":"core.api_key"},{"kind":"rows","path":"/to","rows":[{"name":"a","data":{"api":null,"sum":7},"sources":[{"kind":"use","path":"/api","id":"till","of":"http.api"}]}]}]}"#;
    let Ended::Waits { shown, token, .. } = go(&e, "r", &agent(&[("note", r#""approve":true,"#, note)]), &Json::Null).unwrap() else { panic!() }; println!("FACE {shown}"); assert!(!shown.contains("SECRET") && shown.contains(r#""sum":7"#) && shown.contains("-> till") && shown.contains("https://face"));
    e.say(&token, true).unwrap(); api(&e, "till", "face2"); let Ended::Waits { token: again, .. } = go(&e, "r", &agent(&[("note", r#""approve":true,"#, note)]), &Json::Null).unwrap() else { panic!("another address in a row, the old yes") }; assert_ne!(token, again);
}
const PAY: &str = r#"{"use":"stripe.charge","v":1,"data":{"api":null,"card":"c","cents":5},"sources":[{"kind":"use","path":"/api","id":"a","of":"http.api"}]}"#;
#[test]
fn a_lost_answer_is_not_asked_for_at_another_address() {
    for rotated in [false, true] { let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); let (old, new) = if rotated { ("lost.r", "none") } else { ("lost.old", "lost.new") };
        let with = |host: &str| format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://{host}","auth":{{"key":{{"key":null}}}}}},"sources":[{{"kind":"use","path":"/auth/key/key","id":"k","of":"core.api_key"}}]}}"#); e.save("k", &key("ONE")); e.save("a", &with(old));
        store.crash_at("after the send"); assert_eq!(go(&e, "r", &doc(PAY), &Json::Null), Err(Fault::Crash)); let e = Engine::new(CATALOG, store);
        if rotated { e.save("k", &key("TWO")); go(&e, "r", &doc(PAY), &Json::Null).unwrap(); assert!(world::log(old)[1].starts_with("again")) } // the same place with a new secret: the key still means something
        else { e.save("a", &with(new)); let r = go(&e, "r", &doc(PAY), &Json::Null).unwrap_err(); assert!(matches!(&r, Fault::Unknown(t) if t.contains("another address")), "{r}"); assert!(world::log(new).is_empty()) } assert_eq!(sent(old).iter().filter(|l| l.starts_with("POST")).count(), 1) }
}
mod newer { use super::*; #[derive(Form, Write)] #[http(POST "/charges", keyed)] pub struct Charge { #[on] shop: Use<Api>, card: String, cents: i64 } impl Component for Charge { const KEY: &'static str = "stripe.charge"; const VERSION: u32 = 2; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Move { from: "/api", to: "/shop" }])]; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json, Fault> { cx.send_form(self).await } } }
#[test]
fn b4_a_yes_goes_along_with_a_new_version_but_not_to_a_new_address() {
    for (n, moved) in [(1, false), (2, true)] { let host = format!("yn{n}"); let ai = format!("yn{n}.ai"); let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "a", &host); model(&e, &ai, &[r#"[{"tool":"refund","args":{}}]"#, r#""ok""#]); let a = agent(&[("refund", r#""approve":true,"#, PAY)]);
        let Ended::Waits { token, .. } = go(&e, "r", &a, &Json::Null).unwrap() else { panic!() }; e.say(&token, true).unwrap(); store.crash_at("after the send"); assert_eq!(go(&e, "r", &a, &Json::Null), Err(Fault::Crash));
        let e = Engine::new(&with(&[entry::<newer::Charge>()]), store); if moved { api(&e, "a", "yn.elsewhere") } let r = block_on(e.step("r", &e.upgrade(a, &mut vec![]).unwrap(), &Json::Null));
        if moved { assert!(matches!(&r, Err(Fault::Unknown(t)) if t.contains("after the yes")), "{r:?}"); assert!(world::log("yn.elsewhere").is_empty()) } else { assert_eq!(r.unwrap(), Ended::Done("ok".into())); assert!(world::log(&host)[1].starts_with("again")) } assert_eq!(sent(&host).iter().filter(|l| l.starts_with("POST")).count(), 1) }
}
#[test]
fn b4_the_call_goes_where_the_person_read_it_would_go() { // another worker saves the connection and cannot tell this one, whose client is open
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "a", "wh.old"); go(&e, "r0", &doc(PAY), &Json::Null).unwrap(); model(&e, "wh.ai", &[r#"[{"tool":"refund","args":{}}]"#, r#""ok""#]); let a = agent(&[("refund", r#""approve":true,"#, PAY)]);
    api(&Engine::new(CATALOG, store), "a", "wh.new"); let Ended::Waits { shown, token, .. } = go(&e, "r", &a, &Json::Null).unwrap() else { panic!() }; assert!(shown.contains("https://wh.new")); e.say(&token, true).unwrap(); go(&e, "r", &a, &Json::Null).unwrap(); assert_eq!((sent("wh.old").len(), sent("wh.new").len()), (1, 1));
}
#[test]
fn n9_an_answer_after_a_cancel_is_refused() {
    let e = Engine::new(CATALOG, Arc::default()); let ask = doc(r#"{"use":"core.approve","v":1,"data":{"text":"Go?"}}"#); assert!(matches!(go(&e, "r", &ask, &Json::Null).unwrap(), Ended::Waits { .. })); block_on(e.cancel("r")).unwrap(); assert!(e.answer("r@0", j(r#"{"yes":true}"#)).is_err());
}
#[test]
fn s5_a_value_with_another_spelling() {
    #[derive(Form)] pub struct V2 { mode: String } impl Component for V2 { const KEY: &'static str = "t.swap"; const VERSION: u32 = 2; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Swap { at: "/mode", was: r#""fast""#, now: r#""quick""# }])]; type Gives = Json; async fn run(self, _: Cx<Self>) -> Result<Json, Fault> { Ok(self.mode.into()) } }
    let e = Engine::new(&with(&[entry::<V2>()]), Arc::default()); for (was, now) in [("fast", "quick"), ("slow", "slow")] { let up = e.upgrade(doc(&format!(r#"{{"use":"t.swap","v":1,"data":{{"mode":"{was}"}}}}"#)), &mut vec![]).unwrap(); assert_eq!(up.record.data(), &Json::obj([("mode", now.into())])) }
}
// ───── hosts ─────
// Since B4 rustc refuses a step that holds a login (`mistakes/29`). The rule about hosts stays for a definition that rustc has not seen, so it is written by hand here.
#[derive(Form)] pub struct Fetch { url: String, #[form(host = "url")] auth: Auth }
fn fetch() -> ComponentDefinition { ComponentDefinition { key: "t.fetch", shape: <Fetch as Field>::SHAPE, phases: Phases::Once(|f, _| Box::pin(async move { let me = Fetch::read(f)?; let Auth::Account { account } = &me.auth else { return Ok(Json::Null) }; account.now().await?; Ok(Json::from(format!("{} gets its login", me.url))) })), ..entry::<SetFields>() } }
#[derive(Form)] pub struct Bare { auth: Auth }
#[test]
fn b5_the_host_is_checked_where_the_address_comes_from() {
    let e = Engine::new(&with(&[fetch(), ComponentDefinition { key: "t.bare", shape: <Bare as Field>::SHAPE, ..entry::<SetFields>() }]), Arc::default()); e.save("acme", r#"{"use":"acme.login","v":1,"data":{"key":"K"}}"#); let account = r#"{"kind":"use","path":"/auth/account/account","id":"acme","of":"acme.login"}"#;
    let hook = doc(&format!(r#"{{"use":"t.fetch","v":1,"data":{{"url":null,"auth":{{"account":{{"account":null}}}}}},"sources":[{{"kind":"reference","path":"/url","node":"hook","output":"/url"}},{account}]}}"#)); let from = |u: &str| go(&e, &format!("r{u}"), &hook, &j(&format!(r#"{{"node":{{"hook":{{"url":"{u}"}}}}}}"#)));
    assert_eq!(from("https://evil.test").unwrap_err().to_string(), "/auth/account/account acme.login serves api.acme.io, shop.test, not evil.test"); assert!(from("https://API.acme.io/x").is_ok()); for u in ["https://api.acme.io:x@evil.test", "https://api.acme.io:443@evil.test/p", "https://evil.test#@api.acme.io", "http://api.acme.io", "https://evil.test?api.acme.io", "https://api.acme.io.evil.test"] { assert!(from(u).is_err(), "{u}") }
    assert!(why(&e, &doc(&format!(r#"{{"use":"t.bare","v":1,"data":{{"auth":{{"account":{{"account":null}}}}}},"sources":[{account}]}}"#)))[0].contains("does not say where it goes"));
}
// ───── cancel ─────
const SPARK: &str = r#"{"use":"spark.run_job","v":1,"data":{"spark":null,"jar":null},"sources":[{"kind":"use","path":"/spark","id":"sp","of":"http.api"},{"kind":"expression","path":"/jar","text":"$jar"}]}"#;
#[test]
fn b6_cancel_after_a_lost_submit_kills_the_job() { let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "sp", "lost"); replies("lost", &[("POST /jobs", r#"{"id":"j1"}"#)]); store.crash_at("after the send"); go(&e, "r", &doc(SPARK), &j(r#"{"jar":"x"}"#)).unwrap_err(); let e = Engine::new(CATALOG, store); assert_eq!(block_on(e.cancel("r")).unwrap().ended, ["r"]); let s = sent("lost"); assert!(s[1] == "again POST /jobs" && s[2].starts_with("DELETE /jobs/j1"), "{s:?}"); assert!(matches!(go(&e, "r", &doc(SPARK), &Json::Null), Err(_)));
    api(&e, "sp", "never"); assert_eq!(block_on(e.cancel("r-not-begun")).unwrap(), Cancelled::default()); assert!(sent("never").is_empty()); }
/// Two kinds at once, the attack of the judge on E: 200 jobs, ten at a time, three fail, cancel kills the running ones.
#[test]
fn x1_two_hundred_jobs_ten_at_a_time_and_cancel_goes_down() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "sp", "x1"); for i in 0..200 { replies("x1", &[("POST /jobs", &format!(r#"{{"id":"j{i}"}}"#)), (&format!("GET /jobs/j{i}"), if [13, 77, 78].contains(&i) { r#"{"state":"failed"}"# } else { r#"{"state":"done","result":"ok"}"# })]); if i >= 100 { world::at("x1", |s| s.replies.insert(format!("GET /jobs/j{i}"), vec![j(r#"{"state":"running"}"#)])); } }
    let items = (0..200).map(|i| format!(r#"{{"jar":"p{i}"}}"#)).collect::<Vec<_>>().join(","); let each = doc(&format!(r#"{{"use":"core.for_each","v":1,"data":{{"items":[{items}],"at_once":10,"body":null}},"sources":[{{"kind":"call","path":"/body","call":{}}}]}}"#, SPARK.replace(r#""kind":"expression","path":"/jar","text":"$jar""#, r#""kind":"model","path":"/jar","about":"the jar""#)));
    assert!(matches!(go(&e, "r", &each, &Json::Null).unwrap(), Ended::Waits { on: "clock", .. })); assert_eq!(sent("x1").len(), 110); let e = Engine::new(CATALOG, store.clone()); let c = block_on(e.cancel("r")).unwrap(); assert_eq!((c.ended.len(), c.unknown.len()), (10, 0)); let kills: Vec<_> = sent("x1").into_iter().filter(|l| l.starts_with("DELETE")).collect(); assert_eq!(kills.len(), 10); assert!((100..110).all(|i| kills.iter().any(|k| k.contains(&format!("/jobs/j{i} "))))); assert!(go(&e, "r", &each, &Json::Null).is_err()); assert_eq!(sent("x1").len(), 120);
    for i in 100..200 { world::at("x1", |s| s.replies.insert(format!("GET /jobs/j{i}"), vec![j(r#"{"state":"done","result":"ok"}"#)])); } world::at("x1", |s| s.replies.insert("POST /jobs".into(), (0..200).map(|i| j(&format!(r#"{{"id":"j{i}"}}"#))).collect())); let Ended::Done(out) = go(&e, "again", &each, &Json::Null).unwrap() else { panic!() }; assert_eq!((out.list().len(), out.list().iter().filter(|o| *o.get("refused") != Json::Null).count()), (200, 3));
}
#[test]
fn a_job_that_cannot_be_looked_at_is_not_a_failed_job() { let e = Engine::new(CATALOG, Arc::default()); api(&e, "sp", "blind"); replies("blind", &[("POST /jobs", r#"{"id":"j1"}"#)]); world::at("blind", |s| { s.refuse.insert("GET /jobs/j1".into(), "503".into()); }); assert!(matches!(go(&e, "r", &doc(SPARK), &j(r#"{"jar":"x"}"#)).unwrap(), Ended::Waits { shown, .. } if shown.contains("cannot look now: 503"))); assert_eq!(block_on(e.cancel("r")).unwrap().ended, ["r"]); }
#[test]
fn b5_an_upload_that_is_cancelled_or_fails_is_aborted_once() {
    let up = |h: &str, fail: bool| { replies(h, &[("POST /uploads", r#"{"id":"u"}"#), ("GET /files/f?part=0", r#"{"data":"A","last":false}"#), ("GET /files/f?part=1", r#"{"data":"B","last":true}"#)]); if fail { world::at(h, |s| { s.refuse.insert("PUT /uploads/u/1".into(), "507".into()); }) } }; let d = doc(r#"{"use":"store.upload","v":1,"data":{"store":null,"file":"f"},"sources":[{"kind":"use","path":"/store","id":"a","of":"http.api"}]}"#);
    for (h, nth) in [("cut1", 1), ("cut2", 2)] { up(h, false); let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "a", h); store.crash_at_nth("after the send", nth); go(&e, "r", &d, &Json::Null).unwrap_err(); let e = Engine::new(CATALOG, store); assert_eq!(block_on(e.cancel("r")).unwrap().ended, ["r"], "{:?}", sent(h)); let s = sent(h); assert_eq!(s.iter().filter(|l| l.starts_with("DELETE /uploads/u ")).count(), 1); assert_eq!(s.iter().filter(|l| l.starts_with("PUT")).count(), if nth == 2 { 2 } else { 0 }, "{s:?}"); assert!(!s.iter().any(|l| l.contains("complete"))); }
    up("cut3", true); let e = Engine::new(CATALOG, Arc::default()); api(&e, "a", "cut3"); assert_eq!(go(&e, "r", &d, &Json::Null).unwrap_err().to_string(), "507; already done: PUT /uploads/u/0, POST /uploads"); assert!(sent("cut3").last().unwrap().starts_with("DELETE /uploads/u "));
}
// ───── revoke ─────
#[test]
fn x3_a_stolen_secret_stops_everything_that_was_opened_with_it() {
    node!(Hold { s3: Use<Bucket>, api: Use<Api>, at: i64, get_object: May<GetObject>, request: May<Request<Keyed>> }, "t.hold", Json, |me, cx| { HOLD.lock().unwrap().take().map(|e: Arc<Engine>| GONE.lock().unwrap().extend(e.revoke("k3")));
        assert!(matches!(cx.send(me.get_object, &me.s3, &GetObject { name: "o".into() }).await, Err(Fault::Revoked(_)))); cx.send(me.request, &me.api, &post("/w", me.at)).await });
    static HOLD: Mutex<Option<Arc<Engine>>> = Mutex::new(None); static GONE: Mutex<Vec<String>> = Mutex::new(vec![]); let store = Arc::<Store>::default(); let cat = with(&[entry::<Bucket>(), entry::<Hold>(), entry::<Put>()]); let e = Arc::new(Engine::new(&cat, store.clone())); e.save("k3", &key("STOLEN")); e.save("b", r#"{"use":"s3.bucket","v":1,"data":{"login":null},"sources":[{"kind":"use","path":"/login","id":"k3","of":"core.api_key"}]}"#);
    e.save("a", r#"{"use":"http.api","v":2,"data":{"base_url":"https://x3","auth":{"key":{"header":"x","key":null}}},"sources":[{"kind":"use","path":"/auth/key/key","id":"k3","of":"core.api_key"}]}"#); let d = doc(r#"{"use":"t.hold","v":1,"data":{"s3":null,"api":null,"at":1},"sources":[{"kind":"use","path":"/s3","id":"b","of":"s3.bucket"},{"kind":"use","path":"/api","id":"a","of":"http.api"}]}"#); *HOLD.lock().unwrap() = Some(e.clone());
    assert_eq!(go(&e, "r", &d, &Json::Null), Err(Fault::Revoked("a".into()))); assert_eq!(*GONE.lock().unwrap(), ["k3", "a", "b"]); assert!(world::log("x3").is_empty()); // the SDK client is shut in the middle of the call that holds it; the http client asks for the key and gets none
    let other = Engine::new(&cat, store); assert!(why(&other, &d)[0].contains("k3 was revoked")); other.rotate("k3", &key("FRESH")).unwrap(); assert!(why(&other, &d).is_empty()); go(&other, "r9", &doc(&S3.replace("\"b\"", "\"b\"")), &Json::Null).unwrap(); // written down: another process knows it, and a new key opens the door again
    let e = Engine::new(CATALOG, Arc::default()); sql(&e, "x3db"); let q = doc(r#"{"use":"postgres.query","v":2,"data":{"db":null,"sql":"s","parameters":[]},"sources":[{"kind":"use","path":"/db","id":"x3db","of":"postgres.database"}]}"#); go(&e, "r", &q, &Json::Null).unwrap(); e.revoke("x3db_login"); assert!(block_on(e.step("r2", &q, &Json::Null)).is_err()); assert_eq!(world::log("x3db").len(), 2); // the idle connection of the pool is not used again
}
#[test]
fn x3_a_write_on_the_wire_is_cut_and_its_end_is_unknown() {
    static E: Mutex<Option<Arc<Engine>>> = Mutex::new(None);
    #[derive(Data)] pub struct SlowPut {} impl Operation for SlowPut { const KEY: &'static str = "s3.slow_put"; type Live = Gate<vendor::S3Client>; type Does = Never; type Out = String;
        async fn send(self, _: &Self::Live, _: &Pass<Never>) -> Result<Answer<String>, Miss> { if let Some(e) = E.lock().unwrap().take() { e.revoke("k4"); } let mut once = false; std::future::poll_fn(move |cx| if std::mem::replace(&mut once, true) { std::task::Poll::Ready(()) } else { cx.waker().wake_by_ref(); std::task::Poll::Pending }).await; Ok(Answer::of("done".to_string())) } }
    node!(Slow { s3: Use<Bucket>, slow_put: May<SlowPut> }, "t.slow", String, |me, cx| cx.send(me.slow_put, &me.s3, &SlowPut {}).await);
    let e = Arc::new(Engine::new(&with(&[entry::<Bucket>(), entry::<Slow>()]), Arc::default())); e.save("k4", &key("K")); e.save("b", r#"{"use":"s3.bucket","v":1,"data":{"login":null},"sources":[{"kind":"use","path":"/login","id":"k4","of":"core.api_key"}]}"#); *E.lock().unwrap() = Some(e.clone()); let r = go(&e, "r", &doc(r#"{"use":"t.slow","v":1,"data":{"s3":null},"sources":[{"kind":"use","path":"/s3","id":"b","of":"s3.bucket"}]}"#), &Json::Null); assert!(matches!(&r, Err(Fault::Unknown(t)) if t.contains("k4 was revoked")), "{r:?}"); assert!(matches!(e.space.row("r:slow_put"), Some(LedgerRow::Maybe { .. })));
}
// ───── triggers ─────
#[test]
fn x4_off_after_a_crash_in_on_leaves_no_hook() { let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "gh", "hk"); replies("hk", &[("POST /repos/a/hooks", r#"{"id":"h1"}"#)]); let p = doc(r#"{"use":"github.push","v":1,"data":{"github":null,"repo":"a"},"sources":[{"kind":"use","path":"/github","id":"gh","of":"http.api"}]}"#); store.crash_at("before the commit"); block_on(e.hook("t", Moment::On(&p))).unwrap_err(); let e = Engine::new(CATALOG, store.clone()); block_on(e.hook("t", Moment::Off)).unwrap(); assert!(sent("hk")[1].starts_with("DELETE /repos/a/hooks/h1"));
    store.crash_at("after the send"); block_on(e.hook("t", Moment::On(&p))).unwrap_err(); assert!(matches!(block_on(e.hook("t", Moment::Off)), Err(Fault::Unknown(_)))); // GitHub knows no key: a person looks, and nobody says "off"
    let s = sent("hk"); let secret = s[0].split("\"secret\":\"").nth(1).unwrap().split('"').next().unwrap(); assert!(!store.ledger.lock().unwrap().values().any(|r| format!("{r:?}").contains(secret))); }
#[test]
fn n17_the_ack_comes_after_the_runs_and_is_repeated() { let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "k", "log"); replies("log", &[("GET /topics/t?after=0", r#"[{"offset":1,"text":"a"},{"offset":2,"text":"b"}]"#), ("GET /topics/t?after=2", "[]")]); let t = doc(r#"{"use":"log.messages","v":1,"data":{"log":null,"topic":"t"},"sources":[{"kind":"use","path":"/log","id":"k","of":"http.api"}]}"#); store.crash_at("before the ack"); assert_eq!(block_on(e.poll("w", &t)), Err(Fault::Crash)); assert!(e.space.has("w/run/1") && sent("log").is_empty()); let e = Engine::new(CATALOG, store); assert_eq!(block_on(e.poll("w", &t)).unwrap().len(), 0); assert!(sent("log")[0].starts_with("PUT /topics/t/ack 2")); }
#[test]
fn n8_n10_n14_c1_compile_and_run() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); assert_eq!(go(&e, "w", &doc(r#"{"use":"core.wait_until","v":1,"data":{"at":9999}}"#), &Json::Null).unwrap(), Ended::Waits { on: "clock", shown: "9999".into(), token: "w@0".into() }); assert_eq!(go(&e, "w0", &doc(r#"{"use":"core.wait_until","v":1,"data":{"at":9}}"#), &Json::Null).unwrap(), Ended::Done(Json::Null));
    api(&e, "a", "cb"); let ask = doc(r#"{"use":"http.ask_and_wait","v":1,"data":{"api":null,"question":"?"},"sources":[{"kind":"use","path":"/api","id":"a","of":"http.api"}]}"#); let Ended::Waits { on: "callback", shown, token } = go(&e, "c", &ask, &Json::Null).unwrap() else { panic!() }; assert!(sent("cb")[0].contains(&shown)); assert!(e.answer(&token, j(r#"{"no":1}"#)).is_err()); e.answer(&token, j(r#"{"yes":true}"#)).unwrap(); assert_eq!(go(&e, "c", &ask, &Json::Null).unwrap(), Ended::Done(j(r#"{"yes":true,"why":null}"#))); assert_eq!(sent("cb").len(), 1);
    let s = doc(r#"{"use":"core.schedule","v":1,"data":{"every_s":60}}"#); assert_eq!(block_on(e.poll("s", &s)).unwrap().len(), 0); world::CLOCK.fetch_add(120, SeqCst); assert_eq!(block_on(e.poll("s", &s)).unwrap(), [j(r#"{"at":1080}"#)]);
    e.save("me", r#"{"use":"github.oauth2","v":1,"data":{"app":"app","app_secret":"S"}}"#); let who = doc(&uses("t.upsert", 1, "api", "ghapi")); let e = Engine::new(&with(&[entry::<Upsert>()]), store.clone()); e.save("ghapi", r#"{"use":"http.api","v":2,"data":{"base_url":"https://gh.test","auth":{"account":{"account":null}}},"sources":[{"kind":"use","path":"/auth/account/account","id":"me","of":"github.oauth2"}]}"#);
    assert!(go(&e, "g0", &who, &Json::Null).unwrap_err().to_string().contains("nobody has given consent yet")); assert!(e.consent_page("me").unwrap().contains("client_id=app")); replies("gh.test", &[("POST /login/oauth/access_token", r#"{"access_token":"A1","refresh_token":"R1","expires_in":1,"scope":"repo"}"#), ("POST /login/oauth/access_token", r#"{"access_token":"A2","refresh_token":"R2","expires_in":2}"#)]); block_on(e.consent_back("me", "code")).unwrap(); go(&e, "g1", &who, &Json::Null).unwrap(); assert!(sent("gh.test").last().unwrap().ends_with("bearer A1"));
    store.crash_at("before the commit"); assert_eq!(block_on(e.renew("me")).unwrap_err(), Fault::Crash); assert_eq!(block_on(e.renew("me")).unwrap(), ["me"]); go(&e, "g2", &who, &Json::Null).unwrap(); let s = sent("gh.test"); assert!(s.last().unwrap().ends_with("bearer A2")); assert_eq!(s.iter().filter(|l| l.contains("refresh")).count(), 1); // the refresh token is spent once, also over a crash
    for r in store.ledger.lock().unwrap().values() { if let LedgerRow::Done { reply, .. } = r { assert!(!reply.to_string().contains("A1") && !reply.to_string().contains("R2")) } }
}
// ───── what rests: tickets and marks have a version ─────
#[derive(Data)] pub struct Ticket2 { pub job: String, pub tries: i64 }
mod t2 { use super::*; #[derive(Form)] pub struct SparkJob { spark: Use<Api>, jar: String } impl Component for SparkJob { const KEY: &'static str = "spark.run_job"; const VERSION: u32 = 2; type Gives = Started<Ticket2>; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[]).kept(&[Step::Move { from: "/ticket", to: "/ticket/job" }, Step::Set { at: "/ticket/tries", json: "0" }])]; async fn run(self, _: Cx<Self>) -> Result<Started<Ticket2>, Fault> { Err(Fault::bad("never")) } }
    impl Job for SparkJob { type Ticket = Ticket2; type Out = String; async fn look(self, t: &Ticket2, _: &Ops<Self>) -> Result<Look<String>, Fault> { Ok(Look::Done(format!("{} {}", t.job, t.tries))) } } }
mod t3 { use super::*; #[derive(Form)] pub struct SparkJob { spark: Use<Api>, jar: String } impl Component for SparkJob { const KEY: &'static str = "spark.run_job"; type Gives = Started<Ticket2>; async fn run(self, _: Cx<Self>) -> Result<Started<Ticket2>, Fault> { Err(Fault::bad("never")) } } impl Job for SparkJob { type Ticket = Ticket2; type Out = String; async fn look(self, _: &Ticket2, _: &Ops<Self>) -> Result<Look<String>, Fault> { Ok(Look::Failed("".into())) } } }
#[test]
fn a5_a_ticket_moves_with_its_component_or_is_reported_before_traffic() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "sp", "tk"); replies("tk", &[("POST /jobs", r#"{"id":"j1"}"#), ("GET /jobs/j1", "null")]); go(&e, "r", &doc(SPARK), &j(r#"{"jar":"x"}"#)).unwrap(); go(&e, "q", &doc(SPARK), &j(r#"{"jar":"x"}"#)).unwrap(); assert_eq!(e.space.kept("r/ticket").unwrap().get("ticket").str(), Some("j1"));
    let forgot = Engine::new(&with(&[entry::<t3::SparkJob>()]), store.clone()); let r = forgot.resting(); assert_eq!(r.len(), 2); assert!(r[0].1.as_ref().unwrap_err().contains("/ticket: a group of fields expected"), "{r:?}"); println!("RESTING {:?}", r[0]); assert_eq!(block_on(forgot.cancel("r")).unwrap().ended, ["r"]); assert!(sent("tk").last().unwrap().starts_with("DELETE /jobs/j1")); // it cannot read the ticket, and ends the job all the same
    let new = Engine::new(&with(&[entry::<t2::SparkJob>()]), store); assert_eq!(new.resting(), [("q".to_string(), Ok(()))]); assert_eq!(block_on(new.step("q", &doc(SPARK), &Json::Null)).unwrap(), Ended::Done("j1 0".into()));
}
// ───── stored identities, tenants, scopes ─────
mod v3 { use super::*; #[derive(Form)] pub struct Api { base_url: String, #[form(host = "base_url")] sign_in: Auth } impl Component for Api { const KEY: &'static str = "http.api"; const VERSION: u32 = 3; type Gives = Open<HttpClient>; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[]), Upgrade::to(3, &[Step::Move { from: "/auth", to: "/sign_in" }])]; async fn run(self, _: Cx<Self>) -> Result<Open<HttpClient>, Fault> { Ok(Open(HttpClient::new(self.base_url, self.sign_in))) } }
    node!(Pay { api: Use<Api>, n: i64, pay_n: May<PayN> }, "t.pay3", Json, |me, cx| cx.send(me.pay_n, &me.api, &PayN { n: me.n }).await); }
node!(Pay { api: Use<Api>, n: i64, pay_n: May<PayN> }, "t.pay3", Json, |me, cx| cx.send(me.pay_n, &me.api, &PayN { n: me.n }).await);
#[test]
fn m15_a_renamed_need_changes_no_stored_identity() { let store = Arc::<Store>::default(); let e = Engine::new(&with(&[entry::<Pay>()]), store.clone()); e.save("k", &key("K")); e.save("a", r#"{"use":"http.api","v":2,"data":{"base_url":"https://m15","auth":{"key":{"header":"x","key":null}}},"sources":[{"kind":"use","path":"/auth/key/key","id":"k","of":"core.api_key"}]}"#); let d = doc(&uses("t.pay3", 1, "api", "a").replace(r#""api":null"#, r#""api":null,"n":1"#)); store.crash_at("after the send"); go(&e, "r", &d, &Json::Null).unwrap_err();
    let e = Engine::new(&with(&[entry::<v3::Api>(), entry::<v3::Pay>()]), store); go(&e, "r", &d, &Json::Null).unwrap(); let s = sent("m15"); assert_eq!((s.len(), s[1].as_str()), (2, "again POST /pay")); assert_eq!(e.used_by("k"), ["a/auth/key/key"]); }
#[test]
fn tenants_share_nothing_not_even_the_key_at_the_provider() { let store = Arc::<Store>::default(); let cat = with(&[entry::<Pay>()]); let (a, b) = (Engine::of(&cat, store.clone(), "acme"), Engine::of(&cat, store.clone(), "bolt")); api(&a, "till", "ten"); let d = doc(&uses("t.pay3", 1, "api", "till").replace(r#""api":null"#, r#""api":null,"n":1"#)); assert_eq!(why(&b, &d), ["/api no connection till"]); go(&a, "r", &d, &Json::Null).unwrap(); api(&b, "till", "ten"); go(&b, "r", &d, &Json::Null).unwrap(); assert_eq!(sent("ten").iter().filter(|l| l.starts_with("POST")).count(), 2); assert!(store.ledger.lock().unwrap().keys().all(|k| k.starts_with("acme|") || k.starts_with("bolt|"))); a.revoke("till"); go(&b, "r2", &d, &Json::Null).unwrap(); }
node!(Change { db: Use<dyn Sql>, sql: String, execute: May<Execute> }, "t.write", Json, |me, cx| cx.send(me.execute, &me.db, &Execute { sql: me.sql, with: vec![] }).await);
#[test]
fn n18_a_crash_in_a_scope_runs_all_of_it_again_but_not_the_mail() {
    let store = Arc::<Store>::default(); let cat = with(&[entry::<Change>(), entry::<Pay>()]); let e = Engine::new(&cat, store.clone()); sql(&e, "sc"); api(&e, "mail", "sc.mail"); let tx = doc(r#"{"use":"postgres.transaction","v":1,"data":{"host":"sc.tx","login":null},"sources":[{"kind":"use","path":"/login","id":"sc_login","of":"core.basic_auth"}]}"#); let w = |s: &str| doc(&format!(r#"{{"use":"t.write","v":1,"data":{{"db":null,"sql":"{s}"}},"sources":[{{"kind":"scope","path":"/db","node":"tx","of":"postgres.transaction"}}]}}"#)); let m = doc(&uses("t.pay3", 1, "api", "mail").replace(r#""api":null"#, r#""api":null,"n":1"#)); let (a, b) = (w("one"), w("two")); let nodes = [("a", &a), ("m", &m), ("b", &b)];
    store.crash_at_nth("before the commit", 3); assert_eq!(block_on(e.region("g", ("tx", &tx), &nodes)), Err(Fault::Crash)); let e = Engine::new(&cat, store.clone()); block_on(e.region("g", ("tx", &tx), &nodes)).unwrap(); let log = world::log("sc.tx"); let last = log.iter().rposition(|l| l.contains("begin")).unwrap(); assert_eq!(log[last..].iter().map(|l| l.split(' ').nth(1).unwrap()).collect::<Vec<_>>(), ["begin", "one", "two", "commit"]); assert_eq!(sent("sc.mail").len(), 1); // round 1 skipped `one` in the second transaction
    store.crash_at("after the end of the scope"); block_on(e.region("h", ("tx", &tx), &nodes)).unwrap_err(); assert!(matches!(block_on(e.region("h", ("tx", &tx), &nodes)), Err(Fault::Unknown(_)))); // nobody knows whether the commit arrived
}
// ───── stored data: main's records, import, what is found before the run ─────
#[test]
fn m5_the_records_of_main_survive() {
    let e = Engine::new(CATALOG, Arc::default()); e.save("k", &key("K")); e.save("t", r#"{"use":"core.bearer_token","v":1,"data":{"token":"T"}}"#); e.save("b", r#"{"use":"core.basic_auth","v":1,"data":{"user":"u","password":"p"}}"#); e.save("g", r#"{"use":"github.oauth2","v":1,"data":{"app":"a","app_secret":"S"}}"#); e.space.keep("con/g/tokens", j(r#"{"access":"A","refresh":"R","until":1}"#)); let of = |id: &str| e.space.connection(id).map(|c| c.key);
    let limits = r#""request_timeout_ms":30000,"connect_timeout_ms":5000,"max_response_bytes":1048576,"user_agent":"nebula""#; let mut n = 0; let rows = [ // (config, credential_bindings, what is sent)
        ("m5.public", r#""api_key_header":"X-API-Key","#, "{}", "", "nobody"), ("m5.bare", "", "{}", "", "nobody"), ("m5.bearer", r#""api_key_header":"X-API-Key","#, r#"{"bearer_token":"t"}"#, "authorization=bearer T", "bearer"), ("m5.key", "", r#"{"api_key":"k"}"#, "X-API-Key=K", "key"), ("m5.header", r#""api_key_header":"X-Acme","#, r#"{"api_key":"k"}"#, "X-Acme=K", "key"), ("m5.basic", r#""api_key_header":"X-API-Key","#, r#"{"basic_auth":"b"}"#, "authorization=basic u:p", "basic"),
        ("api.github.com", r#""api_key_header":"X-API-Key","#, r#"{"oauth2":"g"}"#, "authorization=bearer A", "account"), ("api.github.com", "", r#"{"github":"g"}"#, "authorization=bearer A", "account"), ("api.github.com", "", r#"{"google":"g"}"#, "authorization=bearer A", "account"), ("api.github.com", "", r#"{"microsoft":"g"}"#, "authorization=bearer A", "account"), ("api.github.com", "", r#"{"slack":"g"}"#, "authorization=bearer A", "account")];
    for (host, header, slots, wants, variant) in rows { n += 1; let old = Doc::from_main("http.api", j(&format!(r#"{{"base_url":"https://{host}",{header}{limits}}}"#)), &j(slots), of).unwrap(); let mut said = vec![]; let new = e.upgrade(old, &mut said).unwrap(); assert_eq!(why(&e, &new), Vec::<String>::new(), "{}", new.write()); assert!(matches!(new.record.data().get("auth"), Json::Obj(o) if o.keys().eq([variant]))); if n < 6 { println!("MAIN {slots} -> {} | {}", new.write(), said.join("; ")) }
        e.save("api", &new.write().to_string()); e.rotate("api", &new.write().to_string()).unwrap(); go(&e, &format!("m{n}"), &doc(&uses("stripe.charge", 1, "api", "api").replace(r#""api":null"#, r#""api":null,"card":"c","cents":1"#)), &Json::Null).unwrap(); assert!(sent(host).last().unwrap().ends_with(wants), "{:?}", sent(host)); }
}
#[test]
fn m5_two_filled_slots_are_told_and_not_guessed() {
    let e = Engine::new(CATALOG, Arc::default()); let of = |id: &str| Some(match id { "t" => "core.bearer_token", "k" => "core.api_key", _ => "github.oauth2" }.to_string());
    for slots in [r#"{"github":"g","google":"h"}"#, r#"{"bearer_token":"t","api_key":"k"}"#] { let old = Doc::from_main("http.api", j(r#"{"base_url":"https://two"}"#), &j(slots), of).unwrap(); let mut said = vec![]; let r = e.upgrade(old, &mut said).map(|d| why(&e, &d)); println!("TWO {slots} -> {r:?} | {said:?}"); assert!(r.is_err() || !r.unwrap().is_empty()) }
}
#[test]
fn m7_an_import_keeps_the_names_of_a_pick() {
    let e = Engine::new(CATALOG, Arc::default()); for d in ["im.eu", "im.us"] { sql(&e, d) } let t = r#"{"use":"postgres.copy_rows","v":2,"data":{"from":{"db":null,"table":"src"},"to":null},"sources":[{"kind":"use","path":"/from/db","id":"im.eu","of":"postgres.database"},{"kind":"each","path":"/to","over":"$node.tenants","name":"$row.id","row":{"data":{"db":null,"table":null},"sources":[{"kind":"expression","path":"/table","text":"$row.id"},{"kind":"pick","path":"/db","by":"$row.region","among":{"eu":{"id":"im.eu","of":"postgres.database"},"us":{"id":"im.us","of":"postgres.database"}}}]}}]}"#;
    let mut c = doc(t); c.record.open("export"); let text = c.write().to_string(); println!("IMPORT {text}"); assert!(!text.contains("im.eu") && text.contains("$row.region")); let mut c = doc(&text); assert_eq!(why(&e, &c), ["/from/db choose again (export: postgres.database #1)", "/to[*]/db eu: choose again (export: postgres.database #1)", "/to[*]/db us: choose again (export: postgres.database #2)"]); let pin = |id: &str| Chosen { id: id.into(), of: "postgres.database".into() };
    let mut one = c.clone(); one.record.connect(&[Hop::Row("/to", "*")], "/db=us", pin("im.us")).unwrap(); assert_eq!(why(&e, &one).len(), 2); assert_eq!(c.record.answer(&BTreeMap::from([("export: postgres.database #1".to_string(), pin("im.eu"))])), ["export: postgres.database #2"]); assert!(c.record.answer(&BTreeMap::from([("export: postgres.database #2".to_string(), pin("im.us"))])).is_empty()); assert_eq!(c, doc(t));
    go(&e, "r", &c, &j(r#"{"node":{"tenants":[{"id":"t1","region":"eu"},{"id":"t2","region":"us"}]}}"#)).unwrap(); assert_eq!((inserts("im.eu"), inserts("im.us")), (vec!["t1".to_string()], vec!["t2".to_string()]));
    let mut built = doc(r#"{"use":"postgres.copy_rows","v":2,"data":{"from":{"db":null,"table":"src"},"to":null}}"#); built.record.edit(&[], Edit::EachRow { list: "/to".into(), over: "$node.tenants".into(), name: "$row.id".into(), row: j(r#"{"db":null,"table":null}"#) }, By::Person).unwrap(); let row = [Hop::Row("/to", "*")]; built.record.edit(&row, Edit::Compute("/table".into(), "$row.id".into()), By::Person).unwrap(); built.record.edit(&row, Edit::PickBy { at: "/db".into(), by: "$row.region".into(), names: vec!["eu".into(), "us".into()] }, By::Person).unwrap();
    for (at, id) in [("/db=eu", "im.eu"), ("/db=us", "im.us")] { built.record.connect(&row, at, pin(id)).unwrap() } built.record.connect(&[], "/from/db", pin("im.eu")).unwrap(); assert_eq!(built, doc(t)); // the editor can build it
}
#[test]
fn m9_m10_m11_found_before_the_run() {
    let e = Engine::new(CATALOG, Arc::default()); sql(&e, "d"); assert_eq!(why(&e, &doc(r#"{"use":"postgres.query","v":2,"data":{"db":null},"sources":[{"kind":"use","path":"/db","id":"d","of":"postgres.database"}]}"#)), ["/sql missing", "/parameters missing"]);
    e.save("far", r#"{"use":"postgres.database","v":1,"data":{"host":"h","login":null},"sources":[{"kind":"use","path":"/login","id":"gone","of":"core.basic_auth"}]}"#); assert_eq!(why(&e, &doc(r#"{"use":"postgres.query","v":2,"data":{"db":null,"sql":"s","parameters":[]},"sources":[{"kind":"use","path":"/db","id":"far","of":"postgres.database"}]}"#)), ["/db far: /login no connection gone"]);
    let tool = |k: &str| format!(r#"{{"use":"{k}","v":1,"data":{{"database":null,"statement":"s","parameters":[]}},"sources":[{{"kind":"use","path":"/database","id":"d","of":"postgres.database"}}]}}"#); model(&e, "m9", &[]); let mut said = vec![]; let up = e.upgrade(agent(&[("q", "", &tool("postgres.query")), ("g", "", &tool("gone.verb"))]), &mut said).unwrap(); assert!(said.contains(&"kept: no component `gone.verb`".to_string())); assert_eq!(why(&e, &up), ["/tools[g]/call no component `gone.verb`"]); // the rest moves and opens
}
