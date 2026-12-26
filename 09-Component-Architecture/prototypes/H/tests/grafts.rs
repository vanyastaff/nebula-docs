//! What was taken over from the other designs and from the judges, one test for each.
mod common; use common::*;
macro_rules! charge { ($m:ident, $id:ty) => { mod $m { use super::*; #[derive(Data)] pub struct Paid { pub id: $id } #[derive(Form, Write)] #[http(POST "/charges", keyed, gives = Paid)] pub struct Charge { #[on] api: Use<Api>, card: String, cents: i64 }
    impl Component for Charge { const KEY: &'static str = "stripe.charge"; type Gives = Paid; async fn run(self, cx: Cx<Self>) -> Result<Paid> { cx.send_form(self).await } } } } }
charge!(text, String); charge!(number, i64);
const PAY: &str = r#"{"use":"stripe.charge","v":1,"data":{"api":null,"card":"c","cents":5},"sources":[{"kind":"use","path":"/api","id":"a","of":"http.api"}]}"#;
const SPARK: &str = r#"{"use":"spark.run_job","v":1,"data":{"spark":null,"jar":"x"},"sources":[{"kind":"use","path":"/spark","id":"a","of":"http.api"}]}"#;
fn start(host: &str, cat: &[ComponentDefinition]) -> (Arc<Store>, Engine) { let store = Arc::<Store>::default(); let e = Engine::new(cat, store.clone()); api(&e, "a", host); (store, e) }
fn posts(host: &str) -> usize { sent(host).iter().filter(|l| l.starts_with("POST")).count() }
fn unknown(r: Result<Ended, Fault>, has: &str) { assert!(matches!(&r, Err(Fault::Unknown(t)) if t.contains(has)), "{r:?}") }

#[test]
fn unread_is_not_refused() { // J2: the payment went through, and this build cannot read the answer
    let (store, e) = start("g1", &with(&[entry::<text::Charge>()])); replies("g1", &[("POST /charges", r#"{"id":7,"new":"field"}"#)]); for _ in 0..2 { unknown(go(&e, "r", &doc(PAY), &Json::Null), "it is done, but this build cannot read the answer: /id: text expected, found 7") }
    assert_eq!(go(&Engine::new(&with(&[entry::<number::Charge>()]), store), "r", &doc(PAY), &Json::Null).unwrap(), Ended::Done(j(r#"{"id":7}"#))); assert_eq!(posts("g1"), 1); // the next build reads what lies in the row
}
#[test]
fn a_refused_repeat_stays_open() {
    let (store, e) = start("g2", CATALOG); store.crash_at("after the send"); go(&e, "r", &doc(PAY), &Json::Null).unwrap_err(); world::at("g2", |s| s.refuse.insert("POST /charges".into(), "500 down".into())); unknown(block_on(e.step("r", &doc(PAY), &Json::Null)), "sent again, and refused: 500 down");
    assert!(matches!(e.space.row("r:Charge"), Some(LedgerRow::Maybe { .. }))); world::at("g2", |s| s.refuse.clear()); assert!(block_on(e.step("r", &doc(PAY), &Json::Null)).is_ok()); assert_eq!(posts("g2"), 1);
}
node!(Two { api: Use<Api>, request: May<Request<Keyed>> }, "t.two", Json, |me, cx| { cx.send_each(&me.request, "a", &me.api, &post("/a", 1)).await?; cx.send_each(&me.request, "b", &me.api, &post("/b", 2)).await });
#[test]
fn a_failure_names_what_is_done_and_a_person_can_take_back_a_refusal() {
    let (_, e) = start("g3", &with(&[entry::<Two>()])); world::at("g3", |s| s.refuse.insert("POST /b".into(), "422 no".into())); let d = doc(&uses("t.two", 1, "api", "a")); for _ in 0..2 { assert_eq!(go(&e, "r", &d, &Json::Null).unwrap_err().to_string(), "422 no; already done: POST /a") } assert_eq!(sent("g3").len(), 2); // a refusal is not tried again by itself
    world::at("g3", |s| s.refuse.clear()); assert!(e.settle("r:request/b", Settled::NeverArrived)); assert!(go(&e, "r", &d, &Json::Null).is_ok()); assert_eq!(sent("g3").len(), 3); assert!(!e.settle("r:request/a", Settled::NeverArrived)); // what is done is done
}
mod old_name { use super::*; #[derive(Form)] pub struct N { api: Use<Api>, n: i64, request: May<Request<Keyed>> } impl Component for N { const KEY: &'static str = "acme.pay"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.request, &self.api, &post("/w", self.n)).await } } }
mod new_name { use super::*; #[derive(Form)] pub struct N { api: Use<Api>, n: i64, request: May<Request<Keyed>> } impl Component for N { const KEY: &'static str = "acme.payments.pay"; const WAS: &'static [&'static str] = &["acme.pay"]; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.request, &self.api, &post("/w", self.n)).await } } }
#[test]
fn a_renamed_component_goes_on_with_what_was_begun() {
    let (store, e) = start("g4", &with(&[entry::<old_name::N>()])); let d = doc(&uses("acme.pay", 1, "api", "a").replace(r#""api":null"#, r#""api":null,"n":1"#)); store.crash_at("after the send"); go(&e, "r", &d, &Json::Null).unwrap_err();
    let e = Engine::new(&with(&[entry::<new_name::N>()]), store); assert_eq!(e.resting(), [("r".to_string(), Ok(()))]); assert_eq!(e.upgrade(d.clone(), &mut vec![]).unwrap().key, "acme.payments.pay"); assert!(go(&e, "r", &d, &Json::Null).is_ok()); assert_eq!(posts("g4"), 1);
}
#[test]
fn a_job_is_ended_without_its_plugin_and_a_refused_end_can_be_tried_again() {
    let (store, e) = start("g5", CATALOG); replies("g5", &[("POST /jobs", r#"{"id":"j1"}"#), ("GET /jobs/j1", "null")]); assert!(matches!(go(&e, "r", &doc(SPARK), &Json::Null).unwrap(), Ended::Waits { .. }));
    let without: Vec<ComponentDefinition> = CATALOG.iter().copied().filter(|c| c.key != "spark.run_job").collect(); let e = Engine::new(&without, store); assert!(e.resting()[0].1.is_err()); world::at("g5", |s| s.refuse.insert("DELETE /jobs/j1".into(), "503".into()));
    let c = block_on(e.cancel("r")).unwrap(); assert_eq!((c.ended.len(), c.unknown.len(), c.did), (0, 1, vec!["POST /jobs".to_string()])); world::at("g5", |s| s.refuse.clear()); assert_eq!(block_on(e.cancel("r")).unwrap().ended, ["r"]); assert_eq!(sent("g5").iter().filter(|l| l.contains("DELETE")).count(), 3); // twice in the first cancel, once in the second
}
#[test]
fn an_unknown_key_is_refused_everywhere() { let (_, e) = start("g6", CATALOG); model(&e, "g6.ai", &[]); let w = why(&e, &agent(&[("pay", r#""aprove":true,"#, PAY)])); assert!(w[0].contains("aprove"), "{w:?}"); println!("UNKNOWN KEY {w:?}"); assert!(!why(&e, &doc(&PAY.replace(r#""cents":5"#, r#""cents":5,"cent":5"#))).is_empty()); }
#[derive(Default)] struct Legacy; impl b::old::OldAction for Legacy { const KEY: &'static str = "legacy.do"; const ABOUT: &'static str = "An action of main"; fn execute(self, input: Json) -> Fut<'static, Result<Json, String>> { Box::pin(async move { world::at("g7", |s| s.log.push(format!("LEGACY {input}"))); Ok(input) }) } }
#[test]
fn an_old_action_is_one_more_kind() {
    let cat = with(&[b::old::old::<Legacy>()]); let store = Arc::<Store>::default(); let e = Engine::new(&cat, store.clone()); let d = doc(r#"{"use":"legacy.do","v":1,"data":{"x":1}}"#); assert_eq!(go(&e, "r", &d, &Json::Null).unwrap(), Ended::Done(j(r#"{"x":1}"#))); store.crash_at("after the send"); go(&e, "q", &d, &Json::Null).unwrap_err(); unknown(block_on(e.step("q", &d, &Json::Null)), "legacy.do"); assert_eq!(world::log("g7").len(), 2);
    assert!(b::old::old::<Legacy>().card().get("sends").str().unwrap().starts_with("not known"));
}
// ───── N7, N11, N12 ─────
#[derive(Form)] pub struct ChildIn { cents: i64 } #[derive(Data)] pub struct ChildOut { id: Option<String> }
fn child(e: &Engine, ask: bool) { let mut n = vec![]; if ask { n.push(("ask".to_string(), doc(r#"{"use":"core.approve","v":1,"data":{"text":"?"}}"#))) } n.push(("pay".into(), doc(&PAY.replace(r#""cents":5"#, r#""cents":null"#).replace(r#""sources":["#, r#""sources":[{"kind":"expression","path":"/cents","text":"$in.cents"},"#)))); e.publish("pay", 1, <ChildIn as Field>::SHAPE, <ChildOut as Field>::SHAPE, n) }
#[test]
fn n11_a_saved_workflow_is_called_like_a_component() {
    let (store, e) = start("g8", CATALOG); child(&e, true); replies("g8", &[("POST /charges", r#"{"id":"c1"}"#)]); let d = doc(r#"{"use":"flow:pay","v":1,"data":{"cents":9}}"#); let Ended::Waits { on: "person", token, .. } = go(&e, "r", &d, &Json::Null).unwrap() else { panic!() }; e.answer(&token, j(r#"{"yes":true}"#)).unwrap(); store.crash_at("after the send"); assert_eq!(block_on(e.step("r", &d, &Json::Null)), Err(Fault::Crash));
    child(&e, false); assert_eq!(block_on(e.step("r", &d, &Json::Null)).unwrap(), Ended::Done(j(r#"{"id":"c1"}"#))); assert_eq!(posts("g8"), 1); assert!(sent("g8")[0].contains(r#""cents":9"#)); assert_eq!(why(&e, &doc(r#"{"use":"flow:pay","v":1,"data":{"cent":9}}"#)).len(), 2); // it went on with the steps it began with; and its form is checked like any other
    let each = doc(r#"{"use":"core.for_each","v":1,"data":{"items":[{"cents":1},{"cents":2}],"at_once":2,"body":null},"sources":[{"kind":"call","path":"/body","call":{"use":"flow:pay","v":1,"data":{"cents":null},"sources":[{"kind":"model","path":"/cents","about":"sum"}]}}]}"#); let Ended::Done(v) = go(&e, "all", &each, &Json::Null).unwrap() else { panic!() }; assert_eq!((v.list().len(), posts("g8")), (2, 3)); assert_eq!(e.may_send(&each), ["POST /charges (changes; the service knows a key)"]); assert!(e.catalog().list().iter().any(|c| c.get("use").str() == Some("flow:pay") && c.get("sends").list().len() == 1)); // also through a loop and a saved workflow
}
#[derive(Data)] pub struct Num { n: i64 } #[derive(Form)] pub struct Strict { body: Call<Num> } impl Component for Strict { const KEY: &'static str = "t.strict"; type Gives = Turn<i64, Json>; async fn run(self, _: Cx<Self>) -> Result<Turn<i64, Json>> { Ok(Turn::Calls { keep: 1, wishes: vec![self.body.wish(Json::Null)] }) } }
node!(Next { api: Use<Api> }, "t.next", Json, |me, cx| cx.look(&me.api, Get::<Json>::to("/next")).await);
#[test]
fn n7_while_n12_words_and_a_call_that_has_to_give_a_number() {
    let (_, e) = start("g9", &with(&[entry::<Next>(), entry::<Strict>()])); replies("g9", &[("GET /next", r#"{"done":false}"#), ("GET /next", r#"{"done":true,"x":1}"#), ("GET /words?of=hi&n=0", r#"{"text":"a","last":false}"#), ("GET /words?of=hi&n=1", r#"{"text":"b","last":true}"#)]); let call = |k: &str, more: &str, body: &str| doc(&format!(r#"{{"use":"{k}","v":1,"data":{{{more}"body":null}},"sources":[{{"kind":"call","path":"/body","call":{body}}}]}}"#));
    assert_eq!(go(&e, "w", &call("core.while", r#""start":null,"at_most":5,"#, &uses("t.next", 1, "api", "a")), &Json::Null).unwrap(), Ended::Done(j(r#"{"done":true,"x":1}"#)));
    assert_eq!(go(&e, "s", &doc(r#"{"use":"ai.write","v":1,"data":{"api":null,"prompt":"hi"},"sources":[{"kind":"use","path":"/api","id":"a","of":"http.api"}]}"#), &Json::Null).unwrap(), Ended::Done("ab".into())); assert_eq!(e.screen.lock().unwrap()["s"], [Json::from("a"), "b".into()]);
    let w = why(&e, &call("t.strict", "", r#"{"use":"core.approve","v":1,"data":{"text":"?"}}"#)); println!("CALL {w:?}"); assert!(w[0].contains("is asked for"));
}
// ───── the place, the worker, the account, the secret ─────
#[test]
fn an_edit_that_says_how_and_not_where_stops_nobody_j4() {
    let (store, e) = start("g10", CATALOG); let with = |h: &str| format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://g10","request_timeout_ms":5,"auth":{{"key":{{"header":"{h}","key":null}}}}}},"sources":[{{"kind":"use","path":"/auth/key/key","id":"k","of":"core.api_key"}}]}}"#); let k = |k: &str| format!(r#"{{"use":"core.api_key","v":1,"data":{{"key":"{k}"}}}}"#); e.save("k", &k("K")); e.save("a", &with("X-One"));
    store.crash_at("after the send"); go(&e, "r", &doc(PAY), &Json::Null).unwrap_err(); e.rotate("a", &with("X-Two")).unwrap(); assert!(go(&e, "r", &doc(PAY), &Json::Null).is_ok()); assert_eq!(posts("g10"), 1);
    store.crash_at("after the send"); go(&e, "q", &doc(PAY), &Json::Null).unwrap_err(); e.rotate_to_another_account("k", &k("OTHER")).unwrap(); unknown(go(&e, "q", &doc(PAY), &Json::Null), "the connection was changed"); assert_eq!(posts("g10"), 2); // the person said: another account. A key means nothing there
}
#[test]
fn a_worker_that_lost_its_lease_sends_nothing() { let (store, old) = start("g11", CATALOG); let mut new = Engine::new(CATALOG, store); new.space.take_over(); let r = go(&old, "r", &doc(PAY), &Json::Null); assert!(matches!(&r, Err(Fault::Closed(_))), "{r:?}"); assert!(sent("g11").is_empty()); assert!(go(&new, "r", &doc(PAY), &Json::Null).is_ok()); }
node!(Hidden { api: Use<Api>, pass: Secret, request: May<Request<Keyed>> }, "t.hidden", Json, |me, cx| cx.send(me.request, &me.api, &Request::<Keyed>::new("POST", "/login", Json::obj([("pass", me.pass.seal())]))).await);
#[test]
fn a_secret_of_a_form_lies_under_the_seal_and_never_in_a_stored_request() {
    let (store, e) = start("g12", &with(&[entry::<Hidden>()])); store.crash_at("after the send"); let d = doc(&uses("t.hidden", 1, "api", "a").replace(r#""api":null"#, r#""api":null,"pass":"HUNTER2""#)); go(&e, "r", &d, &Json::Null).unwrap_err(); let all = format!("{:?} {:?}", store.journal.lock().unwrap(), store.ledger.lock().unwrap()); assert!(!all.contains("HUNTER2"), "{all}"); assert!(sent("g12")[0].contains("HUNTER2"));
    assert!(matches!(e.space.row("r:request"), Some(LedgerRow::Maybe { act, .. }) if act.ask.is_none())); assert!(go(&e, "r", &d, &Json::Null).is_ok()); assert_eq!(posts("g12"), 1); // the body makes the same request again, and its digest is compared
}
#[derive(Form, Write)] #[http(POST "/orders", never, found = "/orders/by-ref/{reference}")] pub struct Order { #[on] api: Use<Api>, reference: String } impl Component for Order { const KEY: &'static str = "t.order"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send_form(self).await } }
#[test]
fn a_service_without_keys_is_asked_whether_it_arrived() {
    for (h, there) in [("g13", true), ("g14", false)] { let (_, e) = start(h, &with(&[entry::<Order>()])); if there { replies(h, &[("GET /orders/by-ref/o1", r#"{"n":1}"#)]) } else { world::at(h, |s| s.refuse.insert("GET /orders/by-ref/o1".into(), "404".into())); } world::at(h, |s| s.lose_answer = true); assert!(go(&e, "r", &doc(&uses("t.order", 1, "api", "a").replace(r#""api":null"#, r#""api":null,"reference":"o1""#)), &Json::Null).is_ok()); assert_eq!(posts(h), if there { 1 } else { 2 }); }
}
#[test]
fn the_catalog_says_what_everything_gives_and_sends() {
    for c in Engine::new(CATALOG, Arc::default()).catalog().list() { let s = c.get("sends").list().iter().map(|s| format!("{} [{}]", s.get("call").str().unwrap(), s.get("does").str().unwrap().split(';').next().unwrap())).collect::<Vec<_>>().join(", "); println!("CATALOG {:<22} {:<9} gives {:<60.60} sends {s}", c.get("use").str().unwrap(), c.get("kind").str().unwrap(), c.get("gives").to_string()); }
}
#[test]
fn an_edited_hook_is_attached_anew_before_the_old_one_is_taken_off() {
    let (_, e) = start("g15", CATALOG); replies("g15", &[("POST /repos/a/hooks", r#"{"id":"h1"}"#), ("POST /repos/b/hooks", r#"{"id":"h2"}"#)]); let d = |r: &str| doc(&uses("github.push", 1, "github", "a").replace(r#""github":null"#, &format!(r#""github":null,"repo":"{r}""#)));
    for r in ["a", "a", "b"] { block_on(e.hook("t", Moment::On(&d(r)))).unwrap(); } let s = sent("g15"); assert_eq!(s.iter().map(|l| l.split(' ').take(2).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>(), ["POST /repos/a/hooks", "POST /repos/b/hooks", "DELETE /repos/a/hooks/h1"]);
}
mod split { use super::*; #[derive(Form)] pub struct S { read: Use<Api>, write: Use<Api> } impl Component for S { const KEY: &'static str = "t.next"; const VERSION: u32 = 2; type Gives = Json; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Move { from: "/api", to: "/read" }, Step::Copy { from: "/read", to: "/write" }])]; async fn run(self, _: Cx<Self>) -> Result<Json> { let _ = (&self.read, &self.write); Ok(Json::Null) } } }
#[test]
fn one_need_becomes_two() { let (_, e) = start("g16", &with(&[entry::<split::S>()])); let up = e.upgrade(doc(&uses("t.next", 1, "api", "a")), &mut vec![]).unwrap(); let mut u = vec![]; up.record.uses("", &mut u); assert_eq!(u.iter().map(|(at, p)| format!("{at}={}", p.id)).collect::<Vec<_>>(), ["/read=a", "/write=a"]); assert!(go(&e, "r", &up, &Json::Null).is_ok()); }
#[test]
fn a_question_inside_a_saved_workflow_is_cancelled_with_it() { let (_, e) = start("g17", CATALOG); child(&e, true); let d = doc(r#"{"use":"flow:pay","v":1,"data":{"cents":9}}"#); let Ended::Waits { token, .. } = go(&e, "r", &d, &Json::Null).unwrap() else { panic!() }; let c = block_on(e.cancel("r")).unwrap(); assert!(c.unknown.is_empty(), "{c:?}"); assert!(e.answer(&token, j(r#"{"yes":true}"#)).is_err()); assert!(go(&e, "r", &d, &Json::Null).is_err() && sent("g17").is_empty()); }
