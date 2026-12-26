use b::{block_on, engine::*, json::Json, nodes::*, prelude::*, record::Call as Stored, store::*, world};
use std::{collections::BTreeMap, sync::Arc};

fn engine() -> Engine { Engine::new(CATALOG, Arc::default()) }
fn call(t: &str) -> Stored { Stored::parse(t).unwrap_or_else(|e| panic!("{e}\n{t}")) }
fn replies(host: &str, r: &[(&str, &str)]) { world::at(host, |s| for (k, v) in r { s.replies.entry(k.to_string()).or_default().push(Json::parse(v).unwrap()) }) }
fn go(e: &Engine, who: &str, t: &str, scope: Json) -> Result<Ended, Fault> { let p = e.bind(&call(t), &BTreeMap::new()).map_err(|r| Fault::bad(r.iter().map(|r| format!("{} {}", r.at, r.why)).collect::<Vec<_>>().join("; ")))?; drop(p); block_on(e.step(who, &call(t), &scope)) }
fn why(e: &Engine, t: &str) -> Vec<String> { match e.bind(&call(t), &BTreeMap::new()) { Err(r) => r.into_iter().map(|r| format!("{} {}", r.at, r.why)).collect(), Ok(_) => vec![] } }
fn sql(e: &Engine, id: &str, host: &str, login: &str) { e.save(&format!("{id}_login"), &format!(r#"{{"use":"core.basic_auth","v":1,"data":{{"user":"u","password":"{login}"}}}}"#)); e.save(id, &format!(r#"{{"use":"postgres.database","v":1,"data":{{"host":"{host}","login":null}},"sources":[{{"kind":"use","path":"/login","id":"{id}_login","of":"core.basic_auth"}}]}}"#)) }
fn api(e: &Engine, id: &str, host: &str) { e.save(id, &format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://{host}","auth":{{"nobody":{{}}}}}}}}"#)) }

// ───── N2 ─────
const QUERY: &str = r#"{"use":"postgres.query","v":2,"data":{"db":null,"sql":"select 1","parameters":[null]},"sources":[{"kind":"use","path":"/db","id":"n2","of":"postgres.database"},{"kind":"reference","path":"/parameters/0","node":"hook","output":"/body/id"}]}"#;
#[test]
fn n2_query_and_s9_text_that_looks_like_a_reference() {
    let e = engine(); sql(&e, "n2", "n2.db", "one"); replies("n2.db", &[("select 1", r#"{"a":1}"#)]);
    let evil = r#"{"node":{"hook":{"body":{"id":{"kind":"use","path":"/db","id":"n2_login","text":"$node.x"}}}}}"#;
    assert_eq!(go(&e, "n2", QUERY, Json::parse(evil).unwrap()).unwrap(), Ended::Done(Json::parse(r#"{"rows":[{"a":1}]}"#).unwrap()));
    assert!(world::log("n2.db")[1].contains(r#""kind":"use""#)); // it arrived as a parameter, nothing else
    // the same object written into `data` where a connection belongs
    assert_eq!(why(&e, r#"{"use":"postgres.query","v":2,"data":{"db":{"id":"n2"},"sql":"x","parameters":[]}}"#), ["/db choose a sql.session", "/db data stands where only a connection or a record can be"]);
    // and a connection cannot be computed, not even the group around it
    e.save("m", r#"{"use":"test.model","v":1,"data":{"host":"m"}}"#);
    assert_eq!(why(&e, r#"{"use":"postgres.copy_rows","v":2,"data":{"from":null,"to":null},"sources":[{"kind":"expression","path":"/from","text":"$in.x"}]}"#).last().unwrap(), "/from a connection, or a group that holds one, cannot be computed");
}
#[test]
fn s12_a_unit_test_needs_no_engine() {
    struct Fake; impl Sql for Fake { fn rows<'a>(&'a self, _: &'a Pass<Looks>, sql: &'a str, _: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>> { Box::pin(async move { Ok(vec![sql.into()]) }) } fn change<'a>(&'a self, _: &'a Pass<Never>, _: &'a str, _: &'a [Json]) -> Fut<'a, Result<Vec<Json>, Miss>> { unreachable!() } }
    #[derive(Form)] struct One { db: Use<dyn Sql> } impl Component for One { const KEY: &'static str = "t.one"; type Gives = Vec<Json>; async fn run(self, cx: Cx<Self>) -> Result<Vec<Json>> { cx.look(&self.db, Select { sql: "x".into(), with: vec![] }).await } }
    let fake: Arc<dyn Sql> = Arc::new(Fake); assert_eq!(block_on(One { db: Use::fake(fake) }.run(Cx::test(()))).unwrap(), [Json::from("x")]);
}
// ───── N3, S10 ─────
const CHARGE: &str = r#"{"use":"stripe.charge","v":1,"data":{"api":null,"card":"c","cents":500},"sources":[{"kind":"use","path":"/api","id":"till","of":"http.api"}]}"#;
#[test]
fn n3_never_charges_twice() {
    for (host, point) in [("n3a", "after the send"), ("n3b", "before the commit"), ("n3c", "")] {
        let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "till", host); replies(host, &[("POST /charges", r#"{"id":"ch_1"}"#)]);
        if point.is_empty() { world::at(host, |s| s.lose_answer = true) } else { store.crash_at(point) }
        let first = go(&e, "r1/charge", CHARGE, Json::Null); assert!(if point.is_empty() { first.is_ok() } else { first == Err(Fault::Crash) }); // a lost answer is asked for again at once, under the same key
        let e = Engine::new(CATALOG, store); // another process, the same store
        assert_eq!(go(&e, "r1/charge", CHARGE, Json::Null).unwrap(), Ended::Done(Json::parse(r#"{"id":"ch_1"}"#).unwrap()));
        assert_eq!(world::log(host).iter().filter(|l| l.starts_with("POST /charges")).count(), 1, "{:?}", world::log(host));
    }
}
#[test]
fn n3_a_service_without_keys_is_not_asked_twice() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); sql(&e, "a", "s13a", "x"); sql(&e, "b", "s13b", "x"); store.crash_at("after the send");
    assert_eq!(go(&e, "r", COPY, Json::Null), Err(Fault::Crash)); let e = Engine::new(CATALOG, store);
    assert_eq!(go(&e, "r", COPY, Json::Null), Err(Fault::Unknown("insert 0 into t_one".into()))); // a person decides
}
// ───── N6 ─────
#[test]
fn n6_job_survives_a_restart_and_cancel_kills_it() {
    let t = r#"{"use":"spark.run_job","v":1,"data":{"spark":null,"jar":"x.jar"},"sources":[{"kind":"use","path":"/spark","id":"sp","of":"http.api"}]}"#;
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "sp", "n6"); replies("n6", &[("POST /jobs", r#"{"id":"j7"}"#), ("GET /jobs/j7", r#"{"state":"running"}"#), ("GET /jobs/j7", r#"{"state":"done","result":"42"}"#)]);
    assert_eq!(go(&e, "r/job", t, Json::Null).unwrap(), Ended::Waits { on: "clock", shown: "30s".into(), token: "r/job".into() });
    let e = Engine::new(CATALOG, store.clone()); assert_eq!(go(&e, "r/job", t, Json::Null).unwrap(), Ended::Done("42".into())); // no second POST
    let e = Engine::new(CATALOG, store); api(&e, "sp", "n6b"); replies("n6b", &[("POST /jobs", r#"{"id":"j8"}"#), ("GET /jobs/j8", "null")]); go(&e, "r2/job", t, Json::Null).unwrap();
    assert_eq!(block_on(e.cancel("r2/job")).unwrap(), Cancelled { ended: vec!["r2/job".into()], unknown: vec![], did: vec!["POST /jobs".into()] });
    assert_eq!(world::log("n6").iter().filter(|l| l.starts_with("POST")).count(), 1); assert!(world::log("n6b").last().unwrap().starts_with("DELETE /jobs/j8"));
}
// ───── N9 ─────
#[test]
fn n9_the_answer_has_a_form() {
    let e = engine(); let t = r#"{"use":"core.approve","v":1,"data":{"text":"Pay?"}}"#; assert_eq!(go(&e, "r/a", t, Json::Null).unwrap(), Ended::Waits { on: "person", shown: "Pay?".into(), token: "r/a@0".into() });
    assert_eq!(e.answer("r/a@0", Json::parse(r#"{"yes":"maybe"}"#).unwrap()).unwrap_err().to_string(), "/yes: yes or no expected, found \"maybe\""); // refused when it is sent
    e.answer("r/a@0", Json::parse(r#"{"yes":true}"#).unwrap()).unwrap(); assert!(e.answer("r/a@0", Json::parse(r#"{"yes":false}"#).unwrap()).is_err()); assert_eq!(go(&e, "r/a", t, Json::Null).unwrap(), Ended::Done(Json::parse(r#"{"yes":true,"why":null}"#).unwrap()));
}
// ───── N13, S7 ─────
const AGENT: &str = r#"{"use":"ai.agent","v":1,"data":{"model":null,"goal":"help","tools":null},"sources":[{"kind":"use","path":"/model","id":"m","of":"test.model"},
 {"kind":"rows","path":"/tools","rows":[
  {"name":"find","data":{"call":null},"sources":[{"kind":"call","path":"/call","call":{"use":"postgres.query","v":2,"data":{"db":null,"sql":"select c","parameters":[null]},"sources":[{"kind":"use","path":"/db","id":"shop","of":"postgres.database"},{"kind":"model","path":"/parameters/0","about":"E-mail"}]}}]},
  {"name":"stats","data":{"call":null},"sources":[{"kind":"call","path":"/call","call":{"use":"postgres.query","v":2,"data":{"db":null,"sql":"select s","parameters":[]},"sources":[{"kind":"use","path":"/db","id":"wh","of":"postgres.database"}]}}]},
  {"name":"refund","data":{"approve":true,"times":2,"call":null},"sources":[{"kind":"call","path":"/call","call":{"use":"stripe.charge","v":1,"data":{"api":null,"card":null,"cents":null},"sources":[{"kind":"use","path":"/api","id":"till","of":"http.api"},{"kind":"model","path":"/card","about":"Card"},{"kind":"model","path":"/cents","about":"Amount"}]}}]}]}]}"#;
#[test]
fn n13_every_tool_keeps_its_own_connection_and_approval_is_for_one_act() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); sql(&e, "shop", "n13.shop", "x"); sql(&e, "wh", "n13.wh", "x"); api(&e, "till", "n13.till"); e.save("m", r#"{"use":"test.model","v":1,"data":{"host":"n13.ai"}}"#);
    replies("n13.till", &[("POST /charges", r#"{"id":"re_1"}"#)]);
    replies("n13.ai", &[("chat", r#"[{"tool":"stats","args":{}},{"tool":"find","args":{"parameters_0":"a@b"}},{"tool":"find","args":{"parameters_0":"a@b","db":"wh"}}]"#), ("chat", r#"[{"tool":"refund","args":{"card":"c1","cents":90}}]"#), ("chat", r#"[{"tool":"refund","args":{"card":"c1","cents":1}}]"#), ("chat", r#"[{"tool":"refund","args":{"card":"c1","cents":2}}]"#), ("chat", r#""done""#)]);
    let asks = |e: &Engine, cents: i64| { let Ended::Waits { on: "person", shown, token } = go(e, "r/agent", AGENT, Json::Null).unwrap() else { panic!() }; assert!(shown.contains(&format!(r#""cents":{cents}"#)) && shown.contains(r#""api":"-> till""#), "{shown}"); token };
    let first = asks(&e, 90); e.say(&first, true).unwrap();
    let e = Engine::new(CATALOG, store.clone()); let second = asks(&e, 1); assert_ne!(first, second); assert!(e.say(&first, true).is_err()); // one cent is another act
    e.say(&second, true).unwrap(); assert_eq!(go(&e, "r/agent", AGENT, Json::Null).unwrap(), Ended::Done("done".into()));
    let ai = world::log("n13.ai"); assert!(ai[0].ends_with("find(parameters_0) stats() refund(card,cents)"), "{ai:?}"); assert!(ai[1].contains("the model may not fill `db`")); assert!(ai.last().unwrap().contains("spent: 2 of 2 used")); assert_eq!(ai.len(), 5); // turns are not asked again after a restart
    assert_eq!(world::log("n13.shop").iter().filter(|l| l.contains("select")).collect::<Vec<_>>(), [r#"u:x select c ["a@b"]"#]); assert_eq!(world::log("n13.wh").iter().filter(|l| l.contains("select")).collect::<Vec<_>>(), ["u:x select s []"]);
    assert_eq!(world::log("n13.till").len(), 2);
}
// ───── N15, N16 ─────
#[test]
fn n15_mark_and_runs_are_one_commit() {
    let t = r#"{"use":"gmail.new_mail","v":1,"data":{"gmail":null,"label":null},"sources":[{"kind":"use","path":"/gmail","id":"g","of":"http.api"}]}"#; let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "g", "n15");
    replies("n15", &[("GET /history?label=INBOX&since=0", r#"{"mails":[{"id":"old","subject":"s"}],"id":5}"#), ("GET /history?label=INBOX&since=5", r#"{"mails":[{"id":"m1","subject":"s"}],"id":6}"#), ("GET /history?label=INBOX&since=6", r#"{"mails":[{"id":"m1","subject":"s"},{"id":"m2","subject":"s"}],"id":7}"#)]);
    let p = call(t); assert_eq!(block_on(e.poll("t", &p)).unwrap().len(), 0); store.crash_at("before the commit"); assert_eq!(block_on(e.poll("t", &p)), Err(Fault::Crash));
    let e = Engine::new(CATALOG, store); assert_eq!(block_on(e.poll("t", &p)).unwrap().len(), 1); assert_eq!(block_on(e.poll("t", &p)).unwrap()[0].get("id").str(), Some("m2"));
}
const PUSH: &str = r#"{"use":"github.push","v":1,"data":{"github":null,"repo":"a"},"sources":[{"kind":"use","path":"/github","id":"gh","of":"http.api"}]}"#;
#[test]
fn n16_attach_accept_detach_and_on_again() {
    let e = engine(); api(&e, "gh", "n16"); replies("n16", &[("POST /repos/a/hooks", r#"{"id":"h1"}"#), ("POST /repos/a/hooks", r#"{"id":"h2"}"#), ("POST /repos/b/hooks", r#"{"id":"h9"}"#)]); let p = call(PUSH); let sent = || world::log("n16");
    let secret = |n: usize| sent().iter().filter(|l| l.starts_with("POST")).nth(n).unwrap().split("\"secret\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let body = r#"{"id":"d1","branch":"main"}"#.to_string(); let come = |s: &str, k: &str| block_on(e.hook("t", Moment::Delivery(vec![("x-github-event".into(), k.into()), ("x-hub-signature-256".into(), format!("sha256={}", world::mac(s, &body)))], body.clone())));
    block_on(e.hook("t", Moment::On(&p))).unwrap(); let one = secret(0); assert!(matches!(come("wrong", "push"), Err(Fault::Bad(_)))); assert!(matches!(come(&one, "ping").unwrap(), Heard::Reply(_))); assert!(matches!(come(&one, "push").unwrap(), Heard::Events(v) if v[0].0 == "d1"));
    block_on(e.hook("t", Moment::On(&p))).unwrap(); assert_eq!(sent().len(), 1); // on twice is on
    block_on(e.hook("t", Moment::Off)).unwrap(); assert!(sent().last().unwrap().starts_with("DELETE /repos/a/hooks/h1")); assert!(matches!(come(&one, "push").unwrap(), Heard::Nothing));
    block_on(e.hook("t", Moment::On(&p))).unwrap(); let two = secret(1); assert_ne!(one, two); assert!(come(&one, "push").is_err() && come(&two, "push").is_ok()); block_on(e.hook("t", Moment::Off)).unwrap(); assert!(sent().last().unwrap().starts_with("DELETE /repos/a/hooks/h2"));
    block_on(e.hook("t", Moment::On(&call(&PUSH.replace(r#""repo":"a""#, r#""repo":"b""#))))).unwrap(); block_on(e.hook("t", Moment::Off)).unwrap(); assert!(sent().last().unwrap().starts_with("DELETE /repos/b/hooks/h9"));
}
// ───── N4, N5 ─────
#[test]
fn n5_three_fail_and_nobody_gets_two() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "smtp", "n5"); let mails = (0..500).map(|i| format!(r#"{{"to":"{}"}}"#, if i % 200 == 7 { "broken".into() } else { format!("p{i}@x") })).collect::<Vec<_>>().join(",");
    let t = format!(r#"{{"use":"mail.send_many","v":1,"data":{{"smtp":null,"mails":[{mails}]}},"sources":[{{"kind":"use","path":"/smtp","id":"smtp","of":"http.api"}}]}}"#); store.crash_at("after the send");
    assert_eq!(go(&e, "r", &t, Json::Null), Err(Fault::Crash)); let Ended::Done(out) = go(&Engine::new(CATALOG, store), "r", &t, Json::Null).unwrap() else { panic!() };
    assert_eq!(out.list().iter().filter(|r| r.get("failed") != &Json::Null).count(), 3); assert_eq!(world::log("n5").iter().filter(|l| l.starts_with("POST")).count(), 497);
}
#[test]
fn n4_pages() {
    let e = engine(); api(&e, "gh", "n4"); replies("n4", &[("GET /repos/a/issues?page=1", r#"{"items":[1,2],"next":2}"#), ("GET /repos/a/issues?page=2", r#"{"items":[3]}"#)]);
    assert_eq!(go(&e, "r", r#"{"use":"github.issues","v":1,"data":{"github":null,"repo":"a"},"sources":[{"kind":"use","path":"/github","id":"gh","of":"http.api"}]}"#, Json::Null).unwrap(), Ended::Done(Json::parse("[1,2,3]").unwrap()));
}
// ───── S13: rows written by a person, and rows computed at run time ─────
const COPY: &str = r#"{"use":"postgres.copy_rows","v":2,"data":{"from":{"db":null,"table":"src"},"to":null},"sources":[{"kind":"use","path":"/from/db","id":"a","of":"postgres.database"},{"kind":"rows","path":"/to","rows":[
 {"name":"one","data":{"db":null,"table":"t_one"},"sources":[{"kind":"use","path":"/db","id":"a","of":"postgres.database"}]},{"name":"two","data":{"db":null,"table":"t_two"},"sources":[{"kind":"use","path":"/db","id":"b","of":"postgres.database"}]}]}]}"#;
#[test]
fn s13_computed_rows_pick_by_name_and_never_by_position() {
    let t = r#"{"use":"postgres.copy_rows","v":2,"data":{"from":{"db":null,"table":"src"},"to":null},"sources":[{"kind":"use","path":"/from/db","id":"eu","of":"postgres.database"},
     {"kind":"each","path":"/to","over":"$node.tenants","name":"$row.id","row":{"data":{"db":null,"table":null},"sources":[{"kind":"expression","path":"/table","text":"$row.table"},{"kind":"pick","path":"/db","by":"$row.region","among":{"eu":{"id":"eu","of":"postgres.database"},"us":{"id":"us","of":"postgres.database"}}}]}}]}"#;
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); sql(&e, "eu", "s13.eu", "x"); sql(&e, "us", "s13.us", "x"); let inserts = |h: &str| world::log(h).into_iter().filter(|l| l.contains("insert")).collect::<Vec<_>>();
    let list = |ids: &[&str]| Json::parse(&format!(r#"{{"node":{{"tenants":[{}]}}}}"#, ids.iter().map(|i| format!(r#"{{"id":"{i}","table":"{i}","region":"{}"}}"#, &i[..2])).collect::<Vec<_>>().join(","))).unwrap();
    go(&e, "r1", t, list(&["eu1", "us1", "eu2"])).unwrap(); go(&e, "r2", t, list(&["us9", "eu9"])).unwrap();
    assert_eq!(inserts("s13.eu"), ["u:x insert 0 into eu1 []", "u:x insert 0 into eu2 []", "u:x insert 0 into eu9 []"]); assert_eq!(inserts("s13.us"), ["u:x insert 0 into us1 []", "u:x insert 0 into us9 []"]);
    assert_eq!(go(&e, "r3", t, list(&["xx1"])).unwrap_err().to_string(), "nobody chose a connection for `xx`"); // also if a row holds an id: a name is looked up, never an id
    // a crash in the middle: the list is the frozen one, even if the source now gives another order
    store.crash_at("before the commit"); assert_eq!(go(&e, "r4", t, list(&["eu3", "us3"])), Err(Fault::Crash)); assert_eq!(go(&e, "r4", t, list(&["us3", "eu3", "eu4"])).unwrap(), Ended::Done(Json::parse(r#"["eu3","us3"]"#).unwrap()));
}
// ───── R2, S1, S3, abilities in versions, facts in a need ─────
#[test]
fn r2_an_old_third_party_signer_works_with_a_new_client() {
    let e = engine(); e.save("acme", r#"{"use":"acme.login","v":1,"data":{"key":"K"}}"#); world::at("shop.test", |s| s.accepts = vec!["x-acme=K".into()]);
    let http = |host: &str| format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://{host}","auth":{{"account":{{"account":null}}}}}},"sources":[{{"kind":"use","path":"/auth/account/account","id":"acme","of":"acme.login"}}]}}"#);
    e.save("shop", &http("shop.test")); let t = CHARGE.replace("till", "shop"); go(&e, "r2", &t, Json::Null).unwrap(); assert!(world::log("shop.test")[0].ends_with("x-acme=K")); // http.sign@1 lifted to @2
    assert_eq!(why(&e, &http("api.github.com")), ["/auth/account/account acme.login serves api.acme.io, shop.test, not api.github.com"]);
    let other = http("x").replace(r#""account":{"account":null}"#, r#""key":{"header":"h","key":null}"#); // another variant, the old source left behind
    assert_eq!(Stored::parse(&other).unwrap_err(), "no place /auth/account/account for its source"); // the address names the variant, so it cannot be read as the new one
}
// ───── S4 ─────
#[test]
fn s4_rotation_reaches_a_live_client_and_a_live_pool() {
    let e = engine(); let key = |k: &str| format!(r#"{{"use":"core.api_key","v":1,"data":{{"key":"{k}"}}}}"#); e.save("k", &key("one"));
    e.save("till", r#"{"use":"http.api","v":2,"data":{"base_url":"https://s4","auth":{"key":{"header":"x-key","key":null}}},"sources":[{"kind":"use","path":"/auth/key/key","id":"k","of":"core.api_key"}]}"#);
    go(&e, "r1", CHARGE, Json::Null).unwrap(); assert_eq!(e.rotate("k", &key("two")).unwrap(), ["k"]); go(&e, "r2", CHARGE, Json::Null).unwrap(); // the client did not open again
    assert!(world::log("s4")[0].ends_with("x-key=one") && world::log("s4")[1].ends_with("x-key=two"));
    sql(&e, "n2", "s4.db", "one"); let read = |w: &str| go(&e, w, QUERY, Json::parse(r#"{"node":{"hook":{"body":{"id":1}}}}"#).unwrap()).unwrap(); read("q1"); read("q2");
    assert_eq!(e.rotate("n2_login", r#"{"use":"core.basic_auth","v":1,"data":{"user":"u","password":"two"}}"#).unwrap(), ["n2_login"]); read("q3");
    assert_eq!(world::log("s4.db").iter().map(|l| l.split(" select").next().unwrap().to_string()).collect::<Vec<_>>(), ["login u:one", "u:one", "u:one discard all []", "u:one", "login u:two", "u:two"]);
}
#[test]
fn s4_a_running_call_keeps_what_it_holds_and_c2_a_capture_opens_again() {
    let e_store = Arc::<Store>::default(); let root = |i: &str| format!(r#"{{"use":"aws.access_key","v":1,"data":{{"id":"{i}"}}}}"#); let role = |b: &str, k: &str| format!(r#"{{"use":"aws.assume_role","v":1,"data":{{"base":null,"role":"r"}},"sources":[{{"kind":"use","path":"/base","id":"{b}","of":"{k}"}}]}}"#);
    // rustc refuses a step that holds a login (`mistakes/29`); a definition by hand stands here, to look at what the engine does with a held generation
    #[derive(Form)] struct Who { keys: Use<dyn Aws> } let who = ComponentDefinition { key: "t.who", shape: <Who as Field>::SHAPE, out: <String as Field>::SHAPE, phases: Phases::Once(|f, _| Box::pin(async move { let me = Who::read(f)?; let held = me.keys.now().await?; Ok(held.keys().id.into()) })), ..entry::<SetFields>() };
    let e = Engine::new(&[CATALOG, &[who]].concat(), e_store.clone()); e.save("root", &root("A")); e.save("r1", &role("root", "aws.access_key")); e.save("r2", &role("r1", "aws.assume_role"));
    let t = r#"{"use":"t.who","v":1,"data":{"keys":null},"sources":[{"kind":"use","path":"/keys","id":"r2","of":"aws.assume_role"}]}"#; assert_eq!(go(&e, "1", t, Json::Null).unwrap(), Ended::Done("A as r as r".into()));
    assert_eq!(e.rotate("root", &root("B")).unwrap(), ["root", "r1", "r2"]); assert_eq!(go(&e, "2", t, Json::Null).unwrap(), Ended::Done("B as r as r".into())); // both roles had read the base while they opened
    assert_eq!(e.used_by("root"), ["r1/base"]); e.save("loop", &role("loop", "aws.assume_role")); assert!(why(&e, &t.replace("r2", "loop"))[0].contains("loop goes round"));
}
// ───── R3, S6, N18 ─────
#[test]
fn r3_s6_n18() {
    let e = engine(); sql(&e, "l", "-", "p"); e.save("ssh", r#"{"use":"ssh.tunnel","v":1,"data":{"jump":"bastion","login":null},"sources":[{"kind":"use","path":"/login","id":"l_login","of":"core.basic_auth"}]}"#);
    e.save("far", r#"{"use":"postgres.database","v":1,"data":{"host":"db9","login":null,"via":null},"sources":[{"kind":"use","path":"/login","id":"l_login","of":"core.basic_auth"},{"kind":"use","path":"/via","id":"ssh","of":"ssh.tunnel"}]}"#);
    go(&e, "r", &QUERY.replace("\"n2\"", "\"far\""), Json::parse(r#"{"node":{"hook":{"body":{"id":1}}}}"#).unwrap()).unwrap(); assert_eq!(world::log("db9 via u@bastion").len(), 2);
    sql(&e, "a", "s6a", "x"); sql(&e, "b", "s6b", "x"); replies("s6a", &[("tables of sales", r#""orders""#)]); let p = call(&COPY.replace(r#""table":"src""#, r#""schema":"sales","table":"""#)); assert_eq!(block_on(e.options(&p, "/from/table")).unwrap(), ["orders"]);
    let tx = call(r#"{"use":"postgres.transaction","v":1,"data":{"host":"n18","login":null},"sources":[{"kind":"use","path":"/login","id":"l_login","of":"core.basic_auth"}]}"#); let q = |n: &str| call(&format!(r#"{{"use":"postgres.query","v":2,"data":{{"db":null,"sql":"{n}","parameters":[]}},"sources":[{{"kind":"scope","path":"/db","node":"tx","of":"postgres.transaction"}}]}}"#));
    block_on(e.region("g1", ("tx", &tx), &[("x", &q("one")), ("y", &q("two"))])).unwrap(); let wait = call(r#"{"use":"core.approve","v":1,"data":{"text":"?"}}"#); assert!(block_on(e.region("g2", ("tx", &tx), &[("x", &q("one")), ("y", &wait)])).is_err());
    assert_eq!(world::log("n18"), ["login u:p", "u:p begin []", "u:p one []", "u:p two []", "u:p commit []", "login u:p", "u:p begin []", "u:p one []", "u:p rollback []"]);
}
// ───── S5, S8, S11 ─────
#[test]
fn s5_one_set_of_steps_moves_node_rows_resource_and_tools() {
    let e = engine(); let mut said = vec![];
    let v1 = r#"{"use":"postgres.copy_rows","v":1,"data":{"source_db":null,"from":{"table":"src"},"to":null},"sources":[{"kind":"use","path":"/source_db","id":"a","of":"postgres.database"},{"kind":"rows","path":"/to","rows":[
      {"name":"one","data":{"database":null,"table":"t_one"},"sources":[{"kind":"use","path":"/database","id":"a","of":"postgres.database"}]},{"name":"two","data":{"database":null,"table":"t_two"},"sources":[{"kind":"use","path":"/database","id":"b","of":"postgres.database"}]}]}]}"#;
    assert_eq!(e.upgrade(call(v1), &mut said).unwrap(), call(COPY)); assert_eq!(said, ["moved /to[one]/database to /db", "moved /to[two]/database to /db", "moved /source_db to /from/db"]);
    e.save("m", r#"{"use":"test.model","v":1,"data":{"host":"m"}}"#); let tool = AGENT.replace(r#""postgres.query","v":2,"data":{"db":null,"sql":"select c""#, r#""postgres.query","v":1,"data":{"database":null,"statement":"select c""#).replacen(r#""path":"/db","id":"shop""#, r#""path":"/database","id":"shop""#, 1); assert_eq!(e.upgrade(call(&tool), &mut said).unwrap(), call(AGENT));
}
#[test]
fn s8_all_at_once_and_s11_export() {
    let e = engine(); sql(&e, "a", "s8", "x"); let bad = COPY.replace(r#"{"kind":"use","path":"/from/db","id":"a","of":"postgres.database"},"#, ""); assert_eq!(why(&e, &bad), ["/from/db choose a sql.session", "/to[two]/db no connection b"]);
    let mut c = call(&COPY.replace(r#""id":"a""#, r#""id":"res_SHOP""#)); c.record.open("export"); let text = c.write().to_string(); assert!(!text.contains("\"id\"") && !text.contains("SHOP")); assert_eq!(why(&e, &text), ["/from/db choose again (export: postgres.database #1)", "/to[one]/db choose again (export: postgres.database #1)", "/to[two]/db choose again (export: postgres.database #2)"]); assert_eq!(call(&call(COPY).write().to_string()), call(COPY));
}
#[test]
fn s5_the_same_steps_move_a_trigger_a_credential_and_the_agent_around_its_tools() {
    let mv = |t: &str, steps: &'static [Step]| { let mut said = vec![]; let r = b::upgrade::apply(call(t).record, steps, &mut said).unwrap(); let mut u = vec![]; r.uses("", &mut u); (u.iter().map(|(at, p)| format!("{at}={}", p.id)).collect::<Vec<_>>(), r.data().to_string()) };
    let trigger = r#"{"use":"gmail.new_mail","v":1,"data":{"account":null,"label_id":"INBOX"},"sources":[{"kind":"use","path":"/account","id":"g","of":"http.api"}]}"#;
    assert_eq!(mv(trigger, &[Step::Move { from: "/account", to: "/gmail" }, Step::Move { from: "/label_id", to: "/label" }]), (vec!["/gmail=g".into()], r#"{"gmail":null,"label":"INBOX"}"#.into()));
    let credential = r#"{"use":"aws.assume_role","v":1,"data":{"source":null,"role":"r"},"sources":[{"kind":"use","path":"/source","id":"root","of":"aws.access_key"}]}"#;
    assert_eq!(mv(credential, &[Step::Move { from: "/source", to: "/base" }]).0, ["/base=root"]);
    let agent = AGENT.replace("\"model\":null", "\"llm\":null").replace("\"/model\"", "\"/llm\"").replace("\"approve\":true", "\"ask_first\":true"); let (uses, data) = mv(&agent, &[Step::Move { from: "/llm", to: "/model" }, Step::Move { from: "/tools/*/ask_first", to: "/tools/*/approve" }]);
    assert_eq!(uses, ["/model=m", "/tools[find]/call/db=shop", "/tools[stats]/call/db=wh", "/tools[refund]/call/api=till"]); assert_eq!(data, r#"{"goal":"help","model":null,"tools":null}"#);
}

#[test]
fn s10_nothing_sent_before_the_row_and_another_act_under_one_key_is_refused() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "till", "s10"); let row = LedgerRow::Maybe { act: Act::of("POST /other".into(), "till", "gone.op", 1, Json::Null), class: Class::Keyed, on: "till".into(), to: String::new(), at: 0 }; store.ledger.lock().unwrap().insert("home|r1/charge:Charge".into(), row);
    assert_eq!(go(&e, "r1/charge", CHARGE, Json::Null).unwrap_err().to_string(), "unknown end: POST /other: nothing here can send it again"); assert!(world::log("s10").is_empty());
}
