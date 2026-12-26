use b::{block_on, engine::*, json::Json, nodes::CATALOG, prelude::*, record::Call as Doc, store::*, world};
use std::sync::Arc;
fn say(h: &str, l: &str, r: &str) { world::at(h, |s| s.replies.entry(l.into()).or_default().push(Json::parse(r).unwrap())) }
fn engine(s: &Arc<Store>) -> Engine { Engine::new(&[CATALOG, own::ENTRIES].concat(), s.clone()) }
fn github(e: &Engine) {
    e.save("jwt", r#"{"use":"core.bearer_token","v":1,"data":{"token":"JWT"}}"#);
    e.save("app", r#"{"use":"http.api","v":2,"data":{"base_url":"https://own.app","auth":{"bearer":{"token":null}}},"sources":[{"kind":"use","path":"/auth/bearer/token","id":"jwt","of":"core.bearer_token"}]}"#);
    e.save("inst", r#"{"use":"github.app_installation","v":1,"data":{"app":null,"installation":7},"sources":[{"kind":"use","path":"/app","id":"app","of":"http.api"}]}"#);
    e.save("gh", r#"{"use":"http.api","v":2,"data":{"base_url":"https://own.github","auth":{"account":{"account":null}}},"sources":[{"kind":"use","path":"/auth/account/account","id":"inst","of":"github.app_installation"}]}"#);
}
#[test] fn a_release_with_an_installation_token_and_a_lost_answer_is_published_once() {
    let s = Arc::<Store>::default(); let e = engine(&s); github(&e);
    say("own.app", "POST /app/installations/7/access_tokens", r#"{"token":"INST","expires_in":3600}"#);
    say("own.github", "GET /repos/me/x/releases/tags/v1", r#"{"id":5,"tag_name":"v1"}"#);
    world::at("own.github", |w| w.lose_answer = true);
    let d = Doc::parse(r#"{"use":"github.publish_release","v":1,"data":{"github":null,"repo":"me/x","tag":"v1","notes":"n"},"sources":[{"kind":"use","path":"/github","id":"gh","of":"http.api"}]}"#).unwrap();
    e.bind(&d, &Default::default()).unwrap();
    println!("CARD {}", e.may_send(&d).join(" | "));
    let first = block_on(e.step("r", &d, &Json::Null)); println!("FIRST {first:?}");
    world::at("own.github", |w| w.lose_answer = false);
    let e = engine(&s); let again = block_on(e.step("r", &d, &Json::Null)); println!("AGAIN {again:?}\nAPP {:?}\nGH {:?}\nUSED {:?}", world::log("own.app"), world::log("own.github"), e.used_by("jwt"));
    assert_eq!(world::log("own.github").iter().filter(|l| l.starts_with("POST")).count(), 1);
    assert!(matches!(again, Ok(Ended::Done(_))));
    assert!(world::log("own.github").iter().all(|l| !l.contains("JWT")));
}
#[test] fn telegram_starts_one_run_per_message() {
    let s = Arc::<Store>::default(); let e = engine(&s); e.save("bot", r#"{"use":"http.api","v":2,"data":{"base_url":"https://own.tg","auth":{"nobody":{}}}}"#);
    say("own.tg", "GET /getUpdates?offset=0", r#"{"result":[{"update_id":1,"text":"old"}]}"#); say("own.tg", "GET /getUpdates?offset=2", r#"{"result":[{"update_id":2,"text":"hi"},{"update_id":3,"text":"yo"}]}"#); say("own.tg", "GET /getUpdates?offset=2", r#"{"result":[{"update_id":2,"text":"hi"},{"update_id":3,"text":"yo"}]}"#); say("own.tg", "GET /getUpdates?offset=4", r#"{"result":[]}"#);
    let d = Doc::parse(r#"{"use":"telegram.on_message","v":1,"data":{"bot":null},"sources":[{"kind":"use","path":"/bot","id":"bot","of":"http.api"}]}"#).unwrap();
    assert_eq!(block_on(e.poll("t", &d)).unwrap().len(), 0); s.crash_at("before the commit"); assert!(block_on(e.poll("t", &d)).is_err());
    let e = engine(&s); assert_eq!(block_on(e.poll("t", &d)).unwrap().len(), 2); assert_eq!(block_on(e.poll("t", &d)).unwrap().len(), 0);
}
#[test] fn what_rests() {
    let s = Arc::<Store>::default(); let e = engine(&s); github(&e);
    say("own.app", "POST /app/installations/7/access_tokens", r#"{"token":"INST","expires_in":3600}"#);
    let d = Doc::parse(r#"{"use":"github.publish_release","v":1,"data":{"github":null,"repo":"me/x","tag":"v2","notes":"n"},"sources":[{"kind":"use","path":"/github","id":"gh","of":"http.api"}]}"#).unwrap();
    s.crash_at("after the send"); println!("CRASH {:?}", block_on(e.step("run1", &d, &Json::Null)));
    for (k, v) in s.ledger.lock().unwrap().iter() { println!("ROW {k:?} = {v:?}") } for (k, v) in s.journal.lock().unwrap().iter() { println!("REST {k:?} = {v}") }
}
#[test] fn a_step_may_hold_a_login_if_it_says_why() {
    let s = Arc::<Store>::default(); let e = engine(&s); e.save("ldap", r#"{"use":"core.basic_auth","v":1,"data":{"user":"svc","password":"p4ss"}}"#);
    let d = Doc::parse(r#"{"use":"ldap.lookup","v":1,"data":{"server":"dir.local","login":null,"person":"ann"},"sources":[{"kind":"use","path":"/login","id":"ldap","of":"core.basic_auth"}]}"#).unwrap();
    e.bind(&d, &Default::default()).unwrap(); println!("CARD {}\nMAY {}", e.entry("ldap.lookup").unwrap().card().get("sends"), e.may_send(&d).join(" | "));
    assert_eq!(e.may_send(&d), ["ldap.lookup: not known, holds a login itself: LDAP binds with the password in the first packet"]);
    let out = format!("{:?}", block_on(e.step("r", &d, &Json::Null))); println!("{out}"); assert!(out.contains("bound with 8 bytes") && !out.contains("p4ss"));
    assert!(s.ledger.lock().unwrap().iter().all(|(k, v)| !format!("{k:?}{v:?}").contains("p4ss")) && s.journal.lock().unwrap().iter().all(|(k, v)| !format!("{k:?}{v}").contains("p4ss")));
}

// ── the four things of `ActionResult` ──
use b::form::Field;
fn one(e: &Engine, who: &str, d: &str, scope: &str) -> Result<Ended, b::Fault> { let d = Doc::parse(d).unwrap(); e.bind(&d, &Default::default()).unwrap(); block_on(e.step(who, &d, &Json::parse(scope).unwrap())) }
fn js(t: &str) -> Json { Json::parse(t).unwrap() }
#[test] fn if_and_filter_fire_one_port_several_or_none() {
    let e = engine(&Arc::default());
    assert_eq!(one(&e, "a", r#"{"use":"core.if","v":1,"data":{"test":true,"value":7}}"#, "null").unwrap(), Ended::Done(js(r#"{"ports":{"yes":7}}"#)));
    let f = |who: &str, items: &str| one(&e, who, &format!(r#"{{"use":"core.filter","v":1,"data":{{"items":{items},"field":"s","is":"ok"}}}}"#), "null").unwrap();
    assert_eq!(f("b", r#"[{"s":"ok"},{"s":"no"}]"#), Ended::Done(js(r#"{"ports":{"matched":[{"s":"ok"}],"rest":[{"s":"no"}]}}"#)));
    assert_eq!(f("c", r#"[{"s":"no"}]"#), Ended::Done(js(r#"{"ports":{"rest":[{"s":"no"}]}}"#)));
    assert_eq!(f("d", "[]"), Ended::Done(js(r#"{"ports":{}}"#)));
    println!("CARD {}", e.entry("core.filter").unwrap().card());
}
#[test] fn a_stop_ends_the_run_and_stays_after_a_crash() {
    let s = Arc::<Store>::default(); let e = engine(&s); e.save("gh", r#"{"use":"http.api","v":2,"data":{"base_url":"https://own.stop","auth":{"nobody":{}}}}"#);
    say("own.stop", "POST /repos/a/b/releases", r#"{"id":1,"tag_name":"t"}"#);
    let steps = |spent: i64, limit: i64| vec![("budget".to_string(), Doc::parse(&format!(r#"{{"use":"core.budget","v":1,"data":{{"spent":{spent},"limit":{limit}}}}}"#)).unwrap()),
        ("post".to_string(), Doc::parse(r#"{"use":"github.publish_release","v":1,"data":{"github":null,"repo":"a/b","tag":"t","notes":"n"},"sources":[{"kind":"use","path":"/github","id":"gh","of":"http.api"}]}"#).unwrap())];
    let posts = || world::log("own.stop").iter().filter(|l| l.starts_with("POST")).count(); let run = Doc::parse(r#"{"use":"flow:x","v":1,"data":{}}"#).unwrap();
    // alone: the engine is told, once and for good
    let d = &steps(5, 1)[0].1; s.crash_at("before the commit"); assert!(block_on(e.step("alone", d, &Json::Null)).is_err());
    let said = Ended::Stops { code: "over_budget".into(), why: "5 of 1".into() }; for _ in 0..2 { assert_eq!(block_on(engine(&s).step("alone", d, &Json::Null)).unwrap(), said) }
    // in a workflow: nothing after it begins
    e.publish("x", 1, <() as Field>::SHAPE, Json::SHAPE, steps(5, 1)); let r = block_on(e.step("bad", &run, &Json::Null)); assert_eq!((r, posts()), (Err(b::Fault::bad("over_budget: 5 of 1")), 0));
    e.publish("x", 1, <() as Field>::SHAPE, Json::SHAPE, steps(0, 0)); let r = block_on(e.step("good", &run, &Json::Null)); assert_eq!((r, posts()), (Ok(Ended::Done(Json::Null)), 0));
    e.publish("x", 1, <() as Field>::SHAPE, Json::SHAPE, steps(1, 5)); let r = block_on(e.step("on", &run, &Json::Null)); assert!(matches!(r, Ok(Ended::Done(_)))); assert_eq!(posts(), 1);
}
#[test] fn a_file_is_a_value_that_points_at_its_bytes() {
    let s = Arc::<Store>::default(); let e = engine(&s); let w = r#"{"use":"csv.write","v":1,"data":{"rows":[{"c":"BYTES"},{"c":"two"}],"column":"c"}}"#;
    s.crash_at("before the commit"); assert!(one(&e, "w", w, "null").is_err()); let e = engine(&s); let Ended::Done(f) = one(&e, "w", w, "null").unwrap() else { panic!() }; println!("FILE {f}");
    assert_eq!(s.blobs.lock().unwrap().len(), 1); assert!(!s.journal.lock().unwrap().get("t/w/done").map_or(f.to_string(), |j| j.to_string()).contains("BYTES"));
    let count = r#"{"use":"file.count_lines","v":1,"data":{"file":null},"sources":[{"kind":"expression","path":"/file","text":"$node.w"}]}"#; let scope = format!(r#"{{"node":{{"w":{f}}}}}"#);
    assert_eq!(one(&e, "r", count, &scope).unwrap(), Ended::Done(Json::Num(2)));
    s.blobs.lock().unwrap().clear(); println!("GONE {:?}", one(&e, "r2", count, &scope)); assert!(matches!(one(&e, "r2", count, &scope), Err(b::Fault::Gone(_))));
}

fn database(e: &Engine, at: &str) -> String {
    e.save("db_login", r#"{"use":"core.basic_auth","v":1,"data":{"user":"u","password":"p"}}"#); e.save("db", &format!(r#"{{"use":"postgres.database","v":1,"data":{{"host":"{at}","login":null}},"sources":[{{"kind":"use","path":"/login","id":"db_login","of":"core.basic_auth"}}]}}"#));
    r#"{"use":"postgres.query","v":2,"data":{"db":null,"sql":"select 1","parameters":[]},"sources":[{"kind":"use","path":"/db","id":"db","of":"postgres.database"}]}"#.into()
}
#[test] fn the_next_run_gets_a_clean_connection_or_a_new_one() {
    let s = Arc::<Store>::default(); let e = engine(&s); let q = database(&e, "care.db"); let log = || world::log("care.db").iter().map(|l| l.trim_end_matches(" []").trim_start_matches("u:p ").to_string()).collect::<Vec<_>>();
    one(&e, "1", &q, "{}").unwrap(); one(&e, "2", &q, "{}").unwrap(); assert_eq!(log(), ["login u:p", "select 1", "discard all", "select 1"]);
    world::at("care.db", |w| { w.log.clear(); w.refuse.insert("discard all".into(), "closed".into()) }); one(&e, "3", &q, "{}").unwrap(); assert_eq!(log(), ["discard all", "login u:p", "select 1"]);
}
#[test] fn the_button_check_asks_the_server_and_says_what_it_found() {
    let s = Arc::<Store>::default(); let e = engine(&s); database(&e, "check.db"); world::at("check.db", |w| w.replies.insert("select version()".into(), vec!["PostgreSQL 18.1".into()]));
    assert_eq!(block_on(e.check("db")).unwrap(), "PostgreSQL 18.1"); assert!(block_on(e.check("db_login")).unwrap_err().to_string().contains("cannot be checked"));
    world::at("check.db", |w| w.refuse.insert("select version()".into(), "too many clients".into())); assert!(block_on(e.check("db")).unwrap_err().to_string().contains("too many clients"));
    let cat = |k: &str| [CATALOG, own::ENTRIES].concat().iter().find(|c| c.key == k).unwrap().care; assert!(cat("postgres.database").reset.is_some() && cat("own.account").check.is_some() && cat("own.account").revoke.is_some()); assert!(cat("own.account").reset.is_none() && cat("core.basic_auth").check.is_none());
}
fn account(e: &Engine) -> &'static str {
    e.save("me", r#"{"use":"own.account","v":1,"data":{"client_id":"app","client_secret":"S"}}"#); world::at("own.id", |w| w.accepts.clear());
    e.save("api", r#"{"use":"http.api","v":2,"data":{"base_url":"https://own.api","auth":{"account":{"account":null}}},"sources":[{"kind":"use","path":"/auth/account/account","id":"me","of":"own.account"}]}"#);
    r#"{"use":"telegram.on_message","v":1,"data":{"bot":null},"sources":[{"kind":"use","path":"/bot","id":"api","of":"http.api"}]}"#
}
#[test] fn an_account_is_checked_and_taken_back_at_the_service_also_after_a_crash() {
    let s = Arc::<Store>::default(); let e = engine(&s); let d = Doc::parse(account(&e)).unwrap(); say("own.id", "POST /token", r#"{"access_token":"ACC","refresh_token":"REF","expires_in":3600}"#); block_on(e.consent_back("me", "code")).unwrap();
    say("own.id", "GET /me", r#"{"login":"octo"}"#); assert_eq!(block_on(e.check("me")).unwrap(), "octo"); assert!(world::log("own.id").iter().any(|l| l.starts_with("GET /me") && l.contains("bearer ACC"))); e.bind(&d, &Default::default()).unwrap();
    s.crash_at("before the commit"); assert!(block_on(e.revoke_at_service("me")).is_err()); assert!(e.bind(&d, &Default::default()).is_err()); // here it has ended before the service was asked
    let e = engine(&s); assert!(block_on(e.revoke_at_service("me")).unwrap()); assert!(!block_on(e.revoke_at_service("me")).unwrap());
    let sent = world::log("own.id"); println!("REVOKED {sent:?}"); assert!(sent.iter().any(|l| l.starts_with("DELETE /applications/app/token"))); assert!(!s.journal.lock().unwrap().iter().any(|(k, v)| k.contains("tokens") || v.to_string().contains("ACC")));
}
#[test] fn a_login_goes_only_where_its_owner_allows() {
    let s = Arc::<Store>::default(); let e = engine(&s); let d = Doc::parse(account(&e)).unwrap(); let why = |e: &Engine| e.bind(&d, &Default::default()).err().map(|r| r[0].why.clone()); assert_eq!(why(&e), None);
    e.allow("me", &["*.other"]); println!("WHY {:?}", why(&e)); assert!(why(&e).unwrap().contains("me may not go to own.api")); e.allow("me", &["*.api"]); assert_eq!(why(&e), None); e.allow("me", &["wn.api"]); assert!(why(&e).is_some());
}

#[test] fn a_listener_keeps_the_mark_and_answers_after_the_commit() {
    let s = Arc::<Store>::default(); let e = engine(&s); e.save("me", r#"{"use":"core.basic_auth","v":1,"data":{"user":"u","password":"T"}}"#);
    let d = Doc::parse(r#"{"use":"chat.on_message","v":1,"data":{"host":"own.chat","login":null},"sources":[{"kind":"use","path":"/login","id":"me","of":"core.basic_auth"}]}"#).unwrap();
    for i in 1..=3 { say("own.chat", "frame", &format!(r#"{{"seq":{i},"text":"t{i}"}}"#)) } let mut runs = vec![];
    assert!(e.due("chat")); let why = block_on(e.listen("chat", &d, |r| runs.push(r.get("seq").clone()))).unwrap_err(); assert!(why.to_string().contains("closed"), "{why}");
    assert_eq!(runs, [Json::Num(1), Json::Num(2), Json::Num(3)]); assert_eq!(world::log("own.chat"), ["open T after 0", "ack 1", "ack 2", "ack 3"]);
    assert!(!e.due("chat")); // it rests before it opens again
    // the worker dies after the commit and before the answer: the service sends 4 again, and it starts nothing
    for i in [4, 4, 5] { say("own.chat", "frame", &format!(r#"{{"seq":{i},"text":"t{i}"}}"#)) } s.crash_at("before the ack"); let mut runs = vec![];
    assert_eq!(block_on(e.listen("chat", &d, |r| runs.push(r.get("seq").clone()))), Err(Fault::Crash)); assert_eq!(runs, [Json::Num(4)]);
    let e = engine(&s); let mut runs = vec![]; block_on(e.listen("chat", &d, |r| runs.push(r.get("seq").clone()))).unwrap_err(); assert_eq!(runs, [Json::Num(5)]);
    assert_eq!(world::log("own.chat")[4..], ["open T after 3", "open T after 4", "ack 4", "ack 5"].map(String::from));
}
#[test] fn a_worker_that_lost_its_lease_stores_nothing_from_its_line() {
    let s = Arc::<Store>::default(); let e = engine(&s); e.save("me", r#"{"use":"core.basic_auth","v":1,"data":{"user":"u","password":"T"}}"#);
    let d = Doc::parse(r#"{"use":"chat.on_message","v":1,"data":{"host":"own.chat2","login":null},"sources":[{"kind":"use","path":"/login","id":"me","of":"core.basic_auth"}]}"#).unwrap();
    for i in 1..=2 { say("own.chat2", "frame", &format!(r#"{{"seq":{i},"text":"t"}}"#)) }
    let mut n = 0; let why = block_on(e.listen("chat", &d, |_| { n += 1; engine(&s).space.take_over() })).unwrap_err(); assert_eq!(n, 1); assert!(why.to_string().contains("another worker"), "{why}");
}
#[test] fn a_poll_rests_longer_while_nothing_comes_and_keeps_what_it_read() {
    let s = Arc::<Store>::default(); let e = engine(&s); e.save("site", r#"{"use":"http.api","v":2,"data":{"base_url":"https://own.feed","auth":{"nobody":{}}}}"#);
    let d = Doc::parse(r#"{"use":"feed.on_entry","v":1,"data":{"site":null},"sources":[{"kind":"use","path":"/site","id":"site","of":"http.api"}]}"#).unwrap();
    let at = |e: &Engine| (0..20_000).find(|t| { let was = world::now(); world::CLOCK.store(was + t, std::sync::atomic::Ordering::SeqCst); let due = e.due("feed"); world::CLOCK.store(was, std::sync::atomic::Ordering::SeqCst); due }).unwrap();
    say("own.feed", "GET /feed?after=0", "[]"); block_on(e.poll("feed", &d)).unwrap(); let first = at(&e); assert!((600..=660).contains(&first), "{first}"); // nothing yet: twice 300, and up to a tenth
    say("own.feed", "GET /feed?after=0", "[]"); block_on(e.poll("feed", &d)).unwrap(); assert!((1200..=1320).contains(&at(&e)));
    for _ in 0..5 { say("own.feed", "GET /feed?after=0", "[]"); block_on(e.poll("feed", &d)).unwrap(); } assert!((3600..=3960).contains(&at(&e)));
    // two pages come, the third fails: the two start their runs, and the next look goes on behind them
    world::at("own.feed", |w| { w.replies.clear(); w.refuse.insert("GET /feed?after=3".into(), "503 busy".into()); }); say("own.feed", "GET /feed?after=0", r#"[{"id":1},{"id":2}]"#); say("own.feed", "GET /feed?after=2", r#"[{"id":3}]"#);
    assert_eq!(block_on(e.poll("feed", &d)).unwrap().len(), 3); assert!(at(&e) >= 3600); world::at("own.feed", |w| w.refuse.clear());
    say("own.feed", "GET /feed?after=3", r#"[{"id":4}]"#); say("own.feed", "GET /feed?after=4", "[]"); assert_eq!(block_on(e.poll("feed", &d)).unwrap().len(), 1); assert!((300..=330).contains(&at(&e)));
}
