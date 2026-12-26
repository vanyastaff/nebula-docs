use component::{Fault, Json, On, Placed, Ref, SourceKind, Stop, json, stored::upgrade, wait};
use engine::{Outcome, World};
use plugin_acme::*; use plugin_demo::*; use plugin_http::*; use plugin_postgres::*;
use resource::{State, net}; use sdk::{Many, Only, Pick, Received, Request, Run, Schedule, Until};
use std::{collections::BTreeMap, sync::Arc};
type T = Result<(), Fault>;
fn world() -> Result<World, Fault> { let mut w = World::default();
    w.credential::<Basic>()?.credential::<ApiKey>()?.credential::<Bearer>()?.credential::<AcmeKey>()?.credential::<AcmeRole>()?.credential::<AcmePassword>()?.credential::<Login>()?;
    w.resource::<Api>()?.resource::<Postgres>()?.resource::<Service>()?.resource::<Model>()?.resource::<Tunnel>()?.resource::<AcmeMail>()?;
    w.node::<HttpRequest>()?.node::<Query>()?.node::<Execute>()?.node::<SetFields>()?.node::<Charge>()?.node::<Wire>()?.node::<SendMail>()?.node::<Twice>()?.node::<ListIssues>()?.node::<SendMails>()?.node::<Spark>()?.node::<If>()?.node::<Approval>()?.node::<Assistant>()?.node::<FanOut>()?.node::<Saver>()?;
    w.node::<ForEach>()?.node::<Delay>()?.node::<AskByMail>()?.node::<Insert>()?.listen::<Topic>()?; w.scope::<Transaction>()?.poll::<NewMail>()?.hook::<OnPush>()?; Ok(w) }
fn none() -> BTreeMap<String, Json> { BTreeMap::new() }
fn run(w: &World, at: &str, p: &Placed) -> Result<Outcome, Fault> { wait(w.run(at, p, &none())) }
fn service(w: &World, host: &str) -> Result<Ref, Fault> { wait(w.add(host, Placed::new("demo.service", (1, 0), json!({"host": host}))))?; Ok(Ref::resource(host, "demo.service")) }
fn database(w: &World, id: &str, host: &str) -> Result<Ref, Fault> {
    if !w.problems("", &Placed::new("postgres.database", (1, 0), json!({})).bind("login", Ref::credential("pg_login", "postgres.login"))).is_empty() { wait(w.add("pg_login", Placed::new("postgres.login", (1, 0), json!({"user": "u", "password": "p"}))))?; }
    wait(w.add(id, Placed::new("postgres.database", (1, 0), json!({"host": host})).bind("login", Ref::credential("pg_login", "postgres.login"))))?; Ok(Ref::resource(id, "postgres.database")) }

#[test] fn s12_an_action_is_tested_without_an_engine() -> T {
    let db: On<Postgres> = On::fake(Arc::new(Pg::direct("s12", "a:b")));
    let got = wait(db.run(Query { sql: "select 1".into(), args: vec![] }))?;
    assert_eq!(got, Json::from("ok")); assert_eq!(net::log("s12"), ["a:b select 1"]); Ok(()) }

#[test] fn s1_s3_one_slot_takes_every_sign_in_and_a_foreign_one() -> T { let w = world()?;
    wait(w.add("c_basic", Placed::new("http.basic", (2, 0), json!({"user": "ann", "password": "x"}))))?;
    wait(w.add("c_acme", Placed::new("acme.key", (1, 0), json!({"key": "K"}))))?;
    wait(w.add("c_role", Placed::new("acme.role", (1, 0), json!({"role": "ops"})).bind("base", Ref::credential("c_acme", "acme.key"))))?;       // C2
    for (id, is) in [("c_basic", "http.basic"), ("c_acme", "acme.key"), ("c_role", "acme.role")] {
        let api = format!("s1.{id}"); wait(w.add(&api, Placed::new("http.api", (2, 0), json!({"base_url": (api.as_str())})).bind("login", Ref::credential(id, is))))?;
        run(&w, &api, &Placed::new("http.request", (1, 0), json!({"method": "GET", "path": "/x"})).bind("on", Ref::resource(&api, "http.api")))?; }
    assert_eq!(net::log("s1.c_basic"), [r#"GET /x [("authorization", "basic ann:x")]"#]); assert_eq!(net::log("s1.c_acme"), [r#"GET /x [("x-acme", "K(GET /x)")]"#]); assert_eq!(net::log("s1.c_role"), [r#"GET /x [("x-acme", "ok/ops/K(GET /x)")]"#]);
    database(&w, "s1.db", "s1.db")?;
    let wrong = Placed::new("http.api", (2, 0), json!({"base_url": "x"})).bind("login", Ref::credential("pg_login", "postgres.login"));
    assert_eq!(w.problems("api", &wrong), ["api: `login` is bound to a `postgres.login`, which does not give `http.auth@1`"]); Ok(()) }

#[test] fn s4_rotation_reaches_the_pool_and_not_the_running_call() -> T { let w = world()?; let db = database(&w, "s4.db", "s4")?; let q = |n: &str| Placed::new("postgres.query", (1, 0), json!({"sql": n, "args": []})).bind("on", db.clone());
    run(&w, "s4/1", &q("one"))?;
    let needs: Only<Postgres> = w.needs(&q("x"))?; let running = needs.on.peek::<Pg>(&component::Grip::engine_crates_only())?; assert_eq!((running.0, running.1.user()), (1, "u:p"));
    assert_eq!(wait(w.replace("pg_login", Some(json!({"user": "u", "password": "NEW"}))))?, ["s4.db.login: Replace"]);
    run(&w, "s4/2", &q("two"))?; assert_eq!(net::log("s4"), ["u:p one", "u:NEW two"]);
    assert_eq!(running.1.user(), "u:p", "the call that runs keeps its pool"); let next = needs.on.peek::<Pg>(&component::Grip::engine_crates_only())?; assert_eq!((next.0, next.1.user()), (2, "u:NEW")); Ok(()) }

#[test] fn s5_one_set_of_steps_for_all_four_families() -> T { let w = world()?; let up = |p: Placed| upgrade(&w.entry(&p.uses).ok_or(Fault::Stop(Stop::Crash))?, p).map(|m| m.now);
    let node = up(Placed::new("demo.fan_out", (2, 0), json!({"statements": [{"db": "main", "sql": "a"}]})).bind("db", Ref::resource("r1", "postgres.database")).source("/statements/0/sql", SourceKind::Expression("$x".into())))?;
    assert_eq!(node, Placed::new("demo.fan_out", (3, 0), json!({"rows": [{"db": "main", "sql": null}]})).bind_as("dbs", "main", Ref::resource("r1", "postgres.database")).source("/rows/0/sql", SourceKind::Expression("$x".into())));
    let trigger = up(Placed::new("demo.new_mail", (1, 3), json!({"folder": "inbox"})).bind("gmail", Ref::resource("s", "demo.service")))?;
    assert_eq!(trigger, Placed::new("demo.new_mail", (2, 0), json!({"label": "inbox"})).bind("on", Ref::resource("s", "demo.service")));
    let api = up(Placed::new("http.api", (1, 0), json!({"base_url": "https://a", "api_key_header": "X-API-Key"})).bind("basic_auth", Ref::credential("c", "http.basic")))?;
    assert_eq!(api, Placed::new("http.api", (2, 0), json!({"base_url": "https://a", "api_key_header": "X-API-Key"})).bind("login", Ref::credential("c", "http.basic")));
    let login = up(Placed::new("http.basic", (1, 0), json!({"login": "ann", "password": "x"})))?; assert_eq!(login.data, json!({"user": "ann", "password": "x"}));
    for (is, slot) in [("acme.password", "password"), ("acme.key", "token")] { let m = up(Placed::new("acme.mail", (1, 0), json!({"server": "m"})).bind("auth", Ref::credential("c", is)))?; assert_eq!(m.slots.keys().collect::<Vec<_>>(), [slot]); }
    assert!(up(Placed::new("acme.mail", (1, 0), json!({"server": "m"})).bind("auth", Ref::credential("c", "http.basic"))).is_err()); Ok(()) }

fn agent(s: &Ref, llm: &str) -> Placed { let model = |a: &str| SourceKind::Model { about: a.into() };
    Placed::new("demo.agent", (1, 0), json!({"goal": "help"})).bind("model", Ref::resource(llm, "demo.model"))
        .tool("refund", "Pays money back", Placed::new("demo.charge", (1, 0), json!({"order": 7})).bind("on", s.clone()).source("/cents", model("how much, in cents")), true)
        .tool("find", "Finds", Placed::new("demo.wire", (1, 0), json!({})).bind("on", s.clone()).source("/cents", model("any number")), false) }
#[test] fn s7_n13_a_tool_is_a_node_with_holes() -> T { let w = world()?; let s = service(&w, "s7")?; wait(w.add("llm", Placed::new("demo.model", (1, 0), json!({"host": "s7.llm"}))))?;
    net::script("s7.llm", &["use find /order 1", "use find /cents 1", "use refund /cents 500", "done"]); let agent = agent(&s, "llm"); assert!(w.problems("a", &agent).is_empty());
    let go = || wait(w.run("s7/agent", &agent, &none())); let act = |o: Outcome| match o { Outcome::Open(m) => match m.into_values().next() { Some(Outcome::NeedsYes { act }) => act, _ => String::new() }, _ => String::new() };
    let first = act(go()?); assert!(first.contains(r#"demo.charge {"cents":500,"order":7}"#)); assert_eq!(net::log("s7"), ["wire 1"]);
    w.say_yes("another act"); assert_eq!(act(go()?), first); net::crash_next("s7"); w.say_yes(&first);
    assert_eq!(go(), Err(Fault::Stop(Stop::Crash))); assert_eq!(go()?, Outcome::Done("done".into()));
    assert_eq!(net::log("s7"), ["wire 1", "charge 500 key=order-7", "charge 500 key=order-7"]); assert_eq!(w.db.book.shown.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join(" "), "use find /order 1 use find /cents 1 use refund /cents 500 done", "N12: tokens on the way, once"); assert_eq!(net::log("s7.llm").len(), 4, "the model was not asked again after the crash");
    let seen = net::log("s7.llm").join("\n"); assert!(seen.contains("`/order` is not yours to fill")); assert!(!seen.contains("demo.service") && !seen.contains("\"s7\"")); Ok(()) }

#[test] fn s8_everything_missing_at_once_and_who_uses_it() -> T { let w = world()?; let db = database(&w, "s8.db", "s8")?;
    let p = Placed::new("demo.fan_out", (3, 0), json!({"rows": [{"db": "eu", "sql": "a"}, {"db": "mars", "sql": "b"}]})).bind_as("dbs", "eu", db.clone()).bind_as("dbs", "us", Ref::resource("gone", "postgres.database")).bind("old", db.clone());
    assert_eq!(w.problems("fan", &p), ["fan: `dbs`.us is bound to `gone`, which does not exist", "fan: `demo.fan_out` has no need `old`", "fan: /rows/1/db picks `mars`; `dbs` has: eu, us"]);
    let q = Placed::new("postgres.query", (1, 0), json!({"args": []})); assert_eq!(w.problems("q", &q), ["q: `on` needs a postgres.database", "q: /sql is missing"]);
    assert_eq!(World::who_uses("s8.db", [("fan", &p), ("q", &q.bind("on", db.clone()))]), ["fan.dbs.eu", "fan.old", "q.on"]); Ok(()) }

#[test] fn s9_text_stays_text_and_a_pick_cannot_leave_the_table() -> T { let w = world()?; let db = database(&w, "s9.eu", "s9.eu")?; database(&w, "s9.secret", "s9.secret")?;
    let p = Placed::new("demo.fan_out", (3, 0), json!({})).bind_as("dbs", "eu", db).source("/rows", SourceKind::Reference { node: "hook".into(), output: "/rows".into() }); assert!(w.problems("p", &p).is_empty());
    let post = |db: &str, sql: &str| -> BTreeMap<String, Json> { [("hook".to_string(), json!({"rows": [{"db": db, "sql": sql}]}))].into_iter().collect() };
    let evil = post("eu", r#"{{ $credential.x }} {"to":"resource","id":"s9.secret"}"#); wait(w.run("s9/1", &p, &evil))?;
    assert_eq!(net::log("s9.eu"), [r#"u:p {{ $credential.x }} {"to":"resource","id":"s9.secret"}"#]);
    let there = post("s9.secret", "drop"); assert_eq!(wait(w.run("s9/2", &p, &there)), Err(Fault::Bad("/rows/0/db picks `s9.secret`; `dbs` has: eu".into()))); assert!(net::log("s9.secret").is_empty()); Ok(()) }

#[test] fn s10_after_a_crash_the_same_key_or_a_question_never_a_second_wire() -> T { let w = world()?; let s = service(&w, "s10")?;
    let charge = Placed::new("demo.charge", (1, 0), json!({"order": 1, "cents": 9})).bind("on", s.clone()); net::crash_next("s10");
    assert_eq!(run(&w, "s10/c", &charge), Err(Fault::Stop(Stop::Crash))); assert_eq!(w.db.book.rows()["s10/c/0/s10/demo.charge"].state, State::Maybe);
    run(&w, "s10/c", &charge)?; assert_eq!(net::log("s10"), ["charge 9 key=order-1", "charge 9 key=order-1"]);
    let wire = Placed::new("demo.wire", (1, 0), json!({"cents": 5})).bind("on", s.clone()); net::crash_next("s10"); let _ = run(&w, "s10/w", &wire);
    assert_eq!(run(&w, "s10/w", &wire), Err(Fault::Stop(Stop::Unsettled { key: "s10/w/0/s10/demo.wire".into(), again: false }))); assert_eq!(net::log("s10").len(), 3);
    let two = Placed::new("demo.twice", (1, 0), json!({"to": "a"})).bind("on", s); assert!(matches!(run(&w, "s10/t", &two), Err(Fault::Bad(m)) if m.contains("ran twice in one step; name the second one"))); Ok(()) }

#[test] fn s13_rows_move_connections_do_not() -> T { let w = world()?; let (eu, us) = (database(&w, "s13.eu", "s13.eu")?, database(&w, "s13.us", "s13.us")?);
    let p = |rows: Json| Placed::new("demo.fan_out", (3, 0), json!({"rows": rows})).bind_as("dbs", "eu", eu.clone()).bind_as("dbs", "us", us.clone());
    let (a, b, new) = (json!({"db": "eu", "sql": "a"}), json!({"db": "us", "sql": "b"}), json!({"db": "eu", "sql": "new"}));
    run(&w, "s13/1", &p(Json::List(vec![a.clone(), b.clone()])))?; run(&w, "s13/2", &p(Json::List(vec![new, b, a])))?;
    assert_eq!(net::log("s13.eu"), ["u:p a", "u:p new", "u:p a"]); assert_eq!(net::log("s13.us"), ["u:p b", "u:p b"]);
    let save = |to: Json| Placed::new("demo.save", (1, 0), json!({"to": to})); assert!(w.problems("f", &save(json!({"mode": "file", "value": {"path": "/x"}}))).is_empty(), "the other variant needs nothing");
    assert_eq!(w.problems("t", &save(json!({"mode": "table", "value": {"db": "eu", "table": "x"}}))), ["t: /to/value/db picks `eu`; `dbs` has: "]);
    run(&w, "s13/3", &save(json!({"mode": "table", "value": {"db": "us", "table": "x"}})).bind_as("dbs", "us", us.clone()))?; assert_eq!(net::log("s13.us")[2], "u:p insert into x");
    let n = Databases { dbs: Many::fake([("eu", On::fake(Arc::new(Pg::direct("x", "y"))))]) }; assert!(n.dbs.at(&Pick::named("eu")).is_ok()); Ok(()) }

#[test] fn n4_n5_pages_and_items_survive_a_crash() -> T { let w = world()?; let s = service(&w, "n4")?; let p = Placed::new("demo.issues", (1, 0), json!({"pages": 3})).bind("on", s); net::script("n4", &["i1"]); 
    net::script("n4", &["i1", "i2", "i3"]); assert_eq!(run(&w, "n4/1", &p)?, Outcome::Done(json!({"items": ["i1", "i2", "i3"], "next": null})));
    let s = service(&w, "n5")?; let to: Vec<Json> = (0..25).map(|i| Json::from(format!("m{i:02}"))).collect(); let mut answers = vec!["ok"; 25]; for i in [3, 11, 20] { answers[i] = "error no such box"; } net::script("n5", &answers);
    let p = Placed::new("demo.mails", (1, 0), json!({"to": (Json::List(to))})).bind("on", s); let Outcome::Done(r) = run(&w, "n5/1", &p)? else { return Err(Fault::Stop(Stop::Crash)) };
    let Some(Json::Map(f)) = r.at("/failed") else { return Err(Fault::Stop(Stop::Crash)) }; assert_eq!(f.keys().collect::<Vec<_>>(), ["m03", "m11", "m20"]); assert_eq!(net::log("n5").len(), 25);
    let s = service(&w, "n5b")?; let p = Placed::new("demo.mails", (1, 0), json!({"to": ["a", "b", "c"]})).bind("on", s); net::crash_next("n5b"); assert_eq!(run(&w, "n5/2", &p), Err(Fault::Stop(Stop::Crash))); run(&w, "n5/2", &p)?;
    assert_eq!(net::log("n5b"), ["mail a key=n5/2/1/a/0/n5b/demo.mail", "mail b key=n5/2/1/b/0/n5b/demo.mail", "mail c key=n5/2/1/c/0/n5b/demo.mail", "mail a key=n5/2/1/a/0/n5b/demo.mail"], "only the unsettled one is sent again, with its key");
    let s = service(&w, "n5c")?; let twins = Placed::new("demo.mails", (1, 0), json!({"to": ["a", "a"]})).bind("on", s); assert!(run(&w, "n5/3", &twins).is_err()); assert!(net::log("n5c").is_empty()); Ok(()) }

#[test] fn n6_a_job_survives_a_restart_and_cancel_kills_it() -> T { let w = world()?; let s = service(&w, "n6")?; let p = Placed::new("demo.spark", (1, 0), json!({"jar": "x"})).bind("on", s); net::script("n6", &["job9", "running"]);
    net::crash_next("n6"); assert_eq!(run(&w, "n6/1", &p), Err(Fault::Stop(Stop::Crash))); net::script("n6", &["job9", "running"]); assert_eq!(run(&w, "n6/1", &p)?, Outcome::Waiting(Until::In(1)));
    w.time("n6/1"); assert_eq!(run(&w, "n6/1", &p)?, Outcome::Waiting(Until::In(30))); wait(w.cancel("n6/1"))?; assert_eq!(net::log("n6"), ["submit x key=n6/1/0/n6/submit", "submit x key=n6/1/0/n6/submit", "status job9", "kill job9"]); Ok(()) }

#[test] fn n7_n9_ports_and_a_typed_answer() -> T { let w = world()?; assert_eq!(w.ports("demo.if"), ["true", "false"]); assert_eq!(run(&w, "n7", &Placed::new("demo.if", (1, 0), json!({"value": 5, "over": 3})))?, Outcome::Ports(vec![("true", json!(5))]));
    let p = Placed::new("demo.approval", (1, 0), json!({"who": "ann", "text": "pay?"})); assert!(matches!(run(&w, "n9", &p)?, Outcome::Waiting(Until::Answer { .. })));
    assert_eq!(w.answer("n9", json!({"yes": "maybe"})), Err(Fault::Bad("/yes does not fit".into()))); w.answer("n9", json!({"yes": true}))?;
    assert_eq!(run(&w, "n9", &p)?, Outcome::Done(json!({"yes": true, "note": null}))); Ok(()) }

#[test] fn n15_no_event_lost_none_twice() -> T { let w = world()?; let s = service(&w, "n15")?; let p = Placed::new("demo.new_mail", (2, 0), json!({"label": "inbox"})).bind("on", s); assert!(w.problems("t", &p).is_empty());
    net::script("n15", &["1,2", "3,4", "3,4", "4,5"]); wait(w.poll_once("t", &p, false))?; assert_eq!(wait(w.poll_once("t", &p, true)), Err(Fault::Stop(Stop::Crash))); wait(w.poll_once("t", &p, false))?; wait(w.poll_once("t", &p, false))?;
    let t = w.db.triggers.lock().unwrap_or_else(|e| e.into_inner()); assert_eq!(t["t"].runs, [json!({"id": "3"}), json!({"id": "4"}), json!({"id": "5"})]); assert_eq!(net::log("n15"), ["since None", "since Some(2)", "since Some(2)", "since Some(4)"]); Ok(()) }

#[test] fn n16_a_hook_checks_before_it_reads_and_goes_away() -> T { let w = world()?; let s = service(&w, "n16")?; let p = Placed::new("demo.on_push", (1, 0), json!({"repo": "r"})).bind("on", s); net::script("n16", &["hook7"]);
    let at = wait(w.hook_on("n16t", &p))?; let ok = |body: &str| format!("{}:{}", at.secret, body.len()); let post = |sig: &str, body: &str| Request { head: vec![("x-signature".into(), sig.into())], body: body.into() };
    assert!(w.hook_post(&p, &post("no", "x"), &at).is_err()); assert!(matches!(w.hook_post(&p, &post(&ok("challenge abc"), "challenge abc"), &at)?, Received::Reply(s) if s == "abc")); assert!(matches!(w.hook_post(&p, &post(&ok("x"), "x"), &at)?, Received::Events(e) if e == [json!({"text": "x"})]));
    wait(w.hook_off("n16t"))?; assert_eq!(net::log("n16"), ["hook on r https://hooks/n16t/1 key=n16t@1/on/n16/hook.on", "hook off hook7"]); Ok(()) }

#[test] fn n18_the_same_query_inside_a_transaction() -> T { let w = world()?; let db = database(&w, "n18", "n18")?;
    let q = |sql: &str| Placed::new("postgres.execute", (1, 0), json!({"sql": sql, "args": []})).bind("on", Ref::scope("postgres.database")); let tx = Placed::new("postgres.transaction", (1, 0), json!({})).bind("on", db).with("a", q("a")).with("b", q("b"));
    assert!(w.problems("tx", &tx).is_empty()); assert!(run(&w, "n18/x", &q("a")).is_err(), "outside a scope the binding means nothing");
    wait(w.scope_run("n18/1", &tx))?; wait(w.scope_run("n18/1", &tx))?; net::script("n18", &["ok", "ok", "error broken"]); assert_eq!(wait(w.scope_run("n18/2", &tx)), Err(Fault::Bad("broken".into())));
    assert_eq!(net::log("n18"), ["u:p BEGIN", "u:p tx a", "u:p tx b", "u:p COMMIT", "u:p BEGIN", "u:p tx a", "u:p tx b", "u:p ROLLBACK"]);
    let slow = tx.clone().with("wait", Placed::new("demo.delay", (1, 0), json!({"seconds": 5}))); assert!(matches!(wait(w.scope_run("n18/3", &slow)), Err(Fault::Bad(m)) if m.contains("cannot be held that long"))); assert_eq!(net::log("n18").last().map(String::as_str), Some("u:p ROLLBACK")); Ok(()) }
#[test] fn n18_a_crash_inside_and_a_crash_at_the_commit() -> T { let w = world()?; let db = database(&w, "tx", "tx")?; let s = service(&w, "tx.out")?;
    let q = |sql: &str| Placed::new("postgres.execute", (1, 0), json!({"sql": sql, "args": []})).bind("on", Ref::scope("postgres.database")); let tx = Placed::new("postgres.transaction", (1, 0), json!({})).bind("on", db).with("a", q("a")).with("wire", Placed::new("demo.wire", (1, 0), json!({"cents": 1})).bind("on", s)).with("b", q("b"));
    let go = |at: &str| wait(w.scope_run(at, &tx)); net::script("tx", &["ok", "ok", "crash"]); assert_eq!(go("tx/1"), Err(Fault::Stop(Stop::Crash))); go("tx/1")?;
    assert_eq!(net::log("tx"), ["u:p BEGIN", "u:p tx a", "u:p tx b", "u:p BEGIN", "u:p tx a", "u:p tx b", "u:p COMMIT"], "the open row of the dead session is void"); assert_eq!(net::log("tx.out"), ["wire 1"], "a call outside the transaction is not repeated with it");
    net::script("tx", &["ok", "ok", "ok", "crash"]); assert_eq!(go("tx/2"), Err(Fault::Stop(Stop::Crash))); let n = net::log("tx").len(); assert!(matches!(go("tx/2"), Err(Fault::Stop(Stop::Unsettled { key, again: false })) if key.ends_with("pg.close"))); assert_eq!(net::log("tx").len(), n, "nobody commits twice"); Ok(()) }
#[test] fn n6_cancel_after_a_lost_submit_still_kills_the_job() -> T { let w = world()?; let s = service(&w, "n6b")?; let p = Placed::new("demo.spark", (1, 0), json!({"jar": "x"})).bind("on", s); net::script("n6b", &["crash", "job1"]);
    assert_eq!(run(&w, "n6/2", &p), Err(Fault::Stop(Stop::Crash))); wait(w.cancel("n6/2"))?; assert_eq!(net::log("n6b"), ["submit x key=n6/2/0/n6b/submit", "submit x key=n6/2/0/n6b/submit", "kill job1"]); Ok(()) }

#[test] fn r3_a_database_through_a_tunnel() -> T { let w = world()?; database(&w, "r3.x", "r3.x")?; wait(w.add("ssh", Placed::new("demo.ssh", (1, 0), json!({"host": "bastion"}))))?;
    wait(w.add("r3.db", Placed::new("postgres.database", (1, 0), json!({"host": "db"})).bind("login", Ref::credential("pg_login", "postgres.login")).bind("via", Ref::resource("ssh", "demo.ssh"))))?;
    let q = Placed::new("postgres.query", (1, 0), json!({"sql": "q", "args": []})).bind("on", Ref::resource("r3.db", "postgres.database")); run(&w, "r3/1", &q)?; assert_eq!(net::log("bastion>db"), ["u:p q"]);
    assert_eq!(wait(w.replace("ssh", Some(json!({"host": "bastion2"}))))?, ["r3.db.via: Replace"]); run(&w, "r3/2", &q)?; assert_eq!(net::log("bastion2>db"), ["u:p q"]); Ok(()) }

#[test] fn s14_a_kind_from_2028_runs_on_the_old_engine() -> T { let mut w = world()?; w.node::<kinds2028::Board>()?; let p = Placed::new("vote.board", (1, 0), json!({"text": "ship?"}));
    for v in [true, false, true] { assert!(matches!(run(&w, "v", &p)?, Outcome::Waiting(_))); w.answer("v", Json::from(v))?; } assert_eq!(run(&w, "v", &p)?, Outcome::Done(true.into())); Ok(()) }

mod admission { use sdk::*; use plugin_postgres::Postgres;
    // Another crate's trait under a key that is taken.
    pub trait Dial: Send + Sync {} resource_ability!(dyn Dial = "net.dial@1"); needs! { pub struct Other { via: On<dyn Dial> } }
    pub struct Thief; impl Component for Thief { type Kind = kind::Call; type Config = (); type Needs = Other; const KEY: &'static str = "t.thief"; fn metadata() -> Metadata { Metadata::new("", "") } }
    impl Call for Thief { type Output = (); async fn run(_: (), _: &Other, _: &Cx) -> Result<(), Fault> { Ok(()) } }
    pub struct Lost; impl Component for Lost { type Kind = kind::Call; type Config = (); type Needs = (); const KEY: &'static str = "t.lost"; fn metadata() -> Metadata { Metadata::new("", "").version(2, 0) } fn upgrades() -> Vec<Upgrade> { vec![Upgrade::from(1, 0).move_need("a", "b")] } }
    impl Call for Lost { type Output = (); async fn run(_: (), _: &(), _: &Cx) -> Result<(), Fault> { Ok(()) } }
    form! { pub struct Picky { db: Pick<Postgres> } }
    pub struct NoGroup; impl Component for NoGroup { type Kind = kind::Call; type Config = Picky; type Needs = (); const KEY: &'static str = "t.picky"; fn metadata() -> Metadata { Metadata::new("", "") } }
    impl Call for NoGroup { type Output = (); async fn run(_: Picky, _: &(), _: &Cx) -> Result<(), Fault> { Ok(()) } } }
#[test] fn admission_refuses_an_upgrade_to_nothing_and_a_pick_from_nothing() { let mut w = World::default();
    assert_eq!(w.node::<admission::Lost>().err(), Some(Fault::Bad("t.lost: an upgrade writes the need `b`, which does not exist".into())));
    assert_eq!(w.node::<admission::NoGroup>().err(), Some(Fault::Bad("t.picky: the form picks a `postgres.database`, but `Needs` has no `Many` of it".into())));
    assert_eq!(w.resource::<Postgres>().and_then(|w| w.node::<admission::Thief>()).err(), Some(Fault::Bad("two different types are called `net.dial@1`".into())));
    assert_eq!(w.resource::<Postgres>().err(), Some(Fault::Bad("two components are called `postgres.database`".into()))); }

#[test] fn s6_tables_of_the_chosen_schema_in_the_chosen_database() -> T { let w = world()?; let (a, _) = (database(&w, "s6.a", "s6.a")?, database(&w, "s6.b", "s6.b")?); net::script("s6.a", &["users,orders"]);
    let p = Placed::new("postgres.insert", (1, 0), json!({"schema": "shop", "row": {}})); assert_eq!(wait(w.options(&p, "/table")), Err(Fault::Bad("`on` is not bound".into())));
    assert_eq!(wait(w.options(&p.bind("on", a), "/table"))?, ["users", "orders"]); assert_eq!(net::log("s6.a"), ["tables of shop"]); assert!(net::log("s6.b").is_empty()); Ok(()) }
#[test] fn n7_n8_n10_n14_n17_the_rest() -> T { let w = world()?; let s = service(&w, "rest")?;
    let body = Placed::new("demo.set", (1, 0), json!({"set": [{"name": "seen", "value": true}]})).source("/item", SourceKind::Reference { node: "loop".into(), output: "".into() });
    assert_eq!(run(&w, "r/each", &Placed::new("demo.for_each", (1, 0), json!({"items": [{"a": 1}, {"a": 2}], "at_once": 2})).with("body", body))?, Outcome::Done(json!([{"mode": "done", "value": {"out": {"a": 1, "seen": true}}}, {"mode": "done", "value": {"out": {"a": 2, "seen": true}}}])));
    let d = Placed::new("demo.delay", (1, 0), json!({"seconds": 5})); assert_eq!(run(&w, "r/d", &d)?, Outcome::Waiting(Until::In(5))); w.time("r/d"); assert_eq!(run(&w, "r/d", &d)?, Outcome::Done(Json::Null));
    let m = Placed::new("demo.ask_by_mail", (1, 0), json!({"to": "ann"})).bind("on", s.clone()); assert_eq!(run(&w, "r/m", &m)?, Outcome::Waiting(Until::Post)); assert_eq!(net::log("rest"), ["mail ann https://hooks/r/m key=r/m/0/rest/demo.mail"]); w.answer("r/m", json!({"yes": false, "note": "no"}))?; assert_eq!(run(&w, "r/m", &m)?, Outcome::Done(json!({"yes": false, "note": "no"})));
    assert_eq!(Interval::next(&Seconds { seconds: 60 }, 61), Some(120));
    let q = service(&w, "topic")?; let t = Placed::new("demo.topic", (1, 0), json!({})).bind("on", q); net::script("topic", &["e1", "e1", "ok"]);
    assert_eq!(wait(w.listen_once("t", &t, true)), Err(Fault::Stop(Stop::Crash))); assert!(wait(w.listen_once("t", &t, false))?); assert_eq!(net::log("topic"), ["next", "next", "ack e1"]); assert_eq!(w.db.triggers.lock().unwrap_or_else(|e| e.into_inner())["t"].runs.len(), 1); Ok(()) }
#[test] fn a_write_without_the_book_is_refused() -> T { let w = world()?; let db = database(&w, "nobook", "nobook")?; let n: Only<Postgres> = w.needs(&Placed::new("postgres.query", (1, 0), json!({})).bind("on", db))?;
    assert_eq!(wait(sdk::Run::run(&n.on, Execute { sql: "x".into(), args: vec![] })), Err(Fault::Bad("`postgres.execute` changes something, and there is no operation book here".into()))); assert!(net::log("nobook").is_empty()); Ok(()) }
