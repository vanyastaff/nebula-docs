use crate::{contract::*, engine::*, nodes::{*, wires::HttpReply}, rehearse::*};
use std::{cell::RefCell, collections::BTreeMap};

fn engine() -> Engine { Engine { nodes: plugin().nodes } }
/// The engine of another build: one node is replaced.
fn build<N: Node>() -> Engine { let mut nodes = plugin().nodes; nodes.retain(|n| n.key() != N::KEY); nodes.extend(crate::adapters::Plugin::default().node::<N>().nodes); Engine { nodes } }
fn workspace() -> Workspace {
    let http = |k| (k, Some("http"), None);
    BTreeMap::from([("res_mail", http("mail.service")), ("res_gh", http("github.api")), ("res_slack", http("slack.api")), ("res_stripe", http("stripe.api")), ("res_dbx", http("databricks.workspace")), ("res_gmail", http("gmail.api")),
        ("res_llm", ("openai.chat", Some("chat"), None)), ("res_db", ("postgres.database", Some("sql.postgres"), None)), ("cred_slack", ("slack.token", None, Some("http"))), ("cred_linear", ("linear.api_key", None, Some("http"))), ("cred_pg", ("postgres.login", None, Some("sql.postgres")))])
}
fn on(path: &'static str, id: &'static str) -> Source { Source::Connection { path, id } }
fn from(path: &'static str, from: &'static str) -> Source { Source::Value { path, from } }
fn ok(body: Json) -> Result<Json, Fault> { Ok(HttpReply { status: 200, body }.to_json()) }
fn n(n: i64) -> Json { Json::Num(n) }
fn t(s: &str) -> Json { Json::text(s) }

// ───────── the judge's question ─────────
fn mails_doc() -> Doc { Doc { component: "mail.send_all", data: Json::map([("at_most", n(10))]), sources: vec![on("/mailer", "res_mail"), from("/mails", "people./list")] } }
fn mails_row(e: &Engine) -> Row {
    let may = rehearse(e, &workspace(), &mails_doc()).unwrap().card;
    let mut form = form_of(&mails_doc());
    form.put("/mails", Json::List((0..500).map(|i| Json::map([("to", t(&format!("p{i}@x"))), ("subject", t("due"))])).collect()));
    Row::new("run7/mails", "mail.send_all", &form, may)
}
fn mail_service(s: &Sent) -> Result<Json, Fault> {
    match s.request.at("/body/to").map(Json::str) { Some("p3@x" | "p77@x" | "p400@x") => Err(Fault::new("no such address")), _ => ok(Json::map([("id", t(&s.once))])) }
}
#[test]
fn q1_what_the_rehearsal_says_before_the_run() {
    let r = rehearse(&engine(), &workspace(), &mails_doc()).unwrap();
    println!("{r}");
    assert_eq!(r.may.len(), 1);
    assert!(r.places <= 8, "one stop, not 500: {}", r.places);
    assert_eq!(r.seen[0].times.as_deref(), Some("× ⟨how many in people./list⟩, 10 at a time"));
    assert!(r.seen[0].with.contains("⟨people./list/*/to⟩"));
}
#[test]
fn q2_a_new_build_after_mail_250() {
    let old = engine();
    let mut row = mails_row(&old);
    let mut world = World::new(mail_service);
    world.stop_after = Some(250);
    assert_eq!(old.drive(&mut row, &mut world), Went::Stopped);
    assert_eq!((world.log.len(), world.most_at_once, row.count(|s| *s == State::Ready)), (250, 10, 250));
    println!("stop {}\nitem 250 {:?}", row.stop.as_deref().unwrap(), row.items[250]);

    let new = build::<mails::next_build::SendAll>();
    let verdict = after_deploy(&new, &row);
    println!("{verdict:?}");
    assert_eq!(verdict, Verdict::GoesOn { left: 250, new_ahead: vec!["closing: mail.close_campaign@1".into()], passed_by: vec!["checked: mail.check_quota@1".into()] });
    world.stop_after = None;
    assert_eq!(new.drive(&mut row, &mut world), Went::Done);
    println!("{}", row.out.as_ref().unwrap().as_ref().unwrap());
    let sent: Vec<&str> = world.log.iter().filter(|s| s.op == "mail.send").map(|s| s.once.as_str()).collect();
    assert_eq!((sent.len(), sent.iter().collect::<std::collections::BTreeSet<_>>().len()), (500, 500));
    assert_eq!(world.log.iter().filter(|s| s.op == "mail.close_campaign").count(), 1);
    assert_eq!(world.log.iter().filter(|s| s.op == "mail.check_quota").count(), 0);
    let report = mails::Report::from_json(row.out.unwrap().as_ref().unwrap()).unwrap();
    assert_eq!((report.sent, report.failed.len()), (497, 3));
}
#[test]
fn q3_builds_that_must_not_touch_the_run() {
    let old = engine();
    let mut row = mails_row(&old);
    let mut world = World::new(mail_service);
    world.stop_after = Some(250);
    old.drive(&mut row, &mut world);
    let before = row.clone();
    let a = after_deploy(&build::<mails::other_builds::same_stop_other_call::SendAll>(), &row);
    let b = after_deploy(&build::<mails::other_builds::new_connection::SendAll>(), &row);
    println!("{a:?}\n{b:?}");
    assert!(matches!(&a, Verdict::Held(why) if why.contains("rests at `sending` for mail.send@1")));
    assert!(matches!(&b, Verdict::Held(why) if why.contains("/crm")));
    assert_eq!((row, world.log.len()), (before, 250));
}
#[test]
fn q4_the_process_dies_at_mail_255_without_a_goodbye() {
    let e = engine();
    let mut row = mails_row(&e);
    let mut world = World::new(mail_service);
    world.die_after = Some(255);
    assert_eq!(e.drive(&mut row, &mut world), Went::Died);
    assert_eq!(e.drive(&mut row, &mut world), Went::Done);
    let report = mails::Report::from_json(row.out.unwrap().as_ref().unwrap()).unwrap();
    let unknown: Vec<_> = report.failed.iter().filter(|f| f.unknown).collect();
    println!("sent {} refused {} unknown {}: {:?}", report.sent, report.failed.len() - unknown.len(), unknown.len(), unknown[0]);
    let twice = world.log.len() - world.log.iter().map(|s| &s.once).collect::<std::collections::BTreeSet<_>>().len();
    assert_eq!((twice, unknown.len(), report.failed.len()), (0, 6, 9));             // no mail twice; at most ten nobody can vouch for
}
#[test]
fn a_new_build_never_changes_a_committed_request() {
    // the row holds the request as it goes out, not the author's arguments
    let e = engine();
    let mut row = Row::new("r/pay", "stripe.charge", &{ let mut f = Json::map([("customer", t("c1")), ("cents", n(500))]); f.put("/connection", Json::Link(Link::chosen("res_stripe", "/connection"))); f }, vec![]);
    let charged = RefCell::new(BTreeMap::new());
    let mut world = World::new(|s| { let id = charged.borrow().len(); let id = *charged.borrow_mut().entry(s.once.clone()).or_insert(id); ok(Json::map([("id", t(&format!("ch_{id}")))])) });
    world.die_after = Some(1);
    assert_eq!(e.drive(&mut row, &mut world), Went::Died);                         // S10: charged, answer lost
    println!("{}", row.items[0].open);
    assert_eq!(e.drive(&mut row, &mut world), Went::Done);
    assert_eq!(world.log[0], world.log[1]);
    drop(world);
    assert_eq!(charged.borrow().len(), 1);
}

// ───────── ten steps ─────────
#[test]
fn ten_steps_no_storage_format() {
    let e = engine();
    let doc = Doc { component: "ops.incident", data: Json::map([("repo", t("acme/app")), ("owner", t("ann"))]), sources: vec![on("/github", "res_gh"), on("/slack", "res_slack"), from("/title", "alert./name")] };
    let r = rehearse(&e, &workspace(), &doc).unwrap();
    println!("{r}");
    assert_eq!((r.may.len(), r.seen.len(), r.cut), (5, 10, false));
    let mut form = form_of(&doc);
    form.put("/title", t("db down"));
    let mut row = Row::new("r/inc", "ops.incident", &form, vec![]);
    let mut world = World::new(|s| ok(if s.op == "github.create_issue" { Json::map([("number", n(s.once.len() as i64))]) } else if s.op == "slack.post_card" { Json::map([("ts", t("17.1"))]) } else { Json::Null }));
    for step in 1..=10 {                                                          // another process for every step
        world.stop_after = Some(step);
        let went = engine().drive(&mut row, &mut world);
        if step == 3 {                                                            // an answer this build cannot read is found before traffic, not on resume
            println!("{}", row.stop.as_deref().unwrap());
            let other = Row { stop: row.stop.as_ref().map(|s| s.replace("number", "nr")), ..row.clone() };
            println!("{:?}", after_deploy(&e, &other));
            assert!(matches!(after_deploy(&e, &other), Verdict::Held(why) if why.contains("stored answer of `created`")));
        }
        assert_eq!(went, if step == 10 { Went::Done } else { Went::Stopped });
    }
    assert_eq!(world.log.len(), 10);
}

// ───────── the other kinds ─────────
#[test]
fn n1_n2_without_an_engine() {
    let out = SetFields { base: Json::map([("a", n(1))]), set: vec![crate::nodes::wires::Pair { name: "b".into(), value: n(2) }] }.make().unwrap();
    assert_eq!(out.to_string(), r#"{"a":1,"b":2}"#);
    let q = Query { sql: "select 1".into(), parameters: vec![] };
    assert!(!q.request(&Once("k".into())).unwrap().writes);
}
#[test]
fn n4_n15_one_listing_two_nodes() {
    let e = engine();
    let page = |s: &Sent| match s.request.at("/query/0/value") { Some(Json::Num(1)) => ok(Json::parse(r#"{"issues":[{"number":1},{"number":2}],"next":2}"#).unwrap()), _ => ok(Json::parse(r#"{"issues":[{"number":3}],"next":0}"#).unwrap()) };
    let doc = Doc { component: "github.list_issues", data: Json::map([("repo", t("a/b"))]), sources: vec![on("/connection", "res_gh")] };
    let mut row = Row::new("r/list", "github.list_issues", &form_of(&doc), vec![]);
    assert_eq!(e.drive(&mut row, &mut World::new(page)), Went::Done);
    assert_eq!(row.rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(), ["1", "2", "3"]);

    let polls = RefCell::new(0);
    let mut world = World::new(|_| { *polls.borrow_mut() += 1; ok(Json::parse(match *polls.borrow() { 1 => r#"{"mails":[{"id":"old","subject":"x"}],"id":70}"#, 2 => r#"{"mails":[],"id":70}"#, _ => r#"{"mails":[{"id":"m1","subject":"hi"}],"id":71}"# }).unwrap()) });
    let doc = Doc { component: "gmail.new_mail", data: Json::map([("label", t("INBOX")), ("every", n(60))]), sources: vec![on("/connection", "res_gmail")] };
    let mut row = Row::new("trigger/mail", "gmail.new_mail", &form_of(&doc), vec![]);
    world.stop_after = Some(3);
    assert_eq!(e.drive(&mut row, &mut world), Went::Stopped);
    println!("{} starts {:?}", row.stop.as_deref().unwrap(), row.rows);
    assert_eq!((row.rows.len(), row.rows[0].0.as_str()), (1, "m1"));               // nothing from before it was switched on
    assert!(row.stop.unwrap().contains("71"));                                     // the mark and the run: one commit
}
#[test]
fn n6_survives_a_restart_and_cancel_kills_the_job() {
    let doc = Doc { component: "databricks.run_job", data: Json::map([("notebook", t("/etl")), ("every", n(30))]), sources: vec![on("/cluster", "res_dbx")] };
    println!("{}", rehearse(&engine(), &workspace(), &doc).unwrap());
    let polls = RefCell::new(0);
    let mut world = World::new(|s| ok(match s.op.as_str() { "databricks.submit" => Json::map([("run", t("8841"))]), "databricks.kill" => Json::Null, _ => { *polls.borrow_mut() += 1; Json::parse(if *polls.borrow() < 3 { r#"{"going":{}}"# } else { r#"{"ended":{"out":"rows=5"}}"# }).unwrap() } }));
    let mut row = Row::new("r/job", "databricks.run_job", &form_of(&doc), vec![]);
    world.stop_after = Some(2);
    assert_eq!(engine().drive(&mut row, &mut world), Went::Stopped);
    println!("{} {}", row.stop.as_deref().unwrap(), row.items[0].open);
    let mut killed = row.clone();
    world.stop_after = None;
    assert_eq!(engine().drive(&mut row, &mut world), Went::Done);
    assert_eq!(row.out, Some(Ok(t("rows=5"))));
    engine().cancel(&mut killed, &mut world);
    assert_eq!(world.log.last().unwrap().request.at("/path"), Some(&t("/runs/8841/cancel")));
}
#[test]
fn n9_a_typed_answer() {
    let e = engine();
    let doc = Doc { component: "slack.approve", data: Json::map([("who", t("#ops")), ("text", t("pay?")), ("hours", n(72))]), sources: vec![on("/slack", "res_slack")] };
    println!("{}", rehearse(&e, &workspace(), &doc).unwrap());
    let mut row = Row::new("r/ask", "slack.approve", &form_of(&doc), vec![]);
    let mut world = World::new(|_| ok(Json::map([("ts", t("1"))])));
    assert_eq!(e.drive(&mut row, &mut world), Went::Parked);
    let answer = Answered::Said { by: "ann".into(), form: lines::Decision { ok: true, limit: 900 } };
    assert_eq!(e.answer(&mut row, &answer.to_json(), &mut world), Went::Done);
    assert_eq!(row.out.unwrap().unwrap(), lines::Verdict::Approved { by: "ann".into(), limit: 900 }.to_json());
}
fn agent_doc(goal: &'static str) -> Doc {
    let tool = |component: &str, data: Json, open: &str, approver: Json| Json::map([("component", t(component)), ("form", data), ("open", Json::List(vec![t(open)])), ("approver", approver)]);
    Doc { component: "ai.agent", data: Json::map([("goal", t(goal)), ("turns", n(20)), ("tools", Json::map([
            ("new_issue", tool("github.create_issue", Json::map([("repo", t("acme/app"))]), "/title", Json::Null)),
            ("refund", tool("stripe.charge", Json::map([("customer", t("c1"))]), "/cents", t("role:ops")))]))]),
        sources: vec![on("/model", "res_llm"), on("/tools/new_issue/form/connection", "res_gh"), on("/tools/refund/form/connection", "res_stripe")] }
}
#[test]
fn n13_s7_s9_s13_agent() {
    let e = engine();
    println!("{}", rehearse(&e, &workspace(), &agent_doc("fix it")).unwrap());
    let turns = RefCell::new(0);
    let mut world = World::new(|s| if s.op == "chat.turn" {
        *turns.borrow_mut() += 1;
        Ok(Json::parse(match *turns.borrow() {
            1 => r#"{"text":"","wishes":[{"name":"new_issue","args":{"connection":{"connection":"res_stripe"},"title":"x"}},{"name":"refund","args":{"cents":900}},{"name":"new_issue","args":{"title":"{{ $secret }}"}}]}"#,
            _ => r#"{"text":"done","wishes":[]}"# }).unwrap())
    } else { ok(Json::map([("number", n(5)), ("id", t("ch"))])) });
    let mut row = Row::new("r/agent", "ai.agent", &form_of(&agent_doc("fix it")), vec![]);
    assert_eq!(e.drive(&mut row, &mut world), Went::Parked);
    println!("{}", store(&form_of(&agent_doc("fix it"))));
    println!("the approver sees {:?}", Engine::asked(&row, 1));
    assert!(Engine::asked(&row, 1)[0].contains(r#""amount":900"#));
    assert!(!world.log.iter().any(|s| s.op == "stripe.charge"));
    assert!(matches!(&row.items[0].state, State::Got(g) if g.contains("/connection is not yours to fill")));
    assert_eq!(e.decide(&mut row, 1, "ann", true, &mut world), Went::Done);
    let issue = world.log.iter().find(|s| s.op == "github.create_issue").unwrap();
    assert_eq!((issue.on.as_str(), issue.request.at("/body/title").unwrap().str()), ("res_gh", "{{ $secret }}"));
    assert_eq!(row.out, Some(Ok(t("done"))));
}
#[test]
fn n16_register_listen_unregister() {
    let e = engine();
    let doc = Doc { component: "github.on_push", data: Json::map([("repo", t("a/b"))]), sources: vec![on("/github", "res_gh")] };
    let mut row = Row::new("trigger/push", "github.on_push", &form_of(&doc), vec![]);
    let mut world = World::new(|_| ok(Json::map([("id", n(77))])));
    assert_eq!(e.drive(&mut row, &mut world), Went::Parked);
    e.answer(&mut row, &Found { items: vec![("d1".to_owned(), hooks::Push { commit: "abc".into() })], mark: (), more: false }.to_json(), &mut world);
    assert_eq!(row.rows.len(), 1);
    e.cancel(&mut row, &mut world);
    assert_eq!(world.log.last().unwrap().request.at("/path").unwrap().str(), "/repos/a/b/hooks/77");
}
#[test]
fn r2_c2_r3_s1_s3_s8() {
    use connections::*;
    let with = |auth: Json, links: &[(&str, &str)]| { let mut f = Json::map([("base_url", t("https://api.linear.app")), ("auth", auth)]); for (at, id) in links { f.put(at, Json::Link(Link::chosen(id, at))) } f };
    let api = Api::from_json(&with(Json::map([("account", Json::map([]))]), &[("/auth/account/account", "cred_linear")])).unwrap();
    assert_eq!(api.address().signer, Some(("cred_linear".into(), None)));           // S3
    // a text that looks like a choice is a text
    assert!(Api::from_json(&with(Json::map([("account", Json::map([("account", t("cred_linear"))]))]), &[])).is_err());
    let db = Database { host: "db".into(), login: Use::from_json(&Json::Link(Link::chosen("cred_pg", "/login"))).unwrap(), tunnel: Some(Use::from_json(&Json::Link(Link::chosen("res_ssh", "/tunnel"))).unwrap()) };
    assert_eq!(db.address().through.as_deref(), Some("res_ssh"));
    println!("{}", store(&db.to_json()));
    // everything missing, at once
    let doc = Doc { component: "ops.incident", data: Json::map([("title", t("x")), ("owner", t("y"))]), sources: vec![on("/slack", "res_gh")] };
    let missing = rehearse(&engine(), &workspace(), &doc).unwrap_err();
    println!("{missing:#?}");
    assert_eq!(missing.len(), 3);
}

// ───────── what the rehearsal cannot do ─────────
#[test]
fn a_branch_on_a_value_is_missed_by_the_walk_and_kept_by_the_types() {
    let doc = Doc { component: "test.threshold", data: Json::Null, sources: vec![on("/stripe", "res_stripe"), from("/cents", "order./total")] };
    let r = rehearse(&engine(), &workspace(), &doc).unwrap();
    println!("{r}");
    let person = r.may.iter().find(|m| m.does == "wait for a person").unwrap();
    assert!(!person.seen);
    assert!(admit(&engine(), "test.threshold").iter().any(|p| p.contains("no probe reaches the stop `asked`")));
}
#[test]
fn admission_finds_what_the_compiler_cannot() {
    let e = engine();
    println!("{:?}\n{:?}", admit(&e, "test.impure"), admit(&e, "test.keyless"));
    assert!(admit(&e, "test.impure").iter().any(|p| p.contains("two different moves")));
    assert!(admit(&e, "test.keyless")[0].contains("does not carry the key"));
    for good in ["core.set_fields", "postgres.query", "stripe.charge", "github.list_issues", "gmail.new_mail", "ops.incident", "slack.approve", "mail.send_all", "databricks.run_job", "github.on_push", "ai.agent"] { assert_eq!(admit(&e, good), Vec::<String>::new(), "{good}") }
}
#[test]
fn a_side_effect_in_a_pure_function_happens_at_activation_and_nobody_notices() {
    use std::sync::atomic::Ordering::Relaxed;
    assert_eq!(admit(&engine(), "test.leaky"), Vec::<String>::new());
    assert!(attacks::LEAKED.load(Relaxed) > 0);
}
#[test]
fn collected_failures_are_not_two_to_the_power_of_n() {
    for count in [13, 40, 500] {
        let doc = Doc { component: "test.everyone", data: Json::map([("names", Json::List((0..count).map(|i| t(&format!("n{i}"))).collect()))]), sources: vec![on("/stripe", "res_stripe")] };
        let r = rehearse(&engine(), &workspace(), &doc).unwrap();
        let after = r.may.iter().find(|m| m.does.starts_with("test.keyless")).unwrap();
        println!("{count} rows: {} places, cut {}, the call after the loop: in may, seen {}", r.places, r.cut, after.seen);
        assert_eq!((r.places < 20, r.cut, after.seen), (true, count == 500, count != 500));
    }
}
#[test]
fn a_new_step_in_a_line_under_a_sleeping_run() {
    use lines::builds::{at_the_end, first, in_the_middle};
    let steps = |rest: usize| { let mut form = Json::Map(vec![]); form.put("/github", Json::Link(Link::chosen("res_gh", "/github"))); let mut row = Row::new("r/line", "test.line", &form, card_of(engine().node("test.line").unwrap()));
        let mut w = World::new(|_| ok(Json::map([("number", n(1))]))); w.stop_after = Some(rest); engine().drive(&mut row, &mut w); row };
    let of = |nodes| Engine { nodes };
    let _ = first::Line::KEY;
    let middle = || of(crate::adapters::Plugin::default().steps::<in_the_middle::Line>().nodes);
    let end = of(crate::adapters::Plugin::default().steps::<at_the_end::Line>().nodes);
    println!("rests at two, new step before it: {:?}\nrests at one, new step after it: {:?}\nnew step at the end: {:?}", after_deploy(&middle(), &steps(1)), after_deploy(&middle(), &steps(0)), after_deploy(&end, &steps(1)));
    assert!(matches!(after_deploy(&middle(), &steps(1)), Verdict::Held(why) if why.contains("new step `new` before `two`")));
    let goes_on = Verdict::GoesOn { left: 1, new_ahead: vec!["new: github.create_issue@1".into()], passed_by: vec![] };       // a second use of a known operation is new too
    assert_eq!((after_deploy(&middle(), &steps(0)), after_deploy(&end, &steps(1))), (goes_on, Verdict::GoesOn { left: 1, new_ahead: vec!["new: github.create_issue@1".into()], passed_by: vec![] }));
}
