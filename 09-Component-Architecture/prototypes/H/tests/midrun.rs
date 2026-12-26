//! The attack nobody had tried, by the judge: a new build in the middle of a computed fan-out. What rests is a whole record, so it moves by the same steps.
mod common; use common::*;
#[derive(Form)] pub struct Row1 { db: Use<dyn Sql>, table: String }
#[derive(Form)] pub struct Row2 { target: Use<dyn Sql>, table: String }
macro_rules! fan { ($m:ident, $v:literal, $list:ident, $Row:ident, $db:ident, |$r:ident| $name:expr, $ups:expr) => { mod $m { use super::*; #[derive(Form)] pub struct Fan { $list: Rows<$Row>, execute: May<Execute> }
    impl Component for Fan { const KEY: &'static str = "t.fan"; const VERSION: u32 = $v; type Gives = Vec<String>; const UPGRADES: &'static [Upgrade] = $ups;
        async fn run(self, cx: Cx<Self>) -> Result<Vec<String>, Fault> { let mut d = vec![]; for $r in &self.$list.rows { cx.send_each(&self.execute, $name, &$r.is.$db, &Execute { sql: format!("insert 1 into {}", $r.is.table), with: vec![] }).await?; d.push($r.name.clone()) } Ok(d) } } } } }
fan!(v1, 1, to, Row1, db, |r| r.name.clone(), &[]);
fan!(list, 2, targets, Row1, db, |r| r.name.clone(), &[Upgrade::to(2, &[Step::Move { from: "/to", to: "/targets" }])]);
fan!(need, 2, to, Row2, target, |r| r.name.clone(), &[Upgrade::to(2, &[Step::Move { from: "/to/*/db", to: "/to/*/target" }])]);
fan!(both, 3, targets, Row2, target, |r| r.name.clone(), &[Upgrade::to(2, &[Step::Move { from: "/to/*/db", to: "/to/*/target" }]), Upgrade::to(3, &[Step::Move { from: "/to", to: "/targets" }])]);
fan!(forgot, 1, targets, Row1, db, |r| r.name.clone(), &[]);
fan!(op, 1, to, Row1, db, |r| format!("copy-{}", r.name), &[]);
const FAN: &str = r#"{"use":"t.fan","v":1,"data":{"to":null},"sources":[{"kind":"each","path":"/to","over":"$node.list","name":"$row.id","row":{"data":{"db":null,"table":null},"sources":[{"kind":"expression","path":"/table","text":"$row.id"},{"kind":"pick","path":"/db","by":"$row.at","among":{"eu":{"id":"EU","of":"postgres.database"},"us":{"id":"US","of":"postgres.database"}}}]}}]}"#;
fn setup(tag: &str) -> (Doc, impl Fn(&Engine), String, String) { let (eu, us) = (format!("{tag}.eu"), format!("{tag}.us")); let d = doc(&FAN.replace("EU", &eu).replace("US", &us)); let (a, b) = (eu.clone(), us.clone()); (d, move |e: &Engine| { sql(e, &a); sql(e, &b) }, eu, us) }
fn list(s: &str) -> Json { j(&format!(r#"{{"node":{{"list":{s}}}}}"#)) }

#[test]
fn a_new_build_in_the_middle_of_a_computed_fan_out() {
    for (tag, build) in [("same", entry::<v1::Fan>()), ("list renamed", entry::<list::Fan>()), ("need renamed", entry::<need::Fan>()), ("both", entry::<both::Fan>())] {
        let (d, save, eu, us) = setup(tag); let store = Arc::<Store>::default(); let e = Engine::new(&with(&[entry::<v1::Fan>()]), store.clone()); save(&e); store.crash_at("after the send");
        assert_eq!(go(&e, "r/fan", &d, &list(r#"[{"id":"a","at":"eu"},{"id":"b","at":"us"}]"#)), Err(Fault::Crash));
        let e = Engine::new(&with(&[build]), store.clone()); assert!(e.resting().iter().all(|r| r.1.is_ok()), "{:?}", e.resting()); let other = list(r#"[{"id":"b","at":"eu"},{"id":"c","at":"us"},{"id":"a","at":"eu"}]"#);
        // SQL knows no key, so nobody can say whether `a` arrived: nothing is sent until a person has looked
        assert!(matches!(block_on(e.step("r/fan", &d, &other)), Err(Fault::Unknown(_)))); assert!(inserts(&us).is_empty()); assert!(e.settle("r/fan:execute/a", Settled::Arrived(Json::Bool(true))));
        assert_eq!(block_on(e.step("r/fan", &d, &other)).unwrap(), Ended::Done(j(r#"["a","b"]"#)), "{tag}"); assert_eq!((inserts(&eu), inserts(&us)), (vec!["a".to_string()], vec!["b".to_string()]), "{tag}");
        println!("MIDRUN {tag}: eu {:?} us {:?}", inserts(&eu), inserts(&us));
    }
}
#[test]
fn a_build_that_cannot_go_on_says_so_before_traffic_and_sends_nothing() {
    for (tag, build, rests) in [("the version was forgotten", entry::<forgot::Fan>(), false), ("the write has a new name", entry::<op::Fan>(), true)] {
        let (d, save, eu, us) = setup(tag); let store = Arc::<Store>::default(); let e = Engine::new(&with(&[entry::<v1::Fan>()]), store.clone()); save(&e); store.crash_at("before the commit"); let l = list(r#"[{"id":"a","at":"eu"},{"id":"b","at":"us"}]"#);
        assert_eq!(go(&e, "r/fan", &d, &l), Err(Fault::Crash)); let e = Engine::new(&with(&[build]), store); let now = e.resting(); assert_eq!(now[0].1.is_ok(), rests, "{now:?}"); let r = block_on(e.step("r/fan", &d, &l)); if rests { assert!(r.is_ok(), "{r:?}") } else { assert!(matches!(r, Err(Fault::Unknown(_))), "{r:?}") } println!("MIDRUN {tag}: {:?} | {r:?}", now[0].1);
        assert_eq!((inserts(&eu).len(), inserts(&us).len()), (1, 1));
    }
}
#[test]
fn the_document_is_edited_while_the_fan_out_runs() { // `eu` and `us` change places in `among`
    let (d, save, eu, us) = setup("among"); let store = Arc::<Store>::default(); let cat = with(&[entry::<v1::Fan>()]); let e = Engine::new(&cat, store.clone()); save(&e); store.crash_at("after the send"); let l = list(r#"[{"id":"a","at":"eu"},{"id":"b","at":"us"}]"#); go(&e, "r/fan", &d, &l).unwrap_err();
    let edited = doc(&FAN.replace("EU", "x").replace("US", &eu).replace("\"x\"", &format!("\"{us}\""))); assert_ne!(edited, d); let e = Engine::new(&cat, store); e.settle("r/fan:execute/a", Settled::Arrived(Json::Bool(true))); block_on(e.step("r/fan", &edited, &l)).unwrap(); assert_eq!((inserts(&eu), inserts(&us)), (vec!["a".to_string()], vec!["b".to_string()]));
    go(&e, "r2/fan", &edited, &l).unwrap(); assert_eq!((inserts(&eu), inserts(&us)), (vec!["a".to_string(), "b".into()], vec!["b".to_string(), "a".into()])); // the next run has the new document
}
// one need becomes many while the list is frozen
#[derive(Data)] pub struct Target { pub table: String, pub note: Option<String> }
mod one { use super::*; #[derive(Form)] pub struct Many { db: Use<dyn Sql>, targets: Vec<Target>, execute: May<Execute> } impl Component for Many { const KEY: &'static str = "t.many"; type Gives = i64;
    async fn run(self, cx: Cx<Self>) -> Result<i64, Fault> { for t in &self.targets { cx.send_each(&self.execute, &t.table, &self.db, &Execute { sql: format!("insert 1 into {}", t.table), with: vec![] }).await?; } Ok(self.targets.len() as i64) } } }
mod many { use super::*; #[derive(Form)] pub struct Row { db: Use<dyn Sql>, table: String, note: Option<String> } #[derive(Form)] pub struct Many { to: Rows<Row>, execute: May<Execute> } impl Component for Many { const KEY: &'static str = "t.many"; const VERSION: u32 = 2; type Gives = i64;
    const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Rows { from: "/targets", to: "/to", name: "/table", fields: &["/table", "/note"] }, Step::Into { from: "/db", to: "/to/*/db" }])];
    async fn run(self, cx: Cx<Self>) -> Result<i64, Fault> { for r in &self.to.rows { cx.send_each(&self.execute, &r.name, &r.is.db, &Execute { sql: format!("insert 1 into {}", r.is.table), with: vec![] }).await?; } Ok(self.to.rows.len() as i64) } } }
#[test]
fn one_need_becomes_many_for_written_and_computed_lists_and_in_the_middle_of_a_run() {
    let old = Engine::new(&with(&[entry::<one::Many>()]), Arc::default()); let store = Arc::<Store>::default(); let new = Engine::new(&with(&[entry::<many::Many>()]), store.clone()); let make = |id: &str, t: &str, more: &str| doc(&format!(r#"{{"use":"t.many","v":1,"data":{{"db":null,"targets":{t}}},"sources":[{{"kind":"use","path":"/db","id":"{id}","of":"postgres.database"}}{more}]}}"#)); let _ = old;
    let fixed = make("m1", r#"[{"table":"a"},{"table":null},{"table":"a"}]"#, r#",{"kind":"expression","path":"/targets/1/table","text":"$t"}"#); let mut said = vec![]; let up = new.upgrade(fixed, &mut said).unwrap(); println!("MANY {said:?}\n{}", up.write()); sql(&new, "m1"); assert_eq!(why(&new, &up), Vec::<String>::new());
    let mut u = vec![]; up.record.uses("", &mut u); assert_eq!(u.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["/to[a]/db", "/to[2]/db", "/to[a-2]/db"]); go(&new, "f", &up, &j(r#"{"t":"b"}"#)).unwrap(); assert_eq!(inserts("m1"), ["a", "b", "a"]);
    let computed = make("m2", "null", r#",{"kind":"reference","path":"/targets","node":"n","output":"/rows"}"#); let mut said = vec![]; let up = new.upgrade(computed, &mut said).unwrap(); println!("MANY {said:?}\n{}", up.write()); sql(&new, "m2"); assert_eq!(why(&new, &up), Vec::<String>::new());
    go(&new, "c", &up, &j(r#"{"node":{"n":{"rows":[{"table":"x"},{"table":"y","note":"n"}]}}}"#)).unwrap(); assert_eq!(inserts("m2"), ["x", "y"]);
    let store = Arc::<Store>::default(); let e = Engine::new(&with(&[entry::<one::Many>()]), store.clone()); sql(&e, "m3"); store.crash_at_nth("after the send", 2); let d = make("m3", "null", r#",{"kind":"reference","path":"/targets","node":"n","output":"/rows"}"#); let s = j(r#"{"node":{"n":{"rows":[{"table":"x"},{"table":"y"},{"table":"z"}]}}}"#);
    assert_eq!(go(&e, "r", &d, &s), Err(Fault::Crash)); let e = Engine::new(&with(&[entry::<many::Many>()]), store); assert_eq!(e.resting(), [("r".to_string(), Ok(()))]); assert!(e.settle("r:execute/y", Settled::Arrived(Json::Bool(true)))); assert_eq!(block_on(e.step("r", &d, &Json::Null)).unwrap(), Ended::Done(Json::Num(3))); assert_eq!(inserts("m3"), ["x", "y", "z"]);
}
// the agent's own list of tools gets another name while a tool waits for a person
mod helpers { use super::*; #[derive(Form)] pub struct Agent2 { model: Use<dyn Chat>, goal: String, helpers: Rows<Tool>, ask_model: May<AskModel> } #[derive(Data)] pub struct State { pub log: Vec<String>, pub n: i64 }
    impl Component for Agent2 { const KEY: &'static str = "ai.agent"; const VERSION: u32 = 2; type Gives = Turn<State, String>;
        const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Move { from: "/tools", to: "/helpers" }]).kept(&[Step::Move { from: "/keep", to: "/keep/log" }, Step::Set { at: "/keep/n", json: "0" }])];
        async fn run(self, cx: Cx<Self>) -> Result<Turn<State, String>, Fault> { let mut s = match cx.from() { None => State { log: vec![], n: 0 }, Some(b) => { let mut s = b.keep; s.n += 1; s.log.extend(b.answers.iter().map(|(t, a)| format!("{t}: {a}"))); s } };
            Ok(match cx.send(self.ask_model, &self.model, &AskModel { log: s.log.clone(), tools: self.helpers.cards() }).await? { Json::Str(t) => Turn::Done(format!("{t} after {}", s.n)), c => { let w = c.list().iter().map(|c| self.helpers.wish(c.get("tool").str().unwrap_or(""), c.get("args").clone())).collect::<Result<_, _>>()?; s.log.push("again".into()); Turn::Calls { keep: s, wishes: w } } }) } } }
#[test]
fn the_agent_changes_its_form_and_its_state_while_a_tool_waits_for_a_yes() {
    let store = Arc::<Store>::default(); let e = Engine::new(CATALOG, store.clone()); api(&e, "till", "mid.till"); model(&e, "mid.ai", &[r#"[{"tool":"pay","args":{"card":"c"}}]"#, r#""ok""#]);
    let a = agent(&[("pay", r#""approve":true,"#, r#"{"use":"stripe.charge","v":1,"data":{"api":null,"card":null,"cents":5},"sources":[{"kind":"use","path":"/api","id":"till","of":"http.api"},{"kind":"model","path":"/card","about":"Card"}]}"#)]);
    let Ended::Waits { token, .. } = go(&e, "r/a", &a, &Json::Null).unwrap() else { panic!() }; let e = Engine::new(&with(&[entry::<helpers::Agent2>()]), store); assert!(e.resting().iter().all(|r| r.1.is_ok()), "{:?}", e.resting()); e.say(&token, true).unwrap();
    assert_eq!(block_on(e.step("r/a", &a, &Json::Null)).unwrap(), Ended::Done("ok after 1".into())); assert_eq!(sent("mid.till").len(), 1); assert!(world::log("mid.ai")[1].contains("pay: ") && world::log("mid.ai")[1].contains("calls"));
}
#[test]
fn an_old_worker_leaves_the_step_of_a_newer_build_alone() {
    let store = Arc::<Store>::default(); let cat = with(&[entry::<list::Fan>()]); let new = Engine::new(&cat, store.clone()); let (d, save, eu, us) = setup("old worker"); save(&new); api(&new, "x", "x"); model(&new, "old.ai", &[r#"[{"tool":"fan","args":{}}]"#, r#""ok""#]); let up = new.upgrade(d, &mut vec![]).unwrap(); let a = agent(&[("fan", r#""approve":true,"#, &up.write().to_string())]); let l = list(r#"[{"id":"a","at":"eu"},{"id":"b","at":"us"}]"#);
    let Ended::Waits { token, .. } = go(&new, "r", &a, &l).unwrap() else { panic!() }; new.say(&token, true).unwrap(); store.crash_at_nth("before the commit", 1); go(&new, "r", &a, &l).unwrap_err();
    let old = Engine::new(&with(&[entry::<v1::Fan>()]), store); let r = block_on(old.step("r", &a, &l)).unwrap_err(); assert!(matches!(&r, Fault::Unknown(t) if t.contains("newer build")), "{r}"); assert_eq!(block_on(new.step("r", &a, &l)).unwrap(), Ended::Done("ok".into())); assert_eq!((inserts(&eu), inserts(&us)), (vec!["a".to_string()], vec!["b".to_string()])); assert_eq!(world::log("old.ai").len(), 2); // the model never heard of it
}
/// 3,000 runs: a random list, a crash at a random point, one of four builds goes on, and the source gives another list.
#[test]
fn random_lists_crashes_and_builds_never_send_a_row_to_the_database_of_another() {
    let mut seed = 0x2545_F491_4F6C_DD1Du64; let mut r = move |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n }; let (d, save, eu, us) = setup("fuzz"); let builds = [entry::<v1::Fan>(), entry::<list::Fan>(), entry::<need::Fan>(), entry::<both::Fan>()]; let (mut crashed, mut stopped) = (0, 0);
    for run in 0..3000 {
        let n = 1 + r(5); let mut rows = |k: u64| { let mut v: Vec<(u64, bool)> = (0..k).map(|i| (i, r(2) == 0)).collect(); for i in (1..v.len()).rev() { let o = r(i as u64 + 1) as usize; v.swap(i, o) } v }; let first = rows(n); let second = rows(n + 1); let text = |v: &[(u64, bool)]| list(&format!("[{}]", v.iter().map(|(i, e)| format!(r#"{{"id":"t{run}_{i}","at":"{}"}}"#, if *e { "eu" } else { "us" })).collect::<Vec<_>>().join(",")));
        let store = Arc::<Store>::default(); let e = Engine::new(&with(&builds[..1]), store.clone()); save(&e); let (nth, point) = (1 + r(n) as u32, if r(3) == 0 { "before the commit" } else { "after the send" }); store.crash_at_nth(point, if point == "before the commit" { 1 } else { nth }); let who = format!("r{run}");
        if go(&e, &who, &d, &text(&first)) == Err(Fault::Crash) { crashed += 1; let e = Engine::new(&with(&[builds[r(4) as usize]]), store.clone()); let mut end = block_on(e.step(&who, &d, &text(&second)));
            if matches!(end, Err(Fault::Unknown(_))) { stopped += 1; for (k, row) in e.space.rows(&format!("{who}:")) { if matches!(row, LedgerRow::Maybe { .. }) { e.settle(&k, Settled::Arrived(Json::Bool(true))); } } end = block_on(e.step(&who, &d, &text(&second))) } assert!(end.is_ok(), "{end:?}") }
        let want = |side: bool| first.iter().filter(|x| x.1 == side).map(|x| format!("t{run}_{}", x.0)).collect::<Vec<_>>(); let got = |h: &str| inserts(h).into_iter().filter(|t| t.starts_with(&format!("t{run}_"))).collect::<Vec<_>>(); assert_eq!((got(&eu), got(&us)), (want(true), want(false)), "run {run}"); world::at(&eu, |s| s.log.clear()); world::at(&us, |s| s.log.clear());
    }
    println!("MIDRUN fuzz: 3000 runs, {crashed} crashed, {stopped} asked a person first, 0 rows wrong, 0 twice, 0 missing"); assert!(crashed > 2900);
}
