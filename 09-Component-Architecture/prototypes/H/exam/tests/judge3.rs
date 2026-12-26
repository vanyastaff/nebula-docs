#![allow(unused)]
// The exam of extra time. Probes of judge 1 (`judge1/tests/{three,hostile}.rs`) and judge 2 (`mine/tests/{mine,graft,wake}.rs`, `judge/examples/*.rs`), written again with asserts.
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

/// p
/// q
#[derive(Form)] pub struct Me { on: Use<Api> } impl Component for Me { const KEY: &'static str = "t.me"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.look(&self.on, Get::to("/me")).await } }
#[test] fn e1_cancel_after_a_yes_that_died() { let _g = alone(); let d = doc("deploy.canary", "on", r#""image":"i""#); let h = "cy"; let s = Arc::<Store>::default(); say(h, "POST /deploys", r#"{"id":"d7"}"#); let t = token(go(&eng(&s, h), "r", &d)); eng(&s, h).answer(&t, j(r#"{"promote":true}"#)).unwrap(); s.crash_at("after the send"); println!("E1 died {:?}", go(&eng(&s, h), "r", &d)); let c = block_on(eng(&s, h).cancel("r")); println!("E1 cancel {:?} {:?}", c.map(|c| (c.unknown.len(), c.did)), verbs(h)); println!("E1 after {:?} {:?}", go(&eng(&s, h), "r", &d).map(|_| ()), verbs(h)); }
#[test] fn e10_e9() { let e = eng(&Arc::default(), "nine"); let u = r#"{"kind":"use","path":"/on","id":"api","of":"http.api"}"#; for (data, src) in [(r#"{"on":null,"image":"i"}"#, format!(r#"{u},{{"kind":"reference","path":"/image","node":"n","output":""}}"#)), (r#"{"on":null,"image":"{{ $secrets.x }}"}"#, u.to_string())] { let r = Doc::parse(&format!(r#"{{"use":"deploy.canary","v":1,"data":{data},"sources":[{src}]}}"#)).map(|d| e.bind(&d, &Default::default()).map(|_| ()).map_err(|r| format!("{} {}", r[0].at, r[0].why))); println!("E10 {r:?}"); } }
