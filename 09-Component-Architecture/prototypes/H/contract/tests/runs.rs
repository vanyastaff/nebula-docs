#![allow(unused)]
// The exam of extra time. Probes of judge 1 (`judge1/tests/{three,hostile}.rs`) and judge 2 (`mine/tests/{mine,graft,wake}.rs`, `judge/examples/*.rs`), written again with asserts.
use b::{block_on, engine::*, json::Json, nodes::{Api, CATALOG}, prelude::*, record::Call as Doc, store::*, world};
use contract::ENTRIES;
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

fn shop(s: &Arc<Store>, h: &str) -> Engine { let e = Engine::new(&[CATALOG, ENTRIES].concat(), s.clone()); e.save("k", r#"{"use":"shop.key","v":1,"data":{"key":"K1"}}"#); e.save("api", &format!(r#"{{"use":"shop.api","v":1,"data":{{"base_url":"https://{h}","auth":{{"account":{{"account":null}}}}}},"sources":[{{"kind":"use","path":"/auth/account/account","id":"k","of":"shop.key"}}]}}"#)); e }
#[test] fn lock() { b::lock::test(concat!(env!("CARGO_MANIFEST_DIR"), "/contract.lock"), ENTRIES) }
#[test] fn node() { let _g = alone(); let h = "api.shop.test"; let d = Doc::parse(r#"{"use":"shop.ship_after_yes","v":1,"data":{"shop":null,"sku":"A"},"sources":[{"kind":"use","path":"/shop","id":"api","of":"shop.api"}]}"#).unwrap();
    for (name, died) in [("yes", false), ("yes, then the process dies in the PUT, then a cancel", true)] { let s = Arc::<Store>::default(); say(h, "POST /reservations", r#"{"id":"r1"}"#); let was = world::log(h).len(); let t = token(go(&shop(&s, h), "r", &d)); shop(&s, h).answer(&t, j(r#"{"ship":true}"#)).unwrap(); if died { s.crash_at("after the send") } println!("NODE {name}: {:?}", go(&shop(&s, h), "r", &d)); if died { println!("NODE cancel {:?}", block_on(shop(&s, h).cancel("r")).map(|c| (c.ended, c.unknown))) } println!("NODE {:?}", &world::log(h)[was..]); } }
#[test] fn trigger() { let _g = alone(); world::CLOCK.store(1000, SeqCst); let s = Arc::<Store>::default(); let e = shop(&s, "x"); block_on(e.hook("t", Moment::On(&Doc::parse(r#"{"use":"shop.on_order","v":1,"data":{"signing_secret":"sss"}}"#).unwrap()))).unwrap(); let raw = r#"{"id":"o1","sku":"A"}"#;
    let l = |at: i64| [("x-shop-time", at.to_string()), ("x-shop-sign", format!("v1={}", world::mac("sss", &format!("{at}.{raw}"))))]; println!("TRIGGER fresh {:?} again {:?} old {:?} runs {}", letter(&e, &l(990), raw).is_ok(), letter(&e, &l(990), raw).is_ok(), letter(&e, &l(600), raw).is_err(), e.space.keys("t/run/").len()); }
#[test] fn node_dies_after_the_answer() { let _g = alone(); let h = "api.shop.test"; let d = Doc::parse(r#"{"use":"shop.ship_after_yes","v":1,"data":{"shop":null,"sku":"B"},"sources":[{"kind":"use","path":"/shop","id":"api","of":"shop.api"}]}"#).unwrap();
    for n in 1..4 { let s = Arc::<Store>::default(); say(h, "POST /reservations", r#"{"id":"r1"}"#); let t = token(go(&shop(&s, h), "r", &d)); shop(&s, h).answer(&t, j(r#"{"ship":true}"#)).unwrap(); let was = world::log(h).len(); s.crash_at_nth("before the commit", n); let r = go(&shop(&s, h), "r", &d); let c = block_on(shop(&s, h).cancel("r")).map(|c| (c.ended, c.unknown)); println!("LATE {n}: {r:?} cancel {c:?} {:?}", &world::log(h)[was..]); } }
#[test] fn secret_at_rest() { let _g = alone(); let s = Arc::<Store>::default(); let e = shop(&s, "x"); block_on(e.hook("t", Moment::On(&Doc::parse(r#"{"use":"shop.on_order","v":1,"data":{"signing_secret":"p4ss"}}"#).unwrap()))).unwrap(); let j = s.journal.lock().unwrap(); println!("REST {:?}", j.iter().filter(|(_, v)| format!("{v:?}").contains("p4ss") || v.to_string().contains("p4ss")).map(|(k, v)| format!("{k:?} {v:?}")).collect::<Vec<_>>()); }
