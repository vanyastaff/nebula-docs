use b::{block_on, engine::*, json::Json, nodes::CATALOG, prelude::*, record::Call as Doc, store::*, world};
use std::sync::{Arc, Mutex, atomic::Ordering::SeqCst};
static ONE: Mutex<()> = Mutex::new(());
fn j(t: &str) -> Json { Json::parse(t).unwrap() }
fn eng(s: &Arc<Store>, h: &str) -> Engine { let e = Engine::new(&[CATALOG, mine::ENTRIES, mine::four::ENTRIES].concat(), s.clone()); for (id, host) in [("pay", h.to_string()), ("eu", format!("eu.{h}")), ("us", format!("us.{h}"))] { e.save(id, &format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"https://{host}","auth":{{"nobody":{{}}}}}}}}"#)); } e }
fn say(h: &str, l: &str, r: &str) { world::at(h, |s| s.replies.entry(l.into()).or_default().push(j(r))) }
fn posts(h: &str) -> Vec<String> { world::log(h).iter().filter(|l| l.starts_with("POST")).cloned().collect() }
fn doc(rooms: &str) -> Doc { Doc::parse(&format!(r#"{{"use":"stripe.refund_with_yes","v":1,"data":{{"stripe":null,"charge":"ch_1","limit":100,"rooms":null}},"sources":[{{"kind":"use","path":"/stripe","id":"pay","of":"http.api"}},{{"kind":"rows","path":"/rooms","rows":[{rooms}]}}]}}"#)).unwrap() }
fn room(n: &str) -> String { format!(r##"{{"name":"{n}","data":{{"chat":null,"channel":"#{n}"}},"sources":[{{"kind":"use","path":"/chat","id":"{n}","of":"http.api"}}]}}"##) }
fn go(e: &Engine, d: &Doc) -> Result<Ended, Fault> { e.bind(d, &Default::default()).map_err(|r| Fault::bad(format!("{} {}", r[0].at, r[0].why)))?; block_on(e.step("r", d, &Json::Null)) }
#[test] fn refunds() { let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let both = doc(&[room("eu"), room("us")].join(","));
    // small
    let s = Arc::<Store>::default(); say("s1", "GET /v1/charges/ch_1", r#"{"amount":50,"currency":"eur"}"#); say("s1", "POST /v1/refunds", r#"{"id":"re_1"}"#);
    println!("small {:?} {:?}", go(&eng(&s, "s1"), &both), posts("s1"));
    // large, crash after the first message left, then a yes
    for die in [None, Some("after the send")] { let h = if die.is_some() { "s3" } else { "s2" };
        let s = Arc::<Store>::default(); say(h, "GET /v1/charges/ch_1", r#"{"amount":900,"currency":"eur"}"#); say(h, "GET /v1/charges/ch_1", r#"{"amount":5000,"currency":"eur"}"#); say(h, "POST /v1/refunds", r#"{"id":"re_1"}"#);
        if let Some(d) = die { s.crash_at(d); } let r = go(&eng(&s, h), &both); println!("large {die:?} {r:?}"); let r = go(&eng(&s, h), &both); println!("  again {r:?}");
        if let Ok(Ended::Waits { token, .. }) = r { eng(&s, h).answer(&token, j(r#"{"ok":true}"#)).unwrap(); println!("  yes {:?}", go(&eng(&s, h), &both)); } println!("  eu {:?} us {:?} pay {:?}", posts(&format!("eu.{h}")), posts(&format!("us.{h}")), posts(h)); }
    // no rooms, so no write before the question; the amount at Stripe changes while a person thinks
    let none = doc(""); let h = "s4"; let s = Arc::<Store>::default(); say(h, "GET /v1/charges/ch_1", r#"{"amount":900,"currency":"eur"}"#); say(h, "GET /v1/charges/ch_1", r#"{"amount":5000,"currency":"eur"}"#); say(h, "POST /v1/refunds", r#"{"id":"re_1"}"#);
    let r = go(&eng(&s, h), &none); if let Ok(Ended::Waits { token, .. }) = r { eng(&s, h).answer(&token, j(r#"{"ok":true}"#)).unwrap(); println!("changed {:?}", go(&eng(&s, h), &none)); } println!("  pay {:?}", world::log(h));
    println!("card {}", eng(&s, h).entry("stripe.refund_with_yes").unwrap().card().get("sends"));
}
#[test] fn four_eyes() { let _g = ONE.lock().unwrap_or_else(|e| e.into_inner()); let h = "f1"; let s = Arc::<Store>::default(); let d = Doc::parse(r#"{"use":"x.four_eyes","v":1,"data":{"on":null},"sources":[{"kind":"use","path":"/on","id":"pay","of":"http.api"}]}"#).unwrap();
    for _ in 0..4 { let r = go(&eng(&s, h), &d); println!("four {r:?}"); if let Ok(Ended::Waits { token, .. }) = r { eng(&s, h).answer(&token, j(r#"{"ok":true}"#)).unwrap(); } } println!("  {:?}", world::log(h)); let _ = world::CLOCK.load(SeqCst); }
