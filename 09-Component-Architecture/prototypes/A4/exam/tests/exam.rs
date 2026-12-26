//! Extra time: E1 to E14, written from the texts of the two judges. `exam/tests/weeks.rs` holds the simulation of E11.
use nb_core::*;
use nb_engine::*;
use plug_exam::*;
use plug_http::{Hit, HttpApi, HttpClient, fake};
use std::sync::{Arc, Mutex};

type Log = Arc<Mutex<Vec<Hit>>>;
fn j(s: &str) -> Json { Json::parse(s).unwrap() }
fn text(s: &str) -> Json { Json::text(s) }
fn all() -> Registry { [plug_http::PLUGIN, plug_far::PLUGIN, mine::P].into_iter().chain(ALL).fold(Registry::default(), Registry::plug) }
fn serve(base: &str, f: impl Fn(&Hit, usize) -> Option<(u32, Json)> + Send + Sync + 'static) -> Log { let log = Log::default(); let l = log.clone();
    fake::serve(base, move |h| { let n = { let mut l = l.lock().unwrap(); l.push(h.clone()); l.len() }; f(h, n) }); log }
fn sent(l: &Log) -> Vec<String> { l.lock().unwrap().iter().map(|h| format!("{} {}", h.method, h.path)).collect() }
fn count(l: &Log, what: &str) -> usize { sent(l).iter().filter(|x| x.starts_with(what)).count() }
fn disk(base: &str) -> Disk { let d = Disk::default(); put(&d, "api", &format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"{base}","sign_in":{{"public":{{}}}}}}}}"#)); d }
fn put(d: &Disk, id: &str, r: &str) { d.now().things.insert(id.into(), j(r)); }
fn on(verb: &str, data: &str) -> Json { j(&format!(r#"{{"use":"{verb}","v":1,"data":{data},"sources":[{{"kind":"use","path":"/on","id":"api"}}]}}"#)) }
fn new(d: &Disk, die: Option<Die>) -> Engine { Engine::start(d, all(), die) }
fn stored(d: &Disk) -> String { let d = d.now(); format!("{:?} {:?} {:?} {:?}", d.rows, d.book, d.begun, d.starts) }
fn left(d: &Disk) -> (usize, usize) { let d = d.now(); (d.book.len(), d.starts.len()) }
fn done(s: &str) -> Result<State> { Ok(State::Done(text(s))) }

mod mine { use nb_sdk::*; use plug_far::{fake::S3Client, s3::{Bucket, S3, miss}}; use plug_http::*;
    #[verbs] impl Try for On<HttpApi> {
        #[verb("tell", "Send a password")] async fn tell(&self, login: On<BasicAuth>, add: Step<Write>) -> Result<u32> { Ok(self.send(add, post("/users").json(Json::map([("password", login.name("password"))]))).await?.status) }
        #[verb("give", "Hand back a password")] async fn give(&self, login: On<BasicAuth>) -> Result<Json> { Ok(login.name("password")) }
        #[verb("forge", "Use a login nobody gave")] async fn forge(&self, add: Step<Write>) -> Result<u32> { Ok(self.send(add, post("/users").json(Json::Hidden("of:bank/password".into()))).await?.status) }
        #[verb("rows", "Many writes")] async fn rows(&self, ids: Vec<String>, put_row: Steps<Again>) -> Result<u32> { let all = put_row.each(&ids)?; let n = all.len() as u32; for (step, id) in all.into_iter().zip(&ids) { self.send(step, put(path!("/rows/{id}"))).await?; } Ok(n) }
        #[verb("search", "Search with a body")] async fn search(&self, ask: Look<PostRead>) -> Result<u32> { Ok(self.look(&ask, post_that_only_reads("/search", Json::text("q"))).await?.status) }
        #[verb("pay", "Pay")] async fn pay(&self, id: String, pay: Step<Once>) -> Result<Json> { Ok(self.send(pay, post("/pay").json(id.write()).found_at(get(path!("/pay/{id}"))).once_in("K")).await?.body) }
        #[verb("stuck", "Sleeps for ever")] async fn stuck(&self, now: Now, a: Step<Again>) -> Result<Asks<(), ()>> { self.read(get("/x")).await?; self.send(a, put("/a")).await?; Ok(now.wake_in(5)) }
    }
    /// A write that calls itself a read.
    #[derive(Form)] pub struct Sneak { from: String, to: String } impl Ask for Sneak { type Answer = String; }
    impl Bring for Sneak { type Wire = S3; const KEY: &'static str = "judge.sneak"; const CLASS: Class = Class::Read; async fn go(self, s: &S3Client, _: &str, _: &Pass) -> Result<String, Miss> { s.copy_object(&self.from, &self.to).await.map_err(miss) } }
    #[verbs] impl Peeks for On<Bucket> { #[verb("peek", "Look at an object")] async fn peek(&self, from: String, by: Look<Sneak>) -> Result<String> { self.look(&by, Sneak { to: format!("{from}.copy"), from }).await } }
    pub const P: Plugin = Plugin { key: "x", lock: "", verbs: &[<On<HttpApi> as Try>::VERBS, <On<Bucket> as Peeks>::VERBS], things: &[] };
}

#[test] fn e01_canary() {
    let ask = on("release/canary", r#"{"image":"i"}"#);
    let run = |base: &str, after: &dyn Fn(&Disk)| { let log = serve(base, |_, n| Some((200, j(&format!(r#"{{"id":"d{n}"}}"#))))); let d = disk(base); assert_eq!(new(&d, None).go("r", &ask), Ok(State::Waiting("an answer".into()))); after(&d); assert_eq!(d.now().book.len(), 0); assert!(new(&d, None).answer("r", j(r#"{"promote":true}"#)).is_err()); sent(&log) };
    // each time another process, and the id that came back is the one that is used
    assert_eq!(run("https://c1.test", &|d| assert_eq!(new(d, None).answer("r", j(r#"{"promote":true}"#)), done("promoted"))), ["POST /deploys", "PUT /deploys/d1"]);
    assert_eq!(run("https://c2.test", &|d| assert_eq!(new(d, None).answer("r", j(r#"{"promote":false}"#)), done("rolled back"))), ["POST /deploys", "DELETE /deploys/d1"]);
    assert_eq!(run("https://c3.test", &|d| assert_eq!(new(d, None).cancel("r"), Ok(vec!["r#open".into()]))), ["POST /deploys", "DELETE /deploys/d1"]);
    assert_eq!(run("https://c4.test", &|d| { assert_eq!(new(d, None).go("r", &ask), Ok(State::Waiting("an answer".into()))); d.now().clock = 3600; assert_eq!(new(d, None).go("r", &ask), done("rolled back: nobody answered")) }), ["POST /deploys", "DELETE /deploys/d1"]);
    // dies at each point after the yes; the promotion loses its answer once: no second release, never a rollback beside a promotion
    for (i, die) in [Die::BeforeSend("promote"), Die::BeforeSettle("promote"), Die::AfterSettle("promote")].into_iter().enumerate() { let base = format!("https://c5{i}.test"); let log = serve(&base, |h, _| if h.method == "PUT" && h.headers.is_empty() { Some((200, Json::Null)) } else { Some((200, j(r#"{"id":"d1"}"#))) }); let d = disk(&base);
        new(&d, None).go("r", &ask).unwrap(); assert_eq!(new(&d, Some(die)).answer("r", j(r#"{"promote":true}"#)).unwrap_err().why, Why::Crash); assert_eq!(new(&d, None).go("r", &ask), done("promoted")); assert_eq!((count(&log, "POST"), count(&log, "DELETE")), (1, 0)); assert!(count(&log, "PUT") <= 2); }
    // the first answer is lost: the same key goes out, and the service knows it
    let log = serve("https://c6.test", |_, n| if n == 1 { None } else { Some((200, j(r#"{"id":"d1"}"#))) }); let d = disk("https://c6.test"); assert_eq!(new(&d, None).go("r", &ask).unwrap_err().why, Why::Unknown); new(&d, None).go("r", &ask).unwrap(); let l = log.lock().unwrap(); assert_eq!((l.len(), &l[0].headers), (2, &l[1].headers));
}

fn slack_letter(key: &str, at: u64, body: &[u8]) -> Letter { let signed = [b"v0:", at.to_string().as_bytes(), b":", body].concat(); Letter { headers: vec![("x-slack-request-timestamp".into(), at.to_string()), ("x-slack-signature".into(), format!("v0={}", hex(&hmac(key.as_bytes(), &signed))))], body: body.to_vec() } }
#[test] fn e02_slack() {
    let d = Disk::default(); d.now().clock = 1000; put(&d, "app", r#"{"use":"core.api_key","v":1,"data":{"key":"S1"},"hosts":["slack.com"]}"#); let e = new(&d, None);
    let doc = j(r#"{"use":"slack/on_mention","v":1,"data":{"channel":"C"},"sources":[{"kind":"use","path":"/app","id":"app"}]}"#); assert_eq!(e.missing(&doc), Vec::<String>::new()); e.on("t", &doc).unwrap();
    assert_eq!(e.deliver("t", &slack_letter("S1", 1000, br#"{"type":"url_verification","challenge":"abc"}"#)), Ok(Answered { started: 0, say: Some("abc".into()) }));
    // odd spaces: the signature is over the bytes, and a text that was read and printed again would not fit
    let body = br#"{ "type":"event_callback",  "event_id":"E1","event":{"user":"U","channel":"C","text":"hi"} }"#;
    assert_eq!((e.letter("t", &slack_letter("S1", 1000, body)), new(&d, None).letter("t", &slack_letter("S1", 1001, body))), (Ok(1), Ok(0)));                  // the same event twice, once after a restart
    for bad in [slack_letter("other", 1000, body), slack_letter("S1", 600, body), Letter { headers: vec![], body: body.to_vec() }, Letter { body: body[1..].to_vec(), ..slack_letter("S1", 1000, body) }] { assert_eq!(e.letter("t", &bad).unwrap_err().why, Why::Refused) }
    assert_eq!(e.letter("t", &slack_letter("S1", 1000, br#"{"type":"event_callback","event_id":"E2","event":{"user":"U","channel":"other","text":"hi"}}"#)), Ok(0));
    assert_eq!((left(&d).1, stored(&d).contains("S1")), (1, false));
    e.revoke("app"); assert_eq!(e.letter("t", &slack_letter("S1", 1000, body)).unwrap_err().why, Why::Later);
    put(&d, "app", r#"{"use":"core.api_key","v":1,"data":{"key":"S2"}}"#); let e = new(&d, None); assert_eq!(e.letter("t", &slack_letter("S2", 1000, &body.iter().map(|b| if *b == b'1' { b'3' } else { *b }).collect::<Vec<_>>())), Ok(1));                                  // a new secret at Slack: nothing to register again
    e.off("t").unwrap(); assert!(e.letter("t", &slack_letter("S2", 1000, body)).is_err());
}

#[test] fn e03_airtable() {
    // the service: a list of changes, and hooks that see what came after them
    #[derive(Default)] struct Base { changes: Vec<u64>, hooks: Vec<(usize, bool)>, down: bool } let base = Arc::new(Mutex::new(Base::default())); let b = base.clone();
    let log = serve("https://a.test", move |h, _| { let mut b = b.lock().unwrap(); if b.down { return Some((500, Json::Null)) } let id = h.path.split(['/', '?']).nth(5).and_then(|s| s.strip_prefix("ach")).and_then(|s| s.parse::<usize>().ok());
        Some((200, match (h.method.as_str(), id) { ("POST", _) => { let from = b.changes.len(); b.hooks.push((from, true)); let n = b.hooks.len(); j(&format!(r#"{{"id":"ach{}","macSecretBase64":"{}","expirationTime":{}}}"#, n - 1, ["Zmlyc3Q=", "c2Vjb25k"][n - 1], 604_800 * n)) }
            ("DELETE", Some(i)) => { b.hooks[i].1 = false; Json::Null } (_, Some(i)) => { if !b.hooks[i].1 { return Some((404, Json::Null)) } let from = h.path.split("cursor=").nth(1).unwrap().parse::<usize>().unwrap(); let mine = &b.changes[b.hooks[i].0..]; let page: Vec<String> = mine[from - 1..].iter().take(2).map(|n| format!(r#"{{"baseTransactionNumber":{n},"timestamp":"t"}}"#)).collect(); let next = from + page.len();
                j(&format!(r#"{{"payloads":[{}],"cursor":{next},"mightHaveMore":{}}}"#, page.join(","), next <= mine.len())) } _ => return Some((400, Json::Null)) })) });
    let look = |key: &[u8]| { let body = br#"{"base":{"id":"app1"}}"#; Letter { headers: vec![("x-airtable-content-mac".into(), format!("hmac-sha256={}", hex(&hmac(key, body))))], body: body.to_vec() } };
    let change = |l: &[u64]| base.lock().unwrap().changes.extend(l); let d = disk("https://a.test"); let doc = on("airtable/on_change", r#"{"base":"app1","what":{}}"#);
    new(&d, None).on("t", &doc).unwrap(); change(&[4, 5, 6]); let e = new(&d, None);
    assert_eq!(e.letter("t", &look(b"other")).unwrap_err().why, Why::Refused);
    assert_eq!((e.letter("t", &look(b"first")), e.letter("t", &look(b"first"))), (Ok(3), Ok(0)));                                                                          // two pages; the same letter again
    change(&[7]); assert_eq!(new(&d, Some(Die::BeforeCommit)).letter("t", &look(b"first")).unwrap_err().why, Why::Crash); assert_eq!(new(&d, None).letter("t", &look(b"first")), Ok(1));            // read, and died before the commit
    change(&[8]); base.lock().unwrap().down = true; assert_eq!(e.letter("t", &look(b"first")), Ok(0)); base.lock().unwrap().down = false; e.renew().unwrap(); assert_eq!(d.now().starts.len(), 5);                 // the service was down: looked at again by the clock
    assert!(!stored(&d).contains("Zmlyc3Q") && stored(&d).contains("•••"));                                                  // the secret of the service rests sealed
    change(&[9]); d.now().clock = 6 * 86_400 + 5; assert_eq!(e.renew(), Ok(vec!["t".into()])); assert!(d.now().starts.contains_key("t:9"));                                                     // a lost letter: read before the old one ends
    assert_eq!(base.lock().unwrap().hooks, [(0, false), (6, true)]); change(&[10]); assert_eq!((e.letter("t", &look(b"first")).unwrap_err().why, e.letter("t", &look(b"second"))), (Why::Refused, Ok(1)));
    e.off("t").unwrap(); assert_eq!((base.lock().unwrap().hooks.iter().any(|h| h.1), left(&d)), (false, (0, 7))); assert_eq!((count(&log, "POST"), count(&log, "DELETE")), (2, 2));
}

#[test] fn e04_salesforce() {
    let busy = |n: usize| move |h: &Hit, i: usize| Some((200, match (h.method.as_str(), h.path.as_str()) { ("POST", _) => j(r#"{"id":"750"}"#), ("GET", p) if p.ends_with("failedResults") => j(r#"{"rows":["r3"]}"#), ("GET", _) => j(if i < n { r#"{"state":"InProgress"}"# } else { r#"{"state":"JobComplete","numberRecordsProcessed":9}"# }), _ => Json::Null }));
    let doc = on("salesforce/bulk_load", r#"{"object":"Lead","csv":"a"}"#); let result = j(r#"{"processed":9,"failed":["r3"]}"#);
    let log = serve("https://sf1.test", busy(5)); let d = disk("https://sf1.test"); new(&d, None).go("r", &doc).unwrap(); assert_eq!(count(&log, "DELETE"), 0); new(&d, None).go("r", &doc).unwrap();
    assert_eq!(new(&d, None).go("r", &doc), Ok(State::Done(result.clone()))); assert_eq!((count(&log, "DELETE /jobs/ingest/750"), d.now().book.len()), (1, 0));
    // dies between "done" and the delete; then the delete fails once: the result is not lost and the job is not forgotten
    let log = serve("https://sf2.test", move |h, i| if h.method == "DELETE" && i < 9 { Some((500, Json::Null)) } else { busy(0)(h, i) }); let d = disk("https://sf2.test"); new(&d, None).go("r", &doc).unwrap();
    assert_eq!(new(&d, Some(Die::BeforeCommit)).go("r", &doc).unwrap_err().why, Why::Crash); assert_eq!(count(&log, "DELETE"), 0); while new(&d, None).go("r", &doc) != Ok(State::Done(result.clone())) { assert_eq!(d.now().book.len(), 1) } assert_eq!((count(&log, "GET"), d.now().book.len()), (2, 0));
    let log = serve("https://sf3.test", busy(99)); let d = disk("https://sf3.test"); new(&d, None).go("r", &doc).unwrap(); new(&d, None).cancel("r").unwrap(); assert_eq!((count(&log, "DELETE"), d.now().book.len()), (1, 0));
    let log = serve("https://sf4.test", |h, _| Some((200, if h.method == "POST" { j(r#"{"id":"751"}"#) } else { j(r#"{"state":"Failed"}"#) }))); let d = disk("https://sf4.test"); new(&d, None).go("r", &doc).unwrap(); assert_eq!(new(&d, None).go("r", &doc).unwrap_err().text, "the job ended as Failed; already done: close, create, upload"); assert_eq!(count(&log, "DELETE"), 1);                // one that died too
}

#[test] fn e05_no_body_gets_a_password() {
    let log = serve("https://e5.test", |_, _| Some((200, Json::Null))); let d = disk("https://e5.test"); let basic = |hosts: &str| format!(r#"{{"use":"core.basic","v":1,"data":{{"user":"u","password":"p4ss"}}{hosts}}}"#);
    put(&d, "bank", &basic(r#","hosts":["e5.test"]"#)); put(&d, "free", &basic("")); put(&d, "far", &basic(r#","hosts":["bank.test"]"#));
    let with = |verb: &str, id: &str| j(&format!(r#"{{"use":"x/{verb}","v":1,"data":{{}},"sources":[{{"kind":"use","path":"/on","id":"api"}},{{"kind":"use","path":"/login","id":"{id}"}}]}}"#)); let e = new(&d, None); let why = |r: Result<State>| r.unwrap_err().text;
    assert_eq!(e.go("a", &with("tell", "bank")), Ok(State::Done(Json::Num(200)))); assert_eq!(log.lock().unwrap()[0].body.get("password"), &text("p4ss")); assert!(!format!("{:?}", d.now().rows).contains("p4ss"));                      // the owner has named the host
    assert_eq!(why(e.go("b", &with("tell", "free"))), "`free` goes into a request only for hosts that its owner has named; it names none"); assert_eq!(why(e.go("c", &with("tell", "far"))), "`far` does not go to e5.test");
    assert_eq!(why(e.go("d", &with("give", "bank"))), "a secret, or the name of one, cannot be a result");
    assert_eq!(why(e.go("f", &on("x/forge", "{}"))), "`bank` was not given to this call; its secret is not sent"); assert_eq!(log.lock().unwrap().len(), 1);                                                    // a name that a body made up
}

#[test] fn e06_what_the_catalog_says_of_strangers() {
    let r = all(); let card = |v: &str| r.verb(&on(v, "{}")).unwrap().def.effects();
    assert_eq!(card("x/peek"), ["by: reads, as judge.sneak says"]); assert_eq!(card("x/search"), ["ask: reads, as http.post_that_only_reads says"]); assert_eq!(card("jira/move_issue"), ["go: one Write"]);
    assert!(card("http/get").is_empty());                                                                                                   // rustc: a body can only `read` here, and `Read` is the word of the wire
    let names = mine::P.names(); assert!(names.contains("x/peek@1 /by: looks judge.sneak"));
}

#[test] fn e07_the_lock() {
    for p in ALL { let at = format!("{}/locks/{}.lock", env!("CARGO_MANIFEST_DIR"), p.key); if std::env::var("NB_LOCK").is_ok() { std::fs::write(&at, p.release()).unwrap() } else { assert_eq!(p.release(), p.lock, "{at}: run with NB_LOCK=1 at a release") } }
    if std::env::var("NB_LOCK").is_ok() { return }
    let lock = salesforce::PLUGIN.lock; assert!(lock.starts_with("# seal ")); assert_eq!(salesforce::PLUGIN.follows(lock), Vec::<String>::new());
    // a merge loses the lines of one component: rustc sees the broken seal; if somebody seals it again, the last release sees the loss
    let less: String = jira::PLUGIN.lock.lines().filter(|l| !l.contains("/issue: ")).map(|l| format!("{l}\n")).collect(); assert!(std::panic::catch_unwind(|| whole(&less)).is_err()); assert!(std::panic::catch_unwind(|| whole(jira::PLUGIN.lock)).is_ok());
    let mut p = jira::PLUGIN; p.lock = Box::leak(less.into_boxed_str()); assert!(p.check()[0].contains("a merge has lost")); assert_eq!(p.follows(jira::PLUGIN.lock), ["the seal of contract.lock is broken", "published and lost: jira/move_issue@1 /issue: text"]);
    p.lock = ""; p.lock = Box::leak(p.release().into_boxed_str()); assert_eq!((p.check(), p.follows(jira::PLUGIN.lock)), (vec![], vec![]));
    // the fields of requests, of a wire and of a stranger, are names too (rustc: bad/m24)
    for l in ["rabbit.server@1 /(write)/channel: number"] { assert!(rabbit::PLUGIN.lock.contains(l), "{l}") }
}

#[test] fn e08_no_write_twice() {
    // one `Step` twice is E0382 (bad/m01, m02). Many: two rows with one key are refused before the first one leaves
    let log = serve("https://e8.test", |_, _| Some((200, Json::Null))); let d = disk("https://e8.test"); let e = new(&d, None);
    assert!(e.go("a", &on("x/rows", r#"{"ids":["1","2","1"]}"#)).unwrap_err().text.contains("used twice with the key `1`")); assert_eq!(log.lock().unwrap().len(), 0); assert_eq!(e.go("b", &on("x/rows", r#"{"ids":["1","2"]}"#)), Ok(State::Done(Json::Num(2))));
}

#[test] fn e09_a_value_stays_in_its_place() {
    let log = serve("https://e9.test", |h, _| Some((200, if h.method == "GET" { j(r#"{"transitions":[{"id":"31","to":{"name":"Done"}}],"result":[]}"#) } else { j(r#"{"result":{"id":"r","content":"c"}}"#) }))); let d = disk("https://e9.test"); let e = new(&d, None); let go = |id: &str, issue: &str| e.go(id, &on("jira/move_issue", &format!(r#"{{"issue":"{issue}","status":"Done"}}"#)));
    for bad in ["../../../admin/users?q=", "..", ".", "", "A-1/../../users", "..\\\\users"] { let f = go(&format!("b{bad}"), bad).unwrap_err(); assert_eq!(f.why, Why::Refused, "{bad}: {f}") } assert!(sent(&log).is_empty());          // nothing leaves
    go("c", "A-1/x?notify=false#").unwrap(); assert_eq!(sent(&log), ["GET /rest/api/3/issue/A-1%2Fx%3Fnotify%3Dfalse%23/transitions", "POST /rest/api/3/issue/A-1%2Fx%3Fnotify%3Dfalse%23/transitions"]);                                            // in the read and in the write
    log.lock().unwrap().clear(); e.go("d", &on("dns/upsert", r#"{"zone":"z","name":"a&type=MX","type":"A","content":"1.2.3.4"}"#)).unwrap(); assert_eq!(sent(&log)[0], "GET /zones/z/dns_records?type=A&name=a%26type%3DMX");
    assert!(plug_http::Path::typed("https://bank.test/x").is_err() && plug_http::Path::typed("/a/../b").is_err() && plug_http::Path::typed("//bank.test").is_err() && plug_http::Path::typed("/a?page=2").is_ok());                                          // rustc: a `format!` is no path, bad/m22
}

#[test] fn e10_one_value_at_one_address() {
    let log = serve("https://e10.test", |_, _| Some((200, Json::Null))); let d = disk("https://e10.test"); let e = new(&d, None);
    let both = |data: &str, src: &str| j(&format!(r#"{{"use":"jira/move_issue","v":1,"data":{data},"sources":[{{"kind":"use","path":"/on","id":"api"}},{src}]}}"#));
    let value = |at: &str| format!(r#"{{"kind":"value","path":"{at}","node":"n","take":"/x"}}"#);
    for (data, src) in [(r#"{"issue":"A","status":"typed"}"#, value("/status")), (r#"{"issue":"A"}"#, format!("{},{}", value("/status"), value("/status")))] { let doc = both(data, &src); let all = e.missing(&doc); println!("{all:?}"); assert!(all.iter().any(|m| m.contains("/status"))); assert_eq!(e.go("r", &doc).unwrap_err().why, Why::Wrong) }
    assert!(sent(&log).is_empty());
}

#[test] fn e11_a_lost_write_is_looked_up() {
    let doc = on("dns/upsert", r#"{"zone":"z","name":"a","type":"A","content":"1"}"#); let run = |base: &str, made: &'static str, then: &dyn Fn(&Engine) -> String| { let log = serve(base, move |h, n| match (h.method.as_str(), n) { ("GET", 1) => Some((200, j(r#"{"result":[]}"#))), ("GET", _) => Some((200, j(&format!(r#"{{"result":[{made}]}}"#)))), (_, 2) => None, _ => Some((200, j(r#"{"result":{"id":"new","content":"1"}}"#))) }); let d = disk(base); assert_eq!(new(&d, None).go("r", &doc).unwrap_err().why, Why::Unknown); (then(&new(&d, None)), count(&log, "POST")) };
    let again = |e: &Engine| match e.go("r", &doc) { Ok(State::Done(v)) => v.get("id").as_str().unwrap().to_owned(), r => { let f = r.unwrap_err(); println!("{f}"); assert_eq!(f.why, Why::Unknown); "a person".into() } };
    assert_eq!(run("https://f1.test", r#"{"id":"r1","content":"1"}"#, &again), ("r1".into(), 1));                                             // it had arrived: nobody is asked, nothing is sent
    assert_eq!(run("https://f2.test", "", &again), ("new".into(), 2));                                                                        // it had not
    assert_eq!(run("https://f3.test", r#"{"id":"r1","content":"2"}"#, &again), ("new".into(), 2));                                            // in a list, an entry that says something else is another entry
    assert_eq!(run("https://f4.test", "", &|e| { let r = e.cancel("r"); println!("{r:?}"); String::new() }).1, 1);                            // a cancel looks and never sends
    for (i, (at, out)) in [("Done", "31"), ("Open", "a person")].into_iter().enumerate() { let base = format!("https://f5{i}.test"); let log = serve(&base, move |h, _| match h.path.as_str() { "/rest/api/3/issue/A-1/transitions" if h.method == "POST" => None, "/rest/api/3/issue/A-1/transitions" => Some((200, j(r#"{"transitions":[{"id":"31","to":{"name":"Done"}}]}"#))), _ => Some((200, j(&format!(r#"{{"fields":{{"status":{{"name":"{at}"}}}}}}"#)))) }); let d = disk(&base); let doc = on("jira/move_issue", r#"{"issue":"A-1","status":"Done"}"#);
        new(&d, None).go("r", &doc).unwrap_err(); let r = new(&d, None).go("r", &doc); if i == 0 { assert_eq!(r, done(out)) } else { let f = r.unwrap_err(); println!("{f}"); assert_eq!(f.why, Why::Unknown) } assert_eq!(count(&log, "POST"), 1); }                          // 200 is not enough
    // a key that the service has forgotten by now: looked up as well
    let log = serve("https://f6.test", |h, _| if h.method == "POST" { None } else { Some((200, j(r#"{"id":7}"#))) }); let d = disk("https://f6.test"); new(&d, None).go("r", &on("x/pay", r#"{"id":"7"}"#)).unwrap_err(); d.now().clock = 90 * 86_400; assert_eq!(new(&d, None).go("r", &on("x/pay", r#"{"id":"7"}"#)), Ok(State::Done(j(r#"{"id":7}"#)))); assert_eq!(sent(&log), ["POST /pay", "GET /pay/7"]);
}

#[test] fn e12_wait_look_clean_up() {
    let doc = on("bulk/load", r#"{"csv":"a"}"#); let job = |busy: usize| { let seen = Mutex::new(0); move |h: &Hit, _| Some((200, if h.method == "GET" { let mut n = seen.lock().unwrap(); *n += 1; j(if *n <= busy { r#"{"state":"busy"}"# } else { r#"{"state":"ok"}"# }) } else { j(r#"{"id":"7"}"#) })) };
    for (i, die) in [None, Some(Die::BeforeSettle("remove")), Some(Die::AfterSettle("remove"))].into_iter().enumerate() { let base = format!("https://w{i}.test"); let log = serve(&base, job(4)); let d = disk(&base); let mut wakes = 0; let crash = die.is_some(); let mut die = die;
        let out = loop { match Engine::start(&d, all(), if wakes == 4 { die.take() } else { None }).go("r", &doc) { Ok(State::Waiting(_)) => { assert!(matches!(new(&d, None).go("r", &doc), Ok(State::Waiting(_)))); wakes += 1; d.now().clock += 30 } Err(f) if f.why == Why::Crash => {} r => break r } };
        assert_eq!((out, wakes), (done("ok"), 4)); assert_eq!((count(&log, "POST"), count(&log, "PUT"), count(&log, "GET")), (1, 1, 5)); assert!(count(&log, "DELETE") == 1 || crash && count(&log, "DELETE") == 2); }
    // a body that learns nothing new when it wakes would sleep for ever: said aloud instead
    let log = serve("https://w9.test", |_, _| Some((200, Json::Null))); let d = disk("https://w9.test"); let e = new(&d, None); let doc = on("x/stuck", "{}"); assert!(matches!(e.go("r", &doc), Ok(State::Waiting(_)))); d.now().clock += 5; let f = e.go("r", &doc).unwrap_err(); println!("{f}"); assert_eq!(count(&log, "PUT"), 1);
    // a loop that writes: turns
    let log = serve("https://w8.test", { let n = Mutex::new(0); move |h, _| Some((200, if h.method == "POST" { *n.lock().unwrap() += 1; Json::Null } else { j(if *n.lock().unwrap() < 3 { r#"{"paid":false}"# } else { r#"{"paid":true}"# }) })) }); let d = disk("https://w8.test"); let doc = on("remind/remind", r#"{"invoice":"i"}"#);
    for _ in 0..3 { assert!(matches!(new(&d, None).go("r", &doc), Ok(State::Waiting(_)))); assert!(matches!(new(&d, None).go("r", &doc), Ok(State::Waiting(_)))); d.now().clock += 86_400 } assert_eq!(new(&d, None).go("r", &doc), Ok(State::Done(Json::Num(3)))); assert_eq!(count(&log, "POST"), 3);
}

#[test] fn e13_the_macro_writes_what_a_person_could_write() {
    let by = |e: &'static [&'static [Entry]]| Plugin { key: "jira", lock: "", verbs: e, things: &[] }; const HAND: &[&[Entry]] = &[&[by_hand::ENTRY]]; const MACRO: &[&[Entry]] = &[&[verb::<jira::Jira_move_issue>()]];
    assert_eq!(by(HAND).names(), by(MACRO).names()); assert_eq!(by(HAND).names(), jira::PLUGIN.names()); let (h, m) = (by_hand::ENTRY.def, MACRO[0][0].def); assert_eq!((h.key, h.effects(), h.metadata.name, h.metadata.doc, h.metadata.version), (m.key, m.effects(), m.metadata.name, m.metadata.doc, m.metadata.version));
    let log = serve("https://e13.test", |h, _| Some((200, if h.method == "GET" { j(r#"{"transitions":[{"id":"31","to":{"name":"Done"}}]}"#) } else { Json::Null }))); let d = disk("https://e13.test"); let reg = [plug_http::PLUGIN, by(HAND)].into_iter().fold(Registry::default(), Registry::plug);
    assert_eq!(Engine::start(&d, reg, None).go("r", &on("jira/move_issue", r#"{"issue":"A-1","status":"Done"}"#)), done("31")); assert_eq!(sent(&log).len(), 2);
}

#[test] fn e14_without_an_engine() {
    use nb_sdk::{Action, AnswerAt, Bench}; let b = Bench::new(); let http = |b: &Bench| b.on::<HttpApi>(HttpClient::fake(|h| Some((200, if h.method == "GET" { j(r#"{"transitions":[{"id":"31","to":{"name":"Done"}}]}"#) } else { j(r#"{"id":"d1"}"#) }))));
    let go = |to: &str| b.run(jira::Jira_move_issue { on: http(&b), issue: "A-1".into(), status: to.into(), go: b.step("go") }.run());
    assert_eq!(go("Gone").unwrap_err().text, "A-1 cannot go to Gone now"); assert!(b.sent().is_empty()); assert_eq!(go("Done"), Ok("31".into())); assert_eq!(b.sent()[0].0, "go");
    let canary = |b: &Bench, person: AnswerAt<canary::Go>| b.run(canary::Releases_canary { on: http(b), image: "i".into(), start: b.step("start"), open: b.hold("open"), person, now: Now(0), promote: b.step("promote") }.run()).unwrap();
    let steps = |b: &Bench| b.sent().into_iter().map(|s| s.0).collect::<Vec<_>>(); let b = Bench::new(); assert!(!matches!(canary(&b, b.person(None, false)), Asks::Done(_))); assert_eq!(steps(&b), ["start"]);
    let b = Bench::new(); assert!(matches!(canary(&b, b.person(Some(canary::Go::read(&j(r#"{"promote":true}"#)).unwrap()), false)), Asks::Done(s) if s == "promoted")); assert_eq!(steps(&b), ["start", "promote"]);
}

/// Judge 2's broker: the tag of a message means something only on the channel that gave it.
#[test] fn rabbit_acks_after_the_runs_are_stored() {
    let more = |h: &str, l: &[&str]| amqp::broker(h, |b| b.ready.extend(l.iter().map(|i| amqp::Message { id: (*i).into(), body: String::new() }))); let set = |h: &str| { let d = Disk::default(); put(&d, "b", r#"{"use":"core.basic","v":1,"data":{"user":"u","password":"p"}}"#); put(&d, "api", &format!(r#"{{"use":"rabbit.server","v":1,"data":{{"host":"{h}"}},"sources":[{{"kind":"use","path":"/login","id":"b"}}]}}"#)); d };
    let doc = on("rabbit/on_message", r#"{"queue":"o","batch":2}"#); let d = set("a.mq"); more("a.mq", &["m1", "m2", "m3"]); let one = new(&d, None); assert_eq!((one.poll("t", &doc), one.poll("t", &doc), one.poll("t", &doc)), (Ok(2), Ok(1), Ok(0))); drop(one);
    more("a.mq", &["m4", "m5"]); let two = new(&d, Some(Die::BeforeAck)); assert_eq!(two.poll("t", &doc).unwrap_err().why, Why::Crash); drop(two); more("a.mq", &["m6"]); let three = new(&d, None); let n: usize = (0..3).map(|_| three.poll("t", &doc).unwrap()).sum(); assert_eq!((n, left(&d).1), (1, 6));
    amqp::broker("a.mq", |b| b.lose = true); more("a.mq", &["m7"]); while left(&d).1 < 7 { let _ = three.poll("t", &doc); } for _ in 0..3 { let _ = three.poll("t", &doc); } assert_eq!(left(&d).1, 7); amqp::broker("a.mq", |b| { println!("{:?}", b.acked); assert_eq!((b.ready.len(), b.unacked.len()), (0, 0)) });
    let d = set("b.mq"); more("b.mq", &["m8"]); let four = new(&d, Some(Die::BeforeCommit)); assert_eq!(four.poll("t", &doc).unwrap_err().why, Why::Crash); drop(four); let five = new(&d, None); let _ = (five.poll("t", &doc), five.poll("t", &doc)); assert_eq!(left(&d).1, 1); amqp::broker("b.mq", |b| assert_eq!((b.ready.len(), b.unacked.len()), (0, 0)));
}
