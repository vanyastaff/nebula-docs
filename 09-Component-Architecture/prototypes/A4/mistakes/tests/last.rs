//! The final: B's stored form in A's crate, the strangers, the grafts of both judges, and the kinds that were on paper. Documents are written here as they are stored.
use nb_core::{Json, Letter, Plugin, Why, hex, hmac};
use nb_engine::*;
use plug_far::fake as far;
use plug_http::{Hit, fake};
use std::sync::{Arc, Mutex};

fn j(s: &str) -> Json { Json::parse(s).unwrap() }
fn all() -> Registry { [plug_http::PLUGIN, plug_github::PLUGIN, plug_triage::PLUGIN, plug_more::PLUGIN, plug_far::PLUGIN, plug_gcal::PLUGIN, plug_strange::PLUGIN, Plugin { key: "t", lock: "", verbs: &[mine::ON, mine::FREE], things: &[] }].into_iter().fold(Registry::default(), Registry::plug) }
type Log = Arc<Mutex<Vec<Hit>>>;
fn serve(base: &str, f: impl Fn(&Hit, usize) -> Option<(u32, Json)> + Send + Sync + 'static) -> Log { let log = Log::default(); let l = log.clone();
    fake::serve(base, move |h| { let n = { let mut l = l.lock().unwrap(); l.push(h.clone()); l.len() }; f(h, n) }); log }
fn sent(l: &Log) -> Vec<String> { l.lock().unwrap().iter().map(|h| format!("{} {}", h.method, h.path)).collect() }
fn disk(things: &[(&str, &str)]) -> Disk { let d = Disk::default(); for (id, r) in things { d.now().things.insert((*id).into(), j(r)); } d }
fn api(base: &str) -> String { format!(r#"{{"use":"http.api","v":2,"data":{{"base_url":"{base}","sign_in":{{"public":{{}}}}}}}}"#) }
fn on(verb: &str, id: &str, data: &str) -> Json { j(&format!(r#"{{"use":"{verb}","v":1,"data":{data},"sources":[{{"kind":"use","path":"/on","id":"{id}"}}]}}"#)) }
fn new(d: &Disk) -> Engine { Engine::start(d, all(), None) }
fn text(s: &str) -> Json { Json::text(s) }

mod mine {
    use nb_sdk::*; use plug_http::{BasicAuth, HttpApi, HttpWrite, delete, path, post};
    #[derive(Form)] pub struct Receipt { id: String }
    #[derive(Form)] pub struct Run { id: u64 } impl Ends for Run { type On = HttpApi; fn end(&self) -> HttpWrite { delete(path!("/runs/{self.id}")) } }
    impl Job for Run { type Gives = (); async fn check(&self, _: &On<HttpApi>) -> Result<Progress<()>> { Ok(Progress::Going { again_in: 5 }) } }
    #[derive(Form)] pub struct Verdict { ok: bool }
    #[verbs] impl Mine for On<HttpApi> {
        #[verb("pay", "Pay")] async fn pay(&self, cents: u64, pay: Step<Once>) -> Result<Receipt> { self.send(pay, post("/pay").json(cents.write()).once_in("K")).await?.json() }
        #[verb("run", "Run")] async fn run(&self, start: Step<Once>) -> Result<Ticket<Run>> { let r = self.send(start, post("/runs").once_in("K")).await?.json()?; Ok(self.ticket(r)) }
        #[verb("two", "Two writes")] async fn two(&self, a: Step<Once>, b: Step<Once>) -> Result<()> { self.send(a, post("/a").once_in("K")).await?; self.send(b, post("/b").once_in("K")).await.map(drop) }
        #[verb("user", "Add a user")] async fn user(&self, login: On<BasicAuth>, add: Step<Write>) -> Result<String> { let a = self.send(add, post("/users").json(Json::map([("password", login.name("password"))])).secret_answer("/token")).await?; Ok(format!("{:?}", a.body.get("token"))) }
        #[verb("ask", "Ask, then act")] async fn ask(&self, tell: Step<Again>, person: AnswerAt<Verdict>, act: Step<Write>) -> Result<Asks<Verdict, String>> {
            if person.late() { return Ok(Asks::Done("nobody answered".into())) }
            let Some(ok) = person.said().map(|v| v.ok) else { self.send(tell, post("/tell").json(Json::text(person.url()))).await?; return Ok(person.wait_until(100)) };
            if ok { self.send(act, post("/act")).await?; } Ok(Asks::Done(if ok { "done" } else { "no" }.into())) }
        #[verb("story", "Story")] async fn story(&self, tell: Step<Again>) -> Result<String> { self.send(tell, post("/story").events("/delta")).await?.body.get("text").as_str().map(str::to_owned).ok_or(Fault::wrong("?")) }
    }
    /// A rule between a connection and a field.
    #[verb("copy", "Copy")] pub fn copy(#[when(via)] #[must(via)] host_key: Option<String>, via: Option<On<HttpApi>>, mode: String, #[must(mode = "slow")] pause: Option<u32>) -> Result<()> { let _ = (host_key, via, mode, pause); Ok(()) }
    pub struct Legacy;
    pub static RUNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    #[derive(Form)] pub struct In { text: String, #[name = "times"] n: Option<u32> }
    impl OldAction for Legacy { const KEY: &'static str = "legacy"; const METADATA: Metadata = Metadata::new("Legacy", ""); type Input = In; type Output = String; const REPEATS: bool = false;
        const SLOTS: &'static [Named] = &[Named { name: "http", spec: <On<HttpApi> as Arg<_>>::SPEC, brings: None, options: None, doc: "", show: &[], rules: &[] }];
        fn run(i: In, mut cx: OldCx) -> BoxFut<'static, Result<OldResult<String>>> { Box::pin(async move { let on = cx.slot::<HttpApi>("http")?; RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst); Ok(OldResult::Branch("main", format!("{} {} {}", on.id(), i.text, i.n.unwrap_or(1)))) }) } }
    pub const ON: &[Entry] = <On<HttpApi> as Mine>::VERBS; pub const FREE: &[Entry] = &[verb::<copy>(), offer_old::<Legacy>()];
}

// ═══ 1. the stored form ════════════════════════════════════════════════════════════════════════
/// Puts an unknown key into every object of a document, one at a time, wherever a person or a program can write.
fn spoil(j: &Json, out: &mut Vec<Json>, put: &dyn Fn(Json) -> Json, any: bool) { match j { Json::Map(m) => { if !any { let mut n = m.clone(); n.insert("aprove".into(), text("x")); out.push(put(Json::Map(n))) }
        for (k, v) in m { let (k, m) = (k.clone(), m.clone()); spoil(v, out, &move |x| { let mut m = m.clone(); m.insert(k.clone(), x); put(Json::Map(m)) }, any) } }
    Json::List(l) => for (i, v) in l.iter().enumerate() { let l = l.clone(); spoil(v, out, &move |x| { let mut l = l.clone(); l[i] = x; put(Json::List(l)) }, any) }, _ => {} } }
fn documents() -> (Disk, Vec<Json>) {
    let d = disk(&[("b", r#"{"use":"core.basic","v":1,"data":{"user":"u","password":"p"}}"#), ("r_eu", r#"{"use":"postgres.database","v":1,"data":{"host":"eu","database":"d"},"sources":[{"kind":"use","path":"/login","id":"b"}]}"#), ("api", &api("https://docs.test")),
        ("k", r#"{"use":"core.api_key","v":1,"data":{"key":"K"}}"#), ("cal", r#"{"use":"google.calendar","v":1,"data":{},"sources":[{"kind":"use","path":"/account","id":"b"}]}"#)]);
    let docs = [r#"{"use":"http.api","v":2,"data":{"base_url":"https://x.y","sign_in":{"key":{"header":"X-Acme"}}},"sources":[{"kind":"use","path":"/sign_in/key/by","id":"k"}]}"#,
        r#"{"use":"more/load","v":1,"data":{"rows":[],"into":{"table":{"table":"orders"}}},"sources":[{"kind":"use","path":"/into/table/db","id":"r_eu"}]}"#,
        r#"{"use":"more/spread","v":2,"data":{"table":"t","rows":[{"id":1,"text":"a","to":"eu"}]},"sources":[{"kind":"among","path":"/dbs","rows":[{"name":"eu","id":"r_eu"}]}]}"#,
        r#"{"use":"more/agent","v":1,"data":{"goal":"g","max_turns":3},"sources":[{"kind":"call","path":"/model","call":{"use":"more/chat","v":1,"data":{"model":"m"},"sources":[{"kind":"use","path":"/on","id":"ai"},{"kind":"hole","path":"/talk","hole":"talk"},{"kind":"hole","path":"/tools","hole":"tools"}]}},
            {"kind":"calls","path":"/tools","rows":[{"name":"rm","approve":"role:ops","about":"Deletes a series","call":{"use":"gcal/delete_series","v":1,"data":{"calendar":"work"},"sources":[{"kind":"use","path":"/on","id":"cal"},{"kind":"hole","path":"/series","hole":"series"}]}}]}]}"#].map(j).to_vec();
    d.now().things.insert("ai".into(), j(r#"{"use":"openai.account","v":1,"data":{},"sources":[{"kind":"use","path":"/login","id":"b"}]}"#)); (d, docs)
}
#[test] fn an_unknown_key_is_refused_wherever_it_stands() {
    let (d, docs) = documents(); let e = new(&d); let mut tried = 0;
    for doc in &docs { assert_eq!(e.missing(doc), Vec::<String>::new()); let mut bad = vec![]; spoil(doc, &mut bad, &|x| x, false); tried += bad.len(); for b in &bad { assert!(e.missing(b).iter().any(|m| m.contains("aprove")), "accepted: {b}") } }
    println!("{tried} places for a misspelt key in {} documents, all refused", docs.len()); assert!(tried > 25);
}
#[test] fn mistakes_of_a_machine() {
    let (d, docs) = documents(); let e = new(&d); let agent = docs[3].to_string(); let bad = |from: &str, to: &str| { assert!(agent.contains(from), "{from}"); e.missing(&j(&agent.replace(from, to))) };
    let got = [ // the thirteen of the people attack; three of them are not refused, see below
        ("misspelt field in a row", e.missing(&j(&docs[2].to_string().replace("\"text\"", "\"txt\"")))), ("hole below a text", bad("\"path\":\"/series\"", "\"path\":\"/series/id\"")),
        ("aprove", bad("\"approve\"", "\"aprove\"")), ("trigger as a tool", bad("gcal/delete_series", "gcal/changed_event")), ("webhook as a tool", bad("gcal/delete_series", "gcal/on_change")),
        ("wrong connection", bad("\"cal\"", "\"r_eu\"")), ("forgotten field", bad("{\"calendar\":\"work\"}", "{}")), ("hole at no field", bad("\"path\":\"/series\"", "\"path\":\"/serie\"")), ("number", bad("\"max_turns\":3", "\"max_turns\":\"3\"")), ("id in data", e.missing(&j(&docs[1].to_string().replace("{\"table\":\"orders\"}", "{\"db\":\"r_eu\",\"table\":\"orders\"}"))))];
    for (what, m) in &got { println!("{what}: {}", m.join(" | ")); assert!(!m.is_empty(), "{what}") }
    for t in ["gcal/changed_event", "gcal/on_change", "more/transaction"] { assert!(bad("gcal/delete_series", t).iter().any(|m| m.contains("is no call that ends")), "{t}"); }
    // Still accepted: an id where a name belongs (refused in the run), a question as a tool (it works), a writing tool without `approve` (the card shows its steps, a policy may ask).
    assert!(e.missing(&j(&docs[2].to_string().replace("\"to\":\"eu\"", "\"to\":\"r_eu\""))).is_empty());
}
#[test] fn a_rule_between_a_connection_and_a_field() {
    let d = disk(&[("api", &api("https://rule.test"))]); let e = new(&d); let doc = |data: &str, via: bool| e.missing(&j(&format!(r#"{{"use":"t/copy","v":1,"data":{data},"sources":[{}]}}"#, if via { r#"{"kind":"use","path":"/via","id":"api"}"# } else { "" })));
    assert_eq!(doc(r#"{"mode":"fast"}"#, false), Vec::<String>::new()); assert_eq!(doc(r#"{"mode":"fast","host_key":"k"}"#, true), Vec::<String>::new());
    assert_eq!(doc(r#"{"mode":"fast","host_key":"k"}"#, false), ["/host_key: has no use without `via`"]); assert_eq!(doc(r#"{"mode":"slow"}"#, true), ["/host_key: is needed together with `via`", "/pause: is needed together with `mode` = `slow`"]);
}

// ═══ 2. names that live ten years ══════════════════════════════════════════════════════════════
mod years { use nb_sdk::*; use plug_http::HttpApi;
    #[derive(Form, Clone)] pub struct Mark { sync: String, quiet: bool } #[derive(Form)] pub struct Ev { id: String } impl Event for Ev { fn once(&self) -> String { self.id.clone() } }
    pub mod v1 { use super::*; #[verbs] impl Old for On<HttpApi> { #[verb("news", "News")] async fn news(&self, label: String, since: Since<String>) -> Result<Feed<Ev, String>> { let m = since.mark().cloned().unwrap_or("0".into()); Ok(since.feed(vec![Ev { id: format!("{label}{m}") }], "s7".into())) } }
        #[verb("join", "Join")] pub fn join(db: On<HttpApi>) -> Result<()> { let _ = db; Ok(()) } }
    pub mod renamed { use super::*; #[verbs] impl Ren for On<HttpApi> { #[verb("news", "News")] async fn news(&self, tag: String, since: Since<String>) -> Result<Feed<Ev, String>> { let _ = tag; Ok(since.feed(vec![], "s7".into())) } } }
    pub mod v3 { use super::*;
        fn from() -> Upgrades { Upgrades::none().from(1).moved("/label", "/tag").kept("", "/sync").from(2).set("/limit", Json::Num(5)).kept_set("/quiet", Json::Bool(false)) }
        fn wrong() -> Upgrades { Upgrades::none().from(1).moved("/lable", "/tag") }
        fn two() -> Upgrades { Upgrades::none().from(1).moved("/db", "/reader").copied("/reader", "/writer") }
        #[verbs] impl New for On<HttpApi> { #[verb("latest", "Latest", version = 3, upgrades = from, was = ["y/news"])] async fn latest(&self, tag: String, limit: u32, since: Since<Mark>) -> Result<Feed<Ev, Mark>> { let m = since.mark().cloned().ok_or(Fault::wrong("lost"))?; Ok(since.feed(vec![Ev { id: format!("{tag}{limit}{}{}", m.sync, m.quiet) }], m)) } }
        #[verbs] impl Bad for On<HttpApi> { #[verb("news", "News", version = 2, upgrades = wrong)] async fn news(&self, tag: String, since: Since<Mark>) -> Result<Feed<Ev, Mark>> { let m = since.mark().cloned().ok_or(Fault::wrong("lost"))?; let _ = tag; Ok(since.feed(vec![], m)) } }
        #[verb("join", "Join", version = 2, upgrades = two)] pub fn join(reader: On<HttpApi>, writer: On<HttpApi>) -> Result<String> { Ok(format!("{} {}", reader.id(), writer.id())) } }
    pub const OLD: &[&[Entry]] = &[<On<HttpApi> as v1::Old>::VERBS, &[verb::<v1::join>()]]; pub const NEW: &[&[Entry]] = &[<On<HttpApi> as v3::New>::VERBS, &[verb::<v3::join>()]]; pub const BAD: &[&[Entry]] = &[<On<HttpApi> as v3::Bad>::VERBS]; pub const REN: &[&[Entry]] = &[<On<HttpApi> as renamed::Ren>::VERBS];
}
const YEARS: &str = "y/news@1 /on: on http.api\ny/news@1 /label: text\ny/news@1 /since: left\ny/news@1 /since: text?\ny/news@1 =: object\ny/news@1 =/id: text\ny/join@1 /db: on http.api\ny/join@1 =: object\n";
fn y(verbs: &'static [&'static [nb_core::Entry]]) -> Plugin { Plugin { key: "y", lock: YEARS, verbs, things: &[] } }
#[test] fn a_name_lives_in_the_lock_and_not_in_the_signature() {
    assert_eq!(y(years::OLD).names(), YEARS);
    // what rustc says through `plugin!` (compile error in mistakes/errors/m18): the same function, called here
    let said = std::panic::catch_unwind(|| nb_core::locked_verbs("y", years::REN[0], YEARS, 0)).unwrap_err(); let said = said.downcast_ref::<String>().cloned().or(said.downcast_ref::<&str>().map(|s| s.to_string())).unwrap(); println!("{said}");
    assert!(said.contains("y/news@1 /label: text")); nb_core::locked_verbs("y", years::OLD[0], YEARS, 0);
    let less = YEARS.replace("y/news@1 /label: text\n", ""); assert!(std::panic::catch_unwind(|| nb_core::locked_verbs("y", years::OLD[0], &less, 0)).is_err());                   // a new field that must be filled is no small change ..
    nb_core::locked_verbs("http", plug_http::PLUGIN.verbs[0], "http/get@1 /on: on http.api\nhttp/get@1 /path: text\nhttp/get@1 =: object\nhttp/get@1 =/body: any\n", 0);                    // .. one more output is
    // admission: a wrong old name in an upgrade is found without any document of a user, and a vanished component too
    let l = Registry::default().try_plug(y(years::BAD)).map(drop).unwrap_err(); println!("{l:#?}");
    assert_eq!(l, ["`y/join` was published and is gone; say `was = [\"y/join\"]` on what it is called now", "`y/news`: the upgrade from 1 speaks of /lable, which version 1 never had", "`y/news`: /label (text) of version 1 goes nowhere"]);
    assert!(Registry::default().try_plug(y(years::NEW)).is_ok());
    for p in [plug_http::PLUGIN, plug_gcal::PLUGIN, plug_strange::PLUGIN, plug_more::PLUGIN, plug_github::PLUGIN, plug_far::PLUGIN, plug_triage::PLUGIN] { let dir = match p.key { "github" | "http" | "triage" | "more" | "far" | "gcal" | "strange" => p.key, _ => unreachable!() }; let at = format!("{}/../{dir}/contract.lock", env!("CARGO_MANIFEST_DIR"));
        if std::env::var("NB_LOCK").is_ok() { std::fs::write(&at, p.release()).unwrap() } else { for l in p.names().lines() { assert!(p.lock.lines().any(|x| x == l), "{at}: `{l}` is new; run with NB_LOCK=1 at a release") } } }
}
#[test] fn three_versions_later_under_another_name() {
    serve("https://years.test", |_, _| Some((200, Json::Null))); let d = disk(&[("api", &api("https://years.test"))]); let old = |v: &'static [&'static [nb_core::Entry]]| Engine::start(&d, Registry::default().plug(plug_http::PLUGIN).plug(y(v)), None);
    let doc = on("y/news", "api", r#"{"label":"L"}"#); assert_eq!(old(years::OLD).poll("wf/t", &doc), Ok(1));                        // rests: a text as cursor, a filled document of version 1
    let e = old(years::NEW); println!("{:?}", e.arrive()); assert_eq!(e.poll("wf/t", &doc), Ok(1)); assert!(d.now().starts.contains_key("wf/t:L5s7false"), "{:?}", d.now().starts.keys());      // two upgrades, the cursor became a record, the component has another key
    let (up, say) = e.upgrade(&doc).unwrap(); assert_eq!((up.get("use"), up.get("v"), up.at("/data/tag"), up.at("/data/limit")), (&text("y/latest"), &Json::Num(3), &text("L"), &Json::Num(5))); assert!(say.contains(&"\"y/news\" is called y/latest now".to_string()));
    let v1 = j(r#"{"use":"y/join","v":1,"data":{},"sources":[{"kind":"use","path":"/db","id":"api"}]}"#); let (v2, say) = e.upgrade(&v1).unwrap(); println!("{v2} {say:?}"); assert_eq!((e.missing(&v2), e.go("r/j", &v2)), (vec![], Ok(State::Done(text("api api")))));     // one connection became two
}

// ═══ 3. what three strangers do ════════════════════════════════════════════════════════════════
#[test] fn strangers_wait_for_nobody() {
    // an operation on somebody else's bucket; the first answer is lost, the user has one connection and not two
    far::store("shop", |s| { s.objects.insert("a".into(), 9); s.lose = true });
    let d = disk(&[("keys", r#"{"use":"aws.access_key","v":1,"data":{"id":"AK","secret":"s"}}"#), ("s3", r#"{"use":"s3.bucket","v":1,"data":{"region":"eu","bucket":"shop"},"sources":[{"kind":"use","path":"/login","id":"keys"}]}"#), ("api", &api("https://bank.test"))]); let e = new(&d);
    let copy = on("strange/copy", "s3", r#"{"from":"a","to":"b"}"#); assert_eq!((e.missing(&copy), e.go("r/c", &copy).unwrap_err().why, e.go("r/c", &copy)), (vec![], Why::Unknown, Ok(State::Done(Json::Num(9))))); assert_eq!(far::store("shop", |s| s.log.clone()), ["copy a b by AK", "copy a b by AK"]);
    // the catalog knows it without an instance
    let card = all().verb(&copy).unwrap().def; assert_eq!(card.inputs.iter().find_map(|a| a.brings).unwrap().key, "strange.copy_object");
    // a login that signs the whole request, on `http.api` of the first-party plugin
    let sig = serve("https://sig.test", |_, _| Some((200, Json::Null))); for (id, r) in [("sk", r#"{"use":"strange.signer","v":1,"data":{"key":"K"}}"#), ("sapi", r#"{"use":"http.api","v":2,"data":{"base_url":"https://sig.test","sign_in":{"signed":{}}},"sources":[{"kind":"use","path":"/sign_in/signed/by","id":"sk"}]}"#)] { d.now().things.insert(id.into(), j(r)); }
    e.go("r/sig", &on("http/post", "sapi", r#"{"path":"/x","body":{"a":1}}"#)).unwrap(); let want = hex(&hmac(b"K", format!("POST\n/x\n{}", hex(&nb_core::sha256(br#"{"a":1}"#))).as_bytes())); assert_eq!(sig.lock().unwrap()[0].headers, [("Authorization".to_string(), format!("SIG {want}"))]);
    // a key in path and body, and lines as an answer
    let log = serve("https://bank.test", |h, n| match (h.path.as_str(), n) { ("/tell", _) => Some((200, j(r#"{"lines":[{"w":"Once "},{"w":"upon"}]}"#))), (_, 1) => None, _ => Some((200, text("ok"))) });
    let pay = on("strange/transfer", "api", r#"{"cents":5,"to":"ann"}"#); let _ = e.go("r/p", &pay); assert_eq!(new(&d).go("r/p", &pay), Ok(State::Done(text("ok")))); { let l = log.lock().unwrap(); assert_eq!(l[0], l[1]); assert_eq!(l[0].path, format!("/transfers/{}", l[0].body.get("nonce").as_str().unwrap())); }
    assert_eq!(e.go("r/t", &on("strange/tell", "api", r#"{"about":"x"}"#)), Ok(State::Done(j(r#"{"text":"Once upon","words":2}"#)))); assert_eq!(d.now().shown.len(), 2);
}
fn calendar(f: impl Fn(&Hit, usize) -> Option<(u32, Json)> + Send + Sync + 'static) -> (Disk, Log, std::sync::MutexGuard<'static, ()>) { static ONE: Mutex<()> = Mutex::new(()); let g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let log = serve("https://www.googleapis.com/calendar/v3", f); (disk(&[("acc", r#"{"use":"core.bearer","v":1,"data":{"token":"T"}}"#), ("cal", r#"{"use":"google.calendar","v":1,"data":{},"sources":[{"kind":"use","path":"/account","id":"acc"}]}"#)]), log, g) }
#[test] fn google_with_a_key_in_the_body_and_fields_nobody_listed() {
    let ev = r#"{"kind":"calendar#event","etag":"x","id":"e1","updated":"1","start":"a","end":"b"}"#; let (d, log, _g) = calendar(move |_, n| if n == 1 { None } else { Some((200, j(ev))) });
    let c = on("gcal/create_event", "cal", r#"{"calendar":"work","summary":"s","start":"a","end":"b"}"#); assert_eq!(new(&d).go("r/e", &c).unwrap_err().why, Why::Unknown); assert!(new(&d).go("r/e", &c).is_ok());
    let l = log.lock().unwrap(); let id = l[0].body.get("id").as_str().unwrap().to_owned(); assert_eq!((l.len(), &l[0].body), (2, &l[1].body)); assert!(id.len() == 51 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'v').contains(&b)), "{id}");
}
#[test] fn a_channel_is_proved_renewed_and_ended() {
    let (d, log, _g) = calendar(|h, n| Some((200, if h.path.ends_with("/watch") { j(&format!(r#"{{"kind":"api#channel","resourceId":"res{n}","expiration":{}}}"#, 604_800_000 * (n as i64))) } else { Json::Null }))); let e = new(&d);
    let w = on("gcal/on_change", "cal", r#"{"calendar":"work"}"#); e.on("wf/w", &w).unwrap(); let token = |i: usize| log.lock().unwrap()[i].body.get("token").as_str().unwrap_or("").to_owned();
    let letter = |t: &str, n: &str| Letter { headers: vec![("x-goog-channel-token".into(), t.into()), ("X-Goog-Message-Number".into(), n.into())], body: vec![] };
    assert_eq!((e.letter("wf/w", &letter("forged", "1")).unwrap_err().why, e.letter("wf/w", &letter(&token(0), "1"))), (Why::Refused, Ok(1)));
    assert_eq!(e.renew(), Ok(vec![])); d.now().clock = 6 * 86_400; assert_eq!(new(&d).renew(), Ok(vec!["wf/w".to_string()]));               // a day before the seven are over: the new one first, then the old one goes
    assert_eq!(sent(&log), ["POST /calendars/work/events/watch", "POST /calendars/work/events/watch", "POST /channels/stop"]); { let l = log.lock().unwrap(); assert_ne!(l[0].body.get("id"), l[1].body.get("id")); assert_eq!(l[2].body.get("resourceId"), &text("res1")); }
    assert_eq!((e.letter("wf/w", &letter(&token(1), "1")), e.letter("wf/w", &letter(&token(0), "2")).is_err()), (Ok(1), true));
    e.on("wf/w", &on("gcal/on_change", "cal", r#"{"calendar":"home"}"#)).unwrap(); assert_eq!(sent(&log)[3..], ["POST /calendars/home/events/watch".to_string(), "POST /channels/stop".into()]);     // edited while it is on
    e.off("wf/w").unwrap(); assert_eq!((sent(&log).len(), d.now().book.len()), (6, 0));
}
#[test] fn a_poll_notices_an_edit_and_an_expired_cursor() {
    let (d, log, _g) = calendar(|h, _| Some(if h.path.contains("syncToken=old") { (410, text("fullSyncRequired")) } else { (200, j(r#"{"items":[{"id":"1","updated":"2","start":"a","end":"b","etag":"z"}],"nextSyncToken":"old","timeZone":"UTC"}"#)) })); let e = new(&d);
    let t = |c: &str| on("gcal/changed_event", "cal", &format!(r#"{{"calendar":"{c}"}}"#)); assert_eq!((e.poll("wf/p", &t("work")), e.poll("wf/p", &t("work")), e.poll("wf/p", &t("work"))), (Ok(0), Ok(0), Ok(1)));      // learns; 410, so it reads everything again; the event
    assert_eq!(e.poll("wf/p", &t("home")), Ok(0)); let l = sent(&log); assert_eq!(l.last().unwrap(), "GET /calendars/home/events");                                                                        // the old cursor does not go to the new calendar
}

// ═══ 4. after a lost answer ════════════════════════════════════════════════════════════════════
#[test] fn a_refused_repeat_stays_open_until_a_person_decides() {
    let log = serve("https://rep.test", |_, n| match n { 1 => None, 2 => Some((401, text("bad key"))), 3 => Some((429, Json::Null)), _ => Some((200, j(r#"{"id":"r1"}"#))) }); let d = disk(&[("api", &api("https://rep.test"))]); let p = on("t/pay", "api", r#"{"cents":5}"#);
    let go = || new(&d).go("r/p", &p).map_err(|f| f.why); assert_eq!([go(), go(), go()], [Err(Why::Unknown), Err(Why::Unknown), Err(Why::Unknown)]);          // the repeat got 401, then 429: the first may have happened
    assert_eq!(d.now().rows.values().next().unwrap().1, RowState::Maybe); assert!(go().is_ok()); assert_eq!(log.lock().unwrap().len(), 4);                      // with the right key again it goes on by itself
    // a first refusal is one; a person may take it back
    let log = serve("https://rep2.test", |_, n| Some(if n == 1 { (402, text("limit")) } else { (200, j(r#"{"id":"r1"}"#)) })); let d = disk(&[("api", &api("https://rep2.test"))]); let e = new(&d);
    assert_eq!(e.go("r/p", &p).unwrap_err().why, Why::Refused); assert!(e.go("r/p", &p).is_err()); assert_eq!((e.decide("r/p", "pay", Decide::Again), e.go("r/p", &p).is_ok(), e.decide("r/p", "pay", Decide::Again), log.lock().unwrap().len()), (true, true, false, 2));
    // open for ever, and the person has looked: it happened
    serve("https://rep3.test", |_, _| None); let d = disk(&[("api", &api("https://rep3.test"))]); let e = new(&d); let _ = e.go("r/p", &p); assert!(e.decide("r/p", "pay", Decide::Happened(j(r#"{"status":200,"body":{"id":"seen"}}"#)))); assert_eq!(e.go("r/p", &p), Ok(State::Done(j(r#"{"id":"seen"}"#))));
}
#[test] fn an_open_write_stays_where_it_was_sent() {
    let (a, b) = (serve("https://one.rep.test", |_, _| None), serve("https://two.rep.test", |_, _| Some((200, j(r#"{"id":"r"}"#))))); let p = on("t/pay", "api", r#"{"cents":5}"#);
    let d = disk(&[("api", &api("https://one.rep.test"))]); let _ = new(&d).go("r/p", &p); d.now().things.insert("api".into(), j(&api("https://two.rep.test"))); let f = new(&d).go("r/p", &p).unwrap_err(); println!("{f}");
    assert_eq!((f.why, a.lock().unwrap().len(), b.lock().unwrap().len()), (Why::Unknown, 1, 0));
    // only the timeout and the header name were edited: the same place, so nobody is woken
    let d = disk(&[("k", r#"{"use":"core.api_key","v":1,"data":{"key":"K"}}"#), ("api", r#"{"use":"http.api","v":2,"data":{"base_url":"https://one.rep.test","sign_in":{"key":{"header":"A"}}},"sources":[{"kind":"use","path":"/sign_in/key/by","id":"k"}]}"#)]); let _ = new(&d).go("r/q", &p);
    d.now().things.get_mut("api").unwrap().put("/data/sign_in/key/header", text("B")); let _ = new(&d).go("r/q", &p); assert_eq!(a.lock().unwrap().len(), 3);
    d.now().things.get_mut("k").unwrap().put("/rev", Json::Num(2)); assert!(new(&d).go("r/q", &p).unwrap_err().text.contains("a person decides")); assert_eq!(a.lock().unwrap().len(), 3);           // "this is another account", said by whoever rotated
    // and after 24 hours the service has forgotten the key
    let d = disk(&[("api", &api("https://one.rep.test"))]); let _ = new(&d).go("r/w", &p); d.now().clock = 86_401; let f = new(&d).go("r/w", &p).unwrap_err(); assert!(f.text.contains("forgotten"), "{f}"); assert_eq!(a.lock().unwrap().len(), 4);
}
#[test] fn a_refused_end_keeps_the_job_in_the_book() {
    let log = serve("https://kill.test", |h, n| Some(if h.method == "DELETE" { if n == 2 { (403, text("not now")) } else { (404, Json::Null) } } else { (200, j(r#"{"id":7}"#)) })); let d = disk(&[("api", &api("https://kill.test"))]); let e = new(&d); e.go("r/j", &on("t/run", "api", "{}")).unwrap();
    let f = e.cancel("r/j").unwrap_err(); println!("{f}"); assert!(f.text.contains("still open")); assert_eq!(d.now().book.len(), 1); assert!(new(&d).cancel("r/j").is_ok()); assert_eq!((d.now().book.len(), log.lock().unwrap().len()), (0, 3));              // 404: it is gone, which is what we wanted
}
fn agent(tool: &str, d: &Disk, name: &'static str) -> Json { d.now().things.insert("tok".into(), j(r#"{"use":"core.bearer","v":1,"data":{"token":"x"}}"#)); d.now().things.insert("llm".into(), j(r#"{"use":"openai.account","v":1,"data":{},"sources":[{"kind":"use","path":"/login","id":"tok"}]}"#)); let _ = name;
    j(&format!(r#"{{"use":"more/agent","v":1,"data":{{"goal":"pay","max_turns":4}},"sources":[{{"kind":"call","path":"/model","call":{{"use":"more/chat","v":1,"data":{{"model":"m"}},"sources":[{{"kind":"use","path":"/on","id":"llm"}},{{"kind":"hole","path":"/talk","hole":"talk"}},{{"kind":"hole","path":"/tools","hole":"tools"}}]}}}},{{"kind":"calls","path":"/tools","rows":[{tool}]}}]}}"#)) }
#[test] fn an_agent_pays_once_when_the_answer_cannot_be_read_and_the_person_sees_the_address() {
    serve("https://api.openai.com", |h, _| { let talk = h.body.get("input").items().len(); Some((200, if talk > 2 { j(r#"{"text":"done","wishes":[]}"#) } else { j(r#"{"text":"","wishes":[{"id":"1","tool":"pay","input":{"cents":5}}]}"#) })) });
    let tool = r#"{"name":"pay","call":{"use":"t/pay","v":1,"data":{},"sources":[{"kind":"use","path":"/on","id":"api"},{"kind":"hole","path":"/cents","hole":"cents"}]}}"#;
    let log = serve("https://unread.test", |_, _| Some((200, j(r#"{"charge":"ch_1"}"#)))); let d = disk(&[("api", &api("https://unread.test"))]); let a = agent(tool, &d, "");
    let (x, y) = (new(&d).go("r/a", &a).unwrap_err(), new(&d).go("r/a", &a).unwrap_err()); println!("{x}"); assert_eq!((x.why, y.why, log.lock().unwrap().len()), (Why::Held, Why::Held, 1));                 // 6 in A2, 2 in B2, 1 in E2
    // a failure after a finished write names it, for the model too
    serve("https://did.test", |h, _| Some(if h.path == "/a" { (200, Json::Null) } else { (400, text("no")) })); let d = disk(&[("api", &api("https://did.test"))]); let e = new(&d); let f = e.go("r/two", &on("t/two", "api", "{}")).unwrap_err(); assert_eq!((f.text.as_str(), e.did("r/two")), ("400 \"no\"; already done: a", vec!["a".to_string()]));
    // the yes is for the call and for the place it goes to
    let (one, two) = (serve("https://yes1.test", |_, _| Some((200, j(r#"{"id":"r"}"#)))), serve("https://yes2.test", |_, _| Some((200, j(r#"{"id":"r"}"#))))); let d = disk(&[("api", &api("https://yes1.test"))]); let a = agent(&tool.replace(r#""name":"pay","#, r#""name":"pay","approve":"role:ops","#), &d, ""); let e = new(&d);
    let State::Waiting(w) = e.go("r/y", &a).unwrap() else { panic!() }; let child = w.strip_prefix("a yes for ").unwrap().to_owned(); println!("{}", d.now().asked[&child]); assert_eq!(d.now().asked[&child].at("/goes/api"), &text("https://yes1.test")); e.yes(&child);
    d.now().things.insert("api".into(), j(&api("https://yes2.test"))); assert_eq!(new(&d).go("r/y", &a), Ok(State::Waiting(w))); assert_eq!((one.lock().unwrap().len(), two.lock().unwrap().len()), (0, 0)); e.yes(&child); assert!(new(&d).go("r/y", &a).is_ok()); assert_eq!(two.lock().unwrap().len(), 1);
}

// ═══ 5. secrets ════════════════════════════════════════════════════════════════════════════════
#[test] fn requests_live_until_they_are_settled_and_never_hold_a_secret() {
    let log = serve("https://sec.test", |_, n| if n == 1 { Some((200, j(r#"{"token":"TOPSECRET"}"#))) } else { None }); let d = disk(&[("api", &api("https://sec.test")), ("ann", r#"{"use":"core.basic","v":1,"hosts":["sec.test"],"data":{"user":"ann","password":"HUNTER2"}}"#), ("bob", r#"{"use":"core.basic","v":1,"hosts":["other.test"],"data":{"user":"bob","password":"HUNTER3"}}"#)]);
    let add = |who: &str| j(&format!(r#"{{"use":"t/user","v":1,"data":{{}},"sources":[{{"kind":"use","path":"/on","id":"api"}},{{"kind":"use","path":"/login","id":"{who}"}}]}}"#)); let e = new(&d);
    assert_eq!(e.go("r/u", &add("ann")), Ok(State::Done(text("Clear(•••)")))); assert_eq!(log.lock().unwrap()[0].body.get("password"), &text("HUNTER2"));      // the service has it; the body, the ledger and the printer do not
    let rows = format!("{:?}", d.now().rows); assert!(!rows.contains("HUNTER2") && !rows.contains("TOPSECRET") && rows.contains("sha256:"), "{rows}");
    assert_eq!(e.go("r/v", &add("bob")).unwrap_err().text, "`bob` does not go to sec.test"); let _ = e.go("r/w", &add("ann")); let rows = format!("{:?}", d.now().rows.iter().find(|r| r.0.call == "r/w").unwrap()); assert!(rows.contains("/users") && rows.contains("of:ann/password") && !rows.contains("HUNTER"), "{rows}");   // open: the request is there, with a name
}

// ═══ 6. kinds that were on paper ═══════════════════════════════════════════════════════════════
#[test] fn ask_then_act_in_one_component() {
    let log = serve("https://ask.test", |_, _| Some((200, Json::Null))); let d = disk(&[("api", &api("https://ask.test"))]); let q = on("t/ask", "api", "{}"); let e = new(&d); e.go("r/q", &q).unwrap(); let url = log.lock().unwrap()[0].body.as_str().unwrap().to_owned();
    assert_eq!(e.posted("https://nebula.test/answer/guess", "{}").unwrap_err().why, Why::Refused); assert_eq!(e.posted(&url, r#"{"ok":"yes"}"#).unwrap_err().why, Why::Refused);                          // N10: a typed body by POST
    let dying = Engine::start(&d, all(), Some(Die::BeforeSend("act"))); assert_eq!(dying.posted(&url, r#"{"ok":true}"#).unwrap_err().why, Why::Crash); assert_eq!(new(&d).posted(&url, r#"{"ok":false}"#).unwrap_err().why, Why::Over);     // the answer was stored; it counts once
    assert!(new(&d).decide("r/q", "act", Decide::Again)); assert_eq!(new(&d).go("r/q", &q), Ok(State::Done(text("done")))); assert_eq!(sent(&log), ["POST /tell", "POST /act"]);
    e.go("r/late", &q).unwrap(); d.now().clock = 100; assert_eq!(e.go("r/late", &q), Ok(State::Done(text("nobody answered")))); assert_eq!(e.answer("r/late", j(r#"{"ok":true}"#)).unwrap_err().why, Why::Over);
    // a worker died while the body dealt with the silence: the answer that comes now is too late, though the call is still open
    e.go("r/l2", &q).unwrap(); d.now().turns.get_mut("r/l2").unwrap().put("/late", Json::Bool(true)); assert_eq!(e.answer("r/l2", j(r#"{"ok":true}"#)).unwrap_err().why, Why::Over);
}
#[test] fn a_flow_calls_a_flow_and_two_ways_meet() {
    let d = disk(&[]); let set = |src: &str, fields: &str| format!(r#"{{"use":"more/set","v":1,"data":{{"fields":{fields}}},"sources":[{src}]}}"#); let from = |p: &str, n: &str, t: &str| format!(r#"{{"kind":"value","path":"{p}","node":"{n}","take":"{t}"}}"#);
    d.now().flows.insert("grade".into(), j(&format!(r#"{{"gives":"both","nodes":[{{"id":"if","call":{{"use":"more/if","v":1,"data":{{}},"sources":[{},{}]}}}},{{"id":"y","when":{{"node":"if","port":"yes"}},"call":{}}},{{"id":"n","when":{{"node":"if","port":"no"}},"call":{}}},{{"id":"wait","call":{{"use":"more/delay","v":1,"data":{{"until":10}}}}}},{{"id":"both","call":{{"use":"more/set","v":1,"data":{{"input":{{}},"fields":{{}}}},"sources":[{},{}]}}}}]}}"#,
        from("/input", "in", "/item"), from("/test", "in", "/item/good"), set(&from("/input", "if", ""), r#"{"grade":"A"}"#), set(&from("/input", "if", ""), r#"{"grade":"C"}"#), from("/fields/yes", "y", "/grade"), from("/fields/no", "n", "/grade"))));
    let e = new(&d); let each = j(r#"{"use":"more/each","v":1,"data":{"items":[{"good":true},{"good":false}],"at_once":2},"sources":[{"kind":"calls","path":"/act","rows":[{"name":"g","call":{"use":"flow/grade","v":1,"data":{},"sources":[{"kind":"hole","path":"/item","hole":"item"}]}}]}]}"#); assert_eq!(e.missing(&each), Vec::<String>::new());
    assert!(matches!(e.go("r/f", &each), Ok(State::Waiting(_)))); d.now().flows.clear(); d.now().clock = 10;                                       // the flow was frozen when the call began
    let Ok(State::Done(out)) = new(&d).go("r/f", &each) else { panic!() }; assert_eq!((out.at("/0/ok/yes"), out.at("/0/ok/no"), out.at("/1/ok/no")), (&text("A"), &Json::Null, &text("C")));
}
#[test] fn a_schedule_an_old_action_and_events_of_a_model() {
    serve("https://sse.test", |_, _| Some((200, j(r#"{"events":[{"delta":"Hel"},{"delta":"lo"},{"stop":true}]}"#)))); let d = disk(&[("api", &api("https://sse.test"))]); let e = new(&d); let t = j(r#"{"use":"more/every","v":1,"data":{"seconds":60}}"#); let at = |s: u64| { d.now().clock = s; e.poll("wf/c", &t) };
    assert_eq!([at(61), at(100), at(120), at(125), at(400)], [Ok(0), Ok(0), Ok(1), Ok(0), Ok(1)]); assert_eq!(d.now().starts.keys().cloned().collect::<Vec<_>>(), ["wf/c:120", "wf/c:360"]);                       // after a pause only the last one
    let old = |more: &str| j(&format!(r#"{{"use":"t/legacy","v":1,"data":{{"text":"hi"{more}}},"sources":[{{"kind":"use","path":"/http","id":"api"}}]}}"#)); assert_eq!(e.missing(&old("")), Vec::<String>::new()); assert_eq!(e.missing(&old(r#","tims":2"#)), ["/tims: there is no such field"]);
    assert_eq!(e.go("r/o", &old("")), Ok(State::Done(text("api hi 1")))); assert_eq!(d.now().ports["r/o"], "main"); let _ = Engine::start(&d, all(), Some(Die::BeforeSettle("(old)"))).go("r/o2", &old("")); assert_eq!(new(&d).go("r/o2", &old("")).unwrap_err().why, Why::Unknown); assert_eq!(mine::RUNS.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(e.go("r/s", &on("t/story", "api", "{}")), Ok(State::Done(text("Hello")))); assert_eq!(d.now().shown.len(), 3);
}
#[test] fn the_hash_is_the_real_one() { assert_eq!(hex(&nb_core::sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"); assert_eq!(hex(&hmac(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"); }
#[test] fn the_rest_of_the_calendar() {
    let one = |id: &str| format!(r#"{{"id":"{id}","updated":"u1","start":"09","end":"10","etag":"a field nobody listed"}}"#);
    let (d, log, _g) = calendar(move |h, _| Some((200, match h.path.as_str() { "/freeBusy" => j(r#"[{"calendar":"me","from":"09","to":"10"}]"#), p if p.contains("pageToken") => j(&format!(r#"{{"items":[{}]}}"#, one("b"))), _ => j(&format!(r#"{{"items":[{}],"nextPageToken":"p2"}}"#, one("a"))) })));
    let e = new(&d); let Ok(State::Done(all)) = e.go("r/l", &on("gcal/list_events", "cal", r#"{"calendar":"me"}"#)) else { panic!() }; assert_eq!((all.at("/0/id"), all.at("/1/id"), sent(&log).len()), (&text("a"), &text("b"), 2));
    let Ok(State::Done(slot)) = e.go("r/s", &on("gcal/find_slot", "cal", r#"{"calendar":"me","from":"08","to":"12"}"#)) else { panic!() }; assert_eq!(slot.at("/0/from"), &text("09"));
    let busy = |who: &str| j(&format!(r#"{{"use":"gcal/free_busy","v":1,"data":{{"calendars":[{{"account":"{who}","calendar":"me"}}],"from":"08","to":"12"}},"sources":[{{"kind":"among","path":"/accounts","rows":[{{"name":"mine","id":"cal"}}]}}]}}"#));
    assert!(matches!(e.go("r/f", &busy("mine")), Ok(State::Done(_)))); assert!(e.go("r/g", &busy("his")).is_err());
}
#[test] fn a_loop_goes_on_while_the_answer_says_more() {
    let log = serve("https://loop.test", |_, n| Some((200, j(&format!(r#"{{"more":{},"to":"ann{n}"}}"#, n < 3))))); let d = disk(&[("api", &api("https://loop.test"))]);
    let t = |most: u32| j(&format!(r#"{{"use":"more/while","v":1,"data":{{"first":{{"to":"ann"}},"at_most":{most}}},"sources":[{{"kind":"calls","path":"/body","rows":[{{"name":"body","call":{{"use":"strange/transfer","v":1,"data":{{"cents":1}},"sources":[{{"kind":"use","path":"/on","id":"api"}},{{"kind":"hole","path":"/to","hole":"item","take":"/to"}}]}}}}]}}]}}"#));
    assert_eq!(new(&d).go("r/w", &t(5)), Ok(State::Done(j(r#"{"more":false,"to":"ann3"}"#)))); let l: Vec<_> = sent(&log); assert_eq!(l.len(), 3); assert_ne!(l[0], l[1]);         // each round is a call of its own, with a key of its own
    serve("https://loop.test", |_, _| Some((200, j(r#"{"more":true,"to":"bo"}"#)))); assert!(new(&d).go("r/w2", &t(2)).unwrap_err().text.contains("too many rounds"));
}
