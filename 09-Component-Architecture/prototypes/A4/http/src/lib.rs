//! The `http` wire (the only code here that sends), and the first-party plugin `http`: one connection, three verbs, two credentials.
use nb_sdk::*;
use std::{collections::HashMap, sync::{Arc, Mutex}};

// ── the wire ───────────────────────────────────────────────────────────────────────────────────
pub struct Http;
/// A path below the address of a connection. It is made of fixed text and of values, and a value never leaves its place: see `path!`.
#[derive(Clone, Debug, PartialEq, Default)] pub struct Path { text: String, wrong: Option<String> }
impl Form for Path { const SHAPE: Shape = Shape::Text; fn read(j: &Json) -> Result<Self> { Ok(Path { text: String::read(j)?, wrong: None }) } fn write(&self) -> Json { self.text.write() } }
/// `path!("/repos/{+repo}/issues/{n}")`: each value is escaped; one with a plus may be several parts and keeps its `/`. An empty value, `.` and `..` are refused before anything is sent.
#[macro_export] macro_rules! path { ($t:literal) => { $crate::Path::of($crate::pieces!($t)) } }
pub use nb_sdk::pieces;
fn escaped(s: &str, keep: &[u8]) -> String { let mut o = String::new(); for b in s.bytes() { if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || keep.contains(&b) { o.push(b as char) } else { o.push_str(&format!("%{b:02X}")) } } o }
fn climbs(path: &str) -> bool { path.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase().replace("%2e", ".").replace("%2f", "/").replace("%5c", "/").replace('\\', "/").split('/').any(|p| p == "." || p == "..") }
impl Path {
    #[doc(hidden)] pub fn of((parts, values): (&[&str], &[(&(dyn std::fmt::Display + Sync), bool)])) -> Path {
        let (mut text, mut wrong) = (parts[0].to_owned(), None);
        for ((v, wide), next) in values.iter().zip(&parts[1..]) { let v = v.to_string(); if v.is_empty() && !text.contains('?') { wrong = Some(format!("{}: a value in it is empty", parts.join("{}"))) } text.push_str(&escaped(&v, if text.contains('?') { b"" } else if *wide { b":@!,/" } else { b":@!," })); text.push_str(next) }
        if climbs(&text) || text.starts_with("//") { wrong = Some(format!("{}: a value would leave its place", parts.join("{}"))) }
        Path { text, wrong } }
    /// A whole path that a person typed or a service sent (a link to the next page). It stays below the address too.
    pub fn typed(text: impl Into<String>) -> Result<Path> { let text = text.into(); if !text.starts_with('/') || text.starts_with("//") || text.contains(['\\', '#']) || text.chars().any(|c| c.is_control() || c == ' ') || climbs(&text) { return Err(Fault::new(Why::Refused, format!("`{text}` is no path below this address"))) } Ok(Path { text, wrong: None }) }
    /// More of the same: `at.then("/labels")`.
    pub fn then(&self, more: impl AsPath) -> Path { let m = more.path(); Path { text: format!("{}{}", self.text, m.text), wrong: self.wrong.clone().or(m.wrong) } }
    fn with(mut self, k: &str, v: &str) -> Path { let c = if self.text.contains('?') { '&' } else { '?' }; self.text = format!("{}{c}{}={}", self.text, escaped(k, b""), escaped(v, b"")); self }
    fn check(&self) -> Result<()> { self.wrong.as_ref().map_or(Ok(()), |w| Err(Fault::new(Why::Refused, w.clone()))) }
}
/// What a request takes for a path: fixed text or a `Path`. Text that was put together is refused by rustc, because nobody has escaped it.
#[diagnostic::on_unimplemented(message = "`{Self}` is not a path", label = "text that was put together", note = "write `path!(\"/issues/{{issue}}\")`: a value in braces is escaped and cannot leave its place; `{{+repo}}` may hold several parts", note = "a whole path that a person typed or a service sent is `Path::typed(text)?`")]
pub trait AsPath { fn path(self) -> Path; }
impl AsPath for Path { fn path(self) -> Path { self } }
impl AsPath for &Path { fn path(self) -> Path { self.clone() } }
impl AsPath for &'static str { fn path(self) -> Path { Path { text: self.into(), wrong: None } } }
#[derive(Form, Clone, Debug)] pub struct HttpRead { path: Path }
#[derive(Form, Clone, Debug)] pub struct HttpWrite { method: String, path: Path, body: Json, /** server-sent events: where the text for people stands in each */ events: Option<String>, /** places in the answer that are secrets */ secrets: Option<Vec<String>>, /** where to look whether it has arrived */ found: Option<Found> }
#[derive(Form, Clone, Debug)] pub struct HttpKeyed { write: HttpWrite, /** `header:Idempotency-Key`, `body:/id` or `query:key` */ at: String, letters: bool, hours: u32 }
/// How the engine finds out what became of a lost write (from B; first tried in A by judge 1 of the final). It is data and lies in the ledger with the request.
#[derive(Form, Clone, Debug)] pub struct Found { path: Path, /** the answer is a list here */ list: Option<String>, /** and its member goes here */ put: Option<String>, says: Vec<Says> }
#[derive(Form, Clone, Debug)] pub struct Says { at: String, is: Json }
#[derive(Form, Debug)] pub struct Answer { pub status: u32, pub body: Json }
impl Answer { /// `Unread` if it does not fit: after a write that is a stop and never data for a model.
    pub fn json<T: Form>(&self) -> Result<T> { T::read(&self.body).map_err(|f| Fault::new(Why::Unread, f.text)) } }
impl Ask for HttpRead { type Answer = Answer; fn check(&self) -> Result<()> { self.path.check() } }
impl Ask for HttpWrite { type Answer = Answer; fn check(&self) -> Result<()> { self.path.check()?; self.found.as_ref().map_or(Ok(()), |f| f.path.check()) } }
impl Ask for HttpKeyed { type Answer = Answer; fn good_for(&self) -> Option<u64> { Some(u64::from(self.hours) * 3600) } fn check(&self) -> Result<()> { self.write.check() } }
pub fn get(path: impl AsPath) -> HttpRead { HttpRead { path: path.path() } }
fn write(method: &str, path: impl AsPath) -> HttpWrite { HttpWrite { method: method.into(), path: path.path(), body: Json::Null, events: None, secrets: None, found: None } }
pub fn post(path: impl AsPath) -> HttpWrite { write("POST", path) }
pub fn put(path: impl AsPath) -> HttpWrite { write("PUT", path) }
pub fn patch(path: impl AsPath) -> HttpWrite { write("PATCH", path) }
pub fn delete(path: impl AsPath) -> HttpWrite { write("DELETE", path) }
/// A search that needs a body. That it changes nothing is the word of the author, so a verb needs `Look<PostRead>` for it, and the card shows that.
#[derive(Form, Clone, Debug)] pub struct PostRead { path: Path, body: Json }
pub fn post_that_only_reads(path: impl AsPath, body: Json) -> PostRead { PostRead { path: path.path(), body } }
impl Ask for PostRead { type Answer = Answer; fn check(&self) -> Result<()> { self.path.check() } }
impl Bring for PostRead { type Wire = Http; const KEY: &'static str = "http.post_that_only_reads"; const CLASS: Class = Class::Read; async fn go(self, c: &HttpClient, _: &str, pass: &Pass) -> Result<Answer, Miss> { c.go("POST", self.path, self.body, None, pass).await } }
impl HttpRead { pub fn query(mut self, k: &str, v: impl ToString) -> Self { self.path = self.path.with(k, &v.to_string()); self } }
impl HttpWrite {
    pub fn json(mut self, body: Json) -> Self { self.body = body; self }
    /// The engine puts the once-key into this header. The author never sees the key, so it cannot be a wrong one.
    pub fn once_in(self, header: &'static str) -> HttpKeyed { HttpKeyed { write: self, at: format!("header:{header}"), letters: false, hours: 24 } }
    /// The key goes into the body, as 51 letters `0-9a-v`: Google Calendar takes it as the id of the event.
    pub fn once_at(self, place: &'static str) -> HttpKeyed { HttpKeyed { write: self, at: format!("body:{place}"), letters: true, hours: 24 * 365 } }
    /// The answer comes as events. The text at `shown` of each goes to whoever watches; the answer is `{"text": all of it, "last": the last event}`.
    pub fn events(mut self, shown: &str) -> Self { self.events = Some(shown.into()); self }
    /// After a lost answer the engine asks here, and not a person. 404 or 410: it never arrived, and it is sent again. For an address that exists because of this write; for any other one add `says`.
    pub fn found_at(mut self, ask: HttpRead) -> Self { self.found = Some(Found { path: ask.path, list: None, put: None, says: vec![] }); self }
    /// The same with a search. No member that says so: it never arrived. One: it stands at `put` of the answer, where the answer of the write has it. Several: a person decides.
    pub fn found_in(mut self, ask: HttpRead, list: &str, put: &str) -> Self { self.found = Some(Found { path: ask.path, list: Some(list.into()), put: Some(put.into()), says: vec![] }); self }
    /// Status 200 is not enough: this must stand at `at`. If it does not, a person decides.
    pub fn says(mut self, at: &str, is: Json) -> Self { if let Some(f) = &mut self.found { f.says.push(Says { at: at.into(), is }) } self }
    /// This place of the answer is a secret: the ledger keeps it sealed and nothing prints it.
    pub fn secret_answer(mut self, at: &str) -> Self { self.secrets.get_or_insert_default().push(at.into()); self }
}
impl HttpKeyed { /// How long the service remembers a key. After that a lost answer is a question for a person.
    pub fn for_hours(mut self, hours: u32) -> Self { self.hours = hours; self } }
#[derive(Default)] pub struct Headers(pub Vec<(String, String)>, /** what is being signed, for a login that signs the whole request (SigV4, a request HMAC) */ pub About);
#[derive(Default)] pub struct About { pub method: String, pub path: String, pub body: String }
impl Headers { pub fn set(&mut self, k: &str, v: String) { self.0.push((k.into(), v)) } }
/// What a login must be able to do for `http`. Which hosts it may go to is data on the credential, and the engine has compared it before this is called.
pub trait SignHttp: Send + Sync { fn sign(&self, headers: &mut Headers, pass: &Pass) -> Result<()>; }
impl Reach for dyn SignHttp { const KEY: &'static str = "http.sign"; type Live = dyn SignHttp; }

pub struct HttpTarget { base: String, host: String, login: Option<On<dyn SignHttp>>, key: Option<(On<ApiKey>, String)>, limits: Limits }
#[derive(Default)] pub struct Limits { pub request_ms: Option<u64>, pub connect_ms: Option<u64>, pub max_bytes: Option<u64>, pub agent: Option<String>, pub roots: Vec<String> }
impl HttpTarget {
    pub fn to(base: impl Into<String>) -> Result<HttpTarget> { let base = base.into();
        let host = base.strip_prefix("https://").map(|r| r.split(['/', '?', '#']).next().unwrap_or("").to_owned()).filter(|h| !h.is_empty() && !h.contains('@')).ok_or_else(|| Fault::wrong("an address is https://host and has no `@`"))?;
        Ok(HttpTarget { base, host, login: None, key: None, limits: Limits::default() }) }
    pub fn signed(mut self, login: impl Into<Option<On<dyn SignHttp>>>) -> Self { self.login = login.into(); self }
    pub fn keyed(mut self, key: On<ApiKey>, header: impl Into<String>) -> Self { self.key = Some((key, header.into())); self }
    pub fn within(mut self, limits: Limits) -> Self { self.limits = limits; self }
}
impl Target for HttpTarget { type Wire = Http; fn place(&self) -> String { self.base.clone() } }
pub struct HttpClient { to: HttpTarget, server: Server }
impl HttpClient {
    /// A server in the test itself: `bench.on::<HttpApi>(HttpClient::fake(|hit| ..))`.
    pub fn fake(server: impl Fn(&Hit) -> Option<(u32, Json)> + Send + Sync + 'static) -> HttpClient { HttpClient { to: HttpTarget { base: "https://bench.test".into(), host: "bench.test".into(), login: None, key: None, limits: Limits::default() }, server: Arc::new(server) } }
    /// One request with the login of this connection. For a crate that brings a request of its own (`Bring`); verbs never see a client.
    pub async fn go(&self, method: &str, path: impl AsPath, body: Json, first: Option<(String, String)>, pass: &Pass) -> Result<Answer, Miss> {
        let path = path.path(); path.check()?; let path = path.text;
        let host = &self.to.host; let body = clear(body, host, pass)?;
        let mut headers = Headers(first.into_iter().collect(), About { method: method.into(), path: path.clone(), body: body.to_string() });
        if let Some(login) = &self.to.login { login.now(host, pass)?.sign(&mut headers, pass)? }
        if let Some((key, header)) = &self.to.key { headers.set(header, key.now(host, pass)?.0.open(pass).to_owned()) }
        let _ = (&self.to.base, &self.to.limits);
        match (self.server)(&Hit { method: method.into(), path, headers: headers.0, body }) {
            None => Err(Miss::Unknown("the answer was lost".into())),
            Some((s, why)) if s == 404 || s == 410 => Err(Miss::Gone(format!("{s} {why}"))),
            Some((429, why)) => Err(Miss::not_sent(format!("429 {why}"))),                       // not taken: it may come again
            Some((s, why)) if (400..500).contains(&s) => Err(Miss::Refused(format!("{s} {why}"))),
            Some((s, _)) if s >= 500 => Err(Miss::Unknown(format!("{s}"))),
            Some((status, body)) => { for piece in body.get("pieces").items() { pass.show(piece.as_str().unwrap_or("")) } Ok(Answer { status, body }) }       // server-sent events
        }
    }
}
/// The secret of a webhook gets into the body here and nowhere else.
fn clear(j: Json, to: &str, pass: &Pass) -> Result<Json> { Ok(match j { Json::Hidden(n) => Json::Text(pass.reveal(&n, to)?), Json::Clear(_) => Json::Text(pass.clear(&j)), Json::Map(m) => Json::Map(m.into_iter().map(|(k, v)| Ok((k, clear(v, to, pass)?))).collect::<Result<_>>()?), Json::List(l) => Json::List(l.into_iter().map(|v| clear(v, to, pass)).collect::<Result<_>>()?), j => j }) }
impl Wire for Http {
    const KEY: &'static str = "http";
    type Target = HttpTarget; type Client = HttpClient; type Read = HttpRead; type Write = HttpWrite; type Keyed = HttpKeyed;
    async fn open(to: HttpTarget, _: &Pass) -> Result<HttpClient> { let server = fake::find(&to.base)?; Ok(HttpClient { to, server }) }
    async fn read(c: &HttpClient, r: HttpRead, pass: &Pass) -> Result<Answer, Miss> { c.go("GET", r.path, Json::Null, None, pass).await }
    async fn write(c: &HttpClient, ask: Put<Http>, pass: &Pass) -> Result<Answer, Miss> { match ask {
        Put::Write(w) => read_as(&w, c.go(&w.method, w.path.clone(), w.body.clone(), None, pass).await?, pass),
        Put::Keyed(HttpKeyed { write: mut w, at, letters, .. }, key) => { let key = if letters { base32hex(&sha256(key.as_bytes())) } else { key };
            let first = match at.split_once(':') { Some(("body", p)) => { w.body.put(p, Json::text(key)); None } Some(("query", q)) => { w.path = w.path.with(q, &key); None } Some((_, h)) => Some((h.to_owned(), key)), None => None };
            read_as(&w, c.go(&w.method, w.path.clone(), w.body.clone(), first, pass).await?, pass) } } }
    async fn find(c: &HttpClient, ask: Put<Http>, pass: &Pass) -> Result<Option<Answer>, Miss> {
        let w = match ask { Put::Write(w) => w, Put::Keyed(k, _) => k.write }; let unsure = |w: &str| Err(Miss::Unknown(w.into()));
        let Some(f) = w.found else { return unsure("this request does not say where to look") };
        let mut a = match c.go("GET", f.path, Json::Null, None, pass).await { Err(Miss::Gone(_)) => return Ok(None), a => a? };
        let so = |j: &Json| f.says.iter().all(|s| *j.at(&s.at) == s.is);
        if let Some(l) = &f.list { let Json::List(all) = a.body.at(l) else { return unsure("there is no list") }; let hits: Vec<Json> = all.iter().filter(|j| so(j)).cloned().collect();
            match &hits[..] { [] => return Ok(None), [one] => { let mut b = Json::Null; b.put(f.put.as_deref().unwrap_or(""), one.clone()); a.body = b } _ => return unsure("several fit") } }
        else if !so(&a.body) { return unsure("something is there, and it does not say what was sent") }
        Ok(Some(a)) }
    fn shut(_: &HttpClient) {}                                                     // the real one drops its idle sockets; it signs per request, so nothing here holds a login
}
fn read_as(w: &HttpWrite, mut a: Answer, pass: &Pass) -> Result<Answer, Miss> {
    if let Some(at) = &w.events { let mut text = String::new(); for e in a.body.get("events").items() { let t = e.at(at).as_str().unwrap_or(""); pass.show(t); text.push_str(t) } a.body = Json::map([("text", Json::text(text)), ("last", a.body.get("events").items().last().cloned().unwrap_or_default())]) }
    for s in w.secrets.iter().flatten() { if let Some(t) = a.body.at(s).as_str().map(str::to_owned) { a.body.put(s, sealed(t)) } } Ok(a)
}
/// Instead of sockets: servers in this process, by address.
#[derive(Debug, Clone, PartialEq)] pub struct Hit { pub method: String, pub path: String, pub headers: Vec<(String, String)>, pub body: Json }
pub type Server = Arc<dyn Fn(&Hit) -> Option<(u32, Json)> + Send + Sync>;
pub mod fake {
    use super::*;
    static ALL: Mutex<Option<HashMap<String, Server>>> = Mutex::new(None);
    pub fn serve(base: &str, f: impl Fn(&Hit) -> Option<(u32, Json)> + Send + Sync + 'static) { ALL.lock().unwrap().get_or_insert_default().insert(base.into(), Arc::new(f)); }
    pub(crate) fn find(base: &str) -> Result<Server> { ALL.lock().unwrap().as_ref().and_then(|m| m.get(base).cloned()).ok_or_else(|| Fault::new(Why::Later, format!("no server at {base}"))) }
}

// ── the plugin ─────────────────────────────────────────────────────────────────────────────────
/// Exactly one way in, of any plugin (S1, S3).
#[derive(Uses)] pub enum SignIn { Public, Signed(On<dyn SignHttp>), Key { by: On<ApiKey>, #[show(label = "Header", default = "X-API-Key")] header: Option<String> } }

/// Any HTTP API: its address and its account.
#[connection("http.api", "HTTP API", version = 2, upgrades = api_from)]
pub fn HttpApi(
    /// Address of the API. Requests are sent below it and nowhere else.
    #[show(label = "Base URL", placeholder = "https://api.example.com/v1")] base_url: String,
    sign_in: SignIn,
    #[show(label = "Request timeout (ms)", default = "30000")] request_timeout_ms: Option<u64>,
    #[show(label = "Connect timeout (ms)", default = "5000")] connect_timeout_ms: Option<u64>,
    #[show(label = "Max response bytes", default = "1048576")] max_response_bytes: Option<u64>,
    #[show(label = "User agent", default = "nebula")] user_agent: Option<String>,
    /// For an API behind a private certificate authority.
    #[show(label = "Extra root certificates (PEM)", widget = "textarea")] extra_root_certificates_pem: Option<Vec<String>>,
) -> Result<HttpTarget> {
    let to = HttpTarget::to(base_url)?.within(Limits { request_ms: request_timeout_ms, connect_ms: connect_timeout_ms, max_bytes: max_response_bytes, agent: user_agent, roots: extra_root_certificates_pem.unwrap_or_default() });
    Ok(match sign_in { SignIn::Public => to, SignIn::Signed(by) => to.signed(by), SignIn::Key { by, header } => to.keyed(by, header.unwrap_or_else(|| "X-API-Key".into())) })
}
/// Version 1 is main 0.47.0: `ApiConfig` and the eight optional slots of `crates/plugin-http/src/api.rs`, by their real names.
fn api_from() -> Upgrades {
    ["/bearer_token", "/basic_auth", "/oauth2", "/github", "/google", "/microsoft", "/slack"].into_iter().fold(Upgrades::none().from(1), |u, slot| u.moved(slot, "/sign_in:signed/by"))
        .moved("/api_key", "/sign_in:key/by").set("/sign_in", Json::map([("public", Json::Map(Default::default()))])).moved("/api_key_header", "/sign_in:key/header")
}

#[verbs]
impl Requests for On<HttpApi> {
    /// Asks and changes nothing.
    #[verb("get", "Get")]
    async fn fetch(&self, path: String) -> Result<Answer> { self.read(get(Path::typed(path)?)).await }
    /// Sends something. After a lost answer nobody knows, and a person decides.
    #[verb("post", "Post")]
    async fn submit(&self, path: String, body: Json, change: Step<Write>) -> Result<Answer> { self.send(change, post(Path::typed(path)?).json(body)).await }
}

/// User and password. One secret for everything that can use it.
#[derive(Secret)] #[secret("core.basic", dyn SignHttp)]
pub struct BasicAuth { user: String, password: Sealed }
impl SignHttp for BasicAuth { fn sign(&self, h: &mut Headers, pass: &Pass) -> Result<()> { h.set("Authorization", format!("Basic {}:{}", self.user, self.password.open(pass))); Ok(()) } }
impl BasicAuth { pub fn pair(&self, pass: &Pass) -> (String, String) { (self.user.clone(), self.password.open(pass).to_owned()) } }
/// A user and a password.
#[credential("core.basic", "User and password")]
pub fn Basic(user: String, password: Sealed) -> Result<Leased<BasicAuth>> { Ok(Leased::for_good(BasicAuth { user, password })) }

/// A token that is sent as it is. No list of hosts here: its owner may write one, as in main.
#[derive(Secret)] #[secret("core.bearer", dyn SignHttp)] pub struct Bearer(Sealed);
impl SignHttp for Bearer { fn sign(&self, h: &mut Headers, pass: &Pass) -> Result<()> { h.set("Authorization", format!("Bearer {}", self.0.open(pass))); Ok(()) } }
/// A bearer token.
#[credential("core.bearer", "Bearer token")]
pub fn BearerToken(token: Sealed) -> Result<Leased<Bearer>> { Ok(Leased::for_good(Bearer(token))) }

/// A bare key. It cannot sign alone, because the name of the header belongs to the API.
#[derive(Secret)] #[secret("core.api_key")] pub struct ApiKey(Sealed);
/// A key for an API.
#[credential("core.api_key", "API key")]
pub fn Key(key: Sealed) -> Result<Leased<ApiKey>> { Ok(Leased::for_good(ApiKey(key))) }

plugin! { key: "http", lock: "contract.lock", verbs: [<On<HttpApi> as Requests>::VERBS], things: [offer_connection::<HttpApi>(), offer_credential::<Basic>(), offer_credential::<BearerToken>(), offer_credential::<Key>()] }
