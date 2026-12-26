//! The protocol crate for HTTP, as its owner writes it. Everybody else uses `Get`, `#[derive(Write)] #[http(..)]`, and `HttpClient`.
use crate::{Fault, Result, prelude::*, world};
use std::{fmt::Display, marker::PhantomData, sync::Arc};

/// `http.sign@1`: sees the headers and nothing else.
pub trait SignHttp: Send + Sync { fn sign(&self, headers: &mut Headers); }
impl Ability for dyn SignHttp { type Live = dyn SignHttp; const KEY: &'static str = "http.sign"; const MAJOR: u32 = 1; type Before = First; const HOLDS: Holds = Holds::Login; }
/// The headers of one request while it is being signed. Whoever has them may open a secret: `self.key.expose(headers)`. Only a client makes them.
pub struct Headers(Vec<(String, String)>);
impl crate::gate::seal::Only for Headers {} impl Opens for Headers {}
impl Headers { pub fn push(&mut self, h: (String, String)) { self.0.push(h) } }
/// `http.sign@2`: also sees host, method and body, as AWS SigV4 needs. An old signer is lifted; its owner has nothing to do.
pub struct Wire<'a> { pub host: &'a str, pub line: &'a str, pub body: &'a str, pub headers: &'a mut Headers }
pub trait SignHttp2: Send + Sync { fn sign(&self, request: &mut Wire<'_>); }
impl Ability for dyn SignHttp2 { type Live = dyn SignHttp2; const KEY: &'static str = "http.sign"; const MAJOR: u32 = 2; type Before = Lifts<dyn SignHttp>; const HOLDS: Holds = Holds::Login; }
impl Lift<dyn SignHttp> for dyn SignHttp2 {
    fn lift(old: Arc<dyn SignHttp>) -> Arc<dyn SignHttp2> { struct Old(Arc<dyn SignHttp>); impl SignHttp2 for Old { fn sign(&self, r: &mut Wire<'_>) { self.0.sign(r.headers) } } Arc::new(Old(old)) }
}

/// The raw client: stands for `reqwest::Client`. Anybody who has it can send anything, so nobody gets it.
pub struct Net { pub(crate) host: String }
impl Net {
    pub fn to(host: &str) -> Self { Self { host: host.into() } }
    async fn send(&self, line: String, mut body: Json, headers: Vec<(String, String)>, key: Option<String>, key_in: &str) -> Result<Json, Miss> { world::at(&self.host, |s| {
        if let (Some(k), Json::Obj(b), false) = (&key, &mut body, key_in.is_empty()) { b.insert(key_in.into(), k.as_str().into()); }
        let miss = |w: &str| if w.starts_with("404") || w.starts_with("410") { Miss::Gone(w.into()) } else if w.starts_with("401") || w.starts_with("429") { Miss::NotSent(w.into()) } else { Miss::Refused(w.into()) }; // by the status, once, here
        let who = headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(";"); if !(s.accepts.is_empty() || s.accepts.contains(&who)) { s.log.push(format!("401 {line} {who}")); return Err(miss("401")) }
        if let Some(w) = s.refuse.get(&line) { let w = w.clone(); s.log.push(format!("{w} {line}")); return Err(miss(&w)) }
        if s.conflicts && key.as_ref().is_some_and(|k| s.by_key.contains_key(k)) { s.log.push(format!("409 {line}")); return Err(miss("409 it exists")) }
        if let Some(r) = key.as_ref().filter(|_| !s.ignores_keys).and_then(|k| s.by_key.get(k)) { s.log.push(format!("again {line}")); return Ok(r.clone()) }
        s.log.push(format!("{line} {} {who}", body.open_text()));
        let reply = s.replies.get_mut(&line).map_or(Json::Null, |r| if r.len() > 1 { r.remove(0) } else { r[0].clone() }); if let Some(k) = key { s.by_key.insert(k, reply.clone()); }
        if std::mem::take(&mut s.lose_answer) { Err(Miss::Unknown("timeout".into())) } else { Ok(reply) }
    }) }
}
/// A client that has only GET. All reads of all HTTP plugins rest on this impl.
pub struct OnlyGet<'a>(&'a Net);
impl OnlyLooks for Net { type View<'a> = OnlyGet<'a>; fn view(&self) -> OnlyGet<'_> { OnlyGet(self) } }
impl OnlyGet<'_> { async fn get(&self, path: &str, headers: Vec<(String, String)>) -> Result<Json, Miss> { self.0.send(format!("GET {path}"), Json::Null, headers, None, "").await } }

/// Who we are at the other side.
#[derive(Form)] pub enum Auth {                                                                                   // R2, S1
    Nobody,
    Bearer { token: Use<crate::nodes::BearerToken> },
    Key { #[form(tuning)] header: Option<String>, key: Use<crate::nodes::ApiKey> },
    Basic { login: Use<crate::nodes::BasicAuth> },
    Account { account: Use<dyn SignHttp2> },                    // S3: whatever offers it
}
impl Auth { /** For `Checks` of an account: signed with what has just been opened. */ pub fn signed(by: Arc<dyn SignHttp2>) -> Self { Self::Account { account: Use::fake(by) } } }
/// Keeps the need, not the secret, and asks it for every request.
#[derive(Gated)] pub struct HttpClient { base: String, auth: Auth, net: Gate<Net> }
impl HttpClient {
    pub fn new(base: impl Into<String>, auth: Auth) -> Self { let base = base.into(); let net = Gate::new(Net::to(base.trim_start_matches("https://").split('/').next().unwrap_or(""))); Self { base, auth, net } }
    async fn signed(&self, line: &str, body: &str) -> Result<Vec<(String, String)>, Miss> {
        let (mut headers, host) = (Headers(vec![]), self.base.trim_start_matches("https://").split('/').next().unwrap_or("")); let no = |e: Fault| Miss::NotSent(e.to_string());
        match &self.auth {
            Auth::Nobody => {}
            Auth::Bearer { token } => headers.push(("authorization".into(), format!("bearer {}", token.now().await.map_err(no)?.open()))),
            Auth::Key { header, key } => headers.push((header.clone().unwrap_or_else(|| "X-API-Key".into()), key.now().await.map_err(no)?.open().into())),
            Auth::Basic { login } => SignHttp::sign(&*login.now().await.map_err(no)?, &mut headers),
            Auth::Account { account } => account.now().await.map_err(no)?.sign(&mut Wire { host, line, body, headers: &mut headers }),
        }
        Ok(headers.0)
    }
    fn path(&self, p: &str) -> String { let b = self.base.trim_start_matches("https://"); format!("{}{p}", b.find('/').map_or("", |i| &b[i..])) }
}
/// A path is a text of the author with `{}` in it. What `at` puts there is one segment, whatever it says; at `{+}` it is several (`owner/repo`), each one escaped. `..`, `.` and nothing at all cannot stand in a path: every parser would take them for another place.
#[derive(Clone, Default, Debug, PartialEq)] pub struct Path { text: String, bad: Option<String> }
#[diagnostic::on_unimplemented(message = "a path is not put together out of `{Self}`: a value in it could leave its place", label = "a text of the program expected", note = "write `Get::to(\"/issue/{{}}/transitions\").at(&id)`: what `at` puts in is one segment, whatever it says")]
pub trait PathText { fn text(self) -> &'static str; }
impl PathText for &'static str { fn text(self) -> &'static str { self } }
impl<T: PathText> From<T> for Path { fn from(t: T) -> Self { Self { text: t.text().into(), bad: None } } }
impl Path {
    pub(crate) fn stored(text: String) -> Self { Self { text, bad: None } }
    pub fn at(mut self, v: impl Display) -> Self { let v = v.to_string(); let hole = [self.text.find("{}").map(|i| (i, 2)), self.text.find("{+}").map(|i| (i, 3))].into_iter().flatten().min(); let Some((i, n)) = hole else { self.bad = Some(format!("no place left in `{}` for `{v}`", self.text)); return self };
        if self.text[..i].contains('?') { self.text.replace_range(i..i + n, &part(v)); return self }
        let all: Vec<&str> = if n == 3 { v.split('/').collect() } else { vec![&v] }; if all.iter().any(|s| ["", ".", ".."].contains(s)) { self.bad.get_or_insert(format!("`{v}` cannot stand in the path `{}`", self.text)); }
        self.text.replace_range(i..i + n, &all.into_iter().map(part).collect::<Vec<_>>().join("/")); self }
    fn wrong(&self) -> Option<String> { self.bad.clone().or_else(|| (self.text.contains("{}") || self.text.contains("{+}")).then(|| format!("a place in `{}` was left open", self.text))) }
}
/// Whether the answer of `found` shows what the author asked it to show.
fn shown(a: Answer<Json>, want: &Json) -> Found<Json> { let j = a.0.clone(); let mut at = &j; for s in want.get("at").str().unwrap_or("").split('/').skip(1) { match at { Json::List(l) if l.is_empty() => return Found::NeverArrived, Json::List(l) => match s.parse::<usize>().ok().and_then(|i| l.get(i)) { Some(v) => at = v, None => return Found::CannotTell }, v => at = v.get(s) } }
    let is = match at { Json::Str(s) => s.clone(), Json::Null => return Found::CannotTell, v => v.to_string() }; if Some(&*is) == want.get("is").str() { Found::Arrived(a) } else { Found::CannotTell } }
/// A value inside a path or a query, percent-encoded.
pub fn part(v: impl Display) -> String { v.to_string().bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect() }
/// A value of a query; `None` is left out.
pub trait Param { fn param(self) -> Option<String>; }
macro_rules! param { ($($t:ty)*) => { $(impl Param for $t { fn param(self) -> Option<String> { Some(self.to_string()) } })* } } param! { String &str &String i64 bool }
impl<T: Param> Param for Option<T> { fn param(self) -> Option<String> { self.and_then(Param::param) } }
/// `GET`, answered by a `T`: `let page: Listing = cx.look(&self.on, Get::to("/events").query("after", mark)).await?`.
pub struct Get<T> { path: Path, of: PhantomData<fn() -> T> }
impl<T> Get<T> { /** `Get::to("/issue/{}/transitions").at(&id)`. */ pub fn to(path: impl Into<Path>) -> Self { Self { path: path.into(), of: PhantomData } }
    pub fn at(self, v: impl Display) -> Self { Self { path: self.path.at(v), ..self } }
    pub fn query(mut self, k: &str, v: impl Param) -> Self { if let Some(v) = v.param() { self.path.text += &format!("{}{k}={}", if self.path.text.contains('?') { '&' } else { '?' }, part(v)) } self } }
impl<T: Field> Field for Get<T> { const SHAPE: Shape = String::SHAPE; fn read(at: Filled) -> Result<Self> { String::read(at).map(|t| Self::to(Path::stored(t))) } }
impl<T> Clone for Get<T> { fn clone(&self) -> Self { Self::to(self.path.clone()) } }
impl<T: Field> Data for Get<T> { fn write(&self) -> Json { self.path.text.as_str().into() } }
impl<T: Field> Operation for Get<T> { const KEY: &'static str = "http.get"; type Live = HttpClient; type Does = Looks; type Out = T;
    fn line(&self) -> String { format!("GET {}", self.path.text) } fn wrong(&self) -> Option<String> { self.path.wrong() }
    async fn send(self, c: &HttpClient, pass: &Pass<Looks>) -> Result<Answer<T>, Miss> { let p = c.path(&self.path.text); let h = c.signed(&format!("GET {p}"), "").await?; c.net.view(pass).get(&p, h).await.map(Answer::raw) } }
/// Any other request, ready to go. This is what is stored for every `#[derive(Write)]`: it changes when HTTP does, not when a plugin does.
pub struct Request<D> { verb: String, path: Path, body: Json, key_in: String, found: Path, shows: Json, of: PhantomData<fn() -> D> }
impl<D> Request<D> { pub fn new(verb: &str, path: impl Into<Path>, body: impl Into<Json>) -> Self { Self { verb: verb.into(), path: path.into(), body: body.into(), key_in: String::new(), found: Path::default(), shows: Json::Null, of: PhantomData } }
    /// The field of the body that takes the key; without it, it goes into the header `Idempotency-Key`.
    pub fn key_in(self, field: &str) -> Self { Self { key_in: field.into(), ..self } }
    /// Where to look whether it has arrived; `{key}` stands for the key. 404: it has not.
    pub fn found_at(self, path: impl Into<Path>) -> Self { Self { found: path.into(), ..self } }
    /// 200 is not enough: the answer has to show this value at this place. An empty list on the way there: it has not arrived. Anything else: a person looks.
    pub fn shows(self, at: &str, is: impl Display) -> Self { Self { shows: Json::obj([("at", at.into()), ("is", is.to_string().into())]), ..self } } }
impl<D> Clone for Request<D> { fn clone(&self) -> Self { Self { shows: self.shows.clone(), ..Self::new(&self.verb, self.path.clone(), self.body.clone()).key_in(&self.key_in).found_at(self.found.clone()) } } }
impl<D: Does> Field for Request<D> {
    const SHAPE: Shape = { const T: Shape = Shape::Value("text"); const fn s(name: &'static str, shape: Shape) -> Spot { Spot { name, about: "", shape, options: None, host: "", tuning: false } } Shape::Group(&[s("verb", T), s("path", T), s("body", Shape::Value("any")), s("key_in", T), s("found", T), s("shows", Shape::Value("any"))]) };
    fn read(at: Filled) -> Result<Self> { let mut at = at.group()?; let me = Self { verb: at.take("verb")?, path: Path::stored(at.take("path")?), body: at.take("body")?, key_in: at.take("key_in")?, found: Path::stored(at.take("found")?), shows: at.take("shows")?, of: PhantomData }; at.done()?; Ok(me) } }
impl<D: Does> Data for Request<D> { fn write(&self) -> Json { Json::obj([("verb", self.verb.as_str().into()), ("path", self.path.text.as_str().into()), ("body", self.body.clone()), ("key_in", self.key_in.as_str().into()), ("found", self.found.text.as_str().into()), ("shows", self.shows.clone())]) } }
impl<D: Does + Unlocks> Operation for Request<D> {
    const KEY: &'static str = match D::CLASS { Class::Looks | Class::Claims => "http.claims", Class::Same => "http.same", Class::Keyed => "http.keyed", Class::Never => "http.never" };
    const VERSION: u32 = 2; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Set { at: "/shows", json: "null" }])]; // 2: `shows`
    type Live = HttpClient; type Does = D; type Out = Json;
    fn line(&self) -> String { format!("{} {}", self.verb, self.path.text) } fn wrong(&self) -> Option<String> { self.path.wrong().or_else(|| self.found.wrong()) }
    async fn send(self, c: &HttpClient, pass: &Pass<D>) -> Result<Answer<Json>, Miss> { let line = format!("{} {}", self.verb, c.path(&self.path.text)); let h = c.signed(&line, &self.body.open_text()).await?;
        c.net.raw(pass).send(line, self.body, h, pass.any_key().map(str::to_string), &self.key_in).await.map(Answer::raw) }
    async fn find(self, c: &HttpClient, pass: &Pass<Claims>) -> Result<Found<Json>, Miss> { if self.found.text.is_empty() { return Ok(Found::CannotTell) }
        match Request::<Claims>::new("GET", Path::stored(self.found.text.replace("{key}", pass.lost_key())), Json::Null).send(c, pass).await { Ok(a) if self.shows == Json::Null => Ok(Found::Arrived(a)), Ok(a) => Ok(shown(a, &self.shows)), Err(Miss::Gone(_)) => Ok(Found::NeverArrived), Err(e) => Err(e) } }
}
/// What may stand in the body of a request: data, and a secret, which prints as `<secret>`.
pub trait Body { fn body(&self) -> Json; }
impl<T: Data> Body for T { fn body(&self) -> Json { self.write() } }
impl Body for Secret { fn body(&self) -> Json { self.seal() } }
impl Body for Option<Secret> { fn body(&self) -> Json { self.as_ref().map_or(Json::Null, Secret::seal) } }
pub fn fields<const N: usize>(f: [(&str, Json); N]) -> Json { Json::Obj(f.into_iter().filter(|f| f.1 != Json::Null).map(|(k, v)| (k.to_string(), v)).collect()) }

// ───────── OAuth 2.0: what is the same at every provider ─────────
/// `GOOGLE.page(..)`, `GOOGLE.trade(..)`, `GOOGLE.renew(..)` in the `Consent` of an account.
pub struct OAuth2 { pub authorize: &'static str, pub token: &'static str, pub scope: &'static str }
#[derive(Form)] pub struct OAuthTokens { access: Secret, refresh: Secret, until: i64 }
impl Clone for OAuthTokens { fn clone(&self) -> Self { Self { access: self.access.clone(), refresh: self.refresh.clone(), until: self.until } } }
impl OAuthTokens { /** For `Revokes`: most services end the whole consent by any of its tokens. */ pub fn into_access(self) -> Secret { self.access } }
impl Tokens for OAuthTokens { fn seal(&self) -> Json { Json::obj([("access", self.access.seal()), ("refresh", self.refresh.seal()), ("until", self.until.into())]) } }
#[derive(Gated)] pub struct Bearer { token: Secret }
impl SignHttp for Bearer { fn sign(&self, h: &mut Headers) { h.push(("authorization".into(), format!("bearer {}", self.token.expose(h)))) } }
impl OAuthTokens { pub fn bearer(self) -> Consented<Bearer> { Consented { until: Some(self.until), secret: Bearer { token: self.access } } } }
#[derive(Form)] pub struct TokenAnswer { access_token: Secret, refresh_token: Option<Secret>, expires_in: Option<i64> }
/// A code and a refresh token are spent by being used, so it is sent once. A secret in the body: the row keeps a digest and not the request.
#[derive(Write)] #[http(POST "/{+path}", never, gives = TokenAnswer)]
pub struct TokenRequest { path: String, client_id: String, client_secret: Secret, grant_type: String, redirect_uri: Option<String>, code: Option<Secret>, refresh_token: Option<Secret> }
impl OAuth2 {
    pub fn page(&self, app: &str, back_to: &str) -> String { format!("{}{}client_id={}&scope={}&response_type=code&redirect_uri={}", self.authorize, if self.authorize.contains('?') { '&' } else { '?' }, part(app), part(self.scope), part(back_to)) }
    pub async fn trade<C: Consent>(&self, token: May<TokenRequest>, app: &str, secret: &Secret, code: Secret, back_to: &str, cx: &Ops<C>) -> Result<OAuthTokens> { self.ask(token, app, secret, Some(code), None, Some(back_to.into()), cx).await }
    pub async fn renew<C: Consent>(&self, token: May<TokenRequest>, app: &str, secret: &Secret, old: OAuthTokens, cx: &Ops<C>) -> Result<OAuthTokens> { self.ask(token, app, secret, None, Some(old.refresh), None, cx).await }
    #[allow(clippy::too_many_arguments)] async fn ask<C: Consent>(&self, token: May<TokenRequest>, app: &str, secret: &Secret, code: Option<Secret>, refresh: Option<Secret>, back: Option<String>, cx: &Ops<C>) -> Result<OAuthTokens> {
        let rest = self.token.trim_start_matches("https://"); let (host, path) = rest.split_once('/').unwrap_or((rest, "")); let old = refresh.clone(); let now = cx.fix("now", world::now)?;
        let ask = TokenRequest { path: path.into(), client_id: app.into(), client_secret: secret.clone(), grant_type: if code.is_some() { "authorization_code" } else { "refresh_token" }.into(), redirect_uri: back, code, refresh_token: refresh };
        let got = cx.send(token, &Here::new(HttpClient::new(format!("https://{host}"), Auth::Nobody)), &ask).await?;
        Ok(OAuthTokens { access: got.access_token, refresh: got.refresh_token.or(old).ok_or_else(|| Fault::bad("the provider gave no refresh token"))?, until: now + got.expires_in.unwrap_or(3600) })
    }
}
/// `oauth2! { GoogleAccount: GOOGLE }` for a form with `client_id`, `client_secret` and the right `token: May<TokenRequest>`. A blanket impl would need no macro, and the orphan rule forbids it across crates.
#[macro_export]
macro_rules! oauth2 { ($C:ident: $at:expr) => { impl $crate::kind::Consent for $C { type Tokens = $crate::http::OAuthTokens;
    fn page(&self, back_to: &str) -> String { $at.page(&self.client_id, back_to) }
    async fn trade(self, code: $crate::form::Secret, back_to: &str, cx: &$crate::gate::Ops<Self>) -> $crate::Result<$crate::http::OAuthTokens> { $at.trade(self.token, &self.client_id, &self.client_secret, code, back_to, cx).await }
    async fn renew(self, old: $crate::http::OAuthTokens, cx: &$crate::gate::Ops<Self>) -> $crate::Result<$crate::http::OAuthTokens> { $at.renew(self.token, &self.client_id, &self.client_secret, old, cx).await } } } }
