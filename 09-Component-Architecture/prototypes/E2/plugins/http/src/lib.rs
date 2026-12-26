//! `http.api`: one slot for every sign-in there is and will be. Depends on the sdk only. Main's config, main's v1 slots.
use sdk::{http::*, *};
use std::sync::Arc;
form! { pub struct ApiConfig { base_url: String, api_key_header: Option<String>, request_timeout_ms: Option<i64> } }
needs! { pub struct ApiNeeds { login: Option<On<dyn HttpAuth>> } }
const V1: [&str; 8] = ["bearer_token", "api_key", "basic_auth", "oauth2", "github", "google", "microsoft", "slack"];
#[component(Resource, key = "http.api", name = "HTTP API", about = "One API and how to sign in to it", config = ApiConfig, needs = ApiNeeds, version = (2, 0), upgrades = vec![Upgrade::from(1, 0).join_needs(&V1, "login")])]
pub struct Api;
impl Resource for Api {
    type Live = Http;
    async fn open(c: &ApiConfig, n: &ApiNeeds, _: &Inside) -> Result<Http, Fault> { Ok(Http { base: c.base_url.clone(), login: n.login.clone(), key_header: c.api_key_header.clone().unwrap_or("X-API-Key".into()) }) }
    /// Every request reads the login anew, so a new one needs no new client.
    async fn rotated(_: &Http, _: &ApiNeeds, _: &str) -> Result<Rotation, Fault> { Ok(Rotation::Applied) }
}
form! { pub struct RequestForm { method: String, path: String, body: Option<Json>, /* the service honours `Idempotency-Key` */ once: Option<bool> } }
#[component(Call, key = "http.request", name = "HTTP request", about = "Calls an API", config = RequestForm, needs = Only<Api>)]
pub struct HttpRequest;
impl Call for HttpRequest {
    type Output = Json;
    async fn run(f: RequestForm, n: &Only<Api>, _: &Cx) -> Result<Json, Fault> {
        let (path, body) = (f.path, f.body.unwrap_or_default());
        match f.method.as_str() {
            "GET" => n.on.run(Get::to(path)).await,
            "PUT" => n.on.run(Put::to(path).body(body)).await,
            "DELETE" => n.on.run(Delete::to(path)).await,
            "PATCH" => n.on.run(Patch::to(path).body(body)).await,
            "POST" if f.once == Some(true) => n.on.run(PostOnce::to(path).body(body)).await,
            "POST" => n.on.run(Post::to(path).body(body)).await,
            other => bad(format!("no method `{other}`")),
        }
    }
}
form! { pub struct BasicSetup { user: String, password: String } }
#[component(Credential, key = "http.basic", name = "Basic auth", about = "User and password", config = BasicSetup, version = (2, 0), upgrades = vec![Upgrade::from(1, 0).move_value("/login", "/user")])]
pub struct Basic;
pub struct UserPassword(BasicSetup);
impl HttpAuth for UserPassword { fn sign(&self, _: &Signing<'_>, h: &mut Vec<(String, String)>) { h.push(("authorization".into(), format!("basic {}:{}", self.0.user, self.0.password))) } }
impl Credential for Basic {
    type Live = UserPassword; type State = BasicSetup;
    async fn obtain(s: &BasicSetup, _: &()) -> Result<BasicSetup, Fault> { Ok(s.clone()) }
    fn live(s: &BasicSetup) -> UserPassword { UserPassword(s.clone()) }
    fn gives() -> Gives<UserPassword> { Gives::none().ability::<dyn HttpAuth>(|live: Arc<_>| live) }
}
form! { pub struct KeySetup { key: String } }
/// A bare key. The API says which header it goes into, so one key serves two APIs with two headers.
#[component(Credential, key = "http.api_key", name = "API key", about = "A key in a header", config = KeySetup)]
pub struct ApiKey;
#[component(Credential, key = "http.bearer", name = "Bearer token", about = "A token", config = KeySetup)]
pub struct Bearer;
pub struct Bare(String); pub struct Token(String);
impl HttpAuth for Bare { fn sign(&self, to: &Signing<'_>, h: &mut Vec<(String, String)>) { h.push((to.key_header.into(), self.0.clone())) } }
impl HttpAuth for Token { fn sign(&self, _: &Signing<'_>, h: &mut Vec<(String, String)>) { h.push(("authorization".into(), format!("bearer {}", self.0))) } }
macro_rules! key { ($c:ident, $l:ident) => { impl Credential for $c { type Live = $l; type State = KeySetup; async fn obtain(s: &KeySetup, _: &()) -> Result<KeySetup, Fault> { Ok(s.clone()) } fn live(s: &KeySetup) -> $l { $l(s.key.clone()) } fn gives() -> Gives<$l> { Gives::none().ability::<dyn HttpAuth>(|l| l) } } } } key!(ApiKey, Bare); key!(Bearer, Token);
