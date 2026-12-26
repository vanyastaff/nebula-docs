//! Organiser's own check: three components nobody wrote during the tournament.
use b::{nodes::Api, prelude::*};

// 1. A credential made from a connection: GitHub App installation token
#[derive(Form)]
pub struct Issued { token: Secret, expires_in: i64 }
#[derive(Write)]
#[http(POST "/app/installations/{installation}/access_tokens", same, gives = Issued)]
pub struct IssueToken { installation: i64 }
#[derive(Gated)]
pub struct InstallationToken { token: Secret }
impl SignHttp for InstallationToken { fn sign(&self, h: &mut Headers) { h.push(("authorization".into(), format!("token {}", self.token.expose(h)))) } }
/// GitHub App installation
#[derive(Form)]
pub struct AppInstallation { app: Use<Api>, installation: i64 }
#[component("github.app_installation", offers(dyn SignHttp, only "own.github"))]
impl AppInstallation {
    async fn run(self, cx: Cx<Self>, issue: May<IssueToken>) -> Result<Grant<InstallationToken>> {
        let made = cx.send(issue, &self.app, &IssueToken { installation: self.installation }).await?;
        Ok(Grant { secret: InstallationToken { token: made.token }, until: Some(made.expires_in) })
    }
}

// 2. A write without a key that can be looked up: a GitHub release
#[derive(Data)]
pub struct Release { id: i64, tag_name: String }
#[derive(Write)]
#[http(POST "/repos/{+repo}/releases", never, found = "/repos/{+repo}/releases/tags/{tag_name}", shows = "/tag_name={tag_name}", gives = Release)]
pub struct CreateRelease { repo: String, tag_name: String, body: String }
/// Publish a release
#[derive(Form)]
pub struct PublishRelease { github: Use<Api>, repo: String, tag: String, notes: String }
#[component("github.publish_release")]
impl PublishRelease {
    async fn run(self, cx: Cx<Self>, create: May<CreateRelease>) -> Result<Release> {
        cx.send(create, &self.github, &CreateRelease { repo: self.repo, tag_name: self.tag, body: self.notes }).await
    }
}

// 3. A long poll whose offset is the acknowledgement: Telegram
#[derive(Data)]
pub struct Update { #[id] update_id: i64, text: String }
#[derive(Data)]
pub struct Updates { result: Vec<Update> }
/// New Telegram message
#[derive(Form)]
pub struct OnMessage { bot: Use<Api> }
#[component("telegram.on_message")]
impl OnMessage {
    async fn run(self, cx: Cx<Self>) -> Result<Polled<Update, i64>> {
        let from = cx.from().unwrap_or(0);
        let got: Updates = cx.look(&self.bot, Get::to("/getUpdates").query("offset", from)).await?;
        let next = got.result.last().map_or(from, |u| u.update_id + 1);
        Ok(Polled::of(got.result, next))
    }
}
pub const ENTRIES: &[ComponentDefinition] = entries![Account, Filter, Budget, WriteCsv, CountLines, LdapLookup, AppInstallation, PublishRelease, OnMessage, OnChat, OnFeed];

// 4. A step that holds a login itself, as #1259 allows today: a protocol nobody made a connection for
/// Look a person up in a directory
#[derive(Form)]
pub struct LdapLookup { server: String, login: Use<b::nodes::BasicAuth>, person: String }
#[component("ldap.lookup", opens_login = "LDAP binds with the password in the first packet")]
impl LdapLookup {
    async fn run(self, cx: Cx<Self>) -> Result<String> {
        let login = self.login.now().await?;
        let bind = format!("{}|{}", login.user, cx.reveal(&login.password)); // the first packet of a home-made client
        Ok(format!("{} at {}, bound with {} bytes", self.person, self.server, bind.len()))
    }
}

// ── what `ActionResult` of main has and the tournament had not asked for ──
/// `Skip`, `Drop`, `MultiOutput`: every port that is `Some` fires, each with its own value
#[derive(Ports)]
pub struct Split { matched: Option<Vec<Json>>, rest: Option<Vec<Json>> }
/// Filter
#[derive(Form)]
pub struct Filter { items: Vec<Json>, field: String, is: String }
#[component("core.filter")]
impl Filter {
    async fn run(self) -> Result<Pick<Split>> {
        let (yes, no): (Vec<_>, Vec<_>) = self.items.into_iter().partition(|i| i.get(&self.field).str() == Some(&self.is));
        Ok(Pick(Split { matched: (!yes.is_empty()).then_some(yes), rest: (!no.is_empty()).then_some(no) }))
    }
}
/// `Terminate`: only a component that says `Stops` can end the run
/// Stop if the budget is spent
#[derive(Form)]
pub struct Budget { spent: i64, limit: i64 }
#[component("core.budget")]
impl Budget {
    async fn run(self) -> Result<Stops<i64>> {
        if self.limit == 0 { return Ok(Stops::Finished("nothing to spend".into())) }
        Ok(if self.spent > self.limit { Stops::Failed { code: "over_budget".into(), why: format!("{} of {}", self.spent, self.limit) } } else { Stops::GoOn(self.limit - self.spent) })
    }
}
/// `ActionOutput::Binary` and `Reference`: a file is a value that points at the bytes
#[derive(Form)]
pub struct WriteCsv { rows: Vec<Json>, column: String }
#[component("csv.write")]
impl WriteCsv {
    async fn run(self, cx: Cx<Self>) -> Result<File> {
        let text = self.rows.iter().map(|r| format!("{}\n", r.get(&self.column).str().unwrap_or(""))).collect::<String>();
        Ok(cx.file("rows.csv", "text/csv", text.into_bytes()))
    }
}
/// Count the lines of a file
#[derive(Form)]
pub struct CountLines { file: File }
#[component("file.count_lines")]
impl CountLines {
    async fn run(self, cx: Cx<Self>) -> Result<i64> { Ok(cx.bytes(&self.file)?.iter().filter(|b| **b == b'\n').count() as i64) }
}

// ── what `nebula-resource` and `nebula-credential` have and the tournament had not asked for ──
#[derive(Data)] pub struct Me { login: String }
/// The token goes in the body, so the row keeps a digest and not the request
#[derive(Write)] #[http(DELETE "/applications/{app}/token", same)] pub struct RevokeToken { app: String, access_token: Secret }
const AT: b::http::OAuth2 = b::http::OAuth2 { authorize: "https://own.id/authorize", token: "https://own.id/token", scope: "all" };
/// An account that can be checked and taken back at the service
#[derive(Form)] pub struct Account { client_id: String, client_secret: Secret }
#[component("own.account", oauth2 = AT, offers(dyn SignHttp))]
impl Account {
    async fn run(self, cx: Cx<Self>) -> Result<Consented<b::http::Bearer>> { Ok(cx.from().bearer()) }
    async fn check(live: std::sync::Arc<b::http::Bearer>, pass: &Pass<Looks>) -> Result<String, Miss> {
        struct As(std::sync::Arc<b::http::Bearer>); impl SignHttp2 for As { fn sign(&self, r: &mut Wire<'_>) { SignHttp::sign(&*self.0, r.headers) } }
        let client = HttpClient::new("https://own.id", Auth::signed(std::sync::Arc::new(As(live)))); Ok(Get::<Me>::to("/me").send(&client, pass).await?.read()?.login)
    }
    async fn revoke(self, tokens: OAuthTokens, cx: &Ops<Self>, revoke: May<RevokeToken>) -> Result<()> { let client = cx.service(HttpClient::new("https://own.id", Auth::Nobody)); cx.send(revoke, &client, &RevokeToken { app: self.client_id, access_token: tokens.into_access() }).await.map(drop) }
}

// ── what the triggers of main have and the tournament had not asked for ──
/// A socket, as a client crate gives it: here the tests play the service.
pub struct Socket { host: String }
impl Socket {
    async fn open(host: &str, token: &str, after: i64) -> Result<Self> { b::world::at(host, |s| s.log.push(format!("open {token} after {after}"))); Ok(Self { host: host.into() }) }
    async fn read(&mut self) -> Result<Chat> {
        let got = b::world::at(&self.host, |s| s.replies.get_mut("frame").filter(|r| !r.is_empty()).map(|r| r.remove(0))).ok_or_else(|| Fault::bad("the line is closed"))?;
        Chat::read(b::form::Filled::of(got))
    }
    async fn say(&mut self, text: String) { b::world::at(&self.host, |s| s.log.push(text)) }
}
#[derive(Data)]
pub struct Chat { #[id] seq: i64, text: String }
/// On chat message
#[derive(Form)]
pub struct OnChat { host: String, login: Use<b::nodes::BasicAuth> }
#[component("chat.on_message", opens_login = "the token opens the socket", pace = Pace::every(5).idle_up_to(300))]
impl OnChat {
    async fn run(self, cx: Cx<Self>) -> Result<Listening<Socket>> {
        let login = self.login.now().await?;
        Ok(Listening(Socket::open(&self.host, cx.reveal(&login.password), cx.from().unwrap_or(0)).await?))
    }
    async fn next(self, socket: &mut Socket) -> Result<Polled<Chat, i64>> {
        let chat = socket.read().await?;
        let seq = chat.seq;
        Ok(Polled::of(vec![chat], seq))
    }
    async fn stored(socket: &mut Socket, seq: &i64) -> Result<()> { socket.say(format!("ack {seq}")).await; Ok(()) }
}
#[derive(Data)]
pub struct Entry { #[id] id: i64 }
/// On feed entry
/// Reads page after page; a page that fails does not lose the ones before it
#[derive(Form)]
pub struct OnFeed { site: Use<Api> }
#[component("feed.on_entry", pace = Pace::every(300).idle_up_to(3600))]
impl OnFeed {
    async fn run(self, cx: Cx<Self>) -> Result<Polled<Entry, i64>> {
        let (mut all, mut mark) = (vec![], cx.from().unwrap_or(0));
        loop {
            let page: Result<Vec<Entry>> = cx.look(&self.site, Get::to("/feed").query("after", mark)).await;
            match page {
                Ok(page) if page.is_empty() => return Ok(Polled::of(all, mark)),
                Ok(page) => { mark = page.iter().map(|e| e.id).max().unwrap_or(mark); all.extend(page) }
                Err(why) if all.is_empty() => return Err(why),
                Err(why) => return Ok(Polled::of(all, mark).broke(why)),
            }
        }
    }
}
