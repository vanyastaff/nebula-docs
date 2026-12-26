//! The owner of the GitHub connection. It knows nothing about `triage`.
use nb_sdk::*;
use plug_http::*;

/// One GitHub account.
#[connection("github.api", "GitHub")]
pub fn Github(base_url: Option<String>, login: On<dyn SignHttp>) -> Result<HttpTarget> {
    Ok(HttpTarget::to(base_url.unwrap_or_else(|| "https://api.github.com".into()))?.signed(login))
}
#[derive(Secret)] #[secret("github.token", dyn SignHttp)] pub struct Token { token: Sealed }
impl SignHttp for Token { fn sign(&self, h: &mut Headers, pass: &Pass) -> Result<()> { h.set("Authorization", format!("Bearer {}", self.token.open(pass))); Ok(()) } }
/// A personal access token.
#[credential("github.pat", "GitHub token", hosts = ["api.github.com", "*.github.test"])]
pub fn Pat(token: Sealed) -> Result<Leased<Token>> { Ok(Leased::for_good(Token { token })) }

// ── C1 ─────────────────────────────────────────────────────────────────────────────────────────
/// The OAuth app at GitHub: its id and its secret, sent as Basic.
#[connection("github.oauth_app", "GitHub OAuth app")]
pub fn OAuthApp(client: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://github.com")?.signed(client)) }
#[derive(Form)] pub struct Renewal { refresh_token: Sealed }
#[derive(Form)] struct Tokens { access_token: Sealed, refresh_token: Sealed, expires_at: u64 }
/// An account somebody signed in to. The same function sends the person away, takes the code, and later refreshes.
#[credential("github.oauth2", "GitHub account", hosts = ["api.github.com", "*.github.test"])]
pub async fn Account(client_id: String, scopes: Vec<String>, app: On<OAuthApp>, back: Back, since: Since<Renewal>, swap: Step<Again>) -> Result<Login<Token, Renewal>> {
    let body = match (since.mark(), back.code()) {
        (Some(old), _) => Json::map([("grant_type", Json::text("refresh_token")), ("refresh_token", old.refresh_token.write())]),
        (None, Some(code)) => Json::map([("grant_type", Json::text("authorization_code")), ("code", Json::text(code)), ("redirect_uri", Json::text(back.url()))]),
        (None, None) => return Ok(Login::Ask(format!("https://github.com/login/oauth/authorize?client_id={client_id}&scope={}&redirect_uri={}", scopes.join("+"), back.url()))),
    };
    let got: Tokens = app.send(swap, post("/login/oauth/access_token").json(body)).await?.json()?;
    Ok(Login::Have(Leased::until(got.expires_at, Token { token: got.access_token }), Renewal { refresh_token: got.refresh_token }))
}

#[derive(Form, Debug, Clone, PartialEq)] pub struct Issue { pub number: u64, pub title: String }
#[verbs]
impl Issues for On<Github> {
    /// Open issues of a repository, page by page.
    #[verb("list_issues", "List issues")]
    async fn list_issues(&self, repo: String, since: Since<u32>) -> Result<Page<Issue, u32>> {
        let page = since.mark().copied().unwrap_or(1);
        let issues: Vec<Issue> = self.read(get(path!("/repos/{+repo}/issues")).query("page", page)).await?.json()?;
        let next = (!issues.is_empty()).then_some(page + 1);
        Ok(since.page(issues, next))
    }
}
plugin! { key: "github", lock: "contract.lock", verbs: [<On<Github> as Issues>::VERBS], things: [offer_connection::<Github>(), offer_credential::<Pat>(), offer_connection::<OAuthApp>(), offer_credential::<Account>()] }
