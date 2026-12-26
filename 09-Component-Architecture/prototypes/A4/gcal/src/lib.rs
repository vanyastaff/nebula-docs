//! Google Calendar. Started from the plugin that the people attacker of round 2 wrote; eight components, `ask` and `delete` are one now.
use nb_sdk::*;
use plug_http::*;

// ── account and connection ──
#[derive(Form)] struct Tokens { access_token: Sealed, refresh_token: Sealed, expires_at: u64 }
#[derive(Form)] pub struct Renewal { refresh_token: Sealed }
#[derive(Secret)] #[secret("google.token", dyn SignHttp)] pub struct Token(Sealed);
impl SignHttp for Token { fn sign(&self, h: &mut Headers, pass: &Pass) -> Result<()> { h.set("Authorization", format!("Bearer {}", self.0.open(pass))); Ok(()) } }
/// The OAuth client at Google.
#[connection("google.oauth_app", "Google OAuth app")]
pub fn OAuthApp(client: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://oauth2.googleapis.com")?.signed(client)) }
/// A Google account somebody signed in to.
#[credential("google.calendar_account", "Google account", hosts = ["www.googleapis.com"])]
pub async fn Account(client_id: String, app: On<OAuthApp>, back: Back, since: Since<Renewal>, swap: Step<Again>) -> Result<Login<Token, Renewal>> {
    let body = match (since.mark(), back.code()) {
        (Some(old), _) => Json::map([("grant_type", Json::text("refresh_token")), ("refresh_token", old.refresh_token.write())]),
        (None, Some(code)) => Json::map([("grant_type", Json::text("authorization_code")), ("code", Json::text(code)), ("redirect_uri", Json::text(back.url()))]),
        (None, None) => return Ok(Login::Ask(format!("https://accounts.google.com/o/oauth2/v2/auth?client_id={client_id}&scope=https://www.googleapis.com/auth/calendar&access_type=offline&redirect_uri={}", back.url()))),
    };
    let got: Tokens = app.send(swap, post("/token").json(body)).await?.json()?;
    Ok(Login::Have(Leased::until(got.expires_at, Token(got.access_token)), Renewal { refresh_token: got.refresh_token }))
}
/// Google Calendar for one account.
#[connection("google.calendar", "Google Calendar")]
pub fn Calendar(account: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://www.googleapis.com/calendar/v3")?.signed(account)) }

// ── forms: only the fields we use; Google sends more ──
#[derive(Form, Debug, Clone)] pub struct CalEvent { id: String, updated: String, summary: Option<String>, start: String, end: String }
impl Event for CalEvent { fn once(&self) -> String { format!("{}@{}", self.id, self.updated) } }
#[derive(Form)] struct Listing { items: Vec<CalEvent>, #[name = "nextPageToken"] page: Option<String>, #[name = "nextSyncToken"] sync: Option<String> }
#[derive(Form, Clone, Default)] pub struct Mark { page: Option<String>, sync: Option<String>, seen: Option<bool> }
#[derive(Form)] pub struct Channel { calendar: String, id: String, resource: String, ends: u64 }
#[derive(Form)] struct Watched { #[name = "resourceId"] resource: String, expiration: u64 }
#[derive(Form)] pub struct Changed { calendar: String, number: String }
impl Event for Changed { fn once(&self) -> String { self.number.clone() } }
#[derive(Form)] pub struct Busy { calendar: String, from: String, to: String }
#[derive(Form)] pub struct Whose { account: Option<String>, calendar: String }
#[derive(Form)] pub struct Decision { yes: bool, note: Option<String> }

#[verbs]
impl Events for On<Calendar> {
    /// Lists the events of a calendar.
    #[verb("list_events", "List events")]
    async fn list_events(&self, calendar: String, since: Since<String>) -> Result<Page<CalEvent, String>> {
        let mut ask = get(path!("/calendars/{calendar}/events"));
        if let Some(p) = since.mark() { ask = ask.query("pageToken", p) }
        let l: Listing = self.read(ask).await?.json()?;
        Ok(since.page(l.items, l.page))
    }
    /// Creates an event, never twice: Google takes our key as the id of the event.
    #[verb("create_event", "Create event")]
    async fn create_event(&self, calendar: String, summary: String, start: String, end: String, create: Step<Once>) -> Result<CalEvent> {
        let body = Json::map([("summary", summary.write()), ("start", start.write()), ("end", end.write())]);
        self.send(create, post(path!("/calendars/{calendar}/events")).json(body).once_at("/id")).await?.json()
    }
    /// Starts a run for each new or changed event.
    #[verb("changed_event", "New or changed event")]
    async fn changed_event(&self, calendar: String, since: Since<Mark>) -> Result<Feed<CalEvent, Mark>> {
        let at = since.mark().cloned().unwrap_or_default();
        let all = get(path!("/calendars/{calendar}/events"));
        let ask = match (&at.page, &at.sync) { (Some(p), _) => all.query("pageToken", p), (_, Some(s)) => all.query("syncToken", s), _ => all };
        let l: Listing = match self.read(ask).await {
            Err(f) if f.why == Why::Gone => return Ok(since.feed(vec![], Mark { seen: Some(true), ..Mark::default() })),     // the token is too old: read everything again
            answer => answer?.json()?,
        };
        let seen = at.seen == Some(true);                                       // the first round only learns what is there
        Ok(since.feed(if seen { l.items } else { vec![] }, Mark { seen: Some(seen || l.page.is_none()), page: l.page, sync: l.sync }))
    }
    /// Google calls when a calendar has changed.
    #[verb("on_change", "On change (push)")]
    async fn on_change(&self, calendar: String, watch: Step<Write>, door: Door) -> Result<Hook<Channel>> {
        let body = Json::map([("id", door.id().write()), ("type", Json::text("web_hook")), ("address", Json::text(door.url())), ("token", door.secret())]);
        let w: Watched = self.send(watch, post(path!("/calendars/{calendar}/events/watch")).json(body)).await?.json()?;
        Ok(self.hook(Channel { calendar, id: door.id(), resource: w.resource, ends: w.expiration / 1000 }))
    }
    /// Asks a person, then deletes a whole series.
    #[verb("delete_series", "Delete a series after a yes")]
    async fn delete_series(&self, calendar: String, series: String, person: AnswerAt<Decision>, remove: Step<Again>) -> Result<Asks<Decision, bool>> {
        let Some(yes) = person.said().map(|d| d.yes) else { return Ok(person.wait()) };
        if yes { self.send(remove, delete(path!("/calendars/{calendar}/events/{series}"))).await?; }
        Ok(Asks::Done(yes))
    }
    /// Finds free time in a calendar, for a model.
    #[verb("find_slot", "Find a free slot")]
    async fn find_slot(&self, #[show(label = "Calendar id")] calendar: String, #[show(label = "Earliest start, RFC 3339")] from: String, #[show(label = "Latest end, RFC 3339")] to: String) -> Result<Vec<Busy>> {
        let l: Listing = self.read(get(path!("/calendars/{calendar}/events")).query("timeMin", from).query("timeMax", to)).await?.json()?;
        Ok(l.items.into_iter().map(|e| Busy { calendar: calendar.clone(), from: e.start, to: e.end }).collect())
    }
}
impl Ends for Channel { type On = Calendar; fn end(&self) -> HttpWrite { post("/channels/stop").json(Json::map([("id", self.id.write()), ("resourceId", self.resource.write())])) } }
impl Hears for Channel {
    type Event = Changed;
    const PROOF: Proof = Proof::Token("X-Goog-Channel-Token");
    fn until(&self) -> Option<u64> { Some(self.ends) }
    fn hear(&self, l: &Letter) -> Result<Heard<Changed>> {
        if l.header("X-Goog-Resource-State") == "sync" { return Ok(Heard::Nothing) }
        Ok(Heard::Events(vec![Changed { calendar: self.calendar.clone(), number: format!("{}/{}", self.id, l.header("X-Goog-Message-Number")) }]))
    }
}
/// Free and busy times of several calendars, also of several accounts.
#[verb("free_busy", "Free/busy")]
pub async fn free_busy(accounts: Among<Calendar>, calendars: Vec<Whose>, from: String, to: String, ask: Look<PostRead>) -> Result<Vec<Busy>> {
    let mut all = vec![];
    for c in &calendars {
        let search = post_that_only_reads("/freeBusy", Json::map([("timeMin", from.write()), ("timeMax", to.write()), ("id", c.calendar.write())]));
        all.extend(accounts.get(c.account.as_deref())?.look(&ask, search).await?.json::<Vec<Busy>>()?);
    }
    Ok(all)
}
plugin! { key: "gcal", lock: "contract.lock", actions: [Events for Calendar, free_busy], connections: [Calendar, OAuthApp], credentials: [Account] }
