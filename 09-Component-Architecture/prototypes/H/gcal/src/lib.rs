//! Google Calendar, by somebody who knows the prelude and nothing else.
use b::{json::Json, prelude::*};

// ───── account and connection ─────
const GOOGLE: OAuth2 = OAuth2 {
    authorize: "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent",
    token: "https://oauth2.googleapis.com/token",
    scope: "https://www.googleapis.com/auth/calendar",
};
/// Google account
/// A Google account that somebody has signed in to
#[derive(Form)]
pub struct GoogleAccount {
    client_id: String,
    client_secret: Secret,
}
#[component("google.calendar_account", oauth2 = GOOGLE, offers(dyn SignHttp, only "www.googleapis.com"))]
impl GoogleAccount {
    async fn run(self, cx: Cx<Self>) -> Result<Consented<Bearer>> {
        Ok(cx.from().bearer())
    }
}
/// Google Calendar
/// The calendars of one account
#[derive(Form)]
pub struct Calendar {
    #[form(host = "www.googleapis.com")]
    account: Use<dyn SignHttp2>,
}
#[component("google.calendar")]
impl Calendar {
    async fn run(self) -> Result<Open<HttpClient>> {
        Ok(Open(HttpClient::new("https://www.googleapis.com/calendar/v3", Auth::Account { account: self.account })))
    }
}

// ───── what Google says; fields that are not named here are left out ─────
#[derive(Data)]
#[form(camel)]
pub struct At {
    pub date_time: Option<String>,
    pub date: Option<String>,
}
#[derive(Data)]
pub struct CalEvent {
    #[id]
    pub id: String,
    #[id]
    pub updated: String,
    pub summary: Option<String>,
    pub start: At,
    pub end: At,
}
#[derive(Data)]
#[form(camel)]
pub struct Listing {
    pub items: Vec<CalEvent>,
    pub next_page_token: Option<String>,
    pub next_sync_token: Option<String>,
}
fn events<T>(calendar: &str) -> Get<T> {
    Get::to("/calendars/{}/events").at(calendar)
}

// ───── nodes ─────
/// List events
/// All events of a calendar
#[derive(Form)]
pub struct ListEvents {
    on: Use<Calendar>,
    calendar: String,
}
#[component("gcal.list_events")]
impl ListEvents {
    async fn run(self, cx: Cx<Self>) -> Result<Page<CalEvent, String>> {
        let page: Listing = cx.look(&self.on, events(&self.calendar).query("pageToken", cx.from())).await?;
        Ok(Page { items: page.items, next: page.next_page_token })
    }
}
/// Create event
/// Puts one event into a calendar
/// Google takes the id from us, in the body, and answers the second attempt with 409: then the event is there, and it is fetched.
#[derive(Form, Write)]
#[http(POST "/calendars/{calendar}/events", keyed = "id", found = "/calendars/{calendar}/events/{key}", gives = CalEvent)]
pub struct CreateEvent {
    #[on]
    on: Use<Calendar>,
    calendar: String,
    summary: String,
    start: At,
    end: At,
}
#[component("gcal.create_event")]
impl CreateEvent {
    async fn run(self, cx: Cx<Self>) -> Result<CalEvent> {
        cx.send_form(self).await
    }
}
/// Free and busy times
/// Of several calendars, also of several accounts
#[derive(Form)]
pub struct FreeBusy {
    calendars: Rows<BusyIn>,
    from: String,
    to: String,

}
#[derive(Form)]
pub struct BusyIn {
    on: Use<Calendar>,
    calendar: String,
}
#[derive(Write)]
#[http(POST "/freeBusy", claims)]
#[form(camel)]
pub struct AskBusy {
    time_min: String,
    time_max: String,
    items: Json,
}
#[derive(Data)]
pub struct Busy {
    pub calendar: String,
    pub start: String,
    pub end: String,
}
#[component("gcal.free_busy")]
impl FreeBusy {
    async fn run(self, cx: Cx<Self>, ask_busy: May<AskBusy>) -> Result<Vec<Busy>> {
        let mut all = vec![];
        for r in &self.calendars.rows {
            let id = r.is.calendar.clone();
            let ask = AskBusy { time_min: self.from.clone(), time_max: self.to.clone(), items: Json::List(vec![Json::obj([("id", id.write())])]) };
            let got = cx.send_each(&ask_busy, &r.name, &r.is.on, &ask).await?;
            let text = |j: &Json, k| j.get(k).str().unwrap_or("").to_string();
            let busy = got.get("calendars").get(&id).get("busy");
            all.extend(busy.list().iter().map(|b| Busy { calendar: id.clone(), start: text(b, "start"), end: text(b, "end") }));
        }
        Ok(all)
    }
}
/// Delete a series
/// Asks a person, and then deletes all events of the series
#[derive(Form, Write)]
#[http(DELETE "/calendars/{calendar}/events/{series}", same)]
pub struct DeleteSeries {
    #[on]
    on: Use<Calendar>,
    calendar: String,
    series: String,
}
#[derive(Data)]
pub struct Decision {
    pub yes: bool,
    pub note: Option<String>,
}
#[component("gcal.delete_series")]
impl DeleteSeries {
    async fn run(self, cx: Cx<Self>) -> Result<Wait<Decision, bool>> {
        let said = cx.ask(format!("Delete the series {} of {}?", self.series, self.calendar)).answer().await?;
        if said.yes {
            cx.send_form(self).await?;
        }
        Ok(Wait::done(said.yes))
    }
}
/// Find a free slot
/// Shows when a calendar is taken, for a model
#[derive(Form)]
pub struct FindSlot {
    on: Use<Calendar>,
    calendar: String,
    from: String,
    to: String,
}
#[component("gcal.find_slot")]
impl FindSlot {
    async fn run(self, cx: Cx<Self>) -> Result<Vec<Busy>> {
        let taken: Listing = cx.look(&self.on, events(&self.calendar).query("timeMin", self.from).query("timeMax", self.to)).await?;
        let text = |at: At| at.date_time.or(at.date).unwrap_or_default();
        Ok(taken.items.into_iter().map(|e| Busy { calendar: self.calendar.clone(), start: text(e.start), end: text(e.end) }).collect())
    }
}

// ───── triggers ─────
/// New or changed event
/// Starts a run for each new or changed event
#[derive(Form)]
pub struct ChangedEvent {
    on: Use<Calendar>,
    calendar: String,
}
#[derive(Data)]
pub struct Mark {
    page: Option<String>,
    sync: Option<String>,
    quiet: bool,
}
#[component("gcal.changed_event")]
impl ChangedEvent {
    async fn run(self, cx: Cx<Self>) -> Result<Polled<CalEvent, Mark>> {
        let at = cx.from().unwrap_or(Mark { page: None, sync: None, quiet: true });
        let got: Listing = match cx.look(&self.on, events(&self.calendar).query("pageToken", at.page).query("syncToken", at.sync)).await {
            Err(Fault::Gone(_)) => return Ok(Polled::of(vec![], Mark { page: None, sync: None, quiet: false })), // the token is too old: read all
            got => got?,
        };
        let mark = Mark { quiet: at.quiet && got.next_page_token.is_some(), page: got.next_page_token, sync: got.next_sync_token };
        Ok(Polled::of(if at.quiet { vec![] } else { got.items }, mark))
    }
}
/// On change
/// Google calls when a calendar has changed
#[derive(Form)]
pub struct OnChange {
    on: Use<Calendar>,
    calendar: String,

}
#[derive(Write)]
#[http(POST "/calendars/{calendar}/events/watch", never, gives = Watching)]
pub struct Watch {
    calendar: String,
    id: String,
    r#type: String,
    address: String,
    token: Secret,
}
#[derive(Data)]
#[form(camel)]
pub struct Watching {
    resource_id: String,
    expiration: Option<String>,
}
#[derive(Write)]
#[http(POST "/channels/stop", same)]
#[form(camel)]
pub struct Stop {
    id: String,
    resource_id: String,
}
#[derive(Data)]
pub struct Changed {
    pub calendar: String,
    #[id]
    pub number: String,
}
#[component("gcal.on_change", proof = Proof::Token("x-goog-channel-token"))]
impl OnChange {
    async fn run(self, cx: Cx<Self>, watch: May<Watch>, stop: May<Stop>) -> Result<Webhook<String>> {
        let (me, id) = (cx.from(), cx.from().id());
        let ask = Watch { calendar: self.calendar, id: id.clone(), r#type: "web_hook".into(), address: me.url, token: me.secret };
        let got = cx.send(watch, &self.on, &ask).await?;
        let until = got.expiration.and_then(|ms| ms.parse::<i64>().ok()).map(|ms| ms / 1000);
        let end = cx.later(&stop, &self.on, &Stop { id: id.clone(), resource_id: got.resource_id })?;
        Ok(Webhook::to(id, end).until(until))
    }
    async fn accept(self, _: &String, letter: Letter) -> Result<Heard<Changed>> {
        let number = letter.header("x-goog-message-number").to_string();
        let first = letter.header("x-goog-resource-state") == "sync";
        Ok(if first { Heard::Nothing } else { Heard::Events(vec![Changed { calendar: self.calendar.clone(), number }]) })
    }
}
pub const ENTRIES: &[ComponentDefinition] =
    entries![GoogleAccount, Calendar, ListEvents, CreateEvent, FreeBusy, DeleteSeries, FindSlot, ChangedEvent, OnChange];
