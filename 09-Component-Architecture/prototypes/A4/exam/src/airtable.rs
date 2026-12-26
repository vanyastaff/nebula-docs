//! Airtable: a letter only says "something changed". It ends after seven days, and Airtable makes the secret.
use nb_sdk::*;
use plug_http::{HttpApi, HttpWrite, delete, get, path, post};

#[derive(Form)]
pub struct Made { id: String, #[name = "macSecretBase64"] secret: Sealed, #[name = "expirationTime"] ends: u64 }
#[derive(Form)]
pub struct Webhook { base: String, id: String, ends: u64 }
#[derive(Form)]
pub struct Change { #[name = "baseTransactionNumber"] number: u64, timestamp: String }
impl Event for Change { fn once(&self) -> String { self.number.to_string() } }
#[derive(Form)]
pub struct Payloads { payloads: Vec<Change>, cursor: u64, #[name = "mightHaveMore"] more: bool }

impl Ends for Webhook {
    type On = HttpApi;
    fn end(&self) -> HttpWrite { delete(path!("/v0/bases/{self.base}/webhooks/{self.id}")) }
}
impl Hears for Webhook {
    type Event = Change;
    const PROOF: Proof = Proof::hmac("X-Airtable-Content-MAC", "hmac-sha256=").base64_key();
    fn until(&self) -> Option<u64> { Some(self.ends) }
    fn hear(&self, _: &Letter) -> Result<Heard<Change>> { Ok(Heard::Look) }
}
impl Looks for Webhook {
    type Mark = u64;
    async fn look(&self, on: &On<HttpApi>, since: Since<u64>) -> Result<Feed<Change, u64>> {
        let (mut all, mut cursor) = (vec![], since.mark().copied().unwrap_or(1));
        loop {
            let ask = get(path!("/v0/bases/{self.base}/webhooks/{self.id}/payloads")).query("cursor", cursor);
            let p: Payloads = on.read(ask).await?.json()?;
            all.extend(p.payloads);
            cursor = p.cursor;
            if !p.more { return Ok(since.feed(all, cursor)) }
        }
    }
}
#[verbs]
impl Airtable for On<HttpApi> {
    /// Starts a run for each change in a base.
    #[verb("on_change", "On change")]
    async fn on_change(&self, base: String, what: Json, door: Door, add: Step<Write>) -> Result<Watch<Webhook>> {
        let body = Json::map([("notificationUrl", Json::text(door.url())), ("specification", what)]);
        let ask = post(path!("/v0/bases/{base}/webhooks")).json(body).secret_answer("/macSecretBase64");
        let Made { id, secret, ends } = self.send(add, ask).await?.json()?;
        Ok(self.hook(Webhook { base, id, ends }).proved_by(secret).looks())
    }
}
plugin! { key: "airtable", lock: "locks/airtable.lock", actions: [Airtable for HttpApi] }
