//! Slack: a person pastes the address, Slack gives the secret, signs time and raw body, and asks a question first.
use nb_sdk::*;
use plug_http::ApiKey;

#[derive(Form)]
pub struct Mention { event_id: String, channel: String, user: String, text: String }
impl Event for Mention { fn once(&self) -> String { self.event_id.clone() } }
#[derive(Form)]
pub struct Mentions { channel: Option<String> }

fn signed(l: &Letter) -> Vec<u8> { [b"v0:", l.header("X-Slack-Request-Timestamp").as_bytes(), b":", &l.body].concat() }
impl Hears for Mentions {
    type Event = Mention;
    const PROOF: Proof = Proof::hmac("X-Slack-Signature", "v0=").over(signed).fresh("X-Slack-Request-Timestamp", 300);
    fn hear(&self, letter: &Letter) -> Result<Heard<Mention>> {
        let (body, field) = (letter.json()?, |j: &Json, k: &str| String::read(j.get(k)));
        if body.get("type").as_str() == Some("url_verification") { return Ok(Heard::Say(field(&body, "challenge")?)) }
        let e = body.get("event");
        let m = Mention { event_id: field(&body, "event_id")?, channel: field(e, "channel")?, user: field(e, "user")?, text: field(e, "text")? };
        let ours = self.channel.as_ref().is_none_or(|c| *c == m.channel);
        Ok(if ours { Heard::Events(vec![m]) } else { Heard::Nothing })
    }
}
/// Starts a run when somebody mentions the app. Paste the address of this trigger into the settings of the app.
#[verb("on_mention", "On mention")]
pub fn on_mention(app: On<ApiKey>, channel: Option<String>, door: Door) -> Result<Hook<Mentions>> {
    Ok(door.listen(app.name("key"), Mentions { channel }))
}
plugin! { key: "slack", lock: "locks/slack.lock", actions: [on_mention] }
