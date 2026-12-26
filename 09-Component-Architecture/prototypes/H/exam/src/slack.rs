//! Slack events: a person pastes the address, Slack has a secret of its own and signs time and body.
use b::prelude::*;

#[derive(Data)]
pub struct Mention { #[id] event_id: String, channel: String, user: String, text: String }
#[derive(Data)]
pub struct Said { channel: String, user: String, text: String }
#[derive(Data)]
pub struct Body { challenge: Option<String>, event_id: Option<String>, event: Option<Said> }

/// Slack mention
#[derive(Form)]
pub struct OnMention { signing_secret: Secret, channel: Option<String> }
#[component("slack.on_mention", proof = Proof::hmac("X-Slack-Signature").prefix("v0=").over(|l| format!("v0:{}:{}", l.header("X-Slack-Request-Timestamp"), l.raw)), paste = "Slack app > Event Subscriptions > Request URL")]
impl OnMention {
    async fn run(self) -> Result<Webhook<()>> { Ok(Webhook::pasted(())) }
    fn secret(&self) -> Option<&Secret> { Some(&self.signing_secret) }
    async fn accept(self, _: &(), letter: Letter) -> Result<Heard<Mention>> {
        let body: Body = letter.read()?;
        if let Some(word) = body.challenge { return Ok(Heard::Reply(word)) }
        let (Some(event_id), Some(e)) = (body.event_id, body.event) else { return Ok(Heard::Nothing) };
        if self.channel.is_some_and(|c| c != e.channel) { return Ok(Heard::Nothing) }
        Ok(Heard::Events(vec![Mention { event_id, channel: e.channel, user: e.user, text: e.text }]))
    }
}
