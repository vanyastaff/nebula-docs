//! A loop that writes in every round: each round is a turn with a step of its own.
use nb_sdk::*;
use plug_http::{HttpApi, get, path, post};

#[derive(Form)]
pub struct Invoice { paid: bool }

#[verbs]
impl Reminders for On<HttpApi> {
    /// Reminds once a day until the invoice is paid. Says how often.
    #[verb("remind", "Remind until it is paid")]
    async fn remind(&self, invoice: String, now: Now, since: Since<u32>, tell: Step<Write>) -> Result<Turn<u32, u32>> {
        let (sent, next) = since.into_mark();
        let sent = sent.unwrap_or(0);
        let i: Invoice = self.read(get(path!("/invoices/{invoice}"))).await?.json()?;
        if i.paid { return Ok(Turn::Done(sent)) }
        self.send(tell, post(path!("/invoices/{invoice}/remind"))).await?;
        Ok(next.sleep(sent + 1, now.0 + 86_400))
    }
}
plugin! { key: "remind", lock: "locks/remind.lock", actions: [Reminders for HttpApi] }
