//! Stripe: refund a charge. Above a limit the rooms are told and a person says yes first.
use b::{nodes::Api, prelude::*};
pub mod four;

#[derive(Data)]
pub struct Charge { amount: i64, currency: String }
#[derive(Data)]
pub struct Refund { id: String }
#[derive(Data)]
pub struct Yes { pub ok: bool }

#[derive(Write)]
#[http(POST "/v1/refunds", keyed, gives = Refund)]
pub struct MakeRefund { charge: String, amount: i64 }
#[derive(Write)]
#[http(POST "/chat.postMessage", never)]
pub struct Tell { channel: String, text: String }

#[derive(Form)]
pub struct Room { chat: Use<Api>, channel: String }
/// Refund a charge
/// A large refund waits for a yes, and the rooms are told
#[derive(Form)]
pub struct RefundWithYes { stripe: Use<Api>, charge: String, limit: i64, rooms: Rows<Room> }
#[component("stripe.refund_with_yes")]
impl RefundWithYes {
    async fn run(self, cx: Cx<Self>, tell: May<Tell>, refund: May<MakeRefund>) -> Result<Wait<Yes, String>> {
        let c: Charge = cx.look(&self.stripe, Get::to("/v1/charges/{}").at(&self.charge)).await?;
        if c.amount > self.limit {
            for room in &self.rooms.rows {
                let text = format!("Refund {} {}?", c.amount, c.currency);
                cx.send_each(&tell, &room.name, &room.is.chat, &Tell { channel: room.is.channel.clone(), text }).await?;
            }
            if !cx.ask("Refund?").within(86_400).await?.is_some_and(|y| y.ok) { return Ok(Wait::done("refused".into())) }
        }
        let made = cx.send(refund, &self.stripe, &MakeRefund { charge: self.charge, amount: c.amount }).await?;
        Ok(Wait::done(made.id))
    }
}
pub const ENTRIES: &[ComponentDefinition] = entries![lock "../mine.lock"; RefundWithYes];
