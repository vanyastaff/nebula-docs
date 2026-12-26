//! Airtable: a letter that says only "something changed". The changes are read with a cursor; the hook ends after seven days; Airtable makes the secret.
use b::{json::Json, nodes::Api, prelude::*};

#[derive(Form)]
pub struct Made { id: String, #[form(name = "macSecretBase64")] secret: Secret, #[form(name = "expirationTime")] ends: i64 }
#[derive(Data)]
pub struct Change { #[id] #[form(name = "baseTransactionNumber")] number: i64, timestamp: String }
#[derive(Data)]
pub struct Payloads { payloads: Vec<Change>, cursor: i64, #[form(name = "mightHaveMore")] more: bool }
#[derive(Data)]
pub struct Place { id: String, cursor: i64 }

#[derive(Write)]
#[http(POST "/v0/bases/{base}/webhooks", never, gives = Made)]
pub struct AddHook { base: String, #[form(name = "notificationUrl")] url: String, specification: Json }
#[derive(Write)]
#[http(DELETE "/v0/bases/{base}/webhooks/{id}", same)]
pub struct RemoveHook { base: String, id: String }

/// On change
/// Starts a run for each change in a base
#[derive(Form)]
pub struct OnChange { airtable: Use<Api>, base: String, what: Json }
#[component("airtable.on_change", proof = Proof::hmac("X-Airtable-Content-MAC").key64())]
impl OnChange {
    async fn run(self, cx: Cx<Self>, add: May<AddHook>, remove: May<RemoveHook>) -> Result<Webhook<Place>> {
        let made = cx.send(add, &self.airtable, &AddHook { base: self.base.clone(), url: cx.from().url, specification: self.what }).await?;
        let end = cx.later(&remove, &self.airtable, &RemoveHook { base: self.base, id: made.id.clone() })?;
        Ok(Webhook::to(Place { id: made.id, cursor: 1 }, end).until(Some(made.ends)).proved_by(made.secret))
    }
    async fn accept(self, sub: &Place, _: Letter, cx: &Ops<Self>) -> Result<Heard<Change>> {
        let (mut all, mut at) = (vec![], sub.clone());
        loop {
            let page: Payloads = cx.look(&self.airtable, Get::to("/v0/bases/{}/webhooks/{}/payloads").at(&self.base).at(&at.id).query("cursor", at.cursor)).await?;
            all.extend(page.payloads);
            at.cursor = page.cursor;
            if !page.more { cx.keep(&at); return Ok(Heard::Events(all)) }
        }
    }
}
