//! A DNS record: look, then create, change, or do nothing.
use b::{nodes::Api, prelude::*};

#[derive(Data)]
pub struct Rec { id: String, content: String }
#[derive(Data)]
pub struct Found { result: Vec<Rec> }
#[derive(Data)]
pub struct Made { result: Rec }
#[derive(Data)]
pub struct Upserted { pub id: String, pub changed: bool }

#[derive(Write)]
#[http(POST "/zones/{zone}/dns_records", never, gives = Made)]
pub struct CreateRecord { zone: String, name: String, r#type: String, content: String }
#[derive(Write)]
#[http(PUT "/zones/{zone}/dns_records/{id}", same, gives = Made)]
pub struct ChangeRecord { zone: String, id: String, name: String, r#type: String, content: String }

/// Set a DNS record
/// Whether it exists or not
#[derive(Form)]
pub struct DnsUpsert { on: Use<Api>, zone: String, name: String, r#type: String, content: String }
#[component("cloudflare.dns_upsert")]
impl DnsUpsert {
    async fn run(self, cx: Cx<Self>, create: May<CreateRecord>, change: May<ChangeRecord>) -> Result<Upserted> {
        let Self { on, zone, name, r#type, content } = self;
        let found: Found = cx.look(&on, Get::to("/zones/{}/dns_records").at(&zone).query("type", &r#type).query("name", &name)).await?;
        let made = match found.result.into_iter().next() {
            Some(r) if r.content == content => return Ok(Upserted { id: r.id, changed: false }),
            Some(r) => cx.send(change, &on, &ChangeRecord { zone, id: r.id, name, r#type, content }).await?,
            None => cx.send(create, &on, &CreateRecord { zone, name, r#type, content }).await?,
        };
        Ok(Upserted { id: made.result.id, changed: true })
    }
}
