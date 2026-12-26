//! DNS: read, then create, change or do nothing.
use nb_sdk::*;
use plug_http::{HttpApi, get, path, post, put};

#[derive(Form)]
pub struct Record { id: String, content: String }
#[derive(Form)]
pub struct Found { result: Vec<Record> }
#[derive(Form)]
pub struct Made { result: Record }
#[derive(Form)]
pub struct Upserted { id: String, changed: bool }

#[verbs]
impl Dns for On<HttpApi> {
    /// Sets a DNS record, whether it exists or not.
    #[verb("upsert", "Set a DNS record")]
    async fn upsert(&self, zone: String, name: String, r#type: String, content: String, create: Step<Write>, change: Step<Again>) -> Result<Upserted> {
        let records = path!("/zones/{zone}/dns_records");
        let same = get(&records).query("type", &r#type).query("name", &name);
        let found: Found = self.read(same.clone()).await?.json()?;
        let body = Json::map([("type", r#type.write()), ("name", name.write()), ("content", content.write())]);
        let made: Made = match found.result.into_iter().next() {
            Some(r) if r.content == content => return Ok(Upserted { id: r.id, changed: false }),
            Some(r) => self.send(change, put(path!("/zones/{zone}/dns_records/{r.id}")).json(body)).await?.json()?,
            None => {
                let ask = post(records).json(body).found_in(same, "/result", "/result");
                self.send(create, ask.says("/content", content.write())).await?.json()?
            }
        };
        Ok(Upserted { id: made.result.id, changed: true })
    }
}
plugin! { key: "dns", lock: "locks/dns.lock", actions: [Dns for HttpApi] }
