use b::{json::Json, nodes::*, prelude::*};
fn main() {}
struct Client { key: Held<'static, Secret> }
impl Gated for Client {}
#[derive(Form)] struct Crm { key: Use<ApiKey> }
#[component("x.crm")]
impl Crm {
    async fn run(self, cx: Cx<Self>) -> Result<Open<Client>> { let key = self.key.now().await?; Ok(Open(Client { key })) }
}
