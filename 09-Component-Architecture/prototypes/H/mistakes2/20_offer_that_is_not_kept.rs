use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Key { k: Secret }
#[component("x.key", offers(dyn SignHttp))]
impl Key {
    async fn run(self, cx: Cx<Self>) -> Result<Grant<Secret>> { Ok(Grant { secret: self.k, until: None }) }
}
