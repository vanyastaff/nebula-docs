use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Key { k: Secret }
impl Component for Key { const KEY: &'static str = "x.key"; type Gives = Grant<Secret>; const OFFERS: &'static [Offer<Secret>] = offers![dyn SignHttp]; async fn run(self, cx: Cx<Self>) -> Result<Grant<Secret>> { Ok(Grant { secret: self.k, until: None }) } }
