use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/charges", keyed)] struct Charge { cents: i64 }
#[derive(Form)] struct Pay { api: Use<Api>, total: i64, charge: May<Charge> }
impl Component for Pay { const KEY: &'static str = "x.pay"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.charge, &self.api, &Charge { cents: self.total }).await } }
const ALL: &[ComponentDefinition] = entries![lock "pay.lock"; Pay];
