use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/charges", keyed)] struct Charge { cents: i64 }
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct Pay { api: Use<Api>, amount: i64, charge: May<Charge>, a: May<A> }
impl Component for Pay { const KEY: &'static str = "x.pay"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.charge, &self.api, &Charge { cents: self.amount }).await } }
const ALL: &[ComponentDefinition] = entries![lock "pay.lock"; Pay];
