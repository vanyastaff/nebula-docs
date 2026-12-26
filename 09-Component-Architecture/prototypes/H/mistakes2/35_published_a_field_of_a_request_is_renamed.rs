use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/charges", keyed)] struct Charge { amount_in_cents: i64 }
#[derive(Form)] struct Pay { api: Use<Api>, amount: i64 }
#[component("x.pay")]
impl Pay {
    async fn run(self, cx: Cx<Self>, charge: May<Charge>) -> Result<Json> { cx.send(charge, &self.api, &Charge { amount_in_cents: self.amount }).await }
}
const ALL: &[ComponentDefinition] = entries![lock "pay.lock"; Pay];
