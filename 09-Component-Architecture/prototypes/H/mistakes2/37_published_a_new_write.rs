use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/charges", keyed)] struct Charge { cents: i64 }
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct Pay { api: Use<Api>, amount: i64 }
#[component("x.pay")]
impl Pay {
    async fn run(self, cx: Cx<Self>, charge: May<Charge>, _a: May<A>) -> Result<Json> { cx.send(charge, &self.api, &Charge { cents: self.amount }).await }
}
const ALL: &[ComponentDefinition] = entries![lock "pay.lock"; Pay];
