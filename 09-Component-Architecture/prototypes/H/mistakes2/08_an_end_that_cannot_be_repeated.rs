use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/stop", never)] struct Stop {}
#[derive(Form)] struct J { api: Use<Api> }
#[component("x.j")]
impl J {
    async fn run(self, cx: Cx<Self>, stop: May<Stop>) -> Result<i64> { cx.hold(cx.later(&stop, &self.api, &Stop {})?); Ok(1) }
}
