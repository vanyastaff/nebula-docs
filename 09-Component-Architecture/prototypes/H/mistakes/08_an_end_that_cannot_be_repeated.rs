use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/stop", never)] struct Stop {}
#[derive(Form)] struct J { api: Use<Api>, stop: May<Stop> }
impl Component for J { const KEY: &'static str = "x.j"; type Gives = i64;  async fn run(self, cx: Cx<Self>) -> Result<i64> { cx.hold(cx.later(&self.stop, &self.api, &Stop {})?); Ok(1) } }
