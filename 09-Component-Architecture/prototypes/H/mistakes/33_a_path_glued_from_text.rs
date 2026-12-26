use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct T { api: Use<Api>, id: String }
impl Component for T { const KEY: &'static str = "x.t"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.look(&self.api, Get::<Json>::to(format!("/issue/{}", self.id))).await } }
