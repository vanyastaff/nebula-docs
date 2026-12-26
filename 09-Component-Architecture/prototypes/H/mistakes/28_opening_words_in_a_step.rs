use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct S { api: Use<Api> }
impl Component for S { const KEY: &'static str = "x.s"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { let _pass = cx.opening(); Ok(Json::Null) } }
