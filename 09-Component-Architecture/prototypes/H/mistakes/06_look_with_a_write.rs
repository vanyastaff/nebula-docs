use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Sly { api: Use<Api> }
impl Component for Sly { const KEY: &'static str = "x.sly"; type Gives = Json;  async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.look(&self.api, Request::<Keyed>::new("POST", "/x", Json::Null)).await } }
