use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct N { api: Use<Api> }
#[component("x.n")]
impl N {
    async fn runs(self, cx: Cx<Self>) -> Result<Json> { Ok(Json::Null) }
}
