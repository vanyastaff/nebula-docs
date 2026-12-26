use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Sly { api: Use<Api> }
#[component("x.sly")]
impl Sly {
    async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.look(&self.api, Request::<Keyed>::new("POST", "/x", Json::Null)).await }
}
