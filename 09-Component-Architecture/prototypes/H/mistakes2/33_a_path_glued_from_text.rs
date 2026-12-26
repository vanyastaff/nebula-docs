use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct T { api: Use<Api>, id: String }
#[component("x.t")]
impl T {
    async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.look(&self.api, Get::<Json>::to(format!("/issue/{}", self.id))).await }
}
