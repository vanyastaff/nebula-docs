use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct T { api: Use<Api> }
#[component("x.t")]
impl T {
    async fn run(self, cx: Cx<Self>, a: May<A>) -> Result<Json> { cx.send(a, &self.api, &A {}).await?; cx.send(a, &self.api, &A {}).await }
}
