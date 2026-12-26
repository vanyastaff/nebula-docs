use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Write)] #[http(POST "/b", keyed)] struct B {}
#[derive(Form)] struct Two { api: Use<Api> }
#[component("x.two")]
impl Two {
    async fn run(self, cx: Cx<Self>, a: May<A>) -> Result<Json> { cx.send(a, &self.api, &A {}).await?; cx.send(self.b, &self.api, &B {}).await }
}
