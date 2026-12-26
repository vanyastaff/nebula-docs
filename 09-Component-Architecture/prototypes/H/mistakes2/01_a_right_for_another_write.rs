use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Write)] #[http(DELETE "/everything", never)] struct B {}
#[derive(Form)] struct Two { api: Use<Api> }
#[component("x.two")]
impl Two {
    async fn run(self, cx: Cx<Self>, a: May<A>) -> Result<Json> { cx.send(a, &self.api, &B {}).await }
}
