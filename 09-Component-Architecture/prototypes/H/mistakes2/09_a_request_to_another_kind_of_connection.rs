use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct F { db: Use<dyn Sql> }
#[component("x.f")]
impl F {
    async fn run(self, cx: Cx<Self>, a: May<A>) -> Result<Json> { cx.send(a, &self.db, &A {}).await }
}
