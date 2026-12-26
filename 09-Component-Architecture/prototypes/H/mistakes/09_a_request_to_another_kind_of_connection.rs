use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct F { db: Use<dyn Sql>, a: May<A> }
impl Component for F { const KEY: &'static str = "x.f"; type Gives = Json;  async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.a, &self.db, &A {}).await } }
