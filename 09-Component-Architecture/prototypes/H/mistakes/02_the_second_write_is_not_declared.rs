use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Write)] #[http(POST "/b", keyed)] struct B {}
#[derive(Form)] struct Two { api: Use<Api>, a: May<A> }
impl Component for Two { const KEY: &'static str = "x.two"; type Gives = Json;  async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.a, &self.api, &A {}).await?; cx.send(self.b, &self.api, &B {}).await } }
