use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct T { api: Use<Api>, a: May<A> }
impl Component for T { const KEY: &'static str = "x.t"; type Gives = Json; async fn run(self, cx: Cx<Self>) -> Result<Json> { cx.send(self.a, &self.api, &A {}).await?; cx.send(self.a, &self.api, &A {}).await } }
