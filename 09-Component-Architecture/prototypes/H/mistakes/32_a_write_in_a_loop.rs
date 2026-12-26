use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct T { api: Use<Api>, a: May<A> }
impl Component for T { const KEY: &'static str = "x.t"; type Gives = (); async fn run(self, cx: Cx<Self>) -> Result<()> { for _ in 0..3 { cx.send(self.a, &self.api, &A {}).await?; } Ok(()) } }
