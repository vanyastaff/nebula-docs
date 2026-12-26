use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct S { api: Use<Api> }
#[component("x.s")]
impl S {
    async fn run(self, cx: Cx<Self>, count: i64) -> Result<Json> { Ok(Json::Num(count)) }
}
const ALL: &[ComponentDefinition] = entries![S];
