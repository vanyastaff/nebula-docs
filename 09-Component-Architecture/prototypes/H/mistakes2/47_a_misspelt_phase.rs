use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct J { api: Use<Api> }
#[component("x.j")]
impl J {
    async fn run(self, cx: Cx<Self>) -> Result<Started<String>> { Ok(Started { ticket: "j".into(), end: Later::nothing() }) }
    async fn lok(self, ticket: &String, cx: &Ops<Self>) -> Result<Look<Json>> { Ok(Look::Done(Json::Null)) }
}
const ALL: &[ComponentDefinition] = entries![J];
