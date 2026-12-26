use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct J { api: Use<Api> }
#[component("x.j", version = 2, upgrades = &[Upgrade::to(2, &[]).kept(&[Step::Move { from: "/ticket", to: "/ticket/id" }])])]
impl J {
    async fn run(self, cx: Cx<Self>) -> Result<Started<String>> { Ok(Started { ticket: "j".into(), end: Later::nothing() }) }
    async fn look(self, _: &String) -> Result<Look<String>> { Ok(Look::Running { again_in_s: 1 }) }
}
const CATALOG: &[ComponentDefinition] = entries![J];
