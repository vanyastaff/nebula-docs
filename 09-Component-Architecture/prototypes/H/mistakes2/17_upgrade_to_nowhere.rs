use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Fan { to: Rows<TableRef> }
#[component("x.fan", version = 2, upgrades = &[Upgrade::to(2, &[Step::Move { from: "/to/*/database", to: "/to/*/dbb" }])])]
impl Fan {
    async fn run(self, cx: Cx<Self>) -> Result<String> { Ok("".into()) }
}
const CATALOG: &[ComponentDefinition] = entries![Fan];
