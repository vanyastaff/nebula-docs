use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Fan { from: Option<Use<dyn Sql>>, to: Rows<TableRef> }
#[component("x.fan", version = 2, upgrades = &[Upgrade::to(2, &[Step::Move { from: "/to/*/db", to: "/from" }])])]
impl Fan {
    async fn run(self, cx: Cx<Self>) -> Result<String> { Ok("".into()) }
}
const CATALOG: &[ComponentDefinition] = entries![Fan];
